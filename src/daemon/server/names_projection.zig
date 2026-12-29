// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Transactional NAMES burst rendering and remote-visible host projection
//! extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");
const names_reply = @import("../../proto/names_reply.zig");

const ConnState = server_mod.ConnState;
const ReplyCapture = server_mod.ReplyCapture;
const auditorium = server_mod.auditorium;
const default_host = server_mod.default_host;
const default_reply_bytes = server_mod.default_reply_bytes;
const world_model = server_mod.world_model;
const usernameOf = server_mod.usernameOf;
const appendToConn = server_mod.appendToConn;
const reserveRawAppendToConn = server_mod.reserveRawAppendToConn;

pub fn sendNamesWithProjection(
    self: anytype,
    conn: *ConnState,
    channel: []const u8,
    projection: ?@TypeOf(self.*).ResumeNamesProjection,
) !void {
    const Server = @TypeOf(self.*);

    // Render NAMES via the names_reply module: each member carries its status
    // prefixes (all of them when the requester negotiated multi-prefix, else
    // only the highest) and optionally nick!user@host (userhost-in-names).
    //
    // Bound collection by the exact plaintext room remaining in the current
    // destination. A NAMES entry has a non-empty nick and consumes at least a
    // token byte plus a separator; accepting more unique identities than
    // this two-byte bound could never produce a complete burst. Unlike the
    // old fixed 512 stack array, this scales to every roster that can actually
    // fit the caller's configured SendQ or transactional reply capture.
    const plaintext_budget = if (conn.reply_capture) |capture|
        capture.buf.len - capture.len
    else budget: {
        const inline_queued = conn.send_len - conn.send_offset;
        const queued = std.math.add(usize, inline_queued, conn.send_overflow.items.len) catch
            return error.OutputTooSmall;
        if (queued >= conn.sendq_cap) return error.OutputTooSmall;
        break :budget conn.sendq_cap - queued;
    };
    if (plaintext_budget == 0) return error.OutputTooSmall;

    const caps = names_reply.RequesterCaps{
        .multi_prefix = conn.session.hasCap(.multi_prefix) or conn.ircx,
        .userhost_in_names = conn.session.hasCap(.userhost_in_names),
    };
    const srv = self.serverName();
    const requester = conn.session.displayName();
    const end_text = "End of /NAMES list";
    const minimum_end_len = std.math.add(
        usize,
        1 + srv.len + 1 + 3 + 1 + requester.len + 1 + channel.len + 2 + end_text.len,
        2,
    ) catch return error.OutputTooSmall;
    if (minimum_end_len > plaintext_budget) return error.OutputTooSmall;

    // Exact current-topology candidate bound: local physical rows, every
    // established peer's retained channel roster, and at most one synthetic
    // resume claimant. The dedupe index collapses physical/mesh aliases, but
    // its allocation can never grow beyond this authoritative source image.
    var topology_upper = self.world.memberCount(channel);
    if (projection != null)
        topology_upper = std.math.add(usize, topology_upper, 1) catch
            return error.OutputTooSmall;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const remote_count = if (slot.value.s2s_secured) |link|
                if (link.established()) link.channelMembers(channel).len else 0
            else if (slot.value.s2s) |link|
                if (link.established()) link.channelMembers(channel).len else 0
            else
                0;
            topology_upper = std.math.add(usize, topology_upper, remote_count) catch
                return error.OutputTooSmall;
        }
    }
    // Each emitted identity costs at least its non-empty nick plus either a
    // separator or a strictly-larger 353 header. Reserve the complete 366
    // first, then use the checked two-byte minimum to constrain heap growth.
    const output_member_limit = (plaintext_budget - minimum_end_len) / 2;
    const max_entries = @min(topology_upper, output_member_limit);
    var roster: std.ArrayListUnmanaged(Server.NamesRosterEntry) = .empty;
    defer roster.deinit(self.allocator);
    var seen: Server.NamesNickSet = .empty;
    defer seen.deinit(self.allocator);

    // +x AUDITORIUM: regular members are hidden from each other; only ops and
    // voiced members are visible (plus the viewer always sees themselves).
    const is_auditorium = self.world.channelHasExtFlag(channel, .auditorium);
    const viewer_wid = self.world.findNick(conn.session.displayName());
    const viewer_rank = if (projection) |projected|
        Server.auditoriumRank(projected.modes)
    else if (viewer_wid) |vw|
        Server.auditoriumRank(self.world.memberModes(channel, vw) orelse world_model.MemberModes.empty())
    else
        auditorium.Rank.regular;

    var projected_member_seen = false;
    if (self.world.memberIterator(channel)) |members_src| {
        var it = members_src;
        while (it.next()) |member| {
            const projected = if (projection) |image| image.contains(member.*) else false;
            const nick = if (projected)
                projection.?.nick
            else
                self.world.nickOf(member.*) orelse continue;
            const modes = if (projected)
                projection.?.modes
            else
                self.world.memberModes(channel, member.*) orelse world_model.MemberModes.empty();
            if (is_auditorium) {
                const is_self = projected or if (viewer_wid) |vw| member.*.eql(vw) else false;
                if (!is_self and !auditorium.visibleTo(viewer_rank, Server.auditoriumRank(modes))) continue;
            }
            // Multiple sockets attached to one logical session are distinct
            // delivery endpoints but one IRC identity. Keep every endpoint in
            // World for fan-out/participation, while rendering the nick once in
            // NAMES so clients do not manufacture duplicate users.
            const added = try self.appendNamesRosterEntry(
                &roster,
                &seen,
                max_entries,
                nick,
                if (projected) projection.?.user else usernameOf(self, member.*),
                default_host,
                modes,
                (projected and projection.?.is_override_oper) or self.isOverrideOper(nick),
            );
            if (projected and (added or seen.contains(nick)))
                projected_member_seen = true;
        }
    }

    // A fresh/detached claimant is absent from the pre-commit World. Seat one
    // logical rendering of its prepared final identity; the real commit may
    // add several physical exact-token rows, which ordinary NAMES dedupes by
    // nick in the same way.
    if (projection) |projected| synthetic: {
        if (projected_member_seen or seen.contains(projected.nick)) break :synthetic;
        _ = try self.appendNamesRosterEntry(
            &roster,
            &seen,
            max_entries,
            projected.nick,
            projected.user,
            default_host,
            projected.modes,
            projected.is_override_oper or self.isOverrideOper(projected.nick),
        );
    }

    // World projection (#6): merge remote members announced by established S2S
    // peers for this channel. Deduped against already-listed nicks; the stored
    // u4 status IS the MemberModes bitset, so prefixes/auditorium rank apply
    // uniformly. Host is the origin server name (placeholder user).
    //
    // Iterate ALL reactors, not just the requester's shard: S2S peer links live
    // only on reactor 0, so a `self.rx()` scan would show remote members only to
    // shard-0 clients (the multi-shard NAMES gap). The whole completion runs
    // under `world.lockWrite`, so this cross-reactor read is race-free — the
    // same pattern `findRemoteWhois`/`relayToPeers` already rely on.
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            if (slot.value.s2s_secured) |link| {
                if (link.established()) try self.addRemoteMembers(&roster, &seen, max_entries, is_auditorium, viewer_rank, link.remoteName(), link.channelMembers(channel));
            } else if (slot.value.s2s) |link| {
                if (link.established()) try self.addRemoteMembers(&roster, &seen, max_entries, is_auditorium, viewer_rank, link.remoteName(), link.channelMembers(channel));
            }
        }
    }

    // 353 visibility symbol: '@' for secret (+s), '=' otherwise.
    const channel_status: u8 = if (self.world.channelHasFlag(channel, .secret) or self.remoteChannelSecret(channel)) '@' else '=';

    // Render the WHOLE burst into isolated bounded storage before touching
    // the live socket/capture. This prevents a SendQ limit or allocation
    // failure after an early 353 from leaving a client with a partial roster.
    // The pessimistic size assumes every member needs its own 353 line; the
    // actual writer folds multiple tokens per standards-compliant line.
    const header_len = 1 + srv.len + 1 + 3 + 1 + requester.len + 3 + channel.len + 2;
    var storage_upper = minimum_end_len;
    for (roster.items) |*entry| {
        const member = entry.asMember();
        var token_len = (if (member.prefixes.len == 0) @as(usize, 0) else if (caps.multi_prefix) member.prefixes.len else 1) + member.nick.len;
        if (caps.userhost_in_names) {
            token_len = std.math.add(usize, token_len, 1 + member.user.len + 1 + member.host.len) catch
                return error.OutputTooSmall;
        }
        if (header_len > names_reply.DEFAULT_MAX_LINE_BYTES or
            token_len > names_reply.DEFAULT_MAX_LINE_BYTES - header_len)
            return error.OutputTooSmall;
        const line_upper = std.math.add(usize, header_len + 2, token_len) catch
            return error.OutputTooSmall;
        storage_upper = std.math.add(usize, storage_upper, line_upper) catch
            return error.OutputTooSmall;
    }
    const burst_storage = try self.allocator.alloc(u8, @min(storage_upper, plaintext_budget));
    defer self.allocator.free(burst_storage);
    var burst = ReplyCapture{ .buf = burst_storage };

    // Render 353 lines in fixed-size view pages. The owned roster itself is
    // dynamically complete; only this scratch view remains stack-bounded.
    // Binary shrinking handles worst-case userhost-in-names tokens or the
    // line-sink bound without truncating the next page.
    var out_buf: [default_reply_bytes]u8 = undefined;
    var lines_buf: [64]names_reply.NamesLine = undefined;
    var page_buf: [128]names_reply.Member = undefined;
    var offset: usize = 0;
    while (offset < roster.items.len) {
        const page_len = @min(page_buf.len, roster.items.len - offset);
        for (roster.items[offset .. offset + page_len], 0..) |*entry, i|
            page_buf[i] = entry.asMember();
        var end = page_len;
        var progressed = false;
        while (end > 0) {
            var sink = names_reply.NamesLineSink{ .lines = &lines_buf };
            if (names_reply.writeNamReplyLines(
                &out_buf,
                srv,
                requester,
                channel,
                channel_status,
                page_buf[0..end],
                caps,
                &sink,
            )) |_| {
                for (sink.slice()) |line| {
                    burst.append(line.bytes);
                    burst.append("\r\n");
                }
                if (burst.overflowed) return error.OutputTooSmall;
                offset += end;
                progressed = true;
                break;
            } else |err| switch (err) {
                error.OutputTooSmall, error.TooManyRecipients => {
                    const mid = end / 2;
                    if (mid == 0) return error.OutputTooSmall;
                    end = mid;
                },
                else => return error.OutputTooSmall,
            }
        }
        if (!progressed) break;
    }

    var end_buf: [default_reply_bytes]u8 = undefined;
    const end_line = names_reply.buildEndOfNamesLine(&end_buf, srv, requester, channel, end_text) catch {
        return error.OutputTooSmall;
    };
    burst.append(end_line);
    burst.append("\r\n");
    if (burst.overflowed) return error.OutputTooSmall;

    var introductions: std.ArrayList(Server.PreparedRemoteHostIntroduction) = .empty;
    defer {
        for (introductions.items) |*introduction| introduction.deinit();
        introductions.deinit(self.allocator);
    }
    if (conn.reply_capture == null) {
        // Reserve the complete new-key population before preparing any
        // per-subject ticket; no committed map growth remains fallible.
        var missing_introductions: usize = 0;
        for (roster.items) |entry| {
            if (entry.origin_node != 0 and !self.remote_visible_identities.contains(.{ .node = entry.origin_node, .nick = entry.nick })) missing_introductions += 1;
        }
        const projection_limit = try self.remoteVisibleProjectionLimit();
        if (try std.math.add(usize, self.remote_visible_identities.count(), missing_introductions) > projection_limit) return error.CapacityExceeded;
        try self.remote_visible_identities.ensureUnusedCapacity(self.allocator, @intCast(missing_introductions));
        try introductions.ensureTotalCapacity(self.allocator, roster.items.len);
        for (roster.items) |entry| {
            if (entry.origin_node == 0) continue;
            var introduction = try self.prepareRemoteHostIntroduction(conn, .{ .nick = entry.nick, .username = entry.user, .host = entry.host, .realname = "", .server = "", .server_info = null, .account = "", .real_host = "", .certfp = "", .origin_node = entry.origin_node, .roster_hlc = entry.roster_hlc }, if (caps.userhost_in_names) .public_host else .names_nick_only);
            introductions.append(self.allocator, introduction) catch |err| {
                introduction.deinit();
                return err;
            };
        }
        const raw_bound = Server.resumeBootstrapRawBound(conn, burst.captured()) orelse
            return error.OutputTooSmall;
        try reserveRawAppendToConn(conn, raw_bound);
        appendToConn(conn, burst.captured()) catch |err| {
            // Raw capacity is reserved, but userspace TLS/WS framing can
            // still fail after producing an earlier record. JOIN ignores a
            // NAMES error, so make that unexpected partial stream terminal.
            self.poisonOwnedDelivery(conn);
            return err;
        };
        for (introductions.items) |*introduction| introduction.commit();
        return;
    }
    if (conn.reply_capture.?.remote_introductions) |captured| {
        for (roster.items) |entry| {
            if (entry.origin_node == 0) continue;
            try captured.prepare(.{ .nick = entry.nick, .username = entry.user, .host = entry.host, .realname = "", .server = "", .server_info = null, .account = "", .real_host = "", .certfp = "", .origin_node = entry.origin_node, .roster_hlc = entry.roster_hlc }, if (caps.userhost_in_names) .public_host else .names_nick_only);
        }
    }
    try appendToConn(conn, burst.captured());
}
