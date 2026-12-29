// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Miscellaneous user/account commands (`CHATHISTORY`, `UNFURL`, `APPEAL`,
//! `OPERMOTD`, `AUTOJOIN`, `GROUP`, `VERIFY`, `TOTP`, `RECOVERYCODES`, `WELCOME`)
//! extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");

const server_mod = @import("../server.zig");
const channelNotice = server_mod.LinuxServer.channelNotice;
const chathistoryCommandLine = server_mod.LinuxServer.chathistoryCommandLine;
const appendHistoryReplay = server_mod.LinuxServer.appendHistoryReplay;
const historyEntryIsTagmsg = server_mod.LinuxServer.historyEntryIsTagmsg;
const linewiseReplayRawBound = server_mod.LinuxServer.linewiseReplayRawBound;
const appeal = @import("../appeal.zig");
const chathistory_cmd = @import("../../proto/chathistory_cmd.zig");
const client_model = @import("../client.zig");
const http_fetch = @import("../http_fetch.zig");
const lotus = @import("../../proto/lotus.zig");
const outbound_trust = @import("../outbound_trust.zig");
const sasl = @import("../../proto/sasl.zig");
const silence = @import("../../proto/silence.zig");
const topic_tag = @import("../../proto/topic_tag.zig");
const unfurl = @import("../unfurl.zig");
const world_model = @import("../world.zig");

const ConnState = server_mod.ConnState;

/// Most messages one CHATHISTORY reply may carry (server.zig); advertised as
/// the CHATHISTORY ISUPPORT token (see protocol_inventory.zig).
pub const chathistory_reply_max: usize = server_mod.chathistory_reply_max;
const default_reply_bytes = server_mod.default_reply_bytes;
const emitReplyLine = server_mod.emitReplyLine;
const irc_line = server_mod.irc_line;
const list = server_mod.list;
const oper_cmd = server_mod.oper_cmd;
const platform = server_mod.platform;
const queueNumeric = server_mod.queueNumeric;
const sendq = server_mod.sendq;
const services_mod = server_mod.services_mod;
const shouldWindowsPinnedAAAAFallback = server_mod.shouldWindowsPinnedAAAAFallback;

fn filterVisibleHistory(
    self: anytype,
    conn: *const ConnState,
    target: []const u8,
    rows: []const lotus.Message,
    out: []lotus.Message,
    topic_filter: ?[]const u8,
    limit: usize,
) []const lotus.Message {
    const floor = self.ephemeralFloorMs(target);
    var kept: usize = 0;
    for (rows) |msg| {
        if (kept >= limit or kept >= out.len) break;
        if (msg.timestamp < floor) continue;
        if (!server_mod.LinuxServer.historyMessageVisibleTo(&conn.session, msg)) continue;
        if (topic_filter) |want| {
            var mbuf: [topic_tag.max_label_len]u8 = undefined;
            const have = if (msg.client_tags) |ct| topic_tag.labelFromTags(ct, &mbuf) else null;
            if (have == null or !std.mem.eql(u8, have.?, want)) continue;
        }
        out[kept] = msg;
        kept += 1;
    }
    return out[0..kept];
}

pub fn handleChathistory(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView, line: []const u8) !void {
    if (!conn.session.hasCap(.chathistory)) {
        try self.failReply(conn, "CHATHISTORY", "NEED_REGISTRATION", "You must negotiate the draft/chathistory capability");
        return;
    }
    // Module handlers receive the original wire line so they can inspect
    // tags through `parsed`. The CHATHISTORY grammar itself begins at the
    // command, not at an optional `@tags` prefix.
    const command_line = chathistoryCommandLine(line) orelse {
        try self.failReply(conn, "CHATHISTORY", "INVALID_PARAMS", "Invalid CHATHISTORY parameters");
        return;
    };
    if (std.ascii.startsWithIgnoreCase(command_line, "CHATHISTORY TARGETS")) {
        try self.handleChathistoryTargets(id, conn, command_line);
        return;
    }
    const req = chathistory_cmd.parse(command_line) catch |err| {
        // IRCv3 chathistory: malformed requests get a typed standard reply,
        // `FAIL CHATHISTORY <code> :<reason>`, never silence.
        const code = @tagName(chathistory_cmd.failCode(err));
        const reason: []const u8 = switch (err) {
            error.NEED_MORE_PARAMS => "Missing CHATHISTORY parameters",
            error.INVALID_TARGET => "Invalid CHATHISTORY target",
            else => "Invalid CHATHISTORY parameters",
        };
        try self.failReply(conn, "CHATHISTORY", code, reason);
        return;
    };
    const hist_target = chathistory_cmd.requestTarget(req);
    if (!try self.ensureChathistoryTargetVisible(id, conn, hist_target)) return;
    if (world_model.isChannelName(hist_target)) {
        if (conn.session.account()) |account| {
            if (self.accountIsGatedBot(account) and !self.bot_grants.allows(account, .history, hist_target, self.grantNowU64())) {
                try self.failReply(conn, "CHATHISTORY", "ACCESS_DENIED", "BOTGRANT: history refused");
                return;
            }
        }
    }
    // Three ring-sized views (reply, and AROUND's before/after halves) live on
    // the heap: at the full ring size they are too large for the reactor stack.
    const scratch = self.allocator.alloc(lotus.Message, chathistory_reply_max * 3) catch {
        try self.failReply(conn, "CHATHISTORY", "TEMPORARILY_UNAVAILABLE", "History replay is temporarily unavailable; retry shortly");
        return;
    };
    defer self.allocator.free(scratch);
    const buf = scratch[0..chathistory_reply_max];
    var target: []const u8 = "";
    var found: []const lotus.Message = buf[0..0];
    // Optional named-conversation filter: a `+onyx/topic=<label>` message
    // tag on the CHATHISTORY command restricts replay to one conversation.
    // Absent/invalid => null (all messages, exactly as before).
    var topic_buf: [topic_tag.max_label_len]u8 = undefined;
    const topic_filter: ?[]const u8 = if (parsed.tags_raw) |tr| topic_tag.labelFromTags(tr, &topic_buf) else null;
    switch (req) {
        .latest => |r| {
            target = r.target;
            var key_buf: [320]u8 = undefined;
            const store_target = self.historyKeyForTarget(conn, target, &key_buf);
            const n = @min(@as(usize, r.limit), buf.len);
            const raw = switch (chathistory_cmd.latestMode(r)) {
                .unbounded => self.history.latest(store_target, buf.len, buf) catch buf[0..0],
                .after_bound => if (self.resolveSelector(store_target, r.lower_bound.?)) |ts|
                    self.history.latestAfterPosition(store_target, ts, buf.len, buf) catch buf[0..0]
                else
                    buf[0..0],
            };
            found = filterVisibleHistory(self, conn, target, raw, buf, topic_filter, n);
        },
        .before => |r| {
            target = r.target;
            var key_buf: [320]u8 = undefined;
            const store_target = self.historyKeyForTarget(conn, target, &key_buf);
            const n = @min(@as(usize, r.limit), buf.len);
            const raw = if (self.resolveSelector(store_target, r.selector)) |ts|
                self.history.beforePosition(store_target, ts, buf.len, buf) catch buf[0..0]
            else
                buf[0..0];
            found = filterVisibleHistory(self, conn, target, raw, buf, topic_filter, n);
        },
        .after => |r| {
            target = r.target;
            var key_buf: [320]u8 = undefined;
            const store_target = self.historyKeyForTarget(conn, target, &key_buf);
            const n = @min(@as(usize, r.limit), buf.len);
            const raw = if (self.resolveSelector(store_target, r.selector)) |ts|
                self.history.afterPosition(store_target, ts, false, buf.len, buf) catch buf[0..0]
            else
                buf[0..0];
            found = filterVisibleHistory(self, conn, target, raw, buf, topic_filter, n);
        },
        .between => |r| {
            target = r.target;
            var key_buf: [320]u8 = undefined;
            const store_target = self.historyKeyForTarget(conn, target, &key_buf);
            const n = @min(@as(usize, r.limit), buf.len);
            const raw = if (self.resolveSelector(store_target, r.start)) |s|
                if (self.resolveSelector(store_target, r.end)) |e|
                    self.history.betweenPositions(store_target, s, e, buf.len, buf) catch buf[0..0]
                else
                    buf[0..0]
            else
                buf[0..0];
            found = filterVisibleHistory(self, conn, target, raw, buf, topic_filter, n);
        },
        .around => |r| {
            target = r.target;
            var key_buf: [320]u8 = undefined;
            const store_target = self.historyKeyForTarget(conn, target, &key_buf);
            // Return up to `limit` messages centred on the pivot: ~half strictly before it
            // (reversed to chronological order) followed by the pivot and
            // later, oldest-first.
            if (self.resolveSelector(store_target, r.center)) |center| {
                const total = @min(@as(usize, r.limit), buf.len);
                const half = total / 2;
                const before_buf = scratch[chathistory_reply_max .. 2 * chathistory_reply_max];
                const after_buf = scratch[2 * chathistory_reply_max ..];
                const before_raw = self.history.beforePosition(store_target, center, before_buf.len, before_buf) catch before_buf[0..0];
                const before_part = filterVisibleHistory(self, conn, target, before_raw, before_buf, topic_filter, half);
                const remaining = total - before_part.len;
                const after_raw = self.history.afterPosition(store_target, center, true, after_buf.len, after_buf) catch after_buf[0..0];
                const after_part = filterVisibleHistory(self, conn, target, after_raw, after_buf, topic_filter, remaining);
                var k: usize = 0;
                var i: usize = before_part.len; // before_part is newest-first; emit reversed
                while (i > 0 and k < buf.len) {
                    i -= 1;
                    buf[k] = before_part[i];
                    k += 1;
                }
                for (after_part) |m| {
                    if (k == buf.len) break;
                    buf[k] = m;
                    k += 1;
                }
                found = buf[0..k];
            }
        },
    }

    // Replay pages under its own budget: halve the page (keeping the end
    // nearest the request anchor) until it fits, and never answer a
    // nonempty page with an empty batch that would read as end-of-history.
    const keep_head = req == .after or req == .between;
    var page = found;
    const turn = &self.rx().output_class_turn;
    while (true) {
        const replay = self.renderHistoryReplayOwned(conn, "1", target, page, topic_filter) catch {
            try self.failReply(conn, "CHATHISTORY", "REPLAY_TOO_LARGE", "History replay is too large; request fewer messages");
            return;
        };
        defer self.allocator.free(replay);
        const websocket_open = if (conn.ws) |ws| ws.phase == .open else false;
        const userspace_tls = if (conn.tls) |tls| tls.handshakeDone() else false;
        const charge = linewiseReplayRawBound(replay, websocket_open, userspace_tls) orelse replay.len;
        const decision = turn.decide(self.output_class_policy, .replay, sendq.backlog(conn), conn.sendq_cap, charge);
        if (decision == .admit) {
            appendHistoryReplay(conn, replay) catch {
                self.poisonOwnedDelivery(conn);
                return;
            };
            turn.commit(.replay, charge);
            return;
        }
        if (page.len <= 1) {
            turn.record(.replay, decision);
            try self.failReply(conn, "CHATHISTORY", "TEMPORARILY_UNAVAILABLE", "History replay is deferred while output drains; retry shortly");
            return;
        }
        const keep = page.len / 2;
        page = if (keep_head) page[0..keep] else page[page.len - keep ..];
    }
}

/// A CHATHISTORY entry is a draft/event-playback EVENT (rather than an
/// ordinary message) when its replay command is neither PRIVMSG nor NOTICE.
pub fn historyEntryIsEvent(command: []const u8) bool {
    return !std.mem.eql(u8, command, "PRIVMSG") and !std.mem.eql(u8, command, "NOTICE") and !historyEntryIsTagmsg(command);
}

/// `UNFURL ON|OFF|<https-url>`. The daemon flag defaults off. A client that
/// has not sent ON is refusing previews. The fetch is one https GET with no
/// Cookie header and no cookie jar. Private, link-local, and loopback
/// addresses are refused before the connection.
pub fn handleUnfurl(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.registered()) {
        try queueNumeric(conn, .ERR_NOTREGISTERED, &.{}, "You have not registered");
        return;
    }
    if (!self.config.unfurl_enabled) {
        try self.noticeTo(conn, "UNFURL: disabled");
        return;
    }
    const p = parsed.paramSlice();
    if (p.len < 1 or p[0].len == 0) {
        try self.noticeTo(conn, "Usage: UNFURL <ON|OFF|https://host/path>");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "ON")) {
        conn.unfurl_opt_in = true;
        try self.noticeTo(conn, "UNFURL: previews on");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "OFF")) {
        conn.unfurl_opt_in = false;
        try self.noticeTo(conn, "UNFURL: client refused");
        return;
    }
    if (!conn.unfurl_opt_in) {
        try self.noticeTo(conn, "UNFURL: client refused");
        return;
    }
    const target = unfurl.parseHttps(p[0]) catch {
        try self.noticeTo(conn, "UNFURL: https URLs only");
        return;
    };
    const addr = resolveUnfurlAddress(self, target) catch |err| {
        try self.noticeTo(conn, if (err == error.PrivateUnfurlAddress) "UNFURL: address refused" else "UNFURL: could not resolve");
        return;
    };
    var request_buf: [512]u8 = undefined;
    const request = unfurl.buildTargetRequest(&request_buf, target) catch {
        try self.noticeTo(conn, "UNFURL: url is too long");
        return;
    };
    var body_buf: [unfurl.max_body]u8 = undefined;
    const body = unfurlBody(self, request, target, addr, &body_buf) catch {
        try self.noticeTo(conn, "UNFURL: could not fetch");
        return;
    };
    var title_buf: [unfurl.max_field]u8 = undefined;
    var desc_buf: [unfurl.max_field]u8 = undefined;
    var image_buf: [unfurl.max_field]u8 = undefined;
    const preview = unfurl.parse(body, &title_buf, &desc_buf, &image_buf);
    var notice_buf: [640]u8 = undefined;
    const notice = std.fmt.bufPrint(&notice_buf, "UNFURL title={s} description={s} image={s}", .{ preview.title, preview.description, preview.image }) catch {
        try self.noticeTo(conn, "UNFURL: preview is too long");
        return;
    };
    try self.noticeTo(conn, notice);
}

pub fn resolveUnfurlAddress(self: anytype, target: unfurl.Target) !std.Io.net.IpAddress {
    const addr = if (target.literal) |literal|
        literal
    else if (self.unfurl_resolve_for_test) |resolve|
        try resolve(target.host)
    else
        try resolveUnfurlHostname(target.host, target.port, http_fetch.resolveHostA, http_fetch.resolveHostAAAA);
    if (unfurl.deniedAddress(addr)) return error.PrivateUnfurlAddress;
    return addr;
}

pub fn resolveUnfurlHostname(
    host: []const u8,
    port: u16,
    resolve_a: *const fn ([]const u8, u16, u31) anyerror!std.Io.net.IpAddress,
    resolve_aaaa: *const fn ([]const u8, u16, u31) anyerror!std.Io.net.IpAddress,
) !std.Io.net.IpAddress {
    return resolve_a(host, port, 2000) catch |err| {
        // Windows DNS can report HostNotFound when only AAAA answers exist.
        if (comptime builtin.os.tag == .windows) {
            if (err == error.HostNotFound) return resolve_aaaa(host, port, 2000);
        }
        return err;
    };
}

fn resolveUnfurlAAAAAddress(self: anytype, target: unfurl.Target) !std.Io.net.IpAddress {
    if (target.literal != null) return error.PrivateUnfurlAddress;
    const addr = if (self.unfurl_resolve_aaaa_for_test) |resolve|
        try resolve(target.host)
    else
        try http_fetch.resolveHostAAAA(target.host, target.port, 2000);
    if (addr != .ip6) return error.HostNotFound;
    if (unfurl.deniedAddress(addr)) return error.PrivateUnfurlAddress;
    return addr;
}

pub fn unfurlBody(self: anytype, request: []const u8, target: unfurl.Target, addr: std.Io.net.IpAddress, dest: []u8) ![]const u8 {
    if (self.unfurl_fetch_for_test) |fetch| {
        const n = try fetch(request, dest);
        return dest[0..@min(n, dest.len)];
    }
    if (self.unfurl_fetch_at_address_for_test) |fetch| {
        const n = try fetch(request, addr, dest);
        return dest[0..@min(n, dest.len)];
    }
    const test_anchors = self.outboundTrustOverrideForTest();
    var trust: ?outbound_trust.Store = if (test_anchors == null) try self.loadOutboundTrust() else null;
    defer if (trust) |*store| store.deinit();
    var connected = false;
    const opts = http_fetch.Options{
        .max_response_bytes = unfurl.max_body,
        .trust_anchors = if (test_anchors) |anchors| anchors else if (trust) |*store| store.anchors() else &.{},
        .disallowed_certs = if (trust) |*store| store.disallowed() else &.{},
        .windows_chain_policy = builtin.os.tag == .windows and trust != null,
        .connect_established = &connected,
    };
    const raw = getUnfurlAtAddress(self, target, request, addr, opts) catch |err| blk: {
        if (!shouldWindowsPinnedAAAAFallback(addr, target.literal == null, connected, err)) return err;
        const fallback_addr = try resolveUnfurlAAAAAddress(self, target);
        connected = false;
        break :blk try getUnfurlAtAddress(self, target, request, fallback_addr, opts);
    };
    defer self.allocator.free(raw);
    const split = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return dest[0..0];
    const body = raw[split + 4 ..];
    const n = @min(body.len, dest.len);
    @memcpy(dest[0..n], body[0..n]);
    return dest[0..n];
}

fn getUnfurlAtAddress(self: anytype, target: unfurl.Target, request: []const u8, addr: std.Io.net.IpAddress, opts: http_fetch.Options) ![]u8 {
    if (comptime builtin.is_test) {
        if (self.unfurl_get_at_address_for_test) |get| return get(self.allocator, target.host, target.port, request, addr, opts);
    }
    return http_fetch.getAtAddress(self.allocator, target.host, target.port, true, request, addr, opts);
}

/// `APPEAL <text>` files one structured appeal per host per window. The
/// connection does not need to be registered or joined. `APPEAL LIST` and
/// `APPEAL ANSWER <id> :<text>` are oper-only. The answer is audited. Nothing
/// on this path is sent to a channel.
pub fn handleAppeal(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const p = parsed.paramSlice();
    if (p.len < 1 or p[0].len == 0) {
        try self.noticeTo(conn, "Usage: APPEAL <text> | APPEAL LIST | APPEAL ANSWER <id> :<text>");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "LIST")) {
        if (!conn.session.isOper()) {
            try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied");
            return;
        }
        var views: [appeal.max_appeals]appeal.View = undefined;
        const n = self.appeals.list(&views);
        if (n == 0) {
            try self.noticeTo(conn, "APPEAL none");
            return;
        }
        for (views[0..n]) |view| {
            var buf: [512]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "APPEAL {d} {s} {s} {s} :{s}", .{
                view.id,
                view.nick,
                view.host,
                if (view.answered) "answered" else "open",
                view.text,
            }) catch continue;
            try self.noticeTo(conn, line);
        }
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "ANSWER")) {
        if (!conn.session.isOper()) {
            try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied");
            return;
        }
        if (p.len < 3) {
            try self.noticeTo(conn, "Usage: APPEAL ANSWER <id> :<text>");
            return;
        }
        const id = std.fmt.parseInt(u64, p[1], 10) catch {
            try self.noticeTo(conn, "APPEAL no such id");
            return;
        };
        self.appeals.answer(id, p[2]) catch {
            try self.noticeTo(conn, "APPEAL no such id");
            return;
        };
        var id_buf: [32]u8 = undefined;
        const id_text = std.fmt.bufPrint(&id_buf, "{d}", .{id}) catch "0";
        var reason_buf: [180]u8 = undefined;
        const reason = std.fmt.bufPrint(&reason_buf, "appeal answer: {s}", .{p[2]}) catch "appeal answer";
        _ = self.recordOperAudit(conn.session.displayName(), .other, id_text, reason);
        try self.noticeTo(conn, "APPEAL answered");
        return;
    }
    const host = conn.session.realHost();
    const key = if (host.len != 0) host else conn.session.displayName();
    const nick = conn.session.displayName();
    const wall = self.meshWallMs();
    const now: i64 = if (wall > @as(u64, std.math.maxInt(i64))) std.math.maxInt(i64) else @intCast(wall);
    const id = self.appeals.file(nick, key, p[0], now) catch |err| switch (err) {
        error.Window => {
            try self.noticeTo(conn, "APPEAL already filed");
            return;
        },
        else => {
            try self.noticeTo(conn, "APPEAL could not file");
            return;
        },
    };
    var buf: [64]u8 = undefined;
    const notice = std.fmt.bufPrint(&buf, "APPEAL filed {d}", .{id}) catch "APPEAL filed";
    try self.noticeTo(conn, notice);
}

/// `OPERMOTD` — show the operator MOTD (RPL_OMOTDSTART/OMOTD/ENDOFOMOTD, or
/// ERR_NOOPERMOTD if unset). `OPERMOTD SET :<text>` (oper-only) replaces it.
pub fn handleOperMotd(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleOperMotd(self, conn, parsed);
}

/// `AUTOJOIN <ADD|DEL|LIST> [#channel]` — manage the caller's per-account
/// auto-join list (applied automatically on each login). Requires login.
pub fn handleAutojoin(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const account = conn.session.account() orelse {
        try self.failReply(conn, "AUTOJOIN", "ACCOUNT_REQUIRED", "Log in to manage autojoin");
        return;
    };
    const p = parsed.paramSlice();
    if (p.len == 0 or std.ascii.eqlIgnoreCase(p[0], "LIST")) {
        const chans = self.autojoins.list(account) catch &.{};
        for (chans) |c| {
            var b: [default_reply_bytes]u8 = undefined;
            const line = std.fmt.bufPrint(&b, ":{s} NOTICE {s} :AUTOJOIN {s}\r\n", .{ self.serverName(), conn.session.displayName(), c }) catch continue;
            try emitReplyLine(conn, line);
        }
        try self.noticeTo(conn, "AUTOJOIN: end of list");
        return;
    }
    if (p.len < 2 or p[1].len == 0) {
        try self.noticeTo(conn, "Usage: AUTOJOIN <ADD|DEL|LIST> [#channel]");
        return;
    }
    const channel = p[1];
    if (std.ascii.eqlIgnoreCase(p[0], "ADD")) {
        self.autojoins.add(account, channel) catch {
            try self.noticeTo(conn, "AUTOJOIN: could not add (invalid channel, duplicate, or limit)");
            return;
        };
        try self.noticeTo(conn, "AUTOJOIN added");
    } else if (std.ascii.eqlIgnoreCase(p[0], "DEL")) {
        self.autojoins.remove(account, channel) catch {
            try self.noticeTo(conn, "AUTOJOIN: no such entry");
            return;
        };
        try self.noticeTo(conn, "AUTOJOIN removed");
    } else {
        try self.noticeTo(conn, "Usage: AUTOJOIN <ADD|DEL|LIST> [#channel]");
    }
}

/// `GROUP <ADD|DEL|LIST|PRIMARY> [nick]` — group multiple nicks under the
/// caller's account, with a primary. Backed by memo_group.NickGroup. Requires
/// login. (Distinct from single-nick registration ownership.)
pub fn handleGroup(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const account = conn.session.account() orelse {
        try self.failReply(conn, "GROUP", "ACCOUNT_REQUIRED", "Log in to manage your nick group");
        return;
    };
    const p = parsed.paramSlice();
    if (p.len == 0 or std.ascii.eqlIgnoreCase(p[0], "LIST")) {
        var buf: [64][]const u8 = undefined;
        const nicks = self.nick_groups.list(account, &buf) catch &.{};
        const primary = (self.nick_groups.primary(account) catch null) orelse "";
        for (nicks) |nk| {
            var b: [default_reply_bytes]u8 = undefined;
            const star: []const u8 = if (std.ascii.eqlIgnoreCase(nk, primary)) " (primary)" else "";
            const line = std.fmt.bufPrint(&b, ":{s} NOTICE {s} :GROUP {s}{s}\r\n", .{ self.serverName(), conn.session.displayName(), nk, star }) catch continue;
            try emitReplyLine(conn, line);
        }
        try self.noticeTo(conn, "GROUP: end of list");
        return;
    }
    if (p.len < 2 or p[1].len == 0) {
        try self.noticeTo(conn, "Usage: GROUP <ADD|DEL|LIST|PRIMARY> [nick]");
        return;
    }
    const nick = p[1];
    if (std.ascii.eqlIgnoreCase(p[0], "ADD")) {
        _ = self.nick_groups.add(account, nick) catch {
            try self.noticeTo(conn, "GROUP: could not add (invalid, duplicate, or limit)");
            return;
        };
        try self.noticeTo(conn, "GROUP nick added");
    } else if (std.ascii.eqlIgnoreCase(p[0], "DEL")) {
        _ = self.nick_groups.remove(account, nick) catch {
            try self.noticeTo(conn, "GROUP: no such grouped nick");
            return;
        };
        try self.noticeTo(conn, "GROUP nick removed");
    } else if (std.ascii.eqlIgnoreCase(p[0], "PRIMARY")) {
        self.nick_groups.setPrimary(account, nick) catch {
            try self.noticeTo(conn, "GROUP: nick must be in your group first");
            return;
        };
        try self.noticeTo(conn, "GROUP primary set");
    } else {
        try self.noticeTo(conn, "Usage: GROUP <ADD|DEL|LIST|PRIMARY> [nick]");
    }
}

/// `VERIFY [account] <code>` — confirm a pending account email verification
/// issued at REGISTER time. The one-argument form keeps legacy behaviour by
/// using the caller's logged-in account.
pub fn handleVerify(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!authenticationAvailable(self))
        return self.failReply(conn, "VERIFY", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    if (parsed.param_count < 1 or parsed.paramSlice()[0].len == 0) {
        try self.noticeTo(conn, "Usage: VERIFY [account] <code>");
        return;
    }
    const params = parsed.paramSlice();
    var account: []const u8 = undefined;
    var code: []const u8 = undefined;
    if (parsed.param_count >= 2 and params[1].len != 0) {
        account = params[0];
        code = params[1];
    } else {
        account = conn.session.account() orelse {
            try self.failReply(conn, "VERIFY", "ACCOUNT_REQUIRED", "Log in before verifying");
            return;
        };
        code = params[0];
    }
    if (self.loginLockedFor(conn, account)) |retry_ms| return self.rejectLoginLocked(conn, retry_ms);
    if (self.account_services) |svc| {
        var scratch: [1024]u8 = undefined;
        const now_u: u64 = @intCast(@max(0, self.nowMs()));
        const durable = svc.confirmAccountEmail(account, code, now_u, &scratch) catch null;
        if (durable) |result| switch (result) {
            .verified => {
                self.loginRecordSuccess(conn, account);
                _ = self.account_verifies.cancel(account);
                try self.noticeTo(conn, "VERIFY: your account email is now verified");
                return;
            },
            .expired => {
                _ = self.account_verifies.cancel(account);
                try self.failReply(conn, "VERIFY", "EXPIRED", "Verification code expired; re-register or request a new one");
                return;
            },
            .bad_token => {
                self.loginRecordFailure(conn, account);
                try self.failReply(conn, "VERIFY", "INVALID_CODE", "Incorrect verification code");
                return;
            },
            .locked => {
                self.loginRecordFailure(conn, account);
                _ = self.account_verifies.cancel(account);
                try self.failReply(conn, "VERIFY", "TOO_MANY_ATTEMPTS", "Too many attempts; verification locked");
                return;
            },
            .no_pending => {},
        };
    }
    const now_u: u64 = @intCast(@max(0, self.nowMs()));
    switch (self.account_verifies.confirm(account, code, now_u)) {
        .verified => {
            self.loginRecordSuccess(conn, account);
            try self.noticeTo(conn, "VERIFY: your account email is now verified");
        },
        .expired => try self.failReply(conn, "VERIFY", "EXPIRED", "Verification code expired; re-register or request a new one"),
        .no_pending => {
            self.loginRecordFailure(conn, account);
            try self.noticeTo(conn, "VERIFY: nothing to verify for your account");
        },
        .bad_token => {
            self.loginRecordFailure(conn, account);
            try self.failReply(conn, "VERIFY", "INVALID_CODE", "Incorrect verification code");
        },
        .locked => {
            self.loginRecordFailure(conn, account);
            try self.failReply(conn, "VERIFY", "TOO_MANY_ATTEMPTS", "Too many attempts; verification locked");
        },
    }
}

/// RFC 4648 base32 alphabet (no padding) — a TOTP shared secret is a string of
/// these symbols; 256 = 8*32, so masking a uniform random byte is unbiased.
const totp_b32_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Secret length in base32 symbols (32 symbols = 160 bits = 20 bytes).
const totp_secret_symbols = 32;

/// Current Unix time in SECONDS for TOTP — the wall clock the authenticator
/// app uses, never the daemon's monotonic `nowMs`.
pub fn totpUnixSeconds() i64 {
    return @divFloor(platform.realtimeMillis(), 1000);
}

pub fn totpUnixSecondsChecked() ?i64 {
    const ms = platform.realtimeMillisChecked() orelse return null;
    return @divFloor(ms, 1000);
}

/// Whether `account` has active TOTP 2FA — the ENFORCEMENT source of truth.
/// Reads the persisted enrollment (only a CONFIRMed secret is stored), which
/// is thread-safe (services lock) and never mutates the in-memory store, so
/// it is safe to call from any login path (incl. the SASL gate). A pending,
/// unpersisted enrollment correctly does not require a second factor.
pub fn totpRequired(self: anytype, account: []const u8) bool {
    const svc = self.account_services orelse return false;
    // Unknown durable policy after ambiguous I/O must never relax 2FA.
    if (!svc.authenticationAvailable()) return true;
    return svc.totpEnrolled(account);
}

pub fn authenticationAvailable(self: anytype) bool {
    const svc = self.account_services orelse return true;
    return svc.authenticationAvailable();
}

/// `sasl.TotpGate` adapter: lets the SASL completion path (which has only the
/// session, not the server) query 2FA status through an installed fat pointer.
pub fn totpGateActive(ptr: *anyopaque, account: []const u8) bool {
    const self: *server_mod.LinuxServer = @ptrCast(@alignCast(ptr));
    return totpRequired(self, account);
}

/// `sasl.ScramCredentialGate` adapter: re-checks the proved SCRAM
/// verifier fingerprint against the durable account store at bind time.
pub fn scramCredentialGateMatches(ptr: *anyopaque, account: []const u8, fingerprint: sasl.ScramCredentialFingerprint) bool {
    const self: *server_mod.LinuxServer = @ptrCast(@alignCast(ptr));
    const svc = self.account_services orelse return false;
    return svc.scramCredentialMatches(account, fingerprint);
}

/// `sasl.AccountStatusGate` adapter: lets the SASL completion path (which
/// holds only the session) refuse a SUSPENDED or FORBIDDEN account through an
/// installed fat pointer. This is the chokepoint that closes the SCRAM /
/// OAUTHBEARER bypass — their verifiers never consult account status. When no
/// account store is present, no registered account can exist to succeed, so
/// "not blocked" is safe.
pub fn accountStatusGateBlocked(ptr: *anyopaque, account: []const u8) bool {
    const self: *server_mod.LinuxServer = @ptrCast(@alignCast(ptr));
    const svc = self.account_services orelse return false;
    return !svc.authenticationAvailable() or svc.accountAuthBlocked(account);
}

/// `sasl.AccountKnownGate` adapter: unknown OAuth accounts fail closed
/// unless the operator explicitly enables session binding for them.
pub fn accountKnownGateKnown(ptr: *anyopaque, account: []const u8) bool {
    const self: *server_mod.LinuxServer = @ptrCast(@alignCast(ptr));
    const svc = self.account_services orelse return false;
    return svc.accountIsRegistered(account);
}

/// Whether `account` has ACTIVE TOTP 2FA, ensuring the secret is loaded into
/// the live store (lazily restoring a persisted secret after a restart) so a
/// subsequent `self.totp.verify` can check a code with the replay guard. Use
/// `totpRequired` for a pure read-only gate check.
pub fn totpActiveForAccount(self: anytype, account: []const u8) bool {
    if (!authenticationAvailable(self)) return false;
    if (self.totp.isEnrolled(account)) return true;
    // A pending (unconfirmed) in-memory enrollment is authoritative — never
    // overwrite it with a persisted load (which would discard the pending
    // secret the user is mid-enrolling).
    if (self.totp.isPending(account)) return false;
    const svc = self.account_services orelse return false;
    var buf: [services_mod.Services.totp_secret_max]u8 = undefined;
    const b32 = svc.totpSecretGet(account, &buf) orelse return false;
    self.totp.loadActive(account, b32) catch return false;
    return self.totp.isEnrolled(account);
}

/// `TOTP <ENROLL | CONFIRM <code> | DISABLE | STATUS>` — manage the logged-in
/// account's TOTP two-factor authentication. ENROLL mints a secret (shown in
/// band + as an otpauth:// URI for the authenticator app); CONFIRM activates
/// it (and durably persists it); login then requires a code (handleIdentify /
/// SASL). Requires being logged in.
pub fn handleTotp(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const account = conn.session.account() orelse
        return self.failReply(conn, "TOTP", "ACCOUNT_REQUIRED", "Log in to an account before managing TOTP");
    const svc = self.account_services orelse
        return self.failReply(conn, "TOTP", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (!svc.authenticationAvailable())
        return self.failReply(conn, "TOTP", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    if (parsed.param_count == 0)
        return self.failReply(conn, "TOTP", "NEED_MORE_PARAMS", "Usage: TOTP <ENROLL|CONFIRM <code>|DISABLE|STATUS>");
    const sub = parsed.paramSlice()[0];

    if (std.ascii.eqlIgnoreCase(sub, "STATUS")) {
        const state = if (totpActiveForAccount(self, account))
            "active"
        else if (self.totp.isPending(account))
            "pending — run TOTP CONFIRM <code> to activate"
        else
            "disabled";
        return channelNotice(conn, "TOTP: two-factor authentication is {s}", .{state});
    }

    if (std.ascii.eqlIgnoreCase(sub, "DISABLE")) {
        if (!conn.is_tls)
            return self.failReply(conn, "TOTP", "INSECURE_TRANSPORT", "Disable TOTP only over TLS");
        if (self.loginLockedFor(conn, account)) |retry_ms| return self.rejectLoginLocked(conn, retry_ms);
        if (parsed.param_count >= 2) {
            _ = svc.identifyAccount(account, parsed.paramSlice()[1]) catch |err| switch (err) {
                error.AuthFailed => {
                    self.loginRecordFailure(conn, account);
                    return self.failReply(conn, "TOTP", "AUTH_FAILED", "Password incorrect");
                },
                else => return self.failReply(conn, "TOTP", "TEMPORARILY_UNAVAILABLE", "Could not verify password"),
            };
        } else if (conn.session.auth_factor != .password) {
            return self.failReply(conn, "TOTP", "NEED_MORE_PARAMS", "Supply your account password to disable TOTP on a non-password session: TOTP DISABLE <password>");
        }
        if (conn.session.auth_factor != .password and totpRequired(self, account)) {
            if (parsed.param_count < 3)
                return self.failReply(conn, "TOTP", "NEED_MORE_PARAMS", "Supply your TOTP code on a non-password session: TOTP DISABLE <password> <code>");
            const now_s = totpUnixSecondsChecked() orelse
                return self.failReply(conn, "TOTP", "TEMPORARILY_UNAVAILABLE", "System clock unavailable");
            _ = totpActiveForAccount(self, account);
            if ((self.totp.verify(account, parsed.paramSlice()[2], now_s) catch .bad_code) != .ok) {
                self.loginRecordFailure(conn, account);
                return self.failReply(conn, "TOTP", "INVALID_CODE", "Incorrect TOTP code");
            }
        }
        self.loginRecordSuccess(conn, account);
        // Fixed lock order: TotpStore -> Services -> prepared WAL batch.
        // Pin the runtime entry through durable deletion + token revocation;
        // a failed admission leaves active/pending state and replay intact.
        const was = blk: {
            var change = self.totp.stageRemoval(account);
            defer change.deinit();
            const existed = change.outcome == .ok or svc.totpEnrolled(account);
            svc.totpPolicyCommit(account, null) catch
                return self.failReply(conn, "TOTP", "TEMPORARILY_UNAVAILABLE", "Could not persist TOTP policy; try again after storage recovery");
            _ = change.commitRemoval();
            break :blk existed;
        };
        return channelNotice(conn, "TOTP: two-factor authentication {s}", .{if (was) "disabled" else "was not enabled"});
    }

    if (std.ascii.eqlIgnoreCase(sub, "ENROLL")) {
        // The shared secret must never cross a plaintext link.
        if (!conn.is_tls)
            return self.failReply(conn, "TOTP", "INSECURE_TRANSPORT", "Enroll TOTP over a secure (TLS) connection; the secret must not cross plaintext");
        if (totpRequired(self, account) or self.totp.isEnrolled(account))
            return self.failReply(conn, "TOTP", "ALREADY_ENROLLED", "TOTP is already active; DISABLE it first to re-enroll");
        const io = self.config.crypto_io orelse
            return self.failReply(conn, "TOTP", "TEMPORARILY_UNAVAILABLE", "No randomness source configured");
        var rnd: [totp_secret_symbols]u8 = undefined;
        defer std.crypto.secureZero(u8, &rnd);
        io.random(&rnd);
        var secret: [totp_secret_symbols]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        for (rnd, 0..) |b, i| secret[i] = totp_b32_alphabet[b & 0x1f];
        self.totp.enroll(account, &secret) catch
            return self.failReply(conn, "TOTP", "INTERNAL_ERROR", "Could not start enrollment");
        const issuer = self.serverName();
        var uri: [320]u8 = undefined;
        defer std.crypto.secureZero(u8, &uri);
        const otpauth = std.fmt.bufPrint(&uri, "otpauth://totp/{s}:{s}?secret={s}&issuer={s}&algorithm=SHA1&digits=6&period=30", .{ issuer, account, &secret, issuer }) catch "";
        try channelNotice(conn, "TOTP: add this to your authenticator, then run TOTP CONFIRM <code>", .{});
        try channelNotice(conn, "TOTP: secret {s}", .{&secret});
        if (otpauth.len != 0) try channelNotice(conn, "TOTP: {s}", .{otpauth});
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "CONFIRM")) {
        if (!conn.is_tls)
            return self.failReply(conn, "TOTP", "INSECURE_TRANSPORT", "Confirm TOTP only over TLS");
        if (parsed.param_count < 2)
            return self.failReply(conn, "TOTP", "NEED_MORE_PARAMS", "Usage: TOTP CONFIRM <code>");
        const now_s = totpUnixSecondsChecked() orelse
            return self.failReply(conn, "TOTP", "TEMPORARILY_UNAVAILABLE", "System clock unavailable");
        const code = parsed.paramSlice()[1];
        const outcome = blk: {
            var change = self.totp.stageConfirmation(account, code, now_s);
            defer change.deinit();
            if (change.outcome == .ok) {
                // The borrowed secret stays pinned by the TOTP lock. The
                // batch revokes sst_ authority in the same durable cut.
                svc.totpPolicyCommit(account, change.secretB32()) catch
                    return self.failReply(conn, "TOTP", "TEMPORARILY_UNAVAILABLE", "Could not persist TOTP policy; try again after storage recovery");
                change.commitConfirmation();
            }
            break :blk change.outcome;
        };
        switch (outcome) {
            .ok => {
                return channelNotice(conn, "TOTP: two-factor authentication is now ACTIVE — future logins require a code", .{});
            },
            .bad_code => return self.failReply(conn, "TOTP", "INVALID_CODE", "Incorrect code; try the current one from your authenticator"),
            .not_enrolled => return self.failReply(conn, "TOTP", "NO_PENDING", "Nothing to confirm — run TOTP ENROLL first"),
        }
    }

    return self.failReply(conn, "TOTP", "INVALID_SUBCOMMAND", "Usage: TOTP <ENROLL|CONFIRM <code>|DISABLE|STATUS>");
}

/// `RECOVERYCODES <STATUS|GENERATE [password]|CLEAR [password]|LOGIN <account> <code>>`
/// Offline single-use account recovery codes (Era 2 B8). GENERATE replaces the
/// entire set and returns plaintext once; LOGIN consumes a code and logs in
/// (bypasses password + TOTP). Codes are never re-listed after generation.
pub fn handleRecoveryCodes(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!authenticationAvailable(self))
        return self.failReply(conn, "RECOVERYCODES", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    const svc = self.account_services orelse return self.failReply(conn, "RECOVERYCODES", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    const p = parsed.paramSlice();
    if (p.len < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"RECOVERYCODES"}, "Usage: RECOVERYCODES <STATUS|GENERATE|CLEAR|LOGIN>");
        return;
    }
    const sub = p[0];
    if (std.ascii.eqlIgnoreCase(sub, "STATUS")) {
        const account = conn.session.account() orelse
            return self.failReply(conn, "RECOVERYCODES", "ACCOUNT_REQUIRED", "Log in before checking recovery codes");
        const remaining = svc.recoveryCodesRemaining(account);
        try channelNotice(conn, "RECOVERYCODES: {d} unused code{s}", .{ remaining, if (remaining == 1) "" else "s" });
        return;
    }
    if (std.ascii.eqlIgnoreCase(sub, "GENERATE")) {
        const account = conn.session.account() orelse
            return self.failReply(conn, "RECOVERYCODES", "ACCOUNT_REQUIRED", "Log in before generating recovery codes");
        if (!conn.is_tls) return self.failReply(conn, "RECOVERYCODES", "INSECURE_TRANSPORT", "Generate recovery codes only over TLS");
        if (self.loginLockedFor(conn, account)) |retry_ms| return self.rejectLoginLocked(conn, retry_ms);
        if (p.len >= 2) {
            _ = svc.identifyAccount(account, p[1]) catch |err| switch (err) {
                error.AuthFailed => {
                    self.loginRecordFailure(conn, account);
                    return self.failReply(conn, "RECOVERYCODES", "AUTH_FAILED", "Password incorrect");
                },
                else => return self.failReply(conn, "RECOVERYCODES", "INTERNAL_ERROR", "Could not verify password"),
            };
        } else if (conn.session.auth_factor != .password) {
            return self.failReply(conn, "RECOVERYCODES", "NEED_MORE_PARAMS", "Supply your account password on a non-password session: RECOVERYCODES GENERATE <password>");
        }
        if (conn.session.auth_factor != .password and totpRequired(self, account)) {
            if (p.len < 3)
                return self.failReply(conn, "RECOVERYCODES", "NEED_MORE_PARAMS", "Supply your TOTP code on a non-password session: RECOVERYCODES GENERATE <password> <code>");
            const now_s = totpUnixSecondsChecked() orelse
                return self.failReply(conn, "RECOVERYCODES", "TEMPORARILY_UNAVAILABLE", "System clock unavailable");
            _ = totpActiveForAccount(self, account);
            if ((self.totp.verify(account, p[2], now_s) catch .bad_code) != .ok) {
                self.loginRecordFailure(conn, account);
                return self.failReply(conn, "RECOVERYCODES", "INVALID_CODE", "Incorrect TOTP code");
            }
        }
        self.loginRecordSuccess(conn, account);
        const io = self.config.crypto_io orelse
            return self.failReply(conn, "RECOVERYCODES", "TEMPORARILY_UNAVAILABLE", "No randomness source configured");
        var plain: [services_mod.Services.recovery_code_count][services_mod.Services.recovery_code_raw_len]u8 = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&plain));
        var code_slices: [services_mod.Services.recovery_code_count][]const u8 = undefined;
        var i: usize = 0;
        while (i < plain.len) : (i += 1) {
            var raw: [services_mod.Services.recovery_code_raw_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &raw);
            io.random(&raw);
            const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
            for (&plain[i], raw) |*out, b| out.* = alphabet[b % alphabet.len];
            code_slices[i] = plain[i][0..];
        }
        svc.recoveryCodesReplace(account, code_slices[0..]) catch
            return self.failReply(conn, "RECOVERYCODES", "INTERNAL_ERROR", "Could not store recovery codes");
        try channelNotice(conn, "RECOVERYCODES: generated {d} single-use codes — copy them now; they will not be shown again", .{plain.len});
        i = 0;
        while (i < plain.len) : (i += 1) {
            var shown: [11]u8 = undefined;
            defer std.crypto.secureZero(u8, &shown);
            @memcpy(shown[0..5], plain[i][0..5]);
            shown[5] = '-';
            @memcpy(shown[6..11], plain[i][5..10]);
            try channelNotice(conn, "RECOVERYCODES: {d}. {s}", .{ i + 1, shown[0..] });
        }
        return;
    }
    if (std.ascii.eqlIgnoreCase(sub, "CLEAR")) {
        const account = conn.session.account() orelse
            return self.failReply(conn, "RECOVERYCODES", "ACCOUNT_REQUIRED", "Log in before clearing recovery codes");
        if (!conn.is_tls) return self.failReply(conn, "RECOVERYCODES", "INSECURE_TRANSPORT", "Clear recovery codes only over TLS");
        if (self.loginLockedFor(conn, account)) |retry_ms| return self.rejectLoginLocked(conn, retry_ms);
        if (p.len >= 2) {
            _ = svc.identifyAccount(account, p[1]) catch |err| switch (err) {
                error.AuthFailed => {
                    self.loginRecordFailure(conn, account);
                    return self.failReply(conn, "RECOVERYCODES", "AUTH_FAILED", "Password incorrect");
                },
                else => return self.failReply(conn, "RECOVERYCODES", "INTERNAL_ERROR", "Could not verify password"),
            };
        } else if (conn.session.auth_factor != .password) {
            return self.failReply(conn, "RECOVERYCODES", "NEED_MORE_PARAMS", "Supply your account password on a non-password session: RECOVERYCODES CLEAR <password>");
        }
        if (conn.session.auth_factor != .password and totpRequired(self, account)) {
            if (p.len < 3)
                return self.failReply(conn, "RECOVERYCODES", "NEED_MORE_PARAMS", "Supply your TOTP code on a non-password session: RECOVERYCODES CLEAR <password> <code>");
            const now_s = totpUnixSecondsChecked() orelse
                return self.failReply(conn, "RECOVERYCODES", "TEMPORARILY_UNAVAILABLE", "System clock unavailable");
            _ = totpActiveForAccount(self, account);
            if ((self.totp.verify(account, p[2], now_s) catch .bad_code) != .ok) {
                self.loginRecordFailure(conn, account);
                return self.failReply(conn, "RECOVERYCODES", "INVALID_CODE", "Incorrect TOTP code");
            }
        }
        self.loginRecordSuccess(conn, account);
        svc.recoveryCodesClear(account) catch
            return self.failReply(conn, "RECOVERYCODES", "INTERNAL_ERROR", "Could not clear recovery codes");
        try channelNotice(conn, "RECOVERYCODES: all recovery codes cleared", .{});
        return;
    }
    if (std.ascii.eqlIgnoreCase(sub, "LOGIN")) {
        if (p.len < 3) {
            return self.failReply(conn, "RECOVERYCODES", "NEED_MORE_PARAMS", "Usage: RECOVERYCODES LOGIN <account> <code>");
        }
        if (!conn.is_tls) return self.failReply(conn, "RECOVERYCODES", "INSECURE_TRANSPORT", "Recovery code login requires TLS");
        const account = p[1];
        if (self.loginLockedFor(conn, account)) |retry_ms| return self.rejectLoginLocked(conn, retry_ms);
        if (svc.accountAuthBlocked(account)) {
            self.loginRecordFailure(conn, account);
            return self.failReply(conn, "RECOVERYCODES", "AUTH_FAILED", "Invalid or already-used recovery code");
        }
        var code_buf: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &code_buf);
        var code_len: usize = 0;
        for (p[2]) |c| {
            if (c == '-' or c == ' ') continue;
            if (code_len >= code_buf.len) break;
            code_buf[code_len] = std.ascii.toUpper(c);
            code_len += 1;
        }
        const code = code_buf[0..code_len];
        svc.recoveryCodeConsume(account, code) catch |err| switch (err) {
            error.AuthFailed, error.NotFound => {
                self.loginRecordFailure(conn, account);
                return self.failReply(conn, "RECOVERYCODES", "AUTH_FAILED", "Invalid or already-used recovery code");
            },
            else => return self.failReply(conn, "RECOVERYCODES", "INTERNAL_ERROR", "Could not consume recovery code"),
        };
        self.loginRecordSuccess(conn, account);
        self.finishLoginWithFactor(conn, account, .recovery) catch |err| switch (err) {
            error.AccountBlocked => return self.failReply(conn, "RECOVERYCODES", "AUTH_FAILED", "Invalid or already-used recovery code"),
            error.StorePoisoned => return self.failReply(conn, "RECOVERYCODES", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery"),
            error.GuestPresenceUnavailable => return self.failReply(conn, "RECOVERYCODES", "TEMPORARILY_UNAVAILABLE", "Could not retire the previous guest route"),
            else => return err,
        };
        self.recordAccountLogin(conn, account, .recovery, conn.session.tls_certfp orelse "");
        try channelNotice(conn, "RECOVERYCODES: login ok — that code is now spent", .{});
        return;
    }
    return self.failReply(conn, "RECOVERYCODES", "INVALID_SUBCOMMAND", "Usage: RECOVERYCODES <STATUS|GENERATE|CLEAR|LOGIN>");
}

/// `WELCOME <ADD :line | CLEAR | SHOW>` — oper-managed network onboarding
/// pack delivered once per account on first login (backed by welcome_pack).
pub fn handleWelcome(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const p = parsed.paramSlice();
    if (p.len == 0 or std.ascii.eqlIgnoreCase(p[0], "SHOW")) {
        for (self.welcome.lines()) |l| {
            var b: [default_reply_bytes]u8 = undefined;
            const line = std.fmt.bufPrint(&b, ":{s} NOTICE {s} :WELCOME :{s}\r\n", .{ self.serverName(), conn.session.displayName(), l }) catch continue;
            try emitReplyLine(conn, line);
        }
        try self.noticeTo(conn, "WELCOME: end of pack");
        return;
    }
    if (!conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "CLEAR")) {
        self.welcome.setLines(&.{}) catch {};
        try self.noticeTo(conn, "WELCOME pack cleared");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "ADD") and p.len >= 2 and p[1].len != 0) {
        // Rebuild the pack = current lines + the new one, via independent
        // dupes so setLines never aliases the pack's own storage.
        var tmp: std.ArrayListUnmanaged([]const u8) = .empty;
        defer {
            for (tmp.items) |it| self.allocator.free(it);
            tmp.deinit(self.allocator);
        }
        for (self.welcome.lines()) |l| try tmp.append(self.allocator, try self.allocator.dupe(u8, l));
        try tmp.append(self.allocator, try self.allocator.dupe(u8, p[1]));
        self.welcome.setLines(tmp.items) catch {
            try self.noticeTo(conn, "WELCOME: could not add (limit or invalid)");
            return;
        };
        try self.noticeTo(conn, "WELCOME line added");
        return;
    }
    try self.noticeTo(conn, "Usage: WELCOME <ADD :line | CLEAR | SHOW>");
}

test "CHATHISTORY ISUPPORT token advertises the whole history ring" {
    const inventory = @import("../../proto/protocol_inventory.zig");
    var expected_buf: [32]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "CHATHISTORY={d}", .{chathistory_reply_max});
    var found = false;
    for (inventory.isupport_tokens) |token| {
        if (std.mem.startsWith(u8, token, "CHATHISTORY=")) {
            try std.testing.expectEqualStrings(expected, token);
            found = true;
        }
    }
    try std.testing.expect(found);
}
