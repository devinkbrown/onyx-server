// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Query, roster, and channel listing handlers (ISON, USERHOST, WHO/WHOX, PRESET, LIST, LISTX, WHOIS)
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const addrText = server_mod.LinuxServer.addrText;
const appendToConn = server_mod.appendToConn;
const auditorium = server_mod.auditorium;
const auditoriumRank = server_mod.LinuxServer.auditoriumRank;
const buildGeoWhois = server_mod.buildGeoWhois;
const hostOf = server_mod.hostOf;
const matchCtx = server_mod.LinuxServer.matchCtx;
const parseGeoIp = server_mod.LinuxServer.parseGeoIp;
const queueNumeric = server_mod.queueNumeric;

const ConnLineSinkCRLF = server_mod.ConnLineSinkCRLF;
const ConnState = server_mod.ConnState;
const alwaysOnline = server_mod.alwaysOnline;
const certfp = server_mod.certfp;
const channel_presets = server_mod.channel_presets;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const client_model = server_mod.client_model;
const cloak = server_mod.cloak;
const default_host = server_mod.default_host;
const default_reply_bytes = server_mod.default_reply_bytes;
const elist = server_mod.elist;
const existence_privacy = server_mod.existence_privacy;
const filterWhoisModeText = server_mod.filterWhoisModeText;
const irc_line = server_mod.irc_line;
const ircx_prop_store = server_mod.ircx_prop_store;
const ison_userhost = server_mod.ison_userhost;
const list = server_mod.list;
const listx = server_mod.listx;
const platform = server_mod.platform;
const profileToken = server_mod.profileToken;
const rdns = server_mod.rdns;
const server_name = server_mod.server_name;
const usernameOf = server_mod.usernameOf;
const who = server_mod.who;
const whois = server_mod.whois;
const whois_profile = server_mod.whois_profile;
const whox = server_mod.whox;
const worldIdFromClient = server_mod.worldIdFromClient;
const world_model = server_mod.world_model;

pub fn handleIson(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    var online_buf: [32][]const u8 = undefined;
    var count: usize = 0;
    for (parsed.paramSlice()) |nick| {
        if (count >= online_buf.len) break;
        if (self.world.findNick(nick)) |wid| {
            const mconn = self.connFor(clientIdFromWorld(wid));
            if (mconn != null and userHiddenByInvisible(self, conn, wid, mconn.?)) continue;
            online_buf[count] = nick;
            count += 1;
        }
    }
    var out_buf: [default_reply_bytes]u8 = undefined;
    var lines_buf: [8]ison_userhost.ReplyLine = undefined;
    var sink = ison_userhost.ReplyLineSink{ .lines = &lines_buf };
    ison_userhost.writeIsonReplies(&out_buf, self.serverName(), conn.session.displayName(), online_buf[0..count], alwaysOnline, &sink) catch return;
    for (sink.slice()) |line| try appendToConn(conn, line.bytes);
}

/// USERHOST <nick>... (up to 5) — reply RPL_USERHOST (302).
pub fn handleUserhost(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    var targets: [ison_userhost.USERHOST_MAX_TARGETS]ison_userhost.UserhostTarget = undefined;
    var count: usize = 0;
    for (parsed.paramSlice()) |nick| {
        if (count >= targets.len) break;
        const wid = self.world.findNick(nick) orelse continue;
        // Reflect live per-client oper (`*`) and away (`-`/`+`) state from the
        // target's session, as RPL_USERHOST requires.
        const mconn = self.connFor(clientIdFromWorld(wid));
        const is_oper = if (mconn) |mc| mc.session.isOper() and !operHidden(mc, conn) else false;
        const is_away = if (mconn) |mc| mc.session.awayMessage() != null else false;
        const vhost = if (mconn) |mc| hostOf(mc) else default_host;
        targets[count] = .{ .nick = nick, .is_oper = is_oper, .is_away = is_away, .user = usernameOf(self, wid), .host = vhost };
        count += 1;
    }
    var out_buf: [default_reply_bytes]u8 = undefined;
    const line = ison_userhost.writeUserhostReply(&out_buf, self.serverName(), conn.session.displayName(), targets[0..count]) catch return;
    try appendToConn(conn, line);
}

/// WHO <channel|nick> — RPL_WHOREPLY (352) per match + RPL_ENDOFWHO (315).
/// WHOX channel reply: RPL_WHOSPCRPL (354) per member with only the requested
/// fields, then RPL_ENDOFWHO (315).
pub fn handleWhox(self: anytype, conn: *ConnState, target: []const u8, req: whox.Request) !void {
    const requester = conn.session.displayName();
    if (world_model.isChannelName(target) and self.world.channelExists(target)) {
        const viewer_wid = self.world.findNick(requester);
        // Check concealment BEFORE sealed-roster refusal so probing a concealed
        // (+s/+p/+h) sealed channel never leaks existence via MEMBERSHIP_SEALED.
        if (!conn.session.isOper() and
            (self.world.channelHasFlag(target, .secret) or self.world.isPrivate(target) or self.world.isHidden(target)))
        {
            const is_member = if (viewer_wid) |vw| self.world.isMember(target, vw) else false;
            if (!is_member) {
                var endbuf: [default_reply_bytes]u8 = undefined;
                const end = who.writeEndOfWho(&endbuf, self.serverName(), requester, target) catch return;
                try appendToConn(conn, end);
                return;
            }
        }
        if (self.rosterRefused(target)) {
            try self.failReply(conn, "WHO", "MEMBERSHIP_SEALED", "Channel roster is sealed");
            return;
        }
        const is_auditorium = self.world.channelHasExtFlag(target, .auditorium) and !conn.session.isOper();
        const viewer_rank = if (is_auditorium)
            auditoriumRank(if (viewer_wid) |vw| (self.world.memberModes(target, vw) orelse world_model.MemberModes.empty()) else world_model.MemberModes.empty())
        else
            auditorium.Rank.regular;
        var it = self.world.memberIterator(target) orelse return;
        while (it.next()) |member| {
            const nick = self.world.nickOf(member.*) orelse continue;
            const mconn = self.connFor(clientIdFromWorld(member.*));
            if (mconn != null and userHiddenByInvisible(self, conn, member.*, mconn.?)) continue;
            const mmodes = self.world.memberModes(target, member.*) orelse world_model.MemberModes.empty();
            if (is_auditorium) {
                const is_self = if (viewer_wid) |vw| member.*.eql(vw) else false;
                if (!is_self and !auditorium.visibleTo(viewer_rank, auditoriumRank(mmodes))) continue;
            }
            const hp = mmodes.highestPrefix();
            try emitWhoxRow(self, conn, req, requester, target, nick, usernameOf(self, member.*), mconn, hp);
        }
    } else if (self.world.findNick(target)) |wid| {
        // Nick target: a single 354 row, no channel context (channel "*").
        const mconn = self.connFor(clientIdFromWorld(wid));
        if (mconn != null and !userHiddenByInvisible(self, conn, wid, mconn.?)) {
            try emitWhoxRow(self, conn, req, requester, "*", target, usernameOf(self, wid), mconn, 0);
        }
    }
    var endbuf: [default_reply_bytes]u8 = undefined;
    const end = who.writeEndOfWho(&endbuf, self.serverName(), requester, target) catch return;
    try appendToConn(conn, end);
}

/// +H hide-oper: whether `target`'s operator status must be hidden from
/// `viewer` — true when the target set +H and the viewer is neither an oper
/// nor the target themselves.
pub fn operHidden(target: *ConnState, viewer: *ConnState) bool {
    return target.session.umodes.contains(.hide_oper) and !viewer.session.isOper() and viewer != target;
}

pub fn sharesAnyChannelWith(self: anytype, left: world_model.ClientId, right: world_model.ClientId) bool {
    if (left.eql(right)) return true;
    var chan_names: [64][]const u8 = undefined;
    const nchan = self.world.channelsOf(left, &chan_names);
    for (chan_names[0..nchan]) |channel| {
        if (self.world.isMember(channel, right)) return true;
    }
    return false;
}

pub fn userHiddenByInvisible(self: anytype, viewer: *ConnState, target_wid: world_model.ClientId, target: *ConnState) bool {
    if (!target.session.umodes.contains(.invisible)) return false;
    if (viewer == target or viewer.session.isOper()) return false;
    const viewer_wid = self.world.findNick(viewer.session.displayName()) orelse return true;
    return !sharesAnyChannelWith(self, viewer_wid, target_wid);
}

pub fn channelHiddenFromWhois(self: anytype, channel: []const u8, viewer_wid: world_model.ClientId) bool {
    if (!self.world.channelHasFlag(channel, .secret) and !self.world.isPrivate(channel) and !self.world.isHidden(channel)) return false;
    return !self.world.isMember(channel, viewer_wid);
}

pub fn channelHiddenForQuery(self: anytype, id: client_model.ClientId, channel: []const u8) bool {
    return channelHiddenFromWhois(self, channel, worldIdFromClient(id));
}

pub fn synthCommand(command: []const u8, params: []const []const u8) irc_line.LineView {
    var view = irc_line.LineView{ .raw = "", .command = command };
    const n = @min(params.len, view.params.len);
    for (params[0..n], 0..) |param, i| view.params[i] = param;
    view.param_count = n;
    return view;
}

/// `PRESET` command — delegated to `channel_presets.zig` (Q03).
pub fn handlePreset(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return channel_presets.handle(self, id, conn, parsed);
}

/// Q01: true when `channel` must answer client `id` exactly like a missing
/// channel: absent, or concealed (the `channelHiddenFromWhois` predicate)
/// from a non-member. `override_active` is only the carve-out the calling
/// site already honors for this action; it never revives a missing name.
pub fn channelConcealedOrMissing(self: anytype, id: client_model.ClientId, channel: []const u8, override_active: bool) bool {
    return existence_privacy.gateChannel(.{
        .exists = self.world.channelExists(channel),
        .concealment = .{
            .secret = self.world.channelHasFlag(channel, .secret),
            .private = self.world.isPrivate(channel),
            .hidden = self.world.isHidden(channel),
        },
        .member = self.world.isMember(channel, worldIdFromClient(id)),
        .override_active = override_active,
    }) == .no_such_channel;
}

/// Emit one RPL_WHOSPCRPL (354) row. Flags are `<H|G>[*][<prefix>]`: away,
/// then oper, then the highest channel prefix (channel targets only).
pub fn emitWhoxRow(
    self: anytype,
    conn: *ConnState,
    req: whox.Request,
    requester: []const u8,
    channel: []const u8,
    nick: []const u8,
    username: []const u8,
    mconn: ?*ConnState,
    prefix: u8,
) !void {
    var flags_buf: [6]u8 = undefined;
    var fl: usize = 0;
    flags_buf[fl] = if (mconn != null and mconn.?.session.awayMessage() != null) 'G' else 'H';
    fl += 1;
    if (mconn != null and mconn.?.session.isOper() and !operHidden(mconn.?, conn)) {
        flags_buf[fl] = '*';
        fl += 1;
    }
    if (prefix != 0) {
        flags_buf[fl] = prefix;
        fl += 1;
    }
    const idle: u32 = if (mconn) |c|
        (if (c.session.umodes.contains(.hide_idle) and !conn.session.isOper() and conn != c)
            0
        else
            @intCast(@max(0, @divTrunc(self.nowMs() - c.last_activity_ms, 1000))))
    else
        0;
    const visible_ip: []const u8 = if (mconn) |c| blk: {
        if (conn.session.isOper() or conn == c) {
            const real = c.session.realHost();
            break :blk if (real.len > 0) real else "0";
        }
        break :blk "255.255.255.255";
    } else "0";
    const visible_oper_level: []const u8 = if (mconn) |c| blk: {
        if (!c.session.isOper() or operHidden(c, conn)) break :blk "0";
        if (!conn.session.isOper() and conn != c) break :blk "0";
        const class = c.session.operClass();
        if (class.len > 0) break :blk class;
        const title = c.session.operTitle();
        break :blk if (title.len > 0) title else "1";
    } else "0";
    const ctx = whox.ReplyContext{
        .server_name = self.serverName(),
        .requester = requester,
        .request = req,
        .member = .{
            .channel = channel,
            .user = username,
            .ip = visible_ip,
            .host = if (mconn) |c| hostOf(c) else default_host,
            .server = self.serverName(),
            .nick = nick,
            .flags = flags_buf[0..fl],
            .idle_seconds = idle,
            .account = if (mconn) |c| (c.session.account() orelse "0") else "0",
            .oper_level = visible_oper_level,
            .realname = if (mconn) |c| c.session.realname() else nick,
        },
    };
    const line = whox.buildReply(self.allocator, ctx) catch return;
    defer self.allocator.free(line);
    try appendToConn(conn, line);
}

pub fn handleWho(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"WHO"}, "Not enough parameters");
        return;
    }
    const target = parsed.paramSlice()[0];
    const requester = conn.session.displayName();
    var buf: [default_reply_bytes]u8 = undefined;

    // WHOX: `WHO <target> %<fields>[,token]` -> RPL_WHOSPCRPL (354).
    if (parsed.param_count >= 2 and parsed.paramSlice()[1].len >= 1 and parsed.paramSlice()[1][0] == '%') {
        if (whox.parse(parsed.paramSlice()[1])) |req| {
            try handleWhox(self, conn, target, req);
            return;
        } else |_| {} // malformed selector: fall through to plain WHO
    }

    if (world_model.isChannelName(target) and self.world.channelExists(target)) {
        const viewer_wid = self.world.findNick(requester);
        // Check concealment BEFORE sealed-roster refusal so probing a concealed
        // (+s/+p/+h) sealed channel never leaks existence via MEMBERSHIP_SEALED.
        if (!conn.session.isOper() and
            (self.world.channelHasFlag(target, .secret) or self.world.isPrivate(target) or self.world.isHidden(target)))
        {
            const is_member = if (viewer_wid) |vw| self.world.isMember(target, vw) else false;
            if (!is_member) {
                const end = who.writeEndOfWho(&buf, self.serverName(), requester, target) catch return;
                try appendToConn(conn, end);
                return;
            }
        }
        if (self.rosterRefused(target)) {
            try self.failReply(conn, "WHO", "MEMBERSHIP_SEALED", "Channel roster is sealed");
            return;
        }
        const is_auditorium = self.world.channelHasExtFlag(target, .auditorium) and !conn.session.isOper();
        const viewer_rank = if (is_auditorium)
            auditoriumRank(if (viewer_wid) |vw| (self.world.memberModes(target, vw) orelse world_model.MemberModes.empty()) else world_model.MemberModes.empty())
        else
            auditorium.Rank.regular;
        var it = self.world.memberIterator(target) orelse return;
        while (it.next()) |member| {
            const nick = self.world.nickOf(member.*) orelse continue;
            const mconn = self.connFor(clientIdFromWorld(member.*));
            if (mconn != null and userHiddenByInvisible(self, conn, member.*, mconn.?)) continue;
            const mmodes = self.world.memberModes(target, member.*) orelse world_model.MemberModes.empty();
            if (is_auditorium) {
                const is_self = if (viewer_wid) |vw| member.*.eql(vw) else false;
                if (!is_self and !auditorium.visibleTo(viewer_rank, auditoriumRank(mmodes))) continue;
            }
            const hp = mmodes.highestPrefix();
            const ctx = who.ReplyContext{
                .server_name = self.serverName(),
                .requester = requester,
                .target = target,
                .client = .{
                    .nick = nick,
                    .user = usernameOf(self, member.*),
                    .host = if (mconn) |c| hostOf(c) else default_host,
                    .server = self.serverName(),
                    .realname = if (mconn) |c| c.session.realname() else nick,
                    .away = if (mconn) |c| c.session.awayMessage() != null else false,
                    .oper = if (mconn) |c| c.session.isOper() and !operHidden(c, conn) else false,
                    .account = if (mconn) |c| c.session.account() else null,
                },
                .member = .{ .channel = target, .channel_prefix = if (hp != 0) hp else null },
            };
            const line = who.writeWhoReply(&buf, ctx) catch continue;
            try appendToConn(conn, line);
        }
    } else if (self.world.findNick(target)) |wid| {
        const mconn = self.connFor(clientIdFromWorld(wid));
        if (mconn != null and userHiddenByInvisible(self, conn, wid, mconn.?)) {
            // Hidden by +i: complete the query with 315 and no 352 row.
        } else {
            const ctx = who.ReplyContext{
                .server_name = self.serverName(),
                .requester = requester,
                .target = target,
                .client = .{
                    .nick = target,
                    .user = usernameOf(self, wid),
                    .host = if (mconn) |c| hostOf(c) else default_host,
                    .server = self.serverName(),
                    .realname = if (mconn) |c| c.session.realname() else target,
                    .away = if (mconn) |c| c.session.awayMessage() != null else false,
                    .oper = if (mconn) |c| c.session.isOper() and !operHidden(c, conn) else false,
                    .account = if (mconn) |c| c.session.account() else null,
                },
            };
            if (who.writeWhoReply(&buf, ctx)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
        }
    }

    const end = who.writeEndOfWho(&buf, self.serverName(), requester, target) catch return;
    try appendToConn(conn, end);
}

/// Whether a local-world channel must be omitted from a LIST/LISTX reply
/// for `conn`. Secret (+s)/hidden (+h) channels keep their existing
/// LIST/LISTX treatment (never enumerated). A private (+p) channel is
/// visible only to its members and opers — the same gate bare NAMES
/// uses — so neither its name nor its topic leaks to a non-member.
/// Fail-closed on an unknown viewer. Remote-only channels cannot be
/// +p here: private state materializes a local world record (see
/// `remoteChannelSecret`), so they are gated in the local phase.
pub fn listEntryHidden(self: anytype, conn: *ConnState, name: []const u8, secret: bool, hidden: bool) bool {
    if (secret or hidden) return true;
    if (!self.world.isPrivate(name)) return false;
    if (conn.session.isOper()) return false;
    const viewer_wid = self.world.findNick(conn.session.displayName()) orelse return true;
    return !self.world.isMember(name, viewer_wid);
}

/// LIST [<filters>] — RPL_LISTSTART/RPL_LIST/RPL_LISTEND. Secret (+s)
/// channels are hidden. Malformed filters return a numeric instead of
/// falling back to listing every channel. C/T filters use wall-clock seconds
/// from the channel creation and topic timestamps. Enumerates the mesh-wide
/// union of channels: the local world PLUS channels whose members live only
/// on remote peers, so browse-all is identical regardless of which mesh node
/// the client attached to.
pub fn handleList(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const request = list.parseList(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"LIST"}, "Invalid LIST filter");
        return;
    };
    // ELIST extended filters (>N/<N/C/T/mask); empty set matches everything.
    var filters = elist.parseParams(self.allocator, parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"LIST"}, "Invalid LIST filter");
        return;
    };
    defer filters.deinit(self.allocator);
    // Channels present only on remote peers (no local world record). Borrowed
    // name slices, valid for this handler turn; the outer slice is owned here.
    const remote_only = self.remoteOnlyChannelNames() catch &.{};
    defer self.allocator.free(remote_only);
    const Adapter = struct {
        server: *server_mod.LinuxServer,
        conn: *ConnState,
        it: world_model.World.ChannelViewIterator,
        remote: []const []const u8,
        remote_idx: usize = 0,
        filters: *const elist.FilterSet,
        now_seconds: i64,
        fn ageSeconds(now_seconds: i64, then_seconds: i64) u64 {
            if (then_seconds <= 0 or now_seconds <= then_seconds) return 0;
            return @intCast(now_seconds - then_seconds);
        }
        pub fn next(s: *@This()) ?list.ChannelInfo {
            // Phase 1: local world channels.
            while (s.it.next()) |v| {
                if (listEntryHidden(s.server, s.conn, v.name, v.secret, v.hidden)) continue;
                // Count members mesh-wide (local + remote peer roster), so the
                // displayed count — and the >N/<N ELIST filter — match NAMES.
                const users = s.server.globalMemberCount(v.name, v.members);
                const created_ago = ageSeconds(s.now_seconds, v.created_unix);
                const topic_age = ageSeconds(s.now_seconds, v.topic_time);
                if (!s.filters.matches(.{ .name = v.name, .users = @intCast(users), .created_ago = created_ago, .topic_age = topic_age })) continue;
                return .{
                    .name = v.name,
                    .users = @intCast(users),
                    .topic = v.topic,
                    .created_at = v.created_unix,
                    .topic_set_at = if (v.topic_time > 0) v.topic_time else null,
                };
            }
            // Phase 2: remote-only channels. The topic is the text the peer
            // published; creation time is still unreplicated, so created stays
            // 0. Secret is honored via the gossiped MODE aggregate; hidden/private materialize a
            // world record so cannot reach this phase. Eventual-consistency
            // note: a freshly-created remote +s/+h channel can be briefly
            // visible here between its MEMBERSHIP burst and the MODE-flags/state
            // burst that follows — it self-heals once those converge.
            while (s.remote_idx < s.remote.len) {
                const name = s.remote[s.remote_idx];
                s.remote_idx += 1;
                if (s.server.remoteChannelSecret(name)) continue;
                const users = s.server.globalMemberCount(name, 0);
                if (users == 0) continue; // no live members anywhere: nothing to show
                const published = s.server.remotePublishedTopic(name);
                const topic = if (published) |t| t.text else "";
                const set_at = if (published) |t| t.set_at else 0;
                const topic_age = ageSeconds(s.now_seconds, set_at);
                if (!s.filters.matches(.{ .name = name, .users = @intCast(users), .created_ago = 0, .topic_age = topic_age })) continue;
                return .{
                    .name = name,
                    .users = @intCast(users),
                    .topic = topic,
                    .created_at = 0,
                    .topic_set_at = if (set_at > 0 and topic.len != 0) set_at else null,
                };
            }
            return null;
        }
    };
    const now_seconds = @divFloor(platform.realtimeMillis(), 1000);
    var adapter = Adapter{ .server = self, .conn = conn, .it = self.world.channelIterator(), .remote = remote_only, .filters = &filters, .now_seconds = now_seconds };
    var scratch: [default_reply_bytes]u8 = undefined;
    var sink = ConnLineSinkCRLF{ .conn = conn };
    list.emitList(Adapter, &adapter, request, .{ .server_name = self.serverName(), .requester = conn.session.displayName(), .now_seconds = now_seconds }, &scratch, &sink) catch return;
}

/// Upper bound on LISTX entries emitted before the reply is truncated with
/// RPL_LISTXTRUNC (816). Bounds pathological replies on large networks.
pub const listx_max_results: usize = 1024;

/// Write one LISTX entry (812) plus its optional PICS line (817) for `info`.
/// PICS/SUBJECT/LANGUAGE come from the IRCX PROP store, keyed by channel name
/// — so they resolve for remote-only channels too when the props replicated.
pub fn emitListxEntry(self: anytype, conn: *ConnState, ctx: listx.ReplyContext, info: listx.ChannelInfo) !void {
    var ebuf: [default_reply_bytes]u8 = undefined;
    if (listx.writeListxEntry(&ebuf, ctx, info)) |line| try appendToConn(conn, line) else |_| {}
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = info.name };
    if (self.props.getProp(entity, "PICS")) |ev| {
        if (ev.value.len != 0) {
            var pbuf: [default_reply_bytes]u8 = undefined;
            if (listx.writeListxPics(&pbuf, ctx, info.name, ev.value)) |line| try appendToConn(conn, line) else |_| {}
        }
    } else |_| {}
}

/// LISTX [<filter> [<query limit>]] — IRCX extended channel list
/// (811/812/816/817). Every draft filter term is honored against real
/// channel data: member-count, name/topic/subject/language masks,
/// creation-age (`C`) and topic-age (`T`) thresholds, and the registered
/// (`R=`) flag. Creation/topic ages are computed in wall-clock ms from the
/// channel's `created_unix`/`topic_time` (unix seconds); SUBJECT/LANGUAGE
/// come from the IRCX PROP store. A trailing query limit caps the 812
/// entries; `0` and a missing limit use `listx_max_results`. Either cap
/// emits 816 when another match remains. Enumerates the mesh-wide union of
/// channels (local world PLUS remote-only channels), so browse-all is
/// identical from any mesh node.
pub fn handleListx(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const request = listx.parse(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"LISTX"}, "Invalid LISTX filter");
        return;
    };
    const listx_cap = listx.resultCap(request.query_limit, listx_max_results);
    const ctx = listx.ReplyContext{ .server_name = self.serverName(), .requester = conn.session.displayName() };
    // Channels present only on remote peers (no local world record).
    const remote_only = self.remoteOnlyChannelNames() catch &.{};
    defer self.allocator.free(remote_only);
    var buf: [default_reply_bytes]u8 = undefined;
    if (listx.writeListxStart(&buf, ctx)) |line| try appendToConn(conn, line) else |_| {}
    const now_ms: u64 = @intCast(@max(0, platform.realtimeMillis()));
    var emitted: usize = 0;
    var truncated = false;
    // Phase 1: local world channels.
    var it = self.world.channelIterator();
    while (it.next()) |v| {
        if (listEntryHidden(self, conn, v.name, v.secret, v.hidden)) continue;
        const entity = ircx_prop_store.Entity{ .kind = .channel, .id = v.name };
        const subject = if (self.props.getProp(entity, "SUBJECT")) |ev| ev.value else |_| "";
        const language = if (self.props.getProp(entity, "LANGUAGE")) |ev| ev.value else |_| "";
        const info = listx.ChannelInfo{
            .name = v.name,
            // Mesh-wide member count (local + remote roster), matching NAMES/LIST.
            .members = @intCast(self.globalMemberCount(v.name, v.members)),
            .topic = v.topic,
            .created_ms = if (v.created_unix > 0) @as(u64, @intCast(v.created_unix)) *| 1000 else 0,
            .topic_ms = if (v.topic_time > 0) @as(u64, @intCast(v.topic_time)) *| 1000 else null,
            .subject = subject,
            .language = language,
            .registered = v.registered,
        };
        if (!request.matches(info, now_ms)) continue;
        if (emitted >= listx_cap) {
            truncated = true;
            break;
        }
        try emitListxEntry(self, conn, ctx, info);
        emitted += 1;
    }
    // Phase 2: remote-only channels. The 812 topic is the text the peer
    // published; creation time is still unreplicated. Secret is honored via
    // the gossiped MODE aggregate; hidden/private materialize a world record
    // so cannot reach this phase.
    if (!truncated) {
        for (remote_only) |name| {
            if (self.remoteChannelSecret(name)) continue;
            const members = self.globalMemberCount(name, 0);
            if (members == 0) continue;
            const entity = ircx_prop_store.Entity{ .kind = .channel, .id = name };
            const subject = if (self.props.getProp(entity, "SUBJECT")) |ev| ev.value else |_| "";
            const language = if (self.props.getProp(entity, "LANGUAGE")) |ev| ev.value else |_| "";
            const published = self.remotePublishedTopic(name);
            const topic = if (published) |t| t.text else "";
            const set_at = if (published) |t| t.set_at else 0;
            const info = listx.ChannelInfo{
                .name = name,
                .members = @intCast(members),
                .topic = topic,
                .created_ms = 0,
                .topic_ms = if (set_at > 0 and topic.len != 0) @as(u64, @intCast(set_at)) *| 1000 else null,
                .subject = subject,
                .language = language,
                .registered = false,
            };
            if (!request.matches(info, now_ms)) continue;
            if (emitted >= listx_cap) {
                truncated = true;
                break;
            }
            try emitListxEntry(self, conn, ctx, info);
            emitted += 1;
        }
    }
    if (truncated) {
        var tbuf: [default_reply_bytes]u8 = undefined;
        if (listx.writeListxTrunc(&tbuf, ctx, @intCast(emitted))) |line| try appendToConn(conn, line) else |_| {}
    }
    var endbuf: [default_reply_bytes]u8 = undefined;
    if (listx.writeListxEnd(&endbuf, ctx)) |line| try appendToConn(conn, line) else |_| {}
}

pub fn formatWhoisAddressLine(buf: []u8, name: []const u8, confirmed: bool, ip: []const u8, geo: ?[]const u8) ?[]const u8 {
    const named = name.len != 0 and (ip.len == 0 or !std.mem.eql(u8, name, ip));
    if (!named) return geo;
    const note: []const u8 = if (confirmed) "" else " (not forward-confirmed)";
    const body: []const u8 = std.fmt.bufPrint(buf, "rDNS {s}{s}", .{ name, note }) catch return null;
    const extra = geo orelse return body;
    if (extra.len == 0) return body;
    const appended = std.fmt.bufPrint(buf[body.len..], " · {s}", .{extra}) catch return body;
    return buf[0 .. body.len + appended.len];
}

pub fn whoisModesLine(self: anytype, conn: *const ConnState, hide_oper_letters: bool, out: []u8) ?[]const u8 {
    _ = self;
    var raw_buf: [whois_profile.max_modes_len]u8 = undefined;
    var filtered_buf: [whois_profile.max_modes_len]u8 = undefined;
    const raw = conn.session.umodeString(&raw_buf);
    const filtered = filterWhoisModeText(raw, hide_oper_letters, &filtered_buf) orelse return null;
    return std.fmt.bufPrint(out, "is using modes {s}", .{filtered}) catch null;
}

pub fn whoisClassLine(self: anytype, conn: *const ConnState, show: bool, out: []u8) ?[]const u8 {
    if (!show) return null;
    const reg = if (self.config.class_registry) |*registry| registry else return null;
    const name = reg.classFor(matchCtx(conn)).name;
    if (name.len == 0) return null;
    return std.fmt.bufPrint(out, "is in connection class {s}", .{name}) catch null;
}

/// WHOIS [server] <nick> — full WHOIS sequence for a local user.
pub fn handleWhois(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"WHOIS"}, "Not enough parameters");
        return;
    }
    // WHOIS [<server>] <nick>: the target is the last parameter.
    const target_nick = parsed.paramSlice()[parsed.param_count - 1];
    var storage: [default_reply_bytes * 2]u8 = undefined;
    var lines_buf: [40]whois.WhoisLine = undefined;
    var sink = whois.WhoisLineSink{ .lines = &lines_buf, .storage = &storage };

    const target_wid = self.world.findNick(target_nick);
    const target_conn: ?*ConnState = if (target_wid) |w| self.connFor(clientIdFromWorld(w)) else null;
    if (target_wid == null or target_conn == null) {
        // Not a local client: try the mesh projection before giving up. A
        // remote member announced by an established S2S peer gets a minimal
        // WHOIS (311/312/313/318) built from converged mesh state.
        if (self.remoteWhoisFromGuest(target_nick)) |remote| {
            self.sendRemoteWhois(conn, &sink, remote) catch return;
            return;
        }
        if (self.findRemoteWhois(target_nick)) |remote| {
            self.sendRemoteWhois(conn, &sink, remote) catch return;
            return;
        }
        whois.writeNoSuchNick(&sink, self.serverName(), conn.session.displayName(), target_nick) catch return;
        // Always close the WHOIS with RPL_ENDOFWHOIS (318) so clients that
        // wait for the terminator don't hang on a failed lookup. Best-effort:
        // a malformed nick that 401 already reported is simply not closed.
        whois.writeEndOfWhois(&sink, self.serverName(), conn.session.displayName(), target_nick) catch {};
        for (sink.slice()) |line| try appendToConn(conn, line.bytes);
        return;
    }

    // Channels the target is in, with their highest status prefix.
    var chan_names: [32][]const u8 = undefined;
    const nchan = self.world.channelsOf(target_wid.?, &chan_names);
    var memberships: [32]whois.ChannelMembership = undefined;
    // Two bytes per channel: an optional `*` network-operator prefix plus the
    // stored highest channel prefix (e.g. "*@").
    var prefix_store: [32][2]u8 = undefined;
    const requester_wid = self.world.findNick(conn.session.displayName()) orelse world_model.ClientId.invalid;
    // Network operators (oper_override) render with the derived `*` prefix on
    // every channel in WHOIS too, mirroring NAMES — it is live oper status, not
    // a stored channel mode, so it shows even where they hold no member status.
    const target_is_oper = self.isOverrideOper(target_conn.?.session.displayName());
    var visible_nchan: usize = 0;
    for (chan_names[0..nchan]) |cn| {
        if (channelHiddenFromWhois(self, cn, requester_wid)) continue;
        const modes = self.world.memberModes(cn, target_wid.?) orelse world_model.MemberModes.empty();
        var plen: usize = 0;
        if (target_is_oper) {
            prefix_store[visible_nchan][plen] = '*';
            plen += 1;
        }
        const hp = modes.highestPrefix();
        if (hp != 0) {
            prefix_store[visible_nchan][plen] = hp;
            plen += 1;
        }
        memberships[visible_nchan] = .{ .prefix = prefix_store[visible_nchan][0..plen], .channel = cn };
        visible_nchan += 1;
    }

    const tconn = target_conn.?;

    // Oper/self only. 338 carries the reverse name and the literal address;
    // 320 adds only the rDNS label and GeoIP/ASN text (never a second copy
    // of the address). The name never feeds the public cloak. A missing cache entry
    // is queued; this reply does not wait on DNS. The stored real host is
    // the address captured at accept; if that store is empty the socket
    // peer is still the address this connection accepted.
    var special_buf: [640]u8 = undefined;
    var literal_buf: [64]u8 = undefined;
    var rdns_buf: [whois_profile.max_rdns_len]u8 = undefined;
    var rdns_name: []const u8 = "";
    var rdns_confirmed = true;
    const show_addr = conn.session.isOper() or conn == tconn;
    const stored_host: []const u8 = if (show_addr) tconn.session.realHost() else "";
    const ip_text: []const u8 = if (stored_host.len != 0) stored_host else if (show_addr) blk: {
        const paddr = tconn.peer_addr orelse break :blk "";
        break :blk addrText(paddr, &literal_buf) orelse "";
    } else "";

    // GeoIP/ASN summary, same gate as the address. Resolved from the
    // literal this reply will print, including the socket fallback.
    var geo_buf: [256]u8 = undefined;
    var geo_text: ?[]const u8 = null;
    if (show_addr) {
        if (parseGeoIp(ip_text)) |gip| {
            // City DB → city + region + country; the separate ASN DB → AS + org.
            const place = self.lookupGeoPlace(gip);
            const asn_info = self.lookupGeoAsn(gip);
            geo_text = buildGeoWhois(&geo_buf, place.city, place.region, place.country, asn_info.asn, asn_info.asorg);
        }
    }
    if (show_addr) {
        if (self.config.rdns) |res| {
            if (tconn.peer_addr) |paddr| {
                if (res.lookupObserved(paddr, &rdns_buf)) |seen| {
                    const token = profileToken(seen.name, whois_profile.max_rdns_len);
                    if (token.len != 0) {
                        rdns_name = token;
                        rdns_confirmed = seen.confirmed;
                    }
                } else {
                    res.request(paddr);
                }
            }
        }
    }
    const special: ?[]const u8 = if (show_addr)
        formatWhoisAddressLine(&special_buf, rdns_name, rdns_confirmed, ip_text, geo_text)
    else
        geo_text;

    var modes_line_buf: [96]u8 = undefined;
    var class_line_buf: [128]u8 = undefined;
    var ban_host_buf: [cloak.max_cloak_len]u8 = undefined;
    var ban_line_buf: [cloak.max_cloak_len + 16]u8 = undefined;
    const subject = whois.WhoisSubject{
        // Show the target's nick in the exact case they registered, not the
        // case the requester happened to type in the WHOIS command.
        .nick = tconn.session.displayName(),
        .user = tconn.session.username(),
        .host = hostOf(tconn),
        .realname = tconn.session.realname(),
        .account = tconn.session.account(),
        .away = tconn.session.awayMessage(),
        // RPL_WHOISIDLE (317): seconds since the target's last PRIVMSG, and the
        // wall-clock signon time. `connected_at_ms`/`last_message_ms` are on the
        // monotonic clock, so derive the unix signon from realtime minus the
        // connection's monotonic age.
        .idle_secs = @intCast(@max(@as(i64, 0), @divTrunc(self.nowMs() - tconn.last_message_ms, 1000))),
        .signon_ts = blk: {
            const age_ms = @max(@as(i64, 0), self.nowMs() - tconn.connected_at_ms);
            const signon_unix_ms = platform.realtimeMillis() - age_ms;
            break :blk @intCast(@max(@as(i64, 0), @divTrunc(signon_unix_ms, 1000)));
        },
        .geo = special,
        // RPL_WHOISSPECIAL (320) message-restriction hints, shown to every
        // requester so a sender learns their PM will be filtered before
        // trying: +R (regonly-pm) only accepts messages from registered
        // senders; +g (caller-ID) only from accept-listed senders. Both are
        // enforced on the PRIVMSG/NOTICE path; here we only reflect the mode.
        .regonly_msgs = tconn.session.umodes.contains(.regonly_pm),
        .callerid = tconn.session.umodes.contains(.callerid),
        .common_chan = tconn.session.umodes.contains(.common_chan),
        .tls_only_pm = tconn.session.umodes.contains(.tls_only_pm),
        .no_invite = tconn.session.umodes.contains(.no_invite),
        .modes_line = whoisModesLine(self, tconn, operHidden(tconn, conn), &modes_line_buf),
        .class_line = whoisClassLine(self, tconn, conn.session.isOper() or conn == tconn, &class_line_buf),
        .ban_cloak = if (show_addr) self.whoisBanCloakLine(ip_text, &ban_host_buf, &ban_line_buf) else null,
        .via_websocket = tconn.ws != null,
        .show_idle = !(tconn.session.umodes.contains(.hide_idle) and !conn.session.isOper() and conn != tconn),
        // RPL_WHOISSERVER (312) trailing: this node's configured description
        // (`[network] description`), mirroring the per-server description a
        // remote node gossips for its own users.
        .server_info = if (self.config.server_description.len > 0) self.config.server_description else null,
        // +H hide-oper: suppress operator status unless the requester is an
        // oper (or the user themselves).
        .is_oper = tconn.session.isOper() and !operHidden(tconn, conn),
        .is_admin = tconn.session.isAdmin() and !operHidden(tconn, conn),
        .oper_title = if (tconn.session.isOper() and !operHidden(tconn, conn) and tconn.session.operTitle().len > 0)
            tconn.session.operTitle()
        else
            null,
        .is_bot = tconn.session.isBot(),
        // RPL_WHOISCERTFP (276): surface the TLS client-cert fingerprint of a
        // mutual-TLS user (the same value SASL EXTERNAL matches to an account).
        .certfp = tconn.session.tls_certfp,
        // RPL_WHOISSECURE (671): the target is connected over TLS, with the
        // negotiated cipher suite name when the handshake recorded one
        // (local connections only; remote users carry no local TLS state).
        .is_secure = tconn.is_tls,
        .secure_cipher = tconn.session.tls_cipher,
        .ktls_tx = tconn.tls_tx_offloaded,
        .ktls_rx = tconn.tls_rx_offloaded,
        // RPL_WHOISACTUALLY (338): reverse name, then the literal address
        // when they differ. Oper or self only.
        .actual_host = if (!show_addr) null else if (rdns_name.len != 0) rdns_name else if (ip_text.len > 0) ip_text else null,
        .actual_ip = if (show_addr and rdns_name.len != 0 and ip_text.len != 0 and !std.mem.eql(u8, rdns_name, ip_text)) ip_text else null,
        // +p hide-chans: suppress the channel list unless the requester is the
        // user themselves or an oper.
        .channels = blk: {
            const hide = tconn.session.umodes.contains(.hide_chans) and
                !conn.session.isOper() and conn != tconn;
            break :blk memberships[0..if (hide) 0 else visible_nchan];
        },
    };
    whois.writeWhois(&sink, self.serverName(), conn.session.displayName(), subject) catch {
        // Never leave a WHOIS unterminated. The sink is sized for the worst
        // case today, but a builder error (an over-long field, a future
        // numeric, a raised channel cap) would otherwise drop the whole burst
        // INCLUDING the 318 — leaving the requester's client waiting on an end
        // marker that never arrives. Discard the partial reply and send a bare
        // RPL_ENDOFWHOIS so the pending WHOIS always completes.
        sink.reset();
        whois.writeEndOfWhois(&sink, self.serverName(), conn.session.displayName(), tconn.session.displayName()) catch return;
        for (sink.slice()) |line| try appendToConn(conn, line.bytes);
        return;
    };
    for (sink.slice()) |line| try appendToConn(conn, line.bytes);
    if (tconn.session.umodes.contains(.whois_notify) and conn != tconn and !conn.session.isOper()) {
        var notice_buf: [256]u8 = undefined;
        const notice = std.fmt.bufPrint(&notice_buf, ":{s} NOTICE {s} :{s} is doing a /whois on you\r\n", .{
            self.serverName(),
            tconn.session.displayName(),
            conn.session.displayName(),
        }) catch return;
        self.deliver(clientIdFromWorld(target_wid.?), notice) catch {};
        self.armSendIfNeeded(tconn) catch {};
    }
}
