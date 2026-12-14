// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Operator control commands (`RESV`, `JUPE`, `FORCEACTION`, `CLEAR`, `DEFER`,
//! `TEMPMODE`, `SEEN`, `CLONES`, `POLICY`, `FILTER`, `PRIVS`) extracted from
//! `server.zig`.

const std = @import("std");

const server_mod = @import("../server.zig");
const messaging_cmd = @import("messaging_cmd.zig");
const user_presence_cmd = @import("user_presence_cmd.zig");
const mode_lock_mod = server_mod.mode_lock_mod;
const client_model = @import("../client.zig");
const cron = @import("../../substrate/cron.zig");
const kick = @import("../../proto/kick.zig");
const moderation_simulator = @import("../moderation_simulator.zig");
const protocol_inventory = @import("../../proto/protocol_inventory.zig");
const schedule_snapshot = @import("../helix/schedule_snapshot.zig");
const svc_clonescan = @import("../svc_clonescan.zig");
const svc_forceaction = @import("../svc_forceaction.zig");
const svc_jupe = @import("../svc_jupe.zig");
const svc_lastseen = @import("../svc_lastseen.zig");
const svc_masskick = @import("../svc_masskick.zig");
const svc_operaudit = @import("../svc_operaudit.zig");
const svc_resv = @import("../svc_resv.zig");
const svc_tempmode = @import("../svc_tempmode.zig");
const world_model = @import("../world.zig");

const ConnState = server_mod.ConnState;
const PolicyUndo = server_mod.PolicyUndo;
const Reactor = server_mod.Reactor;
const activity = server_mod.activity;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const default_reply_bytes = server_mod.default_reply_bytes;
const emitReplyLine = server_mod.emitReplyLine;
const irc_line = server_mod.irc_line;
const list = server_mod.list;
const oper_mod = server_mod.oper_mod;
const platform = server_mod.platform;
const queueNumeric = server_mod.queueNumeric;
const server_name = server_mod.server_name;
const sessions_mod = server_mod.sessions_mod;
const worldIdFromClient = server_mod.worldIdFromClient;
const PreparedMediaChannelRetirementSet = server_mod.LinuxServer.PreparedMediaChannelRetirementSet;
const channelFlagFromLetter = server_mod.LinuxServer.channelFlagFromLetter;
const netPrefixString = server_mod.LinuxServer.netPrefixString;

/// RESV/UNRESV — reserve a channel-name glob network-wide (oper-only).
/// `RESV <pattern> <duration-ms> :reason | RESV DEL <pattern> | RESV LIST`
/// and `UNRESV <pattern>`. Reserved names are refused at JOIN for non-opers.
pub fn handleResv(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    // Operator gate is enforced declaratively by the registry (access=.oper).
    const nick = conn.session.displayName();
    const cmd = svc_resv.parseServerCommand(parsed.command, parsed.paramSlice(), self.nowMs()) catch |err| {
        const msg = switch (err) {
            error.MissingParameter => "Usage: RESV <#pattern> <duration-ms> :reason | RESV DEL <#pattern> | RESV LIST",
            error.UnknownCommand => "Unknown RESV command",
            error.InvalidDuration, error.DurationOverflow => "RESV: invalid duration",
            error.EmptyPattern, error.PatternTooLong, error.PatternIsNotChannel, error.InvalidPattern => "RESV: pattern must be a valid channel glob (e.g. #help*)",
            error.ReasonTooLong => "RESV: reason too long",
            error.SetterTooLong => "RESV: setter too long",
            error.TooManyReservations => "RESV list is full",
        };
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"RESV"}, msg);
        return;
    };

    switch (cmd) {
        .add => |req| {
            self.chan_resv.addParsed(req, nick, self.nowMs()) catch |err| {
                const msg = switch (err) {
                    error.TooManyReservations => "RESV list is full",
                    error.PatternTooLong, error.InvalidPattern, error.PatternIsNotChannel, error.EmptyPattern => "RESV: invalid pattern",
                    error.ReasonTooLong => "RESV: reason too long",
                    else => "RESV add failed",
                };
                var nb: [256]u8 = undefined;
                const nl = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :{s}\r\n", .{ protocol_inventory.currentServerName(), nick, msg }) catch return;
                try emitReplyLine(conn, nl);
                return;
            };
            var nb: [384]u8 = undefined;
            const nl = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :RESV added: {s}\r\n", .{ protocol_inventory.currentServerName(), nick, req.pattern }) catch return;
            try emitReplyLine(conn, nl);
        },
        .remove => |pattern| {
            const removed = self.chan_resv.remove(pattern);
            var nb: [320]u8 = undefined;
            const nl = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :{s}\r\n", .{ protocol_inventory.currentServerName(), nick, if (removed) "RESV removed" else "RESV pattern not found" }) catch return;
            try emitReplyLine(conn, nl);
        },
        .list => {
            var buf: [256]svc_resv.Reservation = undefined;
            for (self.chan_resv.list(&buf)) |e| {
                var line_buf: [768]u8 = undefined;
                const ln = std.fmt.bufPrint(&line_buf, ":{s} NOTICE {s} :RESV {s} :{s}\r\n", .{ protocol_inventory.currentServerName(), nick, e.pattern, e.reason }) catch continue;
                try emitReplyLine(conn, ln);
            }
            var eb: [128]u8 = undefined;
            const endl = std.fmt.bufPrint(&eb, ":{s} NOTICE {s} :End of RESV list\r\n", .{ protocol_inventory.currentServerName(), nick }) catch return;
            try emitReplyLine(conn, endl);
        },
        .sweep => {
            const n = self.chan_resv.sweep(self.nowMs());
            var nb: [256]u8 = undefined;
            const nl = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :RESV swept {d} expired\r\n", .{ protocol_inventory.currentServerName(), nick, n }) catch return;
            try emitReplyLine(conn, nl);
        },
    }
}

/// JUPE/UNJUPE — forbid a server-name glob from linking into the mesh
/// (oper-only). `JUPE <pattern> <duration-ms> :reason | JUPE DEL <pattern> |
/// JUPE LIST | JUPE SWEEP` and `UNJUPE <pattern>`. A juped name is refused
/// when a peer presenting it reaches the link-established transition; an
/// already-linked peer that becomes juped is dropped on its next drive.
pub fn handleJupe(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    // Operator gate is enforced declaratively by the registry (access=.oper).
    const nick = conn.session.displayName();
    const srv = protocol_inventory.currentServerName();
    const cmd = svc_jupe.parseServerCommand(parsed.command, parsed.paramSlice(), self.nowMs()) catch |err| {
        const msg = switch (err) {
            error.MissingParameter => "Usage: JUPE <server-glob> <duration-ms> :reason | JUPE DEL <glob> | JUPE LIST",
            error.UnknownCommand => "Unknown JUPE command",
            error.InvalidDuration, error.DurationOverflow => "JUPE: invalid duration",
            error.EmptyPattern, error.PatternTooLong, error.InvalidPattern => "JUPE: pattern must be a server-name glob (e.g. *.evil.net)",
            error.ReasonTooLong => "JUPE: reason too long",
            error.SetterTooLong => "JUPE: setter too long",
            error.TooManyEntries => "JUPE list is full",
        };
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"JUPE"}, msg);
        return;
    };

    switch (cmd) {
        .add => |req| {
            self.server_jupe.addParsed(req, nick, self.nowMs()) catch |err| {
                const msg = switch (err) {
                    error.TooManyEntries => "JUPE list is full",
                    error.PatternTooLong, error.InvalidPattern, error.EmptyPattern => "JUPE: invalid pattern",
                    error.ReasonTooLong => "JUPE: reason too long",
                    else => "JUPE add failed",
                };
                var nb: [256]u8 = undefined;
                const nl = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :{s}\r\n", .{ srv, nick, msg }) catch return;
                try emitReplyLine(conn, nl);
                return;
            };
            // Already-linked peers matching the new jupe are dropped on their
            // next drive (each on its own reactor thread — see refuseJupedPeer),
            // so a JUPE takes effect within a keepalive without a cross-reactor
            // mutation here.
            var nb: [384]u8 = undefined;
            const nl = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :JUPE added: {s} (takes effect on next peer activity)\r\n", .{ srv, nick, req.pattern }) catch return;
            try emitReplyLine(conn, nl);
            const proof_id = self.recordOperAudit(nick, .jupe, req.pattern, req.reason);
            var event_buf: [default_reply_bytes]u8 = undefined;
            const event_msg = if (proof_id) |pid|
                std.fmt.bufPrint(&event_buf, "JUPE ADD {s} proof={s}", .{ req.pattern, pid[0..] }) catch "JUPE ADD"
            else
                std.fmt.bufPrint(&event_buf, "JUPE ADD {s}", .{req.pattern}) catch "JUPE ADD";
            try self.publishOperEvent(.oper_action, .notice, event_msg);
        },
        .remove => |pattern| {
            const removed = self.server_jupe.remove(pattern);
            var nb: [320]u8 = undefined;
            const nl = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :{s}\r\n", .{ srv, nick, if (removed) "JUPE removed" else "JUPE pattern not found" }) catch return;
            try emitReplyLine(conn, nl);
        },
        .list => {
            var buf: [256]svc_jupe.Entry = undefined;
            for (self.server_jupe.list(&buf)) |e| {
                var line_buf: [896]u8 = undefined;
                const ln = std.fmt.bufPrint(&line_buf, ":{s} NOTICE {s} :JUPE {s} (by {s}) :{s}\r\n", .{ srv, nick, e.pattern, e.setter, e.reason }) catch continue;
                try emitReplyLine(conn, ln);
            }
            var eb: [128]u8 = undefined;
            const endl = std.fmt.bufPrint(&eb, ":{s} NOTICE {s} :End of JUPE list\r\n", .{ srv, nick }) catch return;
            try emitReplyLine(conn, endl);
        },
        .sweep => {
            const n = self.server_jupe.sweep(self.nowMs());
            var nb: [256]u8 = undefined;
            const nl = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :JUPE swept {d} expired\r\n", .{ srv, nick, n }) catch return;
            try emitReplyLine(conn, nl);
        },
    }
}

/// Whether `server_name` is currently juped (forbidden from linking). Empty
/// names never match. Shared by both S2S drive paths.
fn serverNameJuped(self: anytype, peer_name: []const u8) ?svc_jupe.Entry {
    if (peer_name.len == 0) return null;
    return self.server_jupe.isJuped(peer_name, self.nowMs());
}

/// Drop a peer link whose remote server name is juped. Logs the refusal and
/// marks the connection closing (mirroring the collision-loser path). Returns
/// true when the link was refused so the caller stops driving it. `s2s_dedup`
/// is set so the close does not emit a spurious netsplit.
pub fn refuseJupedPeer(self: anytype, conn: *ConnState, remote_name: []const u8) bool {
    if (serverNameJuped(self, remote_name) == null) return false;
    conn.s2s_dedup = true;
    conn.closing = true;
    self.logMeshEvent(.peer_down, remote_name, "link refused: server is juped");
    self.publishOperEvent(.server_link, .warn, "JUPE refused server link") catch {};
    return true;
}

/// FORCEOP / FORCEDEOP / FORCEJOIN / FORCEPART / FORCETOPIC — operator force
/// actions over channels and members. Each maps to a real server effect
/// (MODE/JOIN/KICK/TOPIC) applied on behalf of the target; no pseudo-client.
pub fn handleForceAction(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    _ = id;
    // Operator gate is enforced declaratively by the registry (access=.oper).
    // The pure parser expects the verb as argv[0], then the parameters.
    var argv: [8][]const u8 = undefined;
    var n: usize = 0;
    argv[n] = parsed.command;
    n += 1;
    for (parsed.paramSlice()) |p| {
        if (n == argv.len) break;
        argv[n] = p;
        n += 1;
    }
    const action = svc_forceaction.parseRequest(argv[0..n]) catch |err| {
        const msg = switch (err) {
            error.NeedMoreParams => "Not enough parameters",
            error.TooManyParams => "Too many parameters",
            error.InvalidChannel => "Invalid channel name",
            error.InvalidNick => "Invalid nickname",
            error.TopicTooLong => "Topic too long",
            error.ReasonTooLong => "Reason too long",
            error.UnknownAction => "Unknown force action",
        };
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{parsed.command}, msg);
        return;
    };
    switch (action) {
        .forcejoin => |t| try forceJoin(self, conn, t.channel, t.nick),
        .forcepart => |t| try forcePart(self, conn, t.channel, t.nick, t.reason),
        .forceop => |t| try forceMemberOp(self, conn, t.channel, t.nick, true),
        .forcedeop => |t| try forceMemberOp(self, conn, t.channel, t.nick, false),
        .forcetopic => |t| try forceTopic(self, conn, t.channel, t.topic),
    }
}

pub const ResolvedTargetConn = struct { id: client_model.ClientId, conn: *ConnState };

/// Resolve a target nick to its live (client-id, conn). Emits ERR_NOSUCHNICK
/// on `conn` and returns null when the nick is not online.
pub fn resolveTargetConn(self: anytype, conn: *ConnState, nick: []const u8) ?ResolvedTargetConn {
    const twid = self.world.findNick(nick) orelse {
        queueNumeric(conn, .ERR_NOSUCHNICK, &.{nick}, "No such nick") catch {};
        return null;
    };
    const tid = clientIdFromWorld(twid);
    const tconn = self.connFor(tid) orelse {
        queueNumeric(conn, .ERR_NOSUCHNICK, &.{nick}, "No such nick") catch {};
        return null;
    };
    return .{ .id = tid, .conn = tconn };
}

fn forceJoin(self: anytype, conn: *ConnState, channel: []const u8, nick: []const u8) !void {
    const t = resolveTargetConn(self, conn, nick) orelse return;
    try self.joinOne(t.id, t.conn, channel, null, 0);
    auditForceAction(self, conn, .forcejoin, "FORCEJOIN", channel, nick);
    try self.noticeTo(conn, "Force action applied");
}

fn forcePart(self: anytype, conn: *ConnState, channel: []const u8, nick: []const u8, reason: []const u8) !void {
    if (!self.world.channelExists(channel)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    const t = resolveTargetConn(self, conn, nick) orelse return;
    const part_reason = if (reason.len > 0) reason else "Removed by operator";
    try self.partOne(t.id, t.conn, channel, part_reason);
    auditForceAction(self, conn, .forcepart, "FORCEPART", channel, nick);
    try self.noticeTo(conn, "Force action applied");
}

fn forceMemberOp(self: anytype, conn: *ConnState, channel: []const u8, nick: []const u8, adding: bool) !void {
    if (!self.world.channelExists(channel)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    const twid = self.world.findNick(nick) orelse {
        try queueNumeric(conn, .ERR_NOSUCHNICK, &.{nick}, "No such nick");
        return;
    };
    const current = self.world.memberModes(channel, twid) orelse {
        try queueNumeric(conn, .ERR_USERNOTINCHANNEL, &.{ nick, channel }, "They aren't on that channel");
        return;
    };
    var desired = current;
    if (adding) desired.add(.op) else desired.remove(.op);
    if (desired.bits == current.bits) {
        auditForceAction(self, conn, if (adding) .forceop else .forcedeop, if (adding) "FORCEOP" else "FORCEDEOP", channel, nick);
        try self.noticeTo(conn, "Force action applied (no change)");
        return;
    }
    const target_id = clientIdFromWorld(twid);
    const target_conn = self.connFor(target_id);
    const local_projection = if (target_conn) |local_target|
        self.armLocalChannelProjectionForClient(target_id, local_target, channel, true, desired.bits) catch {
            try self.failReply(conn, if (adding) "FORCEOP" else "FORCEDEOP", "TEMPORARILY_UNAVAILABLE", "Session channel state is busy; retry force action");
            return;
        }
    else
        null;
    const changed = self.world.setMemberMode(channel, twid, .op, adding) catch unreachable;
    std.debug.assert(changed);
    if (target_conn) |local_target| {
        self.completeLocalMemberModeMutation(target_id, local_target, channel, nick, desired, local_projection, conn.session.displayName());
    } else {
        self.announceMembership(channel, nick, @truncate(desired.bits), true, .{}, conn.session.displayName());
    }
    var buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} MODE {s} {s}o {s}\r\n", .{ self.serverName(), channel, if (adding) "+" else "-", nick }) catch return;
    try self.broadcastChannel(channel, line, null);
    auditForceAction(self, conn, if (adding) .forceop else .forcedeop, if (adding) "FORCEOP" else "FORCEDEOP", channel, nick);
}

fn forceTopic(self: anytype, conn: *ConnState, channel: []const u8, topic: []const u8) !void {
    if (!self.world.channelExists(channel)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    try self.world.setTopic(channel, topic, self.serverName(), @divFloor(platform.realtimeMillis(), 1000));
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} TOPIC {s} :{s}\r\n", .{ self.serverName(), channel, topic }) catch return;
    try self.broadcastChannel(channel, line, null);
    auditForceAction(self, conn, .forcetopic, "FORCETOPIC", channel, topic);
}

fn auditForceAction(self: anytype, conn: *ConnState, action: svc_operaudit.Action, command: []const u8, channel: []const u8, detail: []const u8) void {
    var target_buf: [320]u8 = undefined;
    const target = std.fmt.bufPrint(&target_buf, "{s} {s}", .{ channel, detail }) catch channel;
    const proof_id = self.recordOperAudit(conn.session.displayName(), action, target, command);
    var event_buf: [default_reply_bytes]u8 = undefined;
    const event_note = if (proof_id) |pid|
        std.fmt.bufPrint(&event_buf, "{s} {s} {s} proof={s}", .{ command, channel, detail, pid[0..] }) catch return
    else
        std.fmt.bufPrint(&event_buf, "{s} {s} {s}", .{ command, channel, detail }) catch return;
    self.publishOperEvent(.oper_action, .notice, event_note) catch {};
}

/// Map a member's channel-status modes to the mass-kick rank ladder.
fn masskickRank(mm: world_model.MemberModes) svc_masskick.Rank {
    if (mm.contains(.founder)) return .founder;
    if (mm.contains(.owner)) return .owner;
    if (mm.contains(.op)) return .op;
    if (mm.contains(.voice)) return .voice;
    return .member;
}

/// CLEAR <#channel> USERS [KEEP <rank>] [ALLOW <acct[,acct]>] [:reason] —
/// mass-kick every member below the keep rank (default: keep founders) that
/// is not on the account allowlist. Requires channel founder or server oper.
pub fn handleClear(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    // Reassemble the command line for the pure parser ("CLEAR <args...>").
    var lb: [1024]u8 = undefined;
    var used: usize = 0;
    const verb = "CLEAR";
    @memcpy(lb[0..verb.len], verb);
    used = verb.len;
    for (parsed.paramSlice(), 0..) |tok, index| {
        const trailing = parsed.has_trailing and index + 1 == parsed.param_count;
        const prefix_bytes: usize = if (trailing) 2 else 1;
        // Never parse a truncated prefix as a different accepted CLEAR.
        if (prefix_bytes > lb.len - used or tok.len > lb.len - used - prefix_bytes) {
            try self.failReply(conn, "CLEAR", "INVALID_PARAMS", "CLEAR parameters exceed the reconstruction limit");
            return;
        }
        lb[used] = ' ';
        used += 1;
        if (trailing) {
            lb[used] = ':';
            used += 1;
        }
        @memcpy(lb[used..][0..tok.len], tok);
        used += tok.len;
    }
    var allow_buf: [16][]const u8 = undefined;
    const req = svc_masskick.parseClearUsers(lb[0..used], &allow_buf) catch |err| {
        const reply = svc_masskick.numericForError(err, "*");
        try self.noticeTo(conn, reply.text);
        return;
    };
    if (self.channelConcealedOrMissing(id, req.channel, conn.session.isOper())) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{req.channel}, "No such channel");
        return;
    }
    const actor_mm = self.world.memberModes(req.channel, worldIdFromClient(id)) orelse blk: {
        if (conn.session.isOper()) break :blk world_model.MemberModes.empty();
        try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{req.channel}, "You're not on that channel");
        return;
    };
    const actor = svc_masskick.Actor{
        .nick = conn.session.displayName(),
        .rank = masskickRank(actor_mm),
        .is_oper = conn.session.isOper(),
    };
    if (!svc_masskick.canExecuteClearUsers(actor)) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{req.channel}, "CLEAR requires channel founder or operator");
        return;
    }

    // Snapshot the membership (nick/account/rank). Borrowed slices stay valid
    // for the duration of this call.
    var members: [256]svc_masskick.Member = undefined;
    var member_ids: [256]client_model.ClientId = undefined;
    var mn: usize = 0;
    var it = self.world.memberIterator(req.channel) orelse {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{req.channel}, "No such channel");
        return;
    };
    while (it.next()) |member| {
        if (mn == members.len) break;
        const mid = clientIdFromWorld(member.*);
        const mconn = self.connFor(mid) orelse continue;
        // +Y override-protected opers cannot be mass-kicked by non-opers.
        if (!conn.session.isOper() and self.isOverrideOper(mconn.session.displayName())) continue;
        const mm = self.world.memberModes(req.channel, member.*) orelse world_model.MemberModes.empty();
        members[mn] = .{
            .nick = mconn.session.displayName(),
            .account = mconn.session.account(),
            .rank = masskickRank(mm),
        };
        member_ids[mn] = mid;
        mn += 1;
    }

    var plan_buf: [256]svc_masskick.KickPlanEntry = undefined;
    const plan = svc_masskick.buildKickPlan(actor, req, members[0..mn], &plan_buf) catch |err| {
        const reply = svc_masskick.numericForError(err, req.channel);
        try self.noticeTo(conn, reply.text);
        return;
    };

    const Victim = struct {
        entry: svc_masskick.KickPlanEntry,
        id: client_model.ClientId,
        conn: *ConnState,
        projection: ?sessions_mod.LocalChannelProjectionWork = null,
    };
    var victims: [256]Victim = undefined;
    var victim_len: usize = 0;
    for (plan) |entry| {
        if (entry.member_index >= mn) continue;
        // CLEAR is nick-addressed. If any concrete World row rendering this
        // nick was protected by the planner (for example its highest rank is
        // not kickable), preserve every row rather than privately stripping
        // only a lower-ranked token and leaving a misleading partial user.
        var rendered_identity_protected = false;
        for (members[0..mn], 0..) |sibling, sibling_index| {
            if (!std.ascii.eqlIgnoreCase(sibling.nick, entry.nick)) continue;
            var sibling_planned = false;
            for (plan) |planned| {
                if (planned.member_index == sibling_index) {
                    sibling_planned = true;
                    break;
                }
            }
            if (!sibling_planned) {
                rendered_identity_protected = true;
                break;
            }
        }
        if (rendered_identity_protected) continue;
        const target_id = member_ids[entry.member_index];
        const target_conn = self.connFor(target_id) orelse continue;
        var duplicate_group = false;
        for (victims[0..victim_len]) |victim| {
            if (self.clientsShareExactToken(victim.id, victim.conn, target_id, target_conn)) {
                duplicate_group = true;
                break;
            }
        }
        if (duplicate_group) continue;
        victims[victim_len] = .{ .entry = entry, .id = target_id, .conn = target_conn };
        victim_len += 1;
    }
    var first_arm_error = false;
    var kicked: usize = 0;
    var logical_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer logical_ids.deinit(self.allocator);
    for (victims[0..victim_len]) |*victim| {
        logical_ids.clearRetainingCapacity();
        self.collectAttachedExactTokenClients(victim.id, victim.conn, &logical_ids) catch {
            first_arm_error = true;
            continue;
        };
        var media_retirement = PreparedMediaChannelRetirementSet.prepare(self, logical_ids.items, req.channel) catch {
            first_arm_error = true;
            continue;
        };
        defer media_retirement.deinit();
        victim.projection = self.armLocalChannelProjectionForClient(
            victim.id,
            victim.conn,
            req.channel,
            false,
            0,
        ) catch {
            first_arm_error = true;
            continue;
        };
        media_retirement.commit();
        for (logical_ids.items) |physical_id| {
            const physical = self.connFor(physical_id) orelse continue;
            _ = self.retireMediaPhysicalChannel(physical_id, physical, req.channel, physical.session.displayName()) catch {
                for (logical_ids.items) |blocked_id| self.fenceMediaAndPoison(blocked_id);
                break;
            };
        }
        const nick_survives = self.renderedNickSurvivesTokenRemoval(
            victim.id,
            victim.conn,
            req.channel,
            victim.entry.nick,
        );
        var line_buf: [default_reply_bytes]u8 = undefined;
        if (svc_masskick.formatKickLine(protocol_inventory.currentServerName(), victim.entry, &line_buf)) |line| {
            if (nick_survives) {
                for (logical_ids.items) |logical_id| {
                    if (!self.world.isMember(req.channel, worldIdFromClient(logical_id))) continue;
                    self.deliverTimed(logical_id, "", line) catch {};
                }
            } else {
                self.broadcastChannel(req.channel, line, null) catch {};
            }
        } else |_| {}
        self.completeLocalChannelRemoval(
            victim.id,
            victim.conn,
            req.channel,
            victim.entry.nick,
            logical_ids.items,
            victim.projection,
            !nick_survives,
        );
        kicked += 1;
    }
    if (first_arm_error)
        try self.failReply(conn, "CLEAR", "PARTIAL", "CLEAR removed staged sessions; retry to finish busy sessions");
    var nb: [128]u8 = undefined;
    const note = std.fmt.bufPrint(&nb, "CLEAR {s}: removed {d} user(s)", .{ req.channel, kicked }) catch return;
    try self.noticeTo(conn, note);
}

/// DEFER AT <unix-ms> <#channel> :<text>
/// DEFER CRON <min> <hour> <dom> <mon> <dow> <#channel> :<text>
/// DEFER AT <unix-ms> OPER <#channel> <flag>
/// DEFER CRON <min> <hour> <dom> <mon> <dow> OPER <#channel> <flag>
///
/// A registered user defers one channel message. An oper defers one boolean
/// channel mode. Reactor 0 fires each job once. The body is stored through
/// the offline memo path and, when fired, through history.
pub fn handleDefer(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.registered()) {
        try queueNumeric(conn, .ERR_NOTREGISTERED, &.{}, "You have not registered");
        return;
    }
    const p = parsed.paramSlice();
    if (p.len < 4) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"DEFER"}, "Usage: DEFER AT <unix-ms> <#channel> :<text> | DEFER CRON <min> <hour> <dom> <mon> <dow> <#channel> :<text> | DEFER <when> OPER <#channel> <flag>");
        return;
    }
    const cron_form = std.ascii.eqlIgnoreCase(p[0], "CRON");
    const at_form = std.ascii.eqlIgnoreCase(p[0], "AT");
    if (!cron_form and !at_form) {
        try self.noticeTo(conn, "DEFER: invalid schedule");
        return;
    }

    var due_ms: i64 = 0;
    var cron_buf: [schedule_snapshot.max_cron]u8 = undefined;
    var cron_len: usize = 0;
    const rest: []const []const u8 = if (at_form) blk: {
        due_ms = std.fmt.parseInt(i64, p[1], 10) catch {
            try self.noticeTo(conn, "DEFER: invalid schedule");
            return;
        };
        if (due_ms < 0) {
            try self.noticeTo(conn, "DEFER: invalid schedule");
            return;
        }
        break :blk p[2..];
    } else blk: {
        if (p.len < 8) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"DEFER"}, "Usage: DEFER CRON <min> <hour> <dom> <mon> <dow> <#channel> :<text>");
            return;
        }
        var n: usize = 0;
        for (p[1..6], 0..) |field, i| {
            if (field.len == 0) {
                try self.noticeTo(conn, "DEFER: invalid schedule");
                return;
            }
            if (i != 0) {
                if (n >= cron_buf.len) {
                    try self.noticeTo(conn, "DEFER: invalid schedule");
                    return;
                }
                cron_buf[n] = ' ';
                n += 1;
            }
            if (n + field.len > cron_buf.len) {
                try self.noticeTo(conn, "DEFER: invalid schedule");
                return;
            }
            @memcpy(cron_buf[n..][0..field.len], field);
            n += field.len;
        }
        const parsed_cron = cron.parse(cron_buf[0..n]) catch {
            try self.noticeTo(conn, "DEFER: invalid schedule");
            return;
        };
        const wall = self.meshWallMs();
        const unix_secs: i64 = if (wall / 1000 > @as(u64, std.math.maxInt(i64))) std.math.maxInt(i64) else @intCast(wall / 1000);
        const next = cron.nextAfter(parsed_cron, unix_secs) orelse {
            try self.noticeTo(conn, "DEFER: invalid schedule");
            return;
        };
        due_ms = std.math.mul(i64, next, 1000) catch {
            try self.noticeTo(conn, "DEFER: invalid schedule");
            return;
        };
        cron_len = n;
        break :blk p[6..];
    };

    const oper_form = rest.len >= 1 and std.ascii.eqlIgnoreCase(rest[0], "OPER");
    var target: []const u8 = undefined;
    var body: []const u8 = undefined;
    var mode: u8 = 0;
    var kind: u8 = schedule_snapshot.kind_channel;
    var mode_body: [2]u8 = undefined;
    if (oper_form) {
        if (!conn.session.isOper()) {
            try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied");
            return;
        }
        if (rest.len < 3 or rest[2].len != 1) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"DEFER"}, "Usage: DEFER AT <unix-ms> OPER <#channel> <flag>");
            return;
        }
        target = rest[1];
        mode = rest[2][0];
        if (channelFlagFromLetter(mode) == null) {
            try queueNumeric(conn, .ERR_UNKNOWNMODE, &.{target}, "DEFER supports boolean channel flags only");
            return;
        }
        kind = schedule_snapshot.kind_oper;
        mode_body[0] = '+';
        mode_body[1] = mode;
        body = &mode_body;
    } else {
        if (rest.len < 2 or rest[1].len == 0) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"DEFER"}, "Usage: DEFER AT <unix-ms> <#channel> :<text>");
            return;
        }
        target = rest[0];
        body = rest[1];
        if (body.len > 400) {
            try self.noticeTo(conn, "DEFER: message is too long");
            return;
        }
        for (body) |ch| {
            if (ch == '\r' or ch == '\n' or ch == 0) {
                try self.noticeTo(conn, "DEFER: invalid schedule");
                return;
            }
        }
    }
    if (!world_model.isChannelName(target) or self.channelConcealedOrMissing(id, target, kind == schedule_snapshot.kind_oper)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
        return;
    }
    if (kind == schedule_snapshot.kind_channel) {
        if (!self.world.isMember(target, worldIdFromClient(id))) {
            try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{target}, "You're not on that channel");
            return;
        }
        if (messaging_cmd.senderSilenced(self, conn)) return;
        if (self.botChannelSpeakDenied(conn, target)) {
            try queueNumeric(conn, .ERR_CANNOTSENDTOCHAN, &.{target}, "Cannot send to channel (bot grant)");
            return;
        }
        if (self.channelEncryptionPolicy(target) == .required) {
            try self.messageFailReply(conn, "DEFER", "E2EE_REQUIRED", target, "Channel requires encrypted messages");
            return;
        }
        if (!conn.session.isOper()) {
            const hold_limit = user_presence_cmd.channelHoldLimit(self, target);
            if (hold_limit != 0 and self.first_holds.seen(target, conn.session.displayName()) < hold_limit) {
                try self.noticeTo(conn, "DEFER: channel requires first-message HOLD review before scheduling");
                return;
            }
        }
        if (!try messaging_cmd.messageContentGates(self, id, conn, "DEFER", target, body, false)) return;
        if (try self.channelSpeechGate(id, conn, target, target, body, false, 0, false) != .allow) return;
    }
    const sender = conn.session.displayName();
    if (sender.len == 0 or sender.len > schedule_snapshot.max_sender or target.len > schedule_snapshot.max_target) {
        try self.noticeTo(conn, "DEFER: invalid schedule");
        return;
    }
    if (self.schedules.find(kind, target) != null) {
        try self.noticeTo(conn, "DEFER: already scheduled");
        return;
    }

    const job_id = self.schedules.takeId() catch {
        try self.noticeTo(conn, "DEFER: could not schedule (limit)");
        return;
    };
    var key_buf: [schedule_snapshot.max_key]u8 = undefined;
    const key = schedule_snapshot.keyFromId(job_id, &key_buf);
    _ = self.storeOfflineMemo(key, sender, body, self.nowMs()) catch {
        try self.noticeTo(conn, "DEFER: could not store the message");
        return;
    };
    self.schedules.insert(.{
        .id = job_id,
        .kind = kind,
        .when_kind = if (cron_form) schedule_snapshot.when_cron else schedule_snapshot.when_timestamp,
        .mode = mode,
        .due_ms = due_ms,
        .target = target,
        .sender = sender,
        .key = key,
        .cron = cron_buf[0..cron_len],
    }) catch {
        _ = self.memo.clear(key);
        try self.noticeTo(conn, "DEFER: could not schedule (limit)");
        return;
    };
    try self.noticeTo(conn, "DEFER: scheduled");
}

/// TEMPMODE ADD <#chan> <flag> [param] <duration> | CANCEL <#chan> <flag>
/// [param] | SWEEP — schedule an auto-reverting channel flag mode. ADD sets
/// the flag now and queues the `-flag` revert; the timer sweep applies it.
/// Requires channel operator or server oper. Flag (boolean) modes only.
pub fn handleTempmode(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const cmd = svc_tempmode.parseParams(parsed.paramSlice(), self.nowMs()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"TEMPMODE"}, "Usage: TEMPMODE ADD <#chan> <flag> [param] <duration> | CANCEL <#chan> <flag> [param] | SWEEP");
        return;
    };
    switch (cmd) {
        .add => |a| {
            if (self.channelConcealedOrMissing(id, a.channel, conn.session.isOper())) {
                try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{a.channel}, "No such channel");
                return;
            }
            if (!self.canModerateChannel(id, conn, a.channel)) {
                try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{a.channel}, "You're not channel operator");
                return;
            }
            const mode = channelFlagFromLetter(a.mode_letter) orelse {
                try queueNumeric(conn, .ERR_UNKNOWNMODE, &.{a.channel}, "TEMPMODE supports boolean channel flags only");
                return;
            };
            const setter_modes = self.world.memberModes(a.channel, worldIdFromClient(id)) orelse world_model.MemberModes.empty();
            if (!conn.session.isOper() and !setter_modes.contains(.founder)) {
                if (self.mlocks.get(a.channel)) |spec_str| {
                    if (mode_lock_mod.LockSpec.parse(spec_str)) |spec| {
                        if (mode_lock_mod.evaluate(spec, a.mode_letter, true) == .forbid) {
                            var nb: [default_reply_bytes]u8 = undefined;
                            const note = std.fmt.bufPrint(&nb, "Mode +{c} is locked by services (MLOCK {s})", .{ a.mode_letter, spec_str }) catch return;
                            try self.noticeTo(conn, note);
                            return;
                        }
                    } else |_| {}
                }
            }
            _ = self.temp_modes.addParsed(a) catch {
                try self.noticeTo(conn, "TEMPMODE: could not schedule (limit or invalid window)");
                return;
            };
            _ = self.world.setChannelFlag(a.channel, mode, true) catch {};
            var buf: [128]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, ":{s} MODE {s} +{c}\r\n", .{ self.serverName(), a.channel, a.mode_letter }) catch return;
            try self.broadcastChannel(a.channel, line, null);
        },
        .cancel => |c| {
            if (!self.canModerateChannel(id, conn, c.channel)) {
                try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{c.channel}, "You're not channel operator");
                return;
            }
            const removed = self.temp_modes.cancelAll(c.channel, c.mode_letter, c.param);
            var nb: [160]u8 = undefined;
            const note = std.fmt.bufPrint(&nb, "TEMPMODE: cancelled {d} scheduled revert(s)", .{removed}) catch return;
            try self.noticeTo(conn, note);
        },
        .sweep => {
            if (!conn.session.isOper()) {
                try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "TEMPMODE SWEEP is operator-only");
                return;
            }
            self.sweepTempModes();
            try self.noticeTo(conn, "TEMPMODE: swept due reverts");
        },
    }
}

/// Record a login/logout event in an account's SEEN history (no-op for an
/// empty account). Keys are owned; the value is allocation-free inline state.
pub fn recordSeen(self: anytype, account: []const u8, mask: []const u8, event: svc_lastseen.EventKind) void {
    if (account.len == 0) return;
    const gop = self.seen.getOrPut(self.allocator, account) catch return;
    if (!gop.found_existing) {
        const key = self.allocator.dupe(u8, account) catch {
            _ = self.seen.remove(account);
            return;
        };
        gop.key_ptr.* = key;
        gop.value_ptr.* = svc_lastseen.SeenHistory.init();
    }
    gop.value_ptr.record(platform.realtimeMillis(), mask, event);
}

/// SEEN <account> — report an account's last-seen / last-login time and its
/// recent login/logout history. Available to any registered user.
pub fn handleSeen(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const p = parsed.paramSlice();
    if (p.len < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"SEEN"}, "Usage: SEEN <account>");
        return;
    }
    const account = p[0];
    const hist = self.seen.getPtr(account) orelse {
        var nb: [192]u8 = undefined;
        const note = std.fmt.bufPrint(&nb, "SEEN {s}: no record", .{account}) catch return;
        try self.noticeTo(conn, note);
        return;
    };
    var sb: [256]u8 = undefined;
    const summary = std.fmt.bufPrint(&sb, "SEEN {s}: last_seen={d} last_login={d}", .{
        account,
        hist.lastSeen() orelse 0,
        hist.lastLogin() orelse 0,
    }) catch return;
    try self.noticeTo(conn, summary);
    var recs: [svc_lastseen.ring_capacity]svc_lastseen.Record = undefined;
    const n = hist.recent(svc_lastseen.default_render_count, &recs);
    for (recs[0..n]) |*r| {
        var lb: [256]u8 = undefined;
        const line = std.fmt.bufPrint(&lb, "  {s} {d} {s}", .{ r.event.label(), r.timestamp, r.hostmask() }) catch continue;
        try self.noticeTo(conn, line);
    }
}

/// CLONES — oper report of connection clusters sharing an exact IP or a
/// /24/64 network prefix (>= 2 members). Read-only snapshot aggregation.
pub fn handleClones(self: anytype, conn: *ConnState) !void {
    // Operator gate is enforced declaratively by the registry (access=.oper).
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // Anti-clone policy summary: the global concurrent caps, the connection
    // rate throttle, and a pointer to the per-class caps (STATS Y).
    {
        var sb: [320]u8 = undefined;
        const clones_ip = if (self.config.max_clones_per_ip == 0) "off" else "on";
        const clones_net = if (self.config.max_clones_per_net == 0) "off" else "on";
        const hdr = std.fmt.bufPrint(&sb, "CLONES policy: max_per_ip={d} ({s}) max_per_net={d} ({s}); per-class clone caps via STATS Y", .{
            self.config.max_clones_per_ip, clones_ip, self.config.max_clones_per_net, clones_net,
        }) catch "CLONES policy";
        try self.noticeTo(conn, hdr);
        if (self.config.max_clones_per_ip_net != 0) {
            var nb: [200]u8 = undefined;
            const nl = std.fmt.bufPrint(&nb, "CLONES network-wide: max_per_ip_net={d} (mesh-aggregated, salted IP hash; accounts +2, limit_exempt opers bypass); {d} hash(es) tracked", .{
                self.config.max_clones_per_ip_net, self.mesh_clones.local.count() + self.mesh_clones.remote_total.count(),
            }) catch "CLONES network-wide";
            try self.noticeTo(conn, nl);
        }
        if (self.conn_throttle) |*t| {
            var tb: [200]u8 = undefined;
            const tl = std.fmt.bufPrint(&tb, "CLONES throttle: {d} connect(s)/{d}ms per IP (loopback + trusted-proxy exempt); {d} IP(s) tracked", .{
                self.config.throttle_connects, self.config.throttle_window_ms, t.trackedIps(),
            }) catch "CLONES throttle";
            try self.noticeTo(conn, tl);
        } else {
            try self.noticeTo(conn, "CLONES throttle: disabled (set [limits] throttle_connects)");
        }
    }

    var conns: std.ArrayListUnmanaged(svc_clonescan.Connection) = .empty;
    outer: for (self.reactors) |*reactor| {
        var it = reactor.clients.iterator();
        while (it.next()) |entry| {
            const c = entry.value;
            if (!c.session.registered()) continue;
            if (c.s2s != null or c.s2s_secured != null) continue;
            const ip = c.session.realHost();
            if (ip.len == 0) continue;
            const prefix = netPrefixString(a, ip) catch continue;
            conns.append(a, .{
                .account = c.session.account(),
                .ip = ip,
                .prefix = prefix,
                .nick = c.session.displayName(),
            }) catch break :outer;
        }
    }

    var report = svc_clonescan.scan(self.allocator, conns.items, .{}) catch {
        try self.noticeTo(conn, "CLONES: scan failed");
        return;
    };
    defer report.deinit();

    if (report.clusterCount() == 0) {
        try self.noticeTo(conn, "CLONES: no clone clusters found");
        return;
    }
    for (report.clusters) |cluster| {
        const kind_str = switch (cluster.kind) {
            .exact_ip => "ip",
            .net_prefix => "net",
        };
        var hb: [256]u8 = undefined;
        const header = std.fmt.bufPrint(&hb, "CLONES {s} {s} ({d} clients)", .{ kind_str, cluster.key, cluster.members.len }) catch continue;
        try self.noticeTo(conn, header);
        for (cluster.members) |member| {
            var gb: [96]u8 = undefined;
            const geo = self.geoTag(member.ip, &gb);
            var mb: [416]u8 = undefined;
            const line = std.fmt.bufPrint(&mb, "  {s} {s} {s}{s}", .{ member.nick, member.ip, member.account orelse "*", geo }) catch continue;
            try self.noticeTo(conn, line);
        }
    }
    try self.noticeTo(conn, "CLONES: end of report");
}

/// `POLICY` lists ward, filter, class, and ban generations.
/// `POLICY ROLLBACK` restores the last of those changes. The ProofMark
/// version is the generation that is live after the command.
pub fn handlePolicy(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
        return;
    }
    const sub = if (parsed.param_count >= 1) parsed.paramSlice()[0] else "LIST";
    if (std.ascii.eqlIgnoreCase(sub, "SIMULATE")) {
        return moderation_simulator.handleCommand(self, conn, parsed);
    }
    if (std.ascii.eqlIgnoreCase(sub, "ROLLBACK")) {
        if (self.policy_undo == null) {
            try self.noticeTo(conn, "POLICY: nothing to roll back");
            return;
        }
        const kind = std.meta.activeTag(self.policy_undo.?);
        self.rollbackPolicy() catch {
            try self.noticeTo(conn, "POLICY: rollback failed");
            return;
        };
        _ = self.recordOperAudit(conn.session.displayName(), .other, @tagName(kind), "policy rollback");
        var buf: [default_reply_bytes]u8 = undefined;
        const note = std.fmt.bufPrint(&buf, "POLICY: rolled {s} back to generation {d}", .{
            @tagName(kind),
            self.proof_policy_version,
        }) catch "POLICY: rolled back";
        try self.noticeTo(conn, note);
        return;
    }
    var buf: [default_reply_bytes]u8 = undefined;
    const note = std.fmt.bufPrint(&buf, "POLICY: ward={d} filter={d} class={d} ban={d}", .{
        self.policy_gen_ward,
        self.policy_gen_filter,
        self.policy_gen_class,
        self.policy_gen_ban,
    }) catch return;
    try self.noticeTo(conn, note);
}

/// `FILTER ADD|DEL|LIST [pattern]` — oper-only content-filter control.
/// ADD/DEL manage case-insensitive substring patterns; LIST reports them.
/// Matching messages from non-opers are blocked in the message path.
pub fn handleFilter(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
        return;
    }
    const sub = if (parsed.param_count >= 1) parsed.paramSlice()[0] else "LIST";
    if (std.ascii.eqlIgnoreCase(sub, "LIST")) {
        var buf: [default_reply_bytes]u8 = undefined;
        for (self.content_filter.list(), 0..) |p, i| {
            const line = std.fmt.bufPrint(&buf, "FILTER LIST #{d} {s}", .{ i + 1, p }) catch continue;
            try self.noticeTo(conn, line);
        }
        var end_buf: [default_reply_bytes]u8 = undefined;
        const end = std.fmt.bufPrint(&end_buf, "FILTER: End of filter list ({d})", .{self.content_filter.list().len}) catch return;
        try self.noticeTo(conn, end);
        return;
    }
    if (parsed.param_count < 2 or parsed.paramSlice()[1].len == 0) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"FILTER"}, "Usage: FILTER <ADD|DEL|LIST> [pattern]");
        return;
    }
    const pattern = parsed.paramSlice()[1];
    if (std.ascii.eqlIgnoreCase(sub, "ADD")) {
        var policy_snap: ?PolicyUndo = self.snapshotFilter() catch null;
        defer if (policy_snap) |*snap| self.destroyPolicyUndo(snap);
        const ok = self.content_filter.add(pattern) catch {
            try self.failReply(conn, "FILTER", "TEMPORARILY_UNAVAILABLE", "Filter store error");
            return;
        };
        if (!ok) {
            try self.failReply(conn, "FILTER", "INVALID_PATTERN", "Pattern empty, too long, full, or duplicate");
            return;
        }
        if (policy_snap) |snap| {
            self.commitPolicy(snap);
            policy_snap = null;
        }
        _ = self.recordOperAudit(conn.session.displayName(), .other, pattern, "filter add");
        self.snapshotContentFilter();
        try self.noticeTo(conn, "FILTER: pattern added");
    } else if (std.ascii.eqlIgnoreCase(sub, "DEL")) {
        var policy_snap: ?PolicyUndo = self.snapshotFilter() catch null;
        defer if (policy_snap) |*snap| self.destroyPolicyUndo(snap);
        const removed = self.content_filter.remove(pattern) catch false;
        if (!removed) {
            try self.failReply(conn, "FILTER", "NO_SUCH_PATTERN", "No such filter pattern");
            return;
        }
        if (policy_snap) |snap| {
            self.commitPolicy(snap);
            policy_snap = null;
        }
        _ = self.recordOperAudit(conn.session.displayName(), .other, pattern, "filter del");
        self.snapshotContentFilter();
        try self.noticeTo(conn, "FILTER: pattern removed");
    } else {
        try self.failReply(conn, "FILTER", "INVALID_SUBCOMMAND", "Use ADD, DEL, or LIST");
    }
}

/// `PRIVS` — report the caller's operator class and privilege set
/// (RPL_PRIVS 270). Re-derived from the oper registry by account, so it
/// always reflects the current config binding.
/// Require a specific operator privilege for a sensitive action. On failure
/// emits ERR_NOPRIVILEGES and returns false. The coarse oper gate is already
/// enforced by the registry (access=.oper); this refines it per-action.
pub fn requirePriv(self: anytype, conn: *ConnState, privilege: oper_mod.Privilege) bool {
    _ = self;
    if (conn.session.hasPriv(privilege)) return true;
    var nb: [128]u8 = undefined;
    const msg = std.fmt.bufPrint(&nb, "Permission denied: requires the '{s}' operator privilege", .{@tagName(privilege)}) catch "Permission denied";
    queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, msg) catch {};
    return false;
}

pub fn handlePrivs(self: anytype, conn: *ConnState) !void {
    _ = self;
    if (!conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
        return;
    }
    // Report the reconciled projection stored on the session.
    var buf: [default_reply_bytes]u8 = undefined;
    var n: usize = 0;
    var it = conn.session.oper_priv.set.iterator();
    while (it.next()) |p| {
        const name = @tagName(p);
        if (n != 0 and n < buf.len) {
            buf[n] = ' ';
            n += 1;
        }
        if (n + name.len <= buf.len) {
            @memcpy(buf[n .. n + name.len], name);
            n += name.len;
        }
    }
    const class = conn.session.operClass();
    try queueNumeric(conn, .RPL_PRIVS, &.{ conn.session.displayName(), if (class.len > 0) class else "operator" }, buf[0..n]);
}
