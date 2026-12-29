// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Channel/user utility commands (`INVITE`, `KILL`, `WHOWAS`, `KNOCK`, `RENAME`,
//! `MONITOR`, `MARKREAD`, `PINS`, `SILENCE`, `MEMO`, `WEBPUSH`, `ACTIVITY`)
//! extracted from `server.zig`.

const std = @import("std");

const server_mod = @import("../server.zig");
const channel_prop_event = @import("../../proto/channel_prop_event.zig");
const channel_rename = @import("../../proto/channel_rename.zig");
const client_model = @import("../client.zig");
const cloak = @import("../../proto/cloak.zig");
const invite = @import("../../proto/invite.zig");
const ircx_access_store = @import("../../proto/ircx_access_store.zig");
const ircx_prop_store = @import("../../proto/ircx_prop_store.zig");
const kill_relay = @import("../../proto/kill_relay.zig");
const monitor = @import("../../proto/monitor.zig");
const read_marker_store = @import("../../proto/read_marker_store.zig");
const silence = @import("../../proto/silence.zig");
const svc_memo_forward = @import("../svc_memo_forward.zig");
const svc_memo_ignore = @import("../svc_memo_ignore.zig");
const whowas = @import("../whowas.zig");
const whowas_reply = @import("../../proto/whowas_reply.zig");
const world_model = @import("../world.zig");

const Buf = server_mod.Buf;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const ConnLineSink = server_mod.ConnLineSink;
const ConnState = server_mod.ConnState;
const Server = server_mod.Server;
const ServerError = server_mod.ServerError;
const activity = server_mod.activity;
const appendToConn = server_mod.appendToConn;
const base64url = server_mod.base64url;
const clientIdFromMonitor = server_mod.clientIdFromMonitor;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const clientPrefix = server_mod.clientPrefix;
const clientPrefixParts = server_mod.clientPrefixParts;
const default_reply_bytes = server_mod.default_reply_bytes;
const emitReplyLine = server_mod.emitReplyLine;
const formatMessage = server_mod.formatMessage;
const formatNumericLine = server_mod.formatNumericLine;
const hostOf = server_mod.hostOf;
const irc_line = server_mod.irc_line;
const list = server_mod.list;
const max_whowas_results = server_mod.max_whowas_results;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const monitorNumeric = server_mod.monitorNumeric;
const oper_cmd = server_mod.oper_cmd;
const platform = server_mod.platform;
const queueNumeric = server_mod.queueNumeric;
const services_mod = server_mod.services_mod;
const trustedOrigin = server_mod.trustedOrigin;
const webpush_mod = server_mod.webpush_mod;
const who = server_mod.who;
const worldIdFromClient = server_mod.worldIdFromClient;
const PinsMutation = server_mod.LinuxServer.PinsMutation;
const closeConn = server_mod.LinuxServer.closeConn;
const deliver = server_mod.LinuxServer.deliver;
const enqueueDeliveryThenClose = server_mod.LinuxServer.enqueueDeliveryThenClose;
const findRemoteWhois = server_mod.LinuxServer.findRemoteWhois;
const overrideActive = server_mod.LinuxServer.overrideActive;
const pinsAddValue = server_mod.LinuxServer.pinsAddValue;
const pinsDeleteValue = server_mod.LinuxServer.pinsDeleteValue;
const readMarkerOwner = server_mod.LinuxServer.readMarkerOwner;
const slotClientId = server_mod.LinuxServer.slotClientId;

/// INVITE <nick> <channel> — invite a user; +i channels require op (no +g
/// free-invite mode yet). RPL_INVITING to inviter + INVITE line to target.
pub fn handleInvite(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const args = invite.parseInviteArgs(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"INVITE"}, "Not enough parameters");
        return;
    };
    const target_wid = self.world.findNick(args.nick) orelse {
        try queueNumeric(conn, .ERR_NOSUCHNICK, &.{args.nick}, "No such nick");
        return;
    };
    const active_override = overrideActive(conn);
    if (self.channelConcealedOrMissing(id, args.channel, active_override)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{args.channel}, "No such channel");
        return;
    }
    const inviter_modes = self.world.memberModes(args.channel, worldIdFromClient(id));
    const normal_on_channel = inviter_modes != null;
    const normal_is_op = if (inviter_modes) |m| m.isOperator() else false;
    const result = invite.checkInvitePreconditions(.{
        .on_channel = normal_on_channel or active_override,
        .is_operator = normal_is_op or active_override,
        .invite_only = self.world.channelHasFlag(args.channel, .invite_only),
        .free_invite = self.world.channelHasFlag(args.channel, .free_invite),
        .target_on_channel = self.world.isMember(args.channel, target_wid),
    });
    switch (result) {
        .allow => {},
        .deny_not_on_channel => return queueNumeric(conn, .ERR_NOTONCHANNEL, &.{args.channel}, "You're not on that channel"),
        .deny_user_on_channel => return queueNumeric(conn, .ERR_USERONCHANNEL, &.{ args.nick, args.channel }, "is already on channel"),
        .deny_chan_op_privs_needed => return queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{args.channel}, "You're not channel operator"),
    }
    if (active_override and (!normal_on_channel or (self.world.channelHasFlag(args.channel, .invite_only) and !self.world.channelHasFlag(args.channel, .free_invite) and !normal_is_op))) {
        self.auditOverrideUse(conn, "INVITE", args.channel, args.nick);
    }
    if (self.connFor(clientIdFromWorld(target_wid))) |tconn| {
        if (tconn.session.umodes.contains(.no_invite) and !conn.session.isOper()) {
            const same_account = if (conn.session.account()) |sa|
                if (tconn.session.account()) |ta| std.ascii.eqlIgnoreCase(sa, ta) else false
            else
                false;
            if (!same_account) {
                try queueNumeric(conn, .ERR_CANTSENDTOUSER, &.{args.nick}, "is in +V mode (not accepting invites)");
                return;
            }
        }
    }
    // Record a persistent invite only when a channel gate consumes it: +i,
    // +l, or +j. INVITE delivery itself still succeeds for ordinary channels.
    if (self.world.channelHasFlag(args.channel, .invite_only) or
        self.world.channelLimit(args.channel) != null or
        self.world.throttleOf(args.channel) != null)
    {
        self.world.addInvite(args.channel, target_wid) catch {};
    }

    var num_buf: [default_reply_bytes]u8 = undefined;
    const inviting = invite.buildInvitingNumeric(&num_buf, self.serverName(), conn.session.displayName(), args.nick, args.channel) catch return;
    try appendToConn(conn, inviting);
    try appendToConn(conn, "\r\n");

    const prefix = invite.Prefix{ .nick = conn.session.displayName(), .user = conn.session.username(), .host = hostOf(conn) };
    var line_buf: [default_reply_bytes]u8 = undefined;
    const target_line = invite.buildTargetInviteLine(&line_buf, prefix, args.nick, args.channel) catch return;
    // deliver() expects a CRLF-terminated line; the builder omits it.
    var full_buf: [default_reply_bytes]u8 = undefined;
    const full = std.fmt.bufPrint(&full_buf, "{s}\r\n", .{target_line}) catch return;
    try self.deliver(clientIdFromWorld(target_wid), full);

    // IRCv3 invite-notify: tell channel members who hold
    // the cap, except the inviter — `:inviter!u@h INVITE <target> :<channel>`.
    var notif_prefix: ClientPrefixBuffer = undefined;
    var notif_buf: [default_reply_bytes]u8 = undefined;
    const notif = try formatMessage(&notif_buf, clientPrefix(conn, &notif_prefix), "INVITE", &.{args.nick}, args.channel);
    var members = self.world.memberIterator(args.channel) orelse return;
    while (members.next()) |member| {
        const mid = clientIdFromWorld(member.*);
        if (mid.eql(id)) continue;
        const mconn = self.connFor(mid) orelse continue;
        if (!mconn.session.hasCap(.invite_notify)) continue;
        self.deliver(mid, notif) catch continue;
    }
}

/// KILL <nick> :<reason> — oper-only forced disconnect. Delivers a KILL line
/// then routes the victim through the graceful close-on-drain path (its
/// channels see a QUIT once the buffer flushes). Non-opers get 481.
/// `CLOSE` (oper) — drop every still-unregistered connection. A classic
/// anti-flood tool: clears half-open/handshake-stalled clients without
/// touching registered users or server links. Each victim is torn down via
/// the standard drain-close path (queue ERROR, mark closing, arm send).
/// `UNREJECT <ip>` (oper) — forget an IP's accumulated reputation penalty so
/// a falsely-flagged host can reconnect immediately. No-op (but reported) if
/// reputation is disabled or the IP carries no penalty.
pub fn handleUnreject(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleUnreject(self, conn, parsed);
}

/// `DRAIN [OFF]` (oper) — toggle drain mode. With no arg (or `ON`) the server
/// refuses new client connections; `DRAIN OFF` resumes accepting. Existing
/// clients and S2S links are never affected.
pub fn handleDrain(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleDrain(self, conn, parsed);
}

pub fn handleClose(self: anytype, conn: *ConnState) !void {
    return oper_cmd.handleClose(self, conn);
}

pub fn handleKill(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleKill(self, conn, parsed);
}

/// Strip control bytes (CR/LF and any other <0x20, plus DEL) from a KILL reason
/// and clamp to the relay codec bound. Empty input (or a reason that was all
/// control bytes) falls back to "Killed". Incorporates the old svc_killpath
/// reason hardening into the live path.
pub fn sanitizeKillReason(raw: []const u8, out: []u8) []const u8 {
    var n: usize = 0;
    for (raw) |b| {
        if (b < 0x20 or b == 0x7f) continue;
        if (n >= out.len) break;
        out[n] = b;
        n += 1;
    }
    if (n == 0) {
        const fallback = "Killed";
        const m = @min(fallback.len, out.len);
        @memcpy(out[0..m], fallback[0..m]);
        return out[0..m];
    }
    return out[0..n];
}

/// Publish the oper-visible KILL Event-Spine alert (kill category), fanned
/// network-wide so opers everywhere see it. Issued ONCE on the killing node.
pub fn publishKillEvent(self: anytype, real_killer: []const u8, target_nick: []const u8, reason: []const u8, override: bool) !void {
    var kev_buf: [512]u8 = undefined;
    const proof_id = self.recordOperAudit(real_killer, .kill, target_nick, reason);
    const kev = if (proof_id) |pid|
        if (override)
            (std.fmt.bufPrint(&kev_buf, "{s} killed {s} as SYSTEM ({s}) proof={s}", .{ real_killer, target_nick, reason, pid[0..] }) catch "anonymous kill")
        else
            (std.fmt.bufPrint(&kev_buf, "{s} killed {s} ({s}) proof={s}", .{ real_killer, target_nick, reason, pid[0..] }) catch reason)
    else if (override)
        (std.fmt.bufPrint(&kev_buf, "{s} killed {s} as SYSTEM ({s})", .{ real_killer, target_nick, reason }) catch "anonymous kill")
    else
        (std.fmt.bufPrint(&kev_buf, "{s} killed {s} ({s})", .{ real_killer, target_nick, reason }) catch reason);
    try self.publishOperEvent(.kill, .warn, kev);
}

/// Disconnect a LOCAL client as a KILL: deliver its KILL line + an ERROR close,
/// then schedule the graceful close (the send-drain fires QUIT to channels).
/// `kill_prefix` sources the KILL line (`nick!user@host` or SYSTEM);
/// `public_killer` names the actor in the close reason. Cross-shard safe: a
/// target on another reactor is closed via enqueueDeliveryThenClose (never a
/// foreign-conn mutation); only a same-shard target is armed directly here.
pub fn performKillDisconnect(self: anytype, target_id: client_model.ClientId, target_nick: []const u8, kill_prefix: []const u8, public_killer: []const u8, reason: []const u8) !void {
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const kill_line = try formatMessage(&msg_buf, kill_prefix, "KILL", &.{target_nick}, reason);
    try self.deliver(target_id, kill_line);

    var err_buf: [default_reply_bytes]u8 = undefined;
    const err_line = std.fmt.bufPrint(&err_buf, "ERROR :Closing Link: {s} (Killed ({s} ({s})))\r\n", .{ target_nick, public_killer, reason }) catch return error.OutputTooSmall;
    try self.enqueueDeliveryThenClose(target_id, err_line, "Killed");

    if (target_id.shard == self.rx().shard_id) {
        if (self.connFor(target_id)) |tconn| {
            tconn.closing = true;
            try self.armSendIfNeeded(tconn);
        }
    }
}

/// Send a signed KILL to the established mesh peer whose route_table owns
/// `target_nick`. Returns true once a matching peer was found and the frame
/// flushed. `killer` is the full mask (or SYSTEM); the owning node renders the
/// KILL line/close from it.
pub fn sendKillToOwner(self: anytype, target_nick: []const u8, killer: []const u8, reason: []const u8) bool {
    const origin = self.serverName();
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const pid = slotClientId(reactor, i, slot.gen);
            if (slot.value.s2s_secured) |link| {
                if (!link.established()) continue;
                if (link.routeNickNode(target_nick) == null) continue;
                link.sendKill(origin, killer, target_nick, reason) catch continue;
                if (!self.flushSecuredS2sOutboundStatus(pid, link).accepted()) continue;
                return true;
            } else if (slot.value.s2s) |link| {
                if (!link.established()) continue;
                if (link.routeNickNode(target_nick) == null) continue;
                link.sendKill(origin, killer, target_nick, reason) catch continue;
                self.flushS2sOutboundTo(pid, link.outbound()) catch continue;
                link.clearOutbound();
                return true;
            }
        }
    }
    return false;
}

/// Decode + apply this peer's inbound KILL frames: disconnect the named LOCAL
/// target on behalf of the remote killer. No oper-event re-publish (the issuing
/// node already fanned it network-wide); the resulting QUIT propagates normally.
/// A target that is not (or no longer) local is a no-op; malformed payloads are
/// skipped. The frame was already signature-verified by the substrate link.
pub fn drainKills(self: anytype, conn: *const ConnState, link: anytype) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const payloads = link.takeKills() catch return;
    defer {
        for (payloads) |p| self.allocator.free(p);
        self.allocator.free(payloads);
    }
    for (payloads) |p| {
        const ev = kill_relay.decode(p) catch continue;
        // Bind the origin to the authenticated sending peer (kills are sent
        // DIRECTLY origin→owner, single hop) rather than trusting the
        // wire-supplied origin_server, which a compromised peer could spoof.
        applyRemoteKill(self, ev, trustedOrigin(link, ev.origin_server));
    }
}

fn applyRemoteKill(self: anytype, ev: kill_relay.KillRelay, origin: []const u8) void {
    const wid = self.world.findNick(ev.target) orelse return;
    const tid = clientIdFromWorld(wid);
    const tconn = self.connFor(tid) orelse return;
    if (tconn.s2s != null or tconn.s2s_secured != null) return; // never a peer link
    if (tconn.closing) return;
    // Local audit trail (queryable via MESH LOG) of the applied remote kill,
    // tagged with the authenticated origin server so a cross-node kill of a
    // user this node owns is traceable to its source — the origin's own
    // OPER_EVENT fan carries the oper NOTICE, so this is a log, not a dup.
    var detail_buf: [kill_relay.max_name_len + kill_relay.max_reason_len + 16]u8 = undefined;
    const detail = std.fmt.bufPrint(&detail_buf, "by {s}: {s}", .{ ev.killer, ev.reason }) catch ev.reason;
    self.logMeshEvent(.remote_kill, if (origin.len != 0) origin else ev.target, detail);
    // The remote killer mask is both the KILL-line source and the close actor.
    performKillDisconnect(self, tid, ev.target, ev.killer, ev.killer, ev.reason) catch {};
}

/// WHOWAS <nick> [count] — historical identities from the ring, most-recent
/// first (314 + 312 signoff, 406 if none, 369 end).
pub fn handleWhowas(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"WHOWAS"}, "Not enough parameters");
        return;
    }
    const target = parsed.paramSlice()[0];
    const configured_max: usize = @min(@as(usize, @intCast(self.config.whowas_max_entries)), max_whowas_results);
    const requested_count = if (parsed.param_count >= 2)
        std.fmt.parseInt(usize, parsed.paramSlice()[1], 10) catch configured_max
    else
        configured_max;
    const max_results = @min(requested_count, configured_max);

    var records: [max_whowas_results]whowas.Record = undefined;
    const found = self.whowas.query(target, max_results, &records) catch records[0..0];
    const n = found.len;

    var entries: [max_whowas_results]whowas_reply.HistoryEntry = undefined;
    for (found, 0..) |rec, i| {
        entries[i] = .{
            .nick = rec.nick,
            .user = rec.user,
            .host = rec.host,
            .realname = rec.realname,
            .account = rec.account,
            .signoff_time = rec.signoff_time,
            .server = if (rec.server.len != 0) rec.server else self.serverName(),
        };
    }

    var scratch: [default_reply_bytes]u8 = undefined;
    var sink = ConnLineSink{ .conn = conn };
    whowas_reply.emitWhowas(&scratch, self.serverName(), conn.session.displayName(), target, entries[0..n], &sink) catch return;
}

/// KNOCK <channel> [:reason] — ask for an invite to a +i or +u channel.
/// A missing name and a secret, private, or hidden channel the caller
/// cannot see share one 403. Operators are not exempt. The notify path
/// is limited to three knocks per connection per 30 seconds (712). Channel
/// ops get RPL_KNOCK (710); the knocker gets RPL_KNOCKDLVR (711) only after
/// a local operator is notified. An open channel is 713. A member is 714.
pub fn handleKnock(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"KNOCK"}, "Not enough parameters");
        return;
    }
    const channel = parsed.paramSlice()[0];
    const reason = if (parsed.param_count >= 2) parsed.paramSlice()[1] else "wants to join";
    const wid = worldIdFromClient(id);
    // Same reply for a name that does not exist and a name this caller
    // must not learn exists. Do not notify, publish, or spend the budget.
    if (!self.world.channelExists(channel) or self.channelHiddenFromWhois(channel, wid)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    if (self.world.isMember(channel, wid)) {
        try queueNumeric(conn, .ERR_KNOCKONCHAN, &.{channel}, "You are already on that channel");
        return;
    }
    // IRCX KNOCK gating (additive, decision 6a): KNOCK is accepted when the
    // channel is invite-only (+i) OR explicitly knock-enabled (+u). A channel
    // with neither is "open" and refuses the knock (713).
    const knock_invite = self.world.channelHasFlag(channel, .invite_only);
    const knock_ext = self.world.channelHasExtFlag(channel, .knock);
    if (!knock_invite and !knock_ext) {
        try queueNumeric(conn, .ERR_CHANOPEN, &.{channel}, "Channel is open");
        return;
    }
    if (!admitKnock(conn, @intCast(self.meshWallMs()))) {
        try queueNumeric(conn, .ERR_TOOMANYKNOCK, &.{channel}, "Too many KNOCKs for this channel");
        return;
    }

    // Notify every local operator-or-higher member.
    var mask_buf: ClientPrefixBuffer = undefined;
    const mask = clientPrefix(conn, &mask_buf);
    const notified_ops = notifyLocalChanOpsKnock(self, channel, mask, reason);
    if (notified_ops > 0) {
        try queueNumeric(conn, .RPL_KNOCKDLVR, &.{channel}, "Your KNOCK has been delivered");
    }

    // MEMBER KNOCK event: a non-member asked to enter a gated channel. Lets
    // MEMBER subscribers (and legacy oper-action opers) see knocks network-wide.
    try self.publishMemberEvent("KNOCK", channel, conn.session.displayName(), reason);
}

/// Send RPL_KNOCK (710) to every LOCAL operator-or-higher member of
/// `channel`. Returns the number of operators actually delivered to.
/// Shared by the local KNOCK handler and by remote MEMBER KNOCK event
/// synthesis, so both paths render an identical numeric.
fn notifyLocalChanOpsKnock(self: anytype, channel: []const u8, mask: []const u8, reason: []const u8) usize {
    var members = self.world.memberIterator(channel) orelse return 0;
    var notified_ops: usize = 0;
    while (members.next()) |member| {
        const mm = self.world.memberModes(channel, member.*) orelse continue;
        if (!mm.isOperator()) continue;
        const op_id = clientIdFromWorld(member.*);
        const op_conn = self.connFor(op_id) orelse continue;
        if (op_conn.closing) continue;
        var line_buf: [default_reply_bytes]u8 = undefined;
        const line = formatNumericLine(&line_buf, op_conn.session.displayName(), .RPL_KNOCK, &.{ channel, mask }, reason) catch continue;
        if (self.enqueueDeliveryMaybeClose(op_id, line, false, "Client quit") == .delivered) notified_ops += 1;
    }
    return notified_ops;
}

/// A `MEMBER KNOCK <channel> <nick> [:<reason>]` Event Spine message
/// accepted from a mesh peer: give this node's local channel operators
/// the same 710 the origin node gave its own (the origin notifies only
/// its local ops directly, so without this a remote op never sees the
/// knock). Called only after spine admission succeeds, so the spine
/// exact-once guard bounds this to one synthesis per accepted event.
/// The mask uses the knocker's mesh-published visible identity
/// (`findRemoteWhois` applies the cloak projection; never a real host),
/// falling back to the bare nick when no roster row is known.
pub fn synthesizeRemoteKnock(self: anytype, message: []const u8) void {
    const prefix = "MEMBER KNOCK ";
    if (!std.mem.startsWith(u8, message, prefix)) return;
    var rest = message[prefix.len..];
    const chan_end = std.mem.indexOfScalar(u8, rest, ' ') orelse return;
    const channel = rest[0..chan_end];
    rest = rest[chan_end + 1 ..];
    if (channel.len == 0 or rest.len == 0) return;
    var nick: []const u8 = rest;
    var reason: []const u8 = "wants to join";
    if (std.mem.indexOf(u8, rest, " :")) |sep| {
        nick = rest[0..sep];
        reason = rest[sep + 2 ..];
        if (reason.len == 0) reason = "wants to join";
    } else if (std.mem.indexOfScalar(u8, rest, ' ') != null) {
        return; // a bare extra token is not a KNOCK shape we authored
    }
    if (nick.len == 0 or !self.world.channelExists(channel)) return;
    var mask_buf: ClientPrefixBuffer = undefined;
    var mask: []const u8 = nick;
    if (self.findRemoteWhois(nick)) |rw| {
        if (rw.username.len != 0 and rw.host.len != 0 and
            std.mem.indexOfAny(u8, rw.username, " !@") == null and
            std.mem.indexOfAny(u8, rw.host, " !@") == null)
        {
            mask = clientPrefixParts(nick, rw.username, rw.host, &mask_buf);
        }
    }
    _ = notifyLocalChanOpsKnock(self, channel, mask, reason);
}

/// Three delivered knocks per connection inside a 30-second window.
/// Called only on the path that would notify operators.
fn admitKnock(conn: *ConnState, now_ms: i64) bool {
    const window_ms: i64 = 30_000;
    const budget: u8 = 3;
    const elapsed = now_ms - conn.knock_window_start_ms;
    if (conn.knock_count == 0 or elapsed < 0 or elapsed >= window_ms) {
        conn.knock_window_start_ms = now_ms;
        conn.knock_count = 1;
        return true;
    }
    if (conn.knock_count >= budget) return false;
    conn.knock_count += 1;
    return true;
}

/// RENAME <#old> <#new> [:reason] — IRCv3 draft/channel-rename. A channel
/// operator (or server oper) renames a channel in place; membership/modes/
/// bans/topic carry over. Members negotiating draft/channel-rename receive a
/// native `:renamer RENAME #old #new [:reason]`; others get a PART(old)+
/// JOIN(new) fallback so their client tracks the move.
pub fn handleRename(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const args = channel_rename.parseRenameArgs(parsed.paramSlice()) catch |e| {
        const code: []const u8 = switch (e) {
            error.MissingOldChannel, error.MissingNewChannel => "NEED_MORE_PARAMS",
            error.NeedSameType => "NEED_SAME_TYPE",
            else => "INVALID_PARAMS",
        };
        try self.failReply(conn, "RENAME", code, "Invalid RENAME parameters");
        return;
    };
    const old = args.old_channel;
    const new = args.new_channel;
    if (self.channelConcealedOrMissing(id, old, false)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{old}, "No such channel");
        return;
    }
    const wid = worldIdFromClient(id);
    if (!self.world.isMember(old, wid)) {
        try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{old}, "You're not on that channel");
        return;
    }
    const mm = self.world.memberModes(old, wid) orelse world_model.MemberModes.empty();
    if (!mm.isOperator() and !conn.session.isOper()) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{old}, "You're not channel operator");
        return;
    }
    if (!self.isChannelNameCached(new) or new.len > self.config.channellen) {
        try self.failReply(conn, "RENAME", "INVALID_PARAMS", "Invalid target channel name");
        return;
    }
    if (self.saccess.matchChannel(new)) |entry| {
        try queueNumeric(conn, .ERR_UNAVAILRESOURCE, &.{new}, server_mod.LinuxServer.serverAccessReason(entry, "Channel blocked by SACCESS"));
        return;
    }
    if (self.chan_resv.match(new, self.nowMs())) |resv| {
        if (!conn.session.isOper()) {
            try queueNumeric(conn, .ERR_UNAVAILRESOURCE, &.{new}, resv.reason);
            return;
        }
    }
    const ok = self.world.renameChannel(old, new) catch {
        try self.failReply(conn, "RENAME", "CANNOT_RENAME", "Could not rename channel");
        return;
    };
    if (!ok) {
        try self.failReply(conn, "RENAME", "CHANNEL_NAME_IN_USE", "Target channel name is already in use");
        return;
    }
    rekeyRenamedChannelAuxStores(self, old, new);

    // Native RENAME line, sourced from the renamer's prefix.
    var pfx_buf: ClientPrefixBuffer = undefined;
    const pfx = clientPrefix(conn, &pfx_buf);
    var rline_buf: [default_reply_bytes]u8 = undefined;
    const rline = if (args.reason.len != 0)
        std.fmt.bufPrint(&rline_buf, ":{s} RENAME {s} {s} :{s}\r\n", .{ pfx, old, new, args.reason }) catch return
    else
        std.fmt.bufPrint(&rline_buf, ":{s} RENAME {s} {s}\r\n", .{ pfx, old, new }) catch return;

    // CHANNEL RENAME event: a channel changed name in place. The body reads
    // chronologically ("CHANNEL RENAME #old #new") while the match subject is
    // the SURVIVING channel, so CHANNEL subscribers' channel globs track the
    // new name. Emitted before the member fan-out so it fires even for a
    // single-member channel.
    {
        var ren_buf: [512]u8 = undefined;
        if (std.fmt.bufPrint(&ren_buf, "CHANNEL RENAME {s} {s}", .{ old, new })) |ren_msg| {
            try self.publishOperEventSubject(.announce, .notice, ren_msg, new);
        } else |_| {}
    }

    // Fan out to every member (channel now lives under the new key).
    var members = self.world.memberIterator(new) orelse return;
    while (members.next()) |member| {
        const mid = clientIdFromWorld(member.*);
        const mconn = self.connFor(mid) orelse continue;
        if (mconn.session.hasCap(.channel_rename)) {
            self.deliver(mid, rline) catch {};
        } else {
            // PART(old)+JOIN(new) fallback, sourced as the member themself.
            var mpfx_buf: ClientPrefixBuffer = undefined;
            const mpfx = clientPrefix(mconn, &mpfx_buf);
            var part_buf: [default_reply_bytes]u8 = undefined;
            const part = std.fmt.bufPrint(&part_buf, ":{s} PART {s} :Channel renamed to {s}\r\n", .{ mpfx, old, new }) catch continue;
            self.deliver(mid, part) catch {};
            var join_buf: [default_reply_bytes]u8 = undefined;
            const join = std.fmt.bufPrint(&join_buf, ":{s} JOIN {s}\r\n", .{ mpfx, new }) catch continue;
            self.deliver(mid, join) catch {};
        }
    }
}

/// MONITOR +/-/C/L/S — IRCv3 contact notification. Targets' online/offline
/// transitions are reported (730/731); L lists (732/733), S reports status.
pub fn handleMonitor(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    var replies_buf: [64]monitor.MonitorReply = undefined;
    var storage: [default_reply_bytes]u8 = undefined;
    var sink = monitor.MonitorReplySink{ .replies = &replies_buf, .storage = &storage };
    // A per-connection-class `monitor` cap (when set) overrides the global
    // advertised MONITOR limit for this client's adds.
    const monitor_cap: ?usize = if (conn.class_policy.monitor != 0) conn.class_policy.monitor else null;
    self.monitor.handleWithLimit(monitorIdFromClient(id), parsed.paramSlice(), &sink, monitor_cap) catch |err| switch (err) {
        error.MissingParameter => return queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MONITOR"}, "Not enough parameters"),
        error.OutOfMemory => return error.OutOfMemory,
        else => return, // InvalidTarget / TooManyReplies / OutputTooSmall: best-effort
    };
    try flushMonitorReplies(self, &sink);
}

/// Route each structured MONITOR reply to its destination watcher and arm
/// that connection's send (replies may target clients other than the caller).
pub fn flushMonitorReplies(self: anytype, sink: *const monitor.MonitorReplySink) !void {
    for (sink.slice()) |reply| {
        const wid = clientIdFromMonitor(reply.client);
        switch (reply.numeric) {
            .ERR_MONLISTFULL => {
                var limit_buf: [16]u8 = undefined;
                const limit = std.fmt.bufPrint(&limit_buf, "{d}", .{self.config.monitorlimit}) catch "0";
                try self.deliverNumeric(wid, monitorNumeric(reply.numeric), &.{ limit, reply.targets }, reply.text);
            },
            .RPL_MONONLINE => {
                var mask_buf: [default_reply_bytes]u8 = undefined;
                const targets = monitorOnlineMasks(self, reply.targets, &mask_buf) catch reply.targets;
                try self.deliverNumeric(wid, monitorNumeric(reply.numeric), &.{}, targets);
            },
            else => {
                const trailing = if (reply.targets.len != 0) reply.targets else reply.text;
                try self.deliverNumeric(wid, monitorNumeric(reply.numeric), &.{}, trailing);
            },
        }
    }
}

fn monitorOnlineMasks(self: anytype, targets: []const u8, out: []u8) ServerError![]const u8 {
    var buf = Buf{ .storage = out };
    var it = std.mem.splitScalar(u8, targets, ',');
    var first = true;
    while (it.next()) |target| {
        if (target.len == 0) continue;
        if (!first) try buf.appendByte(',');
        first = false;
        if (self.world.findNick(target)) |wid| {
            if (self.connFor(clientIdFromWorld(wid))) |live| {
                var prefix_buf: ClientPrefixBuffer = undefined;
                try buf.append(clientPrefix(live, &prefix_buf));
                continue;
            }
        }
        try buf.append(target);
    }
    return buf.written();
}

/// Notify MONITOR watchers that `nick` just came online (on registration).
pub fn monitorOnline(self: anytype, nick: []const u8) !void {
    const watcher_count = self.monitor.watcherCount(nick);
    var replies_buf: [64]monitor.MonitorReply = undefined;
    var allocated_replies: ?[]monitor.MonitorReply = null;
    defer if (allocated_replies) |buf| self.allocator.free(buf);
    const replies = if (watcher_count <= replies_buf.len) replies_buf[0..] else blk: {
        const buf = try self.allocator.alloc(monitor.MonitorReply, watcher_count);
        allocated_replies = buf;
        break :blk buf;
    };

    var storage_buf: [default_reply_bytes]u8 = undefined;
    var allocated_storage: ?[]u8 = null;
    defer if (allocated_storage) |buf| self.allocator.free(buf);
    const storage_len = @max(default_reply_bytes, watcher_count * @max(nick.len, @as(usize, 1)));
    const storage = if (storage_len <= storage_buf.len) storage_buf[0..] else blk: {
        const buf = try self.allocator.alloc(u8, storage_len);
        allocated_storage = buf;
        break :blk buf;
    };

    var sink = monitor.MonitorReplySink{ .replies = replies, .storage = storage };
    self.monitor.setOnline(nick, &sink) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TooManyReplies, error.OutputTooSmall => {
            try flushMonitorReplies(self, &sink);
            return;
        },
        else => return,
    };
    try flushMonitorReplies(self, &sink);
}

/// Notify watchers that the final physical occupant of `nick` went offline.
/// Connection-owned subscriptions are removed independently by `closeConn`
/// even when a same-nick sibling keeps this rendered identity online.
pub fn monitorOffline(self: anytype, nick: []const u8) !void {
    try self.monitorOccupancyTransition(nick, nick, false, true);
}

/// STATS <letter> — server statistics. Supports u (uptime, 242), o (oper
/// blocks, 243), k/d (WARD ban masks/addresses, 216/225), y (connection
/// classes + per-class policy/match/live, 218), l (established S2S peer links,
/// 211), c (connect blocks / mesh peers, 213), i (allow blocks / connection
/// classes, 215), m (command usage counts, 212), p (online opers, public), and
/// z (runtime counters, 249, oper-only). Terminates with 219.
pub fn handleStats(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleStats(self, conn, parsed);
}

/// RECOGNIZE ADD|DEL|LIST [mask] — manage YOUR account's host-recognition list
/// (svc_acclist). A later unauthenticated connection whose nick matches your
/// account and whose `nick!user@host` matches one of these masks is SOFT-
/// recognized (keeps the nick past the protection grace) but is granted NO
/// account privileges without SASL. Managing the list requires being identified.
pub fn handleRecognize(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const acct = conn.session.account() orelse {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{"RECOGNIZE"}, "You must be identified to manage your recognition list");
        return;
    };
    const svc = self.account_services orelse {
        try queueNumeric(conn, .ERR_UNKNOWNCOMMAND, &.{"RECOGNIZE"}, "Account services are unavailable");
        return;
    };
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"RECOGNIZE"}, "Usage: RECOGNIZE ADD|DEL|LIST [mask]");
        return;
    }
    const params = parsed.paramSlice();
    const sub = params[0];
    const nick = conn.session.displayName();
    var nb: [600]u8 = undefined;

    if (std.ascii.eqlIgnoreCase(sub, "LIST")) {
        var lb: [4096]u8 = undefined;
        const blob = svc.recognizeBlob(acct, &lb);
        if (blob.len == 0) {
            const line = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :Recognition list for {s} is empty\r\n", .{ self.serverName(), nick, acct }) catch return;
            try emitReplyLine(conn, line);
            return;
        }
        var it = std.mem.splitScalar(u8, blob, '\n');
        while (it.next()) |m| {
            if (m.len == 0) continue;
            const line = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :Recognize: {s}\r\n", .{ self.serverName(), nick, m }) catch continue;
            try emitReplyLine(conn, line);
        }
        return;
    }

    if (params.len < 2 or params[1].len == 0) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"RECOGNIZE"}, "Usage: RECOGNIZE ADD|DEL <mask>");
        return;
    }
    const mask = params[1];

    if (std.ascii.eqlIgnoreCase(sub, "ADD")) {
        const outcome = svc.recognizeAdd(acct, mask) catch {
            try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{"RECOGNIZE"}, "Could not update recognition list");
            return;
        };
        const msg = switch (outcome) {
            .added => "added to your recognition list",
            .already_present => "is already on your recognition list",
            .list_full => "rejected: recognition list is full",
            .invalid_mask => "rejected: invalid mask",
        };
        const line = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :Recognize {s}: {s}\r\n", .{ self.serverName(), nick, mask, msg }) catch return;
        try emitReplyLine(conn, line);
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "DEL") or std.ascii.eqlIgnoreCase(sub, "REMOVE")) {
        const removed = svc.recognizeDel(acct, mask) catch {
            try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{"RECOGNIZE"}, "Could not update recognition list");
            return;
        };
        const msg = if (removed) "removed from your recognition list" else "was not on your recognition list";
        const line = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :Recognize {s}: {s}\r\n", .{ self.serverName(), nick, mask, msg }) catch return;
        try emitReplyLine(conn, line);
        return;
    }

    try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"RECOGNIZE"}, "Usage: RECOGNIZE ADD|DEL|LIST [mask]");
}

/// MARKREAD <target> [timestamp=…] — IRCv3 read-marker. GET returns the
/// stored marker (or `*`); SET advances it (monotonic) and echoes it back.
/// Authenticated accounts share a durable mesh position. Guests retain only
/// this physical connection's local position.
pub fn handleMarkread(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.hasCap(.read_marker)) {
        try self.failReply(conn, "MARKREAD", "NEED_REGISTRATION", "You must negotiate the draft/read-marker capability");
        return;
    }
    if (self.read_marker_unavailable) {
        try self.failReply(conn, "MARKREAD", "TEMPORARILY_UNAVAILABLE", "Read markers are unavailable");
        return;
    }
    var owner_buf: [read_marker_store.default_max_owner_bytes]u8 = undefined;
    const owner = readMarkerOwner(conn, &owner_buf) catch return;
    const req = read_marker_store.parse(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MARKREAD"}, "Invalid MARKREAD parameters");
        return;
    };
    var out_buf: [default_reply_bytes]u8 = undefined;
    const line = switch (req) {
        .get => |target| blk: {
            const ts = self.read_markers.get(owner, target) catch null;
            break :blk if (ts) |t|
                (read_marker_store.buildServerTimestampResponse(self.serverName(), target, t, &out_buf) catch return)
            else
                (read_marker_store.buildServerResponse(self.serverName(), target, .unset, &out_buf) catch return);
        },
        .set => |sr| blk: {
            const ts = switch (sr.marker) {
                .timestamp => |t| t,
                .unset => {
                    try self.failReply(conn, "MARKREAD", "INVALID_PARAMS", "Read marker timestamp cannot be *");
                    return;
                },
            };
            const res = if (conn.session.account() != null)
                self.commitAccountReadMarker(owner, sr.target, ts) catch {
                    try self.failReply(conn, "MARKREAD", "TEMPORARILY_UNAVAILABLE", "Could not save read marker; retry later");
                    return;
                }
            else
                self.read_markers.set(owner, sr.target, ts) catch return;
            if (res.changed and conn.session.account() != null) {
                self.publishAccountReadMarker(owner, sr.target, res.timestamp, conn);
            }
            break :blk (read_marker_store.buildServerTimestampResponse(self.serverName(), sr.target, res.timestamp, &out_buf) catch return);
        },
    };
    try appendToConn(conn, line);
}

fn currentPinsValue(self: anytype, channel: []const u8) []const u8 {
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const ev = self.props.getProp(entity, "PINS") catch return "";
    return ev.value;
}

fn emitPinsReply(self: anytype, conn: *ConnState, channel: []const u8, value: []const u8) !void {
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} PINS {s} :{s}\r\n", .{ self.serverName(), channel, value }) catch return error.OutputTooSmall;
    try appendToConn(conn, line);
}

fn persistPinsValue(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8, value: []const u8) !bool {
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const access = self.propAccess(id, conn, entity) orelse {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return false;
    };
    switch (self.channelBuiltinSet(entity, "PINS", value, false)) {
        .bad_value => {
            try queueNumeric(conn, .ERR_BADVALUE, &.{ channel, "PINS" }, "Invalid property value");
            return false;
        },
        .applied => return false,
        .not_handled => {},
    }
    if (overrideActive(conn) and self.propOverrideWouldBypass(id, entity)) {
        self.auditOverrideUse(conn, "PINS", channel, "SET");
    }
    const setter = ircx_prop_store.Setter{ .id = conn.session.displayName(), .access = access };
    const ev = self.props.setProp(entity, "PINS", value, setter) catch {
        try queueNumeric(conn, .ERR_BADVALUE, &.{ channel, "PINS" }, "Invalid property value");
        return false;
    };
    const hlc = self.nextChannelPropHlc();
    var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
    var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
    const ps = self.signLocalChannelProp(true, ev.entity.id, ev.key, ev.value, ev.owner, hlc, &pk_buf, &sig_buf);
    if (self.recordChannelPropClock(ev.entity.id, ev.key, ev.owner, hlc, true, ps.node, ps.pubkey, ps.sig)) {
        self.announceChannelProp(ev.entity.id, ev.key, ev.value, ev.owner, hlc, true, .{ .node = ps.node, .pubkey = ps.pubkey, .sig = ps.sig });
    }
    self.notifyLocalPropChange(conn, ev.entity, ev.key, ev.value);
    return true;
}

/// PINS <#channel> [LIST|ADD <msgid>|DEL <msgid>|CLEAR] — first-class
/// front-end for the mesh-propagated `PINS` channel PROP. The command does
/// not create a second store; clients using IRCX PROP see the same state.
pub fn handlePins(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PINS"}, "Usage: PINS <#channel> [LIST|ADD <msgid>|DEL <msgid>|CLEAR]");
        return;
    }
    const channel = parsed.paramSlice()[0];
    if (!world_model.isChannelName(channel) or self.channelConcealedOrMissing(id, channel, conn.session.isOper())) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    const wid = worldIdFromClient(id);
    if (!conn.session.isOper() and !self.world.isMember(channel, wid)) {
        try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
        return;
    }

    const current = currentPinsValue(self, channel);
    if (parsed.param_count == 1 or std.ascii.eqlIgnoreCase(parsed.paramSlice()[1], "LIST")) {
        try emitPinsReply(self, conn, channel, current);
        return;
    }

    const sub = parsed.paramSlice()[1];
    var next_buf: [ircx_prop_store.default_max_value]u8 = undefined;
    var mutation: PinsMutation = undefined;
    if (std.ascii.eqlIgnoreCase(sub, "ADD")) {
        if (parsed.param_count < 3) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PINS"}, "Usage: PINS <#channel> ADD <msgid>");
            return;
        }
        mutation = pinsAddValue(current, parsed.paramSlice()[2], &next_buf, self.config.media_pins_max_per_channel, self.config.media_pins_max_msgid_bytes) orelse {
            try queueNumeric(conn, .ERR_BADVALUE, &.{ channel, "PINS" }, "Invalid property value");
            return;
        };
    } else if (std.ascii.eqlIgnoreCase(sub, "DEL") or std.ascii.eqlIgnoreCase(sub, "REMOVE")) {
        if (parsed.param_count < 3) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PINS"}, "Usage: PINS <#channel> DEL <msgid>");
            return;
        }
        mutation = pinsDeleteValue(current, parsed.paramSlice()[2], &next_buf, self.config.media_pins_max_msgid_bytes) orelse {
            try queueNumeric(conn, .ERR_BADVALUE, &.{ channel, "PINS" }, "Invalid property value");
            return;
        };
    } else if (std.ascii.eqlIgnoreCase(sub, "CLEAR")) {
        mutation = .{ .value = "", .changed = current.len != 0 };
    } else {
        try self.failReply(conn, "PINS", "INVALID_SUBCOMMAND", "Use LIST, ADD, DEL, or CLEAR");
        return;
    }

    // Enforce propAccess on ALL mutating subcommands before any no-op early return.
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    if (self.propAccess(id, conn, entity) == null) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }
    if (mutation.changed) {
        if (!try persistPinsValue(self, id, conn, channel, mutation.value)) return;
    }
    try emitPinsReply(self, conn, channel, mutation.value);
}

fn rekeyRenamedChannelAuxStores(self: anytype, old: []const u8, new: []const u8) void {
    if (std.ascii.eqlIgnoreCase(old, new)) return;
    // Activity subscriptions
    self.activity_subs.renameChannel(old, new);
    // MLOCK
    if (self.mlocks.fetchRemove(old)) |kv| {
        self.allocator.free(kv.key);
        if (self.allocator.dupe(u8, new)) |nk| {
            if (self.mlocks.fetchRemove(nk)) |prev| {
                self.allocator.free(prev.key);
                self.allocator.free(prev.value);
            }
            self.mlocks.put(self.allocator, nk, kv.value) catch {
                self.allocator.free(nk);
                self.allocator.free(kv.value);
            };
        } else |_| {
            self.allocator.free(kv.value);
        }
    }
    // Channel PROPs
    const old_entity = ircx_prop_store.Entity{ .kind = .channel, .id = old };
    const new_entity = ircx_prop_store.Entity{ .kind = .channel, .id = new };
    var prop_views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
    if (self.props.listPropsRaw(old_entity, &prop_views)) |rows| {
        for (rows) |ev| {
            _ = self.props.setProp(new_entity, ev.key, ev.value, .{ .id = ev.owner, .access = ev.access }) catch {};
        }
        self.props.clearEntity(old_entity) catch {};
    } else |_| {}
    // Channel ACCESS entries
    var acc_views: [ircx_access_store.DEFAULT_MAX_ENTRIES]ircx_access_store.EntryView = undefined;
    if (self.access.list(old, &acc_views)) |entries| {
        const now_s = self.accessNowSeconds();
        self.access.now_seconds = now_s;
        for (entries) |ev| {
            const rem: ?u64 = if (ev.expires_at) |exp| (if (exp > now_s) exp - now_s else continue) else null;
            self.access.add(new, ev.level, ev.mask, ev.set_by, rem) catch {};
        }
        _ = self.access.clear(.{ .channel = old }) catch {};
    } else |_| {}
}

pub fn pushMarkreadOnJoin(self: anytype, conn: *ConnState, channel: []const u8) !void {
    if (self.read_marker_unavailable) return;
    if (!conn.session.hasCap(.read_marker)) return;
    var owner_buf: [read_marker_store.default_max_owner_bytes]u8 = undefined;
    const owner = readMarkerOwner(conn, &owner_buf) catch return;
    const ts = (self.read_markers.get(owner, channel) catch null) orelse return;
    var out_buf: [default_reply_bytes]u8 = undefined;
    const line = read_marker_store.buildServerTimestampResponse(self.serverName(), channel, ts, &out_buf) catch return;
    try appendToConn(conn, line);
}

/// SILENCE [+mask|-mask ...] — server-side ignore list. With no args (or a
/// query) it lists the caller's masks (RPL_SILELIST 271 / 272). Add/remove
/// ops are applied and echoed. Keyed by the caller's nick.
pub fn handleSilence(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const owner = conn.session.displayName();
    if (parsed.param_count == 0) {
        var lbuf: [default_reply_bytes]u8 = undefined;
        const masks = self.silence.list(owner, &lbuf) catch "";
        if (masks.len != 0) try queueNumeric(conn, .RPL_SILELIST, &.{masks}, "");
        try queueNumeric(conn, .RPL_ENDOFSILELIST, &.{}, "End of SILENCE list");
        return;
    }
    const req = silence.parse(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"SILENCE"}, "Invalid SILENCE mask");
        return;
    };
    var prefix_buf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(conn, &prefix_buf);
    // A per-connection-class `silence` cap (when set) overrides the global
    // advertised SILENCE limit for this owner's adds.
    const silence_cap: usize = if (conn.class_policy.silence != 0)
        conn.class_policy.silence
    else
        self.silence.params.max_masks_per_owner;
    const silence_acct = conn.session.account();
    for (req.slice()) |op| {
        const changed = switch (op.kind) {
            .add => self.silence.addWithLimit(owner, op.mask, silence_cap) catch continue,
            .remove => self.silence.remove(owner, op.mask) catch continue,
        };
        if (!changed) continue;
        // Account-persist so the ignore list survives reconnect / cold restart.
        if (silence_acct) |a| if (self.account_services) |svc| switch (op.kind) {
            .add => svc.silencePersistAdd(a, op.mask) catch {},
            .remove => svc.silencePersistDel(a, op.mask) catch {},
        };
        var line_buf: [default_reply_bytes]u8 = undefined;
        const sign: u8 = if (op.kind == .add) '+' else '-';
        const line = std.fmt.bufPrint(&line_buf, ":{s} SILENCE {c}{s}\r\n", .{ prefix, sign, op.mask }) catch continue;
        try appendToConn(conn, line);
    }
}

/// LISTCHANS — list the registered channels where YOU (your account) hold an
/// access grant, with your level. The durable reverse of `CHANNEL ACCESS LIST`;
/// handy for a "my channels" view in web clients. Requires being identified.
pub fn handleListchans(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    _ = parsed;
    const acct = conn.session.account() orelse {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{"LISTCHANS"}, "You must be identified to list your channels");
        return;
    };
    const svc = self.account_services orelse {
        try queueNumeric(conn, .ERR_UNKNOWNCOMMAND, &.{"LISTCHANS"}, "Account services are unavailable");
        return;
    };
    var count: usize = 0;
    const Ctx = struct { srv: *server_mod.LinuxServer, conn: *ConnState, count: *usize };
    svc.channelsForAccount(acct, Ctx{ .srv = self, .conn = conn, .count = &count }, struct {
        fn cb(c: Ctx, channel: []const u8, level: services_mod.AccessLevel) void {
            var nb: [600]u8 = undefined;
            const line = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :LISTCHANS {s} {s}\r\n", .{ c.srv.serverName(), c.conn.session.displayName(), channel, @tagName(level) }) catch return;
            emitReplyLine(c.conn, line) catch {};
            c.count.* += 1;
        }
    }.cb);
    var eb: [128]u8 = undefined;
    const endl = std.fmt.bufPrint(&eb, ":{s} NOTICE {s} :End of LISTCHANS ({d})\r\n", .{ self.serverName(), conn.session.displayName(), count }) catch return;
    try emitReplyLine(conn, endl);
}

/// CHANBADWORDS <#channel> <ADD|DEL|LIST> [pattern] — per-channel word filter
/// (svc_chanbadwords). Channel operators manage the list; a matching message
/// from a non-op/non-oper member is blocked. Patterns are case-insensitive
/// substrings; the list is durable (survives restart).
pub fn handleChanbadwords(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"CHANBADWORDS"}, "Usage: CHANBADWORDS <#channel> <ADD|DEL|LIST> [pattern]");
        return;
    }
    const params = parsed.paramSlice();
    const channel = params[0];
    const sub = params[1];
    if (self.channelConcealedOrMissing(id, channel, false)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    const svc = self.account_services orelse {
        try queueNumeric(conn, .ERR_UNKNOWNCOMMAND, &.{"CHANBADWORDS"}, "Account services are unavailable");
        return;
    };
    const mm = self.world.memberModes(channel, worldIdFromClient(id)) orelse {
        try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
        return;
    };
    if (!mm.isOperator() and !conn.session.isOper()) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }
    const nick = conn.session.displayName();
    var nb: [600]u8 = undefined;

    if (std.ascii.eqlIgnoreCase(sub, "LIST")) {
        const Ctx = struct { srv: *server_mod.LinuxServer, conn: *ConnState, channel: []const u8 };
        svc.chanBadwordForEach(channel, Ctx{ .srv = self, .conn = conn, .channel = channel }, struct {
            fn cb(c: Ctx, pattern: []const u8) void {
                var b: [600]u8 = undefined;
                const line = std.fmt.bufPrint(&b, ":{s} NOTICE {s} :CHANBADWORDS {s} :{s}\r\n", .{ c.srv.serverName(), c.conn.session.displayName(), c.channel, pattern }) catch return;
                emitReplyLine(c.conn, line) catch {};
            }
        }.cb);
        const endl = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :End of CHANBADWORDS for {s}\r\n", .{ self.serverName(), nick, channel }) catch return;
        try emitReplyLine(conn, endl);
        return;
    }
    if (params.len < 3 or params[2].len == 0) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"CHANBADWORDS"}, "Usage: CHANBADWORDS <#channel> <ADD|DEL> <pattern>");
        return;
    }
    const pattern = params[2];
    if (std.ascii.eqlIgnoreCase(sub, "ADD")) {
        const ok = svc.chanBadwordAdd(channel, pattern) catch false;
        const msg = if (ok) "added" else "rejected (duplicate, too long, or list full)";
        const line = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :CHANBADWORDS {s} {s}: {s}\r\n", .{ self.serverName(), nick, channel, pattern, msg }) catch return;
        try emitReplyLine(conn, line);
        return;
    }
    if (std.ascii.eqlIgnoreCase(sub, "DEL") or std.ascii.eqlIgnoreCase(sub, "REMOVE")) {
        const ok = svc.chanBadwordDel(channel, pattern) catch false;
        const msg = if (ok) "removed" else "not found";
        const line = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :CHANBADWORDS {s} {s}: {s}\r\n", .{ self.serverName(), nick, channel, pattern, msg }) catch return;
        try emitReplyLine(conn, line);
        return;
    }
    try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"CHANBADWORDS"}, "Usage: CHANBADWORDS <#channel> <ADD|DEL|LIST> [pattern]");
}

/// `MEMO <SEND <account> :<msg> | LIST | CLEAR | FORWARD <account>|OFF |
/// IGNORE ADD|DEL|LIST <account>>` — Onyx Server offline mail. SEND stores a message
/// for an account (delivered when it next logs in, following the recipient's
/// forward chain, unless that account ignores the sender — then it is silently
/// dropped); LIST shows the caller's own pending mail; CLEAR discards it;
/// FORWARD sets/clears/queries the caller's auto-forward target; IGNORE manages
/// the caller's blocked-sender list. SEND/FORWARD/IGNORE require login.
pub fn handleMemo(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const sub = if (parsed.param_count >= 1) parsed.paramSlice()[0] else "LIST";
    const me = conn.session.account();

    if (std.ascii.eqlIgnoreCase(sub, "LIST")) {
        const acct = me orelse {
            try self.failReply(conn, "MEMO", "ACCOUNT_REQUIRED", "Log in to read your offline memos");
            return;
        };
        try self.memoList(conn, acct);
        return;
    }
    if (std.ascii.eqlIgnoreCase(sub, "CLEAR")) {
        const acct = me orelse {
            try self.failReply(conn, "MEMO", "ACCOUNT_REQUIRED", "Log in to clear your offline memos");
            return;
        };
        const n = self.clearOfflineMemo(acct);
        var buf: [default_reply_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, "MEMO: Cleared {d} message(s)", .{n}) catch return;
        try self.noticeTo(conn, line);
        const event = std.fmt.bufPrint(&buf, "MEMO cleared account={s} count={d}", .{ acct, n }) catch return;
        self.publishOperEvent(.service, .notice, event) catch {};
        return;
    }
    if (std.ascii.eqlIgnoreCase(sub, "FORWARD")) {
        const acct = me orelse {
            try self.failReply(conn, "MEMO", "ACCOUNT_REQUIRED", "Log in to manage memo forwarding");
            return;
        };
        // No target: report the current forward (or none).
        if (parsed.param_count < 2 or parsed.paramSlice()[1].len == 0) {
            var buf: [192]u8 = undefined;
            const line = if (self.memo_forward.forwardTarget(acct) catch null) |t|
                std.fmt.bufPrint(&buf, "MEMO: Forwarding your offline memos to {s}", .{t}) catch return
            else
                std.fmt.bufPrint(&buf, "MEMO: No forward set", .{}) catch return;
            try self.noticeTo(conn, line);
            return;
        }
        const target = parsed.paramSlice()[1];
        if (std.ascii.eqlIgnoreCase(target, "OFF") or std.ascii.eqlIgnoreCase(target, "NONE")) {
            _ = self.memo_forward.clearForward(acct) catch {};
            try self.noticeTo(conn, "MEMO: forwarding disabled");
            return;
        }
        // Set: the target must be a known account (and never the caller itself).
        if (self.account_services) |svc| {
            _ = svc.accountInfo(target) catch {
                try self.failReply(conn, "MEMO", "ACCOUNT_UNKNOWN", "No such account");
                return;
            };
        }
        self.memo_forward.setForward(acct, target) catch |err| {
            const code: []const u8 = switch (err) {
                error.ForwardCycle => "FORWARD_CYCLE",
                error.TooManyAccounts => "TEMPORARILY_UNAVAILABLE",
                else => "INVALID_ACCOUNT",
            };
            try self.failReply(conn, "MEMO", code, "Could not set forwarding");
            return;
        };
        var buf: [192]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, "MEMO: Forwarding your offline memos to {s}", .{target}) catch return;
        try self.noticeTo(conn, line);
        const event = std.fmt.bufPrint(&buf, "MEMO forward account={s} target={s}", .{ acct, target }) catch return;
        self.publishOperEvent(.service, .notice, event) catch {};
        return;
    }
    if (std.ascii.eqlIgnoreCase(sub, "IGNORE")) {
        const acct = me orelse {
            try self.failReply(conn, "MEMO", "ACCOUNT_REQUIRED", "Log in to manage memo ignores");
            return;
        };
        const action = if (parsed.param_count >= 2) parsed.paramSlice()[1] else "LIST";
        if (std.ascii.eqlIgnoreCase(action, "LIST")) {
            var out: [svc_memo_ignore.DEFAULT_MAX_ENTRIES_PER_ACCOUNT]svc_memo_ignore.Entry = undefined;
            const entries = self.memo_ignore.list(acct, &out) catch out[0..0];
            for (entries) |e| {
                var lb: [192]u8 = undefined;
                const ln = std.fmt.bufPrint(&lb, "MEMO: ignoring {s}", .{e.sender}) catch continue;
                try self.noticeTo(conn, ln);
            }
            var eb: [128]u8 = undefined;
            const end = std.fmt.bufPrint(&eb, "MEMO: End of ignore list ({d})", .{entries.len}) catch return;
            try self.noticeTo(conn, end);
            return;
        }
        const is_add = std.ascii.eqlIgnoreCase(action, "ADD");
        const is_del = std.ascii.eqlIgnoreCase(action, "DEL") or std.ascii.eqlIgnoreCase(action, "REMOVE");
        if (!is_add and !is_del) {
            try self.failReply(conn, "MEMO", "INVALID_SUBCOMMAND", "Use MEMO IGNORE ADD|DEL|LIST <account>");
            return;
        }
        if (parsed.param_count < 3 or parsed.paramSlice()[2].len == 0) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MEMO"}, "Usage: MEMO IGNORE ADD|DEL <account>");
            return;
        }
        const blocked_sender = parsed.paramSlice()[2];
        if (is_add) {
            const added = self.memo_ignore.add(acct, blocked_sender) catch {
                try self.failReply(conn, "MEMO", "INVALID_ACCOUNT", "Could not add ignore");
                return;
            };
            var nb: [192]u8 = undefined;
            const msg = if (added)
                std.fmt.bufPrint(&nb, "MEMO: now ignoring memos from {s}", .{blocked_sender}) catch "MEMO: ignore updated"
            else
                std.fmt.bufPrint(&nb, "MEMO: {s} was already ignored", .{blocked_sender}) catch "MEMO: ignore updated";
            try self.noticeTo(conn, msg);
        } else {
            const removed = self.memo_ignore.remove(acct, blocked_sender) catch false;
            var nb: [192]u8 = undefined;
            const msg = if (removed)
                std.fmt.bufPrint(&nb, "MEMO: no longer ignoring {s}", .{blocked_sender}) catch "MEMO: ignore updated"
            else
                std.fmt.bufPrint(&nb, "MEMO: {s} was not ignored", .{blocked_sender}) catch "MEMO: ignore updated";
            try self.noticeTo(conn, msg);
        }
        return;
    }
    if (std.ascii.eqlIgnoreCase(sub, "SEND")) {
        const from = me orelse {
            try self.failReply(conn, "MEMO", "ACCOUNT_REQUIRED", "Log in to send an offline memo");
            return;
        };
        if (parsed.param_count < 3 or parsed.paramSlice()[2].len == 0) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MEMO"}, "Usage: MEMO SEND <account> :<message>");
            return;
        }
        const to = parsed.paramSlice()[1];
        const text = parsed.paramSlice()[2];
        // The recipient must be a known account (delivery is account-scoped).
        if (self.account_services) |svc| {
            _ = svc.accountInfo(to) catch {
                try self.failReply(conn, "MEMO", "ACCOUNT_UNKNOWN", "No such account");
                return;
            };
        }
        // Recipient memo-ignore: if the addressed account blocks this sender,
        // silently drop — the success reply is unchanged so the block cannot be
        // probed (fail-open if the check itself errors).
        if (!(self.memo_ignore.shouldAccept(to, from) catch true)) {
            try self.noticeTo(conn, "MEMO: message stored for delivery");
            return;
        }
        // Resolve the recipient's forward chain (hop/cycle-bounded). A broken
        // chain falls back to direct delivery rather than refusing the memo.
        const decision = self.memo_forward.resolveDelivery(to) catch svc_memo_forward.ForwardDecision{
            .original_account = to,
            .delivery_account = to,
            .forwarded = false,
            .hops = 0,
        };
        // Direct delivery borrows `to`; a forwarded account borrows the
        // forwarding store. Consume either before changing its owner.
        const delivery = if (decision.forwarded) decision.delivery_account else to;
        // A forward target must itself be a known account.
        if (decision.forwarded) {
            if (self.account_services) |svc| {
                _ = svc.accountInfo(delivery) catch {
                    try self.failReply(conn, "MEMO", "ACCOUNT_UNKNOWN", "Forward target account is unknown");
                    return;
                };
            }
        }
        _ = self.storeOfflineMemo(delivery, from, text, platform.realtimeMillis()) catch |err| {
            const code: []const u8 = switch (err) {
                error.MailboxFull => "MAILBOX_FULL",
                error.MessageInvalid => "INVALID_MESSAGE",
                else => "TEMPORARILY_UNAVAILABLE",
            };
            try self.failReply(conn, "MEMO", code, "Could not deliver offline memo");
            return;
        };
        // Reach: the recipient has no attached session — nudge their
        // browser(s) through Web Push (best-effort; memo holds the DM).
        self.webpushNotify(delivery, from, text);
        self.meshBroadcastMemoPush(delivery, from, text);
        if (decision.forwarded) {
            var fb: [192]u8 = undefined;
            const msg = std.fmt.bufPrint(&fb, "MEMO: message stored (forwarded to {s})", .{delivery}) catch "MEMO: message stored for delivery";
            try self.noticeTo(conn, msg);
        } else {
            try self.noticeTo(conn, "MEMO: message stored for delivery");
        }
        return;
    }
    try self.failReply(conn, "MEMO", "INVALID_SUBCOMMAND", "Use SEND, LIST, CLEAR, FORWARD, or IGNORE");
}

/// WEBPUSH — browser push subscriptions (Onyx "reach you with the tab
/// closed"). The server VAPID key is discovered via ISUPPORT `VAPID=`;
/// lifecycle lands on the Event Spine.
///   SUBSCRIBE <endpoint> <p256dh> <auth>     → store (account-scoped, max 3)
///   UNSUBSCRIBE <endpoint>                   → remove one
///   LIST                                     → NOTICE per stored endpoint
/// Keys are base64url-unpadded exactly as PushSubscription.getKey() gives
/// them. Disabled (no worker) → FAIL, so clients can probe safely.
pub fn handleWebpush(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (self.webpush_worker == null) {
        try self.failReply(conn, "WEBPUSH", "DISABLED", "Web push is not enabled on this server");
        return;
    }
    const sub = if (parsed.param_count >= 1) parsed.paramSlice()[0] else "LIST";

    const acct = conn.session.account() orelse {
        try self.failReply(conn, "WEBPUSH", "ACCOUNT_REQUIRED", "Log in to manage push subscriptions");
        return;
    };
    const svc = self.account_services orelse {
        try self.failReply(conn, "WEBPUSH", "TEMPORARILY_UNAVAILABLE", "Account services are unavailable");
        return;
    };

    if (std.ascii.eqlIgnoreCase(sub, "SUBSCRIBE")) {
        if (parsed.param_count < 4) {
            try self.failReply(conn, "WEBPUSH", "NEED_MORE_PARAMS", "WEBPUSH SUBSCRIBE <endpoint> <p256dh> <auth>");
            return;
        }
        const endpoint = parsed.paramSlice()[1];
        if (!webpush_mod.validEndpoint(endpoint)) {
            try self.failReply(conn, "WEBPUSH", "INVALID_ENDPOINT", "Endpoint must be a well-formed https URL");
            return;
        }
        const ua_public = webpush_mod.decodeKey65(parsed.paramSlice()[2]) catch {
            try self.failReply(conn, "WEBPUSH", "INVALID_KEY", "p256dh must be a base64url P-256 public key");
            return;
        };
        const auth = webpush_mod.decodeAuth16(parsed.paramSlice()[3]) catch {
            try self.failReply(conn, "WEBPUSH", "INVALID_KEY", "auth must be a 16-byte base64url secret");
            return;
        };

        const subs = webpushLoadStrict(self, svc, acct) catch
            return self.failReply(conn, "WEBPUSH", "TEMPORARILY_UNAVAILABLE", "Could not load push subscriptions");
        defer webpush_mod.freeList(self.allocator, subs);
        // Re-subscribing an existing endpoint refreshes its keys in place.
        var replaced = false;
        for (subs) |*existing| {
            if (std.mem.eql(u8, existing.endpoint, endpoint)) {
                existing.ua_public = ua_public;
                existing.auth = auth;
                replaced = true;
                break;
            }
        }
        if (!replaced and subs.len >= webpush_mod.max_subscriptions_per_account) {
            try self.failReply(conn, "WEBPUSH", "TOO_MANY_SUBSCRIPTIONS", "Subscription limit reached — UNSUBSCRIBE one first");
            return;
        }
        if (replaced) {
            self.webpushStore(svc, acct, subs) catch
                return self.failReply(conn, "WEBPUSH", "TEMPORARILY_UNAVAILABLE", "Could not store push subscription");
        } else {
            const ep_owned = self.allocator.dupe(u8, endpoint) catch
                return self.failReply(conn, "WEBPUSH", "TEMPORARILY_UNAVAILABLE", "Could not store push subscription");
            defer self.allocator.free(ep_owned);
            const grown = std.mem.concat(self.allocator, webpush_mod.Subscription, &.{ subs, &.{.{ .endpoint = ep_owned, .ua_public = ua_public, .auth = auth }} }) catch {
                return self.failReply(conn, "WEBPUSH", "TEMPORARILY_UNAVAILABLE", "Could not store push subscription");
            };
            defer self.allocator.free(grown);
            self.webpushStore(svc, acct, grown) catch
                return self.failReply(conn, "WEBPUSH", "TEMPORARILY_UNAVAILABLE", "Could not store push subscription");
        }
        try self.noticeTo(conn, "WEBPUSH: subscription stored");
        // Subscription lifecycle rides the Event Spine (oper-observable).
        var eb: [192]u8 = undefined;
        const ev = std.fmt.bufPrint(&eb, "WEBPUSH: {s} subscribed a push endpoint", .{acct}) catch "WEBPUSH: subscription stored";
        self.publishOperEventSubject(.service, .notice, ev, acct) catch {};
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "UNSUBSCRIBE")) {
        if (parsed.param_count < 2) {
            try self.failReply(conn, "WEBPUSH", "NEED_MORE_PARAMS", "WEBPUSH UNSUBSCRIBE <endpoint>");
            return;
        }
        const endpoint = parsed.paramSlice()[1];
        const subs = webpushLoadStrict(self, svc, acct) catch
            return self.failReply(conn, "WEBPUSH", "TEMPORARILY_UNAVAILABLE", "Could not load push subscriptions");
        defer webpush_mod.freeList(self.allocator, subs);
        var kept: [webpush_mod.max_subscriptions_per_account]webpush_mod.Subscription = undefined;
        var n: usize = 0;
        for (subs) |existing| {
            if (std.mem.eql(u8, existing.endpoint, endpoint)) continue;
            if (n < kept.len) {
                kept[n] = existing;
                n += 1;
            }
        }
        if (n == subs.len) {
            try self.failReply(conn, "WEBPUSH", "NOT_SUBSCRIBED", "No such subscription");
            return;
        }
        self.webpushStore(svc, acct, kept[0..n]) catch
            return self.failReply(conn, "WEBPUSH", "TEMPORARILY_UNAVAILABLE", "Could not remove push subscription");
        try self.noticeTo(conn, "WEBPUSH: subscription removed");
        var eb: [192]u8 = undefined;
        const ev = std.fmt.bufPrint(&eb, "WEBPUSH: {s} removed a push endpoint", .{acct}) catch "WEBPUSH: subscription removed";
        self.publishOperEventSubject(.service, .notice, ev, acct) catch {};
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "LIST")) {
        const subs = webpushLoad(self, svc, acct);
        defer webpush_mod.freeList(self.allocator, subs);
        for (subs) |existing| {
            var buf: [default_reply_bytes]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "WEBPUSH: {s}", .{existing.endpoint}) catch continue;
            try self.noticeTo(conn, msg);
        }
        var buf: [default_reply_bytes]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "WEBPUSH: {d} subscription(s)", .{subs.len}) catch return;
        try self.noticeTo(conn, msg);
        return;
    }

    try self.failReply(conn, "WEBPUSH", "INVALID_SUBCOMMAND", "Use SUBSCRIBE, UNSUBSCRIBE, or LIST");
}

/// Load an account's stored subscriptions (empty on any failure).
pub fn webpushLoad(self: anytype, svc: *services_mod.Services, account: []const u8) []webpush_mod.Subscription {
    const blob = svc.webpushGetAlloc(self.allocator, account) orelse return &.{};
    defer self.allocator.free(blob);
    return webpush_mod.decodeList(self.allocator, blob) catch &.{};
}

/// Mutation reads must distinguish absence from failed or malformed state.
pub fn webpushLoadStrict(self: anytype, svc: *services_mod.Services, account: []const u8) ![]webpush_mod.Subscription {
    const blob = (try svc.webpushGetAllocStrict(self.allocator, account)) orelse return &.{};
    defer {
        std.crypto.secureZero(u8, blob);
        self.allocator.free(blob);
    }
    if (blob.len == 0 or blob.len > services_mod.Services.webpush_value_max) return error.InvalidRecord;
    const subs = try webpush_mod.decodeList(self.allocator, blob);
    errdefer {
        for (subs) |*sub| std.crypto.secureZero(u8, &sub.auth);
        webpush_mod.freeList(self.allocator, subs);
    }
    if (subs.len == 0 or subs.len > webpush_mod.max_subscriptions_per_account) return error.InvalidRecord;
    for (subs, 0..) |sub, index| {
        if (!webpush_mod.validEndpoint(sub.endpoint)) return error.InvalidRecord;
        for (subs[0..index]) |previous| if (std.mem.eql(u8, previous.endpoint, sub.endpoint)) return error.InvalidRecord;
    }
    return subs;
}

/// Success follows the accepted durable replacement, including an empty list.
/// ACTIVITY SUBSCRIBE|UNSUBSCRIBE <#channel> — opt in/out of a channel's
/// real-time activity stream (#33). A subscriber must be a channel member.
pub fn handleActivity(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACTIVITY"}, "Not enough parameters");
        return;
    }
    const sub = parsed.paramSlice()[0];
    const channel = parsed.paramSlice()[1];
    if (!world_model.isChannelName(channel)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    const cid = monitorIdFromClient(id);
    if (std.ascii.eqlIgnoreCase(sub, "SUBSCRIBE")) {
        if (self.channelConcealedOrMissing(id, channel, false)) {
            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return;
        }
        if (!self.world.isMember(channel, worldIdFromClient(id))) {
            try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
            return;
        }
        _ = self.activity_subs.subscribe(channel, cid) catch {
            try self.noticeTo(conn, "ACTIVITY: subscription limit reached");
            return;
        };
        var buf: [default_reply_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, "Subscribed to activity on {s}", .{channel}) catch return;
        try self.noticeTo(conn, line);
    } else if (std.ascii.eqlIgnoreCase(sub, "UNSUBSCRIBE")) {
        _ = self.activity_subs.unsubscribe(channel, cid);
        var buf: [default_reply_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, "Unsubscribed from activity on {s}", .{channel}) catch return;
        try self.noticeTo(conn, line);
    } else if (std.ascii.eqlIgnoreCase(sub, "TALLY")) {
        if (parsed.param_count < 3) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACTIVITY"}, "Not enough parameters");
            return;
        }
        if (self.channelConcealedOrMissing(id, channel, conn.session.isOper())) {
            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return;
        }
        if (!conn.session.isOper() and !self.world.isMember(channel, worldIdFromClient(id))) {
            try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
            return;
        }
        const target = parsed.paramSlice()[2];
        var tally_buf: [512]u8 = undefined;
        const tally = self.activity_subs.reactionTally(channel, cid, target, &tally_buf) catch |err| switch (err) {
            error.NotSubscribed => {
                try self.noticeTo(conn, "ACTIVITY: not subscribed");
                return;
            },
            error.NoSpaceLeft => return,
        };
        try self.noticeTo(conn, tally);
    } else {
        try self.noticeTo(conn, "ACTIVITY: expected SUBSCRIBE, UNSUBSCRIBE, or TALLY");
    }
}
