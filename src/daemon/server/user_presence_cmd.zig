// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! User presence, redaction/editing, nick/away/oper authority, holds, and login helpers
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");
const messaging_cmd = @import("messaging_cmd.zig");
const auditorium = server_mod.auditorium;
const auditoriumRank = server_mod.LinuxServer.auditoriumRank;

const clientPrefix = server_mod.clientPrefix;
const emitReplyLine = server_mod.emitReplyLine;
const formatMessage = server_mod.formatMessage;
const hasSep = server_mod.hasSep;
const hostPresentationDigest = server_mod.LinuxServer.hostPresentationDigest;
const init = server_mod.LinuxServer.init;
const isValidNick = server_mod.isValidNick;
const membershipIdentityOf = server_mod.LinuxServer.membershipIdentityOf;
const observeSubject = server_mod.LinuxServer.observeSubject;
const queueNumeric = server_mod.queueNumeric;
const recordHostPresentation = server_mod.LinuxServer.recordHostPresentation;
const serverAccessReason = server_mod.LinuxServer.serverAccessReason;
const setPresentedHost = server_mod.LinuxServer.setPresentedHost;
const slotClientId = server_mod.LinuxServer.slotClientId;
const utf8TruncateBytes = server_mod.LinuxServer.utf8TruncateBytes;
const writeFileAbs = server_mod.writeFileAbs;

const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const ConnState = server_mod.ConnState;
const MsgTags = server_mod.LinuxServer.MsgTags;
const PreparedMonitorTransition = server_mod.PreparedMonitorTransition;
const Server = server_mod.Server;
const account_register = server_mod.account_register;
const bot_grant_snapshot = server_mod.bot_grant_snapshot;
const chanstats_mod = server_mod.chanstats_mod;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const client_model = server_mod.client_model;
const cloak = server_mod.cloak;
const default_reply_bytes = server_mod.default_reply_bytes;
const dispatch = server_mod.dispatch;
const event_spine = server_mod.event_spine;
const first_hold = server_mod.first_hold;
const idFromToken = server_mod.idFromToken;
const ident_utf8 = server_mod.ident_utf8;
const irc_line = server_mod.irc_line;
const ircx_prop_store = server_mod.ircx_prop_store;
const ircx_saccess = server_mod.ircx_saccess;
const list = server_mod.list;
const moderation_undo = server_mod.moderation_undo;
const monitor = server_mod.monitor;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const msgedit = server_mod.msgedit;
const msgid_mod = server_mod.msgid_mod;
const node_identity = server_mod.node_identity;
const oper_cmd = server_mod.oper_cmd;
const oper_cred_share = server_mod.oper_cred_share;
const oper_mod = server_mod.oper_mod;
const oper_session_provenance = server_mod.oper_session_provenance;
const platform = server_mod.platform;
const protocol_inventory = server_mod.protocol_inventory;
const serverTimeValue = server_mod.serverTimeValue;
const services_mod = server_mod.services_mod;
const silence = server_mod.silence;
const slash_cmd = server_mod.slash_cmd;
const srvLog = server_mod.srvLog;
const trace = server_mod.trace;
const usermode = server_mod.usermode;
const warden = server_mod.warden;
const who = server_mod.who;
const worldIdFromClient = server_mod.worldIdFromClient;
const world_model = server_mod.world_model;

pub fn handleRedact(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.hasCap(.message_redaction)) {
        try self.failReply(conn, "REDACT", "NEED_REGISTRATION", "You must negotiate the draft/message-redaction capability");
        return;
    }
    if (parsed.param_count < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"REDACT"}, "Not enough parameters");
        return;
    }
    const target = parsed.paramSlice()[0];
    const msgid = parsed.paramSlice()[1];
    const reason = if (parsed.param_count >= 3) parsed.paramSlice()[2] else null;
    if (world_model.isChannelName(target)) {
        if (self.channelConcealedOrMissing(id, target, false)) {
            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
            return;
        }
        const mm = self.world.memberModes(target, worldIdFromClient(id)) orelse {
            try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{target}, "You're not on that channel");
            return;
        };
        const original = self.historyMessageByMsgid(target, msgid) orelse {
            try self.failReply(conn, "REDACT", "UNKNOWN_MSGID", "Unknown message id");
            return;
        };
        if (!mm.isOperator() and !conn.session.isOper() and !self.isHistoryMessageAuthor(conn, original)) {
            try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{target}, "You're not channel operator");
            return;
        }
        self.history.redact(target, msgid) catch |err| switch (err) {
            error.NotFound, error.InvalidTarget => {
                try self.failReply(conn, "REDACT", "UNKNOWN_MSGID", "Unknown message id");
                return;
            },
            else => return err,
        };
        _ = self.search_index.remove(msgid);
        var proof_reason_buf: [default_reply_bytes]u8 = undefined;
        var redaction_reason: ?[]const u8 = reason;
        if (conn.session.isOper() or mm.isOperator()) {
            var audit_target_buf: [320]u8 = undefined;
            const audit_target = std.fmt.bufPrint(&audit_target_buf, "{s} {s}", .{ target, msgid }) catch target;
            const audit_reason = reason orelse "REDACT";
            const proof_id = self.recordOperAudit(conn.session.displayName(), .redact, audit_target, audit_reason);
            var event_buf: [default_reply_bytes]u8 = undefined;
            const event_note = if (proof_id) |pid|
                std.fmt.bufPrint(&event_buf, "REDACT {s} {s} proof={s}", .{ target, msgid, pid[0..] }) catch return
            else
                std.fmt.bufPrint(&event_buf, "REDACT {s} {s}", .{ target, msgid }) catch return;
            self.publishOperEvent(.oper_action, .notice, event_note) catch {};
            if (proof_id) |pid| {
                redaction_reason = if (reason) |r|
                    std.fmt.bufPrint(&proof_reason_buf, "{s} proof={s}", .{ r, pid[0..] }) catch r
                else
                    std.fmt.bufPrint(&proof_reason_buf, "proof={s}", .{pid[0..]}) catch null;
            }
        }
        var prefix_buf: ClientPrefixBuffer = undefined;
        const sender_prefix = clientPrefix(conn, &prefix_buf);
        var msg_buf: [default_reply_bytes]u8 = undefined;
        const msg = try formatMessage(&msg_buf, sender_prefix, "REDACT", &.{ target, msgid }, redaction_reason);
        try self.broadcastChannelCap(target, msg, .message_redaction, null);
        self.meshBroadcastChannelRedact(target, msgid, sender_prefix, redaction_reason orelse "");
        return;
    }

    // DM target: only the original author may redact their direct message.
    var key_buf: [320]u8 = undefined;
    const store_target = self.historyKeyForTarget(conn, target, &key_buf);
    const original = self.historyMessageByMsgid(store_target, msgid) orelse {
        try self.failReply(conn, "REDACT", "UNKNOWN_MSGID", "Unknown message id");
        return;
    };
    if (!self.isHistoryMessageAuthor(conn, original)) {
        try self.failReply(conn, "REDACT", "PERMISSION_DENIED", "Only the original sender may redact a direct message");
        return;
    }
    self.history.redact(store_target, msgid) catch |err| switch (err) {
        error.NotFound, error.InvalidTarget => {
            try self.failReply(conn, "REDACT", "UNKNOWN_MSGID", "Unknown message id");
            return;
        },
        else => return err,
    };
    _ = self.search_index.remove(msgid);
    var prefix_buf: ClientPrefixBuffer = undefined;
    const sender_prefix = clientPrefix(conn, &prefix_buf);
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const msg = try formatMessage(&msg_buf, sender_prefix, "REDACT", &.{ target, msgid }, reason);
    var tag_buf: [48]u8 = undefined;
    const time_tag = server_mod.serverTimeTag(&tag_buf);
    if (self.world.findNick(target)) |recipient| {
        const rid = clientIdFromWorld(recipient);
        if (!rid.eql(id)) {
            if (self.connFor(rid)) |rconn| {
                if (rconn.session.hasCap(.message_redaction)) self.deliverTimed(rid, time_tag, msg) catch {};
            }
        }
    }
    self.deliverTimed(id, time_tag, msg) catch {};
}

/// EDIT <target> <msgid> :text — draft/message-editing. Only the original
/// sender may edit a message; channel operators cannot edit other users'
/// messages. The history ring is updated so CHATHISTORY replays the new text.
pub fn handleEdit(self: anytype, id: client_model.ClientId, conn: *ConnState, line: []const u8) !void {
    if (!conn.session.hasCap(.message_editing)) {
        try self.failReply(conn, "EDIT", "NEED_REGISTRATION", "You must negotiate the draft/message-editing capability");
        return;
    }
    const edit = msgedit.parseEditCommand(line) catch |err| {
        const reason: []const u8 = switch (err) {
            error.MissingTarget, error.MissingMsgid, error.MissingEditBody => "Missing EDIT parameters",
            else => "Invalid EDIT parameters",
        };
        try self.failReply(conn, "EDIT", "INVALID_PARAMS", reason);
        return;
    };

    if (messaging_cmd.senderSilenced(self, conn)) return;
    if (world_model.isChannelName(edit.target) and self.channelConcealedOrMissing(id, edit.target, false)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{edit.target}, "No such channel");
        return;
    }
    if (!try messaging_cmd.messageContentGates(self, id, conn, "EDIT", edit.target, edit.text, false)) return;

    var key_buf: [320]u8 = undefined;
    const store_target = self.historyKeyForTarget(conn, edit.target, &key_buf);
    if (world_model.isChannelName(edit.target)) {
        if (!self.world.isMember(edit.target, worldIdFromClient(id))) {
            try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{edit.target}, "You're not on that channel");
            return;
        }
        if (self.botChannelSpeakDenied(conn, edit.target)) {
            try queueNumeric(conn, .ERR_CANNOTSENDTOCHAN, &.{edit.target}, "Cannot send to channel (bot grant)");
            return;
        }
        if (self.channelEncryptionPolicy(edit.target) == .required and !server_mod.e2ee_policy.isCanonicalRoomEnvelope(edit.text)) {
            try self.messageFailReply(conn, "EDIT", "E2EE_REQUIRED", edit.target, "Channel requires encrypted messages");
            return;
        }
        if (try self.channelSpeechGate(id, conn, edit.target, edit.target, edit.text, false, 0, false) != .allow) return;
    } else if (self.world.findNick(edit.target)) |recipient| {
        const rid = clientIdFromWorld(recipient);
        if (self.connFor(rid)) |rconn| {
            if (!try messaging_cmd.dmRecipientAllowed(self, id, conn, rid, rconn, edit.target, "EDIT", edit.text, false)) return;
        }
    } else {
        try queueNumeric(conn, .ERR_NOSUCHNICK, &.{edit.target}, "No such nick");
        return;
    }

    const original = self.historyMessageByMsgid(store_target, edit.msgid) orelse {
        try self.failReply(conn, "EDIT", "UNKNOWN_MSGID", "Unknown message id");
        return;
    };
    var current_prefix_buf: ClientPrefixBuffer = undefined;
    const current_prefix = clientPrefix(conn, &current_prefix_buf);
    if (!self.isHistoryMessageAuthor(conn, original)) {
        try self.failReply(conn, "EDIT", "PERMISSION_DENIED", "Only the original sender may edit a message");
        return;
    }

    self.history.edit(store_target, edit.msgid, edit.text) catch {
        try self.failReply(conn, "EDIT", "EDIT_FAILED", "Could not edit message");
        return;
    };
    // Re-index the new body so SEARCH matches the edited text, not the old
    // one. `index` first removes the msgid's prior words, then re-tokenizes.
    self.search_index.index(edit.msgid, edit.text) catch {};

    var msg_buf: [default_reply_bytes]u8 = undefined;
    const msg = try formatMessage(&msg_buf, current_prefix, "PRIVMSG", &.{edit.target}, edit.text);
    var edit_tags_buf: [msgid_mod.id_len + 64]u8 = undefined;
    const edit_tags = std.fmt.bufPrint(&edit_tags_buf, "+draft/edit={s};+draft/revision=1", .{edit.msgid}) catch return;
    var time_buf: [40]u8 = undefined;
    const tags = MsgTags{
        .time_value = serverTimeValue(&time_buf),
        .account = conn.session.account(),
        .client_tags = edit_tags,
        .msgid = edit.msgid,
    };
    if (world_model.isChannelName(edit.target)) {
        try self.broadcastChannelTaggedCap(edit.target, tags, msg, .message_editing, null);
        self.meshBroadcastChannelEdit(edit.target, edit.msgid, current_prefix, conn.session.account() orelse "", edit.text);
    } else if (self.world.findNick(edit.target)) |recipient| {
        const rid = clientIdFromWorld(recipient);
        if (self.connFor(rid)) |rconn| {
            if (rconn.session.hasCap(.message_editing)) try self.deliverTagged(rid, tags, msg);
        }
        try self.deliverTagged(id, tags, msg);
    }
}

pub fn handleNickChange(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1 or parsed.paramSlice()[0].len == 0) {
        try queueNumeric(conn, .ERR_NONICKNAMEGIVEN, &.{}, "No nickname given");
        return;
    }
    const newnick = parsed.paramSlice()[0];
    if (!self.isValidNickCached(newnick)) {
        const shown = if (ident_utf8.containsIdentifierSpoof(newnick)) "*" else newnick;
        try queueNumeric(conn, .ERR_ERRONEUSNICKNAME, &.{shown}, "Erroneous nickname");
        return;
    }
    if (self.registeredNickRequiresAuthentication(conn, newnick)) {
        try queueNumeric(conn, .ERR_ERRONEUSNICKNAME, &.{newnick}, "Nickname is registered; authenticate as this account before using it");
        return;
    }
    if (self.saccess.matchNick(newnick)) |entry| {
        try queueNumeric(conn, .ERR_ERRONEUSNICKNAME, &.{newnick}, serverAccessReason(entry, "Nickname blocked by SACCESS"));
        return;
    }
    if (self.nickReservationBlocks(conn, newnick)) |entry| {
        try queueNumeric(conn, .ERR_ERRONEUSNICKNAME, &.{newnick}, serverAccessReason(entry, "Nickname is reserved"));
        return;
    }
    // Snapshot the old nick into a stack buffer: displayName() borrows the
    // session's inline nick buffer, which setNick() overwrites below — so the
    // post-setNick MONITOR transition must read this copy, not the alias.
    var old_buf: [64]u8 = undefined;
    const old_slice = conn.session.displayName();
    @memcpy(old_buf[0..old_slice.len], old_slice);
    const old = old_buf[0..old_slice.len];
    if (std.mem.eql(u8, old, newnick)) return; // no-op
    const new_was_announced_online = self.monitor.isOnline(newnick);

    // Resolve the local attachments of this reusable logical-session token
    // before applying identity-wide policy. NICK mutates the logical
    // identity, so a sibling membership cannot be used to bypass +N.
    var logical_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer logical_ids.deinit(self.allocator);
    try self.collectExactLogicalClients(id, conn, &logical_ids);
    var logical_world_ids: std.ArrayList(world_model.ClientId) = .empty;
    defer logical_world_ids.deinit(self.allocator);
    try self.exactWorldIds(logical_ids.items, &logical_world_ids);
    const old_remains_announced_online = localRenderedNickOccupiedExcept(self, old, logical_ids.items);
    var monitor_plan: ?PreparedMonitorTransition = null;
    defer if (monitor_plan) |*plan| plan.deinit(self.allocator);
    if (std.ascii.eqlIgnoreCase(old, newnick)) {
        try self.monitor.reserveOnlineTransition(old, newnick, true, new_was_announced_online);
    } else {
        monitor_plan = try prepareMonitorOccupancyTransition(
            self,
            old,
            newnick,
            new_was_announced_online,
        );
    }

    // +N no-nick: a non-op member of any +N channel may not change nick.
    // Server opers bypass. Evaluate the complete exact-token membership
    // union rather than only the socket which issued NICK.
    if (!conn.session.isOper()) {
        var nit = self.world.channels.iterator();
        while (nit.next()) |entry| {
            if (!self.world.channelHasFlag(entry.key_ptr.*, .no_nick)) continue;
            var blocked = false;
            for (logical_world_ids.items) |logical_wid| {
                if (!entry.value_ptr.members.contains(logical_wid)) continue;
                const mm = self.world.memberModes(entry.key_ptr.*, logical_wid) orelse world_model.MemberModes.empty();
                if (!mm.isOperator()) {
                    blocked = true;
                    break;
                }
            }
            if (blocked) {
                var nb: [default_reply_bytes]u8 = undefined;
                const note = std.fmt.bufPrint(&nb, ":{s} NOTICE {s} :Cannot change nick while on {s} (+N)\r\n", .{ self.serverName(), old, entry.key_ptr.* }) catch return;
                try emitReplyLine(conn, note);
                return;
            }
        }
    }

    // Nick delay: refuse changing to a nick held against reuse (unless oper /
    // exempt / the held account's owner reclaiming). Checked before the world
    // register, which would otherwise succeed for a freed-but-held nick.
    if (self.nickDelayBlocks(conn, newnick)) {
        try queueNumeric(conn, .ERR_UNAVAILRESOURCE, &.{newnick}, "Nick is held (nick delay); try again shortly");
        return;
    }

    // Everything needed to render and route the identity-wide event must be
    // ready before the World nick transaction. A formatting/allocation
    // failure therefore cannot leave World resolving a nick that ConnState
    // has not adopted.
    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const old_prefix = clientPrefix(conn, &prefix_buf);
    const msg = try formatMessage(&msg_buf, old_prefix, "NICK", &.{}, newnick);
    var nick_recipients: std.ArrayList(client_model.ClientId) = .empty;
    defer nick_recipients.deinit(self.allocator);
    try self.collectExactLogicalNickRecipients(logical_ids.items, &nick_recipients);

    // Reserve the new nick (frees the old mapping for this client).
    // Account-aware same-nick allowance (mirrors registerConnNick): if this
    // SASL-authed client changes to a nick already held by another LOCAL
    // connection on the SAME account, attach to it rather than 433 — the
    // existing holder keeps world ownership; this conn shares the nick. We
    // skip re-registering the world nick (which would collide) but still
    // rewrite the session nick and surface the local NICK line below so the
    // client sees its requested nick took effect.
    const registry_id = self.existingExactWorldOwner(logical_ids.items);
    const registry_wid = worldIdFromClient(registry_id);
    var shared_same_account = false;
    _ = self.world.replaceExactSessionNickOwner(newnick, registry_wid, logical_world_ids.items) catch |err| switch (err) {
        error.NickInUse => {
            if (self.world.findNick(newnick)) |foreign_owner| {
                if (conn.session.account()) |acct| {
                    if (self.nickHeldBySameAccount(newnick, acct, registry_wid)) {
                        _ = self.world.relinquishExactSessionNickOwners(
                            newnick,
                            foreign_owner,
                            logical_world_ids.items,
                        ) catch |relinquish_err| switch (relinquish_err) {
                            error.NickInUse, error.InvalidOwnerSet => {
                                try queueNumeric(conn, .ERR_NICKNAMEINUSE, &.{newnick}, "Nickname is already in use");
                                return;
                            },
                            else => return relinquish_err,
                        };
                        shared_same_account = true;
                    }
                }
            }
            if (!shared_same_account) {
                try queueNumeric(conn, .ERR_NICKNAMEINUSE, &.{newnick}, "Nickname is already in use");
                return;
            }
        },
        else => return err,
    };
    // World has reserved the new identity, so the rename can no longer be
    // rejected as a collision. Retire every old-nick physical publisher
    // before mutating ConnState or delivering NICK; fresh media JOIN and
    // E2EE-HANDSHAKE are required under the new nick.
    self.retireLogicalMediaBeforeNickMutation(logical_ids.items);
    // The nick is now this client's: clear any hold an oper / exempt class
    // bypassed so a later sweep cannot evict a stale entry for a live nick.
    if (self.config.nick_delay_ms != 0 and !shared_same_account) self.nick_delay.release(newnick);

    // Record the old identity, then rewrite the session nick.
    self.recordWhowas(conn);
    for (logical_ids.items) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        logical_conn.session.setNick(newnick) catch unreachable; // validated above, <= NICKLEN/storage
    }
    self.moveNickMetadata(old, newnick, shared_same_account);
    // Publish the exact-token snapshot before any negotiated-v2
    // compatibility NICKCHANGE. If publication cannot complete, the dirty
    // token retries later and receiver-side Store projection surfaces the
    // rename; legacy links may still receive the immediate sidecar.
    const v2_authority_ready = self.commitPortableSessionMutation(id, conn);

    // Deliver to self + every common-channel member (dedup, except self once).
    self.deliverLogicalNickEvent(nick_recipients.items, msg);

    // draft/event-playback: record the rename as a NICK event into each channel
    // the user is in. Body is `:newnick` so it replays exactly like the live
    // broadcast (`:oldnick NICK :newnick`), with the OLD prefix.
    var nick_body_buf: [64]u8 = undefined;
    const nick_body = std.fmt.bufPrint(&nick_body_buf, ":{s}", .{newnick}) catch newnick;
    var logical_channels = self.world.channels.iterator();
    while (logical_channels.next()) |entry| {
        var belongs = false;
        var highest_rank = auditorium.Rank.regular;
        for (logical_ids.items) |logical_id| {
            const lwid = worldIdFromClient(logical_id);
            if (entry.value_ptr.members.get(lwid)) |mm| {
                belongs = true;
                const r = auditoriumRank(mm);
                if (@backingInt(r) > @backingInt(highest_rank)) highest_rank = r;
            }
        }
        if (!belongs) continue;
        if (self.world.channelHasExtFlag(entry.key_ptr.*, .auditorium) and
            !auditorium.shouldRelayJoinPart(highest_rank)) continue;
        self.recordHistoryEventSender(entry.key_ptr.*, old_prefix, "NICK", nick_body);
    }

    // Propagate the nick change across the mesh so remote members rename the
    // user and see a live NICK line (identity is nick-independent).
    if (!conn.session_mesh_announce_pending)
        self.announceNickChange(old, newnick, membershipIdentityOf(conn), v2_authority_ready);
    if (!std.ascii.eqlIgnoreCase(old, newnick) and !self.nickIsLiveLocal(old))
        self.publishWhoisGone(conn, old);
    self.publishWhoisProfile(conn, true);
    // After the mesh NICK: peers re-key this user's public METADATA.
    self.publishUserMetadataAll(conn);
    // Re-stamp the mesh-claim HLC: changing nick is a fresh claim assertion, so
    // a same-account ghost on another node loses to this newer claim.
    const nick_hlc = self.nextMeshHlc();
    for (logical_ids.items) |logical_id| {
        if (self.connFor(logical_id)) |logical_conn| logical_conn.mesh_nick_hlc = nick_hlc;
    }

    // MONITOR follows physical occupancy, not one token's rename. A
    // distinct-token same-nick attachment keeps the old identity online;
    // an already-online target must not receive a duplicate 730.
    if (std.ascii.eqlIgnoreCase(old, newnick)) {
        self.monitor.transitionOnlineSilent(old, newnick, true) catch {};
    } else {
        applyPreparedMonitorOccupancyTransition(
            self,
            &monitor_plan.?,
            old,
            newnick,
            old_remains_announced_online,
            new_was_announced_online,
        ) catch {};
    }

    // OBSERVE: push a nick-change record (detail = "-> <new>"); the subject's
    // session now carries the new nick, so report the new identity + change.
    var dbuf: [80]u8 = undefined;
    const detail = std.fmt.bufPrint(&dbuf, "<- {s}", .{old}) catch "";
    self.notifyObservers(.nick, observeSubject(conn, detail));
    try self.publishUserNickEvent(old_prefix, newnick);

    // Nick protection: a newly-taken registered nick (while unauthenticated)
    // starts the grace timer; the sweep enforces a Guest rename on expiry.
    for (logical_ids.items) |logical_id| {
        if (self.connFor(logical_id)) |logical_conn| self.evaluateNickProtection(logical_conn);
    }
}

pub fn localRenderedNickOccupiedExcept(
    self: anytype,
    nick: []const u8,
    excluded: []const client_model.ClientId,
) bool {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, slot_index| {
            if (!slot.occupied) continue;
            const candidate_id = slotClientId(reactor, slot_index, slot.gen);
            var skip = false;
            for (excluded) |excluded_id| {
                if (candidate_id.eql(excluded_id)) {
                    skip = true;
                    break;
                }
            }
            if (skip) continue;
            const candidate = &slot.value;
            if (candidate.closing or candidate.s2s != null or candidate.s2s_secured != null or
                !candidate.session.registered()) continue;
            const display = candidate.session.displayName();
            if (std.mem.eql(u8, display, "*")) continue;
            if (std.ascii.eqlIgnoreCase(display, nick)) return true;
        }
    }
    return false;
}

/// MONITOR notify for a nick change: old offline, new online, WITHOUT
/// dropping the client's own subscriptions (unlike a disconnect).
pub fn monitorTransition(self: anytype, old: []const u8, new: []const u8) !void {
    if (std.ascii.eqlIgnoreCase(old, new)) {
        try self.monitor.transitionOnlineSilent(old, new, true);
        return;
    }
    try monitorOccupancyTransition(self, old, new, false, false);
}

pub fn monitorOccupancyTransition(
    self: anytype,
    old: []const u8,
    new: []const u8,
    old_remains_online: bool,
    new_was_announced_online: bool,
) !void {
    var plan = try prepareMonitorOccupancyTransition(self, old, new, new_was_announced_online);
    defer plan.deinit(self.allocator);
    try applyPreparedMonitorOccupancyTransition(
        self,
        &plan,
        old,
        new,
        old_remains_online,
        new_was_announced_online,
    );
}

pub fn prepareMonitorOccupancyTransition(
    self: anytype,
    old: []const u8,
    new: []const u8,
    new_was_announced_online: bool,
) !PreparedMonitorTransition {
    // Prepare for the conservative case where old really goes offline. A
    // World rename can reveal another old-nick owner and suppress those
    // replies later; excess capacity is harmless, missing capacity is not.
    const old_watchers = self.monitor.watcherCount(old);
    const new_watchers = if (new_was_announced_online) 0 else self.monitor.watcherCount(new);
    const reply_count = std.math.add(usize, old_watchers, new_watchers) catch return error.OutOfMemory;
    const exact_storage_len = std.math.add(
        usize,
        std.math.mul(usize, old_watchers, old.len) catch return error.OutOfMemory,
        std.math.mul(usize, new_watchers, new.len) catch return error.OutOfMemory,
    ) catch return error.OutOfMemory;
    var plan = PreparedMonitorTransition{
        .reply_count = reply_count,
        .storage_len = exact_storage_len,
    };
    errdefer plan.deinit(self.allocator);
    if (reply_count > plan.inline_replies.len)
        plan.allocated_replies = try self.allocator.alloc(monitor.MonitorReply, reply_count);
    if (exact_storage_len > plan.inline_storage.len)
        plan.allocated_storage = try self.allocator.alloc(u8, exact_storage_len);
    // Never rely on removing old to supply the new hash slot: the eventual
    // occupancy decision is allowed to preserve old after World reveals a
    // shadowed owner.
    try self.monitor.reserveOnlineTransition(old, new, true, new_was_announced_online);
    return plan;
}

pub fn applyPreparedMonitorOccupancyTransition(
    self: anytype,
    plan: *PreparedMonitorTransition,
    old: []const u8,
    new: []const u8,
    old_remains_online: bool,
    new_was_announced_online: bool,
) !void {
    var sink = monitor.MonitorReplySink{ .replies = plan.replies(), .storage = plan.storage() };
    if (!old_remains_online) try self.monitor.setOffline(old, &sink);
    if (!new_was_announced_online) try self.monitor.setOnline(new, &sink);
    try self.flushMonitorReplies(&sink);
}

/// AWAY [:message] — RFC 1459 / IRCv3 away-notify. A parameter sets the away
/// message (RPL_NOWAWAY 306); a bare AWAY clears it (RPL_UNAWAY 305). When
/// the away-notify cap is negotiated by peers, an `AWAY` state change is
/// announced to all common-channel members.
pub fn handleAway(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    // Cap the away reason at the configured AWAYLEN (advertised in ISUPPORT),
    // truncated on a UTF-8 codepoint boundary so it stays valid under UTF8ONLY.
    const reason: ?[]const u8 = if (parsed.param_count >= 1 and parsed.paramSlice()[0].len != 0)
        utf8TruncateBytes(parsed.paramSlice()[0], self.config.awaylen)
    else
        null;

    var logical_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer logical_ids.deinit(self.allocator);
    try self.collectAttachedExactTokenClients(id, conn, &logical_ids);

    if (reason) |text| {
        for (logical_ids.items) |logical_id| {
            const logical_conn = self.connFor(logical_id) orelse continue;
            logical_conn.session.setAway(text);
        }
    } else {
        for (logical_ids.items) |logical_id| {
            const logical_conn = self.connFor(logical_id) orelse continue;
            logical_conn.session.clearAway();
        }
    }

    _ = self.commitPortableSessionMutation(id, conn);
    if (reason != null) {
        queueNumeric(conn, .RPL_NOWAWAY, &.{}, "You have been marked as being away") catch {};
    } else {
        queueNumeric(conn, .RPL_UNAWAY, &.{}, "You are no longer marked as being away") catch {};
    }

    // away-notify: announce to common-channel members who negotiated it.
    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const prefix = clientPrefix(conn, &prefix_buf);
    const msg = try formatMessage(&msg_buf, prefix, "AWAY", &.{}, reason);
    self.notifyCommonChannels(id, msg, .away_notify, id, conn.session.displayName()) catch {};
    for (logical_ids.items[1..]) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        if (!logical_conn.session.hasCap(.away_notify)) continue;
        if (self.sharesAnyChannelWith(worldIdFromClient(id), worldIdFromClient(logical_id))) continue;
        self.deliver(logical_id, msg) catch {};
    }

    // #33: feed the ACTIVITY stream a presence transition.
    self.pushPresenceActivity(id, conn, if (reason != null) .away else .active);
    self.publishWhoisProfile(conn, true);
}

/// SETNAME :<realname> — IRCv3 setname. Updates the GECOS and echoes the
/// change to the client and to setname-capable common-channel members.
pub fn handleSetname(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1 or parsed.paramSlice()[0].len == 0) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"SETNAME"}, "Not enough parameters");
        return;
    }
    const newname = parsed.paramSlice()[0];
    var logical_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer logical_ids.deinit(self.allocator);
    try self.collectAttachedExactTokenClients(id, conn, &logical_ids);
    conn.session.setRealname(newname) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"SETNAME"}, "Realname too long");
        return;
    };
    for (logical_ids.items[1..]) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        logical_conn.session.setRealname(newname) catch unreachable;
    }

    _ = self.commitPortableSessionMutation(id, conn);

    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const prefix = clientPrefix(conn, &prefix_buf);
    const msg = try formatMessage(&msg_buf, prefix, "SETNAME", &.{}, newname);
    if (conn.session.hasCap(.setname)) self.deliver(id, msg) catch {}; // echo to self
    self.notifyCommonChannels(id, msg, .setname, id, conn.session.displayName()) catch {};
    for (logical_ids.items[1..]) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        if (!logical_conn.session.hasCap(.setname)) continue;
        if (self.sharesAnyChannelWith(worldIdFromClient(id), worldIdFromClient(logical_id))) continue;
        self.deliver(logical_id, msg) catch {};
    }
}

/// OPER <name> <password> — elevate to IRC operator. Matches against the
/// single configured oper block; success sets the session oper flag, emits
/// RPL_YOUREOPER (381) and the +o umode reflection.
pub fn handleOper(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleOper(self, conn, parsed);
}

/// SUMMON <nick> <channel> — force the target user into <channel>. Classic
/// host-paging SUMMON (RFC 1459 §4.5) has no meaning on a modern network
/// daemon, so Onyx Server repurposes it as an operator force-join (the registry
/// gates it `.access = .oper`). Reuses the same target resolution + join path
/// as `FORCEJOIN`, then replies `RPL_SUMMONING` (342) to the requester.
pub fn channelHoldLimit(self: anytype, channel: []const u8) u16 {
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const ev = self.props.getProp(entity, "HOLD") catch return 0;
    const n = std.fmt.parseInt(u16, ev.value, 10) catch return 0;
    if (n == 0) return 0;
    return @min(n, first_hold.max_per_member);
}

/// True when this PRIVMSG is stored for review instead of delivered.
/// A missing or zero HOLD prop leaves delivery unchanged.
pub fn captureFirstHold(self: anytype, conn: *ConnState, channel: []const u8, text: []const u8) bool {
    if (conn.session.isOper()) return false;
    const limit = channelHoldLimit(self, channel);
    if (limit == 0) return false;
    const nick = conn.session.displayName();
    if (self.first_holds.seen(channel, nick) >= limit) return false;
    self.first_holds.hold(channel, nick, text, limit) catch {
        self.noticeTo(conn, "HOLD could not store") catch {};
        return true;
    };
    self.noticeTo(conn, "HOLD stored") catch {};
    return true;
}

pub fn handleHold(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied");
        return;
    }
    const p = parsed.paramSlice();
    if (p.len < 3) {
        try self.noticeTo(conn, "Usage: HOLD RELEASE|DROP <#chan> <nick>");
        return;
    }
    const channel = p[1];
    const nick = p[2];
    if (std.ascii.eqlIgnoreCase(p[0], "DROP")) {
        const n = self.first_holds.drop(channel, nick);
        var buf: [64]u8 = undefined;
        const note = std.fmt.bufPrint(&buf, "HOLD dropped {d}", .{n}) catch "HOLD dropped";
        try self.noticeTo(conn, note);
        return;
    }
    if (!std.ascii.eqlIgnoreCase(p[0], "RELEASE")) {
        try self.noticeTo(conn, "Usage: HOLD RELEASE|DROP <#chan> <nick>");
        return;
    }
    var bodies: [first_hold.max_per_member][first_hold.max_body]u8 = undefined;
    var lens: [first_hold.max_per_member]usize = undefined;
    const n = self.first_holds.copyOut(channel, nick, &bodies, &lens);
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const text = bodies[i][0..lens[i]];
        var prefix_buf: [96]u8 = undefined;
        const prefix = std.fmt.bufPrint(&prefix_buf, "{s}!{s}@held", .{ nick, nick }) catch nick;
        var msg_buf: [first_hold.max_body + 160]u8 = undefined;
        const msg = formatMessage(&msg_buf, prefix, "PRIVMSG", &.{channel}, text) catch continue;
        self.broadcastChannel(channel, msg, null) catch {};
        var id_buf: [16]u8 = undefined;
        const msgid = std.fmt.bufPrint(&id_buf, "hold{d}", .{i}) catch "hold";
        self.recordHistoryRelayAt(channel, prefix, msgid, "PRIVMSG", text, null, self.meshWallMs());
    }
    var buf: [64]u8 = undefined;
    const note = std.fmt.bufPrint(&buf, "HOLD released {d}", .{n}) catch "HOLD released";
    try self.noticeTo(conn, note);
}

pub fn botHasSpeakGrant(self: anytype, account: []const u8) bool {
    if (!self.accountIsGatedBot(account)) return false;
    const now = self.grantNowU64();
    var live: [bot_grant_snapshot.max_grants]bot_grant_snapshot.GrantView = undefined;
    const n = self.bot_grants.copyLive(now, &live);
    for (live[0..n]) |slot| {
        if (slot.kind == .speak and std.ascii.eqlIgnoreCase(slot.account, account)) return true;
    }
    return false;
}

/// `BOTCMD ADD <name> <argc> :<help>` registers one command for the caller's
/// account. `BOTCMD RUN <name> [args...]` accepts it only when that account
/// still holds a speak grant. The grant is not an oper bit, and this
/// command does not create buttons.
pub fn handleBotCmd(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const account = conn.session.account() orelse {
        try self.noticeTo(conn, "BOTCMD denied");
        return;
    };
    if (!botHasSpeakGrant(self, account)) {
        try self.noticeTo(conn, "BOTCMD denied");
        return;
    }
    const p = parsed.paramSlice();
    if (p.len < 1) {
        try self.noticeTo(conn, "Usage: BOTCMD ADD <name> <argc> :<help> | RUN <name> [args] | LIST");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "LIST")) {
        var views: [slash_cmd.max_cmds]slash_cmd.View = undefined;
        const n = self.slash_cmds.list(account, &views);
        if (n == 0) {
            try self.noticeTo(conn, "BOTCMD none");
            return;
        }
        var i: usize = 0;
        while (i < n) : (i += 1) {
            var buf: [160]u8 = undefined;
            const note = std.fmt.bufPrint(&buf, "BOTCMD {s} args={d} {s}", .{ views[i].name, views[i].argc, views[i].help }) catch "BOTCMD";
            try self.noticeTo(conn, note);
        }
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "ADD")) {
        if (p.len < 4) {
            try self.noticeTo(conn, "Usage: BOTCMD ADD <name> <argc> :<help>");
            return;
        }
        const argc = std.fmt.parseInt(u8, p[2], 10) catch {
            try self.noticeTo(conn, "BOTCMD rejected");
            return;
        };
        self.slash_cmds.add(account, p[1], p[3], argc) catch {
            try self.noticeTo(conn, "BOTCMD rejected");
            return;
        };
        try self.noticeTo(conn, "BOTCMD added");
        return;
    }
    if (!std.ascii.eqlIgnoreCase(p[0], "RUN")) {
        try self.noticeTo(conn, "Usage: BOTCMD ADD <name> <argc> :<help> | RUN <name> [args] | LIST");
        return;
    }
    if (p.len < 2) {
        try self.noticeTo(conn, "Usage: BOTCMD RUN <name> [args]");
        return;
    }
    const cmd = self.slash_cmds.find(account, p[1]) orelse {
        try self.noticeTo(conn, "BOTCMD unknown");
        return;
    };
    if (p.len - 2 != @as(usize, cmd.argc)) {
        try self.noticeTo(conn, "BOTCMD args");
        return;
    }
    var buf: [240]u8 = undefined;
    var note: []const u8 = undefined;
    if (cmd.argc == 0) {
        note = std.fmt.bufPrint(&buf, "BOTCMD ok {s}", .{cmd.name}) catch "BOTCMD ok";
    } else {
        note = std.fmt.bufPrint(&buf, "BOTCMD ok {s} {s}", .{ cmd.name, p[2] }) catch "BOTCMD ok";
    }
    try self.noticeTo(conn, note);
}

pub fn handleQuarantine(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied");
        return;
    }
    const p = parsed.paramSlice();
    if (p.len < 3 or !world_model.isChannelName(p[1]) or p[2].len == 0) {
        try self.noticeTo(conn, "Usage: QUARANTINE <nick> <#chan> :<reason>");
        return;
    }
    const nick = p[0];
    const channel = p[1];
    const reason = p[2];
    const target = self.resolveTargetConn(conn, nick) orelse return;
    const wid = worldIdFromClient(target.id);
    const listed = self.world.channelCount();
    const names = try self.allocator.alloc([]const u8, listed);
    defer self.allocator.free(names);
    const n = self.world.channelsOf(wid, names);
    var copies: std.ArrayList([]u8) = .empty;
    defer {
        for (copies.items) |item| self.allocator.free(item);
        copies.deinit(self.allocator);
    }
    var i: usize = 0;
    while (i < n) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(names[i], channel)) continue;
        try copies.append(self.allocator, try self.allocator.dupe(u8, names[i]));
    }
    for (copies.items) |name| self.partOne(target.id, target.conn, name, reason) catch {};
    try self.joinOne(target.id, target.conn, channel, null, 0);
    var reason_buf: [180]u8 = undefined;
    const audit = std.fmt.bufPrint(&reason_buf, "quarantine {s}: {s}", .{ channel, reason }) catch "quarantine";
    _ = self.recordOperAudit(conn.session.displayName(), .other, nick, audit);
    try self.noticeTo(conn, "QUARANTINE moved");
}

pub fn handleSummon(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"SUMMON"}, "Not enough parameters (SUMMON <nick> <channel>)");
        return;
    }
    const target_nick = parsed.paramSlice()[0];
    const channel = parsed.paramSlice()[1];
    // resolveTargetConn emits ERR_NOSUCHNICK on a miss; joinOne performs the
    // actual join + membership broadcast + channel-name validation (same path
    // FORCEJOIN uses).
    const t = self.resolveTargetConn(conn, target_nick) orelse return;
    try self.joinOne(t.id, t.conn, channel, null, 0);
    try queueNumeric(conn, .RPL_SUMMONING, &.{ target_nick, channel }, "Summoned user to channel");
}

/// SASL-only operator elevation: if `conn` is authenticated as an account with
/// an `[oper]` registry binding, grant operator status (RPL_YOUREOPER + the +o
/// reflection) and subscribe it to the Event Spine. Idempotent and silent when
/// the account is not an operator. Called after a successful SASL login.
/// Lifetime of a minted cross-mesh operator grant.
pub const oper_grant_ttl_ms: u64 = 24 * 60 * 60 * 1000;

/// Cadence of the periodic grant refresh (`onTimerTick`, reactor 0):
/// re-mint live opered sessions' grants every quarter-TTL so a grant is
/// always renewed with ≥3/4 of its lifetime remaining — a peer's copy never
/// lapses while the oper stays logged in, even across long-lived links.
pub const oper_grant_refresh_interval_ms: i64 = @intCast(oper_grant_ttl_ms / 4);

/// A zero marker means the periodic refresh has never run and is due even
/// on a freshly booted host whose monotonic uptime is shorter than the
/// normal refresh interval. Treat clock regression as not due; the next
/// monotonic tick will recover without an overflowing subtraction.
pub fn operGrantRefreshDue(last_refresh_ms: i64, now_ms: i64) bool {
    if (last_refresh_ms == 0) return true;
    return now_ms >= last_refresh_ms and
        now_ms - last_refresh_ms >= oper_grant_refresh_interval_ms;
}

/// Derive this node's Ed25519 signing keypair (for minting oper grants) from
/// the sovereign node identity seed. Null when no node identity is configured
/// (cross-mesh oper grants then unsigned/disabled).
pub fn meshSignKey(self: anytype) ?std.crypto.sign.Ed25519.KeyPair {
    const ident = self.config.node_identity orelse return null;
    const sk = ident.sign_kp.secret_key.expose();
    if (sk.len < 32) return null;
    var seed: [32]u8 = undefined;
    @memcpy(&seed, sk[0..32]);
    return std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed) catch null;
}

/// Ingest a signed cross-mesh operator grant received from a peer node,
/// verifying it against the peer's Ed25519 public key and merging it into the
/// local grant registry (newer incarnation wins). Returns true if accepted.
/// The S2S layer calls this when a grant frame arrives from a trusted peer.
pub fn applyMeshGrant(self: anytype, bytes: []const u8, peer_pubkey: [32]u8) bool {
    const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(peer_pubkey) catch return false;
    const now: u64 = self.grantNowU64();
    const fields = oper_cred_share.verify(pk, bytes, now) catch return false;
    const prev_override = grantHasOverride(self, fields.account, now);
    const accepted = self.oper_grants.upsert(fields) != .stale_ignored;
    if (accepted) {
        self.logMeshEvent(.oper_grant_in, fields.account, fields.issuer_node);
        // Display-only: project `*` / +Y for remote roster nicks on an
        // override edge only. Privilege stays configured-local.
        projectRemoteOperPrefixEdge(
            self,
            fields.account,
            prev_override,
            fields.privilege_bits != 0 and
                oper_mod.OperPrivileges.fromBits(fields.privilege_bits).has(.oper_override),
        );
    }
    return accepted;
}

pub fn grantHasOverride(self: anytype, account: []const u8, now: u64) bool {
    const prev = self.oper_grants.lookup(account, now) orelse return false;
    return oper_mod.OperPrivileges.fromBits(prev.privilege_bits).has(.oper_override);
}

/// Announce remote `*` / +Y only when the override-display bit flips.
/// Same-privilege anti-entropy remints stay silent.
pub fn projectRemoteOperPrefixEdge(
    self: anytype,
    account: []const u8,
    prev_override: bool,
    now_override: bool,
) void {
    if (now_override and !prev_override) {
        self.announceRemoteOperPrefixForAccount(account, true);
    } else if (!now_override and prev_override) {
        self.announceRemoteOperPrefixForAccount(account, false);
    }
}

/// Mint + store a signed mesh oper grant for display projection across peers.
/// Privilege (KICK/DATA/session authority) stays configured-local; the grant
/// drives remote WHOIS 313 / NAMES `*` / `MODE +Y` only. Best-effort: silently
/// skips the wire broadcast without a node key, but still records locally and
/// projects the display edge for remotes already on this node's roster.
pub fn mintOperGrant(self: anytype, account: []const u8, privileges: oper_mod.OperPrivileges, class_name: []const u8, title: []const u8) void {
    const now: u64 = self.grantNowU64();
    const prev_override = grantHasOverride(self, account, now);
    // Strictly-increasing incarnation so a later GRANT/REVOKE always wins,
    // even when issued within the same millisecond.
    self.grant_incarnation = @max(now, self.grant_incarnation + 1);
    const fields = oper_cred_share.GrantFields{
        .account = account,
        .privilege_bits = privileges.toBits(),
        .class = class_name,
        .title = title,
        .issuer_node = protocol_inventory.currentServerName(),
        .incarnation = self.grant_incarnation,
        .issued_ms = now,
        .expiry_ms = now + oper_grant_ttl_ms,
    };
    // Record locally first so a single node (no [node] key) still grants.
    _ = self.oper_grants.upsert(fields);
    projectRemoteOperPrefixEdge(self, account, prev_override, privileges.has(.oper_override));
    // Sign once and broadcast to every authenticated peer so they recognize
    // this grant (best-effort; no node key => local-only, no propagation).
    const kp = meshSignKey(self) orelse return;
    var buf: [oper_cred_share.max_grant_len]u8 = undefined;
    const n = oper_cred_share.sign(kp, fields, &buf) catch return;
    broadcastOperGrant(self, buf[0..n]);
    self.logMeshEvent(.oper_grant_out, account, self.serverName());
}

/// Broadcast a signed oper grant to every established **secured** peer. The
/// plaintext S2S path is deliberately skipped: a grant only carries authority
/// over a link whose peer identity the Mooring handshake authenticated.
pub fn broadcastOperGrant(self: anytype, signed: []const u8) void {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established()) continue;
            const pid = slotClientId(reactor, i, slot.gen);
            link.sendOperGrant(signed) catch continue;
            _ = self.flushSecuredS2sOutboundTo(pid, link);
        }
    }
}

/// Broadcast a `mesh`-scope WARD (add or remove) to every established secured
/// peer so already-running nodes enforce (or forget) the network ban live.
/// Like `broadcastOperGrant`, the plaintext S2S path is skipped: a network ban
/// is operator authority and only rides a Mooring-authenticated link. The
/// `ward` strings are encoded into `wire` once and signed per-peer.
pub fn broadcastMeshWard(self: anytype, ward: warden.Ward, op: warden.WireOp) void {
    broadcastMeshWardExcluding(self, ward, op, null);
}

pub fn broadcastMeshWardExcluding(self: anytype, ward: warden.Ward, op: warden.WireOp, skip_token: ?server_mod.RingFdToken) void {
    var wire_buf: [warden.max_wire_len]u8 = undefined;
    const wire = warden.encodeWire(.{
        .op = op,
        .match = ward.match,
        .pattern = ward.pattern,
        .action = ward.action,
        .reason = ward.reason,
        .set_by = ward.set_by,
        .created_ms = ward.created_ms,
        .expires_ms = ward.expires_ms,
    }, &wire_buf) catch return;
    var filter_buf: [warden.mesh_ban_filter_wire_len]u8 = undefined;
    const filter_wire = self.meshBanFilterWire(&filter_buf);
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            if (skip_token) |skip| if (server_mod.ringTokenEql(slot.value.token, skip)) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established()) continue;
            const pid = slotClientId(reactor, i, slot.gen);
            if (filter_wire) |fw| link.sendWard(fw) catch {};
            link.sendWard(wire) catch continue;
            _ = self.flushSecuredS2sOutboundTo(pid, link);
        }
    }
}

pub const RemoteWardResult = struct {
    changed: bool = false,
    should_reap: bool = false,
};

/// Decode + apply this peer's inbound WARD frames into the local Warden store:
/// an `add` upserts the mesh ban under LWW + tombstone guards; a `remove`
/// drops it and records a tombstone. The frame was already signature-verified
/// by the substrate link (a network ban is operator authority). When a frame
/// mutates local state, it is forwarded to all other active secured peers for
/// multi-hop convergence; idempotent equal/older timestamps return
/// `changed = false`, so cyclic meshes terminate without loops.
pub fn drainWards(self: anytype, conn: *const ConnState, link: anytype) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const payloads = link.takeWards() catch return;
    defer {
        for (payloads) |p| self.allocator.free(p);
        self.allocator.free(payloads);
    }
    // Coalesce the live sweep: a peer may burst several ward adds in one frame,
    // and each reap is an O(clients) walk under the coarse world lock — do it
    // ONCE after the whole batch applies rather than per add.
    var need_reap = false;
    for (payloads) |p| {
        const res = ingestMeshWardPayloadDetailed(self, p);
        if (res.should_reap) need_reap = true;
        if (res.changed) {
            if (warden.decodeWire(p)) |wire| {
                broadcastMeshWardExcluding(self, .{
                    .match = wire.match,
                    .pattern = wire.pattern,
                    .scope = .mesh,
                    .action = wire.action,
                    .reason = wire.reason,
                    .set_by = wire.set_by,
                    .created_ms = wire.created_ms,
                    .expires_ms = wire.expires_ms,
                }, wire.op, conn.token);
            } else |_| {}
        }
    }
    if (need_reap) self.reapWardMatches();
}

/// Apply one inbound mesh-ban payload. A filter frame replaces the compact
/// hint and never installs a ward. An add/remove updates the registry.
/// Returns true when a successful add should sweep live clients.
pub fn ingestMeshWardPayload(self: anytype, payload: []const u8) bool {
    return ingestMeshWardPayloadDetailed(self, payload).should_reap;
}

pub fn ingestMeshWardPayloadDetailed(self: anytype, payload: []const u8) RemoteWardResult {
    if (payload.len != 0 and payload[0] == @backingInt(warden.WireOp.filter)) {
        const decoded = warden.decodeMeshBanFilter(self.allocator, payload) catch {
            self.traceLog(.warn, .s2s, "dropped malformed mesh-ban filter from peer");
            return .{};
        };
        if (self.mesh_ban_filter) |*old| old.deinit();
        self.mesh_ban_filter = decoded;
        return .{};
    }
    const wire = warden.decodeWire(payload) catch {
        // A malformed mesh-WARD frame from a (signature-)trusted peer is a
        // security-relevant drop: the network ban it carried will not
        // converge here. Never silent — leave an oper-visible trace.
        self.traceLog(.warn, .s2s, "dropped malformed mesh-WARD frame from peer");
        return .{};
    };
    return applyRemoteWardDetailed(self, wire);
}

/// Apply one decoded mesh-WARD record to the local registry. Returns true when
/// a successful `add` warrants a live sweep (`reapWardMatches`) so the caller
/// can coalesce the sweep across a batch; a `remove` or a failed/stale add
/// returns false (nothing new to enforce).
pub fn applyRemoteWard(self: anytype, wire: warden.WireWard) bool {
    return applyRemoteWardDetailed(self, wire).should_reap;
}

pub fn applyRemoteWardDetailed(self: anytype, wire: warden.WireWard) RemoteWardResult {
    const now = platform.realtimeMillis();
    switch (wire.op) {
        .filter => return .{},
        .remove => {
            const deleted_ms = if (wire.created_ms != 0) wire.created_ms else now;
            const ttl_ms = if (wire.expires_ms > deleted_ms) wire.expires_ms - deleted_ms else warden.default_tombstone_ttl_ms;
            const res = self.warden.removeMeshWithTombstone(wire.match, wire.pattern, deleted_ms, ttl_ms) catch |err| {
                var buf: [256]u8 = undefined;
                const note = std.fmt.bufPrint(
                    &buf,
                    "failed to record mesh-WARD removal {s} {s}: {s}",
                    .{ wire.match.token(), wire.pattern, @errorName(err) },
                ) catch "failed to record mesh-WARD removal from peer";
                self.traceLog(.warn, .s2s, note);
                return .{};
            };
            if (res.removed) {
                self.observeExternalModeration(moderation_undo.FactKey.ofWard(wire.match, wire.pattern));
                self.deleteWardMirror(wire.match, wire.pattern);
            }
            return .{ .changed = res.removed or res.recorded, .should_reap = false };
        },
        .add => {
            // Force mesh scope locally: the entry only reached us because the
            // setting node propagated a mesh ward. LWW + tombstone guards stop
            // stale resurrection and terminate multi-hop fanout cleanly.
            const changed = self.warden.addRemoteLww(.{
                .match = wire.match,
                .pattern = wire.pattern,
                .scope = .mesh,
                .action = wire.action,
                .reason = wire.reason,
                .set_by = wire.set_by,
                .created_ms = wire.created_ms,
                .expires_ms = wire.expires_ms,
            }, now) catch |err| {
                // Apply failure (OOM / TooManyWards / oversized field) means a
                // propagated network ban silently fails to install — surface it
                // rather than diverge from the mesh without a trace.
                var buf: [256]u8 = undefined;
                const note = std.fmt.bufPrint(
                    &buf,
                    "failed to apply mesh-WARD {s} {s}: {s}",
                    .{ wire.match.token(), wire.pattern, @errorName(err) },
                ) catch "failed to apply mesh-WARD from peer";
                self.traceLog(.warn, .s2s, note);
                return .{};
            };
            if (!changed) return .{};
            self.observeExternalModeration(moderation_undo.FactKey.ofWard(wire.match, wire.pattern));
            // A freshly-installed network ban must bite already-connected
            // clients here immediately (not one reconnect later). Signal the
            // caller to sweep; the sweep is coalesced across the drain batch.
            return .{ .changed = true, .should_reap = true };
        },
    }
}

pub fn elevateOperFromAccount(self: anytype, conn: *ConnState) !void {
    try elevateOperFromAccountWithPrefix(self, conn, true);
}

/// Configured operator binding for `account`, or null when this session's
/// factor must not become a network operator. A passkey-only account, and
/// an account whose recovery restored a password, require a passkey or
/// EXTERNAL factor on this process. Missing factor fails closed. Accounts
/// that were never locked keep the previous password-elevation behavior.
pub fn operBindingIfFactorAllows(
    self: anytype,
    account: []const u8,
    factor: dispatch.SessionAuthFactor,
) ?oper_session_provenance.ConfiguredLocalBinding {
    if (self.account_services) |svc| {
        if (svc.operStepUpRequired(account)) {
            switch (factor) {
                .passkey, .external => {},
                else => return null,
            }
        }
    }
    const registry = if (self.oper_registry) |*found| found else return null;
    return oper_session_provenance.configuredLocalBinding(registry, account);
}

pub fn elevateOperFromAccountWithPrefix(
    self: anytype,
    conn: *ConnState,
    announce_prefix: bool,
) !void {
    try elevateOperFromAccountTo(self, idFromToken(conn.token), conn, announce_prefix);
}

pub fn elevateOperFromAccountTo(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    announce_prefix: bool,
) !void {
    // Account authentication is an authority replacement, never an
    // additive privilege path.  Revoke the prior projection before looking
    // up the newly-authenticated account so a same-account refresh, an
    // account switch, or a missing/revoked binding cannot retain or union
    // privileges from the previous grant.  ClientSession.loginAs() also
    // clears at the identity boundary; keeping this guard here makes every
    // direct reconciliation caller fail closed as well.
    _ = clearOperAuthorityTransition(self, id, conn, announce_prefix, "operator authority recomputed");
    const account = conn.session.account() orelse return;

    const application_now = self.grantNowU64();
    const configured_binding = operBindingIfFactorAllows(self, account, conn.session.auth_factor);
    const presubscribe_bits = if (configured_binding) |*binding| binding.presubscribeBits() else 0;

    // Step 5 deliberately consumes only the sealed live-config capability.
    // The durable Services image can already return a typed active OCG2
    // record, so threading it here would activate OCG2 before the frozen
    // transactional Step 6 boundary. Keep that source explicitly disabled.
    const outcome = conn.session.reconcileOperAuthority(configured_binding, .disabled, application_now);
    if (outcome != .replaced or !conn.session.isOper()) return;
    const privileges = conn.session.oper_priv;
    const class_name = conn.session.operClass();
    const title = conn.session.operTitle();

    if (!conn.session.isOper()) return;
    applyOperAutoOverride(self, conn); // [oper] auto_override → +j for oper_override holders
    // Opers are always in IRCX mode: SASL oper elevation auto-enables it, so
    // the IRCX command surface + PROP-change notifications "just work" without
    // an explicit IRCX command or a separate capability.
    conn.ircx = true;
    // Locally-authorized opers mint a signed grant so peers recognize them,
    // and persist it so the operator is restored after a full restart (a USR2
    // keeps the session's oper status; a cold restart does not) without waiting
    // for a peer to re-propagate it.
    mintOperGrant(self, account, privileges, class_name, title);
    persistGrants(self);
    self.traceLog(.notice, .oper, "operator elevated via SASL account");
    // Wallops, oper notices, kills, etc. arrive as typed Event-Spine events,
    // but ONLY for the categories this oper presubscribed to (per the
    // `[[opers]] presubscribe` config). With none configured the oper gets
    // nothing until it opts in via `EVENT ADD <category>`.
    conn.session.setEventMask(event_spine.CategoryMask{ .bits = presubscribe_bits });
    const youre_oper_msg = if (conn.session.isAdmin())
        "You are now an IRC Administrator"
    else
        "You are now an IRC operator";
    try self.deliverNumeric(id, .RPL_YOUREOPER, &.{}, youre_oper_msg);
    // USER OPER event: an account elevated to operator. A network-significant
    // privilege transition — published so USER subscribers and oper-action
    // opers see who gained operator status (and under what title/class).
    self.publishUserEvent(conn, "OPER", if (title.len != 0) title else class_name) catch {};
    self.publishWhoisProfile(conn, true);
    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const prefix = clientPrefix(conn, &prefix_buf);
    const nick = conn.session.displayName();
    // Announce the operator modes just granted: +o plus every server-managed
    // umode setOperGrant applied (e.g. +a for a server_admin). Letters come
    // from the umode catalog, not hardcoded, so the announcement always
    // matches what the session actually holds.
    var modes_buf: [usermode.MAX_MODE_CHANGES + 2]u8 = undefined;
    var ml: usize = 0;
    modes_buf[ml] = '+';
    ml += 1;
    modes_buf[ml] = 'o'; // the IRC operator mode (derived from is_oper)
    ml += 1;
    for (usermode.default_specs) |spec| {
        if (spec.policy == .server_managed and conn.session.hasUmode(spec.mode)) {
            modes_buf[ml] = spec.letter;
            ml += 1;
        }
    }
    // +j override is client-writable (skipped by the server-managed loop), so
    // announce it explicitly when auto_override turned it on at elevation.
    if (conn.session.hasUmode(.override)) {
        modes_buf[ml] = 'j';
        ml += 1;
    }
    const msg = try formatMessage(&msg_buf, prefix, "MODE", &.{ nick, modes_buf[0..ml] }, null);
    try self.enqueueDelivery(id, msg);
    // Surface the derived network-operator `*` to other members of this
    // oper's channels (the `*`/+Y never rides the user MODE above, which only
    // carries umodes). Skipped for opers without the override privilege.
    if (announce_prefix and conn.session.hasPriv(.oper_override))
        self.announceOperPrefixAllChannels(nick, true);
}

/// When `[oper] auto_override` is set, auto-enable the +j override umode for an
/// operator holding the `oper_override` privilege — so admins get full channel
/// authority (KICK/MODE/TOPIC/PROP/…) without a manual `/mode +j`. No-op when
/// the option is off or the oper lacks the privilege.
pub fn applyOperAutoOverride(self: anytype, conn: *ConnState) void {
    if (!self.config.oper_auto_override) return;
    if (conn.session.hasPriv(.oper_override)) _ = conn.session.setUmode(.override, true);
}

/// Revoke one live operator projection and publish every externally-visible
/// consequence exactly once. Account mutation callers invoke this BEFORE
/// loginAs/loginGuest/logout clears the session, preserving the old +a/+j
/// and derived +Y facts long enough to retract them from clients. The
/// actual authority cut happens first; all wire/event publication is
/// best-effort and can never keep privilege alive on delivery failure.
pub fn clearOperAuthorityTransition(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    announce_prefix: bool,
    reason: []const u8,
) bool {
    if (!conn.session.isOper()) return false;
    const had_admin = conn.session.hasUmode(.admin);
    const had_override_mode = conn.session.hasUmode(.override);
    const had_oper_prefix = conn.session.hasPriv(.oper_override);
    const nick = conn.session.displayName();

    conn.session.clearOper();

    var modes_buf: [5]u8 = undefined;
    var modes_len: usize = 0;
    modes_buf[modes_len] = '-';
    modes_len += 1;
    modes_buf[modes_len] = 'o';
    modes_len += 1;
    if (had_admin) {
        modes_buf[modes_len] = usermode.letterOf(.admin) orelse 'a';
        modes_len += 1;
    }
    if (had_override_mode) {
        modes_buf[modes_len] = usermode.letterOf(.override) orelse 'j';
        modes_len += 1;
    }
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const msg = formatMessage(&msg_buf, self.serverName(), "MODE", &.{ nick, modes_buf[0..modes_len] }, null) catch "";
    if (msg.len != 0) self.enqueueDelivery(id, msg) catch {};
    self.publishUserEvent(conn, "DEOPER", reason) catch {};
    if (announce_prefix and had_oper_prefix)
        self.announceOperPrefixAllChannels(nick, false);
    return true;
}

/// Resolve a GRANT's privilege set: an explicit comma-separated privilege-name
/// list when supplied, otherwise a class preset — admin/netadmin/sa => full
/// authority (incl. oper_grant); any other class => a standard operator set.
pub fn grantPrivileges(class: []const u8, priv_list: []const u8) ?oper_mod.OperPrivileges {
    if (priv_list.len != 0) {
        var names: [16][]const u8 = undefined;
        var n: usize = 0;
        var it = std.mem.splitScalar(u8, priv_list, ',');
        while (it.next()) |raw| {
            const name = std.mem.trim(u8, raw, " \t");
            if (name.len == 0) continue;
            if (n >= names.len) break;
            names[n] = name;
            n += 1;
        }
        return oper_mod.OperPrivileges.fromNames(names[0..n]) catch null;
    }
    const eqi = std.ascii.eqlIgnoreCase;
    if (eqi(class, "admin") or eqi(class, "netadmin") or eqi(class, "sa")) {
        return oper_mod.OperPrivileges.full;
    }
    return oper_mod.OperPrivileges.initMany(&.{
        .server_rehash, .client_moderate, .channel_moderate, .client_kill,
        .mesh_admin,    .oper_spy,        .event_subscribe,  .audit_read,
        .oper_override,
    });
}

/// GRANT <account> <class> [priv,priv,...] — mint a mesh oper grant that
/// peers project as remote WHOIS 313 / NAMES `*` / `MODE +Y`. Requires
/// `oper_grant`. Does not elevate a local session; configured `[[opers]]`
/// remain the authority plane for KICK/DATA/isOverrideOper.
pub fn handleGrant(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleGrant(self, conn, parsed);
}

/// REVOKE <account> — supersede a mesh display grant with a zero-privilege
/// tombstone (peers drop remote `*` / +Y). Configured `[[opers]]` accounts
/// remain outside this plane and cannot be revoked by this command.
pub fn handleRevoke(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleRevoke(self, conn, parsed);
}

/// GRANTS — list non-tombstone mesh display grants.
pub fn handleGrants(self: anytype, conn: *ConnState) !void {
    return oper_cmd.handleGrants(self, conn);
}

/// Persist non-tombstone mesh display grants this node issued to
/// `[oper] grants_path` (tab-separated account/privbits/class/title).
/// Tombstones (privilege_bits == 0) are omitted. No-op when no path is set.
pub fn persistGrants(self: anytype) void {
    if (self.config.oper_grants_path.len == 0) return;
    // Accumulate into a growable buffer: a fixed buffer silently dropped
    // grants past its size, so a large network would fail to persist (and
    // thus restore) the tail of its grant set.
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(self.allocator);
    const now: u64 = self.grantNowU64();
    var it = self.oper_grants.liveIterator(now);
    while (it.next()) |g| {
        if (g.privilege_bits == 0) continue;
        // Persist only grants THIS node issued. A peer's grants are re-learned
        // when it relinks; re-minting them here on restart would resurrect ones
        // the peer may have since revoked and mis-attribute their provenance.
        if (!std.mem.eql(u8, g.issuer_node, protocol_inventory.currentServerName())) continue;
        // Skip any field carrying a separator byte (keeps the format simple).
        if (hasSep(g.account) or hasSep(g.class) or hasSep(g.title)) continue;
        out.print(self.allocator, "{s}\t{d}\t{s}\t{s}\n", .{ g.account, g.privilege_bits, g.class, g.title }) catch return;
    }
    writeFileAbs(self.allocator, self.config.oper_grants_path, out.items);
}

/// Reload persisted mesh display grants at boot. Re-minting does not elevate
/// local sessions; remote `*` / +Y projection follows the override edge.
/// Called once from `start`; no-op without a configured path / readable file.
pub fn loadGrants(self: anytype) void {
    if (self.inherited_oper_grants_restored) return;
    if (self.config.oper_grants_path.len == 0) return;
    const io = self.config.crypto_io orelse return;
    const text = std.Io.Dir.cwd().readFileAlloc(io, self.config.oper_grants_path, self.allocator, .limited(1 << 20)) catch return;
    defer self.allocator.free(text);
    var restored: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \r\t");
        if (line.len == 0 or line[0] == '#') continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const account = f.next() orelse continue;
        const bits_s = f.next() orelse continue;
        const class = f.next() orelse "operator";
        const title = f.next() orelse "";
        const bits = std.fmt.parseInt(u64, std.mem.trim(u8, bits_s, " "), 10) catch continue;
        if (account.len == 0 or bits == 0) continue;
        mintOperGrant(self, account, oper_mod.OperPrivileges.fromBits(bits), class, title);
        restored += 1;
    }
    if (restored != 0) srvLog("onyx-server: restored {d} mesh display OCG1 grant(s)\n", .{restored});
}

/// Restore the per-channel statistics snapshot persisted by a previous run,
/// invoked once from `start`. No-op without a configured dir / readable file.
pub fn loadChanstats(self: anytype) void {
    if (self.inherited_chanstats_restored) return;
    if (self.config.chanstats_dir.len == 0) return;
    const io = self.config.crypto_io orelse return;
    chanstats_mod.loadSnapshot(&self.chanstats, io, self.config.chanstats_dir);
    // Apply ophion-style ignore list after snapshot load so ignored bots
    // never gain new samples (historical rows stay in the snapshot until prune).
    self.chanstats.setIgnoredNicks(self.config.chanstats_ignore_nicks);
    const interval = @max(self.config.stats_interval_ms, @as(i64, 1));
    self.chanstats_prune_ready_ms = self.nowMs() + @max(interval * 4, @as(i64, 120_000));
}

/// Restore the Event Spine history ring from `[oper] event_history_path` so
/// `EVENT REPLAY` survives a USR2 hot-upgrade and a cold restart. Best-effort.
pub fn loadEventHistory(self: anytype) void {
    if (self.config.event_history_path.len == 0) return;
    const io = self.config.crypto_io orelse return;
    const data = std.Io.Dir.cwd().readFileAlloc(io, self.config.event_history_path, self.allocator, .limited(1 << 22)) catch return;
    defer self.allocator.free(data);
    _ = self.event_history.load(data);
}

pub fn restoreEventHistoryAtStart(self: anytype) void {
    if (self.inherited_event_history_restored) return;
    loadEventHistory(self);
}

/// Persist the Event Spine history ring (best-effort). Called on the stats
/// cadence so at most one interval of events is lost across a restart.
pub fn saveEventHistory(self: anytype) void {
    if (self.config.event_history_path.len == 0) return;
    // Atomic write (tmp+rename): a SIGKILL/power-loss mid-write must not leave
    // a truncated snapshot behind the loader's exact-length framing. Requires
    // the same `crypto_io` the loader uses; symmetric with `loadEventHistory`,
    // which already no-ops without it (so persistence is off either way).
    const io = self.config.crypto_io orelse return;
    var aw = std.Io.Writer.Allocating.init(self.allocator);
    defer aw.deinit();
    self.event_history.serializeInto(&aw.writer) catch return;
    const path = self.config.event_history_path;
    const dir = std.fs.path.dirname(path) orelse ".";
    const name = std.fs.path.basename(path);
    chanstats_mod.writeFileAtomicIo(io, dir, name, aw.written());
}

// --- Account command family (Phase 2) ----------------------------------

/// Map a services registration error to an IRCv3 standard-reply FAIL code.
pub fn registerFailCode(err: anyerror) []const u8 {
    return switch (err) {
        error.AlreadyExists => "ACCOUNT_EXISTS",
        error.InvalidName => "BAD_ACCOUNT_NAME",
        error.InvalidPassword => "INVALID_PASSWORD",
        error.InvalidValue => "INVALID_EMAIL",
        error.Forbidden => "ACCOUNT_FORBIDDEN",
        else => "TEMPORARILY_UNAVAILABLE",
    };
}

/// Services bridge: mark `channel` REGISTERED (+r) in the live world, or
/// clear it. Registering materializes an empty persistent channel so a
/// reserved channel survives with no members; dropping clears +r so the
/// channel becomes ephemeral and is reclaimed on the next empty.
pub fn markChannelRegistered(self: anytype, channel: []const u8, registered: bool) std.mem.Allocator.Error!void {
    _ = try self.world.markRegistered(channel, registered);
}

pub fn replayServicesLiveState(self: anytype, svc: *services_mod.Services) void {
    _ = replayServicesLiveStateFallible(self, svc) catch |err| {
        srvLog("onyx-server: services live-state replay failed ({s})\n", .{@errorName(err)});
    };
}

/// Unpublished cold graph: a replay error aborts its owner before READY.
/// Inherited state is restored from its strict capsule instead of replayed.
pub fn replayServicesLiveStateFallible(self: anytype, svc: *services_mod.Services) !services_mod.LiveReplaySummary {
    const ReplayCtx = struct {
        server: *server_mod.LinuxServer,

        fn onChannel(ctx: *anyopaque, channel: []const u8, mlock: []const u8) services_mod.ServiceError!void {
            const self_ctx: *@This() = @ptrCast(@alignCast(ctx));
            try self_ctx.server.markChannelRegistered(channel, true);
            if (mlock.len != 0) try self_ctx.server.setMlock(channel, mlock);
        }

        fn onAkick(ctx: *anyopaque, channel: []const u8, mask: []const u8, reason: []const u8, setter: []const u8) services_mod.ServiceError!void {
            const self_ctx: *@This() = @ptrCast(@alignCast(ctx));
            self_ctx.server.chan_akick.add(channel, mask, reason, setter, self_ctx.server.nowMs(), null) catch |err| switch (err) {
                error.Duplicate => {},
                error.InvalidMask, error.ListFull => return error.InvalidRecord,
                error.OutOfMemory => return error.OutOfMemory,
            };
        }

        fn onWard(ctx: *anyopaque, replay: services_mod.ReplayWard) services_mod.ServiceError!void {
            const self_ctx: *@This() = @ptrCast(@alignCast(ctx));
            const match = warden.Match.parse(replay.match) orelse return error.InvalidRecord;
            const scope = warden.Scope.parse(replay.scope) orelse return error.InvalidRecord;
            const action = warden.Action.parse(replay.action) orelse return error.InvalidRecord;
            self_ctx.server.warden.add(.{
                .match = match,
                .pattern = replay.pattern,
                .scope = scope,
                .action = action,
                .reason = replay.reason,
                .set_by = replay.setter,
                .created_ms = replay.created_ms,
                .expires_ms = replay.expires_ms,
            }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRecord,
            };
        }

        fn onSaccess(ctx: *anyopaque, replay: services_mod.ReplaySaccess) services_mod.ServiceError!void {
            const self_ctx: *@This() = @ptrCast(@alignCast(ctx));
            const entry_type = ircx_saccess.EntryType.parse(replay.entry_type) orelse return error.InvalidRecord;
            self_ctx.server.saccess.add(.{
                .entry_type = entry_type,
                .mask = replay.mask,
                .duration = if (replay.duration != 0) replay.duration else null,
                .expires_at = if (replay.expires_at != 0) replay.expires_at else null,
                .reason = if (replay.reason.len != 0) replay.reason else null,
            }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRecord,
            };
        }
    };

    var ctx = ReplayCtx{ .server = self };
    const summary = try svc.replayLiveState(.{
        .ptr = &ctx,
        .channel = ReplayCtx.onChannel,
        .akick = ReplayCtx.onAkick,
        .ward = ReplayCtx.onWard,
        .saccess = ReplayCtx.onSaccess,
    });
    if (summary.channels != 0 or summary.akicks != 0 or summary.wards != 0 or summary.saccesses != 0) {
        srvLog(
            "onyx-server: services replay restored {d} channel(s), {d} MLOCK(s), {d} AKICK(s), {d} WARD(s), {d} SACCESS(es)\n",
            .{ summary.channels, summary.mlocks, summary.akicks, summary.wards, summary.saccesses },
        );
    }
    return summary;
}

/// Mark `conn` logged in as the canonical (lowercased) `account`.
pub fn loginSession(conn: *ConnState, account: []const u8) void {
    conn.session_list_cache.reset();
    conn.session_mesh_page_cache.reset();
    var buf: [account_register.MAX_ACCOUNT_BYTES]u8 = undefined;
    const n = @min(account.len, buf.len);
    const lower = std.ascii.lowerString(buf[0..n], account[0..n]);
    conn.session.loginAs(lower);
}

/// Publish one accepted post-registration account identity only after its
/// visible host has reached the selected account/persona policy. Publishing
/// first would bind the new account to the old anonymous host on peers and
/// in ACCOUNT notifications until a later profile refresh.
pub fn publishAuthenticatedIdentity(self: anytype, id: client_model.ClientId, conn: *ConnState) void {
    if (!retainExplicitAccountHost(self, conn)) {
        switch (conn.host_presentation.source) {
            .operator, .persona_granted, .persona_verified, .persona_claimed, .persona_auto => replaceRejectedAccountHost(self, id, conn),
            else => self.maybeApplyAccountCloak(id, conn),
        }
    }
    self.reannounceVisibleHost(conn);
    self.publishWhoisProfile(conn, true);
    if (conn.session.account()) |account| self.emitAccountChange(id, conn, account);
}

/// A selected host carries positive provenance, not merely a string that
/// happens to look like a persona. Account replacement cannot inherit the
/// previous account's grant. An operator-assigned host remains bound to its
/// authenticated account and never confers operator privileges itself.
pub fn retainExplicitAccountHost(self: anytype, conn: *ConnState) bool {
    const account = conn.session.account() orelse return false;
    const intent = conn.host_presentation;
    const digest = hostPresentationDigest(conn.session.host());
    if (!intent.bound or !std.mem.eql(u8, &intent.digest, &digest)) return false;
    switch (intent.source) {
        .operator => {
            return std.ascii.eqlIgnoreCase(intent.account(), account);
        },
        .persona_granted, .persona_verified, .persona_claimed => {
            if (!std.ascii.eqlIgnoreCase(intent.account(), account)) return false;
            return self.personaHostSource(account, conn.session.host()) == intent.source;
        },
        else => return false,
    }
}

/// Revoking an explicit host must choose an actual replacement even when
/// friendly account cloaks are disabled. Recompute from the accepted peer
/// address under the current keyed policy; without that policy/address use
/// a neutral hidden host rather than disclosing an address hidden by the
/// previous persona. Stage without publishing, then use ordinary CHGHOST
/// delivery custody while the old prefix is still available.
pub fn replaceRejectedAccountHost(self: anytype, id: client_model.ClientId, conn: *ConnState) void {
    var old_buf: [cloak.max_cloak_len]u8 = undefined;
    const old = conn.session.host();
    if (old.len > old_buf.len) {
        var hidden_buf: [cloak.max_cloak_len]u8 = undefined;
        setPresentedHost(conn, self.hiddenCloakHost(&hidden_buf), .generated_address);
        self.poisonOwnedDelivery(conn);
        return;
    }
    @memcpy(old_buf[0..old.len], old);
    const old_intent = conn.host_presentation;
    var hidden_buf: [cloak.max_cloak_len]u8 = undefined;
    setPresentedHost(conn, self.hiddenCloakHost(&hidden_buf), .generated_address);
    if (self.config.cloak_key != null) self.applyVisibleHost(conn);
    const next_source = conn.host_presentation.source;
    var next_buf: [cloak.max_cloak_len]u8 = undefined;
    const next_len = conn.session.host().len;
    @memcpy(next_buf[0..next_len], conn.session.host());
    conn.session.setVisibleHost(old_buf[0..old.len]);
    conn.host_presentation = old_intent;
    const next = next_buf[0..next_len];
    if (std.mem.eql(u8, conn.session.host(), next)) {
        recordHostPresentation(conn, next_source);
        return;
    }
    self.applyVhostLineWithSource(id, conn, next, next_source) catch {};
    // Output/fanout may fail after committing the host. If an earlier
    // validation/build failure prevented the commit, fail closed with the
    // computed public host and abort this attachment's delivery custody.
    if (!std.mem.eql(u8, conn.session.host(), next) or conn.host_presentation.source != next_source) {
        setPresentedHost(conn, next, next_source);
        self.poisonOwnedDelivery(conn);
    }
}

/// Successful account replacement is an authority boundary for live media.
/// Retire the old account's physical publisher while its nick, membership,
/// and account route are still intact. Failed authentication never reaches
/// this helper, and a case-insensitive same-account refresh is a no-op.
pub fn retireMediaBeforeAccountMutation(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    target_account: ?[]const u8,
) void {
    const old_account = conn.session.account() orelse return;
    if (target_account) |target| {
        if (std.ascii.eqlIgnoreCase(old_account, target)) return;
    }
    self.leaveAllMediaRooms(id, conn);
    conn.clearMediaCall();
    if (!self.mediaCryptoCleanupPending(id, conn)) conn.clearMediaE2eeAttachment();
}

/// Shared post-authentication login sequence. The factor is `.none`, which
/// still elevates an account that was never passkey-locked.
pub fn finishLogin(self: anytype, conn: *ConnState, account: []const u8) !void {
    try finishLoginWithFactor(self, conn, account, .none);
}

/// Shared post-authentication login sequence, factored so a password-less
/// login (WEBAUTHN AUTH-FINISH) fires the same side effects as the IDENTIFY
/// success path (`handleIdentify`): bind the session to `account`, emit the
/// account-change/registration notices, restore metadata/silence, elevate an
/// operator whose account is oper-bound, track the session, and run the login
/// deliverables (memo, autojoin, welcome, nick protection). The caller has
/// already verified the credential and cleared the login throttle. This
/// mirrors — and is intentionally kept in lockstep with — the tail of
/// `handleIdentify`; it does NOT emit the "You are now identified" notice so
/// each caller can print its own success line. `factor` is recorded after
/// `loginAs` clears the previous one, and it is what the operator step-up
/// gate reads.
pub fn finishLoginWithFactor(
    self: anytype,
    conn: *ConnState,
    account: []const u8,
    factor: dispatch.SessionAuthFactor,
) !void {
    if (!self.authenticationAvailable()) return error.StorePoisoned;
    if (self.account_services) |svc| {
        if (svc.accountAuthBlocked(account)) return error.AccountBlocked;
    }
    const id = idFromToken(conn.token);
    if (!self.retireOrdinaryGuestForAccountBind(conn)) return error.GuestPresenceUnavailable;
    retireMediaBeforeAccountMutation(self, id, conn, account);
    _ = clearOperAuthorityTransition(self, id, conn, true, "account authentication replaced operator authority");
    // Re-login to a different account: drop the previous account's session
    // binding first (mirrors handleLogout / handleIdentify) so a stale
    // SessionStore entry can't keep this connection in the old delivery set.
    if (conn.session.account()) |old| {
        if (!std.ascii.eqlIgnoreCase(old, account))
            _ = self.removeTrackedSession(old, monitorIdFromClient(id));
    }
    loginSession(conn, account);
    conn.session.auth_factor = factor;
    publishAuthenticatedIdentity(self, id, conn);
    self.restoreAccountMetadata(conn, account);
    self.restoreAccountSilence(conn, account);
    try elevateOperFromAccount(self, conn);
    const factor_attached = server_mod.LinuxServer.isGuestPlaceholderNick(conn.session.displayName(), account) and
        self.tryAttachLiveCanonicalSessionForLogin(id, conn, account);
    if (conn.closing) return;
    if (!factor_attached) {
        self.tryRenameGuestToAccountNick(id, conn, account);
        self.trackSession(id, conn);
    }
    self.armBoundedExactResumeHoldIfNeeded(id, conn);
    if (!try self.enforceE2eeSessionEligibility(id, conn)) return;
    try self.deliverMemo(conn);
    if (!factor_attached) self.applyLoginJoinState(id, conn);
    self.deliverWelcome(conn);
    self.emitClientRegistered(id, conn);
    self.evaluateNickProtection(conn);
}
