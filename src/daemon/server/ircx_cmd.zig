// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IRCX channel access, event/property/create/whisper/metadata commands
//! (`MODEX`, `SACCESS`, `ACCESS`, `CREATE`, `METADATA`, etc.) extracted from
//! `server.zig`.

const std = @import("std");

const server_mod = @import("../server.zig");
const messaging_cmd = @import("messaging_cmd.zig");
const auditorium = server_mod.auditorium;
const auditoriumRank = server_mod.LinuxServer.auditoriumRank;
const mode_lock_mod = server_mod.mode_lock_mod;
const chanmode = @import("../chanmode.zig");
const chanmode_ext = @import("../../proto/chanmode_ext.zig");
const channel_prop_event = @import("../../proto/channel_prop_event.zig");
const client_model = @import("../client.zig");
const cloak = @import("../../proto/cloak.zig");
const dispatch = @import("../dispatch.zig");
const e2ee_policy = @import("../../proto/e2ee_policy.zig");
const extended_monitor_store = @import("../../proto/extended_monitor_store.zig");
const ircx_access_advisor = @import("../ircx_access_advisor.zig");
const ircx_access_store = @import("../../proto/ircx_access_store.zig");
const ircx_directory = @import("../ircx_directory.zig");
const ircx_modex = @import("../../proto/ircx_modex.zig");
const ircx_prop_inspector = @import("../ircx_prop_inspector.zig");
const ircx_prop_providers = @import("../../proto/ircx_prop_providers.zig");
const ircx_prop_store = @import("../../proto/ircx_prop_store.zig");
const mesh_clock_mod = @import("../../substrate/undertow/mesh_clock.zig");
const message_relay = @import("../../substrate/undertow/message_relay.zig");
const message_relay_v2 = @import("../../substrate/undertow/message_relay_v2.zig");
const metadata_proto = @import("../../proto/metadata.zig");
const metadata_store = @import("../../proto/metadata_store.zig");
const monitor = @import("../../proto/monitor.zig");
const msgid_mod = @import("../../proto/msgid.zig");
const permission_explain = @import("../permission_explain.zig");
const protocol_inventory = @import("../../proto/protocol_inventory.zig");
const s2s_link = @import("../s2s_link.zig");
const sasl = @import("../../proto/sasl.zig");
const sasl_mechrouter = @import("../../proto/sasl_mechrouter.zig");
const sealed_room = @import("../../proto/sealed_room.zig");
const silence = @import("../../proto/silence.zig");
const svc_operaudit = @import("../svc_operaudit.zig");
const topic_tag = @import("../../proto/topic_tag.zig");
const whisper = @import("../../proto/whisper.zig");
const world_model = @import("../world.zig");

const Buf = server_mod.Buf;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const ConnState = server_mod.ConnState;
const Reactor = server_mod.Reactor;
const Server = server_mod.Server;
const account_register = server_mod.account_register;
const appendModeLetter = server_mod.appendModeLetter;
const appendSaslInfoMech = server_mod.appendSaslInfoMech;
const appendToConn = server_mod.appendToConn;
const banContextFor = server_mod.banContextFor;
const clientIdFromMonitor = server_mod.clientIdFromMonitor;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const clientPrefix = server_mod.clientPrefix;
const default_reply_bytes = server_mod.default_reply_bytes;
const emitReplyLine = server_mod.emitReplyLine;
const formatMessage = server_mod.formatMessage;
const hostOf = server_mod.hostOf;
const irc_line = server_mod.irc_line;
const ircx_auth = server_mod.ircx_auth;
const ircx_create_cmd = server_mod.ircx_create_cmd;
const ircx_saccess = server_mod.ircx_saccess;
const list = server_mod.list;
const modexDirectExtFlag = server_mod.modexDirectExtFlag;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const queueNumeric = server_mod.queueNumeric;
const serverTimeValue = server_mod.serverTimeValue;
const serverTimeValueAt = server_mod.serverTimeValueAt;
const server_name = server_mod.server_name;
const services_mod = server_mod.services_mod;
const statusPrefixRank = server_mod.statusPrefixRank;
const who = server_mod.who;
const worldIdFromClient = server_mod.worldIdFromClient;
const AcceptedAuthoredRelayV2 = server_mod.LinuxServer.AcceptedAuthoredRelayV2;
const MsgTags = server_mod.LinuxServer.MsgTags;
const RelayScope = server_mod.LinuxServer.RelayScope;
const accessEntryAllowsJoin = server_mod.LinuxServer.accessEntryAllowsJoin;
const canonicalDevicePropKey = server_mod.LinuxServer.canonicalDevicePropKey;
const channelSpeechGate = server_mod.LinuxServer.channelSpeechGate;
const handleMode = server_mod.LinuxServer.handleMode;
const isReadMarkerPropKey = server_mod.LinuxServer.isReadMarkerPropKey;
const isReservedDevicePropPrefix = server_mod.LinuxServer.isReservedDevicePropPrefix;
const joinOne = server_mod.LinuxServer.joinOne;
const joinOneWith = server_mod.LinuxServer.joinOneWith;
const loginMechanismFromIrcx = server_mod.LinuxServer.loginMechanismFromIrcx;
const loginSession = server_mod.LinuxServer.loginSession;
const overrideActive = server_mod.LinuxServer.overrideActive;
const parseGeoIp = server_mod.LinuxServer.parseGeoIp;
const senderSilenced = server_mod.LinuxServer.senderSilenced;
const serverAccessReason = server_mod.LinuxServer.serverAccessReason;
const slowmodeKey = server_mod.LinuxServer.slowmodeKey;
const slowmodeTooSoon = server_mod.LinuxServer.slowmodeTooSoon;
const validDurableDeviceValue = server_mod.LinuxServer.validDurableDeviceValue;

/// MODEX <#chan[,nick]> [+/-NAMED...] — IRCX named-mode front-end. Translates
/// named modes (AUTHONLY/OWNER/…) to mode letters and delegates to the regular
/// MODE engine (which gates + broadcasts). A bare MODEX queries active modes
/// (RPL_MODEXLIST 826 + RPL_MODEXEND 827).
pub fn handleModex(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (try ircx_directory.handleModexExtended(self, id, conn, parsed.paramSlice())) return;
    var changes_buf: [ircx_modex.DEFAULT_MAX_CHANGES]ircx_modex.ModeChange = undefined;
    const req = ircx_modex.parseParams(parsed.paramSlice(), &changes_buf) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MODEX"}, "Invalid MODEX");
        return;
    };
    const channel = req.target.channel;
    if (self.channelConcealedOrMissing(id, channel, overrideActive(conn))) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    if (req.changes.len == 0) {
        // Query: collect active mode letters (base + IRCX-extended) as names.
        const ctx = ircx_modex.ReplyContext{ .server_name = self.serverName(), .requester = conn.session.displayName() };
        var names: [48][]const u8 = undefined;
        var nn: usize = 0;
        var flags_buf: [16]u8 = undefined;
        const base = self.world.channelModeString(channel, &flags_buf);
        var ext_buf: [32]u8 = undefined;
        const ext = chanmode_ext.renderModes(self.world.channelExtModes(channel), &ext_buf) catch ext_buf[0..0];
        for ([_][]const u8{ base, ext }) |letters| {
            for (letters) |c| {
                if (c == '+' or c == '-') continue;
                if (ircx_modex.letterToName(c)) |name| {
                    if (nn < names.len) {
                        names[nn] = name;
                        nn += 1;
                    }
                } else |_| {}
            }
        }
        var lbuf: [default_reply_bytes]u8 = undefined;
        if (ircx_modex.writeModexList(&lbuf, ctx, channel, names[0..nn])) |line| {
            try appendToConn(conn, line);
        } else |_| {}
        var ebuf: [default_reply_bytes]u8 = undefined;
        if (ircx_modex.writeModexEnd(&ebuf, ctx, channel)) |line| {
            try appendToConn(conn, line);
        } else |_| {}
        return;
    }
    var has_named_ext = false;
    for (req.changes) |chg| {
        if (modexDirectExtFlag(chg) != null) {
            has_named_ext = true;
            break;
        }
    }
    var direct_applied_buf: [64]u8 = undefined;
    var direct_applied = Buf{ .storage = &direct_applied_buf };
    var direct_sign: u8 = 0;
    if (has_named_ext) {
        const active_override = overrideActive(conn);
        const setter_opt = self.world.memberModes(channel, worldIdFromClient(id));
        if (setter_opt == null and !active_override) {
            try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
            return;
        }
        const setter = setter_opt orelse world_model.MemberModes.empty();
        if (!setter.isOperator() and !active_override) {
            try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
            return;
        }
        const override_modex_bypass = active_override and !setter.isOperator();
        const mlock_spec_str: ?[]const u8 = if (!conn.session.isOper() and !setter.contains(.founder))
            self.mlocks.get(channel)
        else
            null;
        const mlock_spec: ?mode_lock_mod.LockSpec = if (mlock_spec_str) |spec_str|
            (mode_lock_mod.LockSpec.parse(spec_str) catch null)
        else
            null;
        for (req.changes) |chg| {
            const flag = modexDirectExtFlag(chg) orelse continue;
            if (chanmode_ext.requiresOper(flag) and !conn.session.isOper()) {
                try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "That channel mode is operator-only");
                continue;
            }
            const on = chg.op == .add;
            if (mlock_spec) |spec| {
                if (chg.letter) |ltr| {
                    if (mode_lock_mod.evaluate(spec, ltr, on) == .forbid) {
                        var nb: [default_reply_bytes]u8 = undefined;
                        const note = std.fmt.bufPrint(&nb, "Mode +{c} is locked by services (MLOCK {s})", .{ ltr, mlock_spec_str.? }) catch continue;
                        try self.noticeTo(conn, note);
                        continue;
                    }
                }
            }
            const changed = self.world.setChannelExtFlag(channel, flag, on) catch continue;
            if (changed) appendModeLetter(&direct_applied, &direct_sign, chg.op.sign(), chg.letter.?);
        }
        if (direct_applied.written().len != 0) {
            var prefix_buf: ClientPrefixBuffer = undefined;
            var line_buf: [default_reply_bytes]u8 = undefined;
            const msg = try formatMessage(&line_buf, clientPrefix(conn, &prefix_buf), "MODE", &.{ channel, direct_applied.written() }, null);
            try self.broadcastChannel(channel, msg, null);
            self.announceChannelModeState(channel);
            if (override_modex_bypass) self.auditOverrideUse(conn, "MODEX", channel, "changed named channel mode without normal channel authority");
        }
    }
    // Set: synthesize equivalent MODE letters for the non-direct cases and
    // delegate (reuses all gating, tier rules, and broadcast). Member-mode
    // nicks become positional params, appended in the same order as their
    // letters so handleMode aligns them.
    var synth = irc_line.LineView{ .raw = "", .command = "MODE" };
    synth.params[0] = channel;
    synth.param_count = 1;
    var ms_buf: [128]u8 = undefined;
    var ms = Buf{ .storage = &ms_buf };
    for (req.changes) |chg| {
        if (modexDirectExtFlag(chg) != null) continue;
        if (chg.letter) |letter| {
            ms.appendByte(chg.op.sign()) catch break;
            ms.appendByte(letter) catch break;
        }
    }
    if (ms.written().len == 0) return;
    synth.params[1] = ms.written();
    synth.param_count = 2;
    for (req.changes) |chg| {
        if (modexDirectExtFlag(chg) != null) continue;
        if (chg.letter == null) continue;
        if (chg.param) |p| {
            if (synth.param_count < synth.params.len) {
                synth.params[synth.param_count] = p;
                synth.param_count += 1;
            }
        }
    }
    try self.handleMode(id, conn, &synth);
}

fn handleServerAccessRequest(self: anytype, conn: *ConnState, req: ircx_saccess.Request) !void {
    if (!self.requirePriv(conn, .service_admin)) return;
    _ = self.saccess.pruneExpired(self.accessNowSeconds());
    const ctx = ircx_saccess.ReplyContext{ .server_name = self.serverName(), .requester = conn.session.displayName() };
    var buf: [default_reply_bytes]u8 = undefined;
    switch (req) {
        .list => |entry_type| {
            if (ircx_saccess.buildAccessStart(&buf, ctx)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
            var entries: [256]ircx_saccess.Entry = undefined;
            const rows = self.saccess.list(entry_type, &entries) catch entries[0..0];
            for (rows) |entry| {
                var ebuf: [default_reply_bytes]u8 = undefined;
                const line = ircx_saccess.buildAccessEntry(&ebuf, ctx, entry) catch continue;
                try appendToConn(conn, line);
            }
            var end_buf: [default_reply_bytes]u8 = undefined;
            if (ircx_saccess.buildAccessEnd(&end_buf, ctx)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
        },
        .add => |entry| {
            self.saccess.add(entry) catch {
                try queueNumeric(conn, .ERR_TOOMANYACCESSES, &.{"*"}, "Cannot add SACCESS entry");
                return;
            };
            const stored = blk: {
                var rows: [256]ircx_saccess.Entry = undefined;
                const listed = self.saccess.list(entry.entry_type, &rows) catch break :blk entry;
                for (listed) |row| {
                    if (std.ascii.eqlIgnoreCase(row.mask, entry.mask)) break :blk row;
                }
                break :blk entry;
            };
            // Durable mirror: persist AFTER the live add succeeds so the
            // entry (including its absolute expires_at) replays on the next boot.
            self.persistSaccessMirror(stored);
            if (ircx_saccess.buildAccessAdd(&buf, ctx, stored)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
        },
        .delete => |entry| {
            const removed = self.saccess.remove(entry.entry_type, entry.mask) catch false;
            // Persist the delete unconditionally so a stale persisted entry
            // (e.g. one that pre-dated this process) is also reaped.
            self.deleteSaccessMirror(entry.entry_type, entry.mask);
            _ = removed;
            if (ircx_saccess.buildAccessDelete(&buf, ctx, entry)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
        },
        .clear => |entry_type| {
            _ = self.saccess.clear(entry_type);
            self.clearSaccessMirror(entry_type);
            if (ircx_saccess.buildAccessEnd(&buf, ctx)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
        },
    }
}

pub fn handleSaccess(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (try ircx_access_advisor.handleSaccessExtended(self, conn, parsed)) return;
    const req = ircx_saccess.parseSaccess(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"SACCESS"}, "Invalid SACCESS");
        return;
    };
    try handleServerAccessRequest(self, conn, req);
}

fn auditAccessChange(self: anytype, conn: *ConnState, action: svc_operaudit.Action, channel: []const u8, detail: []const u8) void {
    const proof_id = self.recordOperAudit(conn.session.displayName(), action, channel, detail);
    var event_buf: [default_reply_bytes]u8 = undefined;
    const event_note = if (proof_id) |pid|
        std.fmt.bufPrint(&event_buf, "ACCESS {s} {s} proof={s}", .{ channel, detail, pid[0..] }) catch return
    else
        std.fmt.bufPrint(&event_buf, "ACCESS {s} {s}", .{ channel, detail }) catch return;
    self.publishOperEvent(.oper_action, .notice, event_note) catch {};
}

pub const JoinExplanation = struct {
    rule: []const u8 = "allow",
    result: []const u8 = "policy_allow",
    expiry: enum { none_recorded, permanent, absolute_seconds, absolute_millis, unknown } = .none_recorded,
    seconds: u64 = 0,
    millis: i64 = 0,
    mask: ?[]const u8 = null,
    reason: ?[]const u8 = null,
    issuer: ?[]const u8 = null,
};
pub fn redactOtherSubjectExpiry(explanation: *JoinExplanation, named_other: bool, source_read: bool) void {
    if (named_other and !source_read) {
        explanation.expiry = .unknown;
        explanation.seconds = 0;
        explanation.millis = 0;
    }
}
fn explanationForSaccess(entry: ircx_saccess.Entry, rule: []const u8, expose_expiry: bool) JoinExplanation {
    return .{ .rule = rule, .result = "connection_context", .expiry = if (expose_expiry and (entry.duration == null or entry.duration.? == 0)) .permanent else .unknown, .mask = entry.mask, .reason = entry.reason };
}
fn explanationFieldSafe(value: []const u8) bool {
    for (value) |byte| if (byte < 0x20 or byte == 0x7f) return false;
    return true;
}
pub fn emitJoinExplanation(self: anytype, requester: *ConnState, explanation: JoinExplanation, private_details: bool) !void {
    var expiry_buf: [64]u8 = undefined;
    const expiry = switch (explanation.expiry) {
        .absolute_seconds => try std.fmt.bufPrint(&expiry_buf, "absolute_unix_seconds:{d}", .{explanation.seconds}),
        .absolute_millis => try std.fmt.bufPrint(&expiry_buf, "absolute_store_millis:{d}", .{explanation.millis}),
        else => @tagName(explanation.expiry),
    };
    var line: [default_reply_bytes]u8 = undefined;
    try self.noticeTo(requester, try std.fmt.bufPrint(&line, "ACCESS EXPLAIN result={s} rule={s} expiry={s} details={s}", .{ explanation.result, explanation.rule, expiry, if (private_details) "authorized" else "redacted" }));
    if (private_details) {
        if (explanation.mask) |mask| {
            if (explanationFieldSafe(mask)) try self.noticeTo(requester, try std.fmt.bufPrint(&line, "ACCESS EXPLAIN mask={s}", .{mask}));
        }
        if (explanation.issuer) |issuer| {
            if (explanationFieldSafe(issuer)) try self.noticeTo(requester, try std.fmt.bufPrint(&line, "ACCESS EXPLAIN issuer={s}", .{issuer}));
        }
        if (explanation.reason) |reason| {
            if (explanationFieldSafe(reason)) try self.noticeTo(requester, try std.fmt.bufPrint(&line, "ACCESS EXPLAIN reason={s}", .{reason}));
        }
    }
}

fn canReadAkickExplanation(self: anytype, requester: *const ConnState, channel: []const u8) bool {
    const services = self.account_services orelse return false;
    const account = requester.session.account() orelse return false;
    const level = (services.channelAccessLevelFor(channel, account) catch return false) orelse return false;
    return level.allows(.admin);
}

/// Read-only current direct JOIN policy snapshot, with no key supplied.
/// Connection admission context is distinct from the direct JOIN decision;
/// SACCESS GAG affects speech, and host GRANT does not override NOCHANNEL.
fn handleAccessExplain(self: anytype, requester_id: client_model.ClientId, requester: *ConnState, params: []const []const u8) !void {
    const req = permission_explain.parseExplainRequest(params) orelse {
        try self.noticeTo(requester, "ACCESS EXPLAIN unavailable");
        return;
    };
    const authorized = requester.session.hasPriv(.audit_read);
    const named_other = req.namedOther(requester.session.displayName());
    // No World/nick/channel lookup can occur before this capability gate.
    if (named_other and !authorized) {
        try self.noticeTo(requester, "ACCESS EXPLAIN unavailable");
        return;
    }
    const acquired = self.lockModulePolicy();
    defer self.unlockModulePolicy(acquired);
    const channel = req.channel;
    if (!world_model.isChannelName(channel) or channel.len > self.config.channellen or
        !self.world.channelExists(channel) or (self.channelHiddenFromWhois(channel, worldIdFromClient(requester_id)) and !(named_other and requester.session.hasPriv(.oper_spy))))
    {
        try self.noticeTo(requester, "ACCESS EXPLAIN unavailable");
        return;
    }
    const subject_id = if (named_other) blk: {
        const wid = self.world.findNick(req.subject.named) orelse {
            try self.noticeTo(requester, "ACCESS EXPLAIN unavailable");
            return;
        };
        break :blk clientIdFromWorld(wid);
    } else requester_id;
    const subject = self.connFor(subject_id) orelse {
        try self.noticeTo(requester, "ACCESS EXPLAIN unavailable");
        return;
    };
    if (subject.closing or subject.s2s != null or subject.s2s_secured != null) {
        try self.noticeTo(requester, "ACCESS EXPLAIN unavailable");
        return;
    }
    if (req.action == .speak) return explainSpeak(self, requester_id, requester, subject_id, subject, channel, named_other);
    const saccess_details = named_other and requester.session.hasPriv(.service_admin);
    const access_details = named_other and self.accessCanManage(requester_id, requester, channel, null);
    // Same single matcher as connection enforcement: GRANT, DENY, GAG.
    switch (self.serverAccessRule(subject)) {
        .grant => |entry| try emitJoinExplanation(self, requester, explanationForSaccess(entry, "connection_saccess_grant", !named_other or saccess_details), saccess_details),
        .deny => |entry| try emitJoinExplanation(self, requester, explanationForSaccess(entry, "connection_saccess_deny", !named_other or saccess_details), saccess_details),
        .gag => |entry| try emitJoinExplanation(self, requester, explanationForSaccess(entry, "connection_saccess_gag", !named_other or saccess_details), saccess_details),
        .allow => {},
    }
    if (self.saccess.matchChannel(channel)) |entry| {
        var explanation = explanationForSaccess(entry, "saccess_nochannel", !named_other or saccess_details);
        explanation.result = "policy_deny";
        try emitJoinExplanation(self, requester, explanation, saccess_details);
        return;
    }
    const wid = worldIdFromClient(subject_id);
    const member = self.world.isMember(channel, wid);
    if (!member) {
        if (self.chan_resv.match(channel, self.nowMs())) |resv| if (!subject.session.isOper()) {
            try emitJoinExplanation(self, requester, .{ .rule = "channel_reservation", .result = "policy_deny", .expiry = if (resv.expires_ms == 0) .permanent else .absolute_millis, .millis = resv.expires_ms, .mask = resv.pattern, .reason = resv.reason, .issuer = resv.set_by }, named_other and requester.session.isOper());
            return;
        };
        const cap = if (subject.class_policy.max_channels != 0) subject.class_policy.max_channels else self.config.chanlimit;
        if (!subject.session.isOper() and self.world.channelCountOf(wid) >= cap) {
            try emitJoinExplanation(self, requester, .{ .rule = "channel_limit", .result = "policy_deny" }, false);
            return;
        }
    } else {
        try emitJoinExplanation(self, requester, .{ .rule = "already_member" }, false);
        return;
    }
    const gate = self.joinPolicyGate(subject, subject_id, channel, null, false);
    var explanation: JoinExplanation = .{ .rule = @tagName(gate.rule), .result = if (gate.numeric == null) "policy_allow" else "policy_deny" };
    var private_details = false;
    if (gate.rule == .restricted or gate.rule == .access_unavailable) explanation.expiry = .unknown;
    if (gate.override_used and gate.numeric == null) explanation.rule = "oper_override";
    if (gate.akick) |ak| {
        private_details = named_other and canReadAkickExplanation(self, requester, channel);
        explanation.mask = ak.mask;
        explanation.reason = ak.reason;
        explanation.issuer = ak.setter;
        explanation.expiry = if (ak.expires_at_ms == null) .permanent else .absolute_millis;
        explanation.millis = ak.expires_at_ms orelse 0;
        redactOtherSubjectExpiry(&explanation, named_other, private_details);
    } else if (gate.access_entry) |entry| {
        private_details = access_details;
        explanation.mask = entry.mask;
        explanation.issuer = entry.set_by;
        explanation.expiry = if (entry.expires_at == null) .permanent else .absolute_seconds;
        explanation.seconds = entry.expires_at orelse 0;
        redactOtherSubjectExpiry(&explanation, named_other, access_details);
        if (gate.numeric == null and accessEntryAllowsJoin(entry)) explanation.rule = "access_allow";
    }
    if (gate.numeric != null) {
        if (self.world.forwardOf(channel) != null) explanation.result = "conditional_forward_not_evaluated";
        try emitJoinExplanation(self, requester, explanation, private_details);
        return;
    }
    const invited = self.world.hasInvite(channel, wid);
    if (!subject.session.isOper() and !invited and self.world.throttleWouldDeny(channel, self.nowMs(), self.config.raid_joins, self.config.raid_secs)) {
        try emitJoinExplanation(self, requester, .{ .rule = "join_throttle", .result = "policy_deny" }, false);
        return;
    }
    const access_override = if (gate.access_entry) |entry| accessEntryAllowsJoin(entry) else false;
    if (!access_override and !invited and self.isChannelFull(channel)) {
        if (!overrideActive(subject)) {
            explanation = .{ .rule = "channel_full", .result = if (self.world.channelHasExtFlag(channel, .cloneable) or self.world.forwardOf(channel) != null) "conditional_redirect_not_evaluated" else "policy_deny" };
        }
    }
    try emitJoinExplanation(self, requester, explanation, private_details);
}

/// Q04: explain whether `subject` may PRIVMSG `channel` now. Samples the
/// same facts `senderSilenced` and `channelSpeechGate` read; never records
/// a slowmode send, audits an override, or touches delivery state.
fn explainSpeak(
    self: anytype,
    requester_id: client_model.ClientId,
    requester: *ConnState,
    subject_id: client_model.ClientId,
    subject: *ConnState,
    channel: []const u8,
    named_other: bool,
) !void {
    const wid = worldIdFromClient(subject_id);
    const member_modes = self.world.memberModes(channel, wid) orelse world_model.MemberModes.empty();
    var mask_buf: ClientPrefixBuffer = undefined;
    const mask = clientPrefix(subject, &mask_buf);
    var banned = false;
    var muted = false;
    if (mask.len != 0) {
        var chan_buf: [64][]const u8 = undefined;
        const ban_ctx = banContextFor(self, subject, wid, mask, &chan_buf);
        banned = self.world.isBannedCtx(channel, ban_ctx);
        muted = self.world.isMutedCtx(channel, ban_ctx);
    }
    // World matchers report only a bool, so matched entries carry no
    // mask/issuer/reason and expiry stays `none_recorded`.
    const facts: permission_explain.SpeakFacts = .{
        .override_active = overrideActive(subject),
        .silence = self.senderSilenceKind(subject),
        .member = self.world.isMember(channel, wid),
        .can_speak_moderated = member_modes.canSpeakModerated(),
        .channel_operator = member_modes.isOperator(),
        .network_oper = subject.session.isOper(),
        .has_account = subject.session.account() != null,
        .has_prefix = mask.len != 0,
        .no_external = self.world.channelHasFlag(channel, .no_external),
        .moderated = self.world.channelHasFlag(channel, .moderated),
        .mod_reg = self.world.channelHasFlag(channel, .mod_reg),
        .opmoderate = self.world.channelHasExtFlag(channel, .opmoderate),
        .ban = if (banned) .{} else null,
        .quiet = if (muted) .{} else null,
        .nocolor = self.world.channelHasExtFlag(channel, .nocolor),
        .no_ctcp = self.world.channelHasFlag(channel, .no_ctcp),
        .no_notice = self.world.channelHasFlag(channel, .no_notice),
        .e2ee_required = channelEncryptionPolicy(self, channel) == .required,
        .pacing = .{
            .slowmode_gap_ms = self.channelSlowmodeGapMs(channel),
            .lag_gap_ms = self.channelLagGapMs(channel),
            .slowvoice_exempt = self.channelSlowmodeVoiceExempt(channel),
            .last_send = slowmodeLastSend(self, channel, subject.session.displayName()),
        },
    };
    const view = permission_explain.explainSpeak(facts, .{
        .named_other = named_other,
        .source_read = named_other and self.accessCanManage(requester_id, requester, channel, null),
        .audit_read = requester.session.hasPriv(.audit_read),
    });
    const wire: permission_explain.Wire = .{ .server_name = self.serverName(), .nick = requester.session.displayName() };
    var line_buf: [permission_explain.max_line_bytes]u8 = undefined;
    const summary = permission_explain.formatSpeakLine(&line_buf, wire, view, .summary) orelse {
        try self.noticeTo(requester, "ACCESS EXPLAIN unavailable");
        return;
    };
    try emitReplyLine(requester, summary);
    inline for (.{ .context, .mask, .issuer, .reason }) |kind| {
        if (permission_explain.formatSpeakLine(&line_buf, wire, view, kind)) |line| try emitReplyLine(requester, line);
    }
}

/// Q04: read-only view of the slowmode/LAG limiter, with the same verdicts
/// as `slowmodeTooSoon`: an unusable key or clock regression denies.
fn slowmodeLastSend(self: anytype, channel: []const u8, nick: []const u8) permission_explain.LastSend {
    var buf: [slowmode_key_max]u8 = undefined;
    const key = slowmodeKey(channel, nick, &buf) orelse return .unknown;
    const last = self.slowmode_last.get(key) orelse return .none;
    const now = self.nowU64();
    if (now < last) return .unknown;
    return .{ .elapsed_ms = now - last };
}

/// P08: read-only moderation-impact preview. Evaluates a candidate
/// ACCESS rule against caller-supplied representative subjects using
/// the store's production matcher; never stores the rule. Cloak
/// derivation is per-subject address state and is not evaluated here,
/// which the reply states explicitly.
fn handleAccessPreview(self: anytype, id: client_model.ClientId, conn: *ConnState, params: []const []const u8) !void {
    // ACCESS <channel> PREVIEW <level> <mask> [timeout_seconds] <subject>...
    if (params.len < 5) {
        try self.noticeTo(conn, "ACCESS PREVIEW unavailable");
        return;
    }
    const channel = params[0];
    const level = ircx_access_store.Level.parse(params[2]) orelse {
        try self.noticeTo(conn, "ACCESS PREVIEW unavailable");
        return;
    };
    if (!self.accessCanManage(id, conn, channel, level)) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }
    var timeout: ?u64 = null;
    var subject_start: usize = 4;
    if (params.len >= 6) {
        const maybe_timeout = params[4];
        const all_digits = maybe_timeout.len > 0 and for (maybe_timeout) |c| {
            if (!std.ascii.isDigit(c)) break false;
        } else true;
        if (all_digits) {
            timeout = std.fmt.parseUnsigned(u64, maybe_timeout, 10) catch null;
            if (timeout != null) subject_start = 5;
        }
    }
    const subjects = params[subject_start..];
    if (subjects.len == 0) {
        try self.noticeTo(conn, "ACCESS PREVIEW unavailable");
        return;
    }
    self.access.now_seconds = self.accessNowSeconds();
    var rows: [16]ircx_access_store.AccessStore.PreviewRow = undefined;
    const cloak_ctx = self.cloakMatchContext(conn);
    const preview = self.access.previewMatchWithCloak(.{
        .channel = channel,
        .level = level,
        .mask = params[3],
        .timeout = timeout,
    }, subjects, cloak_ctx, self.access.now_seconds, &rows) catch {
        try self.noticeTo(conn, "ACCESS PREVIEW unavailable");
        return;
    };
    const precedence = self.access.previewPrecedence(channel, level, params[3], self.access.now_seconds);
    var line: [default_reply_bytes]u8 = undefined;
    const expiry: u64 = preview.expires_at orelse 0;
    try self.noticeTo(conn, try std.fmt.bufPrint(&line, "ACCESS PREVIEW channel={s} level={s} matched={d}/{d} shown={d} expires_at={d} expired={} cloak={s} precedence={s}", .{
        channel,
        @tagName(level),
        preview.matched_total,
        preview.subjects_total,
        preview.rows.len,
        expiry,
        preview.expired,
        if (cloak_ctx != null) "evaluated" else "unconfigured",
        precedence.token(),
    }));
    for (preview.rows) |row| {
        if (!explanationFieldSafe(row.subject)) continue;
        try self.noticeTo(conn, try std.fmt.bufPrint(&line, "ACCESS PREVIEW subject={s} matches={}", .{ row.subject, row.matches }));
    }
}

/// Q06: reminder sweep using `access_expiry_reminder.Ledger` so each distinct
/// (rule, write, expiry) reminds its authorized issuer exactly once inside the
/// lead window across 60s sweeps, while retrying offline/refused deliveries.
pub fn remindAccessExpiringIssuers(self: anytype) void {
    const reminder = server_mod.access_expiry_reminder;
    self.access.now_seconds = self.accessNowSeconds();
    const Deliverer = struct {
        server: @TypeOf(self),
        pub fn deliver(d: *@This(), due: reminder.Due) bool {
            if (!explanationFieldSafe(due.set_by) or !explanationFieldSafe(due.channel) or !explanationFieldSafe(due.mask)) return false;
            const wid = d.server.world.findNick(due.set_by) orelse return false;
            const issuer_id = clientIdFromWorld(wid);
            const issuer = d.server.connFor(issuer_id) orelse return false;
            if (issuer.closing) return false;
            if (!d.server.accessCanManage(issuer_id, issuer, due.channel, due.level)) return false;
            var line: [default_reply_bytes]u8 = undefined;
            const text = reminder.formatReminder(&line, due) catch return false;
            d.server.deliverNoticeTo(issuer_id, issuer, text) catch return false;
            return true;
        }
    };
    var deliverer = Deliverer{ .server = self };
    _ = reminder.sweep(
        self.access.entries.items,
        self.access.now_seconds,
        reminder.default_lead_s,
        &self.access_expiry_ledger,
        reminder.max_sends_per_sweep,
        &deliverer,
    );
}

/// Q05: `ACCESS <channel> UNDO <change_id>` — reverse a recorded channel
/// ACCESS ADD/DELETE as a new authorized, conflict-checked event.
fn handleAccessUndo(self: anytype, id: client_model.ClientId, conn: *ConnState, params: []const []const u8) !void {
    if (params.len != 3) {
        try self.failReply(conn, "ACCESS", "INVALID_USAGE", "Usage: ACCESS <channel> UNDO <change_id>");
        return;
    }
    const channel = params[0];
    const change_id = std.fmt.parseUnsigned(u64, params[2], 10) catch {
        try self.failReply(conn, "ACCESS", "INVALID_ID", "Change id must be a positive integer");
        return;
    };
    const level = self.access_undo.levelFor(change_id, channel) orelse {
        try self.failReply(conn, "ACCESS", "UNDO_NOT_FOUND", "Unknown or evicted ACCESS change id for this channel");
        return;
    };
    if (!self.accessCanManage(id, conn, channel, level)) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }
    self.access.now_seconds = self.accessNowSeconds();
    self.syncAccessLocalNode();
    const access_hlc_before = self.access.hlc;
    const applied = self.access_undo.applyUndo(&self.access, change_id, channel, conn.session.displayName()) catch |err| {
        const mapped = switch (err) {
            error.NotFound => .{ "UNDO_NOT_FOUND", "Unknown or evicted ACCESS change id for this channel" },
            error.AlreadyUndone => .{ "UNDO_ALREADY_APPLIED", "ACCESS change was already undone" },
            error.Conflict => .{ "UNDO_CONFLICT", "ACCESS entry changed since this record; undo refused" },
            else => .{ "UNDO_FAILED", "Could not apply ACCESS undo" },
        };
        try self.failReply(conn, "ACCESS", mapped[0], mapped[1]);
        return;
    };
    self.broadcastAccessChangesSince(access_hlc_before, channel);
    var detail_buf: [256]u8 = undefined;
    const detail = std.fmt.bufPrint(&detail_buf, "UNDO {d} -> {d} {s} {s}", .{ change_id, applied.undo_id, applied.level.token(), applied.mask }) catch "UNDO";
    auditAccessChange(self, conn, .undo, channel, detail);
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const msg = std.fmt.bufPrint(&msg_buf, "ACCESS UNDO {s} reverted={d} undo_id={d} level={s} mask={s}", .{
        channel,
        change_id,
        applied.undo_id,
        applied.level.token(),
        applied.mask,
    }) catch return;
    try self.noticeTo(conn, msg);
}

pub fn handleAccess(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (try ircx_access_advisor.handleAccessExtended(self, id, conn, parsed)) return;
    if (parsed.param_count >= 2 and std.ascii.eqlIgnoreCase(parsed.paramSlice()[1], "EXPLAIN"))
        return handleAccessExplain(self, id, conn, parsed.paramSlice());
    if (parsed.param_count >= 2 and std.ascii.eqlIgnoreCase(parsed.paramSlice()[1], "PREVIEW"))
        return handleAccessPreview(self, id, conn, parsed.paramSlice());
    if (parsed.param_count >= 2 and std.ascii.eqlIgnoreCase(parsed.paramSlice()[1], "UNDO"))
        return handleAccessUndo(self, id, conn, parsed.paramSlice());
    if (parsed.param_count >= 1 and std.mem.eql(u8, parsed.paramSlice()[0], "*")) {
        const req = ircx_saccess.parseAccess(parsed.paramSlice()) catch {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCESS"}, "Invalid ACCESS");
            return;
        };
        try handleServerAccessRequest(self, conn, req);
        return;
    }
    const req = ircx_access_store.parse(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCESS"}, "Invalid ACCESS");
        return;
    };
    // Refresh the store clock so ADD stamps a correct absolute expiry and
    // LIST/CLEAR see currently-lapsed timed entries as gone.
    self.access.now_seconds = self.accessNowSeconds();
    self.syncAccessLocalNode();
    const ctx = ircx_access_store.ReplyContext{ .server_name = self.serverName(), .requester = conn.session.displayName() };
    var buf: [default_reply_bytes]u8 = undefined;
    switch (req) {
        .list => |sel| {
            if (!self.accessCanManage(id, conn, sel.channel, sel.level)) {
                try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{sel.channel}, "You're not channel operator");
                return;
            }
            if (ircx_access_store.buildAccessStart(&buf, ctx, sel.channel)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
            var views: [ircx_access_store.DEFAULT_MAX_ENTRIES]ircx_access_store.EntryView = undefined;
            const rows = self.access.listMatching(sel, &views) catch views[0..0];
            for (rows) |ev| {
                var ebuf: [default_reply_bytes]u8 = undefined;
                const eln = ircx_access_store.buildAccessEntry(&ebuf, ctx, ev) catch continue;
                try appendToConn(conn, eln);
            }
            var endbuf: [default_reply_bytes]u8 = undefined;
            if (ircx_access_store.buildAccessEnd(&endbuf, ctx, sel.channel)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
        },
        .add => |a| {
            if (!self.accessCanManage(id, conn, a.channel, a.level)) {
                try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{a.channel}, "You're not channel operator");
                return;
            }
            if (overrideActive(conn) and self.accessOverrideWouldBypass(id, a.channel, a.level)) {
                var detail_buf: [192]u8 = undefined;
                const detail = std.fmt.bufPrint(&detail_buf, "ADD {s} {s}", .{ a.level.token(), a.mask }) catch "ADD";
                self.auditOverrideUse(conn, "ACCESS", a.channel, detail);
            }
            const access_hlc_before = self.access.hlc;
            const before_snap = self.access.snapshotEntry(a.channel, a.level, a.mask) orelse ircx_access_store.AccessUndoEntrySnapshot{};
            self.access.add(a.channel, a.level, a.mask, conn.session.displayName(), a.timeout) catch {
                try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{a.channel}, "Cannot add ACCESS entry");
                return;
            };
            const after_snap = self.access.snapshotEntry(a.channel, a.level, a.mask) orelse ircx_access_store.AccessUndoEntrySnapshot{};
            _ = self.access_undo.record(a.channel, a.level, a.mask, before_snap, after_snap);
            self.broadcastAccessChangesSince(access_hlc_before, a.channel);
            const ev = ircx_access_store.EntryView{
                .channel = a.channel,
                .level = a.level,
                .mask = a.mask,
                .set_by = conn.session.displayName(),
                .duration = a.timeout,
            };
            if (ircx_access_store.buildAccessAdd(&buf, ctx, ev)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
            var detail_buf: [256]u8 = undefined;
            const detail = std.fmt.bufPrint(&detail_buf, "ADD {s} {s}", .{ a.level.token(), a.mask }) catch "ADD";
            auditAccessChange(self, conn, .access_add, a.channel, detail);
        },
        .delete => |d| {
            if (!self.accessCanManage(id, conn, d.channel, d.level)) {
                try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{d.channel}, "You're not channel operator");
                return;
            }
            if (overrideActive(conn) and self.accessOverrideWouldBypass(id, d.channel, d.level)) {
                var detail_buf: [192]u8 = undefined;
                const detail = std.fmt.bufPrint(&detail_buf, "DELETE {s} {s}", .{ d.level.token(), d.mask }) catch "DELETE";
                self.auditOverrideUse(conn, "ACCESS", d.channel, detail);
            }
            const access_hlc_before = self.access.hlc;
            const before_snap = self.access.snapshotEntry(d.channel, d.level, d.mask) orelse ircx_access_store.AccessUndoEntrySnapshot{};
            // A missed DELETE still stamps a tombstone (it may retract an
            // in-flight ADD), so originate whenever the store accepted
            // the write, not only when a local row existed.
            const removed = (self.access.remove(d.channel, d.level, d.mask) catch null) != null;
            if (removed) {
                if (before_snap.present) {
                    _ = self.access_undo.record(d.channel, d.level, d.mask, before_snap, .{});
                }
                self.broadcastAccessChangesSince(access_hlc_before, d.channel);
            }
            if (ircx_access_store.buildAccessDelete(&buf, ctx, d)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
            var detail_buf: [256]u8 = undefined;
            const detail = std.fmt.bufPrint(&detail_buf, "DELETE {s} {s}", .{ d.level.token(), d.mask }) catch "DELETE";
            auditAccessChange(self, conn, .access_delete, d.channel, detail);
        },
        .clear => |sel| {
            if (!self.accessCanManage(id, conn, sel.channel, sel.level)) {
                try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{sel.channel}, "You're not channel operator");
                return;
            }
            if (overrideActive(conn) and self.accessOverrideWouldBypass(id, sel.channel, sel.level)) {
                var detail_buf: [64]u8 = undefined;
                const detail = if (sel.level) |level|
                    (std.fmt.bufPrint(&detail_buf, "CLEAR {s}", .{level.token()}) catch "CLEAR")
                else
                    "CLEAR *";
                self.auditOverrideUse(conn, "ACCESS", sel.channel, detail);
            }
            const access_hlc_before = self.access.hlc;
            if ((self.access.clear(sel) catch null) != null)
                self.broadcastAccessChangesSince(access_hlc_before, sel.channel);
            if (ircx_access_store.buildAccessEnd(&buf, ctx, sel.channel)) |line| {
                try appendToConn(conn, line);
            } else |_| {}
            var detail_buf: [64]u8 = undefined;
            const detail = if (sel.level) |level|
                (std.fmt.bufPrint(&detail_buf, "CLEAR {s}", .{level.token()}) catch "CLEAR")
            else
                "CLEAR *";
            auditAccessChange(self, conn, .access_clear, sel.channel, detail);
        },
        .copy => |c| {
            // A template copy writes every level including FOUNDER, so gate it
            // on the FOUNDER tier of the DESTINATION rather than the per-level
            // rank a single ADD needs — otherwise an op could seed itself a
            // FOUNDER entry by copying a channel it controls. The source is
            // gated as a read (LIST rank) for the same reason ACCESS LIST is:
            // an ACL is not public.
            if (!self.accessCanManage(id, conn, c.destination, .founder)) {
                try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{c.destination}, "You're not channel operator");
                return;
            }
            if (!self.accessCanManage(id, conn, c.source, null)) {
                try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{c.source}, "You're not channel operator");
                return;
            }
            if (overrideActive(conn) and
                (self.accessOverrideWouldBypass(id, c.destination, .founder) or
                    self.accessOverrideWouldBypass(id, c.source, null)))
            {
                var od_buf: [192]u8 = undefined;
                const od = std.fmt.bufPrint(&od_buf, "COPY {s}", .{c.source}) catch "COPY";
                self.auditOverrideUse(conn, "ACCESS", c.destination, od);
            }
            const access_hlc_before = self.access.hlc;
            const result = self.access.copyFrom(c.destination, c.source, c.mode) catch {
                // A REPLACE copy clears the destination before its sizing
                // check can refuse, so this failure may already have
                // stamped local tombstones. Originate whatever actually
                // changed or the mesh would diverge permanently.
                self.broadcastAccessChangesSince(access_hlc_before, c.destination);
                try self.failReply(conn, "ACCESS", "ACCESS_COPY_FAILED", "Cannot copy ACCESS template");
                return;
            };
            self.broadcastAccessChangesSince(access_hlc_before, c.destination);
            // Deliberately NO bare 805 here. A client folds 803 -> 804* -> 805
            // and commits whatever it buffered, so an 805 with no preceding
            // burst commits an EMPTY list — which is correct after CLEAR but
            // would wipe the client's view of an ACL that COPY just populated.
            // The NOTE reports the outcome; the client re-LISTs to see it.
            var note_buf: [192]u8 = undefined;
            const note = std.fmt.bufPrint(
                &note_buf,
                "copied {d} entries from {s}, removed {d}; re-run ACCESS {s} LIST",
                .{ result.copied, c.source, result.removed, c.destination },
            ) catch "ACCESS template copied";
            try self.noteReply(conn, "ACCESS", "ACCESS_COPIED", note);
            var detail_buf: [256]u8 = undefined;
            const detail = std.fmt.bufPrint(&detail_buf, "COPY {s} {s} copied={d} removed={d}", .{
                c.source,
                if (c.mode == .replace) "REPLACE" else "MERGE",
                result.copied,
                result.removed,
            }) catch "COPY";
            auditAccessChange(self, conn, .access_copy, c.destination, detail);
        },
    }
}

/// Effective IRCX PROP access level for `conn` mutating `entity`, or null when
/// the client may not write it. Opers act as sysop; channel/member props need
/// channel-operator; user props need self-ownership.
pub fn propAccess(self: anytype, id: client_model.ClientId, conn: *ConnState, entity: ircx_prop_store.Entity) ?ircx_prop_store.AccessLevel {
    if (conn.session.isOper()) return .sysop;
    switch (entity.kind) {
        .channel => {
            const mm = self.world.memberModes(entity.id, worldIdFromClient(id)) orelse return null;
            return if (mm.isOperator()) .owner else null;
        },
        .member => {
            const split = std.mem.indexOfScalar(u8, entity.id, ':') orelse return null;
            const chan = entity.id[0..split];
            const mm = self.world.memberModes(chan, worldIdFromClient(id)) orelse return null;
            return if (mm.isOperator()) .owner else null;
        },
        .user => return if (std.ascii.eqlIgnoreCase(entity.id, conn.session.displayName())) .member else null,
    }
}

pub fn propOverrideWouldBypass(self: anytype, id: client_model.ClientId, entity: ircx_prop_store.Entity) bool {
    return switch (entity.kind) {
        .channel => blk: {
            const mm = self.world.memberModes(entity.id, worldIdFromClient(id)) orelse break :blk true;
            break :blk !mm.isOperator();
        },
        .member => blk: {
            const split = std.mem.indexOfScalar(u8, entity.id, ':') orelse break :blk true;
            const chan = entity.id[0..split];
            const mm = self.world.memberModes(chan, worldIdFromClient(id)) orelse break :blk true;
            break :blk !mm.isOperator();
        },
        .user => false,
    };
}

/// Whether `key` on `entity` is an IRCX secret channel property (the *KEY
/// family), which must not be disclosed to clients lacking the read tier.
fn propIsSecret(entity: ircx_prop_store.Entity, key: []const u8) bool {
    if (entity.kind != .channel) return false;
    const info = ircx_prop_store.channelPropInfo(key) orelse return false;
    return info.secret;
}

/// Minimum channel member rank required to READ a secret channel key, in the
/// per-tier visibility model: OWNERKEY → owner, HOSTKEY → op, VOICEKEY →
/// voice, MEMBERKEY → any member. Ranks match `chanmode.MemberModes.rank()`
/// (founder 4 > owner 3 > op 2 > voice 1 > plain member 0).
fn secretKeyMinRank(key: []const u8) u8 {
    const k = ircx_prop_store.channelPropKey(key) orelse return 0;
    return switch (k) {
        .founderkey => chanmode.rankOfMode(.founder),
        .ownerkey => chanmode.rankOfMode(.owner),
        .hostkey => chanmode.rankOfMode(.op),
        .voicekey => chanmode.rankOfMode(.voice),
        else => 0, // memberkey (any member) + any non-tier key
    };
}

/// Whether member `id`/`conn` may READ the secret key `key` on `entity`.
/// Channel keys use the per-tier rank gate (`secretKeyMinRank`); opers always
/// may; non-channel entities fall back to the coarse `propAccess` gate. This
/// is the single source of truth for secret-key visibility — PROP GET/LIST
/// and the PROP-change notify fanout MUST both use it so a member is never
/// notified of a value they could not GET.
fn maySeeSecretKey(self: anytype, id: client_model.ClientId, conn: *ConnState, entity: ircx_prop_store.Entity, key: []const u8) bool {
    if (conn.session.isOper()) return true;
    if (entity.kind != .channel) return propAccess(self, id, conn, entity) != null;
    const mm = self.world.memberModes(entity.id, worldIdFromClient(id)) orelse return false;
    return mm.rank() >= secretKeyMinRank(key);
}

/// Fan a PROP set/delete out to LOCAL IRCX clients permitted to see it,
/// mirroring PROP GET visibility exactly (a client is never notified of a
/// value it could not GET). Wire form `:<setter-prefix> PROP <entity> <key>
/// :<value>` (empty value = delete). The IRCX gate (`conn.ircx`) is what makes
/// PROP-notify "just work"; there is no separate capability. Reactor-local:
/// peer links carry the signed mesh fact separately, so a target on another
/// shard converges via the S2S burst, not this fanout.
pub fn notifyLocalPropChange(
    self: anytype,
    setter_conn: *ConnState,
    entity: ircx_prop_store.Entity,
    key: []const u8,
    value: []const u8,
) void {
    var prefix_buf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(setter_conn, &prefix_buf);
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&line_buf, ":{s} PROP {s} {s} :{s}\r\n", .{ prefix, entity.id, key, value }) catch return;
    switch (entity.kind) {
        .channel => fanChannelPropNotify(self, entity.id, key, line, setter_conn),
        .member => {
            // member entity id is "<channel>:<nick>" — fan to the channel.
            const split = std.mem.indexOfScalar(u8, entity.id, ':') orelse return;
            fanChannelPropNotify(self, entity.id[0..split], key, line, setter_conn);
        },
        .user => fanUserPropNotify(self, entity.id, line, setter_conn),
    }
}

/// Deliver `line` to every LOCAL IRCX member of `channel` allowed to see
/// `key` (per-tier rank gate for secret keys, all members otherwise), except
/// `except` if given (the local setter, who gets the direct echo). `except`
/// is null for mesh-originated changes (no local setter).
pub fn fanChannelPropNotify(self: anytype, channel: []const u8, key: []const u8, line: []const u8, except: ?*ConnState) void {
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const secret = propIsSecret(entity, key);
    const min_rank: u8 = if (secret) secretKeyMinRank(key) else 0;
    var members = self.world.memberIterator(channel) orelse return;
    while (members.next()) |member| {
        if (secret) {
            const mm = self.world.memberModes(channel, member.*) orelse continue;
            if (mm.rank() < min_rank) continue;
        }
        const mid = clientIdFromWorld(member.*);
        const mconn = self.connFor(mid) orelse continue;
        if (except) |e| if (mconn == e) continue;
        if (!mconn.ircx) continue;
        self.deliver(mid, line) catch continue;
    }
}

/// Deliver `line` to the target user (if local + IRCX) and to every local
/// IRCX client sharing a channel with the target (deduped), except `except`
/// if given (null for mesh-originated changes — no local setter).
pub fn fanUserPropNotify(self: anytype, target_nick: []const u8, line: []const u8, except: ?*ConnState) void {
    const twid = self.world.findNick(target_nick) orelse return;
    var seen = std.AutoHashMap(u64, void).init(self.allocator);
    defer seen.deinit();
    const tid = clientIdFromWorld(twid);
    if (self.connFor(tid)) |tconn| {
        const is_except = if (except) |e| tconn == e else false;
        if (!is_except and tconn.ircx) {
            seen.put(@as(u64, @bitCast(tid)), {}) catch {};
            self.deliver(tid, line) catch {};
        }
    }
    var it = self.world.channels.iterator();
    while (it.next()) |entry| {
        if (!entry.value_ptr.members.contains(twid)) continue;
        const channel = entry.key_ptr.*;
        const is_auditorium = self.world.channelHasExtFlag(channel, .auditorium);
        const subject_rank = if (is_auditorium)
            auditoriumRank(self.world.memberModes(channel, twid) orelse world_model.MemberModes.empty())
        else
            auditorium.Rank.regular;
        var members = self.world.memberIterator(channel) orelse continue;
        while (members.next()) |member| {
            const mid = clientIdFromWorld(member.*);
            const mconn = self.connFor(mid) orelse continue;
            if (except) |e| if (mconn == e) continue;
            if (!mconn.ircx) continue;
            if (is_auditorium and !mconn.session.isOper() and !member.*.eql(twid)) {
                const viewer_rank = auditoriumRank(self.world.memberModes(channel, member.*) orelse world_model.MemberModes.empty());
                if (!auditorium.visibleTo(viewer_rank, subject_rank)) continue;
            }
            const skey = @as(u64, @bitCast(mid));
            if (seen.contains(skey)) continue;
            seen.put(skey, {}) catch {};
            self.deliver(mid, line) catch continue;
        }
    }
}

/// Computed/linked IRCX channel built-in property reads. These reflect live
/// channel state, not the generic PROP store: NAME (the channel), MEMBERCOUNT
/// (live count), MEMBERLIMIT (the +l limit), MEMBERKEY (the +k key). MEMBERKEY
/// is secret and reached only after the caller's per-tier read gate passes.
/// Returns a value rendered into `buf`, or null to fall through to the store.
fn channelBuiltinGet(self: anytype, id: client_model.ClientId, conn: *ConnState, entity: ircx_prop_store.Entity, key: []const u8, buf: []u8) ?[]const u8 {
    if (entity.kind != .channel) return null;
    if (std.ascii.eqlIgnoreCase(key, "NAME")) return entity.id;
    if (std.ascii.eqlIgnoreCase(key, "OID")) {
        const oid = self.world.channelOid(entity.id) orelse return null;
        if (oid == 0) return null;
        // IRCX object id: '0' type prefix + 8 hex digits.
        return std.fmt.bufPrint(buf, "0{x:0>8}", .{oid}) catch null;
    }
    if (std.ascii.eqlIgnoreCase(key, "CREATION")) {
        const created = self.world.channelCreatedUnix(entity.id) orelse return null;
        if (created == 0) return null;
        return std.fmt.bufPrint(buf, "{d}", .{created}) catch null;
    }
    if (std.ascii.eqlIgnoreCase(key, "MEMBERCOUNT")) {
        return std.fmt.bufPrint(buf, "{d}", .{self.world.memberCount(entity.id)}) catch null;
    }
    if (std.ascii.eqlIgnoreCase(key, "MEMBERLIMIT")) {
        const limit = self.world.channelLimit(entity.id) orelse return null;
        return std.fmt.bufPrint(buf, "{d}", .{limit}) catch null;
    }
    // MEMBERKEY is the live +k channel key (linked, not stored). It is secret,
    // so this is only reached after the caller's maySeeSecretKey gate passes
    // (the sole caller is the gated PROP GET path); a member-tier requester or
    // oper may read it — matching `MODE #chan`, which shows +k to members.
    if (std.ascii.eqlIgnoreCase(key, "MEMBERKEY")) {
        const k = self.world.channelKey(entity.id) orelse return null;
        if (k.len == 0) return null;
        if (k.len > buf.len) return null;
        @memcpy(buf[0..k.len], k);
        return buf[0..k.len];
    }
    if (ircx_prop_inspector.channelBuiltinInspectGet(self, id, conn, entity, key, buf)) |val| {
        return val;
    }
    return null;
}

fn userBuiltinProviderForKey(key: []const u8) ?ircx_prop_providers.Provider {
    const lookup_key: []const u8 = if (std.ascii.eqlIgnoreCase(key, "MEMBEROF")) "MEMBER_OF" else key;
    var registry = ircx_prop_providers.ProviderRegistry.init();
    defer registry.deinit();
    const provider = registry.lookup(lookup_key) orelse return null;
    if (provider.scope != .user) return null;
    return provider;
}

fn isGeoUserProviderName(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "country") or
        std.ascii.eqlIgnoreCase(name, "region") or
        std.ascii.eqlIgnoreCase(name, "city") or
        std.ascii.eqlIgnoreCase(name, "asn") or
        std.ascii.eqlIgnoreCase(name, "asorg");
}

fn isReadOnlyGeoUserBuiltinKey(key: []const u8) bool {
    const provider = userBuiltinProviderForKey(key) orelse return false;
    return isGeoUserProviderName(provider.name);
}

fn renderUserProviderValue(value: ircx_prop_providers.PropValue, buf: []u8) ?[]const u8 {
    return switch (value) {
        .text => |text| text,
        .number => |n| std.fmt.bufPrint(buf, "{d}", .{n}) catch null,
        .boolean => |flag| if (flag) "1" else "0",
        .list => |items| blk: {
            var w: usize = 0;
            for (items) |item| {
                const need = item.len + @as(usize, if (w == 0) 0 else 1);
                if (w + need > buf.len) break;
                if (w != 0) {
                    buf[w] = ' ';
                    w += 1;
                }
                @memcpy(buf[w .. w + item.len], item);
                w += item.len;
            }
            break :blk buf[0..w];
        },
    };
}

fn fillUserGeoSnapshot(
    self: anytype,
    target_nick: []const u8,
    tconn: *const ConnState,
    snapshot: *ircx_prop_providers.Snapshot,
    country_buf: *[4]u8,
) void {
    const stored_country = self.metaValue(target_nick, "country");
    if (stored_country.len != 0) snapshot.geo_country = stored_country;

    const ip = parseGeoIp(tconn.session.realHost()) orelse return;
    if (self.ensureGeoip()) |db| {
        if (snapshot.geo_country == null) {
            snapshot.geo_country = db.lookupCountry(ip, country_buf) catch null;
        }
        snapshot.geo_city = db.lookupName(ip, "city", "en") catch null;
        snapshot.geo_region = db.lookupString(ip, &.{ "subdivisions", "0", "names", "en" }) catch null;
    }

    const asn_info = self.lookupGeoAsn(ip);
    snapshot.geo_asn = asn_info.asn;
    snapshot.geo_asorg = asn_info.asorg;
}

/// Welcome-burst origin NOTICE: "connecting from <City>, <Region>, <Country> ·
/// AS<n> (<org>)" derived from the client's OWN real IP. Shown only to the
/// connecting user (privacy-safe; the GeoIP PROP keys gate cross-user reads).
/// Omitted entirely when GeoIP yields nothing.
pub fn emitGeoOriginNotice(self: anytype, conn: *ConnState) void {
    var snapshot = ircx_prop_providers.Snapshot{};
    var country_buf: [4]u8 = undefined;
    fillUserGeoSnapshot(self, conn.session.displayName(), conn, &snapshot, &country_buf);

    // Location segment: "City, Region, Country" (skip empty parts).
    var geo_buf: [256]u8 = undefined;
    var geo_len: usize = 0;
    for ([_][]const u8{ snapshot.geo_city orelse "", snapshot.geo_region orelse "", snapshot.geo_country orelse "" }) |p| {
        if (p.len == 0) continue;
        const seg = std.fmt.bufPrint(geo_buf[geo_len..], "{s}{s}", .{ if (geo_len == 0) "" else ", ", p }) catch break;
        geo_len += seg.len;
    }
    const geo = geo_buf[0..geo_len];

    // Network segment: "AS<n> (<org>)".
    var asn_buf: [80]u8 = undefined;
    const asorg = snapshot.geo_asorg orelse "";
    const asn: []const u8 = if (snapshot.geo_asn) |n|
        (if (asorg.len != 0)
            std.fmt.bufPrint(&asn_buf, "AS{d} ({s})", .{ n, asorg }) catch ""
        else
            std.fmt.bufPrint(&asn_buf, "AS{d}", .{n}) catch "")
    else
        "";

    if (geo.len == 0 and asn.len == 0) return;

    var out: [default_reply_bytes]u8 = undefined;
    const line = (if (geo.len != 0 and asn.len != 0)
        std.fmt.bufPrint(&out, ":{s} NOTICE {s} :connecting from {s} | {s}\r\n", .{ self.serverName(), conn.session.displayName(), geo, asn })
    else if (geo.len != 0)
        std.fmt.bufPrint(&out, ":{s} NOTICE {s} :connecting from {s}\r\n", .{ self.serverName(), conn.session.displayName(), geo })
    else
        std.fmt.bufPrint(&out, ":{s} NOTICE {s} :connecting via {s}\r\n", .{ self.serverName(), conn.session.displayName(), asn })) catch return;
    emitReplyLine(conn, line) catch {};
}

fn userProfileValue(self: anytype, entity: ircx_prop_store.Entity, key: []const u8) ?[]const u8 {
    const ev = self.props.getProp(entity, key) catch return null;
    return if (ev.value.len == 0) null else ev.value;
}

fn fillUserProfileSnapshot(self: anytype, entity: ircx_prop_store.Entity, snapshot: *ircx_prop_providers.Snapshot) bool {
    var filled = false;
    if (userProfileValue(self, entity, "display")) |value| {
        snapshot.profile_display_name = value;
        filled = true;
    }
    if (userProfileValue(self, entity, "real")) |value| {
        snapshot.profile_real_name = value;
        filled = true;
    }
    if (userProfileValue(self, entity, "title")) |value| {
        snapshot.profile_title = value;
        filled = true;
    }
    if (userProfileValue(self, entity, "location")) |value| {
        snapshot.profile_location = value;
        filled = true;
    }
    if (userProfileValue(self, entity, "note")) |value| {
        snapshot.profile_note = value;
        filled = true;
    }
    if (userProfileValue(self, entity, "URL")) |value| {
        snapshot.profile_url = value;
        filled = true;
    }
    if (userProfileValue(self, entity, "GENDER")) |value| {
        snapshot.profile_gender = value;
        filled = true;
    }
    if (userProfileValue(self, entity, "PICTURE")) |value| {
        snapshot.profile_picture = value;
        filled = true;
    }
    if (userProfileValue(self, entity, "BIO")) |value| {
        snapshot.profile_bio = value;
        filled = true;
    }
    if (userProfileValue(self, entity, "EMAIL")) |value| {
        snapshot.profile_email = value;
        filled = true;
    }
    return filled;
}

/// Computed IRCX built-in properties for a `user` entity. GET-only (computed,
/// not stored), consulted ahead of the generic store:
///   - MEMBER_OF (aka MEMBEROF): the channels the target is in, space-
///     separated, with the WHOIS visibility filter (secret/private channels
///     omitted unless the requester is the target, an operator, or a member).
///   - ACCOUNT: the target's logged-in services account. Public (mirrors
///     WHOIS 330 / `account-tag`), so no visibility gate. Local target only.
///   - USER_PROFILE: a joined view of stored profile fields.
///   - COUNTRY/REGION/CITY/ASN/ASORG: read-only GeoIP fields from the target
///     connection, visible only to the target user or an operator. Missing
///     GeoIP data renders as an empty value.
fn userBuiltinGet(self: anytype, entity: ircx_prop_store.Entity, key: []const u8, buf: []u8, requester_id: client_model.ClientId, conn: *const ConnState) ?[]const u8 {
    if (entity.kind != .user) return null;
    const provider = userBuiltinProviderForKey(key) orelse return null;
    const is_member_of = std.ascii.eqlIgnoreCase(provider.name, "member_of");
    const is_account = std.ascii.eqlIgnoreCase(provider.name, "account");
    const is_geo = isGeoUserProviderName(provider.name);
    const is_profile = std.ascii.eqlIgnoreCase(provider.name, "user_profile");
    if (!is_member_of and !is_account and !is_geo and !is_profile) return null;

    var snapshot = ircx_prop_providers.Snapshot{};
    var memberships: [64][]const u8 = undefined;
    var country_buf: [4]u8 = undefined;

    if (is_profile) {
        if (!fillUserProfileSnapshot(self, entity, &snapshot)) return null;
    } else if (is_member_of) {
        const target_wid = self.world.findNick(entity.id) orelse return null;
        const requester_wid = worldIdFromClient(requester_id);
        const sees_all = conn.session.isOper() or requester_wid.eql(target_wid);
        const target_cid = clientIdFromWorld(target_wid);
        const hide_all_chans = if (!sees_all)
            (if (self.connFor(target_cid)) |tconn| tconn.session.umodes.contains(.hide_chans) else false)
        else
            false;
        var visible: usize = 0;
        if (!hide_all_chans) {
            var names: [64][]const u8 = undefined;
            const n = self.world.channelsOf(target_wid, &names);
            for (names[0..n]) |cn| {
                if (!sees_all and self.channelHiddenFromWhois(cn, requester_wid)) continue;
                memberships[visible] = cn;
                visible += 1;
            }
        }
        snapshot.member_of = memberships[0..visible];
    } else {
        const target_wid = self.world.findNick(entity.id) orelse return null;
        const requester_wid = worldIdFromClient(requester_id);
        const target_cid = client_model.ClientId{ .shard = target_wid.shard, .slot = target_wid.slot, .gen = target_wid.gen };
        const tconn = self.connFor(target_cid) orelse return null;
        if (is_account) {
            const acct = tconn.session.account() orelse return null;
            if (acct.len == 0) return null;
            snapshot.account_name = acct;
        } else {
            if (!(conn.session.isOper() or requester_wid.eql(target_wid))) return null;
            fillUserGeoSnapshot(self, tconn.session.displayName(), tconn, &snapshot, &country_buf);
        }
    }

    const value = provider.read(&snapshot, buf) catch return null;
    return renderUserProviderValue(value, buf);
}

/// Computed/linked IRCX channel built-in property writes. MEMBERKEY <-> +k
/// channel key; MEMBERLIMIT <-> +l limit. Returns true if the key is a linked
/// built-in (and was applied), false to fall through to the generic store.
/// Access is gated by the caller (propAccess == channel-op/owner).
pub const BuiltinSet = enum { not_handled, applied, bad_value };

pub fn channelBuiltinSet(self: anytype, entity: ircx_prop_store.Entity, key: []const u8, value: []const u8, deleting: bool) BuiltinSet {
    if (entity.kind != .channel) return .not_handled;
    if (std.ascii.eqlIgnoreCase(key, "MEMBERKEY")) {
        // MEMBERKEY is a live +k set-path, so it honors the advertised KEYLEN
        // cap too — bounded by the stricter of the 31-byte draft cap and the
        // configured keylen, keeping enforce-then-advertise honest when an
        // operator lowers keylen below 31.
        const member_key_cap: usize = @min(@as(usize, 31), self.config.keylen);
        if (!deleting and value.len > member_key_cap) return .bad_value;
        self.world.setChannelKey(entity.id, if (deleting) null else value) catch return .bad_value;
        return .applied;
    }
    if (std.ascii.eqlIgnoreCase(key, "MEMBERLIMIT")) {
        if (deleting) {
            self.world.setChannelLimit(entity.id, null) catch return .bad_value;
        } else {
            const limit = std.fmt.parseInt(u32, value, 10) catch return .bad_value;
            self.world.setChannelLimit(entity.id, limit) catch return .bad_value;
        }
        return .applied;
    }
    if (std.ascii.eqlIgnoreCase(key, "EPHEMERAL")) {
        // Ephemeral-room message TTL, in whole seconds. Validate here but
        // return `.not_handled` so the value PERSISTS + PROPAGATES through
        // the generic (signed, mesh-replicated) channel-prop store; the
        // history-replay filter reads it back per request. 0 = disable.
        if (deleting) return .not_handled;
        const secs = std.fmt.parseInt(u64, value, 10) catch return .bad_value;
        if (secs != 0 and (secs < ephemeral_min_secs or secs > ephemeral_max_secs)) return .bad_value;
        return .not_handled;
    }
    if (std.ascii.eqlIgnoreCase(key, "SLOWMODE")) {
        // Minimum gap between one member's channel messages, in whole seconds.
        // 0 or delete clears. The value stays in the generic prop store so the
        // property checkpoint restores it across USR2.
        if (deleting) return .not_handled;
        const secs = std.fmt.parseInt(u64, value, 10) catch return .bad_value;
        if (secs > slowmode_max_secs) return .bad_value;
        return .not_handled;
    }
    if (std.ascii.eqlIgnoreCase(key, "LAG")) {
        // Draft LAG: 0, 1, or 2 seconds between one member's channel messages.
        // Delete clears. The value stays in the generic prop store. Unlike
        // SLOWMODE, the delay applies to voice and channel operators too.
        if (deleting) return .not_handled;
        if (ircx_prop_store.lagSeconds(value) == null) return .bad_value;
        return .not_handled;
    }
    if (std.ascii.eqlIgnoreCase(key, "SLOWVOICE")) {
        // "0" makes voice and channel operators wait out the gap. "1" or
        // delete keeps them exempt. Network operators are always exempt.
        if (deleting) return .not_handled;
        if (!std.mem.eql(u8, value, "0") and !std.mem.eql(u8, value, "1")) return .bad_value;
        return .not_handled;
    }
    if (std.ascii.eqlIgnoreCase(key, "RETAIN")) {
        // How long this channel keeps a history row, in whole seconds.
        // 0 or delete turns expiry off. The value stays in the generic
        // prop store. Expiry deletes the row; EPHEMERAL only hides replay.
        if (deleting) return .not_handled;
        const secs = std.fmt.parseInt(u64, value, 10) catch return .bad_value;
        if (secs != 0 and (secs < retain_min_secs or secs > retain_max_secs)) return .bad_value;
        return .not_handled;
    }
    if (std.ascii.eqlIgnoreCase(key, "PINS")) {
        // Pinned messages: a comma-separated list of msgids. Op-gated (all
        // channel prop writes are), bounded here, then persisted+propagated
        // as a plain prop (`.not_handled`). Clients render a pins drawer and
        // resolve each msgid against their history. 0-length = no pins.
        if (deleting) return .not_handled;
        if (!validPinsValueWithLimits(value, self.config.media_pins_max_per_channel, self.config.media_pins_max_msgid_bytes)) return .bad_value;
        return .not_handled;
    }
    if (std.ascii.eqlIgnoreCase(key, topic_tag.registry_key)) {
        // Per-channel topic registry: a comma-separated bounded set of
        // conversation labels. Auto-added by the daemon on first use and
        // op-manageable via PROP; validated here, then persisted+propagated
        // as a plain prop (`.not_handled`), like PINS/EPHEMERAL. Empty clears.
        if (deleting) return .not_handled;
        if (!topic_tag.validRegistryValue(value)) return .bad_value;
        return .not_handled;
    }
    if (isAiPolicyProp(key)) {
        // Room-level AI consent policy. Persist + mesh-propagate through the
        // ordinary channel PROP CRDT; validate here so later AI/plugin
        // paths can trust the values as boolean flags.
        if (deleting) return .not_handled;
        if (!validAiPolicyValue(value)) return .bad_value;
        return .not_handled;
    }
    if (std.ascii.eqlIgnoreCase(key, e2ee_policy.policy_prop)) {
        // Room-level E2EE policy. Persist + mesh-propagate through the
        // ordinary signed channel PROP CRDT; delivery reads it at send time.
        if (deleting) return .not_handled;
        if (!e2ee_policy.validPolicyValue(value)) return .bad_value;
        return .not_handled;
    }
    if (std.ascii.eqlIgnoreCase(key, sealed_room.prop_key)) {
        // Sealed rooms refuse a clear roster. Absent stays ordinary.
        // Delete clears the prop. Any other value is rejected.
        if (deleting) return .not_handled;
        if (sealed_room.visibilityValue(value) == null) return .bad_value;
        return .not_handled;
    }
    if (std.ascii.eqlIgnoreCase(key, "history-policy")) {
        // Aegis-lite room policy for history visibility. Persist as a normal
        // signed channel PROP; CHATHISTORY reads the value at request time.
        if (deleting) return .not_handled;
        if (!validHistoryPolicyValue(value)) return .bad_value;
        return .not_handled;
    }
    return .not_handled;
}

pub const AiPolicy = enum { unspecified, no_ai, local_only, server_ai_ok };
pub const AiPolicyUse = enum { local_inference, server_plaintext };
pub const AiPolicyDeny = enum { no_ai, local_only, server_ai_not_enabled };
pub const AiPolicyDecision = struct {
    policy: AiPolicy,
    allowed: bool,
    deny: ?AiPolicyDeny = null,
};

fn isAiPolicyProp(key: []const u8) bool {
    return std.ascii.eqlIgnoreCase(key, "no-ai") or
        std.ascii.eqlIgnoreCase(key, "local-only") or
        std.ascii.eqlIgnoreCase(key, "server-ai-ok");
}

fn validAiPolicyValue(value: []const u8) bool {
    return std.mem.eql(u8, value, "0") or std.mem.eql(u8, value, "1");
}

pub const HistoryPolicy = enum { public, members, opers };
pub const ChannelEncryptionPolicy = e2ee_policy.Policy;

fn validHistoryPolicyValue(value: []const u8) bool {
    return std.ascii.eqlIgnoreCase(value, "public") or
        std.ascii.eqlIgnoreCase(value, "members") or
        std.ascii.eqlIgnoreCase(value, "opers");
}

pub fn channelHistoryPolicy(self: anytype, channel: []const u8) HistoryPolicy {
    if (channel.len == 0 or (channel[0] != '#' and channel[0] != '&')) return .public;
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const ev = self.props.getProp(entity, "history-policy") catch return .public;
    if (std.ascii.eqlIgnoreCase(ev.value, "public")) return .public;
    if (std.ascii.eqlIgnoreCase(ev.value, "members")) return .members;
    if (std.ascii.eqlIgnoreCase(ev.value, "opers")) return .opers;
    return .members;
}

pub fn channelEncryptionPolicy(self: anytype, channel: []const u8) ChannelEncryptionPolicy {
    if (channel.len == 0 or (channel[0] != '#' and channel[0] != '&')) return .off;
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const ev = self.props.getProp(entity, e2ee_policy.policy_prop) catch return .off;
    return e2ee_policy.policyValue(ev.value) orelse .off;
}

pub fn channelMembershipVisibility(self: anytype, channel: []const u8) sealed_room.Visibility {
    if (channel.len == 0 or (channel[0] != '#' and channel[0] != '&')) return .ordinary;
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const ev = self.props.getProp(entity, sealed_room.prop_key) catch return .ordinary;
    // A stored value this server does not understand refuses the roster.
    return sealed_room.visibilityValue(ev.value) orelse .sealed;
}

pub fn rosterRefused(self: anytype, channel: []const u8) bool {
    return sealed_room.rosterDisclosure(channelMembershipVisibility(self, channel)) == .refuse;
}

pub fn messageSatisfiesEncryptionPolicy(
    self: anytype,
    channel: []const u8,
    raw_tags: ?[]const u8,
    body: []const u8,
    tag_only: bool,
) bool {
    return switch (channelEncryptionPolicy(self, channel)) {
        .off, .optional => true,
        .required => e2ee_policy.requiredRoomCommandAdmitted(raw_tags, body, tag_only),
    };
}

pub fn historyPolicyAllows(self: anytype, channel: []const u8, is_member: bool, is_oper: bool) bool {
    return switch (channelHistoryPolicy(self, channel)) {
        .public => true,
        .members => is_member or is_oper,
        .opers => is_oper,
    };
}

pub fn channelAiPolicy(self: anytype, channel: []const u8) AiPolicy {
    if (channel.len == 0 or (channel[0] != '#' and channel[0] != '&')) return .unspecified;
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    if (propEnabled(self.props.getProp(entity, "no-ai") catch null)) return .no_ai;
    if (propEnabled(self.props.getProp(entity, "local-only") catch null)) return .local_only;
    if (propEnabled(self.props.getProp(entity, "server-ai-ok") catch null)) return .server_ai_ok;
    return .unspecified;
}

/// Server-side AI policy hook for future bot/plugin/WASM control paths. The
/// room flags are intentionally stored as ordinary public channel PROP values,
/// but all server-side plaintext processing must ask this helper so
/// precedence and fail-closed defaults stay centralized.
pub fn checkChannelAiPolicy(self: anytype, channel: []const u8, use: AiPolicyUse) AiPolicyDecision {
    const policy = channelAiPolicy(self, channel);
    return switch (use) {
        .local_inference => switch (policy) {
            .no_ai => .{ .policy = policy, .allowed = false, .deny = .no_ai },
            .unspecified, .local_only, .server_ai_ok => .{ .policy = policy, .allowed = true },
        },
        .server_plaintext => switch (policy) {
            .server_ai_ok => .{ .policy = policy, .allowed = true },
            .no_ai => .{ .policy = policy, .allowed = false, .deny = .no_ai },
            .local_only => .{ .policy = policy, .allowed = false, .deny = .local_only },
            .unspecified => .{ .policy = policy, .allowed = false, .deny = .server_ai_not_enabled },
        },
    };
}

fn propEnabled(entry: ?ircx_prop_store.EntryView) bool {
    const ev = entry orelse return false;
    return std.mem.eql(u8, ev.value, "1");
}

/// EPHEMERAL TTL bounds: at least a minute (below that, history is useless),
/// at most 30 days (beyond that, just leave it non-ephemeral).
const ephemeral_min_secs: u64 = 60;
const ephemeral_max_secs: u64 = 30 * 24 * 60 * 60;
/// SLOWMODE upper bound: one day. Zero disables. Not a table-size cap.
pub const slowmode_max_secs: u64 = 24 * 60 * 60;
/// RETAIN bounds match EPHEMERAL: at least a minute, at most 30 days.
/// Zero disables. Not a table-size cap.
pub const retain_min_secs: u64 = 60;
pub const retain_max_secs: u64 = 30 * 24 * 60 * 60;
/// Folded channel, a separator, and the nick. Protocol name limits fit;
/// a longer pair fails closed instead of truncating into another member.
pub const slowmode_key_max: usize = 512;

/// A PINS value is a comma-separated list of msgid tokens: each printable,
/// non-empty, bounded, no whitespace/commas.
pub fn validPinsValue(value: []const u8) bool {
    return validPinsValueWithLimits(value, 50, 64);
}

pub fn validPinsValueWithLimits(value: []const u8, max_count: usize, max_msgid_bytes: usize) bool {
    if (value.len == 0) return true;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |tok| {
        if (tok.len == 0 or tok.len > max_msgid_bytes) return false;
        count += 1;
        if (count > max_count) return false;
        for (tok) |c| {
            if (c <= 0x20 or c == 0x7f or c == ',') return false;
        }
    }
    return true;
}

pub const PinsMutation = struct {
    value: []const u8,
    changed: bool,
};

fn validPinToken(msgid: []const u8, max_msgid_bytes: usize) bool {
    return msgid.len != 0 and validPinsValueWithLimits(msgid, 1, max_msgid_bytes);
}

fn pinsContainsValue(value: []const u8, msgid: []const u8) bool {
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |tok| {
        if (std.mem.eql(u8, tok, msgid)) return true;
    }
    return false;
}

pub fn pinsAddValue(
    current: []const u8,
    msgid: []const u8,
    out: []u8,
    max_count: usize,
    max_msgid_bytes: usize,
) ?PinsMutation {
    if (!validPinToken(msgid, max_msgid_bytes)) return null;
    if (pinsContainsValue(current, msgid)) return .{ .value = current, .changed = false };

    const next_len = current.len + msgid.len + @as(usize, if (current.len == 0) 0 else 1);
    if (next_len > out.len) return null;
    if (current.len != 0) {
        std.mem.copyForwards(u8, out[0..current.len], current);
        out[current.len] = ',';
        @memcpy(out[current.len + 1 .. next_len], msgid);
    } else {
        @memcpy(out[0..msgid.len], msgid);
    }
    const next = out[0..next_len];
    if (!validPinsValueWithLimits(next, max_count, max_msgid_bytes)) return null;
    return .{ .value = next, .changed = true };
}

pub fn pinsDeleteValue(current: []const u8, msgid: []const u8, out: []u8, max_msgid_bytes: usize) ?PinsMutation {
    if (!validPinToken(msgid, max_msgid_bytes)) return null;
    var len: usize = 0;
    var removed = false;
    var it = std.mem.splitScalar(u8, current, ',');
    while (it.next()) |tok| {
        if (std.mem.eql(u8, tok, msgid)) {
            removed = true;
            continue;
        }
        const need = tok.len + @as(usize, if (len == 0) 0 else 1);
        if (len + need > out.len) return null;
        if (len != 0) {
            out[len] = ',';
            len += 1;
        }
        std.mem.copyForwards(u8, out[len .. len + tok.len], tok);
        len += tok.len;
    }
    return .{ .value = if (removed) out[0..len] else current, .changed = removed };
}

/// Record a conversation label into a channel's browsable topic registry (the
/// `onyx_server.topics` channel PROP). Best-effort and bounded: no-op if the label
/// is already registered or the registry is full. A change is written through
/// the generic channel-prop store and mesh-propagated with the same signed
/// CRDT sequence a local PROP SET uses, so the registry converges across the
/// mesh and survives a peer relink/USR2 via the channel-prop burst.
///
/// The registry is a comma-string under LWW-per-value (like PINS): concurrent
/// first-uses of two distinct labels on two nodes resolve by HLC, transiently
/// dropping one until its next message re-adds it — self-healing, and messages
/// are never lost. We deliberately do NOT emit a live `notifyLocalPropChange`
/// here: auto-registration fires per first-use message and a push per message
/// would be a storm; clients pick up new labels on their next PROP query.
pub fn registerChannelTopic(self: anytype, channel: []const u8, label: []const u8) void {
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const current: []const u8 = if (self.props.getProp(entity, topic_tag.registry_key)) |ev| ev.value else |_| "";
    var next_buf: [topic_tag.registry_max_bytes]u8 = undefined;
    const next = topic_tag.addToRegistry(current, label, &next_buf) orelse return;

    // Server-authored write: the owner is this node's server name so the mesh
    // origin is consistent; `.server` access clears the generic host gate.
    const setter = ircx_prop_store.Setter{ .id = self.serverName(), .access = .server };
    const ev = self.props.setProp(entity, topic_tag.registry_key, next, setter) catch return;
    const hlc = self.nextChannelPropHlc();
    var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
    var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
    const ps = self.signLocalChannelProp(true, ev.entity.id, ev.key, ev.value, ev.owner, hlc, &pk_buf, &sig_buf);
    if (self.recordChannelPropClock(ev.entity.id, ev.key, ev.owner, hlc, true, ps.node, ps.pubkey, ps.sig)) {
        self.announceChannelProp(ev.entity.id, ev.key, ev.value, ev.owner, hlc, true, .{ .node = ps.node, .pubkey = ps.pubkey, .sig = ps.sig });
    }
}

/// Broadcast the equivalent MODE change after a PROP built-in linked to a
/// channel mode, so every member's mode view stays in sync (MEMBERKEY→+k,
/// MEMBERLIMIT→+l). Cleared values broadcast the `-` form.
fn broadcastBuiltinMode(self: anytype, conn: *ConnState, channel: []const u8, key: []const u8, value: []const u8, deleting: bool) !void {
    const letter: u8 = if (std.ascii.eqlIgnoreCase(key, "MEMBERKEY")) 'k' else 'l';
    var sign_buf = [_]u8{ if (deleting) '-' else '+', letter };
    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const params: []const []const u8 = if (deleting)
        &.{ channel, sign_buf[0..] }
    else
        &.{ channel, sign_buf[0..], value };
    const msg = try formatMessage(&msg_buf, clientPrefix(conn, &prefix_buf), "MODE", params, null);
    try self.broadcastChannel(channel, msg, null);
}

fn propEmitBuiltin(conn: *ConnState, entity: ircx_prop_store.Entity, key: []const u8, value: []const u8) !void {
    var buf: [default_reply_bytes]u8 = undefined;
    const ev = ircx_prop_store.EntryView{ .entity = entity, .key = key, .value = value, .owner = "*", .access = .user };
    const line = ircx_prop_store.buildPropListReply(protocol_inventory.currentServerName(), conn.session.displayName(), ev, &buf) catch return;
    try appendToConn(conn, line);
    try appendToConn(conn, "\r\n");
}

fn propEmitEntry(conn: *ConnState, entry: ircx_prop_store.EntryView) !void {
    var buf: [default_reply_bytes]u8 = undefined;
    const line = ircx_prop_store.buildPropListReply(protocol_inventory.currentServerName(), conn.session.displayName(), entry, &buf) catch return;
    try appendToConn(conn, line);
    try appendToConn(conn, "\r\n");
}

fn propEmitEnd(conn: *ConnState, entity: ircx_prop_store.Entity) !void {
    var buf: [default_reply_bytes]u8 = undefined;
    const line = ircx_prop_store.buildPropEndReply(protocol_inventory.currentServerName(), conn.session.displayName(), entity, &buf) catch return;
    try appendToConn(conn, line);
    try appendToConn(conn, "\r\n");
}

fn propEntityChannel(entity: ircx_prop_store.Entity) ?[]const u8 {
    return switch (entity.kind) {
        .channel => entity.id,
        .member => blk: {
            const split = std.mem.indexOfScalar(u8, entity.id, ':') orelse break :blk null;
            break :blk entity.id[0..split];
        },
        .user => null,
    };
}

/// PROP <entity> [<key[,key]> [:<value>]] — IRCX property get/list/set/delete.
/// One param lists all; two gets keys; three sets (empty trailing deletes).
/// Replies are RPL_PROPLIST 818 + RPL_PROPEND 819. Writes are gated by
/// channel-operator (channel/member entities) or self (user entities).
pub fn handleProp(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (try ircx_prop_inspector.handlePropExtended(self, id, conn, parsed)) return;
    // The daemon's LineView keeps only folded params, so preserve the
    // historical PROP behavior: an empty final param means delete.
    const req = ircx_prop_store.parseParamsBounded(.{}, parsed.paramSlice(), true) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PROP"}, "Invalid PROP");
        return;
    };
    switch (req) {
        .list => |entity| {
            if (propEntityChannel(entity)) |chan| {
                if (self.channelConcealedOrMissing(id, chan, conn.session.isOper())) {
                    try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{chan}, "No such channel");
                    return;
                }
            }
            // Secret props (channel keys) use the per-tier read gate: each key
            // is visible only to members at/above its tier (FOUNDERKEY→founder,
            // OWNERKEY→owner, HOSTKEY→op, VOICEKEY→voice, MEMBERKEY→member; opers
            // always). The store's plain listProps hides ALL secrets, so list
            // RAW and apply the daemon's per-tier gate per entry — an authorized
            // requester sees their tier's keys, everyone else sees none.
            var user_views: [ircx_prop_store.user_max_props_per_entity]ircx_prop_store.EntryView = undefined;
            var default_views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
            const rows = switch (entity.kind) {
                .user => self.props.listPropsRaw(entity, &user_views),
                .channel, .member => self.props.listPropsRaw(entity, &default_views),
            } catch {
                try queueNumeric(conn, .ERR_RESOURCE, &.{entity.id}, "Could not inspect complete property list");
                return;
            };
            for (rows) |ev| {
                if (isReadMarkerPropKey(ev.key)) continue;
                if (propIsSecret(entity, ev.key) and !maySeeSecretKey(self, id, conn, entity, ev.key)) continue;
                try propEmitEntry(conn, ev);
            }
            try propEmitEnd(conn, entity);
        },
        .get => |q| {
            if (propEntityChannel(q.entity)) |chan| {
                if (self.channelConcealedOrMissing(id, chan, conn.session.isOper())) {
                    try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{chan}, "No such channel");
                    return;
                }
            }
            var it = std.mem.splitScalar(u8, q.keys, ',');
            while (it.next()) |key| {
                if (key.len == 0) continue;
                if (isReadMarkerPropKey(key)) continue;
                const is_secret = propIsSecret(q.entity, key);
                if (is_secret and !maySeeSecretKey(self, id, conn, q.entity, key)) continue;
                // Computed/linked built-ins (NAME/MEMBERCOUNT/MEMBERLIMIT and
                // the linked +k MEMBERKEY) reflect live channel state, ahead of
                // the generic store.
                var bbuf: [256]u8 = undefined;
                if (channelBuiltinGet(self, id, conn, q.entity, key, &bbuf)) |val| {
                    try propEmitBuiltin(conn, q.entity, key, val);
                    continue;
                }
                // Computed user built-ins need the requester context for
                // visibility and enough room for joined profile fields.
                var ubuf: [default_reply_bytes]u8 = undefined;
                if (userBuiltinGet(self, q.entity, key, &ubuf, id, conn)) |val| {
                    try propEmitBuiltin(conn, q.entity, key, val);
                    continue;
                }
                // A secret key that passed the per-tier gate is read RAW: the
                // store's `getProp` hides secrets unconditionally, so the gated
                // value must come from `getPropRaw` (the gate is the daemon's,
                // not the store's).
                const stored = if (is_secret)
                    self.props.getPropRaw(q.entity, key)
                else
                    self.props.getProp(q.entity, key);
                if (stored) |ev| {
                    try propEmitEntry(conn, ev);
                } else |_| {}
            }
            try propEmitEnd(conn, q.entity);
        },
        .set => |m| {
            if (isReadMarkerPropKey(m.key)) {
                try queueNumeric(conn, .ERR_SECURITY, &.{m.entity.id}, "Read markers are managed through MARKREAD");
                return;
            }
            var device_key_buf: [e2ee_policy.device_prop_prefix.len + e2ee_policy.max_device_id_len]u8 = undefined;
            if (m.entity.kind == .user and isReservedDevicePropPrefix(m.key)) {
                const device_key = canonicalDevicePropKey(m.key, &device_key_buf) orelse {
                    try queueNumeric(conn, .ERR_BADPROPERTY, &.{ m.entity.id, m.key }, "Invalid device property");
                    return;
                };
                if (!validDurableDeviceValue(device_key, m.value)) {
                    try queueNumeric(conn, .ERR_BADVALUE, &.{ m.entity.id, m.key }, "Invalid device property value");
                    return;
                }
                const outcome = self.commitLocalDurableDeviceProp(conn, m.entity, device_key, m.value, true);
                if (outcome != .committed) {
                    try self.durableDeviceNumericReply(conn, m.entity, outcome);
                    return;
                }
                const canonical_account = services_mod.canonicalAccount(conn.session.account().?) catch unreachable;
                const entity = ircx_prop_store.Entity{ .kind = .user, .id = canonical_account.asSlice() };
                const ev = self.props.getPropRaw(entity, device_key) catch unreachable;
                try propEmitEntry(conn, ev);
                try propEmitEnd(conn, entity);
                return;
            }
            const access = propAccess(self, id, conn, m.entity) orelse {
                try queueNumeric(conn, .ERR_NOACCESS, &.{m.entity.id}, "Insufficient access to set property");
                return;
            };
            if (overrideActive(conn) and propOverrideWouldBypass(self, id, m.entity)) {
                var detail_buf: [192]u8 = undefined;
                const detail = std.fmt.bufPrint(&detail_buf, "SET {s}", .{m.key}) catch "SET";
                self.auditOverrideUse(conn, "PROP", m.entity.id, detail);
            }
            // Linked built-ins (MEMBERKEY<->+k, MEMBERLIMIT<->+l) write through
            // to live channel state instead of the generic store, and broadcast
            // the equivalent MODE so member mode views stay in sync.
            switch (channelBuiltinSet(self, m.entity, m.key, m.value, false)) {
                .applied => {
                    try broadcastBuiltinMode(self, conn, m.entity.id, m.key, m.value, false);
                    try propEmitBuiltin(conn, m.entity, m.key, m.value);
                    try propEmitEnd(conn, m.entity);
                    return;
                },
                .bad_value => {
                    try queueNumeric(conn, .ERR_BADVALUE, &.{ m.entity.id, m.key }, "Invalid property value");
                    return;
                },
                .not_handled => {},
            }
            if (m.entity.kind == .user and isReadOnlyGeoUserBuiltinKey(m.key)) {
                try queueNumeric(conn, .ERR_NOACCESS, &.{m.entity.id}, "Cannot set that property");
                return;
            }
            if (m.entity.kind == .channel and ircx_prop_inspector.isReadOnlyBuiltinProp(m.key)) {
                try queueNumeric(conn, .ERR_NOACCESS, &.{m.entity.id}, "Cannot set that property");
                return;
            }
            const setter = ircx_prop_store.Setter{ .id = conn.session.displayName(), .access = access };
            const ev = self.props.setProp(m.entity, m.key, m.value, setter) catch {
                try queueNumeric(conn, .ERR_NOACCESS, &.{m.entity.id}, "Cannot set that property");
                return;
            };
            if (m.entity.kind == .channel) {
                const hlc = self.nextChannelPropHlc();
                // LOCAL origin: sign the fact ONCE so every re-broadcast/burst
                // re-emits THIS node's signature and any hop self-certifies it.
                var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
                var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
                const ps = self.signLocalChannelProp(true, ev.entity.id, ev.key, ev.value, ev.owner, hlc, &pk_buf, &sig_buf);
                if (self.recordChannelPropClock(ev.entity.id, ev.key, ev.owner, hlc, true, ps.node, ps.pubkey, ps.sig)) {
                    self.announceChannelProp(ev.entity.id, ev.key, ev.value, ev.owner, hlc, true, .{ .node = ps.node, .pubkey = ps.pubkey, .sig = ps.sig });
                }
            } else {
                // user/member props propagate over ENTITY_PROP with the same
                // signed multi-hop LWW guarantees. Exact credential keys
                // share the observation helper with E2EEKEY/IDENTITY.
                const hlc = self.nextChannelPropHlc();
                self.observeLocalUserCredentialProp(true, ev.entity.kind, ev.entity.id, ev.key, ev.value, hlc);
                self.propagateLocalEntityPropAt(true, ev.entity.kind, ev.entity.id, ev.key, ev.value, ev.owner, hlc);
            }
            // Notify local IRCX clients that may see this entity (per-tier
            // for secret channel keys); the setter's own echo follows.
            notifyLocalPropChange(self, conn, ev.entity, ev.key, ev.value);
            try propEmitEntry(conn, ev);
            try propEmitEnd(conn, m.entity);
        },
        .delete => |k| {
            if (isReadMarkerPropKey(k.key)) {
                try queueNumeric(conn, .ERR_SECURITY, &.{k.entity.id}, "Read markers are managed through MARKREAD");
                return;
            }
            var device_key_buf: [e2ee_policy.device_prop_prefix.len + e2ee_policy.max_device_id_len]u8 = undefined;
            if (k.entity.kind == .user and k.key.len != 0 and isReservedDevicePropPrefix(k.key)) {
                const device_key = canonicalDevicePropKey(k.key, &device_key_buf) orelse {
                    try queueNumeric(conn, .ERR_BADPROPERTY, &.{ k.entity.id, k.key }, "Invalid device property");
                    return;
                };
                const outcome = self.commitLocalDurableDeviceProp(conn, k.entity, device_key, "", false);
                if (outcome != .committed) {
                    try self.durableDeviceNumericReply(conn, k.entity, outcome);
                    return;
                }
                const canonical_account = services_mod.canonicalAccount(conn.session.account().?) catch unreachable;
                try propEmitEnd(conn, .{ .kind = .user, .id = canonical_account.asSlice() });
                return;
            }
            if (propAccess(self, id, conn, k.entity) == null) {
                try queueNumeric(conn, .ERR_NOACCESS, &.{k.entity.id}, "Insufficient access to delete property");
                return;
            }
            if (overrideActive(conn) and propOverrideWouldBypass(self, id, k.entity)) {
                var detail_buf: [192]u8 = undefined;
                const detail = if (k.key.len == 0)
                    "DELETE *"
                else
                    (std.fmt.bufPrint(&detail_buf, "DELETE {s}", .{k.key}) catch "DELETE");
                self.auditOverrideUse(conn, "PROP", k.entity.id, detail);
            }
            if (k.entity.kind == .user and k.key.len != 0 and isReadOnlyGeoUserBuiltinKey(k.key)) {
                try queueNumeric(conn, .ERR_NOACCESS, &.{k.entity.id}, "Cannot delete that property");
                return;
            }
            if (k.entity.kind == .channel and k.key.len != 0 and ircx_prop_inspector.isReadOnlyBuiltinProp(k.key)) {
                try queueNumeric(conn, .ERR_NOACCESS, &.{k.entity.id}, "Cannot delete that property");
                return;
            }
            if (k.key.len == 0) {
                var views: [ircx_prop_store.user_max_props_per_entity]ircx_prop_store.EntryView = undefined;
                const rows = self.props.listPropsRaw(k.entity, &views) catch {
                    try queueNumeric(conn, .ERR_RESOURCE, &.{k.entity.id}, "Could not inspect properties before clear");
                    return;
                };
                if (k.entity.kind == .user) {
                    for (rows) |ev| {
                        if (isReservedDevicePropPrefix(ev.key) or isReadMarkerPropKey(ev.key)) {
                            try queueNumeric(conn, .ERR_SECURITY, &.{k.entity.id}, "Delete device properties individually through durable authority");
                            return;
                        }
                    }
                } else {
                    for (rows) |ev| {
                        if (isReadMarkerPropKey(ev.key)) {
                            try queueNumeric(conn, .ERR_SECURITY, &.{k.entity.id}, "Read markers are managed through MARKREAD");
                            return;
                        }
                    }
                }
                const owner = conn.session.displayName();
                // Sign + announce each deletion while the rows (which borrow the
                // store's key bytes) are still live, THEN clear the store —
                // clearing first would free `ev.key` out from under the loop.
                if (k.entity.kind == .channel) {
                    for (rows) |ev| {
                        const hlc = self.nextChannelPropHlc();
                        var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
                        var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
                        const ps = self.signLocalChannelProp(false, k.entity.id, ev.key, "", owner, hlc, &pk_buf, &sig_buf);
                        if (self.recordChannelPropClock(k.entity.id, ev.key, owner, hlc, false, ps.node, ps.pubkey, ps.sig)) {
                            self.announceChannelProp(k.entity.id, ev.key, "", owner, hlc, false, .{ .node = ps.node, .pubkey = ps.pubkey, .sig = ps.sig });
                        }
                        notifyLocalPropChange(self, conn, k.entity, ev.key, "");
                    }
                } else {
                    for (rows) |ev| {
                        const hlc = self.nextChannelPropHlc();
                        self.observeLocalUserCredentialProp(false, k.entity.kind, k.entity.id, ev.key, "", hlc);
                        self.propagateLocalEntityPropAt(false, k.entity.kind, k.entity.id, ev.key, "", owner, hlc);
                        notifyLocalPropChange(self, conn, k.entity, ev.key, "");
                    }
                }
                self.props.clearEntity(k.entity) catch {};
                try propEmitEnd(conn, k.entity);
                return;
            }
            if (k.entity.kind == .channel) {
                switch (channelBuiltinSet(self, k.entity, k.key, "", true)) {
                    .applied => {
                        try broadcastBuiltinMode(self, conn, k.entity.id, k.key, "", true);
                        try propEmitEnd(conn, k.entity);
                        return;
                    },
                    .bad_value => {
                        try queueNumeric(conn, .ERR_BADVALUE, &.{ k.entity.id, k.key }, "Invalid property value");
                        return;
                    },
                    .not_handled => {},
                }
            }
            const existed = if (self.props.getProp(k.entity, k.key)) |_| true else |_| false;
            self.props.deleteProp(k.entity, k.key) catch {};
            if (k.entity.kind == .channel) {
                const hlc = self.nextChannelPropHlc();
                const owner = conn.session.displayName();
                var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
                var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
                const ps = self.signLocalChannelProp(false, k.entity.id, k.key, "", owner, hlc, &pk_buf, &sig_buf);
                if (self.recordChannelPropClock(k.entity.id, k.key, owner, hlc, false, ps.node, ps.pubkey, ps.sig)) {
                    self.announceChannelProp(k.entity.id, k.key, "", owner, hlc, false, .{ .node = ps.node, .pubkey = ps.pubkey, .sig = ps.sig });
                }
            } else {
                const hlc = self.nextChannelPropHlc();
                if (existed) {
                    self.observeLocalUserCredentialProp(false, k.entity.kind, k.entity.id, k.key, "", hlc);
                }
                self.propagateLocalEntityPropAt(false, k.entity.kind, k.entity.id, k.key, "", conn.session.displayName(), hlc);
            }
            notifyLocalPropChange(self, conn, k.entity, k.key, "");
            try propEmitEnd(conn, k.entity);
        },
    }
}

pub fn ircxAuthPackageList(conn: *ConnState, out: []u8) []const u8 {
    var len: usize = 0;
    const password_ok = conn.session.password_sasl_allowed;
    if (password_ok and conn.session.sasl_plain != null) appendSaslInfoMech(out, &len, "PLAIN") catch return out[0..len];
    if (password_ok and conn.session.sasl_scram256 != null and conn.session.sasl_server_nonce.len != 0) appendSaslInfoMech(out, &len, "SCRAM-SHA-256") catch return out[0..len];
    if (password_ok and conn.session.sasl_scram512 != null and conn.session.sasl_server_nonce.len != 0) appendSaslInfoMech(out, &len, "SCRAM-SHA-512") catch return out[0..len];
    if (password_ok and conn.session.sasl_scram512 != null and conn.session.sasl_server_nonce.len != 0 and conn.session.tls_exporter != null) appendSaslInfoMech(out, &len, "SCRAM-SHA-512-PLUS") catch return out[0..len];
    if (conn.session.sasl_external != null) appendSaslInfoMech(out, &len, "EXTERNAL") catch return out[0..len];
    if (conn.session.sasl_session_token != null) appendSaslInfoMech(out, &len, "SESSION-TOKEN") catch return out[0..len];
    if (conn.session.sasl_oauthbearer != null) appendSaslInfoMech(out, &len, "OAUTHBEARER") catch return out[0..len];
    if (conn.session.sasl_allow_anonymous) appendSaslInfoMech(out, &len, "ANONYMOUS") catch return out[0..len];
    if (len == 0) return "*";
    return out[0..len];
}

fn ircxAuthMechName(package: ircx_auth.Package) ?[]const u8 {
    return ircx_auth.saslMechanism(package);
}

fn ircxSessionAuthFactor(package: ircx_auth.Package) dispatch.SessionAuthFactor {
    return switch (package) {
        .plain => .password,
        .scram_sha_256, .scram_sha_256_plus, .scram_sha_512, .scram_sha_512_plus => .scram,
        .external => .external,
        .session_token => .token,
        .oauthbearer => .oauth,
        .anonymous, .anon, .gatekeeper, .gatekeeper_passport => .none,
    };
}

fn ircxAuthAllowsOperElevation(package: ircx_auth.Package) bool {
    return switch (package) {
        .plain,
        .external,
        .scram_sha_256,
        .scram_sha_256_plus,
        .scram_sha_512,
        .scram_sha_512_plus,
        .session_token,
        => true,
        .oauthbearer,
        .anonymous,
        .anon,
        .gatekeeper,
        .gatekeeper_passport,
        => false,
    };
}

fn ircxPlainAdapter(session: *dispatch.ClientSession) ?sasl_mechrouter.PlainLookup {
    if (session.sasl_plain == null) return null;
    return .{ .ptr = session, .verifyFn = ircxPlainVerify };
}

fn ircxPlainVerify(ptr: *anyopaque, creds: sasl.PlainCredentials) ?[]const u8 {
    const session: *dispatch.ClientSession = @ptrCast(@alignCast(ptr));
    const checker = session.sasl_plain orelse return null;
    if (!checker.verify(creds)) return null;
    return creds.authcid;
}

fn ircxAuthFailed(self: anytype, conn: *ConnState, package: []const u8) !void {
    var buf: [default_reply_bytes]u8 = undefined;
    const line = ircx_auth.buildAuthenticationFailedReply(&buf, .{
        .server_name = self.serverName(),
        .recipient_nick = conn.session.displayName(),
    }, package) catch return;
    try appendToConn(conn, line);
}

fn ircxAuthUnknownPackage(self: anytype, conn: *ConnState, package: []const u8) !void {
    var buf: [default_reply_bytes]u8 = undefined;
    const line = ircx_auth.buildUnknownPackageReply(&buf, .{
        .server_name = self.serverName(),
        .recipient_nick = conn.session.displayName(),
    }, package) catch return;
    try appendToConn(conn, line);
}

fn ircxAuthChallenge(conn: *ConnState, package: ircx_auth.Package, payload: []const u8) !void {
    var buf: [default_reply_bytes]u8 = undefined;
    const challenge = if (payload.len == 0) "+" else payload;
    const line = ircx_auth.buildChallenge(&buf, package, challenge) catch return;
    try appendToConn(conn, line);
}

/// Whether an IRCX AUTH package authenticates by a knowledge factor (password
/// or password-derived) and so requires a TOTP second factor for a 2FA
/// account. EXTERNAL (cert), OAUTHBEARER (IdP), SESSION-TOKEN (continuation),
/// and ANON(YMOUS) are not knowledge factors.
pub fn ircxAuthIsKnowledgeFactor(package: ircx_auth.Package) bool {
    return switch (package) {
        .plain, .scram_sha_256, .scram_sha_256_plus, .scram_sha_512, .scram_sha_512_plus, .gatekeeper, .gatekeeper_passport => true,
        .external, .oauthbearer, .session_token, .anon, .anonymous => false,
    };
}

pub fn completeIrcxAuth(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    package: ircx_auth.Package,
    result: sasl_mechrouter.Success,
) !void {
    if (!self.authenticationAvailable()) {
        conn.session.sasl_router = null;
        conn.session.sasl_pending = null;
        conn.session.sasl_issue_session_token = false;
        try ircxAuthFailed(self, conn, "*");
        return;
    }
    if (result.account.len > account_register.MAX_ACCOUNT_BYTES) {
        try ircxAuthFailed(self, conn, package.token());
        return;
    }
    var account_buf: [account_register.MAX_ACCOUNT_BYTES]u8 = undefined;
    const account = std.ascii.lowerString(account_buf[0..result.account.len], result.account);

    if (!result.guest and ircxAuthIsKnowledgeFactor(package)) {
        if (self.loginLockedFor(conn, account) != null) {
            conn.session.sasl_router = null;
            conn.session.sasl_pending = null;
            try ircxAuthFailed(self, conn, package.token());
            return;
        }
    }

    // TOTP second factor over IRCX AUTH: a knowledge-factor package (PLAIN,
    // SCRAM-*, GateKeeper) for a 2FA-active account is refused without leaking
    // whether the primary proof matched — IRCX AUTH carries no second factor,
    // so the user must complete 2FA via IDENTIFY.
    if (!result.guest and ircxAuthIsKnowledgeFactor(package) and self.totpRequired(account)) {
        conn.session.sasl_router = null;
        conn.session.sasl_pending = null;
        self.loginRecordFailure(conn, account);
        try ircxAuthFailed(self, conn, package.token());
        return;
    }

    // Account-status chokepoint (IRCX AUTH): a SUSPENDED or FORBIDDEN account
    // must never bind, even though the mechanism verified — a SCRAM proof /
    // OAUTHBEARER token never consults account status. Same failure surface
    // as a bad credential (no enumeration of suspended vs forbidden).
    if (!result.guest) {
        if (self.account_services) |svc| {
            if (svc.accountAuthBlocked(account)) {
                conn.session.sasl_router = null;
                conn.session.sasl_pending = null;
                if (ircxAuthIsKnowledgeFactor(package)) self.loginRecordFailure(conn, account);
                try ircxAuthFailed(self, conn, package.token());
                return;
            }
        }
    }

    // OAUTHBEARER binds a session only for an account that already
    // REGISTER'd, unless the operator set sasl.oauth_auto_provision.
    // Missing services fail closed. The reply stays the generic
    // authentication failure so the nick is not told "unknown".
    if (!result.guest and package == .oauthbearer and !conn.session.sasl_oauth_auto_provision) {
        const registered = if (self.account_services) |svc| svc.accountIsRegistered(account) else false;
        if (!registered) {
            conn.session.sasl_router = null;
            conn.session.sasl_pending = null;
            try ircxAuthFailed(self, conn, package.token());
            return;
        }
    }

    var final_buf: [sasl_mechrouter.MAX_B64_MESSAGE]u8 = undefined;
    defer std.crypto.secureZero(u8, &final_buf);
    const final_copy: ?[]const u8 = if (result.final_data) |final| blk: {
        if (final.len > final_buf.len) break :blk null;
        @memcpy(final_buf[0..final.len], final);
        break :blk final_buf[0..final.len];
    } else null;

    const oper_elevation_allowed = ircxAuthAllowsOperElevation(package);
    conn.session.sasl_router = null;
    conn.session.sasl_pending = null;
    const was_account_bound = conn.session.account() != null;
    if ((!result.guest or was_account_bound) and !self.retireOrdinaryGuestForAccountBind(conn))
        return self.failReply(conn, "AUTH", "TEMPORARILY_UNAVAILABLE", "Could not retire the previous guest route");
    self.retireMediaBeforeAccountMutation(id, conn, if (result.guest) null else account);
    _ = self.clearOperAuthorityTransition(
        id,
        conn,
        true,
        if (result.guest) "anonymous authentication replaced operator authority" else "account authentication replaced operator authority",
    );
    if (result.guest) {
        // ANONYMOUS is an account transition too: it clears account() and
        // therefore must retire the previous tracked portable authority.
        if (conn.session.account()) |old| _ = self.removeTrackedSession(old, monitorIdFromClient(id));
        conn.session_list_cache.reset();
        conn.session_mesh_page_cache.reset();
        conn.session.loginGuest(account);
        if (was_account_bound) self.publishOrdinaryGuest(conn, true);
    } else {
        if (conn.session.account()) |old| {
            if (!std.ascii.eqlIgnoreCase(old, account)) _ = self.removeTrackedSession(old, monitorIdFromClient(id));
        }
        loginSession(conn, account);
        self.publishWhoisProfile(conn, true);
        if (loginMechanismFromIrcx(package)) |mech|
            self.recordAccountLogin(conn, account, mech, conn.session.tls_certfp orelse "");
        if (ircxAuthIsKnowledgeFactor(package)) self.loginRecordSuccess(conn, account);
        conn.session.sasl_oper_elevation_allowed = oper_elevation_allowed;
        conn.session.auth_factor = ircxSessionAuthFactor(package);
        self.restoreAccountMetadata(conn, account);
        self.restoreAccountSilence(conn, account);
    }
    if (!result.guest or was_account_bound) self.reannounceVisibleHost(conn);
    conn.session.client.registration.sasl = .succeeded;
    if (conn.session.account()) |acct| self.emitAccountChange(id, conn, acct);
    if (final_copy) |final| try ircxAuthChallenge(conn, package, final);
    var ack_buf: [default_reply_bytes]u8 = undefined;
    const ack = ircx_auth.buildAck(&ack_buf, package, account, "0") catch return;
    try appendToConn(conn, ack);
    if (result.issue_session_token and !result.guest) self.issueSessionTokenNotice(conn, "AUTH") catch {};
    if (result.guest) {
        if (!try self.enforceE2eeSessionEligibility(id, conn)) return;
        self.deliverWelcome(conn);
        self.emitClientRegistered(id, conn);
        self.evaluateNickProtection(conn);
        return;
    }
    if (oper_elevation_allowed) try self.elevateOperFromAccount(conn);
    self.trackSession(id, conn);
    self.armBoundedExactResumeHoldIfNeeded(id, conn);
    if (!try self.enforceE2eeSessionEligibility(id, conn)) return;
    try self.deliverMemo(conn);
    self.applyLoginJoinState(id, conn);
    self.deliverWelcome(conn);
    self.emitClientRegistered(id, conn);
    self.evaluateNickProtection(conn);
}

fn handleIrcxAuthOutcome(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    package: ircx_auth.Package,
    outcome: sasl_mechrouter.Outcome,
) !void {
    switch (outcome) {
        .continue_ => |challenge| {
            if (ircxAuthIsKnowledgeFactor(package)) {
                const raw_acct = if (conn.session.sasl_router) |*r| r.attemptedAccount() else "";
                if (raw_acct.len > 0 and raw_acct.len <= 128) {
                    var acct_buf: [128]u8 = undefined;
                    const acct = std.ascii.lowerString(acct_buf[0..raw_acct.len], raw_acct);
                    if (self.loginLockedFor(conn, acct) != null) {
                        conn.session.sasl_router = null;
                        conn.session.sasl_pending = null;
                        try ircxAuthFailed(self, conn, package.token());
                        return;
                    }
                }
            }
            try ircxAuthChallenge(conn, package, challenge);
        },
        .success => |result| try completeIrcxAuth(self, id, conn, package, result),
        .fail => {
            var acct_buf: [128]u8 = undefined;
            const raw_acct = if (conn.session.sasl_router) |*r| r.attemptedAccount() else "";
            const acct: []const u8 = if (raw_acct.len > 0 and raw_acct.len <= 128)
                std.ascii.lowerString(acct_buf[0..raw_acct.len], raw_acct)
            else
                "";
            conn.session.sasl_router = null;
            conn.session.sasl_pending = null;
            if (ircxAuthIsKnowledgeFactor(package)) self.loginRecordFailure(conn, acct);
            try ircxAuthFailed(self, conn, package.token());
        },
    }
}

/// IRCX / ISIRCX — IRCX discovery + opt-in (draft-pfenning §IRCX). `IRCX`
/// enables IRCX mode for the session; `ISIRCX` only queries. Both reply with
/// RPL_IRCX (800): `<state> <version> <package-list> <maxmsg> <option-list>`.
/// Onyx Server advertises live SASL-backed IRCX AUTH packages for this session.
/// The option list is `OID=visible` because JOIN accepts a visibility-safe object id.
pub fn handleIrcx(self: anytype, conn: *ConnState, enable: bool) !void {
    _ = self;
    if (enable) conn.ircx = true;
    const state: []const u8 = if (conn.ircx) "1" else "0";
    var packages_buf: [128]u8 = undefined;
    const packages = ircxAuthPackageList(conn, &packages_buf);
    // version 0; package-list = advertised SASL-backed AUTH packages; maxmsg 512.
    try queueNumeric(conn, .RPL_IRCX, &.{ state, "0", packages, "512" }, "OID=visible");
}

pub fn handleIrcxAuth(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.authenticationAvailable()) {
        conn.session.sasl_router = null;
        conn.session.sasl_pending = null;
        conn.session.sasl_issue_session_token = false;
        try ircxAuthFailed(self, conn, "*");
        return;
    }
    const req = ircx_auth.parseParams(parsed.paramSlice()) catch |err| {
        if (err == error.UnknownPackage and parsed.param_count >= 1) {
            try ircxAuthUnknownPackage(self, conn, parsed.paramSlice()[0]);
            return;
        }
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"AUTH"}, "Invalid AUTH");
        return;
    };
    const mech = ircxAuthMechName(req.package) orelse {
        try ircxAuthUnknownPackage(self, conn, req.package_raw);
        return;
    };
    if (ircxAuthIsKnowledgeFactor(req.package) and !conn.session.password_sasl_allowed) {
        conn.session.sasl_router = null;
        conn.session.sasl_pending = null;
        try ircxAuthFailed(self, conn, req.package.token());
        return;
    }
    if (ircxAuthIsKnowledgeFactor(req.package) and self.loginLockedFor(conn, "") != null) {
        conn.session.sasl_router = null;
        conn.session.sasl_pending = null;
        try ircxAuthFailed(self, conn, req.package.token());
        return;
    }
    if (req.sequence == .abort) {
        conn.session.sasl_router = null;
        conn.session.sasl_pending = null;
        try ircxAuthFailed(self, conn, req.package.token());
        return;
    }
    if (conn.session.sasl_router == null) {
        if (conn.session.account()) |acct| {
            var ack_buf: [default_reply_bytes]u8 = undefined;
            const ack = ircx_auth.buildAck(&ack_buf, req.package, acct, "0") catch return;
            try appendToConn(conn, ack);
            return;
        }
        var router = sasl_mechrouter.Router.initWithLimit(.{
            .plain = ircxPlainAdapter(&conn.session),
            .external = conn.session.sasl_external,
            .scram256 = conn.session.sasl_scram256,
            .scram512 = conn.session.sasl_scram512,
            .session_token = conn.session.sasl_session_token,
            .oauthbearer = conn.session.sasl_oauthbearer,
            .anonymous = conn.session.sasl_allow_anonymous,
        }, conn.session.sasl_server_nonce, conn.session.sasl_decode_max_bytes);
        router.tls_certfp = conn.session.tls_certfp;
        router.tls_exporter = conn.session.tls_exporter;
        switch (router.start(mech)) {
            .continue_ => |challenge| {
                conn.session.sasl_pending = sasl.Mechanism.parse(mech);
                conn.session.sasl_router = router;
                conn.session.client.registration.sasl = .authenticating;
                if (req.data) |payload| {
                    var out_buf: [sasl_mechrouter.MAX_B64_MESSAGE]u8 = undefined;
                    defer std.crypto.secureZero(u8, &out_buf);
                    try handleIrcxAuthOutcome(self, id, conn, req.package, conn.session.sasl_router.?.receive(payload, &out_buf));
                } else {
                    try ircxAuthChallenge(conn, req.package, challenge);
                }
                return;
            },
            else => {
                try ircxAuthFailed(self, conn, req.package.token());
                return;
            },
        }
    }
    const payload = req.data orelse {
        try ircxAuthFailed(self, conn, req.package.token());
        return;
    };
    var out_buf: [sasl_mechrouter.MAX_B64_MESSAGE]u8 = undefined;
    defer std.crypto.secureZero(u8, &out_buf);
    try handleIrcxAuthOutcome(self, id, conn, req.package, conn.session.sasl_router.?.receive(payload, &out_buf));
}

/// Validate an IRCX DATA tag: first char [A-Za-z], rest [A-Za-z0-9.], ≤15.
fn validDataTag(tag: []const u8) bool {
    if (tag.len == 0 or tag.len > 15) return false;
    if (!std.ascii.isAlphabetic(tag[0])) return false;
    for (tag) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '.') return false;
    }
    return true;
}

/// Resolve remote DATA reserved-prefix authority from receiver-owned state.
/// During Step 5 no remote operator authority is active: OCG1 records are
/// compatibility telemetry only and OCG2 has no runtime consumer. OWN/HST
/// therefore require authenticated channel rank; SYS/ADM fail closed.
pub fn remoteDataTagAuthorized(
    self: anytype,
    tag: []const u8,
    is_channel: bool,
    sender_modes: ?world_model.MemberModes,
    policy_account: []const u8,
) bool {
    if (tag.len < 3) return true;
    const prefix = tag[0..3];
    _ = self;
    _ = policy_account;
    const policy_is_oper = false;
    if (std.ascii.eqlIgnoreCase(prefix, "SYS") or
        std.ascii.eqlIgnoreCase(prefix, "ADM")) return policy_is_oper;
    if (std.ascii.eqlIgnoreCase(prefix, "OWN") or
        std.ascii.eqlIgnoreCase(prefix, "HST"))
    {
        return policy_is_oper or
            (is_channel and (sender_modes orelse world_model.MemberModes.empty()).isOperator());
    }
    return true;
}

/// A client DATA prefix is always `nick!user@host`. The bare server name
/// has no `!` and is reserved for a line this process authors.
fn clientShapedDataPrefix(prefix: []const u8) bool {
    return std.mem.indexOfScalar(u8, prefix, '!') != null;
}

/// Bare server name safe to place in an IRC prefix. A separator would let
/// the origin be parsed as a client, or split the line.
fn serverDataOrigin(self: anytype) ?[]const u8 {
    const name = self.serverName();
    if (name.len == 0) return null;
    for (name) |byte| {
        if (byte <= 0x20 or byte == 0x7f or byte == '!' or byte == '@' or byte == ':') return null;
    }
    return name;
}

/// Deliver a DATA line this server authored. The prefix is the bare server
/// name. Client DATA, REQUEST, and REPLY keep `nick!user@host` in
/// `handleData`. This path does not relay: a mesh DATA prefix must stay
/// `nick!user@host`, and copying the server name into that shape would
/// forge a client.
pub fn deliverServerOriginData(
    self: anytype,
    target: []const u8,
    tag: []const u8,
    message: []const u8,
) void {
    const origin = serverDataOrigin(self) orelse return;
    if (!validDataTag(tag) or message.len == 0) return;
    if (dispatch.hasControlByte(message)) return;
    for (target) |byte| {
        if (byte <= 0x20 or byte == 0x7f or byte == ':') return;
    }
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const line = formatMessage(&msg_buf, origin, "DATA", &.{ target, tag }, message) catch return;
    if (world_model.isChannelName(target)) {
        if (!self.world.channelExists(target)) return;
        self.broadcastChannel(target, line, null) catch {};
        return;
    }
    const rwid = self.world.findNick(target) orelse return;
    self.deliver(clientIdFromWorld(rwid), line) catch {};
}

/// DATA / REQUEST / REPLY <target> <tag> :<message> — IRCX typed directed
/// messaging. Tag rules: [A-z][A-z0-9.]{0,14}; reserved prefixes SYS/ADM need
/// operator, OWN/HST need channel owner/host on a channel target. The
/// rendered prefix is the client's `nick!user@host`. A server-authored DATA
/// line uses the bare server name instead, from `deliverServerOriginData`.
pub fn handleData(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (self.senderSilenced(conn)) return;
    if (parsed.param_count < 3) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{parsed.command}, "Not enough parameters");
        return;
    }
    const target = parsed.paramSlice()[0];
    const tag = parsed.paramSlice()[1];
    const message = parsed.paramSlice()[2];
    if (!validDataTag(tag)) {
        try queueNumeric(conn, .ERR_BADTAG, &.{tag}, "Invalid DATA tag");
        return;
    }
    var chan = target;
    var min_rank: u8 = 0;
    if (target.len >= 2) {
        const r = statusPrefixRank(target[0]);
        if (r > 0 and world_model.isChannelName(target[1..])) {
            min_rank = r;
            chan = target[1..];
        }
    }
    // Reserved-prefix authorization (case-insensitive 3-letter prefix).
    const is_chan = world_model.isChannelName(chan);
    if (tag.len >= 3) {
        const p = tag[0..3];
        if (std.ascii.eqlIgnoreCase(p, "SYS") or std.ascii.eqlIgnoreCase(p, "ADM")) {
            if (!conn.session.isOper()) {
                try queueNumeric(conn, .ERR_NOACCESS, &.{tag}, "Reserved DATA tag (operator only)");
                return;
            }
        } else if (std.ascii.eqlIgnoreCase(p, "OWN") or std.ascii.eqlIgnoreCase(p, "HST")) {
            const ok = is_chan and blk: {
                const mm = self.world.memberModes(chan, worldIdFromClient(id)) orelse break :blk false;
                break :blk mm.isOperator();
            };
            if (!ok and !conn.session.isOper()) {
                try queueNumeric(conn, .ERR_NOACCESS, &.{tag}, "Reserved DATA tag (channel owner/host only)");
                return;
            }
        }
    }
    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const speaker = clientPrefix(conn, &prefix_buf);
    // A client cannot occupy the server origin. That prefix has no `!`.
    if (!clientShapedDataPrefix(speaker)) return;
    const line = formatMessage(&msg_buf, speaker, parsed.command, &.{ target, tag }, message) catch return;
    if (is_chan) {
        if (!self.world.channelExists(chan)) {
            try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{target}, "You're not on that channel");
            return;
        }
        if (!self.world.isMember(chan, worldIdFromClient(id)) and !overrideActive(conn)) {
            try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{target}, "You're not on that channel");
            return;
        }
        // +V NOCOMICDATA: the channel has comic-chat DATA disabled. Members
        // below channel-operator are refused with ERR_NOCOMICDATA (531);
        // channel ops/founder and network opers bypass (they manage the
        // channel / hold oper_override), mirroring moderation semantics.
        if (self.world.channelHasExtFlag(chan, .nocomicdata)) {
            const is_chan_op = if (self.world.memberModes(chan, worldIdFromClient(id))) |mm| mm.isOperator() else false;
            if (!is_chan_op and !conn.session.isOper()) {
                try queueNumeric(conn, .ERR_NOCOMICDATA, &.{target}, "Channel does not allow comic-chat DATA (+V)");
                return;
            }
        }
        const speech = try self.channelSpeechGate(id, conn, target, chan, message, false, min_rank, true);
        if (speech == .deny) return;
        if (speech == .opmoderate) {
            // Held for ops only: no cross-node relay (mirrors the PRIVMSG
            // opmoderate path), so a muted remote member is never reached.
            var time_buf: [40]u8 = undefined;
            const tags = MsgTags{ .time_value = serverTimeValue(&time_buf), .account = conn.session.account() };
            try self.broadcastChannelMinRank(chan, tags, line, null, 2, .ordinary);
            self.publishModerationHeld(chan, conn, message);
            return;
        }
        const event_hlc = self.nextMeshHlc();
        var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer delivery_ids.deinit(self.allocator);
        var accepted_v2: ?AcceptedAuthoredRelayV2 = null;
        defer if (accepted_v2) |*accepted| accepted.deinit(self.allocator);
        if (self.authoredRelayV2Configured()) {
            self.collectChannelDeliveryIds(chan, min_rank, null, null, &delivery_ids, .none) catch {
                try self.failReply(conn, parsed.command, "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete attachment delivery set");
                return;
            };
            accepted_v2 = self.admitAuthoredRelayV2(
                dataVerbV2(parsed.command) orelse return,
                chan,
                min_rank,
                clientPrefix(conn, &prefix_buf),
                conn.session.account() orelse "",
                "",
                tag,
                message,
                .channel,
                "",
                self.portableSessionTokenForClient(id, conn),
                (self.world.memberModes(chan, worldIdFromClient(id)) orelse
                    world_model.MemberModes.empty()).bits,
                null,
                event_hlc,
                null,
                .{ .recipients = delivery_ids.items, .line = line },
            ) catch {
                try self.failReply(conn, parsed.command, "TEMPORARILY_UNAVAILABLE", "Mesh durable admit failed; event not sent — check mesh peers and retry");
                return;
            };
            if (accepted_v2 == null) {
                try self.failReply(conn, parsed.command, "TEMPORARILY_UNAVAILABLE", "Mesh authority rejected the event; not delivered — retry or contact opers");
                return;
            }
        }
        var msgid_buf: [msgid_mod.id_len]u8 = undefined;
        var time_buf: [40]u8 = undefined;
        const stable_msgid = if (accepted_v2) |accepted|
            msgid_mod.fromStableId(accepted.relay_id, &msgid_buf)
        else
            msgid_mod.fromMeshEvent(self.config.node_id, event_hlc, &msgid_buf);
        const event_tags = MsgTags{
            .time_value = serverTimeValueAt(
                &time_buf,
                mesh_clock_mod.MeshClock.physicalOf(event_hlc),
            ),
            .account = conn.session.account(),
            .msgid = stable_msgid,
        };
        if (min_rank > 0)
            try self.broadcastChannelMinRank(
                chan,
                event_tags,
                line,
                null,
                min_rank,
                if (accepted_v2) |accepted| accepted.deliveryMode() else .ordinary,
            )
        else
            try self.broadcastChannelTagged(
                chan,
                event_tags,
                line,
                null,
                if (accepted_v2) |accepted| accepted.deliveryMode() else .ordinary,
            );
        // Cross-node relay: forward this typed DATA/REQUEST/REPLY to mesh
        // peers that have members of `chan` so remote co-members receive it.
        // Loop-guarded; the far side delivers only to its own local members.
        relayChannelData(
            self,
            conn,
            parsed.command,
            chan,
            tag,
            message,
            min_rank,
            event_hlc,
            if (accepted_v2) |accepted| accepted.wire else null,
        );
    } else {
        const rwid = self.world.findNick(target) orelse {
            // Not local: relay to the peer that owns this nick (route_table
            // narrowed; an unknown route fails closed with ERR_NOSUCHNICK
            // instead of flooding the mesh, mirroring the PRIVMSG nick path).
            if (relayNickData(self, id, conn, parsed.command, target, tag, message)) return;
            try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target}, "No such nick");
            return;
        };
        const recipient_id = clientIdFromWorld(rwid);
        const recipient_conn = self.connFor(recipient_id) orelse return;
        var recipient_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer recipient_ids.deinit(self.allocator);
        self.collectAttachedExactTokenClients(recipient_id, recipient_conn, &recipient_ids) catch {
            try self.failReply(conn, parsed.command, "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete session recipient set");
            return;
        };
        var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer sender_ids.deinit(self.allocator);
        if (!self.clientsShareExactToken(id, conn, recipient_id, recipient_conn)) {
            self.collectAttachedExactTokenClients(id, conn, &sender_ids) catch {
                try self.failReply(conn, parsed.command, "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete session sender set");
                return;
            };
        }

        const event_hlc = self.nextMeshHlc();
        const sender_token = self.portableSessionTokenForClient(id, conn);
        const recipient_token = self.portableSessionTokenForClient(recipient_id, recipient_conn);
        var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer delivery_ids.deinit(self.allocator);
        self.collectDirectDeliveryIds(
            recipient_ids.items,
            sender_ids.items,
            id,
            false,
            null,
            &delivery_ids,
        ) catch {
            try self.failReply(conn, parsed.command, "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete attachment delivery set");
            return;
        };
        var accepted_v2: ?AcceptedAuthoredRelayV2 = null;
        defer if (accepted_v2) |*accepted| accepted.deinit(self.allocator);
        if (recipient_token != null and self.authoredRelayV2Configured()) {
            accepted_v2 = self.admitAuthoredRelayV2(
                dataVerbV2(parsed.command) orelse return,
                target,
                0,
                clientPrefix(conn, &prefix_buf),
                conn.session.account() orelse "",
                "",
                tag,
                message,
                .direct,
                "",
                sender_token,
                null,
                recipient_token,
                event_hlc,
                null,
                .{ .recipients = delivery_ids.items, .line = line },
            ) catch {
                try self.failReply(conn, parsed.command, "TEMPORARILY_UNAVAILABLE", "Mesh durable admit failed; event not sent — check mesh peers and retry");
                return;
            };
            if (accepted_v2 == null) {
                try self.failReply(conn, parsed.command, "TEMPORARILY_UNAVAILABLE", "Mesh authority rejected the event; not delivered — retry or contact opers");
                return;
            }
        }

        var msgid_buf: [msgid_mod.id_len]u8 = undefined;
        var time_buf: [40]u8 = undefined;
        const stable_msgid = if (accepted_v2) |accepted|
            msgid_mod.fromStableId(accepted.relay_id, &msgid_buf)
        else
            msgid_mod.fromMeshEvent(self.config.node_id, event_hlc, &msgid_buf);
        const event_tags = MsgTags{
            .time_value = serverTimeValueAt(
                &time_buf,
                mesh_clock_mod.MeshClock.physicalOf(event_hlc),
            ),
            .account = conn.session.account(),
            .msgid = stable_msgid,
        };
        for (recipient_ids.items) |recipient_attachment|
            self.deliverTaggedMode(
                recipient_attachment,
                event_tags,
                line,
                if (accepted_v2) |accepted| accepted.deliveryMode() else .ordinary,
            ) catch {};
        for (sender_ids.items) |sender_attachment| {
            if (sender_attachment.eql(id)) continue;
            var is_recipient = false;
            for (recipient_ids.items) |recipient_attachment| if (sender_attachment.eql(recipient_attachment)) {
                is_recipient = true;
                break;
            };
            if (!is_recipient) self.deliverTaggedMode(
                sender_attachment,
                event_tags,
                line,
                if (accepted_v2) |accepted| accepted.deliveryMode() else .ordinary,
            ) catch {};
        }
        if (accepted_v2) |accepted| {
            self.forwardAcceptedRelayV2(accepted.wire);
            var relay_msg = s2s_link.RelayMessage{
                .verb = dataVerb(parsed.command) orelse return,
                .target = target,
                .source_nick = conn.session.displayName(),
                .source_prefix = clientPrefix(conn, &prefix_buf),
                .account = conn.session.account() orelse "",
                .text = message,
                .data_tag = tag,
                .origin_node = self.config.node_id,
                .hlc = event_hlc,
            };
            var pk_buf: [message_relay.pubkey_len]u8 = undefined;
            var sig_buf: [message_relay.sig_len]u8 = undefined;
            self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
            _ = self.relayLegacyToPeers(relay_msg, .{ .session_nick = .{
                .nick = target,
                .token = recipient_token.?,
                .also_token = sender_token,
            } }, true);
        }
    }
}

/// Map an IRCX typed-message command word to its relay `Verb`. Returns null
/// for anything that is not a relayable typed verb.
fn dataVerb(command: []const u8) ?message_relay.Verb {
    const eqi = std.ascii.eqlIgnoreCase;
    if (eqi(command, "DATA")) return .data;
    if (eqi(command, "REQUEST")) return .request;
    if (eqi(command, "REPLY")) return .reply;
    return null;
}

fn dataVerbV2(command: []const u8) ?message_relay_v2.Verb {
    const eqi = std.ascii.eqlIgnoreCase;
    if (eqi(command, "DATA")) return .data;
    if (eqi(command, "REQUEST")) return .request;
    if (eqi(command, "REPLY")) return .reply;
    return null;
}

/// Relay a channel-targeted DATA/REQUEST/REPLY to mesh peers with members of
/// `chan`. Best-effort and loop-guarded (records own origin/hlc in the
/// seen-set so the echo back is dropped).
fn relayChannelData(
    self: anytype,
    conn: *ConnState,
    command: []const u8,
    chan: []const u8,
    data_tag: []const u8,
    message: []const u8,
    min_rank: u8,
    hlc: u64,
    accepted_v2_wire: ?[]const u8,
) void {
    if (!self.hasEstablishedPeer() and accepted_v2_wire == null) return;
    const verb = dataVerb(command) orelse return;
    var pbuf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(conn, &pbuf);
    _ = self.relay_seen.observe(self.config.node_id, hlc);
    var relay_msg = s2s_link.RelayMessage{
        .verb = verb,
        .target = chan,
        .min_rank = min_rank,
        .source_nick = conn.session.displayName(),
        .source_prefix = prefix,
        .account = conn.session.account() orelse "",
        .text = message,
        .data_tag = data_tag,
        .origin_node = self.config.node_id,
        .hlc = hlc,
    };
    var pk_buf: [message_relay.pubkey_len]u8 = undefined;
    var sig_buf: [message_relay.sig_len]u8 = undefined;
    self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
    if (accepted_v2_wire) |wire| self.forwardAcceptedRelayV2(wire);
    _ = self.relayLegacyToPeers(relay_msg, .{ .channel = chan }, accepted_v2_wire != null);
}

/// Relay a nick-targeted DATA/REQUEST/REPLY to the peer that owns `nick`.
/// Returns true when at least one peer link accepted the relay (the nick is
/// reachable across the mesh); false when no route is known (caller then
/// emits ERR_NOSUCHNICK rather than flooding the mesh).
fn relayNickData(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    command: []const u8,
    nick: []const u8,
    data_tag: []const u8,
    message: []const u8,
) bool {
    const recipient_token = self.detachedReplicaTokenForNick(nick);
    if (!self.hasEstablishedPeer() and recipient_token == null) return false;
    const verb = dataVerb(command) orelse return false;
    var pbuf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(conn, &pbuf);
    const hlc = self.nextMeshHlc();
    var accepted_v2: ?AcceptedAuthoredRelayV2 = null;
    defer if (accepted_v2) |*accepted| accepted.deinit(self.allocator);
    const sender_token = self.portableSessionTokenForClient(id, conn);
    var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer sender_ids.deinit(self.allocator);
    self.collectAttachedExactTokenClients(id, conn, &sender_ids) catch return false;
    var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer delivery_ids.deinit(self.allocator);
    self.collectDirectDeliveryIds(
        &.{},
        sender_ids.items,
        id,
        false,
        null,
        &delivery_ids,
    ) catch return false;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const rendered = formatMessage(&msg_buf, prefix, command, &.{ nick, data_tag }, message) catch return false;
    if (recipient_token != null and self.authoredRelayV2Configured()) {
        accepted_v2 = self.admitAuthoredRelayV2(
            dataVerbV2(command) orelse return false,
            nick,
            0,
            prefix,
            conn.session.account() orelse "",
            "",
            data_tag,
            message,
            .direct,
            "",
            sender_token,
            null,
            recipient_token,
            hlc,
            null,
            .{ .recipients = delivery_ids.items, .line = rendered },
        ) catch return false;
        if (accepted_v2 == null) return false;
    }
    _ = self.relay_seen.observe(self.config.node_id, hlc);
    var relay_msg = s2s_link.RelayMessage{
        .verb = verb,
        .target = nick,
        .source_nick = conn.session.displayName(),
        .source_prefix = prefix,
        .account = conn.session.account() orelse "",
        .text = message,
        .data_tag = data_tag,
        .origin_node = self.config.node_id,
        .hlc = hlc,
    };
    var pk_buf: [message_relay.pubkey_len]u8 = undefined;
    var sig_buf: [message_relay.sig_len]u8 = undefined;
    self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
    if (accepted_v2) |accepted| self.forwardAcceptedRelayV2(accepted.wire);
    const scope: RelayScope = if (recipient_token) |token| .{ .session_nick = .{
        .nick = nick,
        .token = token,
        .also_token = sender_token,
    } } else .{ .nick = nick };
    const legacy_count = self.relayLegacyToPeers(relay_msg, scope, accepted_v2 != null);
    if (accepted_v2) |accepted| {
        var msgid_buf: [msgid_mod.id_len]u8 = undefined;
        var time_buf: [40]u8 = undefined;
        const event_tags = MsgTags{
            .time_value = serverTimeValueAt(&time_buf, mesh_clock_mod.MeshClock.physicalOf(hlc)),
            .account = conn.session.account(),
            .msgid = msgid_mod.fromStableId(accepted.relay_id, &msgid_buf),
        };
        for (sender_ids.items) |sender_attachment| {
            if (sender_attachment.eql(id)) continue;
            self.deliverPreparedTagged(sender_attachment, event_tags, rendered) catch {};
        }
    }
    return legacy_count > 0 or accepted_v2 != null;
}

/// WHISPER <channel> <nick[,nick...]> :<text> — IRCX channel-scoped private
/// message. The sender must be on the channel. A local recipient who is not
/// a member, or whom +x hides from this sender, gets 441. A remote nick the
/// sender cannot see gets the same 401 as a nick the roster does not list.
pub fn handleWhisper(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    var recipient_storage: [whisper.DEFAULT_MAX_RECIPIENTS][]const u8 = undefined;
    const args = whisper.parseWhisperArgs(parsed.paramSlice(), &recipient_storage) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"WHISPER"}, "Not enough parameters");
        return;
    };
    if (self.channelConcealedOrMissing(id, args.channel, false)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{args.channel}, "No such channel");
        return;
    }
    if (!self.world.isMember(args.channel, worldIdFromClient(id))) {
        try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{args.channel}, "You're not on that channel");
        return;
    }
    // +w NOWHISPER blocks channel whispers (IRCX ERR_NOWHISPER 923).
    if (self.world.channelHasExtFlag(args.channel, .nowhisper)) {
        try queueNumeric(conn, .ERR_NOWHISPER, &.{args.channel}, "Channel does not allow whispers (+w)");
        return;
    }
    const sender = whisper.Prefix{
        .nick = conn.session.displayName(),
        .user = conn.session.username(),
        .host = hostOf(conn),
    };
    for (args.recipients) |nick| {
        const rwid = self.world.findNick(nick) orelse {
            // Not a local nick: try the mesh. The recipient must be a member
            // of THIS shared channel on a remote node (WHISPER's invariant).
            // A +x member this sender cannot see gets the same 401 as a nick
            // the roster does not list, and the relay is not attempted.
            // 441 here would admit that the nick is in the channel.
            if (self.auditoriumHidesWhisper(args.channel, sender.nick, nick) or
                !relayWhisperRemote(self, id, conn, args.channel, nick, args.text))
            {
                try queueNumeric(conn, .ERR_NOSUCHNICK, &.{nick}, "No such nick");
            }
            continue;
        };
        if (!self.world.isMember(args.channel, rwid) or
            self.auditoriumHidesWhisper(args.channel, sender.nick, nick))
        {
            try queueNumeric(conn, .ERR_USERNOTINCHANNEL, &.{ nick, args.channel }, "They aren't on that channel");
            continue;
        }
        var line_buf: [default_reply_bytes]u8 = undefined;
        const line = whisper.buildWhisperLine(&line_buf, sender, args.channel, nick, args.text) catch continue;
        var crlf_buf: [default_reply_bytes]u8 = undefined;
        const out = std.fmt.bufPrint(&crlf_buf, "{s}\r\n", .{line}) catch continue;
        const recipient_id = clientIdFromWorld(rwid);
        const recipient_conn = self.connFor(recipient_id) orelse continue;
        var recipient_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer recipient_ids.deinit(self.allocator);
        self.collectAttachedExactTokenClients(recipient_id, recipient_conn, &recipient_ids) catch {
            try self.failReply(conn, "WHISPER", "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete session recipient set");
            return;
        };
        var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer sender_ids.deinit(self.allocator);
        if (!self.clientsShareExactToken(id, conn, recipient_id, recipient_conn)) {
            self.collectAttachedExactTokenClients(id, conn, &sender_ids) catch {
                try self.failReply(conn, "WHISPER", "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete session sender set");
                return;
            };
        }
        const event_hlc = self.nextMeshHlc();
        const sender_token = self.portableSessionTokenForClient(id, conn);
        const recipient_token = self.portableSessionTokenForClient(recipient_id, recipient_conn);
        var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer delivery_ids.deinit(self.allocator);
        self.collectDirectDeliveryIds(
            recipient_ids.items,
            sender_ids.items,
            id,
            false,
            null,
            &delivery_ids,
        ) catch {
            try self.failReply(conn, "WHISPER", "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete attachment delivery set");
            return;
        };
        var accepted_v2: ?AcceptedAuthoredRelayV2 = null;
        defer if (accepted_v2) |*accepted| accepted.deinit(self.allocator);
        if (recipient_token != null and self.authoredRelayV2Configured()) {
            var source_prefix_buf: ClientPrefixBuffer = undefined;
            accepted_v2 = self.admitAuthoredRelayV2(
                .whisper,
                args.channel,
                0,
                clientPrefix(conn, &source_prefix_buf),
                conn.session.account() orelse "",
                "",
                "",
                args.text,
                .channel_whisper,
                nick,
                sender_token,
                (self.world.memberModes(args.channel, worldIdFromClient(id)) orelse
                    world_model.MemberModes.empty()).bits,
                recipient_token,
                event_hlc,
                null,
                .{ .recipients = delivery_ids.items, .line = out },
            ) catch {
                try self.failReply(conn, "WHISPER", "TEMPORARILY_UNAVAILABLE", "Mesh durable admit failed; event not sent — check mesh peers and retry");
                return;
            };
            if (accepted_v2 == null) {
                try self.failReply(conn, "WHISPER", "TEMPORARILY_UNAVAILABLE", "Mesh authority rejected the event; not delivered — retry or contact opers");
                return;
            }
        }
        var msgid_buf: [msgid_mod.id_len]u8 = undefined;
        var time_buf: [40]u8 = undefined;
        const stable_msgid = if (accepted_v2) |accepted|
            msgid_mod.fromStableId(accepted.relay_id, &msgid_buf)
        else
            msgid_mod.fromMeshEvent(self.config.node_id, event_hlc, &msgid_buf);
        const event_tags = MsgTags{
            .time_value = serverTimeValueAt(
                &time_buf,
                mesh_clock_mod.MeshClock.physicalOf(event_hlc),
            ),
            .account = conn.session.account(),
            .msgid = stable_msgid,
        };
        // A single failed physical recipient must not abort healthy exact-token
        // siblings; every attachment remains an independent transport.
        for (recipient_ids.items) |recipient_attachment|
            self.deliverTaggedMode(
                recipient_attachment,
                event_tags,
                out,
                if (accepted_v2) |accepted| accepted.deliveryMode() else .ordinary,
            ) catch {};
        for (sender_ids.items) |sender_attachment| {
            if (sender_attachment.eql(id)) continue;
            var already_recipient = false;
            for (recipient_ids.items) |recipient_attachment| if (sender_attachment.eql(recipient_attachment)) {
                already_recipient = true;
                break;
            };
            if (!already_recipient) self.deliverTaggedMode(
                sender_attachment,
                event_tags,
                out,
                if (accepted_v2) |accepted| accepted.deliveryMode() else .ordinary,
            ) catch {};
        }
        if (accepted_v2) |accepted| {
            self.forwardAcceptedRelayV2(accepted.wire);
            var source_prefix_buf: ClientPrefixBuffer = undefined;
            var relay_msg = s2s_link.RelayMessage{
                .verb = .whisper,
                .target = args.channel,
                .source_nick = conn.session.displayName(),
                .source_prefix = clientPrefix(conn, &source_prefix_buf),
                .account = conn.session.account() orelse "",
                .text = args.text,
                .recipient = nick,
                .origin_node = self.config.node_id,
                .hlc = event_hlc,
            };
            var pk_buf: [message_relay.pubkey_len]u8 = undefined;
            var sig_buf: [message_relay.sig_len]u8 = undefined;
            self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
            _ = self.relayLegacyToPeers(relay_msg, .{ .session_nick = .{
                .nick = nick,
                .token = recipient_token.?,
                .also_token = sender_token,
            } }, true);
        }
    }
}

/// True if `nick` is a remote member of `channel` per any peer's converged
/// route roster — the cross-shard form of `world.isMember` used to satisfy
/// WHISPER's "recipient shares the channel" invariant for remote recipients.
pub fn remoteMemberOfChannel(self: anytype, channel: []const u8, nick: []const u8) bool {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            if (slot.value.s2s_secured) |link| {
                if (link.established() and linkChannelHasMember(link, channel, nick)) return true;
            } else if (slot.value.s2s) |link| {
                if (link.established() and linkChannelHasMember(link, channel, nick)) return true;
            }
        }
    }
    return false;
}

/// True only when the converged remote roster binds `nick`'s membership in
/// `channel` to this exact authenticated origin. This is the receiver-side
/// sender-membership proof for WHISPER; nick-only membership is insufficient
/// because a different node may legitimately (or maliciously) claim it.
pub fn remoteMemberOfChannelAtNode(self: anytype, channel: []const u8, nick: []const u8, origin_node: u64) bool {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const members = if (slot.value.s2s_secured) |link| blk: {
                if (!link.established()) continue;
                break :blk link.channelMembers(channel);
            } else if (slot.value.s2s) |link| blk: {
                if (!link.established()) continue;
                break :blk link.channelMembers(channel);
            } else continue;
            for (members) |member| {
                if (member.node == origin_node and std.ascii.eqlIgnoreCase(member.nick, nick)) return true;
            }
        }
    }
    return false;
}

/// Per-link roster probe: does `link`'s converged roster list `nick` as a
/// member of `channel`? (ASCII case-insensitive, matching nick comparison.)
fn linkChannelHasMember(link: anytype, channel: []const u8, nick: []const u8) bool {
    for (link.channelMembers(channel)) |m| {
        if (std.ascii.eqlIgnoreCase(m.nick, nick)) return true;
    }
    return false;
}

/// Relay a WHISPER to a remote recipient that shares `channel`. Returns true
/// when the recipient is a known remote co-member AND at least one peer link
/// (route_table-narrowed to the owning node) accepted the relay; false
/// otherwise so the caller can emit ERR_NOSUCHNICK. Loop-guarded.
fn relayWhisperRemote(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    channel: []const u8,
    nick: []const u8,
    text: []const u8,
) bool {
    const recipient_token = self.detachedReplicaTokenForNick(nick);
    if (!self.hasEstablishedPeer() and recipient_token == null) return false;
    // Enforce the channel-membership invariant against the remote roster
    // before relaying so an off-channel nick yields ERR_NOSUCHNICK, not a leak.
    if (!remoteMemberOfChannel(self, channel, nick)) return false;
    var pbuf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(conn, &pbuf);
    const hlc = self.nextMeshHlc();
    const sender_token = self.portableSessionTokenForClient(id, conn);
    var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer sender_ids.deinit(self.allocator);
    self.collectAttachedExactTokenClients(id, conn, &sender_ids) catch return false;
    var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer delivery_ids.deinit(self.allocator);
    self.collectDirectDeliveryIds(
        &.{},
        sender_ids.items,
        id,
        false,
        null,
        &delivery_ids,
    ) catch return false;
    const sender = whisper.Prefix{
        .nick = conn.session.displayName(),
        .user = conn.session.username(),
        .host = hostOf(conn),
    };
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = whisper.buildWhisperLine(&line_buf, sender, channel, nick, text) catch return false;
    var crlf_buf: [default_reply_bytes]u8 = undefined;
    const out = std.fmt.bufPrint(&crlf_buf, "{s}\r\n", .{line}) catch return false;
    var accepted_v2: ?AcceptedAuthoredRelayV2 = null;
    defer if (accepted_v2) |*accepted| accepted.deinit(self.allocator);
    if (recipient_token != null and self.authoredRelayV2Configured()) {
        accepted_v2 = self.admitAuthoredRelayV2(
            .whisper,
            channel,
            0,
            prefix,
            conn.session.account() orelse "",
            "",
            "",
            text,
            .channel_whisper,
            nick,
            sender_token,
            (self.world.memberModes(channel, worldIdFromClient(id)) orelse
                world_model.MemberModes.empty()).bits,
            recipient_token,
            hlc,
            null,
            .{ .recipients = delivery_ids.items, .line = out },
        ) catch return false;
        if (accepted_v2 == null) return false;
    }
    _ = self.relay_seen.observe(self.config.node_id, hlc);
    // Scope to peers that have members of the SHARED channel. WHISPER's
    // recipient is known only via channel membership (the per-nick route
    // map tracks server names, not arbitrary user nicks), so `.channel`
    // narrowing is both correct and never floods the wider mesh.
    var relay_msg = s2s_link.RelayMessage{
        .verb = .whisper,
        .target = channel,
        .source_nick = conn.session.displayName(),
        .source_prefix = prefix,
        .account = conn.session.account() orelse "",
        .text = text,
        .recipient = nick,
        .origin_node = self.config.node_id,
        .hlc = hlc,
    };
    var pk_buf: [message_relay.pubkey_len]u8 = undefined;
    var sig_buf: [message_relay.sig_len]u8 = undefined;
    self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
    if (accepted_v2) |accepted| self.forwardAcceptedRelayV2(accepted.wire);
    const scope: RelayScope = if (recipient_token) |token| .{ .session_nick = .{
        .nick = nick,
        .token = token,
        .also_token = sender_token,
    } } else .{ .channel = channel };
    const legacy_count = self.relayLegacyToPeers(relay_msg, scope, accepted_v2 != null);
    if (accepted_v2) |accepted| {
        var msgid_buf: [msgid_mod.id_len]u8 = undefined;
        var time_buf: [40]u8 = undefined;
        const event_tags = MsgTags{
            .time_value = serverTimeValueAt(
                &time_buf,
                mesh_clock_mod.MeshClock.physicalOf(hlc),
            ),
            .account = conn.session.account(),
            .msgid = msgid_mod.fromStableId(accepted.relay_id, &msgid_buf),
        };
        for (sender_ids.items) |sender_attachment| {
            if (sender_attachment.eql(id)) continue;
            self.deliverPreparedTagged(sender_attachment, event_tags, out) catch {};
        }
    }
    return legacy_count > 0 or accepted_v2 != null;
}

pub fn clonePublicChannelProps(self: anytype, src: []const u8, dst: []const u8) void {
    const src_entity = ircx_prop_store.Entity{ .kind = .channel, .id = src };
    const dst_entity = ircx_prop_store.Entity{ .kind = .channel, .id = dst };
    var views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
    const rows = self.props.listProps(src_entity, &views) catch return;
    for (rows) |entry| {
        const ev = self.props.setProp(dst_entity, entry.key, entry.value, .{ .id = entry.owner, .access = entry.access }) catch continue;
        const hlc = self.nextChannelPropHlc();
        var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
        var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
        const ps = self.signLocalChannelProp(true, ev.entity.id, ev.key, ev.value, ev.owner, hlc, &pk_buf, &sig_buf);
        if (self.recordChannelPropClock(ev.entity.id, ev.key, ev.owner, hlc, true, ps.node, ps.pubkey, ps.sig)) {
            self.announceChannelProp(ev.entity.id, ev.key, ev.value, ev.owner, hlc, true, .{ .node = ps.node, .pubkey = ps.pubkey, .sig = ps.sig });
        }
    }
}

/// CREATE <channel> [modes] [clone-source] — IRCX channel creation
/// (create-or-join as founder). Delegates to the JOIN path after parsing the
/// IRCX form. With a clone source, the source channel's channel-level modes
/// and portable room metadata are copied onto the new channel before the
/// requested `modes` are applied on top as an override.
pub fn handleCreate(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const req = ircx_create_cmd.parseParams(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"CREATE"}, "Invalid CREATE");
        return;
    };
    const access_entry = self.ircxAccessJoinEntry(req.channel, conn) catch {
        try queueNumeric(conn, .ERR_BANNEDFROMCHAN, &.{req.channel}, "Cannot evaluate channel access");
        return;
    };
    if (self.world.channelExists(req.channel)) {
        try queueNumeric(conn, .ERR_CHANNELEXIST, &.{req.channel}, "Channel already exists");
        return;
    }
    if (req.clone_from) |source| {
        if (access_entry) |entry| {
            if (entry.level == .deny and !overrideActive(conn)) {
                try queueNumeric(conn, .ERR_BANNEDFROMCHAN, &.{req.channel}, "Cannot join channel (ACCESS DENY)");
                return;
            }
        }
        // Clone materialization is the first irreversible CREATE side effect,
        // so duplicate joinOneWith's target-only denial gates while the
        // target is still absent. Pre-seating the founder would otherwise
        // bypass CHANLIMIT and a later SACCESS return would orphan the clone.
        if (self.saccess.matchChannel(req.channel)) |entry| {
            try queueNumeric(conn, .ERR_UNAVAILRESOURCE, &.{req.channel}, serverAccessReason(entry, "Channel blocked by SACCESS"));
            return;
        }
        if (self.chan_resv.match(req.channel, self.nowMs())) |resv| {
            if (!conn.session.isOper()) {
                try queueNumeric(conn, .ERR_UNAVAILRESOURCE, &.{req.channel}, resv.reason);
                return;
            }
        }
        const chan_cap = if (conn.class_policy.max_channels != 0) conn.class_policy.max_channels else self.config.chanlimit;
        if (!conn.session.isOper() and
            self.world.channelCountOf(worldIdFromClient(id)) >= chan_cap)
        {
            try queueNumeric(conn, .ERR_TOOMANYCHANNELS, &.{req.channel}, "You have joined too many channels");
            return;
        }
        // Clone the template's channel-level modes/limit/key/ext into the new
        // (empty) target. A missing source, or one concealed from this
        // non-member (Q01), is reported like any other missing channel and
        // the target is NOT created.
        if (self.channelConcealedOrMissing(id, source, false)) {
            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{source}, "No such channel");
            return;
        }
        const is_oper = conn.session.isOper();
        const src_modes = self.world.memberModes(source, worldIdFromClient(id));
        const caller_is_src_op = if (src_modes) |mm| mm.isOperator() else false;
        const is_cloneable = self.world.channelHasExtFlag(source, .cloneable);
        if (!is_oper and !caller_is_src_op and !is_cloneable) {
            try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{source}, "Source channel is not cloneable (+d)");
            return;
        }
        if (try self.akickDenied(conn, req.channel, null, false)) return;
        const clone_policy = world_model.World.ClonePolicy{
            .copy_key = is_oper or caller_is_src_op,
            .copy_lists = is_oper or caller_is_src_op,
            .copy_oper_modes = is_oper,
        };
        var prepared_clone = (self.world.prepareCloneTemplateWith(source, req.channel, clone_policy) catch |err| switch (err) {
            error.NoSuchChannel => {
                try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{source}, "No such channel");
                return;
            },
            else => return err,
        }) orelse {
            try queueNumeric(conn, .ERR_CHANNELEXIST, &.{req.channel}, "Channel already exists");
            return;
        };
        defer prepared_clone.abort();
        const reversible_arm = self.armReversibleLocalChannelProjectionForClient(
            id,
            conn,
            req.channel,
            false,
            0,
        ) catch {
            try self.failReply(conn, "CREATE", "TEMPORARILY_UNAVAILABLE", "Session channel state is busy; retry CREATE");
            return;
        };
        prepared_clone.commitSeated(
            worldIdFromClient(id),
            world_model.MemberModes.fromModes(&.{.founder}),
        ) catch {
            self.rollbackReversibleLocalChannelProjection(reversible_arm);
            try self.failReply(conn, "CREATE", "TEMPORARILY_UNAVAILABLE", "Channel state is busy; retry CREATE");
            return;
        };
        clonePublicChannelProps(self, source, req.channel);
        try self.joinOneWith(id, conn, req.channel, null, 0, true, reversible_arm.work);
    } else {
        try self.joinOneWith(id, conn, req.channel, null, 0, false, null);
    }
    // Creator only, and only after CREATE's join path returns. A null OID
    // skips the line. Ordinary JOIN never reaches this call.
    emitCreateOidReply(self, conn, req.channel);
    if (req.clone_from != null) {
        // joinOne suppresses the founder-MODE broadcast on a pre-existing
        // (cloned) channel; announce the inherited channel modes explicitly so
        // members see the clone's flags.
        var flags_buf: [16]u8 = undefined;
        const flags = self.world.channelModeString(req.channel, &flags_buf);
        if (flags.len > 1) {
            var line_buf: [default_reply_bytes]u8 = undefined;
            if (formatMessage(&line_buf, self.serverName(), "MODE", &.{ req.channel, flags }, null)) |msg|
                self.broadcastChannel(req.channel, msg, null) catch {}
            else |_| {}
        }
    }
    if (req.initial_modes) |modes| {
        var synth = irc_line.LineView{ .raw = "", .command = "MODE" };
        synth.params[0] = req.channel;
        synth.params[1] = modes.raw;
        synth.param_count = 2;
        self.handleMode(id, conn, &synth) catch {};
    }
}

/// `:{server} CREATE <channel> <oid>` to the creating connection only.
/// OID spelling matches PROP OID (`0` + 8 lowercase hex). Null or unset skips.
fn emitCreateOidReply(self: anytype, conn: *ConnState, channel: []const u8) void {
    const oid = self.world.channelOid(channel) orelse return;
    if (oid == 0) return;
    var oid_buf: [9]u8 = undefined;
    const oid_text = std.fmt.bufPrint(&oid_buf, "0{x:0>8}", .{oid}) catch return;
    var line_buf: [default_reply_bytes]u8 = undefined;
    const msg = formatMessage(&line_buf, self.serverName(), "CREATE", &.{ channel, oid_text }, null) catch return;
    emitReplyLine(conn, msg) catch {};
}

/// Whether `conn` may mutate metadata on `target`: own nick (case-insensitive)
/// or a channel where the client holds operator status. Opers may write anywhere.
fn metadataCanWrite(self: anytype, id: client_model.ClientId, conn: *ConnState, target: []const u8) bool {
    if (conn.session.isOper()) return true;
    // `*` is the IRCv3 metadata-2 alias for the requesting client itself.
    if (std.mem.eql(u8, target, "*")) return true;
    if (world_model.isChannelName(target)) {
        const mm = self.world.memberModes(target, worldIdFromClient(id)) orelse return false;
        return mm.isOperator();
    }
    return std.ascii.eqlIgnoreCase(target, conn.session.displayName());
}

fn metadataCanRead(self: anytype, id: client_model.ClientId, conn: *ConnState, target: []const u8, visibility: metadata_store.Visibility) bool {
    if (visibility == .public) return true;
    if (visibility == .secret) return false;
    if (conn.session.isOper()) return true;
    if (std.mem.eql(u8, target, "*") or std.ascii.eqlIgnoreCase(target, conn.session.displayName())) return true;
    if (world_model.isChannelName(target)) {
        const mm = self.world.memberModes(target, worldIdFromClient(id)) orelse return false;
        return switch (visibility) {
            .members => true,
            .admins => mm.isOperator(),
            .server => false,
            .public, .secret => unreachable,
        };
    }
    return false;
}

fn metadataTargetConn(self: anytype, actor: *ConnState, store_target: []const u8) ?*ConnState {
    if (std.ascii.eqlIgnoreCase(store_target, actor.session.displayName())) return actor;
    const wid = self.world.findNick(store_target) orelse return null;
    return self.connFor(clientIdFromWorld(wid));
}

fn metadataNotifyVisibility(visibility: metadata_store.Visibility) metadata_proto.Visibility {
    return switch (visibility) {
        .public => .public,
        .members => .members,
        .admins => .admins,
        .server => .server,
        .secret => .secret,
    };
}

fn notifyMetadataWatchers(
    self: anytype,
    actor: *ConnState,
    store_target: []const u8,
    key: []const u8,
    value: ?[]const u8,
    visibility: metadata_store.Visibility,
) void {
    if (world_model.isChannelName(store_target)) return;
    const target_conn = metadataTargetConn(self, actor, store_target) orelse return;
    const watcher_count = self.monitor.watcherCount(store_target);
    if (watcher_count == 0) return;

    var ids_buf: [128]monitor.ClientId = undefined;
    var allocated_ids: ?[]monitor.ClientId = null;
    defer if (allocated_ids) |buf| self.allocator.free(buf);
    const ids = if (watcher_count <= ids_buf.len) ids_buf[0..watcher_count] else blk: {
        const buf = self.allocator.alloc(monitor.ClientId, watcher_count) catch return;
        allocated_ids = buf;
        break :blk buf;
    };
    const n = self.monitor.watchersOf(store_target, ids);

    const event = extended_monitor_store.Event{
        .prefix = .{
            .nick = target_conn.session.displayName(),
            .user = target_conn.session.username(),
            .host = hostOf(target_conn),
        },
        .change = .{ .metadata = .{ .key = key, .value = value, .visibility = metadataNotifyVisibility(visibility) } },
    };
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = extended_monitor_store.buildEventLine(&line_buf, event) catch return;
    var out_buf: [default_reply_bytes]u8 = undefined;
    const out = std.fmt.bufPrint(&out_buf, "{s}\r\n", .{line}) catch return;

    for (ids[0..n]) |watcher| {
        const wid = clientIdFromMonitor(watcher);
        const wconn = self.connFor(wid) orelse continue;
        if (!wconn.session.hasCap(.extended_monitor) or !wconn.session.hasCap(.metadata_2)) continue;
        if (!metadataCanRead(self, wid, wconn, store_target, visibility)) continue;
        self.deliver(wid, out) catch continue;
    }
}

const metadata_subs_mod = server_mod.metadata_subs_mod;

/// `:<server> METADATA <target> <key> <visibility> [:<value>]` (value omitted
/// when the key was removed), delivered to `rid` when it is subscribed to `key`
/// and may read it. Returns whether a line was delivered.
fn deliverMetadataLine(
    self: anytype,
    rid: client_model.ClientId,
    rconn: *ConnState,
    target: []const u8,
    key: []const u8,
    value: ?[]const u8,
    visibility: metadata_store.Visibility,
) void {
    if (!rconn.session.hasCap(.metadata_2)) return;
    if (!rconn.metadata_subs.contains(key)) return;
    if (!metadataCanRead(self, rid, rconn, target, visibility)) return;
    var line_buf: [default_reply_bytes]u8 = undefined;
    const msg = formatMessage(&line_buf, self.serverName(), "METADATA", &.{ target, key, visibility.token() }, value) catch return;
    self.deliver(rid, msg) catch {};
}

const MetadataValue = struct { value: []const u8, visibility: metadata_store.Visibility };

/// `target`'s `key`: the local store first, then (for a user homed on another
/// mesh node) the replicated public value.
fn lookupMetadata(self: anytype, target: []const u8, key: []const u8) ?MetadataValue {
    if (self.metadata.get(target, key)) |ev| return .{ .value = ev.value, .visibility = ev.visibility } else |_| {}
    if (world_model.isChannelName(target)) return null;
    const value = self.remoteUserMetadataValue(target, key) orelse return null;
    return .{ .value = value, .visibility = .public };
}

/// Send `rid` every key of `target` it is subscribed to and may read.
fn sendSubscribedMetadataOf(self: anytype, rid: client_model.ClientId, rconn: *ConnState, target: []const u8) void {
    const subs = &rconn.metadata_subs;
    for (0..subs.len()) |i| {
        const key = subs.get(i);
        const mv = lookupMetadata(self, target, key) orelse continue;
        deliverMetadataLine(self, rid, rconn, target, key, mv.value, mv.visibility);
    }
}

/// Remote (other-node) members of `channel`, as the established mesh links
/// report them. Calls `f(ctx, nick)` once per row.
fn forEachRemoteMember(self: anytype, channel: []const u8, ctx: anytype, comptime f: fn (@TypeOf(ctx), []const u8) void) void {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const members = blk: {
                if (slot.value.s2s_secured) |link| {
                    if (link.established()) break :blk link.channelMembers(channel);
                } else if (slot.value.s2s) |link| {
                    if (link.established()) break :blk link.channelMembers(channel);
                }
                continue;
            };
            for (members) |member| {
                if (self.nickIsLiveLocal(member.nick)) continue;
                f(ctx, member.nick);
            }
        }
    }
}

/// A user homed on another node joined `channel`: subscribed local members
/// receive its replicated keys.
pub fn remoteMemberMetadataJoinSync(self: anytype, channel: []const u8, nick: []const u8) void {
    if (self.metadata_subscriber_conns.load(.monotonic) == 0) return;
    var members = self.world.memberIterator(channel) orelse return;
    while (members.next()) |member| {
        const mid = clientIdFromWorld(member.*);
        const mconn = self.connFor(mid) orelse continue;
        if (!mconn.session.hasCap(.metadata_2) or mconn.metadata_subs.len() == 0) continue;
        sendSubscribedMetadataOf(self, mid, mconn, nick);
    }
}

/// A replicated change to a remote user's key: tell local subscribers that
/// share a channel with that user.
pub fn notifyRemoteMetadataChange(self: anytype, nick: []const u8, key: []const u8, value: ?[]const u8) void {
    if (self.metadata_subscriber_conns.load(.monotonic) == 0) return;
    var seen = std.AutoHashMap(u64, void).init(self.allocator);
    defer seen.deinit();
    var it = self.world.channels.iterator();
    while (it.next()) |entry| {
        const channel = entry.key_ptr.*;
        if (!self.remoteNickInChannel(channel, nick)) continue;
        const is_auditorium = self.world.channelHasExtFlag(channel, .auditorium);
        const subject_rank = if (is_auditorium)
            (messaging_cmd.channelRankForNick(self, channel, nick) orelse auditorium.Rank.regular)
        else
            auditorium.Rank.regular;
        var members = self.world.memberIterator(channel) orelse continue;
        while (members.next()) |member| {
            const mid = clientIdFromWorld(member.*);
            const mconn = self.connFor(mid) orelse continue;
            if (is_auditorium and !mconn.session.isOper()) {
                const viewer_rank = auditoriumRank(self.world.memberModes(channel, member.*) orelse world_model.MemberModes.empty());
                if (!auditorium.visibleTo(viewer_rank, subject_rank)) continue;
            }
            const seen_key: u64 = @bitCast(mid);
            if (seen.contains(seen_key)) continue;
            seen.put(seen_key, {}) catch continue;
            deliverMetadataLine(self, mid, mconn, nick, key, value, .public);
        }
    }
}

/// draft/metadata-2 join sync. A subscribed joiner receives the channel's and
/// every member's subscribed keys (so Comic Chat style clients need not have
/// each member privately re-announce itself), and subscribed members receive
/// the joiner's keys.
pub fn metadataJoinSync(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8) void {
    // Nobody on this server subscribes to anything: no member walk at all.
    if (self.metadata_subscriber_conns.load(.monotonic) == 0) return;
    const joiner_syncs = conn.session.hasCap(.metadata_2) and conn.metadata_subs.len() != 0;
    if (joiner_syncs) sendSubscribedMetadataOf(self, id, conn, channel);
    const joiner_nick = conn.session.displayName();
    const is_auditorium = self.world.channelHasExtFlag(channel, .auditorium);
    const joiner_rank = if (is_auditorium)
        auditoriumRank(self.world.memberModes(channel, worldIdFromClient(id)) orelse world_model.MemberModes.empty())
    else
        auditorium.Rank.regular;
    var members = self.world.memberIterator(channel) orelse return;
    while (members.next()) |member| {
        const mid = clientIdFromWorld(member.*);
        if (mid.eql(id)) continue;
        const member_rank = if (is_auditorium)
            auditoriumRank(self.world.memberModes(channel, member.*) orelse world_model.MemberModes.empty())
        else
            auditorium.Rank.regular;
        if (joiner_syncs) {
            const joiner_sees_member = !is_auditorium or conn.session.isOper() or auditorium.visibleTo(joiner_rank, member_rank);
            if (joiner_sees_member) {
                if (self.world.nickOf(member.*)) |nick| sendSubscribedMetadataOf(self, id, conn, nick);
            }
        }
        const mconn = self.connFor(mid) orelse continue;
        if (!mconn.session.hasCap(.metadata_2) or mconn.metadata_subs.len() == 0) continue;
        if (is_auditorium and !mconn.session.isOper() and !auditorium.visibleTo(member_rank, joiner_rank)) continue;
        sendSubscribedMetadataOf(self, mid, mconn, joiner_nick);
    }
    // Members homed on other mesh nodes: their replicated public keys.
    if (joiner_syncs) {
        const Ctx = struct {
            srv: @TypeOf(self),
            id: client_model.ClientId,
            conn: *ConnState,
            channel: []const u8,
            is_auditorium: bool,
            joiner_rank: auditorium.Rank,
        };
        forEachRemoteMember(self, channel, Ctx{
            .srv = self,
            .id = id,
            .conn = conn,
            .channel = channel,
            .is_auditorium = is_auditorium,
            .joiner_rank = joiner_rank,
        }, struct {
            fn f(c: Ctx, nick: []const u8) void {
                if (c.is_auditorium and !c.conn.session.isOper()) {
                    const rrank = messaging_cmd.channelRankForNick(c.srv, c.channel, nick) orelse auditorium.Rank.regular;
                    if (!auditorium.visibleTo(c.joiner_rank, rrank)) return;
                }
                sendSubscribedMetadataOf(c.srv, c.id, c.conn, nick);
            }
        }.f);
    }
}

/// Tell subscribed clients about a change to `store_target`'s `key`: members of
/// the channel for a channel target, or everyone sharing a channel with the
/// user for a user target. The actor already has its RPL_KEYVALUE echo.
fn notifyMetadataSubscribers(
    self: anytype,
    actor_id: client_model.ClientId,
    store_target: []const u8,
    key: []const u8,
    value: ?[]const u8,
    visibility: metadata_store.Visibility,
) void {
    if (self.metadata_subscriber_conns.load(.monotonic) == 0) return;
    if (world_model.isChannelName(store_target)) {
        var members = self.world.memberIterator(store_target) orelse return;
        while (members.next()) |member| {
            const mid = clientIdFromWorld(member.*);
            if (mid.eql(actor_id)) continue;
            const mconn = self.connFor(mid) orelse continue;
            deliverMetadataLine(self, mid, mconn, store_target, key, value, visibility);
        }
        return;
    }
    const subject_wid = self.world.findNick(store_target) orelse return;
    var seen = std.AutoHashMap(u64, void).init(self.allocator);
    defer seen.deinit();
    var it = self.world.channels.iterator();
    while (it.next()) |entry| {
        if (!entry.value_ptr.members.contains(subject_wid)) continue;
        const channel = entry.key_ptr.*;
        const is_auditorium = self.world.channelHasExtFlag(channel, .auditorium);
        const subject_rank = if (is_auditorium)
            auditoriumRank(self.world.memberModes(channel, subject_wid) orelse world_model.MemberModes.empty())
        else
            auditorium.Rank.regular;
        var members = self.world.memberIterator(channel) orelse continue;
        while (members.next()) |member| {
            const mid = clientIdFromWorld(member.*);
            if (mid.eql(actor_id)) continue;
            const mconn = self.connFor(mid) orelse continue;
            if (is_auditorium and !mconn.session.isOper() and !member.*.eql(subject_wid)) {
                const viewer_rank = auditoriumRank(self.world.memberModes(channel, member.*) orelse world_model.MemberModes.empty());
                if (!auditorium.visibleTo(viewer_rank, subject_rank)) continue;
            }
            const seen_key: u64 = @bitCast(mid);
            if (seen.contains(seen_key)) continue;
            seen.put(seen_key, {}) catch continue;
            deliverMetadataLine(self, mid, mconn, store_target, key, value, visibility);
        }
    }
}

/// METADATA * SUB|UNSUB <key>... and METADATA * SUBS (draft/metadata-2).
fn handleMetadataSubs(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView, sub: []const u8) !void {
    if (std.ascii.eqlIgnoreCase(sub, "SUBS")) {
        const subs = &conn.metadata_subs;
        var i: usize = 0;
        while (i < subs.len()) {
            const end = @min(i + 8, subs.len());
            var keys: [8][]const u8 = undefined;
            for (i..end, 0..) |k, j| keys[j] = subs.get(k);
            const n = end - i;
            try queueNumeric(conn, .RPL_METADATASUBS, keys[0 .. n - 1], keys[n - 1]);
            i = end;
        }
        try queueNumeric(conn, .RPL_METADATAEND, &.{}, "end of metadata");
        return;
    }
    const subscribing = std.ascii.eqlIgnoreCase(sub, "SUB");
    const had_subs = conn.metadata_subs.len() != 0;
    defer self.noteMetadataSubscriptionChange(had_subs, conn);
    if (parsed.param_count < 3) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"METADATA"}, "Not enough parameters");
        return;
    }
    var done: [16][]const u8 = undefined;
    var n: usize = 0;
    var i: usize = 2;
    while (i < parsed.param_count) : (i += 1) {
        const key = parsed.paramSlice()[i];
        if (!metadata_subs_mod.validKey(key)) {
            try self.messageFailReply(conn, "METADATA", "KEY_INVALID", key, "invalid key");
            continue;
        }
        if (subscribing) {
            switch (conn.metadata_subs.add(key)) {
                .added, .already => {},
                .full => {
                    try self.messageFailReply(conn, "METADATA", "TOO_MANY_SUBS", key, "too many subscriptions");
                    continue;
                },
                .invalid => unreachable,
            }
        } else {
            _ = conn.metadata_subs.remove(key);
        }
        if (n < done.len) {
            done[n] = key;
            n += 1;
        }
    }
    if (n != 0) try queueNumeric(conn, if (subscribing) .RPL_METADATASUBOK else .RPL_METADATAUNSUBOK, done[0 .. n - 1], done[n - 1]);
}

/// METADATA <target> <GET|LIST|SET|CLEAR> [key [:value]] — IRCv3 metadata-2.
/// Per-target key/value store; RPL_KEYVALUE (761) + RPL_METADATAEND (762).
/// SUB/UNSUB/SUBS manage this connection's key subscriptions.
pub fn handleMetadata(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.hasCap(.metadata_2)) {
        try queueNumeric(conn, .ERR_UNKNOWNCOMMAND, &.{"METADATA"}, "Unknown command");
        return;
    }
    if (parsed.param_count < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"METADATA"}, "Not enough parameters");
        return;
    }
    const target = parsed.paramSlice()[0];
    const sub = parsed.paramSlice()[1];
    // '*' is the IRCv3 metadata-2 alias for the requesting client. Key the
    // store by the resolved nick so each client has its own namespace, while
    // replies still echo the literal `target` the client sent.
    // A user target is keyed by the nick's canonical casing (the casing JOIN
    // sync and change fan-out look up), whatever casing the client typed.
    const store_target = if (std.mem.eql(u8, target, "*") or std.ascii.eqlIgnoreCase(target, conn.session.displayName()))
        conn.session.displayName()
    else if (!world_model.isChannelName(target))
        (if (self.world.findNick(target)) |wid| self.world.nickOf(wid) orelse target else target)
    else
        target;

    if (std.ascii.eqlIgnoreCase(sub, "SUB") or std.ascii.eqlIgnoreCase(sub, "UNSUB") or std.ascii.eqlIgnoreCase(sub, "SUBS")) {
        try handleMetadataSubs(self, conn, parsed, sub);
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "GET")) {
        if (world_model.isChannelName(store_target) and self.channelConcealedOrMissing(id, store_target, conn.session.isOper())) {
            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
            return;
        }
        var i: usize = 2;
        while (i < parsed.param_count) : (i += 1) {
            const key = parsed.paramSlice()[i];
            if (lookupMetadata(self, store_target, key)) |mv| {
                if (!metadataCanRead(self, id, conn, store_target, mv.visibility)) {
                    try queueNumeric(conn, .ERR_KEYNOPERMISSION, &.{ target, key }, "permission denied");
                    continue;
                }
                try queueNumeric(conn, .RPL_KEYVALUE, &.{ target, key, mv.visibility.token() }, mv.value);
            } else {
                try queueNumeric(conn, .ERR_KEYNOTSET, &.{ target, key }, "key not set");
            }
        }
    } else if (std.ascii.eqlIgnoreCase(sub, "LIST")) {
        if (world_model.isChannelName(store_target) and self.channelConcealedOrMissing(id, store_target, conn.session.isOper())) {
            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
            return;
        }
        var views: [64]metadata_store.EntryView = undefined;
        const all = self.metadata.list(store_target, &views) catch views[0..0];
        for (all) |ev| {
            if (!metadataCanRead(self, id, conn, store_target, ev.visibility)) continue;
            try queueNumeric(conn, .RPL_KEYVALUE, &.{ target, ev.key, ev.ircv3VisibilityToken() }, ev.value);
        }
        if (all.len == 0 and !world_model.isChannelName(store_target) and !self.nickIsLiveLocal(store_target)) {
            var remote = self.remote_user_metadata.iterNick(store_target);
            while (remote.next()) |view| {
                try queueNumeric(conn, .RPL_KEYVALUE, &.{ target, view.key, metadata_store.Visibility.public.token() }, view.value);
            }
        }
    } else if (std.ascii.eqlIgnoreCase(sub, "SET")) {
        if (parsed.param_count < 3) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"METADATA"}, "Not enough parameters");
            return;
        }
        // Permission gate: a client may only mutate metadata on its own nick
        // or on a channel where it holds operator status.
        if (!metadataCanWrite(self, id, conn, target)) {
            try queueNumeric(conn, .ERR_KEYNOPERMISSION, &.{ target, parsed.paramSlice()[2] }, "permission denied");
            try queueNumeric(conn, .RPL_METADATAEND, &.{}, "end of metadata");
            return;
        }
        const key = parsed.paramSlice()[2];
        if (parsed.param_count >= 4 and parsed.paramSlice()[3].len != 0) {
            var visibility: metadata_store.Visibility = .public;
            var value_index: usize = 3;
            if (parsed.param_count >= 5) {
                visibility = metadata_store.Visibility.fromToken(parsed.paramSlice()[3]) orelse {
                    try queueNumeric(conn, .ERR_KEYINVALID, &.{ target, key }, "invalid visibility");
                    return;
                };
                value_index = 4;
            }
            const value = parsed.paramSlice()[value_index];
            const was_public = if (self.metadata.get(store_target, key)) |prior| prior.visibility == .public else |_| false;
            const ev = self.metadata.setWithVisibility(store_target, key, value, visibility) catch {
                try queueNumeric(conn, .ERR_KEYINVALID, &.{ target, key }, "invalid key");
                return;
            };
            try queueNumeric(conn, .RPL_KEYVALUE, &.{ target, key, ev.ircv3VisibilityToken() }, value);
            notifyMetadataWatchers(self, conn, store_target, key, value, ev.visibility);
            notifyMetadataSubscribers(self, id, store_target, key, value, ev.visibility);
            self.persistMetadata(conn, store_target, key, value, ev.visibility);
            if (std.mem.eql(u8, store_target, conn.session.displayName()))
                self.publishUserMetadataKey(conn, key, value, ev.visibility, was_public);
        } else {
            const old = self.metadata.get(store_target, key) catch null;
            const visibility = if (old) |ev| ev.visibility else .public;
            self.metadata.delete(store_target, key) catch {};
            try queueNumeric(conn, .RPL_KEYVALUE, &.{ target, key, visibility.token() }, "");
            notifyMetadataWatchers(self, conn, store_target, key, null, visibility);
            if (old != null) notifyMetadataSubscribers(self, id, store_target, key, null, visibility);
            self.persistMetadataDelete(conn, store_target, key);
            if (old != null and std.mem.eql(u8, store_target, conn.session.displayName()))
                self.publishUserMetadataKey(conn, key, null, visibility, visibility == .public);
        }
    } else if (std.ascii.eqlIgnoreCase(sub, "CLEAR")) {
        if (!metadataCanWrite(self, id, conn, target)) {
            try queueNumeric(conn, .ERR_KEYNOPERMISSION, &.{ target, "*" }, "permission denied");
            try queueNumeric(conn, .RPL_METADATAEND, &.{}, "end of metadata");
            return;
        }
        var views: [64]metadata_store.EntryView = undefined;
        const all = self.metadata.list(store_target, &views) catch views[0..0];
        for (all) |ev| {
            var key_buf: [128]u8 = undefined;
            if (ev.key.len > key_buf.len) continue;
            @memcpy(key_buf[0..ev.key.len], ev.key);
            const key = key_buf[0..ev.key.len];
            const visibility = ev.ircv3VisibilityToken();
            self.metadata.delete(store_target, key) catch {};
            try queueNumeric(conn, .RPL_KEYVALUE, &.{ target, key, visibility }, "");
            notifyMetadataWatchers(self, conn, store_target, key, null, ev.visibility);
            notifyMetadataSubscribers(self, id, store_target, key, null, ev.visibility);
            self.persistMetadataDelete(conn, store_target, key);
            if (std.mem.eql(u8, store_target, conn.session.displayName()))
                self.publishUserMetadataKey(conn, key, null, ev.visibility, ev.visibility == .public);
        }
    }
    try queueNumeric(conn, .RPL_METADATAEND, &.{}, "end of metadata");
}
