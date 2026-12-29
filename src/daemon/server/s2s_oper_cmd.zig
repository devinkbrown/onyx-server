// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Operator server, ward/K-line/D-line/X-line, trace, debug, testline, testmask, and squit handlers
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const ConnState = server_mod.ConnState;
const PolicyUndo = server_mod.PolicyUndo;
const RingFdToken = server_mod.RingFdToken;
const TwoPersonAdmit = server_mod.TwoPersonAdmit;
const TwoPersonKind = server_mod.TwoPersonKind;
const TwoPersonPending = server_mod.TwoPersonPending;
const accept_list = server_mod.accept_list;
const activeMeshPeerName = server_mod.LinuxServer.activeMeshPeerName;
const builtin = server_mod.builtin;
const client_model = server_mod.client_model;
const credential_redaction = server_mod.credential_redaction;
const default_reply_bytes = server_mod.default_reply_bytes;
const dispatch = server_mod.dispatch;
const emitReplyLine = server_mod.emitReplyLine;
const event_spine = server_mod.event_spine;
const flight_path_max = server_mod.flight_path_max;
const flight_recorder_max_file_bytes = server_mod.flight_recorder_max_file_bytes;
const irc_line = server_mod.irc_line;
const ircx_saccess = server_mod.ircx_saccess;
const linux = server_mod.linux;
const list = server_mod.list;
const moderation_undo = server_mod.moderation_undo;
const oper_cmd = server_mod.oper_cmd;
const os_runtime = server_mod.os_runtime;
const platform = server_mod.platform;
const queueNumeric = server_mod.queueNumeric;
const svc_operaudit = server_mod.svc_operaudit;
const tracelog = server_mod.tracelog;
const twoPersonAuditAction = server_mod.twoPersonAuditAction;
const twoPersonCopy = server_mod.twoPersonCopy;
const twoPersonIdentity = server_mod.twoPersonIdentity;
const twoPersonStillOpen = server_mod.twoPersonStillOpen;
const ward_preview = server_mod.ward_preview;
const warden = server_mod.warden;
const withChangeId = server_mod.LinuxServer.withChangeId;
const writeAllNative = server_mod.writeAllNative;

pub fn handleShun(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView, adding: bool) !void {
    return oper_cmd.handleShun(self, conn, parsed, adding);
}

/// `GLOBAL [<mask>|#chan] :<text>` — oper broadcast to all users (or a
/// hostmask/channel audience). Delivered as a server NOTICE.
pub fn handleGlobal(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleGlobal(self, id, conn, parsed);
}

pub fn persistWardMirror(self: anytype, conn: *ConnState, ward: warden.Ward) void {
    const svc = self.account_services orelse return;
    var scratch: [512]u8 = undefined;
    svc.persistWard(.{
        .match = ward.match.token(),
        .pattern = ward.pattern,
        .scope = ward.scope.token(),
        .action = ward.action.token(),
        .reason = ward.reason,
        .setter = ward.set_by,
        .created_ms = ward.created_ms,
        .expires_ms = ward.expires_ms,
    }, &scratch) catch {
        noticeTo(self, conn, "WARD: live entry added but persistent mirror failed") catch {};
    };
}

pub fn deleteWardMirror(self: anytype, match: warden.Match, pattern: []const u8) void {
    const svc = self.account_services orelse return;
    var scratch: [512]u8 = undefined;
    svc.deleteWard(match.token(), pattern, &scratch) catch {};
}

/// Persist a live SACCESS ADD to the durable store so the server-access
/// firewall (DENY/GAG/GRANT/NOCHANNEL/NONICK) survives restart and hot
/// rebuild. Mirrors `persistWardMirror`; best-effort, never blocks the live
/// add (the in-memory `self.saccess` already holds the authoritative entry).
pub fn persistSaccessMirror(self: anytype, entry: ircx_saccess.Entry) void {
    const svc = self.account_services orelse return;
    var scratch: [512]u8 = undefined;
    svc.persistSaccess(.{
        .entry_type = entry.entry_type.token(),
        .mask = entry.mask,
        .duration = entry.duration orelse 0,
        .expires_at = entry.expires_at orelse 0,
        .reason = entry.reason orelse "",
    }, &scratch) catch {};
}

pub fn deleteSaccessMirror(self: anytype, entry_type: ircx_saccess.EntryType, mask: []const u8) void {
    const svc = self.account_services orelse return;
    var scratch: [512]u8 = undefined;
    svc.deleteSaccess(entry_type.token(), mask, &scratch) catch {};
}

pub fn clearSaccessMirror(self: anytype, entry_type: ?ircx_saccess.EntryType) void {
    const svc = self.account_services orelse return;
    const tok: ?[]const u8 = if (entry_type) |et| et.token() else null;
    svc.clearSaccess(tok) catch {};
}

pub fn addWardLive(
    self: anytype,
    conn: *ConnState,
    match: warden.Match,
    pattern: []const u8,
    scope: warden.Scope,
    action: warden.Action,
    secs: i64,
    reason: []const u8,
    audit_action: svc_operaudit.Action,
) !void {
    // Validate an address CIDR at CREATE time. A malformed network (e.g.
    // 192.0.2.0/99) would otherwise be stored, list, and look live, yet fail
    // closed at match time so it never fires — a ban that protects nothing.
    // A bare address pattern (no '/') globs and is accepted.
    if (!warden.addressPatternValid(match, pattern)) {
        try noticeTo(self, conn, "WARD: invalid address CIDR (use e.g. 192.0.2.0/24 or 2001:db8::/32)");
        return;
    }
    if (scope == .mesh) {
        switch (try twoPersonAdmit(self, conn, .ward_add, pattern)) {
            .waiting => return,
            .proceed, .confirmed => {},
        }
    }
    var policy_snap: ?PolicyUndo = self.snapshotWard() catch null;
    defer if (policy_snap) |*snap| self.destroyPolicyUndo(snap);
    const undo_before = self.moderationSnapshot(moderation_undo.FactKey.ofWard(match, pattern));
    const now = platform.realtimeMillis();
    const expires_ms: i64 = if (secs > 0) blk: {
        const delta = std.math.mul(i64, secs, 1000) catch {
            try noticeTo(self, conn, "WARD: duration out of range");
            return;
        };
        break :blk std.math.add(i64, now, delta) catch {
            try noticeTo(self, conn, "WARD: duration out of range");
            return;
        };
    } else 0;
    const ward = warden.Ward{
        .match = match,
        .pattern = pattern,
        .scope = scope,
        .action = action,
        .reason = reason,
        .set_by = conn.session.displayName(),
        .created_ms = now,
        .expires_ms = expires_ms,
    };
    self.warden.add(ward) catch {
        try noticeTo(self, conn, "WARD: could not add ward (limit or invalid input)");
        return;
    };
    if (policy_snap) |snap| {
        self.commitPolicy(snap);
        policy_snap = null;
    }
    persistWardMirror(self, conn, ward);
    // A `mesh`-scope ward propagates to every secured peer so already-running
    // nodes enforce it live. A `node`-scope ward stays local.
    if (scope == .mesh) self.broadcastMeshWard(ward, .add);
    // Act on already-connected clients now — a ban must bite during a live
    // raid, not only refuse the abuser's next reconnect.
    self.reapWardMatches();
    const receipt = self.recordModerationAudit(&undo_before, conn.session.displayName(), audit_action, if (reason.len != 0) reason else "WARD ADD");
    const proof_id = receipt.proof_id;
    var b: [default_reply_bytes]u8 = undefined;
    const note = if (proof_id) |pid|
        std.fmt.bufPrint(&b, "WARD ADD {s} {s} {s}/{s} proof={s}", .{ match.token(), pattern, scope.token(), action.token(), pid[0..] }) catch return
    else
        std.fmt.bufPrint(&b, "WARD ADD {s} {s} {s}/{s}", .{ match.token(), pattern, scope.token(), action.token() }) catch return;
    var cb: [default_reply_bytes]u8 = undefined;
    try self.publishOperEvent(.oper_action, .notice, withChangeId(&cb, note, receipt.change_id));
}

pub fn deleteWardLive(self: anytype, conn: *ConnState, match: warden.Match, pattern: []const u8) !void {
    // Capture the entry's scope BEFORE removal so a mesh-scope removal can be
    // propagated to peers (the `remove` itself only returns a bool). Resolve it
    // by a direct registry lookup so the scope read is correct regardless of how
    // many Wards share `match` (a bounded `list` copy could miss the entry).
    const was_mesh = if (self.warden.find(match, pattern)) |w| w.scope == .mesh else false;
    if (was_mesh) {
        switch (try twoPersonAdmit(self, conn, .ward_del, pattern)) {
            .waiting => return,
            .proceed, .confirmed => {},
        }
    }
    var policy_snap: ?PolicyUndo = if (was_mesh or self.warden.find(match, pattern) != null)
        self.snapshotWard() catch null
    else
        null;
    defer if (policy_snap) |*snap| self.destroyPolicyUndo(snap);
    const undo_before = self.moderationSnapshot(moderation_undo.FactKey.ofWard(match, pattern));
    const removed = self.warden.remove(match, pattern);
    if (removed) {
        if (was_mesh) {
            const now = platform.realtimeMillis();
            const expires_ms = std.math.add(i64, now, warden.default_tombstone_ttl_ms) catch std.math.maxInt(i64);
            _ = self.warden.recordTombstone(match, pattern, now, expires_ms) catch {};
            if (policy_snap) |snap| {
                self.commitPolicy(snap);
                policy_snap = null;
            }
            deleteWardMirror(self, match, pattern);
            // Propagate the removal with its tombstone timestamp so peers
            // suppress stale anti-entropy resurrection across the mesh.
            self.broadcastMeshWard(.{
                .match = match,
                .pattern = pattern,
                .scope = .mesh,
                .action = .expel,
                .created_ms = now,
                .expires_ms = expires_ms,
            }, .remove);
        } else {
            if (policy_snap) |snap| {
                self.commitPolicy(snap);
                policy_snap = null;
            }
            deleteWardMirror(self, match, pattern);
        }
    }
    const status = if (removed) "removed" else "not found";
    const receipt = self.recordModerationAudit(&undo_before, conn.session.displayName(), .ward_del, status);
    const proof_id = receipt.proof_id;
    var b: [default_reply_bytes]u8 = undefined;
    const note = if (proof_id) |pid|
        std.fmt.bufPrint(&b, "WARD DEL {s} {s}: {s} proof={s}", .{ match.token(), pattern, status, pid[0..] }) catch return
    else
        std.fmt.bufPrint(&b, "WARD DEL {s} {s}: {s}", .{ match.token(), pattern, status }) catch return;
    var cb: [default_reply_bytes]u8 = undefined;
    try self.publishOperEvent(.oper_action, .notice, withChangeId(&cb, note, receipt.change_id));
}

/// `WARD <ADD|DEL|LIST|TEST> …` — the unified network-ban command for admins
/// and opers, replacing the legacy K/D/G/Z/X/Q-line alphabet with one
/// orthogonal model (backed by the Warden registry: Match × Scope × Action).
/// Oper-only.
///   ADD  <match> <pattern> [scope] [action] [duration_secs] [:reason]
///   DEL  <match> <pattern>
///   LIST [match]
///   TEST <match> <value>
///   PREVIEW <match> <pattern> [scope] [action] [secs] [reason] [-- subject...]
pub fn handleWard(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const p = parsed.paramSlice();
    if (p.len >= 1 and std.ascii.eqlIgnoreCase(p[0], "PREVIEW"))
        return ward_preview.handle(self, conn, p[1..], platform.realtimeMillis());
    return oper_cmd.handleWard(self, conn, parsed);
}

pub const WardAlias = enum { kline, dline, xline };

pub fn handleWardAlias(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView, alias: WardAlias) !void {
    return oper_cmd.handleWardAlias(self, conn, parsed, alias);
}

/// ACCEPT [+nick|-nick|*|...] — caller-id (+g) allow list. Bare/`*` lists
/// (RPL_ACCEPTLIST 281 / RPL_ENDOFACCEPT 282); +/- add/remove. Keyed by nick.
pub fn handleAcceptCmd(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const owner = conn.session.displayName();
    if (parsed.param_count == 0) {
        try sendAcceptList(self, conn, owner);
        return;
    }
    const cmd = accept_list.parse(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCEPT"}, "Invalid ACCEPT");
        return;
    };
    for (cmd.slice()) |op| {
        switch (op.action) {
            .add => self.accepts.add(owner, op.nick) catch {},
            .remove => self.accepts.remove(owner, op.nick) catch {},
            .list => try sendAcceptList(self, conn, owner),
        }
    }
}

pub fn sendAcceptList(self: anytype, conn: *ConnState, owner: []const u8) !void {
    var nicks: [64][]const u8 = undefined;
    const got = self.accepts.list(owner, &nicks) catch nicks[0..0];
    for (got) |n| try queueNumeric(conn, .RPL_ACCEPTLIST, &.{n}, "");
    try queueNumeric(conn, .RPL_ENDOFACCEPT, &.{}, "End of /ACCEPT list");
}

/// USERIP <nick>... — like USERHOST but shows IP (340).
pub fn handleUserip(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleUserip(self, conn, parsed);
}

/// Flag off returns `.proceed` and the caller runs the existing body.
/// Flag on records the first oper and waits. A second distinct oper, for
/// the same kind and target, inside the window, confirms. The same identity
/// cannot confirm itself. A different kind or an expired window replaces
/// the pending approval instead of confirming it.
pub fn twoPersonAdmit(self: anytype, conn: *ConnState, kind: TwoPersonKind, target: []const u8) !TwoPersonAdmit {
    if (!self.config.two_person_rule) return .proceed;
    const identity = twoPersonIdentity(conn);
    const now = self.nowMs();
    if (self.two_person_pending) |pending| {
        const same = pending.kind == kind and std.ascii.eqlIgnoreCase(pending.targetSlice(), target);
        if (same and twoPersonStillOpen(now, pending.at_ms)) {
            if (std.ascii.eqlIgnoreCase(pending.identitySlice(), identity)) {
                try noticeTo(self, conn, "waiting for a second operator");
                return .waiting;
            }
            _ = self.recordOperAudit(identity, twoPersonAuditAction(kind), target, "two-person approval");
            self.two_person_pending = null;
            return .confirmed;
        }
    }
    var next = TwoPersonPending{ .kind = kind, .at_ms = now };
    next.identity_len = twoPersonCopy(&next.identity, identity) orelse {
        try noticeTo(self, conn, "waiting for a second operator");
        return .waiting;
    };
    next.target_len = twoPersonCopy(&next.target, target) orelse {
        try noticeTo(self, conn, "waiting for a second operator");
        return .waiting;
    };
    self.two_person_pending = next;
    _ = self.recordOperAudit(identity, twoPersonAuditAction(kind), target, "two-person approval");
    try noticeTo(self, conn, "waiting for a second operator");
    return .waiting;
}

/// DIE / RESTART — oper-only server lifecycle.
///   * DIE     — shut the server down (clear the run flag; the process exits
///               and stays down — no re-exec, no service-manager restart).
///   * RESTART — re-exec the on-disk binary IN PLACE: a clean restart that
///               re-reads config and rebinds, dropping all client state (unlike
///               the session-preserving USR2 UPGRADE). The listener fd is
///               carried across execve so the port stays bound through the
///               swap. Re-exec is Linux-only; on other platforms (or if the
///               re-exec machinery fails) RESTART falls back to clearing the
///               run flag so a supervising service manager can relaunch.
pub fn handleDie(self: anytype, conn: *ConnState, cmd: []const u8) !void {
    return oper_cmd.handleDie(self, conn, cmd);
}

pub fn handleTrace(self: anytype, conn: *ConnState) !void {
    return oper_cmd.handleTrace(self, conn);
}

/// `SESSIONS [filter]` (oper) — a filtered, sorted connection view rendered as
/// RPL_TRACE* numerics. Richer than TRACE: filter tokens are `oper`/`user`,
/// `tls`/`clear`, a bare nick glob, or `key=value` (account=, ip=, sort=, limit=
/// …). Spans all reactor shards (read-only under the world lock).
pub fn handleSessions(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleSessions(self, conn, parsed);
}

/// `ETRACE` (oper) — extended TRACE: one RPL_ETRACE (709) line per local
/// registered user with class, nick, user, visible+real host, account, and
/// real name; terminated by RPL_TRACEEND (262). Read-only.
pub fn handleEtrace(self: anytype, conn: *ConnState) !void {
    return oper_cmd.handleEtrace(self, conn);
}

/// Map an EVENT category token (code or tag) to a daemon EventCategory.
pub fn eventCategoryFromToken(token: []const u8) ?event_spine.EventCategory {
    inline for (@typeInfo(event_spine.EventCategory).@"enum".field_names) |field_name| {
        const c: event_spine.EventCategory = @field(event_spine.EventCategory, field_name);
        if (std.ascii.eqlIgnoreCase(token, c.code()) or std.ascii.eqlIgnoreCase(token, c.token())) return c;
    }
    // IRCX draft EVENT type aliases (CHANNEL/MEMBER/SERVER/CONNECTION/SOCKET/
    // USER) onto the Event-Spine taxonomy, mirroring ircx_event_cmd.draftAlias
    // so draft clients can scope `EVENT ADD CHANNEL #foo*` / `EVENT ADD USER
    // *!*@host` exactly as the pure parser documents.
    if (std.ascii.eqlIgnoreCase(token, "CHANNEL")) return .announce;
    if (std.ascii.eqlIgnoreCase(token, "MEMBER")) return .oper_action;
    if (std.ascii.eqlIgnoreCase(token, "SERVER")) return .server_link;
    if (std.ascii.eqlIgnoreCase(token, "CONNECTION")) return .connect;
    if (std.ascii.eqlIgnoreCase(token, "SOCKET")) return .disconnect;
    if (std.ascii.eqlIgnoreCase(token, "USER")) return .service;
    return null;
}

/// CONNECT <host> <port> — oper command: open an outbound server-to-server
/// link to a peer. Creates a socket, stands up the outbound-side S2sLink, and
/// submits an async io_uring connect; the handshake opens on connect completion.
pub fn handleConnectCmd(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleConnectCmd(self, conn, parsed);
}

pub fn handleSquit(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleSquit(self, conn, parsed);
}

pub const SquitVictim = struct {
    id: client_model.ClientId,
    token: RingFdToken,
};

pub fn peerRemoteName(conn: *const ConnState) ?[]const u8 {
    if (conn.s2s_secured) |link| return link.remoteName();
    if (conn.s2s) |link| return link.remoteName();
    return null;
}

pub fn findSquitVictim(self: anytype, target: []const u8) ?SquitVictim {
    for (self.reactors) |*reactor| {
        var it = reactor.clients.iterator();
        while (it.next()) |entry| {
            const remote = activeMeshPeerName(entry.value) orelse continue;
            if (std.ascii.eqlIgnoreCase(remote, target)) return .{ .id = entry.id, .token = entry.value.token };
        }
    }
    // An oper may cancel an admitted named handshake, but a retained
    // retiring leg cannot shadow an established survivor or be revived.
    for (self.reactors) |*reactor| {
        var it = reactor.clients.iterator();
        while (it.next()) |entry| {
            if (!entry.value.meshAdmissionOpen() or entry.value.isActiveMeshPeer()) continue;
            const remote = peerRemoteName(entry.value) orelse continue;
            if (std.ascii.eqlIgnoreCase(remote, target)) return .{ .id = entry.id, .token = entry.value.token };
        }
    }
    return null;
}

/// Send a server NOTICE to a single connection.
pub fn noticeTo(self: anytype, conn: *ConnState, text: []const u8) !void {
    // CWE-93 (CRLF injection): `text` is reflected into a NOTICE line by many
    // callers that pass user-influenced content (WEBHOOK URLs, echoed params,
    // service messages). This builder bypasses the `ReplyCtx` control-byte
    // guard, so a raw CR/LF in `text` would smuggle a forged IRC line onto the
    // wire. Fail closed: drop the notice rather than inject. Legitimate
    // notices (all-printable) are byte-identical.
    if (dispatch.hasControlByte(text)) return;
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :{s}\r\n", .{ self.serverName(), conn.session.displayName(), text }) catch return;
    try emitReplyLine(conn, line);
}

/// Shard-safe server NOTICE for a connection that may be owned by another
/// reactor. Session fields are read under World; completed bytes cross the
/// fabric so a foreign SendQ and SINGLE_ISSUER ring remain owner-only.
pub fn deliverNoticeTo(self: anytype, id: client_model.ClientId, conn: *const ConnState, text: []const u8) !void {
    if (dispatch.hasControlByte(text)) return;
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :{s}\r\n", .{ self.serverName(), conn.session.displayName(), text }) catch return;
    try self.enqueueDelivery(id, line);
}

/// Record a structured event into the flight recorder (+ category filter).
/// Never faults the hot path.
pub fn traceLog(self: anytype, comptime level: tracelog.Level, category: tracelog.Category, msg: []const u8) void {
    const now: u64 = @intCast(@max(0, self.nowMs()));
    tracelog.emit(.debug, level, &self.trace_filter, self.trace_recorder.sink(), category, now, 0, msg, &.{}) catch {};
}

pub fn bindFlightPanicTarget(self: anytype) void {
    server_mod.flight_panic_server.store(@intFromPtr(self), .release);
}

pub fn clearFlightPanicTarget(self: anytype) void {
    _ = server_mod.flight_panic_server.cmpxchgStrong(@intFromPtr(self), 0, .release, .monotonic);
}

/// Record `fault`, then replace the operator file with tracelog lines.
/// An empty path does nothing. IO errors are swallowed so a dump cannot fault.
pub fn flushFlightRecorder(self: anytype, category: tracelog.Category, fault: []const u8) void {
    const path = self.config.flight_recorder_path;
    if (path.len == 0) return;
    traceLog(self, .fatal, category, fault);
    if (path.len > flight_path_max) return;

    var path_buf: [flight_path_max + 1]u8 = undefined;
    @memcpy(path_buf[0..path.len], path);
    path_buf[path.len] = 0;
    const fd: linux.fd_t = if (builtin.os.tag == .openbsd or builtin.os.tag == .windows)
        os_runtime.openTruncateZ(path_buf[0..path.len :0], 0o600) catch return
    else blk: {
        // Mirror the persistent daemon-log custody checks: never follow a
        // symlink or truncate a shared, foreign-owned, non-regular, or
        // loosely-moded inode that an operator path may have been pointed at.
        const opened = while (true) {
            const result = linux.open(path_buf[0..path.len :0], .{
                .ACCMODE = .WRONLY,
                .CREAT = true,
                .NOFOLLOW = true,
                .NONBLOCK = true,
                .CLOEXEC = true,
            }, 0o600);
            switch (linux.errno(result)) {
                .SUCCESS => break result,
                .INTR => continue,
                else => return,
            }
        };
        const candidate: linux.fd_t = @intCast(opened);
        var stat: linux.Statx = std.mem.zeroes(linux.Statx);
        while (true) {
            switch (linux.errno(linux.statx(candidate, "", linux.AT.EMPTY_PATH, .{
                .TYPE = true,
                .MODE = true,
                .UID = true,
                .NLINK = true,
            }, &stat))) {
                .SUCCESS => break,
                .INTR => continue,
                else => {
                    os_runtime.close(candidate);
                    return;
                },
            }
        }
        if (!stat.mask.TYPE or !stat.mask.MODE or !stat.mask.UID or !stat.mask.NLINK or
            (stat.mode & linux.S.IFMT) != linux.S.IFREG or
            stat.uid != linux.geteuid() or stat.nlink != 1 or
            (stat.mode & 0o7777) != 0o600)
        {
            os_runtime.close(candidate);
            return;
        }
        while (true) {
            switch (linux.errno(linux.ftruncate(candidate, 0))) {
                .SUCCESS => break,
                .INTR => continue,
                else => {
                    os_runtime.close(candidate);
                    return;
                },
            }
        }
        break :blk candidate;
    };
    defer os_runtime.close(fd);

    // Same oldest-to-newest window as FlightRecorder.dump, one event at a
    // time, so the fault path does not stage the whole ring on the stack.
    const capacity = self.trace_recorder.events.len;
    const head = self.trace_recorder.head.load(.acquire);
    var tail = self.trace_recorder.tail.load(.acquire);
    if (head -% tail > capacity) tail = head - capacity;
    var written: usize = 0;
    var index = tail;
    while (index != head) : (index +%= 1) {
        const ev = self.trace_recorder.events[index % capacity];
        var fields: [tracelog.max_fields]tracelog.Field = undefined;
        var n: usize = 0;
        while (n < fields.len) : (n += 1) {
            fields[n] = ev.field(n) orelse break;
        }
        var line: [640]u8 = undefined;
        const rendered = tracelog.render(.{
            .level = ev.level,
            .category = ev.category,
            .ts_mono_ns = ev.ts_mono_ns,
            .hlc = ev.hlc,
            .msg = ev.message(),
            .fields = fields[0..n],
        }, &line) catch continue;
        // T08: the fault file leaves the process; scrub bearer credentials
        // (allocation-free, panic-path safe) before it reaches disk.
        var safe_line: [line.len + 128]u8 = undefined;
        const safe = credential_redaction.redactInto(rendered, &safe_line);
        if (written + safe.len + 1 > flight_recorder_max_file_bytes) break;
        if (!writeAllNative(fd, safe)) return;
        if (!writeAllNative(fd, "\n")) return;
        written += safe.len + 1;
    }
}

/// DEBUG — oper command: dump the flight recorder (last N structured events)
/// to the operator as notices. The "heavy debugging" entry point.
pub fn handleDebug(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleDebug(self, conn, parsed);
}

/// TESTLINE <mask> — oper tool: report the first K/D-line whose mask matches
/// `mask` (RPL_TESTLINE 725) or RPL_NOTESTLINE 726 if none.
pub fn handleTestline(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleTestline(self, conn, parsed);
}

/// TESTMASK <mask> — oper tool: count connected clients whose nick!user@host
/// matches `mask` (RPL_TESTMASK 727).
pub fn handleTestmask(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return oper_cmd.handleTestmask(self, conn, parsed);
}

/// Bounded cross-shard outbound S2S connect handoff + off-lock DNS worker.
/// Reactor 0 owns every S2S link slot; shards 1..N enqueue resolved literal
/// addresses here and wake shard 0, while non-literal hostnames resolve off
/// `world.lockWrite()` on a lazily spawned worker thread joined in `deinit`.
pub const PendingConnectQueue = struct {
    pub const ready_capacity = 32;
    pub const job_capacity = 16;
    pub const dial_cache_capacity = 16;
    pub const max_host_len = 253;

    const HostJob = struct {
        host: [max_host_len]u8 = @splat(0),
        host_len: u16 = 0,
        port: u16 = 0,
        is_dial_plan: bool = false,

        fn hostSlice(self: *const HostJob) []const u8 {
            return self.host[0..self.host_len];
        }
    };

    const ResolvedDial = struct {
        host: [max_host_len]u8 = @splat(0),
        host_len: u16 = 0,
        port: u16 = 0,
        plan: server_mod.DialPlan = undefined,
        occupied: bool = false,

        fn matches(self: *const ResolvedDial, host: []const u8, port: u16) bool {
            return self.occupied and self.port == port and std.ascii.eqlIgnoreCase(self.host[0..self.host_len], host);
        }
    };

    mu: std.atomic.Mutex = .unlocked,
    stop_flag: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    ready: [ready_capacity]server_mod.posix.sockaddr.in6 = undefined,
    ready_head: usize = 0,
    ready_count: usize = 0,
    jobs: [job_capacity]HostJob = @splat(.{}),
    job_head: usize = 0,
    job_count: usize = 0,
    resolved_dials: [dial_cache_capacity]ResolvedDial = @splat(.{}),

    pub fn deinit(self: *PendingConnectQueue) void {
        self.stop_flag.store(true, .release);
        const maybe_thread = blk: {
            server_mod.lockSpin(&self.mu);
            defer self.mu.unlock();
            const t = self.thread;
            self.thread = null;
            break :blk t;
        };
        if (maybe_thread) |t| t.join();
    }

    pub fn enqueueAddr(self: *PendingConnectQueue, addr: server_mod.posix.sockaddr.in6) bool {
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        if (self.ready_count >= ready_capacity) return false;
        const tail = (self.ready_head + self.ready_count) % ready_capacity;
        self.ready[tail] = addr;
        self.ready_count += 1;
        return true;
    }

    pub fn popAddr(self: *PendingConnectQueue) ?server_mod.posix.sockaddr.in6 {
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        if (self.ready_count == 0) return null;
        const addr = self.ready[self.ready_head];
        self.ready_head = (self.ready_head + 1) % ready_capacity;
        self.ready_count -= 1;
        return addr;
    }

    pub fn enqueueConnectHost(self: *PendingConnectQueue, server: *server_mod.LinuxServer, host: []const u8, port: u16) bool {
        return self.enqueueHostJob(server, host, port, false);
    }

    pub fn requestDialPlan(self: *PendingConnectQueue, server: *server_mod.LinuxServer, host: []const u8, port: u16) void {
        if (!isValidConnectHostname(host)) return;
        _ = self.enqueueHostJob(server, host, port, true);
    }

    pub fn takeResolvedDialPlan(self: *PendingConnectQueue, host: []const u8, port: u16) ?server_mod.DialPlan {
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        for (&self.resolved_dials) |*slot| {
            if (!slot.matches(host, port)) continue;
            const plan = slot.plan;
            slot.occupied = false;
            return plan;
        }
        return null;
    }

    pub fn hasAnyResolvedDials(self: *PendingConnectQueue) bool {
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        for (self.resolved_dials) |slot| {
            if (slot.occupied) return true;
        }
        return false;
    }

    fn enqueueHostJob(self: *PendingConnectQueue, server: *server_mod.LinuxServer, host: []const u8, port: u16, is_dial_plan: bool) bool {
        if (host.len == 0 or host.len > max_host_len) return false;
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        if (self.stop_flag.load(.acquire)) return false;
        if (is_dial_plan) {
            var i: usize = 0;
            while (i < self.job_count) : (i += 1) {
                const idx = (self.job_head + i) % job_capacity;
                if (self.jobs[idx].is_dial_plan and self.jobs[idx].port == port and
                    std.ascii.eqlIgnoreCase(self.jobs[idx].hostSlice(), host))
                    return true;
            }
        }
        if (self.job_count >= job_capacity) return false;
        if (self.thread == null) {
            self.thread = std.Thread.spawn(.{}, resolverWorker, .{ self, server }) catch return false;
        }
        const tail = (self.job_head + self.job_count) % job_capacity;
        var job = HostJob{ .host_len = @intCast(host.len), .port = port, .is_dial_plan = is_dial_plan };
        @memcpy(job.host[0..host.len], host);
        self.jobs[tail] = job;
        self.job_count += 1;
        return true;
    }

    fn takeJob(self: *PendingConnectQueue) ?HostJob {
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        if (self.job_count == 0) return null;
        const job = self.jobs[self.job_head];
        self.job_head = (self.job_head + 1) % job_capacity;
        self.job_count -= 1;
        return job;
    }

    fn storeResolvedDial(self: *PendingConnectQueue, host: []const u8, port: u16, plan: server_mod.DialPlan) void {
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        for (&self.resolved_dials) |*slot| {
            if (slot.matches(host, port)) {
                slot.plan = plan;
                return;
            }
        }
        for (&self.resolved_dials) |*slot| {
            if (!slot.occupied) {
                slot.occupied = true;
                slot.host_len = @intCast(host.len);
                slot.port = port;
                @memcpy(slot.host[0..host.len], host);
                slot.plan = plan;
                return;
            }
        }
        self.resolved_dials[0].occupied = true;
        self.resolved_dials[0].host_len = @intCast(host.len);
        self.resolved_dials[0].port = port;
        @memcpy(self.resolved_dials[0].host[0..host.len], host);
        self.resolved_dials[0].plan = plan;
    }

    fn resolverWorker(self: *PendingConnectQueue, server: *server_mod.LinuxServer) void {
        while (!self.stop_flag.load(.acquire)) {
            const job = self.takeJob() orelse {
                os_runtime.sleepMillis(10);
                continue;
            };
            if (self.stop_flag.load(.acquire)) break;
            if (job.is_dial_plan) {
                const plan = server_mod.dialPlanForHost(job.hostSlice(), job.port, 2_000) catch continue;
                self.storeResolvedDial(job.hostSlice(), job.port, plan);
                server.wakeShard(0);
            } else {
                const addr = server_mod.sockaddrForHost(job.hostSlice(), job.port, 2_000) catch continue;
                if (self.enqueueAddr(addr)) server.wakeShard(0);
            }
        }
    }
};

fn isValidConnectHostname(host: []const u8) bool {
    if (host.len == 0 or host.len > PendingConnectQueue.max_host_len) return false;
    if (std.mem.indexOfScalar(u8, host, '%') != null) return false;
    for (host) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '.' or c == '-' or c == '_') continue;
        return false;
    }
    return true;
}

pub fn initiateConnect(self: *server_mod.LinuxServer, host: []const u8, port: u16) !RingFdToken {
    if (self.reactors[0].clients.len() >= self.config.max_clients) return error.SocketUnavailable;
    if (self.config.require_secured and !self.s2sSecured()) {
        self.traceLog(.info, .s2s, "skipped plaintext S2S dial ([mesh].require_secured)");
        return error.SecuredS2sRequired;
    }
    if (server_mod.sockaddrIn6(host, port)) |addr| {
        if (self.rx() == &self.reactors[0]) return self.initiateS2sConnectToAddr(addr);
        if (!self.pending_s2s_connects.enqueueAddr(addr)) return error.SocketUnavailable;
        self.wakeShard(0);
        return .{ .slot = 0, .gen = 0 };
    } else |err| {
        if (std.mem.indexOfScalar(u8, host, '%') != null) return err;
    }
    if (!isValidConnectHostname(host)) return error.InvalidAddress;
    if (!self.pending_s2s_connects.enqueueConnectHost(self, host, port)) return error.SocketUnavailable;
    return .{ .slot = 0, .gen = 0 };
}

pub fn drainPendingConnects(self: *server_mod.LinuxServer) void {
    if (self.rx() != &self.reactors[0]) return;
    while (self.pending_s2s_connects.popAddr()) |addr| {
        _ = self.initiateS2sConnectToAddr(addr) catch |err| switch (err) {
            error.SubmissionQueueFull => {
                _ = self.pending_s2s_connects.enqueueAddr(addr);
                return;
            },
            else => {},
        };
    }
    // Kick mesh auto-connect immediately when async hostname DNS finishes
    // instead of waiting for the next 10s redial tick.
    if (self.pending_s2s_connects.hasAnyResolvedDials()) {
        var attempts: usize = 0;
        while (attempts < self.mesh_dials.len and self.pending_s2s_connects.hasAnyResolvedDials()) : (attempts += 1) {
            if (self.sweepMeshAutoConnect(false, 1)) break;
        }
    }
}

test "PendingConnectQueue bounds ready slots and validates connect hostnames" {
    var q = PendingConnectQueue{};
    defer q.deinit();
    const addr = try server_mod.sockaddrIn6("127.0.0.1", 7000);
    for (0..PendingConnectQueue.ready_capacity) |_| {
        try std.testing.expect(q.enqueueAddr(addr));
    }
    try std.testing.expect(!q.enqueueAddr(addr));
    var popped: usize = 0;
    while (q.popAddr() != null) popped += 1;
    try std.testing.expectEqual(@as(usize, PendingConnectQueue.ready_capacity), popped);
    try std.testing.expect(!q.hasAnyResolvedDials());
    q.storeResolvedDial("peer-1.mesh.example", 7000, .{ .primary = addr, .alt = null });
    try std.testing.expect(q.hasAnyResolvedDials());
    const resolved = q.takeResolvedDialPlan("PEER-1.MESH.EXAMPLE", 7000);
    try std.testing.expect(resolved != null);
    try std.testing.expect(!q.hasAnyResolvedDials());
    try std.testing.expect(isValidConnectHostname("peer-1.mesh.example"));
    try std.testing.expect(!isValidConnectHostname(""));
    try std.testing.expect(!isValidConnectHostname("bad host"));
    try std.testing.expect(!isValidConnectHostname("fe80::1%eth0"));
    try std.testing.expect(!isValidConnectHostname("bad\r\nhost"));
}
