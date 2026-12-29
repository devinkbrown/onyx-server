// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Account lifecycle, authentication, recovery, and client cert handlers (REGISTER..CERTDEL)
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const appendToConn = server_mod.appendToConn;
const channelNotice = server_mod.LinuxServer.channelNotice;
const clientIdFromMonitor = server_mod.clientIdFromMonitor;
const clientPrefix = server_mod.clientPrefix;
const emitReplyLine = server_mod.emitReplyLine;
const loginSession = server_mod.LinuxServer.loginSession;
const queueNumeric = server_mod.queueNumeric;
const registerFailCode = server_mod.LinuxServer.registerFailCode;
const slotClientId = server_mod.LinuxServer.slotClientId;
const totpUnixSeconds = server_mod.LinuxServer.totpUnixSeconds;
const totpUnixSecondsChecked = server_mod.LinuxServer.totpUnixSecondsChecked;

const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const ConnState = server_mod.ConnState;
const activity = server_mod.activity;
const appendSaslInfoMech = server_mod.appendSaslInfoMech;
const client_model = server_mod.client_model;
const default_host = server_mod.default_host;
const default_reply_bytes = server_mod.default_reply_bytes;
const dispatch = server_mod.dispatch;
const idFromToken = server_mod.idFromToken;
const irc_line = server_mod.irc_line;
const ircx_auth = server_mod.ircx_auth;
const list = server_mod.list;
const lockSpin = server_mod.lockSpin;
const mail_sender = server_mod.mail_sender;
const migration_relay = server_mod.migration_relay;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const platform = server_mod.platform;
const sasl = server_mod.sasl;
const services_mod = server_mod.services_mod;
const session_credential_churn = server_mod.session_credential_churn;
const sessions_mod = server_mod.sessions_mod;
const srvLog = server_mod.srvLog;
const svc_successor = server_mod.svc_successor;
const who = server_mod.who;
const worldIdFromClient = server_mod.worldIdFromClient;

pub fn handleRegister(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.authenticationAvailable())
        return self.failReply(conn, "REGISTER", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    const svc = self.account_services orelse return self.failReply(conn, "REGISTER", "TEMPORARILY_UNAVAILABLE", "Account registration is unavailable");
    if (!conn.is_tls)
        return self.failReply(conn, "REGISTER", "INSECURE_TRANSPORT", "Account registration requires TLS");
    if (parsed.param_count < 3) {
        try self.failReply(conn, "REGISTER", "NEED_MORE_PARAMS", "Usage: REGISTER <account> <email|*> <password>");
        return;
    }
    const requested_account = parsed.paramSlice()[0];
    const account = if (std.mem.eql(u8, requested_account, "*")) conn.session.displayName() else requested_account;
    const email = parsed.paramSlice()[1];
    const has_email = email.len != 0 and !std.mem.eql(u8, email, "*");
    const password = parsed.paramSlice()[2];
    var scratch: [1024]u8 = undefined;
    _ = svc.registerAccountWithEmail(account, password, if (has_email) email else null, false, &scratch) catch |err| {
        try self.failReply(conn, "REGISTER", registerFailCode(err), "Registration failed");
        return;
    };
    if (!self.authenticationAvailable()) {
        return self.failReply(conn, "REGISTER", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    }
    // Failed registration never needs to consume or recreate the guest
    // incarnation. Retire it only after account storage accepted the new
    // account and before this connection binds to that authenticated name.
    if (!self.retireOrdinaryGuestForAccountBind(conn))
        return self.failReply(conn, "REGISTER", "TEMPORARILY_UNAVAILABLE", "Could not retire the previous guest route");
    const id = idFromToken(conn.token);
    bindPasswordAccount(self, id, conn, account, "account registration replaced operator authority");
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} REGISTER SUCCESS {s} :Account registered\r\n", .{ self.serverName(), account }) catch return;
    try appendToConn(conn, line);
    // Email verification. With a configured mail transport, issue a token and
    // deliver it OUT-OF-BAND to the address (proving ownership); the user
    // confirms with VERIFY. Without a transport, the address is recorded but
    // stays UNVERIFIED and we say so plainly — we never show an in-band code
    // (the user verifying themselves on the same connection proves nothing).
    if (has_email) {
        if (self.config.mail_sender) |ms| {
            if (self.config.crypto_io) |io| {
                var tok_bytes: [16]u8 = undefined;
                defer std.crypto.secureZero(u8, &tok_bytes);
                io.random(&tok_bytes);
                const now_u: u64 = @intCast(@max(0, self.nowMs()));
                if (svc.beginEmailVerification(&self.account_verifies, account, email, &tok_bytes, now_u, &scratch)) |token| {
                    var body_buf: [512]u8 = undefined;
                    defer std.crypto.secureZero(u8, &body_buf);
                    const body = std.fmt.bufPrint(&body_buf, "Hello {s},\r\n\r\nYour verification code for {s} is: {s}\r\n\r\nConfirm it on IRC with:  VERIFY {s}\r\n\r\nIf you did not request this, ignore this message.\r\n", .{ account, self.serverName(), token, token }) catch "";
                    if (body.len != 0) ms.enqueue(email, "Verify your account", body);
                    try channelNotice(conn, "A verification code was emailed to {s}; confirm it with: VERIFY <code>", .{email});
                } else |_| {
                    try channelNotice(conn, "Email {s} recorded (unverified — a verification code could not be issued)", .{email});
                }
            }
        } else {
            try channelNotice(conn, "Email {s} recorded (unverified — this server cannot verify email ownership yet)", .{email});
        }
    }
    return finishPasswordAccountLogin(self, id, conn);
}

/// Source-IP key for the login throttle, or null when the connection has no
/// real host or is the loopback/local default (local/trusted sources are
/// never throttled — same exemption as the connection-rate throttle).
pub fn loginThrottleIp(conn: *const ConnState) ?[]const u8 {
    const ip = conn.session.realHost();
    if (ip.len == 0 or std.mem.eql(u8, ip, default_host)) return null;
    return ip;
}

/// Retry-after (ms) if password auth for `account` on `conn` is currently
/// locked out by the brute-force throttle (account OR source-IP namespace),
/// else null. Pure read — never records.
pub fn loginLockedFor(self: anytype, conn: *const ConnState, account: []const u8) ?i64 {
    const now = self.nowMs();
    if (account.len > 0) {
        if (self.login_throttle.isLocked(.account, account, now)) |ms| return ms;
    }
    if (loginThrottleIp(conn)) |ip| {
        if (self.login_throttle.isLocked(.ip, ip, now)) |ms| return ms;
    }
    return null;
}

/// Record one failed password attempt against `account` + the source IP.
pub fn loginRecordFailure(self: anytype, conn: *const ConnState, account: []const u8) void {
    const now = self.nowMs();
    if (account.len > 0) _ = self.login_throttle.recordFailure(.account, account, now);
    if (loginThrottleIp(conn)) |ip| _ = self.login_throttle.recordFailure(.ip, ip, now);
    // SECURITY event: surface auth failures so opers see brute-force activity
    // (and it lands in EVENT REPLAY). Real host — a security/oper-trust feed.
    var mbuf: [256]u8 = undefined;
    const msg = if (account.len > 0)
        std.fmt.bufPrint(&mbuf, "auth failure for account {s} from {s}", .{ account, conn.session.realHost() }) catch return
    else
        std.fmt.bufPrint(&mbuf, "auth failure from {s}", .{conn.session.realHost()}) catch return;
    self.publishOperEvent(.security, .warn, msg) catch {};
}

/// Clear throttle state for `account` after a success. Do NOT clear the
/// source-IP bucket so authenticating to an attacker-owned account cannot reset
/// IP-level password-spraying limits.
pub fn loginRecordSuccess(self: anytype, conn: *const ConnState, account: []const u8) void {
    _ = conn;
    if (account.len > 0) self.login_throttle.recordSuccess(.account, account);
}

/// Reject `cmd` (IDENTIFY/DROP) with ERR_PASSWDMISMATCH carrying the lockout
/// retry-after. Shared by the password-auth brute-force guard.
pub fn rejectLoginLocked(self: anytype, conn: *ConnState, retry_ms: i64) !void {
    _ = self;
    var rb: [192]u8 = undefined;
    const secs = @divFloor(retry_ms + 999, 1000); // ceil to whole seconds
    const msg = std.fmt.bufPrint(&rb, "Too many failed login attempts - retry in {d}s", .{secs}) catch "Too many failed login attempts";
    try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, msg);
}

/// One successful sign-in. Password checks (recovery-code generate/clear,
/// SASL PLAIN verify) stay on `identifyAccount` and write nothing.
/// `at_ms == 0` is stamped by the services clock. A new certificate prefix
/// or passkey tells the account's other live sessions. Notice failure
/// does not fail the login, and the full certificate is never stored.
pub fn recordAccountLogin(
    self: anytype,
    conn: *ConnState,
    account: []const u8,
    mechanism: services_mod.LoginMechanism,
    prefix_src: []const u8,
) void {
    const tls_on = conn.is_tls or conn.session.tls_cipher != null or conn.session.tls_exporter != null or conn.session.tls_certfp != null;
    auditLogin(self, &conn.session, account, loginEntry(tls_on, mechanism, prefix_src));
}

pub fn recordSaslLogin(
    ptr: *anyopaque,
    session: *dispatch.ClientSession,
    account: []const u8,
    mechanism: sasl.Mechanism,
    tls_on: bool,
    fingerprint: []const u8,
) void {
    const mapped: services_mod.LoginMechanism = switch (mechanism) {
        .plain => .password,
        .scram_sha_256, .scram_sha_256_plus, .scram_sha_512, .scram_sha_512_plus => .scram,
        .external => .external,
        .oauthbearer => .oauth,
        .session_token => .token,
        .anonymous => return,
    };
    const self: *server_mod.LinuxServer = @ptrCast(@alignCast(ptr));
    auditLogin(self, session, account, loginEntry(tls_on, mapped, fingerprint));
}

pub fn loginMechanismFromIrcx(package: ircx_auth.Package) ?services_mod.LoginMechanism {
    return switch (package) {
        .plain, .gatekeeper, .gatekeeper_passport => .password,
        .scram_sha_256, .scram_sha_256_plus, .scram_sha_512, .scram_sha_512_plus => .scram,
        .external => .external,
        .oauthbearer => .oauth,
        .session_token => .token,
        .anon, .anonymous => null,
    };
}

pub fn loginEntry(tls_on: bool, mechanism: services_mod.LoginMechanism, prefix_src: []const u8) services_mod.LoginAuditEntry {
    var entry = services_mod.LoginAuditEntry{
        .mechanism = mechanism,
        .tls = if (tls_on) .tls else .clear,
    };
    const n = @min(prefix_src.len, entry.certfp_prefix.len);
    if (n > 0) {
        @memcpy(entry.certfp_prefix[0..n], prefix_src[0..n]);
        entry.certfp_len = @intCast(n);
    }
    return entry;
}

pub fn auditLogin(
    self: anytype,
    except_session: *const dispatch.ClientSession,
    account: []const u8,
    entry: services_mod.LoginAuditEntry,
) void {
    const svc = self.account_services orelse return;
    var prior_buf: [services_mod.login_audit_cap]services_mod.LoginAuditEntry = undefined;
    const prior = svc.copyLoginAudit(account, &prior_buf) catch null;
    const fresh = if (prior) |rows| loginPrefixIsNew(rows, entry) else false;
    svc.appendLoginAudit(account, entry) catch {};
    if (fresh) notifyNewSignIn(self, account, entry.mechanism, except_session);
}

/// A passkey is new when no earlier passkey row carries this prefix.
/// Any other sign-in is new when no row carries this certificate prefix.
/// An empty prefix is not a device identity, so it never notifies.
pub fn loginPrefixIsNew(rows: []const services_mod.LoginAuditEntry, entry: services_mod.LoginAuditEntry) bool {
    if (entry.certfp_len == 0) return false;
    const n: usize = entry.certfp_len;
    const prefix = entry.certfp_prefix[0..n];
    if (entry.mechanism == .passkey) {
        for (rows) |row| {
            if (row.mechanism != .passkey or row.certfp_len != entry.certfp_len) continue;
            if (std.mem.eql(u8, row.certfp_prefix[0..n], prefix)) return false;
        }
        return true;
    }
    for (rows) |row| {
        if (row.certfp_len != entry.certfp_len) continue;
        if (std.mem.eql(u8, row.certfp_prefix[0..n], prefix)) return false;
    }
    return true;
}

pub fn notifyNewSignIn(
    self: anytype,
    account: []const u8,
    mechanism: services_mod.LoginMechanism,
    except_session: *const dispatch.ClientSession,
) void {
    const label = mechanism.label();
    var body: [96]u8 = undefined;
    const text = std.fmt.bufPrint(&body, "New sign-in on your account ({s}).", .{label}) catch return;
    for (self.reactors) |*reactor| {
        var slot_index: usize = 0;
        while (slot_index < reactor.clients.slots.items.len) : (slot_index += 1) {
            const slot = &reactor.clients.slots.items[slot_index];
            if (!slot.occupied) continue;
            if (&slot.value.session == except_session) continue;
            const live = slot.value.session.account() orelse continue;
            if (!std.ascii.eqlIgnoreCase(live, account)) continue;
            const nick_src = slot.value.session.displayName();
            if (nick_src.len == 0 or std.mem.indexOfAny(u8, nick_src, "\r\n\x00") != null) continue;
            const id = slotClientId(reactor, slot_index, slot.gen);
            self.deliverNoticeTo(id, &slot.value, text) catch {};
        }
    }
}

pub fn loginPrefixText(entry: services_mod.LoginAuditEntry, out: *[8]u8) []const u8 {
    if (entry.certfp_len == 0) return "-";
    const n: usize = @min(@as(usize, entry.certfp_len), out.len);
    for (0..n) |i| {
        const b = entry.certfp_prefix[i];
        out[i] = if (b >= 0x20 and b < 0x7f) b else '-';
    }
    return out[0..n];
}

/// `IDENTIFY <account> <password>` authenticates to an existing account.
/// `IDENTIFY *ATTACH <account> <password> [<2fa-code>]` also adopts its live
/// canonical nickname and logical session when available.
pub fn handleIdentify(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.authenticationAvailable())
        return self.failReply(conn, "IDENTIFY", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    const svc = self.account_services orelse return self.failReply(conn, "IDENTIFY", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (parsed.param_count < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"IDENTIFY"}, "Usage: IDENTIFY <account> <password> [<2fa-code>]");
        return;
    }
    const args = parsed.paramSlice();
    const attach = std.ascii.eqlIgnoreCase(args[0], "*ATTACH");
    if (attach) {
        if (args.len < 3 or args.len > 4)
            return self.failReply(conn, "IDENTIFY", "INVALID_PARAMS", "Usage: IDENTIFY *ATTACH <account> <password> [<2fa-code>]");
        if (!conn.is_tls)
            return self.failReply(conn, "IDENTIFY", "TLS_REQUIRED", "Account attachment requires TLS");
        if (!conn.session.registered() or conn.session.account() != null or conn.s2s != null or conn.s2s_secured != null)
            return self.failReply(conn, "IDENTIFY", "ATTACH_REQUIRES_GUEST", "Account attachment requires an unauthenticated connection");
    }
    const account_index: usize = if (attach) 1 else 0;
    const account = args[account_index];
    // Brute-force guard: refuse before attempting auth when locked out.
    if (loginLockedFor(self, conn, account)) |retry_ms| return rejectLoginLocked(self, conn, retry_ms);
    var verifier_proof: services_mod.PasswordVerifierProof = .{};
    const password = args[account_index + 1];
    const verified = (if (attach)
        svc.identifyAccountForAttachment(account, password, &verifier_proof)
    else
        svc.identifyAccount(account, password)) catch {
        loginRecordFailure(self, conn, account);
        try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
        return;
    };
    // TOTP second factor: a 2FA-active account must also supply a valid code
    // as the 3rd parameter. A correct password with a missing/incorrect code
    // is a FAILED login (an attacker may hold the password) — it counts
    // against the brute-force throttle and never logs in.
    const totp_required = self.totpRequired(account);
    if (totp_required) {
        const now_s = totpUnixSecondsChecked() orelse
            return self.failReply(conn, "IDENTIFY", "TEMPORARILY_UNAVAILABLE", "System clock unavailable");
        _ = self.totpActiveForAccount(account); // load the secret into the live store
        const code_index = account_index + 2;
        const code = if (args.len > code_index) args[code_index] else "";
        const ok = code.len != 0 and (self.totp.verify(account, code, now_s) catch .bad_code) == .ok;
        if (!ok) {
            loginRecordFailure(self, conn, account);
            try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
            return;
        }
    }
    if (!self.authenticationAvailable())
        return self.failReply(conn, "IDENTIFY", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    if (attach) {
        const canonical = verified.identified.name.asSlice();
        return attachPasswordIdentity(self, conn, canonical, totp_required, verifier_proof);
    }
    const canonical = verified.identified.name.asSlice();
    if (conn.is_tls and conn.session.registered() and conn.session.account() == null and
        conn.s2s == null and conn.s2s_secured == null and
        server_mod.LinuxServer.isGuestPlaceholderNick(conn.session.displayName(), canonical))
    {
        if (try tryAttachLiveCanonicalForPlainIdentify(self, conn, canonical)) return;
    }
    return finishPasswordIdentify(self, conn, account, true);
}

const PasswordAttachSource = struct {
    token: sessions_mod.Token,
    snapshot: []const u8,
    kind: sessions_mod.TokenBindKind,
};

fn attachUnavailable(self: anytype, conn: *ConnState) !void {
    return self.failReply(conn, "IDENTIFY", "ATTACH_UNAVAILABLE", "The account's canonical session could not be attached; retry sign-in");
}

fn hasCanonicalDetachedAttachment(self: anytype, account: []const u8, rows: []const sessions_mod.Session) bool {
    for (rows) |row| {
        const attachment = row.attachment_id orelse continue;
        if (row.attached or self.sessionAttachmentFenced(row.token, attachment.raw)) continue;
        const bytes = (self.sessions.copyDetachedAttachmentSnapshotInAccount(self.allocator, account, row.token, attachment) catch
            return false) orelse continue;
        defer self.allocator.free(bytes);
        var snapshot = migration_relay.Snapshot.decode(self.allocator, bytes) catch continue;
        defer snapshot.deinit(self.allocator);
        if (std.mem.eql(u8, snapshot.account, account) and
            (std.mem.eql(u8, snapshot.nick, account) or server_mod.LinuxServer.isGuestPlaceholderNick(snapshot.nick, account)))
            return true;
    }
    return false;
}

fn beginExactPasswordAttachment(self: anytype, conn: *ConnState, account: []const u8, totp_verified: bool, verifier_proof: services_mod.PasswordVerifierProof) !void {
    var proof: @TypeOf(conn.password_attachment_proof) = .{
        .totp_verified = totp_verified,
        .verifier = verifier_proof,
        .deadline_ms = self.nowMs() +| 2_000,
    };
    proof.account.set(account) catch return failAccountAttachAfterGuestRetirement(self, conn);
    var buf: [default_reply_bytes]u8 = undefined;
    const reply = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :You are now identified as {s}\r\n", .{ self.serverName(), conn.session.displayName(), account }) catch
        return failAccountAttachAfterGuestRetirement(self, conn);
    try emitReplyLine(conn, reply);
    conn.password_attachment_proof = proof;
    conn.resume_autojoin_deferred = true;
    conn.resume_autojoin_deadline_ms = proof.deadline_ms;
    loginRecordSuccess(self, conn, account);
}

fn tryAttachLiveCanonicalForPlainIdentify(self: anytype, conn: *ConnState, account: []const u8) !bool {
    const id = idFromToken(conn.token);
    const wid = worldIdFromClient(id);
    const cid = monitorIdFromClient(id);
    if (self.session_group_restart_required or !self.isValidNickCached(account) or
        self.saccess.matchNick(account) != null or self.nickReservationBlocks(conn, account) != null)
        return false;
    const rows = self.sessions.copySessionsAlloc(self.allocator, account) catch return false;
    defer self.allocator.free(rows);
    if (rows.len >= self.config.session_max_per_account) return false;

    var local_snapshot: ?[]u8 = null;
    defer if (local_snapshot) |bytes| self.allocator.free(bytes);
    const source: PasswordAttachSource = switch (self.canonicalSessionCandidateFromRows(cid, account, account, rows)) {
        .local => |token| local: {
            for (rows) |row| {
                if (!row.attached or row.client == cid or !std.crypto.timing_safe.eql(sessions_mod.Token, row.token, token)) continue;
                const source_id = clientIdFromMonitor(row.client);
                const sibling = self.connFor(source_id) orelse continue;
                if (!sibling.session.registered() or sibling.closing or sibling.s2s != null or sibling.s2s_secured != null) continue;
                const sibling_account = sibling.session.account() orelse continue;
                if (!std.mem.eql(u8, sibling_account, account) or !std.mem.eql(u8, sibling.session.displayName(), account)) continue;
                local_snapshot = self.encodeMigrationSnapshot(source_id, sibling) orelse return false;
                break :local .{ .token = token, .snapshot = local_snapshot.?, .kind = .join_existing };
            }
            const now: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
            const entry = self.trustedStagedSessionForAccount(token, account, now) orelse return false;
            if (!self.tokenHasLiveMeshAttachmentLease(token, now)) return false;
            break :local .{ .token = token, .snapshot = entry.snapshot, .kind = .{ .adopt_verified = true } };
        },
        .mesh => |token| mesh: {
            const now: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
            const entry = self.trustedStagedSessionForAccount(token, account, now) orelse return false;
            if (!self.tokenHasLiveMeshAttachmentLease(token, now)) return false;
            break :mesh .{ .token = token, .snapshot = entry.snapshot, .kind = .{ .adopt_verified = true } };
        },
        .none, .ambiguous, .blocked => return false,
    };
    if (self.sessionAttachmentFenced(source.token, null)) return false;
    {
        var snapshot = migration_relay.Snapshot.decode(self.allocator, source.snapshot) catch return false;
        defer snapshot.deinit(self.allocator);
        if (!std.mem.eql(u8, snapshot.account, account) or !std.mem.eql(u8, snapshot.nick, account))
            return false;
    }

    // Retire guest rooms and guest presence before restoring canonical live state.
    const channels = self.allocator.alloc([]const u8, self.world.channelCountOf(wid)) catch return false;
    defer self.allocator.free(channels);
    const count = self.world.channelsOf(wid, channels);
    for (channels[0..count]) |channel| {
        var name_buf: [client_model.MAX_CHANNEL_NAME_BYTES]u8 = undefined;
        if (channel.len > name_buf.len) return false;
        const name = name_buf[0..channel.len];
        @memcpy(name, channel);
        try self.partOne(id, conn, name, null);
        if (conn.closing) return true;
    }
    if (self.world.channelCountOf(wid) != 0) return false;
    if (!self.retireOrdinaryGuestForAccountBind(conn)) return false;
    const old_nick = conn.session.displayName();
    if (!std.ascii.eqlIgnoreCase(old_nick, account)) {
        self.publishWhoisGone(conn, old_nick);
        self.announceMembership(server_mod.presence_channel, old_nick, 0, false, server_mod.LinuxServer.membershipIdentityOf(conn), "");
    }
    const previous_factor = conn.session.auth_factor;
    conn.session.auth_factor = .password;
    if (!self.restoreBootstrapLiveMigrationSnapshot(id, conn, account, source.token, source.snapshot, source.kind)) {
        conn.session.auth_factor = previous_factor;
        try failAccountAttachAfterGuestRetirement(self, conn);
        return true;
    }
    if (conn.closing) return true;
    conn.session_mesh_announce_nick_change = false;
    self.finishDeferredSessionAutojoin(id, conn, true);
    if (self.refreshPortableSessionReplicas(id, conn, account, source.token))
        self.flushDeferredSessionMeshAnnouncements(id, conn);
    if (!try self.enforceE2eeSessionEligibility(id, conn)) return true;
    loginRecordSuccess(self, conn, account);
    recordAccountLogin(self, conn, account, .password, conn.session.tls_certfp orelse "");
    self.restoreAccountMetadata(conn, account);
    self.restoreAccountSilence(conn, account);
    var buf: [default_reply_bytes]u8 = undefined;
    const reply = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :You are now identified as {s}\r\n", .{ self.serverName(), conn.session.displayName(), account }) catch return true;
    try emitReplyLine(conn, reply);
    try self.deliverMemo(conn);
    self.deliverWelcome(conn);
    self.emitClientRegistered(id, conn);
    self.evaluateNickProtection(conn);
    return true;
}

fn attachPasswordIdentity(self: anytype, conn: *ConnState, account: []const u8, totp_verified: bool, verifier_proof: services_mod.PasswordVerifierProof) !void {
    const id = idFromToken(conn.token);
    const wid = worldIdFromClient(id);
    const cid = monitorIdFromClient(id);
    if (self.session_group_restart_required or !self.isValidNickCached(account) or
        self.saccess.matchNick(account) != null or self.nickReservationBlocks(conn, account) != null)
        return attachUnavailable(self, conn);

    // The module dispatch holds the World write lock throughout selection and
    // commit. This full account view also checks the sibling-attach capacity.
    const rows = self.sessions.copySessionsAlloc(self.allocator, account) catch return attachUnavailable(self, conn);
    defer self.allocator.free(rows);

    var local_snapshot: ?[]u8 = null;
    defer if (local_snapshot) |bytes| self.allocator.free(bytes);
    var exact_only = false;
    var canonical_recoverable = false;
    var source: ?PasswordAttachSource = switch (self.canonicalSessionCandidateFromRows(cid, account, account, rows)) {
        .none => null,
        .ambiguous => return attachUnavailable(self, conn),
        .blocked => blk: {
            exact_only = true;
            break :blk null;
        },
        .local => |token| local: {
            for (rows) |row| {
                if (!row.attached or row.client == cid or !std.crypto.timing_safe.eql(sessions_mod.Token, row.token, token)) continue;
                const source_id = clientIdFromMonitor(row.client);
                const sibling = self.connFor(source_id) orelse continue;
                if (!sibling.session.registered() or sibling.s2s != null or sibling.s2s_secured != null) continue;
                const sibling_account = sibling.session.account() orelse continue;
                if (!std.mem.eql(u8, sibling_account, account) or !std.mem.eql(u8, sibling.session.displayName(), account)) continue;
                if (sibling.closing) {
                    if (row.attachment_id) |attachment| {
                        if (!self.sessionAttachmentFenced(row.token, attachment.raw)) canonical_recoverable = true;
                    }
                    continue;
                }
                local_snapshot = self.encodeMigrationSnapshot(source_id, sibling) orelse return attachUnavailable(self, conn);
                break :local .{ .token = token, .snapshot = local_snapshot.?, .kind = .join_existing };
            }
            const now: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
            if (self.trustedStagedSessionForAccount(token, account, now)) |entry| {
                if (self.tokenHasLiveMeshAttachmentLease(token, now))
                    break :local .{ .token = token, .snapshot = entry.snapshot, .kind = .{ .adopt_verified = true } };
            }
            break :local null;
        },
        .mesh => |token| mesh: {
            const now: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
            const entry = self.trustedStagedSessionForAccount(token, account, now) orelse
                return attachUnavailable(self, conn);
            if (!self.tokenHasLiveMeshAttachmentLease(token, now)) {
                canonical_recoverable = true;
                break :mesh null;
            }
            break :mesh .{ .token = token, .snapshot = entry.snapshot, .kind = .{ .adopt_verified = true } };
        },
    };

    if (self.world.findNick(account)) |owner| {
        if (!owner.eql(wid)) {
            if (!self.nickHeldBySameAccount(account, account, wid)) return attachUnavailable(self, conn);
            if (source == null) exact_only = true;
        }
    }
    if (self.findRemoteWhois(account)) |remote| {
        if (!std.ascii.eqlIgnoreCase(remote.account, account)) return attachUnavailable(self, conn);
        if (source == null) exact_only = true;
    }
    // At capacity a new sibling would evict a detached device. Give an
    // exact claimant a chance to replace only the physical row it proves.
    if (rows.len >= self.config.session_max_per_account) {
        exact_only = true;
        source = null;
    }
    if (source) |live| {
        if (self.sessionAttachmentFenced(live.token, null)) return attachUnavailable(self, conn);
        var snapshot = migration_relay.Snapshot.decode(self.allocator, live.snapshot) catch return attachUnavailable(self, conn);
        defer snapshot.deinit(self.allocator);
        if (!std.mem.eql(u8, snapshot.account, account) or !std.mem.eql(u8, snapshot.nick, account))
            return attachUnavailable(self, conn);
    } else {
        if (self.meshNickHomeNode(account) != null or self.localRenderedNickOccupiedExcept(account, &.{id}))
            exact_only = true;
        switch (self.liveAttachedReplicaForNick(account)) {
            .none => {},
            .exact, .unresolved => exact_only = true,
        }
        const recoverable = canonical_recoverable or hasCanonicalDetachedAttachment(self, account, rows);
        if (exact_only and !recoverable) return attachUnavailable(self, conn);
        // Even with a free nick, a fresh row can acquire signed inventory or
        // channel authority before the browser presents its exact credential.
        // Delay minting that row until the client chooses fresh SESSION TOKEN.
        exact_only = exact_only or (recoverable and self.config.session_resume_composite_issuance);
    }

    // Leave guest rooms under the genuine guest prefix. In particular a mesh
    // restore must never rename a shared-room guest alias into the account.
    const channels = self.allocator.alloc([]const u8, self.world.channelCountOf(wid)) catch return attachUnavailable(self, conn);
    defer self.allocator.free(channels);
    const count = self.world.channelsOf(wid, channels);
    for (channels[0..count]) |channel| {
        // The last PART can free this name from World before its own output
        // and mesh-announcement tail finishes.
        var name_buf: [client_model.MAX_CHANNEL_NAME_BYTES]u8 = undefined;
        if (channel.len > name_buf.len) return attachUnavailable(self, conn);
        const name = name_buf[0..channel.len];
        @memcpy(name, channel);
        try self.partOne(id, conn, name, null);
        if (conn.closing) return;
    }
    if (self.world.channelCountOf(wid) != 0) return attachUnavailable(self, conn);
    if (!self.retireOrdinaryGuestForAccountBind(conn)) return attachUnavailable(self, conn);

    const old_nick = conn.session.displayName();
    if (!std.ascii.eqlIgnoreCase(old_nick, account)) {
        self.publishWhoisGone(conn, old_nick);
        self.announceMembership(server_mod.presence_channel, old_nick, 0, false, server_mod.LinuxServer.membershipIdentityOf(conn), "");
    }

    const live = source orelse {
        if (exact_only) return beginExactPasswordAttachment(self, conn, account, totp_verified, verifier_proof);
        if (!(self.claimAccountAttachNick(id, conn, account) catch false)) return failAccountAttachAfterGuestRetirement(self, conn);
        return finishPasswordIdentify(self, conn, account, true);
    };
    // The validated snapshot installs the account, canonical nick and new
    // physical attachment together. Supplying only the verified factor here
    // keeps the predecessor guest anonymous throughout the transaction.
    const previous_factor = conn.session.auth_factor;
    conn.session.auth_factor = .password;
    if (!self.restoreBootstrapLiveMigrationSnapshot(id, conn, account, live.token, live.snapshot, live.kind)) {
        conn.session.auth_factor = previous_factor;
        return failAccountAttachAfterGuestRetirement(self, conn);
    }
    if (conn.closing) return;
    // Older peers already saw the genuine guest leave. Only release signed
    // canonical membership, never an account-linked legacy NICK sidecar.
    conn.session_mesh_announce_nick_change = false;
    self.finishDeferredSessionAutojoin(id, conn, true);
    if (self.refreshPortableSessionReplicas(id, conn, account, live.token))
        self.flushDeferredSessionMeshAnnouncements(id, conn);
    if (!try self.enforceE2eeSessionEligibility(id, conn)) return;
    loginRecordSuccess(self, conn, account);
    recordAccountLogin(self, conn, account, .password, conn.session.tls_certfp orelse "");
    self.restoreAccountMetadata(conn, account);
    self.restoreAccountSilence(conn, account);
    var buf: [default_reply_bytes]u8 = undefined;
    const reply = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :You are now attached as {s}\r\n", .{ self.serverName(), conn.session.displayName(), account }) catch return;
    try emitReplyLine(conn, reply);
    try self.deliverMemo(conn);
    self.deliverWelcome(conn);
    self.emitClientRegistered(id, conn);
    self.evaluateNickProtection(conn);
}

fn failAccountAttachAfterGuestRetirement(self: anytype, conn: *ConnState) !void {
    defer conn.closing = true;
    server_mod.LinuxServer.retainCloseReason(conn, "Account attachment unavailable");
    return attachUnavailable(self, conn);
}

pub fn finishPasswordIdentify(self: anytype, conn: *ConnState, account: []const u8, announce_proof: bool) !void {
    if (!self.retireOrdinaryGuestForAccountBind(conn))
        return self.failReply(conn, "IDENTIFY", "TEMPORARILY_UNAVAILABLE", "Could not retire the previous guest route");
    recordAccountLogin(self, conn, account, .password, conn.session.tls_certfp orelse "");
    loginRecordSuccess(self, conn, account);
    const id = idFromToken(conn.token);
    if (conn.session.account() == null and self.world.channelCountOf(worldIdFromClient(id)) == 0 and
        server_mod.LinuxServer.isGuestPlaceholderNick(conn.session.displayName(), account))
    {
        _ = self.claimAccountAttachNick(id, conn, account) catch false;
    }
    bindPasswordAccount(self, id, conn, account, "account authentication replaced operator authority");
    if (server_mod.LinuxServer.isGuestPlaceholderNick(conn.session.displayName(), account)) {
        self.tryRenameGuestToAccountNick(id, conn, account);
    }
    self.restoreAccountMetadata(conn, account);
    self.restoreAccountSilence(conn, account);
    if (announce_proof) {
        var buf: [default_reply_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :You are now identified as {s}\r\n", .{ self.serverName(), conn.session.displayName(), account }) catch return;
        try emitReplyLine(conn, line);
    }
    return finishPasswordAccountLogin(self, id, conn);
}

fn bindPasswordAccount(self: anytype, id: client_model.ClientId, conn: *ConnState, account: []const u8, authority_reason: []const u8) void {
    self.retireMediaBeforeAccountMutation(id, conn, account);
    _ = self.clearOperAuthorityTransition(id, conn, true, authority_reason);
    // Remove the old account's row before changing the connection identity.
    if (conn.session.account()) |old| {
        if (!std.ascii.eqlIgnoreCase(old, account))
            _ = self.removeTrackedSession(old, monitorIdFromClient(id));
    }
    loginSession(conn, account);
    conn.session.auth_factor = .password;
    self.publishAuthenticatedIdentity(id, conn);
}

fn finishPasswordAccountLogin(self: anytype, id: client_model.ClientId, conn: *ConnState) !void {
    try self.elevateOperFromAccount(conn);
    self.trackSession(id, conn);
    self.armBoundedExactResumeHoldIfNeeded(id, conn);
    if (!try self.enforceE2eeSessionEligibility(id, conn)) return;
    try self.deliverMemo(conn);
    self.applyLoginJoinState(id, conn);
    self.deliverWelcome(conn);
    self.emitClientRegistered(id, conn);
    self.evaluateNickProtection(conn);
}

/// `LOGOUT` — drop the session's account login. Because operator status is
/// SASL-account-derived (no password OPER), logging out also revokes oper:
/// otherwise an operator could log out yet retain +o and its privileges.
pub fn handleLogout(self: anytype, id: client_model.ClientId, conn: *ConnState) !void {
    self.retireMediaBeforeAccountMutation(id, conn, null);
    // Drop this connection's live session before clearing the account binding
    // (the session is keyed by account; logout fully ends it, no reclaim).
    conn.session_list_cache.reset();
    conn.session_mesh_page_cache.reset();
    if (conn.session.account()) |acct| _ = self.removeTrackedSession(acct, monitorIdFromClient(id));
    // Whether an account session is actually being cleared decides if we emit
    // 901 RPL_LOGGEDOUT below (a no-op LOGOUT on an unauthenticated session
    // must not claim a logout happened).
    const was_logged_in = conn.session.account() != null;
    // account-notify: tell common channels this user is no longer logged in
    // (emit BEFORE clearing the account so the prefix/state is still valid).
    self.emitAccountChange(id, conn, "*");
    const was_oper = conn.session.isOper();
    // RPL_LOGGEDOUT (901): emit the IRCv3 logout numeric with the user's full
    // mask BEFORE clearing the binding, so the mask still reflects the
    // logged-in identity. Emitted as a raw line because this daemon's local
    // numeric enum repurposes the 9xx range for IRCX errors; 901 is the
    // standard SASL logout numeric and must use the spec code. Only fires when
    // a session was actually cleared.
    if (was_logged_in) {
        var mask_buf: ClientPrefixBuffer = undefined;
        const mask = clientPrefix(conn, &mask_buf);
        var l901: [default_reply_bytes]u8 = undefined;
        if (std.fmt.bufPrint(&l901, ":{s} 901 {s} {s} :You are now logged out\r\n", .{ self.serverName(), conn.session.displayName(), mask })) |line| {
            try appendToConn(conn, line);
        } else |_| {}
    }
    if (was_oper)
        _ = self.clearOperAuthorityTransition(id, conn, true, "account logout revoked operator authority");
    conn.session.logout();
    if (was_logged_in) {
        self.publishOrdinaryGuest(conn, true);
        self.reannounceVisibleHost(conn);
    }
    self.publishWhoisProfile(conn, true);
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :You are now logged out\r\n", .{ self.serverName(), conn.session.displayName() }) catch return;
    try emitReplyLine(conn, line);
}

pub fn closeDroppedAccountConnections(
    self: anytype,
    account: []const u8,
    except: ?client_model.ClientId,
) void {
    // Account deletion revokes the identity, not merely its resumable rows.
    // ConnState is owner-reactor storage: inspect it under the World lock but
    // route teardown through the owner seam so foreign SendQ/ring state is
    // never mutated here. Local close errors still leave `closing` set by
    // closeConn's retry path; cross-shard mailbox exhaustion poisons the
    // exact generation and is swept closed by its owner.
    for (self.reactors) |*reactor| {
        var slot_index: usize = 0;
        while (slot_index < reactor.clients.slots.items.len) : (slot_index += 1) {
            const slot = &reactor.clients.slots.items[slot_index];
            if (!slot.occupied) continue;
            const live_account = slot.value.session.account() orelse continue;
            if (!std.ascii.eqlIgnoreCase(live_account, account)) continue;
            const id = slotClientId(reactor, slot_index, slot.gen);
            if (except) |retained| if (id.eql(retained)) continue;
            self.enqueueCloseOnOwner(id, "Account dropped") catch {};
        }
    }
}

/// `DROP <account> <password> [<2fa-code>]` — delete an account (requires its
/// password and, when TOTP 2FA is active, a valid second-factor code).
pub fn handleDrop(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.authenticationAvailable())
        return self.failReply(conn, "DROP", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    const svc = self.account_services orelse return self.failReply(conn, "DROP", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (parsed.param_count < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"DROP"}, "Usage: DROP <account> <password> [<2fa-code>]");
        return;
    }
    const args = parsed.paramSlice();
    const account = args[0];
    // Shared brute-force guard: DROP is the same password-auth surface as
    // IDENTIFY, so failed DROP attempts accumulate on the same throttle keys.
    if (loginLockedFor(self, conn, account)) |retry_ms| return rejectLoginLocked(self, conn, retry_ms);
    if (self.totpRequired(account)) {
        if (!conn.is_tls)
            return self.failReply(conn, "DROP", "INSECURE_TRANSPORT", "Dropping a 2FA-protected account requires TLS");
        const now_s = totpUnixSecondsChecked() orelse
            return self.failReply(conn, "DROP", "TEMPORARILY_UNAVAILABLE", "System clock unavailable");
        _ = svc.identifyAccount(account, args[1]) catch {
            loginRecordFailure(self, conn, account);
            try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
            return;
        };
        _ = self.totpActiveForAccount(account);
        const code = if (args.len >= 3) args[2] else "";
        const ok = code.len != 0 and (self.totp.verify(account, code, now_s) catch .bad_code) == .ok;
        if (!ok) {
            loginRecordFailure(self, conn, account);
            try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
            return;
        }
    }
    _ = svc.dropAccount(account, args[1]) catch {
        loginRecordFailure(self, conn, account);
        try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
        return;
    };
    loginRecordSuccess(self, conn, account);
    // Account deletion is an authorization boundary, not just a services
    // record mutation. Retire every local reusable-session authority now so
    // a previously issued MTOKEN cannot resurrect the deleted account from a
    // mesh replica.
    _ = self.removeAllTrackedSessions(account);
    // Runtime authentication proofs are separate from the durable rows
    // removed by Services.dropAccount. In particular, an email reset code
    // must not carry over to a same-name re-registration, and lazily loaded
    // verification/TOTP state must not survive the committed deletion.
    _ = self.reset_store.cancel(account);
    _ = self.account_verifies.cancel(account);
    _ = self.totp.disable(account);
    // Hand any channels this account founded to their configured successors.
    promoteSuccessorsForDroppedFounder(self, account);
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :Account {s} dropped\r\n", .{ self.serverName(), conn.session.displayName(), account }) catch return;
    const requester = idFromToken(conn.token);
    // Account deletion closes every authenticated socket, but the requester
    // must observe the committed result first. Queue its notice and terminal
    // close as one ordered owner operation; an immediate local close would
    // discard the just-appended SendQ before the kernel could transmit it.
    try self.enqueueDeliveryThenClose(requester, line, "Account dropped");
    closeDroppedAccountConnections(self, account, requester);
}

/// `SETPASS <current-password> <new-password>` — change the logged-in account's
/// password after verifying the current one. The new password must satisfy the
/// length policy (8-512) and differ from the current one. SCRAM credentials are
/// re-derived so SCRAM logins keep working.
/// Whether `conn` has proven its identity for `account` by a CLIENT
/// CERTIFICATE bound to that account — a possession factor. Lets a user who
/// forgot their password recover it (set a new one without the current one)
/// after authenticating with their bound cert (e.g. via SASL EXTERNAL).
pub fn sessionCertVerifiedFor(self: anytype, conn: *const ConnState, account: []const u8) bool {
    const svc = self.account_services orelse return false;
    const fp = conn.session.tls_certfp orelse return false;
    if (fp.len == 0) return false;
    const bound = svc.accountForCertfp(fp) orelse return false;
    return std.ascii.eqlIgnoreCase(bound, account);
}

pub fn handleSetpass(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.authenticationAvailable())
        return self.failReply(conn, "SETPASS", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    const svc = self.account_services orelse return self.failReply(conn, "SETPASS", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    const account = conn.session.account() orelse {
        try self.failReply(conn, "SETPASS", "ACCOUNT_REQUIRED", "Log in to change your password");
        return;
    };
    const p = parsed.paramSlice();
    var scratch: [1024]u8 = undefined;

    // Recovery form: SETPASS <new-password> (one argument) sets a new password
    // WITHOUT the current one — allowed only when the connection proved its
    // identity by a client certificate bound to this account (a possession
    // factor), so a forgotten password can be reset after a SASL EXTERNAL login.
    if (p.len == 1 and p[0].len != 0) {
        if (conn.session.auth_factor != .external or !sessionCertVerifiedFor(self, conn, account))
            return self.failReply(conn, "SETPASS", "RESET_NOT_AUTHORIZED", "One-argument SETPASS (reset without the current password) requires a connection authenticated by a client certificate bound to this account");
        svc.setAccountPasswordForced(account, p[0], &scratch) catch |err| {
            const code: []const u8 = if (err == error.InvalidPassword) "INVALID_PASSWORD" else "TEMPORARILY_UNAVAILABLE";
            return self.failReply(conn, "SETPASS", code, "New password rejected");
        };
        try self.noticeTo(conn, "SETPASS: your password has been reset (verified by client certificate)");
        return;
    }

    if (p.len < 2 or p[0].len == 0 or p[1].len == 0) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"SETPASS"}, "Usage: SETPASS <current-password> <new-password>  (or, on a cert-verified connection, SETPASS <new-password>)");
        return;
    }
    if (loginLockedFor(self, conn, account)) |retry_ms| return rejectLoginLocked(self, conn, retry_ms);
    if (conn.session.auth_factor != .password and self.totpRequired(account)) {
        if (p.len < 3 or p[2].len == 0)
            return self.failReply(conn, "SETPASS", "NEED_MORE_PARAMS", "Supply your TOTP code on a non-password session: SETPASS <current-password> <new-password> <code>");
        const now_s = totpUnixSecondsChecked() orelse
            return self.failReply(conn, "SETPASS", "TEMPORARILY_UNAVAILABLE", "System clock unavailable");
        _ = self.totpActiveForAccount(account);
        if ((self.totp.verify(account, p[2], now_s) catch .bad_code) != .ok) {
            loginRecordFailure(self, conn, account);
            return self.failReply(conn, "SETPASS", "WRONG_CODE", "Incorrect TOTP code");
        }
    }
    svc.changeAccountPassword(account, p[0], p[1], &scratch) catch |err| {
        if (err == error.AuthFailed) loginRecordFailure(self, conn, account);
        const code: []const u8 = switch (err) {
            error.AuthFailed => "WRONG_PASSWORD",
            error.InvalidPassword => "INVALID_PASSWORD",
            else => "TEMPORARILY_UNAVAILABLE",
        };
        const msg: []const u8 = switch (err) {
            error.AuthFailed => "Current password is incorrect",
            error.InvalidPassword => "New password rejected (8-512 chars, must differ from current)",
            else => "Could not change password",
        };
        try self.failReply(conn, "SETPASS", code, msg);
        return;
    };
    loginRecordSuccess(self, conn, account);
    try self.noticeTo(conn, "SETPASS: your password has been changed");
}

/// Reset token: 16 random bytes rendered as 32 lowercase-hex chars (matches
/// the email-verification token style).
pub const reset_token_hex_len: usize = 32;

/// Don't re-send a reset email while a token issued within this window is
/// still pending — an anti-bombing cooldown.
pub const reset_resend_cooldown_ms: u64 = 60 * 1000;

/// Non-committal reply for the RESETPASS REQUEST form. Sent identically
/// whether or not the account exists / has a verified email, so the command
/// cannot be used to enumerate accounts.
pub fn resetGenericReply(self: anytype, conn: *ConnState) !void {
    try self.noticeTo(conn, "RESETPASS: if that account has a verified email, a reset code has been sent.");
}

/// `RESETPASS <account>` — request an emailed reset code; or
/// `RESETPASS <account> <code> <new-password>` — set a new password with the
/// code. The "other method" companion to the cert-verified SETPASS recovery:
/// a forgotten password is reset by proving ownership of the account's
/// verified email. Usable while logged out. Requires a configured mail
/// transport ([mail]); the code is delivered out-of-band only.
pub fn handleResetpass(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.authenticationAvailable())
        return self.failReply(conn, "RESETPASS", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    const svc = self.account_services orelse return self.failReply(conn, "RESETPASS", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (parsed.param_count == 0 or parsed.paramSlice()[0].len == 0) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"RESETPASS"}, "Usage: RESETPASS <account>  (request a code)  or  RESETPASS <account> <code> <new-password>  (set it)");
        return;
    }
    const p = parsed.paramSlice();
    const account = p[0];
    const now_u: u64 = @intCast(@max(0, self.nowMs()));

    // Confirm form: RESETPASS <account> <code> <new-password>.
    if (p.len >= 3 and p[1].len != 0 and p[2].len != 0) {
        if (!conn.is_tls)
            return self.failReply(conn, "RESETPASS", "INSECURE_TRANSPORT", "Completing a password reset requires TLS");
        if (loginLockedFor(self, conn, account)) |retry_ms| return rejectLoginLocked(self, conn, retry_ms);
        // Completion dispatch owns World across code validation, Services
        // admission and consumption; no timer or other reactor can replace
        // or expire this pending record between those operations.
        try self.world.lock.requireExclusiveHeldByCurrentThread();
        switch (self.reset_store.check(account, p[1], now_u)) {
            .ok => {
                var scratch: [1024]u8 = undefined;
                svc.setAccountPasswordForced(account, p[2], &scratch) catch |err| {
                    const code: []const u8 = if (err == error.InvalidPassword) "INVALID_PASSWORD" else "TEMPORARILY_UNAVAILABLE";
                    const message: []const u8 = if (err == error.InvalidPassword) "New password rejected (8-512 chars)" else "Could not complete password reset; account storage may require recovery";
                    return self.failReply(conn, "RESETPASS", code, message);
                };
                // Services accepted password, SCRAM and token authority
                // together. Consumption cannot fail or allocate and remains
                // inside the same World cut, after the durable acceptance.
                const consumed = self.reset_store.cancel(account);
                std.debug.assert(consumed);
                loginRecordSuccess(self, conn, account);
                var buf: [default_reply_bytes]u8 = undefined;
                const line = std.fmt.bufPrint(&buf, ":{s} RESETPASS SUCCESS {s} :Password reset; log in with your new password\r\n", .{ self.serverName(), account }) catch return;
                try appendToConn(conn, line);
            },
            .no_request => {
                loginRecordFailure(self, conn, account);
                try self.failReply(conn, "RESETPASS", "NO_REQUEST", "No password reset is pending for that account");
            },
            .expired => {
                loginRecordFailure(self, conn, account);
                try self.failReply(conn, "RESETPASS", "EXPIRED", "That reset code has expired; request a new one");
            },
            .bad_token => {
                loginRecordFailure(self, conn, account);
                try self.failReply(conn, "RESETPASS", "BAD_CODE", "Incorrect reset code");
            },
            .too_many_attempts => {
                loginRecordFailure(self, conn, account);
                try self.failReply(conn, "RESETPASS", "TOO_MANY_ATTEMPTS", "Too many incorrect codes; request a new reset");
            },
        }
        return;
    }

    // Request form: RESETPASS <account>. Email transport is mandatory.
    if (loginLockedFor(self, conn, account)) |retry_ms| return rejectLoginLocked(self, conn, retry_ms);
    if (loginThrottleIp(conn)) |ip| {
        if (!self.reset_store.allowIpRequest(ip, now_u))
            return self.failReply(conn, "RESETPASS", "RATE_LIMITED", "Too many password reset requests; try again later");
    }
    const ms = self.config.mail_sender orelse
        return self.failReply(conn, "RESETPASS", "UNAVAILABLE", "Email password reset is not configured on this server");
    const io = self.config.crypto_io orelse return resetGenericReply(self, conn);

    // Look up the account's VERIFIED email; respond generically on any miss so
    // the command never reveals whether an account exists.
    const info = svc.accountInfo(account) catch return resetGenericReply(self, conn);
    const ai = info.account_info;
    const email = ai.email.asSlice();
    if (!ai.email_verified or email.len == 0) return resetGenericReply(self, conn);

    // Anti-bomb cooldown: skip re-sending while a fresh token is still pending.
    if (self.reset_store.pending(account)) |pend| {
        if (now_u >= pend.issued_ms and now_u - pend.issued_ms < reset_resend_cooldown_ms)
            return resetGenericReply(self, conn);
    }

    var rand_bytes: [reset_token_hex_len / 2]u8 = undefined;
    defer std.crypto.secureZero(u8, &rand_bytes);
    io.random(&rand_bytes);
    var token_buf: [reset_token_hex_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &token_buf);
    const hex = "0123456789abcdef";
    for (rand_bytes, 0..) |b, i| {
        token_buf[i * 2] = hex[b >> 4];
        token_buf[i * 2 + 1] = hex[b & 0x0f];
    }
    self.reset_store.issue(account, token_buf[0..], now_u) catch return resetGenericReply(self, conn);

    // `email` borrows `ai`, which lives until this function returns; enqueue
    // dupes it, so no separate copy is needed.
    var body_buf: [640]u8 = undefined;
    defer std.crypto.secureZero(u8, &body_buf);
    const body = std.fmt.bufPrint(&body_buf, "Hello {s},\r\n\r\nA password reset was requested for your account on {s}.\r\n\r\nReset code: {s}\r\n\r\nSet a new password on IRC with:\r\n  RESETPASS {s} {s} <new-password>\r\n\r\nThis code expires in 15 minutes. If you did not request this, ignore this message.\r\n", .{ account, self.serverName(), token_buf[0..], account, token_buf[0..] }) catch "";
    if (body.len != 0) ms.enqueue(email, "Password reset code", body);
    try resetGenericReply(self, conn);
}

/// `SUCCESSOR <#channel> SHOW|SET <account>|CLEAR` — a registered channel's
/// founder heir. If the founder's account is later dropped, the channel is
/// handed to its configured successor (see handleDrop). SET/CLEAR require the
/// caller to be the channel founder or an operator.
pub fn handleSuccessor(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const svc = self.account_services orelse return self.failReply(conn, "SUCCESSOR", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    const params = parsed.paramSlice();
    if (params.len < 1 or params[0].len == 0) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"SUCCESSOR"}, "Usage: SUCCESSOR <#channel> SHOW|SET <account>|CLEAR");
        return;
    }
    const channel = params[0];
    const action = if (params.len >= 2) params[1] else "SHOW";

    if (std.ascii.eqlIgnoreCase(action, "SHOW")) {
        const caller_id = idFromToken(conn.token);
        const live_concealed = self.world.channelExists(channel) and
            self.channelConcealedOrMissing(caller_id, channel, server_mod.LinuxServer.overrideActive(conn));
        const reg_private = if (svc.channelInfo(channel)) |ci|
            (ci.channel_info.flags & services_mod.channel_flag_private) != 0
        else |_|
            false;
        const has_access = conn.session.isOper() or
            self.world.isMember(channel, worldIdFromClient(caller_id)) or
            (if (conn.session.account()) |a| (svc.channelAccessLevelFor(channel, a) catch null) != null else false);
        var sb: [160]u8 = undefined;
        var nb: [256]u8 = undefined;
        const msg = if ((live_concealed or reg_private) and !has_access)
            std.fmt.bufPrint(&nb, "SUCCESSOR: {s} has no successor", .{channel}) catch return
        else if (svc.channelSuccessorGet(channel, &sb)) |acct|
            std.fmt.bufPrint(&nb, "SUCCESSOR: {s} successor is {s}", .{ channel, acct }) catch return
        else
            std.fmt.bufPrint(&nb, "SUCCESSOR: {s} has no successor", .{channel}) catch return;
        try self.noticeTo(conn, msg);
        return;
    }

    // SET/CLEAR are founder-gated (operators may always manage).
    const is_founder = blk: {
        const a = conn.session.account() orelse break :blk false;
        const lvl = (svc.channelAccessLevelFor(channel, a) catch break :blk false) orelse break :blk false;
        break :blk lvl == .founder;
    };
    if (!is_founder and !conn.session.isOper()) {
        try self.failReply(conn, "SUCCESSOR", "NOT_FOUNDER", "Only the channel founder may set its successor");
        return;
    }

    if (std.ascii.eqlIgnoreCase(action, "CLEAR")) {
        svc.channelSuccessorClear(channel) catch {};
        try self.noticeTo(conn, "SUCCESSOR: cleared");
        return;
    }
    if (std.ascii.eqlIgnoreCase(action, "SET")) {
        if (params.len < 3 or params[2].len == 0) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"SUCCESSOR"}, "Usage: SUCCESSOR <#channel> SET <account>");
            return;
        }
        const account = params[2];
        _ = svc.accountInfo(account) catch {
            try self.failReply(conn, "SUCCESSOR", "ACCOUNT_UNKNOWN", "No such account");
            return;
        };
        svc.channelSuccessorSet(channel, account) catch {
            try self.failReply(conn, "SUCCESSOR", "INVALID_VALUE", "Could not set successor");
            return;
        };
        var nb: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&nb, "SUCCESSOR: {s} successor set to {s}", .{ channel, account }) catch return;
        try self.noticeTo(conn, msg);
        self.publishOperEvent(.service, .notice, msg) catch {};
        return;
    }
    try self.failReply(conn, "SUCCESSOR", "INVALID_SUBCOMMAND", "Use SHOW, SET <account>, or CLEAR");
}

/// After an account is dropped, hand each channel it founded to that channel's
/// configured successor (svc_successor.decideFounderSuccession with the stored
/// successor). Channels with no successor are left as-is. Best-effort.
pub fn promoteSuccessorsForDroppedFounder(self: anytype, dropped_account: []const u8) void {
    const svc = self.account_services orelse return;
    // Collect channels founded by the dropped account (can't transfer inside
    // the services-locked iteration, so snapshot names first).
    var founded: [64][128]u8 = undefined;
    var founded_len: [64]u8 = undefined;
    var n: usize = 0;
    const Ctx = struct {
        founded: *[64][128]u8,
        founded_len: *[64]u8,
        n: *usize,
    };
    var ctx = Ctx{ .founded = &founded, .founded_len = &founded_len, .n = &n };
    svc.channelsForAccount(dropped_account, &ctx, struct {
        fn cb(c: *Ctx, channel: []const u8, level: services_mod.AccessLevel) void {
            if (level != .founder) return;
            if (c.n.* >= c.founded.len or channel.len > 128) return;
            @memcpy(c.founded[c.n.*][0..channel.len], channel);
            c.founded_len[c.n.*] = @intCast(channel.len);
            c.n.* += 1;
        }
    }.cb);

    var scratch: [1024]u8 = undefined;
    for (0..n) |i| {
        const channel = founded[i][0..founded_len[i]];
        var sb: [160]u8 = undefined;
        const successor = svc.channelSuccessorGet(channel, &sb) orelse continue;
        const decision = svc_successor.decideFounderSuccession(.{
            .channel = channel,
            .founder = dropped_account,
            .reason = .dropped,
            .configured_successor = successor,
        });
        switch (decision) {
            .transfer => |t| {
                _ = svc.transferChannel(channel, dropped_account, t.new_founder, &scratch) catch continue;
                svc.channelSuccessorClear(channel) catch {};
                var nb: [320]u8 = undefined;
                const note = std.fmt.bufPrint(&nb, "SUCCESSOR: {s} handed to {s} (founder {s} dropped)", .{ channel, t.new_founder, dropped_account }) catch continue;
                self.publishOperEvent(.oper_action, .notice, note) catch {};
            },
            .mark_for_deletion => {}, // no successor eligible; leave the channel as-is
        }
    }
}

/// `ACCOUNTINFO [account]` — report account name + flags (self if omitted).
/// `ACCOUNTINFO LOGINS [account]` lists the capped sign-in ring. The word
/// LOGINS is this subcommand, so an account with that name is
/// `ACCOUNTINFO LOGINS logins`. Another account's rows require an operator.
pub fn handleAccountInfo(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const svc = self.account_services orelse return self.failReply(conn, "ACCOUNTINFO", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (parsed.param_count >= 1 and std.ascii.eqlIgnoreCase(parsed.paramSlice()[0], "LOGINS")) {
        return handleAccountLogins(self, conn, svc, parsed);
    }
    if (parsed.param_count >= 1 and std.ascii.eqlIgnoreCase(parsed.paramSlice()[0], "SESSIONS")) {
        return handleAccountSessions(self, conn, parsed);
    }
    const target = if (parsed.param_count >= 1 and parsed.paramSlice()[0].len != 0)
        parsed.paramSlice()[0]
    else
        (conn.session.account() orelse {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCOUNTINFO"}, "Not logged in; specify an account");
            return;
        });
    const result = svc.accountInfo(target) catch {
        try self.failReply(conn, "ACCOUNTINFO", "ACCOUNT_UNKNOWN", "No such account");
        return;
    };
    const info = result.account_info;
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(
        &buf,
        ":{s} NOTICE {s} :account={s} flags={d} suspended={} forbidden={} noexpire={} passkey_only={} oper_stepup={}\r\n",
        .{
            self.serverName(),
            conn.session.displayName(),
            info.name.asSlice(),
            info.flags,
            (info.flags & services_mod.account_flag_suspended) != 0,
            (info.flags & services_mod.account_flag_forbidden) != 0,
            (info.flags & services_mod.account_flag_noexpire) != 0,
            (info.flags & services_mod.account_flag_passkey_only) != 0,
            (info.flags & services_mod.account_flag_oper_stepup) != 0,
        },
    ) catch return;
    try appendToConn(conn, line);
}

pub fn handleAccountLogins(self: anytype, conn: *ConnState, svc: *services_mod.Services, parsed: *const irc_line.LineView) !void {
    const requested = if (parsed.param_count >= 2 and parsed.paramSlice()[1].len != 0)
        parsed.paramSlice()[1]
    else
        null;
    const self_account = conn.session.account();
    const target = requested orelse (self_account orelse {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCOUNTINFO"}, "Not logged in; specify an account");
        return;
    });
    const own = if (self_account) |mine| std.ascii.eqlIgnoreCase(mine, target) else false;
    if (!own and !conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied");
        return;
    }
    var rows: [services_mod.login_audit_cap]services_mod.LoginAuditEntry = undefined;
    const listed = svc.copyLoginAudit(target, &rows) catch |err| switch (err) {
        error.InvalidName => return self.failReply(conn, "ACCOUNTINFO", "BAD_ACCOUNT", "Invalid account name"),
        else => return self.failReply(conn, "ACCOUNTINFO", "TEMPORARILY_UNAVAILABLE", "Could not read logins"),
    };
    if (listed.len == 0) {
        try self.noticeTo(conn, "LOGINS: none");
        return;
    }
    for (listed) |row| {
        var prefix_buf: [8]u8 = undefined;
        const prefix = loginPrefixText(row, &prefix_buf);
        var body: [160]u8 = undefined;
        const text = std.fmt.bufPrint(
            &body,
            "LOGINS: time={d} mechanism={s} tls={s} prefix={s}",
            .{ row.at_ms, row.mechanism.label(), row.tls.label(), prefix },
        ) catch continue;
        try self.noticeTo(conn, text);
    }
}

/// Live attachments listed by one `ACCOUNTINFO SESSIONS` reply. Matches the
/// reusable-session cap so a full account is not silently shortened.
pub const account_session_list_cap = sessions_mod.snapshot_capacity;

pub const AccountSessionRow = struct {
    const nick_max: usize = 64;
    nick: [nick_max]u8 = undefined,
    nick_len: u8 = 0,
    tls: bool = false,
    node_id: u64 = 0,
};

/// `ACCOUNTINFO SESSIONS [account]` lists live attachments for the caller's
/// account. `SESSIONS` is the subcommand, so an account of that name is
/// `ACCOUNTINFO SESSIONS sessions`. A non-operator who names another account
/// is refused before any session is read. Each row is the nick, TLS or
/// clear, and the node id. The address, certificate, and session token are
/// not copied into the row.
pub fn handleAccountSessions(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const requested = if (parsed.param_count >= 2 and parsed.paramSlice()[1].len != 0)
        parsed.paramSlice()[1]
    else
        null;
    const self_account = conn.session.account();
    const target = requested orelse (self_account orelse {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCOUNTINFO"}, "Not logged in; specify an account");
        return;
    });
    const own = if (self_account) |mine| std.ascii.eqlIgnoreCase(mine, target) else false;
    if (!own and !conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied");
        return;
    }

    var rows: [account_session_list_cap]AccountSessionRow = undefined;
    var listed: usize = 0;
    var truncated = false;
    walk: for (self.reactors) |*reactor| {
        var slot_index: usize = 0;
        while (slot_index < reactor.clients.slots.items.len) : (slot_index += 1) {
            const slot = &reactor.clients.slots.items[slot_index];
            if (!slot.occupied or slot.value.closing) continue;
            if (slot.value.s2s != null or slot.value.s2s_secured != null) continue;
            const live = slot.value.session.account() orelse continue;
            if (!std.ascii.eqlIgnoreCase(live, target)) continue;
            const nick = slot.value.session.displayName();
            if (nick.len == 0 or nick.len > AccountSessionRow.nick_max or std.mem.eql(u8, nick, "*")) continue;
            if (std.mem.indexOfAny(u8, nick, "\r\n\x00") != null) continue;
            if (listed == rows.len) {
                truncated = true;
                break :walk;
            }
            @memcpy(rows[listed].nick[0..nick.len], nick);
            rows[listed].nick_len = @intCast(nick.len);
            rows[listed].tls = slot.value.is_tls;
            rows[listed].node_id = self.config.node_id;
            listed += 1;
        }
    }
    if (listed == 0) {
        try self.noticeTo(conn, "SESSIONS: none");
        return;
    }
    for (rows[0..listed]) |row| {
        var body: [160]u8 = undefined;
        const text = std.fmt.bufPrint(
            &body,
            "SESSIONS: nick={s} tls={s} node={d}",
            .{ row.nick[0..row.nick_len], if (row.tls) "tls" else "clear", row.node_id },
        ) catch continue;
        try self.noticeTo(conn, text);
    }
    if (truncated) try self.noticeTo(conn, "SESSIONS: truncated");
}

/// `ACCOUNT <SUSPEND|UNSUSPEND|FORBID|UNFORBID|NOEXPIRE|INFO> <account>`
/// — operator account lifecycle administration. The registry gates this to
/// opers; this handler requires the narrower `service_admin` privilege.
pub fn handleAccountAdmin(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.hasPriv(.service_admin)) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied (service_admin required)");
        return;
    }
    const svc = self.account_services orelse return self.failReply(conn, "ACCOUNT", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (parsed.param_count < 2) {
        try self.failReply(conn, "ACCOUNT", "NEED_MORE_PARAMS", "Usage: ACCOUNT <SUSPEND|UNSUSPEND|FORBID|UNFORBID|NOEXPIRE|INFO> <account> [on|off]");
        return;
    }

    const p = parsed.paramSlice();
    const sub = p[0];
    const target = p[1];
    var scratch: [1024]u8 = undefined;

    if (std.ascii.eqlIgnoreCase(sub, "SUSPEND")) {
        const info = svc.setAccountSuspended(target, true, &scratch) catch return self.failReply(conn, "ACCOUNT", "ACCOUNT_UNKNOWN", "No such account");
        return noticeAccountAdmin(self, conn, "SUSPEND", info);
    }
    if (std.ascii.eqlIgnoreCase(sub, "UNSUSPEND")) {
        const info = svc.setAccountSuspended(target, false, &scratch) catch return self.failReply(conn, "ACCOUNT", "ACCOUNT_UNKNOWN", "No such account");
        return noticeAccountAdmin(self, conn, "UNSUSPEND", info);
    }
    if (std.ascii.eqlIgnoreCase(sub, "FORBID")) {
        const info = svc.setAccountForbidden(target, true, &scratch) catch |err| {
            return self.failReply(conn, "ACCOUNT", accountAdminFailCode(err), "Could not forbid account");
        };
        return noticeAccountAdmin(self, conn, "FORBID", info);
    }
    if (std.ascii.eqlIgnoreCase(sub, "UNFORBID")) {
        const info = svc.setAccountForbidden(target, false, &scratch) catch |err| {
            return self.failReply(conn, "ACCOUNT", accountAdminFailCode(err), "Could not unforbid account");
        };
        return noticeAccountAdmin(self, conn, "UNFORBID", info);
    }
    if (std.ascii.eqlIgnoreCase(sub, "NOEXPIRE")) {
        const enabled = if (parsed.param_count >= 3)
            parseOnOff(p[2]) orelse return self.failReply(conn, "ACCOUNT", "INVALID_VALUE", "NOEXPIRE value must be on or off")
        else
            true;
        const info = svc.setAccountNoExpire(target, enabled, &scratch) catch |err| {
            return self.failReply(conn, "ACCOUNT", accountAdminFailCode(err), "Could not update account");
        };
        return noticeAccountAdmin(self, conn, if (enabled) "NOEXPIRE on" else "NOEXPIRE off", info);
    }
    if (std.ascii.eqlIgnoreCase(sub, "INFO")) {
        const info = svc.adminAccountInfo(target) catch |err| {
            return self.failReply(conn, "ACCOUNT", accountAdminFailCode(err), "No such account");
        };
        return noticeAccountAdmin(self, conn, "INFO", info);
    }

    try self.failReply(conn, "ACCOUNT", "INVALID_SUBCOMMAND", "Use SUSPEND, UNSUSPEND, FORBID, UNFORBID, NOEXPIRE, or INFO");
}

pub fn accountAdminFailCode(err: anyerror) []const u8 {
    return switch (err) {
        error.NotFound => "ACCOUNT_UNKNOWN",
        error.InvalidName => "BAD_ACCOUNT_NAME",
        error.BufferTooSmall => "TEMPORARILY_UNAVAILABLE",
        else => "TEMPORARILY_UNAVAILABLE",
    };
}

pub fn parseOnOff(value: []const u8) ?bool {
    if (std.ascii.eqlIgnoreCase(value, "on")) return true;
    if (std.ascii.eqlIgnoreCase(value, "off")) return false;
    return null;
}

pub fn noticeAccountAdmin(self: anytype, conn: *ConnState, action: []const u8, info: services_mod.AccountAdminInfo) !void {
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(
        &buf,
        ":{s} NOTICE {s} :ACCOUNT {s} {s} registered={} flags={d} suspended={} forbidden={} noexpire={}\r\n",
        .{
            self.serverName(),
            conn.session.displayName(),
            action,
            info.name.asSlice(),
            info.registered,
            info.flags,
            info.suspended(),
            info.forbidden(),
            info.noexpire(),
        },
    ) catch return;
    try appendToConn(conn, line);
}

/// `SASLINFO` — report the SASL mechanisms this server accepts and the
/// caller's current authentication state. Read-only; available to anyone.
pub fn handleSaslInfo(self: anytype, conn: *ConnState) !void {
    var mech_buf: [128]u8 = undefined;
    var mech_len: usize = 0;
    const password_ok = conn.session.password_sasl_allowed;
    if (password_ok and conn.session.sasl_plain != null) appendSaslInfoMech(&mech_buf, &mech_len, "PLAIN") catch return;
    if (conn.session.sasl_external != null) appendSaslInfoMech(&mech_buf, &mech_len, "EXTERNAL") catch return;
    if (password_ok and conn.session.sasl_scram256 != null and conn.session.sasl_server_nonce.len != 0) appendSaslInfoMech(&mech_buf, &mech_len, "SCRAM-SHA-256") catch return;
    if (password_ok and conn.session.sasl_scram512 != null and conn.session.sasl_server_nonce.len != 0) appendSaslInfoMech(&mech_buf, &mech_len, "SCRAM-SHA-512") catch return;
    if (password_ok and conn.session.sasl_scram512 != null and conn.session.sasl_server_nonce.len != 0 and conn.session.tls_exporter != null) appendSaslInfoMech(&mech_buf, &mech_len, "SCRAM-SHA-512-PLUS") catch return;
    if (conn.session.sasl_session_token != null) appendSaslInfoMech(&mech_buf, &mech_len, "SESSION-TOKEN") catch return;
    if (conn.session.sasl_oauthbearer != null) appendSaslInfoMech(&mech_buf, &mech_len, "OAUTHBEARER") catch return;
    if (conn.session.sasl_allow_anonymous) appendSaslInfoMech(&mech_buf, &mech_len, "ANONYMOUS") catch return;
    const mechs = if (mech_len == 0) "(none configured)" else mech_buf[0..mech_len];
    var buf: [default_reply_bytes]u8 = undefined;
    const m = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :SASL mechanisms: {s}\r\n", .{ self.serverName(), conn.session.displayName(), mechs }) catch return;
    try emitReplyLine(conn, m);
    var buf2: [default_reply_bytes]u8 = undefined;
    const status = if (conn.session.account()) |acct|
        std.fmt.bufPrint(&buf2, ":{s} NOTICE {s} :You are logged in as {s}\r\n", .{ self.serverName(), conn.session.displayName(), acct }) catch return
    else if (conn.session.sasl_guest)
        std.fmt.bufPrint(&buf2, ":{s} NOTICE {s} :You authenticated as an anonymous guest with no registered-account privileges\r\n", .{ self.serverName(), conn.session.displayName() }) catch return
    else
        std.fmt.bufPrint(&buf2, ":{s} NOTICE {s} :You are not logged in\r\n", .{ self.serverName(), conn.session.displayName() }) catch return;
    try emitReplyLine(conn, status);
}

pub fn issueSessionTokenNotice(self: anytype, conn: *ConnState, command: []const u8) !void {
    conn.session.sasl_issue_session_token = false;
    if (!conn.is_tls) {
        if (std.ascii.eqlIgnoreCase(command, "SESSIONTOKEN")) {
            var fail_buf: [default_reply_bytes]u8 = undefined;
            const fail = std.fmt.bufPrint(
                &fail_buf,
                "FAIL SESSIONTOKEN INSECURE_TRANSPORT :Session tokens require a secure connection\r\n",
                .{},
            ) catch return;
            try appendToConn(conn, fail);
        }
        return;
    }
    const svc = self.account_services orelse return self.failReply(conn, command, "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    const account = conn.session.account() orelse return self.failReply(conn, command, "NOT_LOGGED_IN", "Log in before requesting a session token");
    // Durable expiry and the SASL verifier share the Unix clock domain.
    // Refuse an unavailable clock before rotating any stored credential.
    const wall_ms = if (self.reactor) |r|
        r.wallMillis()
    else
        platform.realtimeMillisChecked() orelse return self.failReply(conn, command, "TOKEN_ISSUE_FAILED", "Could not issue session token");
    const now_unix = @divTrunc(wall_ms, 1000);
    if (now_unix <= 0) return self.failReply(conn, command, "TOKEN_ISSUE_FAILED", "Could not issue session token");
    // T09: issuance replaces the account's stored SASL session token, so it
    // is a credential rotation. Past the per-account budget the rotation is
    // held off and the current stored token stays valid.
    const churn_now = self.nowMs();
    lockSpin(&self.session_credential_churn_mu);
    const rotation_admit = self.session_credential_churn.admitRotation(account, churn_now);
    if (rotation_admit == .defer_ms) self.session_credential_churn.noteRefused();
    self.session_credential_churn_mu.unlock();
    switch (rotation_admit) {
        .allow => {},
        .defer_ms => |wait_ms| {
            var limit_buf: [default_reply_bytes]u8 = undefined;
            const reason = std.fmt.bufPrint(
                &limit_buf,
                "Session token rotation budget spent; the current token stays valid, retry in {d}s",
                .{@divTrunc(wait_ms + 999, 1000)},
            ) catch "Session token rotation budget spent; the current token stays valid";
            if (std.ascii.eqlIgnoreCase(command, "SESSIONTOKEN"))
                return self.failReply(conn, command, "RATE_LIMITED", reason);
            return self.warnReply(conn, command, "RATE_LIMITED", reason);
        },
    }
    const issued = svc.issueSessionToken(account, now_unix) catch return self.failReply(conn, command, "TOKEN_ISSUE_FAILED", "Could not issue session token");
    lockSpin(&self.session_credential_churn_mu);
    const rotation_within_budget = self.session_credential_churn.noteRotation(account, churn_now);
    self.session_credential_churn_mu.unlock();
    if (!rotation_within_budget) srvLog("onyx-server: session token rotation committed past the per-account churn budget\n", .{});
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(
        &buf,
        ":{s} NOTICE {s} :SESSIONTOKEN {s} {s} expires={d}\r\n",
        .{ self.serverName(), conn.session.displayName(), issued.account.asSlice(), issued.tokenSlice(), issued.expires_unix },
    ) catch return;
    try appendToConn(conn, line);
}

pub fn handleSessionToken(self: anytype, conn: *ConnState) !void {
    try issueSessionTokenNotice(self, conn, "SESSIONTOKEN");
}

pub fn sessionHasStrongPossessionFactor(self: anytype, conn: *const ConnState, account: []const u8) bool {
    return conn.session.auth_factor == .passkey or
        (conn.session.auth_factor == .external and sessionCertVerifiedFor(self, conn, account));
}

pub fn verifyCredentialEnrollStepUp(
    self: anytype,
    conn: *ConnState,
    svc: *services_mod.Services,
    account: []const u8,
    password_opt: ?[]const u8,
    totp_opt: ?[]const u8,
    cmd_name: []const u8,
    usage: []const u8,
) !bool {
    if (svc.accountAuthBlocked(account)) {
        try self.failReply(conn, cmd_name, "ACCOUNT_BLOCKED", "Account is suspended or forbidden");
        return false;
    }
    if (sessionHasStrongPossessionFactor(self, conn, account)) return true;
    if (svc.operStepUpRequired(account)) {
        try self.failReply(conn, cmd_name, "STEPUP_REQUIRED", "Operator step-up requires an existing passkey or bound client certificate before enrolling new credentials");
        return false;
    }
    const info = svc.accountInfo(account) catch {
        try self.failReply(conn, cmd_name, "ACCOUNT_REQUIRED", "Account is not registered");
        return false;
    };
    if ((info.account_info.flags & services_mod.account_flag_passkey_only) != 0) {
        try self.failReply(conn, cmd_name, "STEPUP_REQUIRED", "Passkey-only account requires an existing passkey or bound client certificate before enrolling new credentials");
        return false;
    }
    if (loginLockedFor(self, conn, account)) |retry_ms| {
        try rejectLoginLocked(self, conn, retry_ms);
        return false;
    }
    const pw = password_opt orelse {
        try self.failReply(conn, cmd_name, "STEPUP_REQUIRED", usage);
        return false;
    };
    if (pw.len == 0) {
        try self.failReply(conn, cmd_name, "STEPUP_REQUIRED", usage);
        return false;
    }
    _ = svc.identifyAccount(account, pw) catch |err| switch (err) {
        error.AuthFailed, error.NotFound => {
            loginRecordFailure(self, conn, account);
            try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
            return false;
        },
        else => {
            try self.failReply(conn, cmd_name, "TEMPORARILY_UNAVAILABLE", "Could not verify password");
            return false;
        },
    };
    if (self.totpRequired(account)) {
        if (!conn.is_tls) {
            try self.failReply(conn, cmd_name, "INSECURE_TRANSPORT", "Enrolling credentials on a 2FA-protected account requires TLS");
            return false;
        }
        const now_s = totpUnixSecondsChecked() orelse {
            try self.failReply(conn, cmd_name, "TEMPORARILY_UNAVAILABLE", "System clock unavailable");
            return false;
        };
        _ = self.totpActiveForAccount(account);
        const code = totp_opt orelse "";
        const ok = code.len != 0 and (self.totp.verify(account, code, now_s) catch .bad_code) == .ok;
        if (!ok) {
            loginRecordFailure(self, conn, account);
            try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
            return false;
        }
    }
    loginRecordSuccess(self, conn, account);
    return true;
}

/// `CERTADD [<current-password> [<2fa-code>]]` — bind the TLS client-certificate
/// fingerprint presented on this connection to the caller's logged-in account,
/// enabling future password-less SASL EXTERNAL logins. Requires step-up auth
/// (current password + TOTP if enrolled, or an already-strong `.passkey`/`.external` session).
pub fn handleCertAdd(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.authenticationAvailable())
        return self.failReply(conn, "CERTADD", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    const svc = self.account_services orelse return self.failReply(conn, "CERTADD", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    const account = conn.session.account() orelse return self.failReply(conn, "CERTADD", "NOT_LOGGED_IN", "Log in before binding a certificate");
    const fp = conn.session.tls_certfp orelse return self.failReply(conn, "CERTADD", "NO_CLIENT_CERT", "No TLS client certificate presented on this connection");
    const p = parsed.paramSlice();
    const pw_opt: ?[]const u8 = if (p.len >= 1) p[0] else null;
    const totp_opt: ?[]const u8 = if (p.len >= 2) p[1] else null;
    if (!try verifyCredentialEnrollStepUp(
        self,
        conn,
        svc,
        account,
        pw_opt,
        totp_opt,
        "CERTADD",
        "Supply your current password (and TOTP code if enabled): CERTADD <current-password> [<2fa-code>]",
    )) return;
    svc.bindCertfp(account, fp) catch return self.failReply(conn, "CERTADD", "CERT_ADD_FAILED", "Could not bind certificate");
    var buf: [default_reply_bytes]u8 = undefined;
    const m = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :Certificate fingerprint {s} bound to {s}\r\n", .{ self.serverName(), conn.session.displayName(), fp, account }) catch return;
    try emitReplyLine(conn, m);
}

pub fn handleCertList(self: anytype, conn: *ConnState) !void {
    const svc = self.account_services orelse return self.failReply(conn, "CERTLIST", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    const account = conn.session.account() orelse return self.failReply(conn, "CERTLIST", "NOT_LOGGED_IN", "Log in before listing certificates");
    var fps_buf: [16][]const u8 = undefined;
    const fps = svc.listCertfps(account, fps_buf[0..]) catch return self.failReply(conn, "CERTLIST", "CERT_LIST_FAILED", "Could not list certificates");
    if (fps.len == 0) {
        try self.noticeTo(conn, "CERTLIST: no certificate fingerprints bound");
        return;
    }
    for (fps) |fp| {
        var buf: [default_reply_bytes]u8 = undefined;
        const m = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :CERTLIST {s}\r\n", .{ self.serverName(), conn.session.displayName(), fp }) catch return;
        try emitReplyLine(conn, m);
    }
}

pub fn handleCertDel(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.authenticationAvailable())
        return self.failReply(conn, "CERTDEL", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    const svc = self.account_services orelse return self.failReply(conn, "CERTDEL", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    const account = conn.session.account() orelse return self.failReply(conn, "CERTDEL", "NOT_LOGGED_IN", "Log in before deleting a certificate");
    if (parsed.param_count < 1) {
        try self.failReply(conn, "CERTDEL", "NEED_MORE_PARAMS", "Usage: CERTDEL <fingerprint>");
        return;
    }
    const fp = parsed.paramSlice()[0];
    svc.deleteCertfp(account, fp) catch |err| {
        const code: []const u8 = switch (err) {
            error.Forbidden => "CERT_NOT_OWNED",
            error.NotFound => "CERT_NOT_FOUND",
            else => "CERT_DEL_FAILED",
        };
        return self.failReply(conn, "CERTDEL", code, "Certificate fingerprint is not bound to your account");
    };
    var buf: [default_reply_bytes]u8 = undefined;
    const m = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :Certificate fingerprint {s} removed from {s}\r\n", .{ self.serverName(), conn.session.displayName(), fp, account }) catch return;
    try emitReplyLine(conn, m);
}
