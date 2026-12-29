// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! In-process IRC services over OroStore with typed results and no IRC I/O.
const std = @import("std");
const builtin = @import("builtin");

const argon2_kdf = @import("../crypto/argon2_kdf.zig");
const sign = @import("../crypto/sign.zig");
const store_mod = @import("store.zig");
const store_contracts = @import("store/contracts.zig");
const channel_prop_durable = @import("channel_prop_durable.zig");
const toml = @import("../proto/toml.zig");
const scram_store_mod = @import("scram_store.zig");
const sasl = @import("../proto/sasl.zig");
const sasl_scram512 = @import("../proto/sasl_scram512_server.zig");
const certfp_bind_mod = @import("certfp_bind.zig");
const account_verify = @import("account_verify.zig");
const webauthn_creds = @import("webauthn_creds.zig");
const durable_credential_props = @import("durable_credential_props.zig");
const durable_oper_authority = @import("durable_oper_authority.zig");
const durable_oper_authority_boot = @import("durable_oper_authority_boot.zig");
const oper_session_provenance = @import("oper_session_provenance.zig");
const ocg2_reconcile_schedule = @import("ocg2_reconcile_schedule.zig");
const ocg2_reconcile_workset = @import("ocg2_reconcile_workset.zig");
const key_transparency = @import("key_transparency.zig");
const key_transparency_store = @import("key_transparency_store.zig");
const entity_prop_event = @import("../proto/entity_prop_event.zig");
const e2ee_policy = @import("../proto/e2ee_policy.zig");
const oper_cred_share = @import("../proto/oper_cred_share.zig");
const node_identity_mod = @import("node_identity.zig");
const node_short_id_mod = @import("../crypto/node_short_id.zig");
const mmr = @import("../substrate/merkle_mountain_range.zig");
const rwlock = @import("../substrate/rwlock.zig");
const svc_enforce = @import("svc_enforce.zig");
const svc_acclist = @import("svc_acclist.zig");
const svc_akick = @import("svc_akick.zig");
const svc_chanbadwords = @import("svc_chanbadwords.zig");
const webpush_mod = @import("webpush.zig");
const delivery_authority = @import("delivery_authority.zig");

/// Private post-copy test hook. Production callers pass null; tests use it to
/// deterministically merge a successor between detached crypto and the exact
/// latest-tuple recheck without exposing a production race-control API.
const AfterCopyHook = struct {
    callback: *const fn (*anyopaque) void,
    context: *anyopaque,
};

fn ocg2ReconcileAccountCanonical(account: []const u8) bool {
    if (account.len == 0 or account.len > durable_oper_authority.max_account_len) return false;
    for (account) |byte| {
        const ok = (byte >= 'a' and byte <= 'z') or
            (byte >= '0' and byte <= '9') or
            byte == '_' or byte == '.' or byte == '-';
        if (!ok) return false;
    }
    return true;
}

fn ocg2ReconcileExpectedValid(expected: ocg2_reconcile_workset.BaselineEntry, now_ms: u64) bool {
    if (expected.account_len == 0 or expected.account_len > expected.account_buf.len or
        expected.account_len > durable_oper_authority.max_account_len)
        return false;
    if (!ocg2ReconcileAccountCanonical(expected.account_buf[0..expected.account_len])) return false;
    if (expected.revision == 0) return false;
    const live = expected.phase == .not_yet_valid or expected.phase == .active;
    const terminal = expected.phase == .expired or expected.phase == .tombstone or expected.phase == .equivocation;
    if (live) {
        const deadline = expected.next_transition_ms orelse return false;
        return deadline > now_ms;
    }
    if (terminal) return expected.next_transition_ms == null;
    return false;
}

fn ocg2ReconcileIdentityMatches(
    expected: ocg2_reconcile_workset.BaselineEntry,
    hint: ocg2_reconcile_schedule.ReinspectHint,
) bool {
    if (expected.account_len != hint.account_len) return false;
    if (!std.mem.eql(
        u8,
        expected.account_buf[0..expected.account_len],
        hint.account_buf[0..hint.account_len],
    )) return false;
    if (expected.revision != hint.revision) return false;
    if (!std.mem.eql(u8, &expected.digest, &hint.digest)) return false;
    if (!std.mem.eql(u8, &expected.wire_sha256, &hint.wire_sha256)) return false;
    if (expected.phase != hint.phase) return false;
    if (expected.next_transition_ms) |left| {
        return if (hint.next_transition_ms) |right| left == right else false;
    }
    return hint.next_transition_ms == null;
}

fn ocg2ReconcileLiveMatchesCopy(
    state: *durable_oper_authority.State,
    availability_epoch: u64,
    current_epoch: u64,
    state_identity: *durable_oper_authority.State,
    account: []const u8,
    copy: *const durable_oper_authority.TransactionCopy,
) bool {
    if (state != state_identity or !state.servingAvailable() or current_epoch != availability_epoch)
        return false;
    const latest = state.latest(account) orelse return false;
    var live_sha: [durable_oper_authority.digest_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(latest.wire, &live_sha, .{});
    const authority = state.authority();
    return latest.revision == copy.revision and
        latest.kind == copy.kind and
        latest.issued_ms == copy.issued_ms and
        latest.expiry_ms == copy.expiry_ms and
        latest.equivocation == copy.equivocation and
        std.mem.eql(u8, latest.account, copy.account()) and
        std.mem.eql(u8, &latest.digest, &copy.digest) and
        std.mem.eql(u8, &live_sha, &copy.wire_sha256) and
        std.mem.eql(u8, &latest.conflict_digest, &copy.conflict_digest) and
        authority.authority_node_id == copy.authority_node_id and
        std.mem.eql(u8, &authority.authority_pubkey, &copy.authority_pubkey) and
        std.mem.eql(u8, latest.wire, copy.signedWire());
}

pub const OroStore = store_mod.OroStore;
pub const ScramStore = scram_store_mod.ScramStore;

const account_max = 32;
const channel_max = 64;
const nick_max = 64;
const email_max = 96;
const mlock_max = 128;
const mask_max = 160;
const reason_max = 128;
const key_max = 256;
const record_max = 768;
const salt_len = 16;
const hash_len = 32;
const salt_hex_len = salt_len * 2;
const hash_hex_len = hash_len * 2;
const generation_len = 16;
const generation_hex_len = generation_len * 2;
pub const default_pbkdf2_rounds: u32 = 100_000;
/// Production OWASP Argon2id cost parameters (t=2, m=64 MiB, p=1).
pub const production_argon2_params: argon2_kdf.Params = argon2_kdf.default_params;
/// Default Argon2id cost parameters: reduced in unit test builds to keep the
/// test suite fast while production builds always use `production_argon2_params`.
pub const default_argon2_params: argon2_kdf.Params = if (builtin.is_test)
    .{ .t = 1, .m = 64, .p = 1 }
else
    production_argon2_params;
pub const default_password_min_len: usize = 8;
pub const default_password_max_len: usize = 512;
pub const password_policy_min_len_max: usize = 64;
pub const password_policy_max_len_min: usize = 64;
pub const password_policy_max_len: usize = 4096;

/// Runtime-tunable account/credential policy. Defaults preserve the historical
/// hardcoded behaviour; the orchestrator overlays the `[accounts]` TOML section
/// via `Config.applyToml` before constructing `Services`.
pub const Config = struct {
    /// PBKDF2-HMAC-SHA256 iteration count for legacy account password checks.
    pbkdf2_rounds: u32 = default_pbkdf2_rounds,
    /// Argon2id parameters for newly registered/rehashed account passwords.
    argon2_params: argon2_kdf.Params = default_argon2_params,
    /// Minimum length for newly registered or changed account passwords.
    password_min_len: usize = default_password_min_len,
    /// Maximum length for newly registered or changed account passwords.
    password_max_len: usize = default_password_max_len,

    /// Overlay `[accounts]` keys from a parsed TOML document onto `cfg`. Missing
    /// keys leave the current value untouched. Pure: no I/O, never fails.
    pub fn applyToml(cfg: *Config, doc: *const toml.Document) void {
        if (doc.getUint("accounts.pbkdf2_rounds")) |v| {
            if (v >= 1 and v <= std.math.maxInt(u32)) cfg.pbkdf2_rounds = @intCast(v);
        }
        var min_len = cfg.password_min_len;
        var max_len = cfg.password_max_len;
        if (doc.getUint("accounts.password_min_len")) |v| {
            if (v >= 1 and v <= password_policy_min_len_max) min_len = @intCast(v);
        }
        if (doc.getUint("accounts.password_max_len")) |v| {
            if (v >= password_policy_max_len_min and v <= password_policy_max_len) max_len = @intCast(v);
        }
        if (min_len <= max_len) {
            cfg.password_min_len = min_len;
            cfg.password_max_len = max_len;
        }
    }
};

const account_version = "A1";
const account_version_v2 = "A2";
const account_version_v3 = "A3";
const phc_max: usize = 128;
const channel_version = "C1";
const channel_version_v2 = "C2";
const access_version = "X1";
const akick_version = "K1";
const verify_version = "V1";
const ward_version = "W1";
const saccess_version = "S1";
const saccess_version_v2 = "S2";
const access_prefix = "chanaccess:";
const akick_prefix = "chanakick:";
const verify_prefix = "acctverify:";
const ward_prefix = "ward:";
const saccess_prefix = "saccess:";
const missing_account_salt: [salt_len]u8 = .{
    0x6d, 0x69, 0x7a, 0x75, 0x63, 0x68, 0x69, 0x2d,
    0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x73,
};
pub const session_token_prefix = "sst_";
pub const session_token_random_len: usize = 16;
pub const session_token_len: usize = session_token_prefix.len + session_token_random_len * 2;
pub const default_session_token_ttl_seconds: i64 = 30 * 24 * 60 * 60;

pub const channel_access_family = store_mod.Family.props;

const StorePutError = @typeInfo(@typeInfo(@TypeOf(OroStore.put)).@"fn".return_type.?).error_union.error_set;
const StoreDeleteError = @typeInfo(@typeInfo(@TypeOf(OroStore.delete)).@"fn".return_type.?).error_union.error_set;
const Pbkdf2Error = @typeInfo(@typeInfo(@TypeOf(std.crypto.pwhash.pbkdf2)).@"fn".return_type.?).error_union.error_set;

pub const ServiceError = StorePutError || StoreDeleteError || Pbkdf2Error || svc_akick.Error || error{
    NotFound,
    AuthFailed,
    Forbidden,
    AlreadyExists,
    InvalidName,
    InvalidChannel,
    InvalidRecord,
    InvalidPassword,
    InvalidValue,
    RandomUnavailable,
    BufferTooSmall,
};

comptime {
    if (@typeInfo(ServiceError).error_set.error_names == null) @compileError("ServiceError must remain concrete");
}

/// Optional integration hook for the daemon's UNDERTOW state.
pub const StateHook = struct {
    ptr: *anyopaque,
    create_channel: *const fn (ctx: *anyopaque, channel: []const u8) ServiceError!void,
    /// Optional: invoked when a channel registration is dropped, so the live
    /// world can clear the +r REGISTERED flag and let the channel become
    /// ephemeral again. Null hooks simply skip this notification.
    drop_channel: ?*const fn (ctx: *anyopaque, channel: []const u8) ServiceError!void = null,

    pub fn createChannel(self: StateHook, channel: []const u8) ServiceError!void {
        try self.create_channel(self.ptr, channel);
    }

    pub fn dropChannel(self: StateHook, channel: []const u8) ServiceError!void {
        if (self.drop_channel) |cb| try cb(self.ptr, channel);
    }
};

pub fn InlineText(comptime max_len: usize) type {
    return struct {
        bytes: [max_len]u8 = @splat(0),
        len: u16 = 0,

        pub fn init(input: []const u8) error{StringTooLong}!@This() {
            if (input.len > max_len) return error.StringTooLong;
            var out = @This(){};
            if (input.len != 0) @memcpy(out.bytes[0..input.len], input);
            out.len = @intCast(input.len);
            return out;
        }

        pub fn empty() @This() {
            return .{};
        }

        pub fn asSlice(self: *const @This()) []const u8 {
            return self.bytes[0..self.len];
        }
    };
}

pub const AccountName = InlineText(account_max);
pub const ChannelName = InlineText(channel_max);
pub const NickName = InlineText(nick_max);
pub const Email = InlineText(email_max);
pub const Mlock = InlineText(mlock_max);
pub const Mask = InlineText(mask_max);
pub const Reason = InlineText(reason_max);

pub const AccessLevel = enum(u8) {
    voice = 10,
    op = 25,
    admin = 50,
    founder = 100,

    pub fn allows(self: AccessLevel, needed: AccessLevel) bool {
        return @backingInt(self) >= @backingInt(needed);
    }
};

pub const AccountSetField = union(enum) { email: []const u8, flags: u32, secure: bool, enforce: bool };
pub const ChannelSetField = union(enum) { flags: u32, mlock: []const u8 };
pub const AccessAction = enum { query, grant, revoke };
pub const AkickAction = enum { add, remove, query };
pub const AccountRef = struct { name: AccountName };

/// Opaque snapshot of the credential verified in the original password turn.
/// Password updates generate a new salt, invalidating a pending attachment.
pub const PasswordVerifierProof = struct {
    salt: [salt_len]u8 = @splat(0),
};
pub const ChannelRef = struct { name: ChannelName };

// ── Registered-channel boolean settings (CHANNEL SET) ───────────────────────
// Stored in the channel record's `flags` so they survive recreation. A fresh
// record has flags 0 (all off), which preserves the prior "unset" behavior.
/// TOPICLOCK: only channel ops / those with channel ACCESS may change the topic
/// (a registration-backed +t that holds even after the channel empties).
pub const channel_flag_topiclock: u32 = 1 << 0;
/// GUARD: keep the registered channel "open" — services hold it so its modes and
/// topic persist while empty (surfaced to the daemon to recreate/secure it).
pub const channel_flag_guard: u32 = 1 << 1;
/// PRIVATE: hide the channel from public listings (LIST / NAMES enumeration).
pub const channel_flag_private: u32 = 1 << 2;

pub const account_flag_suspended: u32 = 1 << 0;
pub const account_flag_forbidden: u32 = 1 << 1;
pub const account_flag_noexpire: u32 = 1 << 2;
/// Owner-settable nick-protection flags (NOT privileged). Stored so the bit
/// layout stays backward-compatible: a fresh/old account record has these 0,
/// which means "ENFORCE on, SECURE off" — exactly today's always-on behavior.
/// `enforce_off` is inverted (set = the owner opted OUT of auto-enforcement on
/// their registered nick) so default protection is preserved without a DB
/// format change. `secure` = recognize the account only via identify.
pub const account_flag_enforce_off: u32 = 1 << 3;
pub const account_flag_secure: u32 = 1 << 4;
/// Password, SCRAM, and the other password-derived mechanisms are refused.
/// Passkey login and a recovery-code password replacement stay available.
/// The generic ACCOUNTSET flags field cannot set or clear this bit.
pub const account_flag_passkey_only: u32 = 1 << 5;
/// Operator elevation stays closed to password, SCRAM, recovery, and session
/// tokens until a later passkey authentication. LOCK sets this with
/// `passkey_only`. Recovery clears `passkey_only` and leaves this set, so the
/// restored password is not an operator credential. A passkey sign-in clears
/// it only after `passkey_only` is already clear. ACCOUNTSET cannot touch it.
pub const account_flag_oper_stepup: u32 = 1 << 6;
pub const account_flags_privileged: u32 = account_flag_suspended | account_flag_forbidden | account_flag_noexpire;
const account_flags_sticky: u32 = account_flag_passkey_only | account_flag_oper_stepup;

/// How long a SUCCESSOR SET waits before it replaces the armed successor.
/// CLEAR during the wait cancels the replacement. A drop during the wait
/// still hands the channel to the already-armed successor.
pub const successor_hold_ms: u64 = 10 * 60 * 1000;

pub const login_audit_cap: usize = 8;
const login_audit_prefix = "lga\x00";
const login_audit_record_len: usize = 19;
const login_audit_key_max: usize = login_audit_prefix.len + account_max;
const login_audit_blob_max: usize = login_audit_cap * login_audit_record_len;

pub const LoginMechanism = enum(u8) {
    password = 1,
    scram = 2,
    external = 3,
    passkey = 4,
    recovery = 5,
    oauth = 6,
    token = 7,

    pub fn label(self: LoginMechanism) []const u8 {
        return switch (self) {
            .password => "password",
            .scram => "scram",
            .external => "external",
            .passkey => "passkey",
            .recovery => "recovery",
            .oauth => "oauth",
            .token => "token",
        };
    }
};

pub const LoginTls = enum(u8) {
    unknown = 0,
    clear = 1,
    tls = 2,

    pub fn label(self: LoginTls) []const u8 {
        return switch (self) {
            .unknown => "unknown",
            .clear => "clear",
            .tls => "tls",
        };
    }
};

pub const LoginAuditEntry = struct {
    at_ms: u64 = 0,
    mechanism: LoginMechanism = .password,
    tls: LoginTls = .unknown,
    certfp_prefix: [8]u8 = @splat(0),
    certfp_len: u8 = 0,
};

pub const AccountInfo = struct {
    name: AccountName,
    email: Email = Email.empty(),
    email_verified: bool = false,
    flags: u32 = 0,
};

pub const AccountAdminInfo = struct {
    name: AccountName,
    email: Email = Email.empty(),
    email_verified: bool = false,
    flags: u32 = 0,
    registered: bool = false,

    pub fn suspended(self: AccountAdminInfo) bool {
        return (self.flags & account_flag_suspended) != 0;
    }

    pub fn forbidden(self: AccountAdminInfo) bool {
        return (self.flags & account_flag_forbidden) != 0;
    }

    pub fn noexpire(self: AccountAdminInfo) bool {
        return (self.flags & account_flag_noexpire) != 0;
    }
};

pub const ChannelInfo = struct {
    name: ChannelName,
    founder: AccountName,
    flags: u32 = 0,
    mlock: Mlock = Mlock.empty(),
};

pub const GhostInfo = struct {
    account: AccountName,
    nick: NickName,
};

pub const SessionTokenIssue = struct {
    account: AccountName,
    token: [session_token_len]u8,
    expires_unix: i64,

    pub fn tokenSlice(self: *const SessionTokenIssue) []const u8 {
        return self.token[0..];
    }
};

pub const AccessInfo = struct {
    channel: ChannelName,
    account: AccountName,
    level: AccessLevel,
};

pub const AkickInfo = struct {
    channel: ChannelName,
    mask: Mask,
    setter: AccountName,
    reason: Reason = Reason.empty(),
};

pub const EmailVerifyResult = enum {
    verified,
    expired,
    no_pending,
    bad_token,
    locked,
};

pub const default_verify_max_attempts: u32 = 5;

pub const ReplayWard = struct {
    match: []const u8,
    pattern: []const u8,
    scope: []const u8,
    action: []const u8,
    reason: []const u8,
    setter: []const u8,
    created_ms: i64,
    expires_ms: i64,
};

/// Server-level IRCX ACCESS (SACCESS) entry as carried across the persistence
/// boundary. Fields borrow from caller-owned buffers / decoded WAL values.
pub const ReplaySaccess = struct {
    /// Entry-type token: DENY / GAG / GRANT / NOCHANNEL / NONICK.
    entry_type: []const u8,
    mask: []const u8,
    duration: u64 = 0,
    expires_at: u64 = 0,
    reason: []const u8 = "",
};

pub const LiveReplaySummary = struct {
    channels: usize = 0,
    mlocks: usize = 0,
    akicks: usize = 0,
    wards: usize = 0,
    saccesses: usize = 0,
};

pub const LiveReplaySink = struct {
    ptr: *anyopaque,
    channel: *const fn (ctx: *anyopaque, channel: []const u8, mlock: []const u8) ServiceError!void,
    akick: ?*const fn (ctx: *anyopaque, channel: []const u8, mask: []const u8, reason: []const u8, setter: []const u8) ServiceError!void = null,
    ward: ?*const fn (ctx: *anyopaque, ward: ReplayWard) ServiceError!void = null,
    saccess: ?*const fn (ctx: *anyopaque, entry: ReplaySaccess) ServiceError!void = null,
};

pub const CommandResult = union(enum) {
    registered_account: AccountRef,
    identified: AccountRef,
    dropped_account: AccountRef,
    ghosted: GhostInfo,
    set_account: AccountInfo,
    account_info: AccountInfo,
    registered_channel: ChannelInfo,
    dropped_channel: ChannelRef,
    channel_info: ChannelInfo,
    access: AccessInfo,
    access_revoked: AccessInfo,
    akick: AkickInfo,
    akick_removed: AkickInfo,
    set_channel: ChannelInfo,
};

const PasswordVerifier = union(enum) {
    pbkdf2: struct {
        salt: [salt_len]u8,
        hash: [hash_len]u8,
    },
    argon2id: InlineText(phc_max),
};

const AccountRecord = struct {
    name: AccountName,
    verifier: PasswordVerifier,
    email: Email = Email.empty(),
    email_verified: bool = false,
    flags: u32 = 0,

    fn verifierSalt(self: AccountRecord) [salt_len]u8 {
        return switch (self.verifier) {
            .pbkdf2 => |p| p.salt,
            .argon2id => |phc| blk: {
                var digest: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(phc.asSlice(), &digest, .{});
                break :blk digest[0..salt_len].*;
            },
        };
    }

    fn allowsPasswordLogin(self: AccountRecord) bool {
        return (self.flags & (account_flag_suspended | account_flag_forbidden | account_flag_passkey_only)) == 0;
    }

    fn info(self: AccountRecord) AccountInfo {
        return .{ .name = self.name, .email = self.email, .email_verified = self.email_verified, .flags = self.flags };
    }

    fn adminInfo(self: AccountRecord) AccountAdminInfo {
        return .{ .name = self.name, .email = self.email, .email_verified = self.email_verified, .flags = self.flags, .registered = true };
    }
};

const ChannelRecord = struct {
    name: ChannelName,
    founder: AccountName,
    generation: [generation_len]u8,
    flags: u32 = 0,
    mlock: Mlock = Mlock.empty(),

    fn info(self: ChannelRecord) ChannelInfo {
        return .{ .name = self.name, .founder = self.founder, .flags = self.flags, .mlock = self.mlock };
    }
};

const AccessRecord = struct {
    channel: ChannelName,
    account: AccountName,
    generation: [generation_len]u8,
    level: AccessLevel,

    fn info(self: AccessRecord) AccessInfo {
        return .{ .channel = self.channel, .account = self.account, .level = self.level };
    }
};

const AkickRecord = struct {
    channel: ChannelName,
    mask: Mask,
    generation: [generation_len]u8,
    setter: AccountName,
    reason: Reason = Reason.empty(),

    fn info(self: AkickRecord) AkickInfo {
        return .{ .channel = self.channel, .mask = self.mask, .setter = self.setter, .reason = self.reason };
    }
};

pub const Services = struct {
    store: *OroStore,
    /// Set only by the closed StateContext factory. That factory retains this
    /// entire Services object privately; no bound Services/Store pointer leaves
    /// its opaque named-dispatch loan. Core installation remains separate.
    bound_state_context: ?*delivery_authority.StateContext = null,
    state: ?StateHook = null,
    cfg: Config = .{},
    /// Optional SCRAM-SHA-256 credential mirror. When set, account registration
    /// additionally derives and stores `{salt, iters, StoredKey, ServerKey}` so
    /// the daemon can advertise and complete SCRAM-SHA-256. PLAIN remains the
    /// source of truth in the persistent account record; this is an in-memory
    /// companion (see scram_store.zig). Null leaves SCRAM unprovisioned, exactly
    /// matching the historical PLAIN-only behaviour.
    scram: ?*ScramStore = null,
    /// Optional account ⇄ TLS certfp bindings, backing SASL EXTERNAL (CERTADD).
    /// In-memory companion (see certfp_bind.zig); null = EXTERNAL has nothing to
    /// match and fails closed.
    certfp_binds: ?*certfp_bind_mod.CertfpBindStore = null,
    /// Optional node-local observational history for credential facts.
    /// The log must outlive `self`. CERTFP/WebAuthn/E2EE/identity PROP
    /// mutations stay successful when an observational append is unavailable.
    /// A corrupt log stays fail-closed (`unusable`); it is never treated as
    /// current or authoritative device/identity state.
    key_transparency: ?*key_transparency.KeyTransparencyLog = null,
    /// Borrowed durable credential-property image. The owner restores the
    /// DPROP1 snapshot before attachment and must outlive `self`.
    durable_credential_props_state: ?*durable_credential_props.State = null,
    /// Borrowed inactive OCG2 durable authority. No runtime privilege consumer
    /// reads this pointer; it exists only for durable merge/revision APIs.
    durable_oper_authority_state: ?*durable_oper_authority.State = null,
    /// Monotonic security-state epoch. Successful record merges deliberately do
    /// not advance it, so detached reads may return their copied predecessor;
    /// every fail-closed availability transition does advance it.
    durable_oper_availability_epoch: u64 = 0,
    lock: rwlock.RwLock = .{},
    /// Zero uses the wall clock. A non-zero value is a millisecond clock for
    /// the successor hold and the login audit. Atomic so a live server test
    /// can publish it from another thread while the daemon reads it.
    clock_override_ms: std.atomic.Value(u64) = .init(0),

    pub fn init(store: *OroStore, state: ?StateHook) Services {
        return .{ .store = store, .state = state };
    }

    pub fn initWithConfig(store: *OroStore, state: ?StateHook, cfg: Config) Services {
        return .{ .store = store, .state = state, .cfg = cfg };
    }

    /// Compatibility for legacy source helpers only. Bound owners must use
    /// named operations under their original lock; they cannot acquire the
    /// leased Store through this accessor.
    pub fn legacyStore(self: *Services) error{BoundStateRequiresTransaction}!*OroStore {
        if (self.bound_state_context != null) return error.BoundStateRequiresTransaction;
        return self.store;
    }

    /// An ambiguous durable write requires a cold reopen before any new
    /// authentication. The live predecessor cannot establish which TOTP policy
    /// crossed the storage boundary. Existing client attachments are unaffected.
    pub fn authenticationAvailable(self: *const Services) bool {
        @constCast(&self.lock).lockShared();
        defer @constCast(&self.lock).unlockShared();
        return !self.store.preparedWritesPoisoned();
    }

    /// Attach a SCRAM credential mirror. Accounts registered after this call
    /// gain SCRAM-SHA-256 material; the store must outlive `self`.
    pub fn attachScramStore(self: *Services, scram: *ScramStore) void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        self.scram = scram;
        // The gate reads account flags and must not take the SCRAM lock.
        // attach holds this services lock first, then publishes the pointer.
        scram.password_gate = .{ .ptr = self, .allowed = scramPasswordGate };
    }

    /// True only when the account's current durable SCRAM verifier (for the
    /// fingerprint's algorithm) recomputes to exactly `expected`. Consulted
    /// at SASL bind time so a credential rotation mid-exchange cannot bind
    /// the session to a verifier that was never proved. Fails closed when
    /// no SCRAM store is attached or the account has no such verifier.
    pub fn scramCredentialMatches(self: *Services, account: []const u8, expected: sasl.ScramCredentialFingerprint) bool {
        const scram = blk: {
            self.lock.lockShared();
            defer self.lock.unlockShared();
            const key = accountKey(account) catch return false;
            if (self.store.family(.accounts).get(key.asSlice()) == null) return false;
            break :blk self.scram;
        };
        const store = scram orelse return false;
        const current: ?sasl.ScramCredentialFingerprint = switch (expected.algorithm) {
            .sha256 => if (store.lookup(account)) |rec|
                sasl.fingerprintScramCredential(.sha256, rec.salt, rec.iterations, &rec.stored_key, &rec.server_key)
            else
                null,
            .sha512 => if (store.lookup512(account)) |rec|
                sasl.fingerprintScramCredential(.sha512, rec.salt, rec.iterations, &rec.stored_key, &rec.server_key)
            else
                null,
        };
        const got = current orelse return false;
        if (got.algorithm != expected.algorithm) return false;
        return std.crypto.timing_safe.eql([std.crypto.hash.sha2.Sha256.digest_length]u8, got.digest, expected.digest);
    }

    fn scramPasswordGate(ptr: *anyopaque, account: []const u8) bool {
        const self: *Services = @ptrCast(@alignCast(ptr));
        return self.passwordMechanismsAllowed(account);
    }

    fn servicesNowMs(self: *const Services) u64 {
        const override = self.clock_override_ms.load(.acquire);
        if (override != 0) return override;
        const wall = std.Io.Clock.real.now(self.store.io).toMilliseconds();
        if (wall <= 0) return 0;
        return @intCast(wall);
    }

    /// False when the account has refused password-derived mechanisms.
    /// A missing account returns true so the caller keeps its ordinary
    /// unknown-account behavior.
    pub fn passwordMechanismsAllowed(self: *Services, account: []const u8) bool {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        const record = self.loadAccount(account) catch return true;
        return (record.flags & account_flag_passkey_only) == 0;
    }

    /// Attach the account ⇄ certfp binding store (for SASL EXTERNAL / CERTADD).
    /// The store must outlive `self`.
    pub fn attachCertfpBinds(self: *Services, binds: *certfp_bind_mod.CertfpBindStore) void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        self.certfp_binds = binds;
    }

    /// Attach the account credential transparency log and restore any durable
    /// `kt1:` records from the services OroStore. A corrupt or truncated store
    /// marks the log unusable; it is never overwritten with a fresh empty root.
    pub fn attachKeyTransparencyLog(self: *Services, log: *key_transparency.KeyTransparencyLog) void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        self.key_transparency = log;
        key_transparency_store.restore(self.store, log) catch {};
    }

    /// Attach an already-restored DPROP1 image. Services borrows the state;
    /// ownership and destruction remain with the daemon lifecycle.
    pub fn attachDurableCredentialProps(self: *Services, state: *durable_credential_props.State) void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        self.durable_credential_props_state = state;
    }

    pub const DurableOperActivationError = durable_oper_authority.Error || error{
        AlreadyActive,
        AuthorityUnavailable,
        MissingDurableMarker,
        MissingDurableSnapshot,
        DurableSnapshotMismatch,
    };

    /// Attach only a state restored or cold-initialized from this exact
    /// Services OroStore. Services borrows the state; the process owner must
    /// keep it alive until after Services is no longer reachable.
    pub fn activateDurableOperAuthority(
        self: *Services,
        state: *durable_oper_authority.State,
    ) DurableOperActivationError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        if (self.durable_oper_authority_state != null) return error.AlreadyActive;
        // An exact but not-yet-reserved image is attachable solely so the
        // inactive reservation API can cross its first durable cut.  A state
        // that was already authorized and then poisoned remains fatal.
        if (!state.servingAvailable() and state.securityTimeAuthorized())
            return error.AuthorityUnavailable;
        const marker = self.store.get(.props, durable_oper_authority.marker_key) orelse
            return error.MissingDurableMarker;
        try durable_oper_authority.validateMarker(marker, state.authority());
        const durable_snapshot = self.store.get(.props, durable_oper_authority.snapshot_key) orelse
            return error.MissingDurableSnapshot;
        if (state.snapshot().len == 0 or !std.mem.eql(u8, state.snapshot(), durable_snapshot))
            return error.DurableSnapshotMismatch;
        self.durable_oper_authority_state = state;
    }

    fn attachDurableOperAuthorityForTest(self: *Services, state: *durable_oper_authority.State) void {
        if (!state.securityTimeAuthorized()) {
            var reservation = state.prepareSecurityTimeReservation(0, 1_000_000_000) catch unreachable;
            reservation.update.commitInto(state);
        }
        self.durable_oper_authority_state = state;
    }

    fn attachInactiveDurableOperAuthorityForTest(self: *Services, state: *durable_oper_authority.State) void {
        self.durable_oper_authority_state = state;
    }

    fn markDurableOperUnavailableLocked(
        self: *Services,
        state: *durable_oper_authority.State,
    ) void {
        state.markUnavailable();
        self.durable_oper_availability_epoch = std.math.add(
            u64,
            self.durable_oper_availability_epoch,
            1,
        ) catch std.math.maxInt(u64);
    }

    fn markDurableOperUnavailableForTest(self: *Services) void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        const state = self.durable_oper_authority_state orelse return;
        self.markDurableOperUnavailableLocked(state);
    }

    pub const DurableOperLookup = oper_session_provenance.DurableOperLookup;
    pub const DurableOperGrantCopy = oper_session_provenance.DurableOperGrantCopy;
    pub const DurableOperTransactionCopy = durable_oper_authority.TransactionCopy;

    /// Exact copied durable transaction state.  The terminal variants carry
    /// the same fixed-buffer identity as `.active`; none is a runtime grant.
    pub const DurableOperTransaction = union(enum) {
        disabled,
        unavailable,
        absent,
        active: DurableOperTransactionCopy,
        tombstone: DurableOperTransactionCopy,
        equivocation: DurableOperTransactionCopy,
    };

    /// Inspect the durable OCG2 authority image under the Services read lock.
    /// Every successful grant result is copied into fixed inline storage before
    /// the lock is released; callers never receive a borrowed RecordView or
    /// durable-state slice. OCG2 remains an inactive authority image: this API
    /// only reports typed state for the Step 5 reconciler.
    pub fn inspectDurableOperAuthority(
        self: *Services,
        account: []const u8,
        now_ms: u64,
    ) oper_session_provenance.DurableOperLookup {
        return self.inspectDurableOperAuthorityInner(account, now_ms, null);
    }

    /// Inspect the exact latest durable transaction, including terminal
    /// tombstone/equivocation identities.  The returned copy owns no borrowed
    /// slices and is safe after the Services read lock is released.  This API
    /// is diagnostic only; it does not participate in session authorization.
    pub fn inspectDurableOperTransaction(
        self: *Services,
        account: []const u8,
        now_ms: u64,
    ) DurableOperTransaction {
        return self.inspectDurableOperTransactionInner(account, now_ms, null);
    }

    /// Observation of one C4 expected durable identity.  This is not a grant,
    /// revoke, session, or persistence API.  Missing expected records are
    /// `authority_unavailable`, never absent.
    pub const DurableOperReconcileObservation = union(enum) {
        disabled,
        authority_unavailable,
        invalid_work,
        superseded,
        matched_not_yet_valid,
        matched_expired,
        matched_tombstone,
        matched_equivocation,
        matched_active: DurableOperGrantCopy,
    };

    /// Reinspect one C4 work item against the attached serving durable image.
    /// Validation of `work.expected` happens before any lock or state slice.
    /// Crypto and C3 classification run on a fixed copy outside the lock.
    pub fn inspectDurableOperReconcileWork(
        self: *Services,
        work: ocg2_reconcile_workset.WorkItem,
        security_now_ms: u64,
    ) DurableOperReconcileObservation {
        return self.inspectDurableOperReconcileWorkInner(work, security_now_ms, null);
    }

    comptime {
        const observe_info = @typeInfo(DurableOperReconcileObservation).@"union";
        const observe_tags = .{
            "disabled",
            "authority_unavailable",
            "invalid_work",
            "superseded",
            "matched_not_yet_valid",
            "matched_expired",
            "matched_tombstone",
            "matched_equivocation",
            "matched_active",
        };
        if (observe_info.field_names.len != observe_tags.len)
            @compileError("DurableOperReconcileObservation tags are frozen");
        for (observe_info.field_names, observe_info.field_types) |name, field_type| {
            var allowed = false;
            for (observe_tags) |tag| {
                if (std.mem.eql(u8, name, tag)) allowed = true;
            }
            if (!allowed) @compileError("DurableOperReconcileObservation carries an undeclared tag");
            if (std.mem.eql(u8, name, "matched_active")) {
                if (field_type != DurableOperGrantCopy)
                    @compileError("matched_active may only carry DurableOperGrantCopy");
            } else if (field_type != void) {
                @compileError("non-active reconcile observations must stay empty");
            }
        }

        const inspect_info = @typeInfo(@TypeOf(inspectDurableOperReconcileWork)).@"fn";
        if (inspect_info.param_types.len != 3)
            @compileError("inspectDurableOperReconcileWork has a fixed (self, work, now) surface");
        if (inspect_info.param_types[1] != ocg2_reconcile_workset.WorkItem)
            @compileError("inspectDurableOperReconcileWork consumes a C4 WorkItem by value");
        if (inspect_info.param_types[2] != u64)
            @compileError("inspectDurableOperReconcileWork takes caller-supplied security_now_ms");
        if (inspect_info.return_type != DurableOperReconcileObservation)
            @compileError("inspectDurableOperReconcileWork returns DurableOperReconcileObservation");
        for (inspect_info.param_types) |param_type| {
            if (param_type == std.mem.Allocator)
                @compileError("inspectDurableOperReconcileWork must stay allocation-free");
        }
    }

    fn inspectDurableOperReconcileWorkInner(
        self: *Services,
        work: ocg2_reconcile_workset.WorkItem,
        security_now_ms: u64,
        after_copy: ?AfterCopyHook,
    ) DurableOperReconcileObservation {
        if (!ocg2ReconcileExpectedValid(work.expected, security_now_ms)) return .invalid_work;
        const account = work.expected.account_buf[0..work.expected.account_len];

        var attempt: usize = 0;
        while (attempt < 2) : (attempt += 1) {
            var copy: durable_oper_authority.TransactionCopy = undefined;
            var state_identity: *durable_oper_authority.State = undefined;
            var availability_epoch: u64 = 0;
            var copied = false;

            {
                self.lock.lockShared();
                defer self.lock.unlockShared();
                const state = self.durable_oper_authority_state orelse return .disabled;
                if (!state.servingAvailable()) return .authority_unavailable;
                const record = state.latest(account) orelse return .authority_unavailable;
                if (durable_oper_authority.copyTransaction(state.authority(), record)) |exact| {
                    copy = exact;
                    state_identity = state;
                    availability_epoch = self.durable_oper_availability_epoch;
                    copied = true;
                } else if (attempt != 0) {
                    return .authority_unavailable;
                }
            }

            if (!copied) continue;
            if (after_copy) |hook| hook.callback(hook.context);

            var hint_slot: [1]ocg2_reconcile_schedule.ReinspectHint = undefined;
            const copies = [_]durable_oper_authority.TransactionCopy{copy};
            const classified = switch (ocg2_reconcile_schedule.build(&copies, security_now_ms, &hint_slot)) {
                .complete => hint_slot[0],
                .invalid, .insufficient_output => {
                    if (self.ocg2ReconcileCopyStillLive(account, &copy, state_identity, availability_epoch) or attempt != 0)
                        return .authority_unavailable;
                    continue;
                },
            };

            const identity_match = ocg2ReconcileIdentityMatches(work.expected, classified);
            var grant: ?DurableOperGrantCopy = null;
            if (identity_match and classified.phase == .active) {
                const public_key = std.crypto.sign.Ed25519.PublicKey.fromBytes(copy.authority_pubkey) catch {
                    if (self.ocg2ReconcileCopyStillLive(account, &copy, state_identity, availability_epoch) or attempt != 0)
                        return .authority_unavailable;
                    continue;
                };
                const fields = oper_cred_share.verifyOcg2(
                    copy.signedWire(),
                    public_key,
                    copy.authority_node_id,
                    security_now_ms,
                ) catch {
                    if (self.ocg2ReconcileCopyStillLive(account, &copy, state_identity, availability_epoch) or attempt != 0)
                        return .authority_unavailable;
                    continue;
                };
                if (!std.mem.eql(u8, fields.account, copy.account()) or
                    fields.revision != copy.revision or fields.kind != copy.kind or
                    fields.issued_ms != copy.issued_ms or fields.expiry_ms != copy.expiry_ms or
                    fields.authority_node_id != copy.authority_node_id or
                    !std.mem.eql(u8, &fields.authority_pubkey, &copy.authority_pubkey))
                {
                    if (self.ocg2ReconcileCopyStillLive(account, &copy, state_identity, availability_epoch) or attempt != 0)
                        return .authority_unavailable;
                    continue;
                }
                grant = DurableOperGrantCopy.copyFromVerified(
                    fields.account,
                    fields.class,
                    fields.title,
                    fields.privilege_bits,
                    copy.revision,
                    copy.digest,
                    copy.authority_node_id,
                    copy.authority_pubkey,
                    copy.issued_ms,
                    copy.expiry_ms,
                    copy.kind,
                    copy.equivocation,
                    copy.signedWire(),
                );
                if (grant == null) {
                    if (self.ocg2ReconcileCopyStillLive(account, &copy, state_identity, availability_epoch) or attempt != 0)
                        return .authority_unavailable;
                    continue;
                }
            }

            if (!self.ocg2ReconcileCopyStillLive(account, &copy, state_identity, availability_epoch)) {
                if (attempt == 0) continue;
                return .authority_unavailable;
            }
            if (!identity_match) return .superseded;
            return switch (classified.phase) {
                .not_yet_valid => .matched_not_yet_valid,
                .active => .{ .matched_active = grant.? },
                .expired => .matched_expired,
                .tombstone => .matched_tombstone,
                .equivocation => .matched_equivocation,
            };
        }
        return .authority_unavailable;
    }

    fn ocg2ReconcileCopyStillLive(
        self: *Services,
        account: []const u8,
        copy: *const durable_oper_authority.TransactionCopy,
        state_identity: *durable_oper_authority.State,
        availability_epoch: u64,
    ) bool {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        const state = self.durable_oper_authority_state orelse return false;
        return ocg2ReconcileLiveMatchesCopy(
            state,
            availability_epoch,
            self.durable_oper_availability_epoch,
            state_identity,
            account,
            copy,
        );
    }

    fn inspectDurableOperTransactionInner(
        self: *Services,
        account: []const u8,
        now_ms: u64,
        after_copy: ?AfterCopyHook,
    ) DurableOperTransaction {
        const canonical = canonicalAccount(account) catch return .absent;
        var attempt: usize = 0;
        while (attempt < 2) : (attempt += 1) {
            var account_buf: [durable_oper_authority.max_account_len]u8 = @splat(0);
            var wire_buf: [durable_oper_authority.max_wire_len]u8 = undefined;
            var wire_len: usize = 0;
            var revision: u64 = 0;
            var issued_ms: u64 = 0;
            var expiry_ms: u64 = 0;
            var digest: [durable_oper_authority.digest_len]u8 = undefined;
            var conflict_digest: [durable_oper_authority.digest_len]u8 = undefined;
            var kind: oper_cred_share.Ocg2Kind = .grant;
            var equivocation = false;
            var authority: durable_oper_authority.Config = undefined;
            var state_identity: *durable_oper_authority.State = undefined;
            var availability_epoch: u64 = 0;
            var status: enum { active, tombstone, equivocation } = .active;

            {
                self.lock.lockShared();
                defer self.lock.unlockShared();
                const state = self.durable_oper_authority_state orelse return .disabled;
                if (!state.servingAvailable()) return .unavailable;
                const record = state.latest(canonical.asSlice()) orelse return .absent;
                // A grant that is not effective is intentionally not exposed
                // as active.  Step5's lookup retains its richer expiry state.
                if (!record.equivocation and record.kind == .grant and !record.effective(now_ms)) return .absent;
                if (record.equivocation) {
                    status = .equivocation;
                } else if (record.kind == .tombstone) {
                    status = .tombstone;
                }
                if (record.account.len > account_buf.len or record.wire.len == 0 or record.wire.len > wire_buf.len)
                    return .unavailable;
                @memcpy(account_buf[0..record.account.len], record.account);
                wire_len = record.wire.len;
                @memcpy(wire_buf[0..wire_len], record.wire);
                revision = record.revision;
                issued_ms = record.issued_ms;
                expiry_ms = record.expiry_ms;
                digest = record.digest;
                conflict_digest = record.conflict_digest;
                kind = record.kind;
                equivocation = record.equivocation;
                authority = state.authority();
                state_identity = state;
                availability_epoch = self.durable_oper_availability_epoch;
            }

            if (after_copy) |hook| hook.callback(hook.context);

            const public_key = std.crypto.sign.Ed25519.PublicKey.fromBytes(authority.authority_pubkey) catch return .unavailable;
            // Terminal copies remain inspectable even after grant expiry.  Use
            // the signed issue time for structural verification in those
            // cases; active grants retain the caller's current-time check.
            const verify_now = if (status == .active) now_ms else issued_ms;
            const fields = oper_cred_share.verifyOcg2(wire_buf[0..wire_len], public_key, authority.authority_node_id, verify_now) catch return .unavailable;
            if (!std.mem.eql(u8, fields.account, account_buf[0..canonical.len]) or
                fields.revision != revision or fields.kind != kind or
                fields.issued_ms != issued_ms or fields.expiry_ms != expiry_ms or
                fields.authority_node_id != authority.authority_node_id or
                !std.mem.eql(u8, &fields.authority_pubkey, &authority.authority_pubkey))
                return .unavailable;

            var tuple_stable = false;
            {
                self.lock.lockShared();
                defer self.lock.unlockShared();
                const state = self.durable_oper_authority_state orelse return .unavailable;
                const latest = state.latest(canonical.asSlice()) orelse {
                    if (attempt == 0) continue;
                    return .unavailable;
                };
                tuple_stable = state == state_identity and state.servingAvailable() and
                    self.durable_oper_availability_epoch == availability_epoch and
                    latest.revision == revision and std.mem.eql(u8, &latest.digest, &digest) and
                    std.mem.eql(u8, &latest.conflict_digest, &conflict_digest) and
                    latest.kind == kind and latest.equivocation == equivocation and
                    latest.issued_ms == issued_ms and latest.expiry_ms == expiry_ms and
                    std.mem.eql(u8, latest.account, account_buf[0..canonical.len]) and
                    std.mem.eql(u8, latest.wire, wire_buf[0..wire_len]);
            }
            if (!tuple_stable) continue;

            const copy = durable_oper_authority.copyTransaction(authority, .{
                .account = account_buf[0..canonical.len],
                .revision = revision,
                .kind = kind,
                .issued_ms = issued_ms,
                .expiry_ms = expiry_ms,
                .digest = digest,
                .conflict_digest = conflict_digest,
                .equivocation = equivocation,
                .wire = wire_buf[0..wire_len],
            }) orelse return .unavailable;
            return switch (status) {
                .active => .{ .active = copy },
                .tombstone => .{ .tombstone = copy },
                .equivocation => .{ .equivocation = copy },
            };
        }
        return .unavailable;
    }

    fn inspectDurableOperAuthorityInner(
        self: *Services,
        account: []const u8,
        now_ms: u64,
        after_copy: ?AfterCopyHook,
    ) oper_session_provenance.DurableOperLookup {
        const canonical = canonicalAccount(account) catch return .absent;
        // Crypto is intentionally outside the Services lock.  At most one
        // retry is allowed after the exact latest-record tuple check; a second
        // instability fails closed instead of returning a predecessor grant.
        var attempt: usize = 0;
        while (attempt < 2) : (attempt += 1) {
            var wire_buf: [durable_oper_authority.max_wire_len]u8 = undefined;
            var wire_len: usize = 0;
            var authority_node_id: u64 = 0;
            var authority_pubkey: [std.crypto.sign.Ed25519.PublicKey.encoded_length]u8 = undefined;
            var revision: u64 = 0;
            var digest: [durable_oper_authority.digest_len]u8 = undefined;
            var issued_ms: u64 = 0;
            var expiry_ms: u64 = 0;
            var kind: oper_cred_share.Ocg2Kind = .grant;
            var equivocation = false;
            var state_identity: *durable_oper_authority.State = undefined;
            var availability_epoch: u64 = 0;

            {
                self.lock.lockShared();
                defer self.lock.unlockShared();
                const state = self.durable_oper_authority_state orelse return .disabled;
                if (!state.servingAvailable()) return .unavailable;
                state_identity = state;
                availability_epoch = self.durable_oper_availability_epoch;
                const record = state.latest(canonical.asSlice()) orelse return .absent;
                kind = record.kind;
                equivocation = record.equivocation;
                if (equivocation) return .equivocation;
                if (kind == .tombstone) return .tombstone;
                if (record.issued_ms > now_ms) return .not_yet_valid;
                if (now_ms >= record.expiry_ms) return .expired;
                if (record.wire.len > wire_buf.len) return .unavailable;
                const authority = state.authority();
                authority_node_id = authority.authority_node_id;
                authority_pubkey = authority.authority_pubkey;
                revision = record.revision;
                digest = record.digest;
                issued_ms = record.issued_ms;
                expiry_ms = record.expiry_ms;
                wire_len = record.wire.len;
                @memcpy(wire_buf[0..wire_len], record.wire);
            }

            if (after_copy) |hook| hook.callback(hook.context);

            const public_key = std.crypto.sign.Ed25519.PublicKey.fromBytes(authority_pubkey) catch return .unavailable;
            const fields = oper_cred_share.verifyOcg2(wire_buf[0..wire_len], public_key, authority_node_id, now_ms) catch return .unavailable;
            if (!std.mem.eql(u8, fields.account, canonical.asSlice()) or
                fields.kind != kind or fields.revision != revision or fields.issued_ms != issued_ms or
                fields.expiry_ms != expiry_ms or fields.authority_node_id != authority_node_id or
                !std.mem.eql(u8, &fields.authority_pubkey, &authority_pubkey))
                return .unavailable;

            var tuple_stable = false;
            {
                self.lock.lockShared();
                defer self.lock.unlockShared();
                const state = self.durable_oper_authority_state orelse return .unavailable;
                const latest = state.latest(canonical.asSlice()) orelse {
                    if (attempt == 0) continue;
                    return .unavailable;
                };
                tuple_stable = state == state_identity and state.servingAvailable() and
                    self.durable_oper_availability_epoch == availability_epoch and
                    latest.revision == revision and std.mem.eql(u8, &latest.digest, &digest) and latest.kind == kind and
                    latest.equivocation == equivocation and latest.issued_ms == issued_ms and
                    latest.expiry_ms == expiry_ms;
            }
            if (!tuple_stable) continue;

            const copy = oper_session_provenance.DurableOperGrantCopy.copyFromVerified(
                fields.account,
                fields.class,
                fields.title,
                fields.privilege_bits,
                revision,
                digest,
                authority_node_id,
                authority_pubkey,
                issued_ms,
                expiry_ms,
                kind,
                equivocation,
                wire_buf[0..wire_len],
            ) orelse return .unavailable;
            return .{ .active = copy };
        }
        return .unavailable;
    }

    pub const DurableOperPreadmission = enum { out_of_memory, invalid_record, capacity, busy, exhausted, store_failure };
    pub const DurableOperRestart = enum { ambiguous_store, fatal_store, fatal_state };
    pub const DurableOperMergeOutcome = union(enum) {
        disabled,
        unavailable,
        stale,
        replay,
        committed,
        equivocation_committed,
        preadmission: DurableOperPreadmission,
        restart_required: DurableOperRestart,
    };

    /// Persist one already-signed OCG2 authority record. Every state allocation,
    /// snapshot byte, and OroStore reservation precedes the durable cut.
    pub fn commitDurableOperRecord(self: *Services, wire: []const u8, now_ms: u64) DurableOperMergeOutcome {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        const state = self.durable_oper_authority_state orelse return .disabled;
        if (!state.servingAvailable()) return .unavailable;
        const prepared = state.prepareMerge(wire, now_ms) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.CapacityExceeded, error.BoundsExceeded => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.GenerationExhausted => .{ .preadmission = .exhausted },
            error.StateDestroyed => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .fatal_state };
            },
            else => .{ .preadmission = .invalid_record },
        };
        var update = switch (prepared) {
            .stale => return .stale,
            .replay => return .replay,
            .update => |value| value,
        };
        defer update.abort();
        var durable_put = self.store.preparePut(.props, durable_oper_authority.snapshot_key, update.snapshot()) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.RecordTooLarge => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.SequenceExhausted => .{ .preadmission = .exhausted },
            error.IoAmbiguous => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .ambiguous_store };
            },
            error.StorePoisoned => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .fatal_store };
            },
            else => .{ .preadmission = .store_failure },
        };
        defer durable_put.abort();
        durable_put.commit() catch |err| {
            self.markDurableOperUnavailableLocked(state);
            return switch (err) {
                error.IoAmbiguous => .{ .restart_required = .ambiguous_store },
                else => .{ .restart_required = .fatal_store },
            };
        };
        const disposition = update.disposition;
        if (!update.commitIntoChecked(state)) {
            self.markDurableOperUnavailableLocked(state);
            return .{ .restart_required = .fatal_state };
        }
        return if (disposition == .equivocation) .equivocation_committed else .committed;
    }

    pub const DurableOperRevisionOutcome = union(enum) {
        disabled,
        unavailable,
        committed: u64,
        preadmission: DurableOperPreadmission,
        restart_required: DurableOperRestart,
    };

    /// Stable public spelling for the restart/fail-closed taxonomy used by
    /// all inactive durable-authority cuts.
    pub const DurableOperRestartReason = DurableOperRestart;

    pub const DurableOperSecurityTimeResult = union(enum) {
        disabled,
        unavailable,
        committed: u64,
        preadmission: DurableOperPreadmission,
        restart_required: DurableOperRestartReason,
    };

    /// Runtime effective security time.  A missing reservation and a poisoned
    /// authority are both unavailable, while disabled remains distinguishable
    /// for callers that have not attached the inactive image.
    pub const DurableOperSecurityNow = union(enum) {
        disabled,
        unavailable,
        now: u64,
    };

    /// Persist a monotonically increasing security-time horizon.  The raw
    /// realtime sample must be covered by the requested horizon; all state and
    /// store allocations happen before the same durable cut used by OCG2
    /// records and revision floors.
    pub fn reserveDurableOperSecurityTime(
        self: *Services,
        raw_now_ms: u64,
        reserve_until_ms: u64,
    ) DurableOperSecurityTimeResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        const state = self.durable_oper_authority_state orelse return .disabled;
        if (!state.servingAvailable() and state.securityTimeAuthorized()) return .unavailable;
        if (reserve_until_ms < raw_now_ms or reserve_until_ms <= state.securityReservedUntil())
            return .{ .preadmission = .invalid_record };

        var prepared = state.prepareSecurityTimeReservation(raw_now_ms, reserve_until_ms) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.CapacityExceeded, error.BoundsExceeded => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.GenerationExhausted, error.ReservationOverflow => .{ .preadmission = .exhausted },
            error.ReservationNotExtended => .{ .preadmission = .invalid_record },
            error.StateDestroyed => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .fatal_state };
            },
            error.StateUnavailable => .unavailable,
            else => .{ .preadmission = .store_failure },
        };
        defer prepared.update.abort();

        var durable_put = self.store.preparePut(
            .props,
            durable_oper_authority.snapshot_key,
            prepared.update.snapshot(),
        ) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.RecordTooLarge => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.SequenceExhausted => .{ .preadmission = .exhausted },
            error.IoAmbiguous => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .ambiguous_store };
            },
            error.StorePoisoned => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .fatal_store };
            },
            else => .{ .preadmission = .store_failure },
        };
        defer durable_put.abort();
        durable_put.commit() catch |err| {
            self.markDurableOperUnavailableLocked(state);
            return switch (err) {
                error.IoAmbiguous => .{ .restart_required = .ambiguous_store },
                else => .{ .restart_required = .fatal_store },
            };
        };

        if (!prepared.update.commitIntoChecked(state)) {
            self.markDurableOperUnavailableLocked(state);
            return .{ .restart_required = .fatal_state };
        }
        return .{ .committed = reserve_until_ms };
    }

    /// Compute effective security time from a realtime sample plus elapsed
    /// monotonic duration, refusing to serve a value beyond the last durable
    /// reservation.  Callers must extend the reservation before crossing it.
    pub fn durableOperSecurityNow(
        self: *Services,
        raw_realtime_ms: u64,
        monotonic_elapsed_ms: u64,
    ) DurableOperSecurityNow {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        const state = self.durable_oper_authority_state orelse return .disabled;
        if (!state.servingAvailable() or !state.securityTimeAuthorized()) return .unavailable;
        const reserved_until_ms = state.securityReservedUntil();
        if (reserved_until_ms == 0) return .unavailable;
        const boot_effective_ms = if (state.security_clock_started)
            state.security_boot_effective_ms
        else
            @max(raw_realtime_ms, state.securityFloor());
        const elapsed_effective_ms = std.math.add(
            u64,
            boot_effective_ms,
            monotonic_elapsed_ms,
        ) catch return .unavailable;
        const effective_ms = @max(
            @max(state.security_last_effective_ms, elapsed_effective_ms),
            raw_realtime_ms,
        );
        if (effective_ms > reserved_until_ms) return .unavailable;
        if (!state.security_clock_started) {
            state.security_clock_started = true;
            state.security_boot_effective_ms = boot_effective_ms;
        }
        state.security_last_effective_ms = effective_ms;
        return .{ .now = effective_ms };
    }

    pub const durable_oper_security_horizon_renewal_threshold_ms: u64 =
        durable_oper_authority.security_horizon_renewal_threshold_ms;
    pub const durable_oper_security_horizon_window_ms: u64 =
        durable_oper_authority.security_horizon_window_ms;

    comptime {
        if (durable_oper_security_horizon_renewal_threshold_ms != 3_600_000)
            @compileError("S6-C2 renewal threshold is frozen at 3_600_000ms");
        if (durable_oper_security_horizon_window_ms != 90_000_000)
            @compileError("S6-C2 window is frozen at ocg2_max_ttl_ms + threshold");
        if (durable_oper_security_horizon_window_ms !=
            oper_cred_share.ocg2_max_ttl_ms + durable_oper_security_horizon_renewal_threshold_ms)
            @compileError("S6-C2 window must be TTL plus the renewal threshold");
    }

    pub const DurableOperSecurityHorizonCopy = struct {
        effective_now_ms: u64,
        security_floor_ms: u64,
        reserved_until_ms: u64,
        remaining_ms: u64,
    };

    pub const DurableOperSecurityHorizonResult = union(enum) {
        disabled,
        unavailable,
        current: DurableOperSecurityHorizonCopy,
        renewed: DurableOperSecurityHorizonCopy,
        preadmission: DurableOperPreadmission,
        restart_required: DurableOperRestartReason,
    };

    const ProjectedDurableOperSecurity = struct {
        boot_effective_ms: u64,
        effective_ms: u64,
    };

    fn projectDurableOperSecurityLocked(
        state: *const durable_oper_authority.State,
        raw_realtime_ms: u64,
        monotonic_elapsed_ms: u64,
    ) error{ FirstSampleRequiresZeroElapsed, ElapsedOverflow }!ProjectedDurableOperSecurity {
        if (!state.security_clock_started) {
            if (monotonic_elapsed_ms != 0) return error.FirstSampleRequiresZeroElapsed;
            const boot_effective_ms = @max(raw_realtime_ms, state.securityFloor());
            return .{
                .boot_effective_ms = boot_effective_ms,
                .effective_ms = boot_effective_ms,
            };
        }
        const elapsed_effective_ms = std.math.add(
            u64,
            state.security_boot_effective_ms,
            monotonic_elapsed_ms,
        ) catch return error.ElapsedOverflow;
        return .{
            .boot_effective_ms = state.security_boot_effective_ms,
            .effective_ms = @max(
                @max(state.security_last_effective_ms, elapsed_effective_ms),
                raw_realtime_ms,
            ),
        };
    }

    fn durableOperSecurityHorizonCopy(
        effective_ms: u64,
        floor_ms: u64,
        reserved_until_ms: u64,
    ) DurableOperSecurityHorizonCopy {
        return .{
            .effective_now_ms = effective_ms,
            .security_floor_ms = floor_ms,
            .reserved_until_ms = reserved_until_ms,
            .remaining_ms = reserved_until_ms - effective_ms,
        };
    }

    fn publishDurableOperSecurityAnchorsLocked(
        state: *durable_oper_authority.State,
        projected: ProjectedDurableOperSecurity,
    ) void {
        if (!state.security_clock_started) {
            state.security_clock_started = true;
            state.security_boot_effective_ms = projected.boot_effective_ms;
        }
        state.security_last_effective_ms = projected.effective_ms;
    }

    /// Ensure the inactive durable security horizon covers the frozen window.
    /// One exclusive lock, no nested public Services calls.  A non-mutating
    /// projection decides current vs renew; anchors become visible only on
    /// the current path or after a successful durable cut.
    pub fn ensureDurableOperSecurityHorizon(
        self: *Services,
        raw_realtime_ms: u64,
        monotonic_elapsed_ms: u64,
    ) DurableOperSecurityHorizonResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        const state = self.durable_oper_authority_state orelse return .disabled;
        if (state.destroyed) {
            self.markDurableOperUnavailableLocked(state);
            return .{ .restart_required = .fatal_state };
        }
        if (!state.servingAvailable() and state.securityTimeAuthorized()) return .unavailable;

        const projected = projectDurableOperSecurityLocked(
            state,
            raw_realtime_ms,
            monotonic_elapsed_ms,
        ) catch |err| return switch (err) {
            error.FirstSampleRequiresZeroElapsed => .{ .preadmission = .invalid_record },
            error.ElapsedOverflow => .{ .preadmission = .exhausted },
        };

        const reserved_until_ms = state.securityReservedUntil();
        if (state.security_clock_started and projected.effective_ms > reserved_until_ms) {
            self.markDurableOperUnavailableLocked(state);
            return .{ .restart_required = .fatal_state };
        }

        const remaining_ms = if (reserved_until_ms >= projected.effective_ms)
            reserved_until_ms - projected.effective_ms
        else
            0;
        const needs_renew = !state.securityTimeAuthorized() or
            reserved_until_ms < projected.effective_ms or
            remaining_ms <= durable_oper_security_horizon_renewal_threshold_ms;
        if (!needs_renew) {
            publishDurableOperSecurityAnchorsLocked(state, projected);
            return .{ .current = durableOperSecurityHorizonCopy(
                projected.effective_ms,
                state.securityFloor(),
                reserved_until_ms,
            ) };
        }

        const base_ms = @max(
            @max(raw_realtime_ms, state.securityFloor()),
            reserved_until_ms,
        );
        const target_ms = std.math.add(
            u64,
            base_ms,
            durable_oper_security_horizon_window_ms,
        ) catch return .{ .preadmission = .exhausted };

        var prepared = state.prepareSecurityTimeReservation(raw_realtime_ms, target_ms) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.CapacityExceeded, error.BoundsExceeded => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.GenerationExhausted, error.ReservationOverflow => .{ .preadmission = .exhausted },
            error.ReservationNotExtended => .{ .preadmission = .invalid_record },
            error.StateDestroyed => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .fatal_state };
            },
            error.StateUnavailable => .unavailable,
            else => .{ .preadmission = .store_failure },
        };
        defer prepared.update.abort();
        if (!state.overlayPreparedSecurityAnchors(projected.boot_effective_ms, projected.effective_ms)) {
            self.markDurableOperUnavailableLocked(state);
            return .{ .restart_required = .fatal_state };
        }

        var durable_put = self.store.preparePut(
            .props,
            durable_oper_authority.snapshot_key,
            prepared.update.snapshot(),
        ) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.RecordTooLarge => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.SequenceExhausted => .{ .preadmission = .exhausted },
            error.IoAmbiguous => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .ambiguous_store };
            },
            error.StorePoisoned => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .fatal_store };
            },
            else => .{ .preadmission = .store_failure },
        };
        defer durable_put.abort();
        durable_put.commit() catch |err| {
            self.markDurableOperUnavailableLocked(state);
            return switch (err) {
                error.IoAmbiguous => .{ .restart_required = .ambiguous_store },
                else => .{ .restart_required = .fatal_store },
            };
        };

        if (!prepared.update.commitIntoChecked(state)) {
            self.markDurableOperUnavailableLocked(state);
            return .{ .restart_required = .fatal_state };
        }
        return .{ .renewed = durableOperSecurityHorizonCopy(
            projected.effective_ms,
            state.securityFloor(),
            state.securityReservedUntil(),
        ) };
    }

    pub const DurableOperTransactionsResult = union(enum) {
        disabled,
        unavailable,
        copied: usize,
        preadmission: DurableOperPreadmission,
        restart_required: DurableOperRestartReason,
    };

    /// Exclusive, allocation-free diagnostic listing of every latest durable
    /// OCG2 transaction.  Fixed copies only; never a privilege grant.  An
    /// invariant failure poisons the inactive image.
    pub fn copyDurableOperTransactions(
        self: *Services,
        out: []DurableOperTransactionCopy,
    ) DurableOperTransactionsResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        const state = self.durable_oper_authority_state orelse return .disabled;
        if (state.destroyed) {
            self.markDurableOperUnavailableLocked(state);
            return .{ .restart_required = .fatal_state };
        }
        if (!state.servingAvailable() and state.securityTimeAuthorized()) return .unavailable;
        const copied = state.copyTransactions(out) catch |err| return switch (err) {
            error.CapacityExceeded => .{ .preadmission = .capacity },
            error.InvalidRecord => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .fatal_state };
            },
        };
        return .{ .copied = copied };
    }

    /// Durably allocate an authority-side revision. The revision is returned
    /// only after the prepared snapshot crosses the store cut; no wire producer
    /// exists here, preventing precommit transmission by construction.
    pub fn allocateDurableOperRevision(self: *Services, account: []const u8) DurableOperRevisionOutcome {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        const state = self.durable_oper_authority_state orelse return .disabled;
        if (!state.servingAvailable()) return .unavailable;
        var prepared = state.prepareRevision(account) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.CapacityExceeded, error.BoundsExceeded => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.GenerationExhausted => .{ .preadmission = .exhausted },
            error.StateDestroyed => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .fatal_state };
            },
            else => .{ .preadmission = .invalid_record },
        };
        defer prepared.update.abort();
        var durable_put = self.store.preparePut(.props, durable_oper_authority.snapshot_key, prepared.update.snapshot()) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.RecordTooLarge => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.SequenceExhausted => .{ .preadmission = .exhausted },
            error.IoAmbiguous => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .ambiguous_store };
            },
            error.StorePoisoned => blk: {
                self.markDurableOperUnavailableLocked(state);
                break :blk .{ .restart_required = .fatal_store };
            },
            else => .{ .preadmission = .store_failure },
        };
        defer durable_put.abort();
        durable_put.commit() catch |err| {
            self.markDurableOperUnavailableLocked(state);
            return switch (err) {
                error.IoAmbiguous => .{ .restart_required = .ambiguous_store },
                else => .{ .restart_required = .fatal_store },
            };
        };
        const revision = prepared.revision;
        if (!prepared.update.commitIntoChecked(state)) {
            self.markDurableOperUnavailableLocked(state);
            return .{ .restart_required = .fatal_state };
        }
        return .{ .committed = revision };
    }

    pub const DurableOperAuthorityMatch = enum {
        disabled,
        unavailable,
        mismatch,
        ready,
    };

    /// Exact public-tuple + reservation match for the inactive durable
    /// authority. Ready requires attachment, serving availability, an
    /// authorized security reservation, and a constant-time full public-key
    /// match together with the short-id. This is not a privilege grant.
    pub fn matchDurableOperAuthority(
        self: *Services,
        expected: durable_oper_authority.Config,
    ) DurableOperAuthorityMatch {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        const state = self.durable_oper_authority_state orelse return .disabled;
        if (!state.servingAvailable() or !state.securityTimeAuthorized()) return .unavailable;
        if (expected.authority_node_id == 0) return .mismatch;
        const actual = state.authority();
        const node_ok = actual.authority_node_id == expected.authority_node_id;
        const key_ok = std.crypto.timing_safe.eql(
            @TypeOf(actual.authority_pubkey),
            actual.authority_pubkey,
            expected.authority_pubkey,
        );
        if (!node_ok or !key_ok) return .mismatch;
        return .ready;
    }

    /// One-way exclusive poison of durable operator authority. Advances the
    /// availability epoch. There is no matching re-enable on this process.
    pub fn failClosedDurableOperAuthority(self: *Services) void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        const state = self.durable_oper_authority_state orelse return;
        self.markDurableOperUnavailableLocked(state);
    }

    pub const DurableDeviceFactPreadmission = enum {
        out_of_memory,
        invalid_fact,
        capacity,
        busy,
        exhausted,
        store_failure,
    };

    pub const DurableDeviceFactRestart = enum {
        ambiguous_store,
        fatal_store,
        fatal_state,
    };

    pub const DurableDeviceFactKeyTransparency = enum {
        disabled,
        recorded,
        unavailable,
    };

    pub const DurableDeviceFactOutcome = union(enum) {
        disabled,
        stale,
        replay,
        equivocation,
        preadmission: DurableDeviceFactPreadmission,
        committed: struct {
            key_transparency: DurableDeviceFactKeyTransparency,
        },
        restart_required: DurableDeviceFactRestart,
    };

    /// Commit one locally-authored `e2ee.device.*` fact across the DPROP1
    /// in-memory image and its sole OroStore snapshot row.
    ///
    /// All fallible DPROP allocations and OroStore reservations happen before
    /// the durable cut. A successful prepared-store commit is immediately
    /// followed by the allocation-free DPROP swap. An ambiguous store result
    /// is never retried here: the poisoned store must be reopened so WAL replay
    /// decides whether the candidate crossed the durability boundary. The
    /// exact-fact key-transparency append is observational and best-effort.
    pub fn commitLocalDurableDeviceFact(
        self: *Services,
        event: entity_prop_event.EntityPropEvent,
    ) DurableDeviceFactOutcome {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const state = self.durable_credential_props_state orelse return .disabled;
        const canonical = canonicalAccount(event.entity) catch return .{ .preadmission = .invalid_fact };
        if (!std.mem.eql(u8, event.entity, canonical.asSlice()) or
            !std.mem.eql(u8, event.owner, canonical.asSlice()))
        {
            return .{ .preadmission = .invalid_fact };
        }
        const prepared_outcome = state.prepare(event) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.CapacityExceeded, error.BoundsExceeded => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.GenerationExhausted => .{ .preadmission = .exhausted },
            error.StateDestroyed, error.StateMismatch, error.PreparedAlreadyConsumed => .{ .restart_required = .fatal_state },
            else => .{ .preadmission = .invalid_fact },
        };

        var update = switch (prepared_outcome) {
            .stale => return .stale,
            .replay => return .replay,
            .equivocation => return .equivocation,
            .update => |prepared| prepared,
        };
        defer update.abort();

        var durable_put = self.store.preparePut(
            .props,
            durable_credential_props.store_key,
            update.snapshot(),
        ) catch |err| return switch (err) {
            error.OutOfMemory => .{ .preadmission = .out_of_memory },
            error.RecordTooLarge => .{ .preadmission = .capacity },
            error.PreparedMutationActive => .{ .preadmission = .busy },
            error.SequenceExhausted => .{ .preadmission = .exhausted },
            error.IoAmbiguous => .{ .restart_required = .ambiguous_store },
            error.StorePoisoned => .{ .restart_required = .fatal_store },
            else => .{ .preadmission = .store_failure },
        };
        defer durable_put.abort();

        durable_put.commit() catch |err| return switch (err) {
            error.IoAmbiguous => .{ .restart_required = .ambiguous_store },
            else => .{ .restart_required = .fatal_store },
        };
        update.commitInto(state);

        const kt_status: DurableDeviceFactKeyTransparency = if (self.key_transparency == null)
            .disabled
        else if (self.commitKeyTransparencyHashed(
            event.entity,
            .e2ee_device,
            if (event.present) .bind else .delete,
            event.key[e2ee_policy.device_prop_prefix.len..],
            key_transparency.factObservationHash(.{
                .account = event.entity,
                .kind = .e2ee_device,
                .action = if (event.present) .bind else .delete,
                .key_id = event.key[e2ee_policy.device_prop_prefix.len..],
                .hlc = event.hlc,
                .origin_node = event.origin_node,
                .origin_pubkey = event.origin_pubkey,
            }, event.value),
            key_transparency.observationTimestampMs(event.hlc),
        ))
            .recorded
        else |_|
            .unavailable;

        return .{ .committed = .{ .key_transparency = kt_status } };
    }

    pub const KeyTransparencyStatus = struct {
        enabled: bool,
        /// False when the durable log is attached but restore failed closed.
        available: bool = true,
        /// Always observational / node-local until durable PROP state exists.
        semantics: []const u8 = "observational",
        scope: []const u8 = "node-local",
        entries: usize = 0,
        root: key_transparency.Hash = @splat(0),
    };

    pub const KeyTransparencyProofStep = struct {
        side: mmr.Side,
        hash: key_transparency.Hash,
    };

    pub const KeyTransparencyProofSnapshot = struct {
        position: usize,
        size: usize,
        root: key_transparency.Hash,
        path: []KeyTransparencyProofStep,
        peaks: []key_transparency.Hash,

        pub fn deinit(self: *KeyTransparencyProofSnapshot, allocator: std.mem.Allocator) void {
            allocator.free(self.path);
            allocator.free(self.peaks);
            self.* = undefined;
        }
    };

    /// Return the observational log root/size for status surfaces. This is
    /// not current/authoritative credential state.
    pub fn keyTransparencyStatus(self: *Services) KeyTransparencyStatus {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const log = self.key_transparency orelse return .{ .enabled = false };
        if (log.unusable) return .{ .enabled = true, .available = false };
        return .{
            .enabled = true,
            .available = true,
            .entries = log.len(),
            .root = log.root(),
        };
    }

    pub fn storeKeyTransparencyHead(self: *Services, head: key_transparency.SignedHead) (error{ Disabled, Unavailable, BadSignature, KeyMismatch, BadHead, StaleHead } || std.mem.Allocator.Error)!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        const log = self.key_transparency orelse return error.Disabled;
        if (log.unusable) return error.Unavailable;
        try log.storePeerHead(head);
    }

    /// Unsigned summary of this node's own log. The caller signs it with the
    /// node identity. An empty log is `Empty` so anti-entropy sends nothing.
    pub fn keyTransparencyUnsignedLocalHead(self: *Services, node_id: u64) (error{ Disabled, Unavailable, Empty, BadHead } || std.mem.Allocator.Error)!key_transparency.SignedHead {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        const log = self.key_transparency orelse return error.Disabled;
        if (log.unusable) return error.Unavailable;
        if (log.len() == 0) return error.Empty;
        const last = log.eventAt(log.len() - 1) catch return error.Unavailable;
        const action: key_transparency.HeadAction = switch (last.action) {
            .bind => .bind,
            .delete => .delete,
        };
        const raw_key_id = last.keyId();
        var hashed_key_id: [64]u8 = undefined;
        const head_key_id: []const u8 = if (raw_key_id.len <= key_transparency.head_key_max)
            raw_key_id
        else blk: {
            var digest: [32]u8 = undefined;
            std.crypto.hash.Blake3.hash(raw_key_id, &digest, .{});
            hashed_key_id = std.fmt.bytesToHex(digest, .lower);
            break :blk &hashed_key_id;
        };
        return key_transparency.headFromParts(node_id, log.len(), log.root(), action, head_key_id);
    }

    pub fn keyTransparencyPeerHead(self: *Services, node_id: u64) error{ Disabled, Unavailable }!?key_transparency.SignedHead {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        const log = self.key_transparency orelse return error.Disabled;
        if (log.unusable) return error.Unavailable;
        return log.peerHead(node_id);
    }

    /// Copy an inclusion proof for `position` into caller-owned memory. The
    /// returned snapshot is stable after the services lock releases.
    pub fn keyTransparencyProof(self: *Services, allocator: std.mem.Allocator, position: usize) (std.mem.Allocator.Error || error{ Disabled, Unavailable, IndexOutOfRange })!KeyTransparencyProofSnapshot {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const log = self.key_transparency orelse return error.Disabled;
        var proof = log.proof(position) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.IndexOutOfRange => return error.IndexOutOfRange,
            error.Unavailable => return error.Unavailable,
        };
        defer proof.deinit(log.tree.allocator);

        const path = try allocator.alloc(KeyTransparencyProofStep, proof.path.len);
        errdefer allocator.free(path);
        for (proof.path, 0..) |step, i| {
            path[i] = .{ .side = step.side, .hash = step.hash };
        }

        const peaks = try allocator.alloc(key_transparency.Hash, proof.peaks.len);
        errdefer allocator.free(peaks);
        @memcpy(peaks, proof.peaks);

        return .{
            .position = position,
            .size = log.len(),
            .root = log.root(),
            .path = path,
            .peaks = peaks,
        };
    }

    pub const KeyTransparencyEventSnapshot = struct {
        position: usize,
        size: usize,
        root: key_transparency.Hash,
        event: key_transparency.OwnedEvent,
    };

    pub const KeyTransparencyDeviceSnapshot = struct {
        position: usize,
        size: usize,
        root: key_transparency.Hash,
        /// Latest observed action (`bind` / `delete`). Not current/bound state.
        observation: key_transparency.ObservedAction,
        event: key_transparency.OwnedEvent,
    };

    pub const KeyTransparencyRecordError = key_transparency.CodecError || key_transparency_store.StoreError || error{
        InvalidName,
        Unavailable,
    };

    /// Copy the immutable event body at `position`. The snapshot does not
    /// include raw credential material — only the canonical account, kind,
    /// action, key id, material hash, timestamp, and leaf hash.
    pub fn keyTransparencyEvent(
        self: *Services,
        position: usize,
    ) error{ Disabled, Unavailable, IndexOutOfRange }!KeyTransparencyEventSnapshot {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const log = self.key_transparency orelse return error.Disabled;
        const event = log.eventAt(position) catch |err| switch (err) {
            error.Unavailable => return error.Unavailable,
            error.IndexOutOfRange => return error.IndexOutOfRange,
        };
        return .{
            .position = position,
            .size = log.len(),
            .root = log.root(),
            .event = event,
        };
    }

    /// Latest observed E2EE-device action for the server-canonical account.
    /// Observational / node-local: not current, bound, or authoritative.
    pub fn keyTransparencyDevice(
        self: *Services,
        account: []const u8,
        device_id: []const u8,
    ) error{ Disabled, Unavailable, InvalidName, InvalidKeyId, NotFound }!KeyTransparencyDeviceSnapshot {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const log = self.key_transparency orelse return error.Disabled;
        const canonical = accountKey(account) catch return error.InvalidName;
        const found = log.latestDeviceObservation(canonical.asSlice(), device_id) catch |err| switch (err) {
            error.Unavailable => return error.Unavailable,
            error.InvalidAccount => return error.InvalidName,
            error.InvalidKeyId => return error.InvalidKeyId,
        };
        const row = found orelse return error.NotFound;
        return .{
            .position = row.position,
            .size = log.len(),
            .root = log.root(),
            .observation = row.observation,
            .event = row.event,
        };
    }

    pub const KeyTransparencyConsistencyProofResult = struct {
        old_size: usize,
        size: usize,
        old_root: key_transparency.Hash,
        root: key_transparency.Hash,
        proof: mmr.ConsistencyProof,
        allocator: std.mem.Allocator,

        pub fn deinit(self: *KeyTransparencyConsistencyProofResult) void {
            self.proof.deinit(self.allocator);
            self.* = undefined;
        }
    };

    pub fn keyTransparencyConsistencyProof(
        self: *Services,
        old_size: usize,
    ) (key_transparency.ConsistencyError || error{Disabled})!KeyTransparencyConsistencyProofResult {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const log = self.key_transparency orelse return error.Disabled;
        if (log.unusable) return error.Unavailable;
        if (old_size > log.len()) return error.SizeAhead;
        const old_root = if (old_size == 0)
            mmr.MerkleMountainRange.init(undefined).root()
        else blk: {
            const loaded = key_transparency_store.loadCheckpoint(self.store, old_size) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Unavailable => return error.Unavailable,
                else => return error.Corrupt,
            };
            const row = loaded orelse return error.UnknownCheckpoint;
            break :blk row.root;
        };
        var proof = try log.consistencyProof(old_size);
        errdefer proof.deinit(log.tree.allocator);
        if (!mmr.verifyConsistency(old_size, old_root, log.len(), log.root(), proof)) {
            return error.Corrupt;
        }
        return .{
            .old_size = old_size,
            .size = log.len(),
            .old_root = old_root,
            .root = log.root(),
            .proof = proof,
            .allocator = log.tree.allocator,
        };
    }

    /// Exact durable-checkpoint comparison for `old_size`. O(1) `kt1:c:<size>`
    /// lookup; never reallocates a prefix under this lock. Missing/corrupt
    /// checkpoints fail closed. This is not a compact MMR consistency proof.
    pub fn keyTransparencyConsistency(
        self: *Services,
        old_size: usize,
    ) (key_transparency.ConsistencyError || error{Disabled})!key_transparency.PrefixComparison {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const log = self.key_transparency orelse return error.Disabled;
        if (log.unusable) return error.Unavailable;
        if (old_size > log.len()) return error.SizeAhead;
        if (old_size == 0) return log.compareCheckpoint(0, null);
        const loaded = key_transparency_store.loadCheckpoint(self.store, old_size) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Unavailable => return error.Unavailable,
            else => return error.Corrupt,
        };
        const row = loaded orelse return error.UnknownCheckpoint;
        return log.compareCheckpoint(old_size, .{
            .root = row.root,
            .last_leaf = row.last_leaf,
        });
    }

    /// Best-effort observational append. PROP/mesh callers must not treat
    /// failure as a mutation rollback. A durable miss marks the log unusable.
    /// `material` is hashed for binds. Deletes hash the canonical tombstone
    /// fact identity (`hlc` + origin), never fabricated current state.
    pub fn observeKeyTransparencyEvent(
        self: *Services,
        account: []const u8,
        kind: key_transparency.CredentialKind,
        action: key_transparency.Action,
        key_id: []const u8,
        material: []const u8,
        timestamp_ms: i64,
    ) void {
        self.observeKeyTransparencyFact(
            account,
            kind,
            action,
            key_id,
            material,
            timestamp_ms,
            null,
        );
    }

    pub const ObservationOrigin = struct {
        hlc: u64,
        origin_node: u64,
        origin_pubkey: []const u8 = &.{},
    };

    pub fn observeKeyTransparencyFact(
        self: *Services,
        account: []const u8,
        kind: key_transparency.CredentialKind,
        action: key_transparency.Action,
        key_id: []const u8,
        material: []const u8,
        timestamp_ms: i64,
        origin: ?ObservationOrigin,
    ) void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const canonical = accountKey(account) catch return;
        const key_hash = observationFactHash(
            canonical.asSlice(),
            kind,
            action,
            key_id,
            material,
            origin,
        );
        self.commitKeyTransparencyHashed(
            canonical.asSlice(),
            kind,
            action,
            key_id,
            key_hash,
            timestamp_ms,
        ) catch {};
    }

    /// Append an observational event for a credential stored outside the
    /// account service's own tables (signed E2EE/identity user PROP facts).
    /// Exact event identity is the canonical digest; a replay of the same
    /// bytes is a no-op. Failure is returned for explicit callers/tests.
    /// Local PROP mutations must use `observeKeyTransparencyEvent` and must
    /// not roll back a successful prop write.
    pub fn recordExternalKeyTransparencyEvent(
        self: *Services,
        account: []const u8,
        kind: key_transparency.CredentialKind,
        action: key_transparency.Action,
        key_id: []const u8,
        material: []const u8,
        timestamp_ms: i64,
    ) KeyTransparencyRecordError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const canonical = accountKey(account) catch return error.InvalidName;
        try self.commitKeyTransparency(
            canonical.asSlice(),
            kind,
            action,
            key_id,
            material,
            timestamp_ms,
        );
    }

    /// Force the backing OroStore into a compact snapshot for external backup.
    /// The caller may copy `store.snapshot_path` after this returns. Serialized with
    /// normal services mutations so the snapshot represents a whole store state.
    pub fn compactStoreForBackup(self: *Services) !void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        try self.store.snapshotAndTruncate();
    }

    fn validateNewPassword(self: *const Services, password: []const u8) ServiceError!void {
        try validatePasswordPolicy(password, self.cfg.password_min_len, self.cfg.password_max_len);
    }

    /// Bind a TLS certfp to an account (the CERTADD command). Caller has verified
    /// the account is the caller's own logged-in account.
    pub fn bindCertfp(self: *Services, account: []const u8, fingerprint: []const u8) certfp_bind_mod.CertfpBindError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const binds = self.certfp_binds orelse return error.InvalidFingerprint;
        try binds.bind(account, fingerprint);
        // Mirror the binding into the durable store, keyed by fingerprint, so it
        // survives a restart. In-memory is authoritative for this session; the
        // store is a best-effort durable mirror (a WAL hiccup must not fail the
        // already-applied in-memory bind).
        var kb: [certfp_key_max]u8 = undefined;
        if (certfpKey(&kb, fingerprint)) |k| {
            self.store.family(.props).put(k, account) catch {};
        }
        self.addCertfpListEntry(account, fingerprint) catch {};
        self.recordKeyTransparency(account, .certfp, .bind, fingerprint, fingerprint, 0);
    }

    /// List certfps bound to `account` by CERTADD. Output slices borrow durable
    /// store memory and remain valid until the next mutation.
    pub fn listCertfps(self: *Services, account: []const u8, out: [][]const u8) ServiceError![]const []const u8 {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const key = try accountKey(account);
        var kb: [certfp_account_key_max]u8 = undefined;
        const list_key = certfpAccountKey(&kb, key.asSlice()) orelse return error.BufferTooSmall;
        const value = self.store.family(.props).get(list_key) orelse return out[0..0];
        var count: usize = 0;
        var it = std.mem.splitScalar(u8, value, '\n');
        while (it.next()) |fp| {
            if (fp.len == 0) continue;
            if (count >= out.len) return error.BufferTooSmall;
            out[count] = fp;
            count += 1;
        }
        return out[0..count];
    }

    /// Remove a certfp from `account`. Returns NotFound when the fingerprint is
    /// unbound, and Forbidden when another account owns it.
    pub fn deleteCertfp(self: *Services, account: []const u8, fingerprint: []const u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const key = try accountKey(account);
        const owner = try self.certfpOwnerUnlocked(fingerprint);
        if (!std.ascii.eqlIgnoreCase(owner, key.asSlice())) return error.Forbidden;

        if (self.certfp_binds) |binds| _ = binds.unbind(fingerprint);
        var fp_key_buf: [certfp_key_max]u8 = undefined;
        if (certfpKey(&fp_key_buf, fingerprint)) |fp_key| self.store.family(.props).delete(fp_key) catch {};
        try self.removeCertfpListEntry(key.asSlice(), fingerprint);
        self.recordKeyTransparency(key.asSlice(), .certfp, .delete, fingerprint, fingerprint, 0);
    }

    // -- WebAuthn (passkey) credentials --------------------------------------
    //
    // Durable credential storage mirroring the certfp pattern: each credential
    // is a `.props` record keyed by its (unique) credential id, plus a per-
    // account newline-separated list of credential ids for LIST/allow-list.
    // All record encode/decode + validation lives in `webauthn_creds.zig`; these
    // methods only serialize store access under the Services lock and copy every
    // borrowed value out before releasing it. The durable store IS authoritative
    // (no in-memory companion): verification is stateless and the single-use
    // challenge lives in per-connection state.

    /// A credential looked up by id, with all bytes copied out (valid after the
    /// lock is released). `cose_key` holds the raw COSE_Key CBOR public key.
    pub const WebauthnCredential = struct {
        account_buf: [account_max]u8 = undefined,
        account_len: usize = 0,
        sign_count: u32 = 0,
        created_unix: i64 = 0,
        cose_key_buf: [webauthn_creds.max_cose_key_bytes]u8 = undefined,
        cose_key_len: usize = 0,
        label_buf: [webauthn_creds.max_label_bytes]u8 = undefined,
        label_len: usize = 0,

        pub fn account(self: *const WebauthnCredential) []const u8 {
            return self.account_buf[0..self.account_len];
        }
        pub fn coseKey(self: *const WebauthnCredential) []const u8 {
            return self.cose_key_buf[0..self.cose_key_len];
        }
        pub fn label(self: *const WebauthnCredential) []const u8 {
            return self.label_buf[0..self.label_len];
        }
    };

    /// A LIST entry, with credential id + label copied out.
    pub const WebauthnListEntry = struct {
        cred_id_buf: [webauthn_creds.max_cred_id_b64]u8 = undefined,
        cred_id_len: usize = 0,
        label_buf: [webauthn_creds.max_label_bytes]u8 = undefined,
        label_len: usize = 0,
        sign_count: u32 = 0,
        created_unix: i64 = 0,

        pub fn credId(self: *const WebauthnListEntry) []const u8 {
            return self.cred_id_buf[0..self.cred_id_len];
        }
        pub fn label(self: *const WebauthnListEntry) []const u8 {
            return self.label_buf[0..self.label_len];
        }
    };

    /// Bind a passkey credential to `account`. `cose_key` is the raw COSE_Key
    /// CBOR public key extracted from the registration authData. Fail-closed:
    /// rejects a malformed/oversized id or key, a duplicate id (already bound to
    /// any account), and enforces the per-account credential cap. Writes are
    /// ordered so a failure leaves no half-bound state (record rolled back if the
    /// list update fails).
    pub fn webauthnBind(
        self: *Services,
        account: []const u8,
        cred_id_b64: []const u8,
        cose_key: []const u8,
        sign_count: u32,
        label: []const u8,
        now_unix: i64,
    ) ServiceError!void {
        if (!webauthn_creds.validCredIdB64(cred_id_b64)) return error.InvalidValue;
        if (cose_key.len == 0 or cose_key.len > webauthn_creds.max_cose_key_bytes) return error.InvalidValue;
        if (!webauthn_creds.validLabel(label)) return error.InvalidValue;
        const key = try accountKey(account); // validates + lowercases

        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var cred_key_buf: [webauthn_creds.cred_key_max]u8 = undefined;
        const cred_key = webauthn_creds.credKey(&cred_key_buf, cred_id_b64) orelse return error.BufferTooSmall;
        if (self.store.family(.props).get(cred_key) != null) return error.AlreadyExists;

        // Encode label + cose key to base64url (delimiter-safe record fields).
        var label_b64_buf: [webauthn_creds.max_cose_key_bytes]u8 = undefined;
        const label_b64 = std.base64.url_safe_no_pad.Encoder.encode(label_b64_buf[0..std.base64.url_safe_no_pad.Encoder.calcSize(label.len)], label);
        var cose_b64_buf: [webauthn_creds.max_cose_key_bytes * 2]u8 = undefined;
        const cose_b64 = std.base64.url_safe_no_pad.Encoder.encode(cose_b64_buf[0..std.base64.url_safe_no_pad.Encoder.calcSize(cose_key.len)], cose_key);

        var rec_buf: [webauthn_creds.record_value_max]u8 = undefined;
        const record = webauthn_creds.encodeRecord(key.asSlice(), sign_count, now_unix, label_b64, cose_b64, &rec_buf) catch
            return error.BufferTooSmall;

        // Compute the new account list first so a cap/overflow failure aborts
        // BEFORE the record is written (no orphaned record).
        var list_key_buf: [webauthn_creds.account_list_key_max]u8 = undefined;
        const list_key = webauthn_creds.accountListKey(&list_key_buf, key.asSlice()) orelse return error.BufferTooSmall;
        const existing = self.store.family(.props).get(list_key) orelse "";
        var new_list_buf: [webauthn_creds.account_list_value_max]u8 = undefined;
        const new_list = (webauthn_creds.listAppend(existing, cred_id_b64, &new_list_buf) catch |e| switch (e) {
            error.ListFull => return error.AlreadyExists,
            else => return error.BufferTooSmall,
        }) orelse return error.AlreadyExists; // already present under this account

        // Record first, then list; roll the record back if the list write fails.
        try self.store.family(.props).put(cred_key, record);
        self.store.family(.props).put(list_key, new_list) catch |e| {
            self.store.family(.props).delete(cred_key) catch {};
            return e;
        };
        self.recordKeyTransparency(key.asSlice(), .webauthn, .bind, cred_id_b64, cose_key, now_unix * 1000);
    }

    /// Look up a credential by id, copying its account, COSE key, counter, and
    /// label out under the lock. Returns `NotFound` when unbound.
    pub fn webauthnLookup(self: *Services, cred_id_b64: []const u8, out: *WebauthnCredential) ServiceError!void {
        if (!webauthn_creds.validCredIdB64(cred_id_b64)) return error.NotFound;

        self.lock.lockShared();
        defer self.lock.unlockShared();

        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;

        var cred_key_buf: [webauthn_creds.cred_key_max]u8 = undefined;
        const cred_key = webauthn_creds.credKey(&cred_key_buf, cred_id_b64) orelse return error.NotFound;
        const value = self.store.family(.props).get(cred_key) orelse return error.NotFound;
        const rec = webauthn_creds.decodeRecord(value) catch return error.InvalidRecord;

        const suspended = self.accountSuspendedUnlocked(rec.account) catch return error.AuthFailed;
        if (suspended or self.accountForbiddenUnlocked(rec.account)) return error.AuthFailed;

        if (rec.account.len > out.account_buf.len) return error.InvalidRecord;
        @memcpy(out.account_buf[0..rec.account.len], rec.account);
        out.account_len = rec.account.len;
        out.sign_count = rec.sign_count;
        out.created_unix = rec.created_unix;
        const cose = rec.decodeCoseKey(&out.cose_key_buf) catch return error.InvalidRecord;
        out.cose_key_len = cose.len;
        const lbl = rec.decodeLabel(&out.label_buf) catch return error.InvalidRecord;
        out.label_len = lbl.len;
    }

    /// Persist a new (monotonically greater) signature counter for a credential.
    /// Caller has already enforced the monotonic check; this only rewrites the
    /// record. A missing record is `NotFound`.
    pub fn webauthnUpdateSignCount(self: *Services, cred_id_b64: []const u8, new_count: u32) ServiceError!void {
        if (!webauthn_creds.validCredIdB64(cred_id_b64)) return error.NotFound;

        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var cred_key_buf: [webauthn_creds.cred_key_max]u8 = undefined;
        const cred_key = webauthn_creds.credKey(&cred_key_buf, cred_id_b64) orelse return error.NotFound;
        const value = self.store.family(.props).get(cred_key) orelse return error.NotFound;
        const rec = webauthn_creds.decodeRecord(value) catch return error.InvalidRecord;
        // Re-encode with the new counter, preserving every other field verbatim.
        var rec_buf: [webauthn_creds.record_value_max]u8 = undefined;
        const record = webauthn_creds.encodeRecord(rec.account, new_count, rec.created_unix, rec.label_b64, rec.cose_key_b64, &rec_buf) catch
            return error.BufferTooSmall;
        try self.store.family(.props).put(cred_key, record);
    }

    /// Update the user label of a passkey the caller owns, identified by
    /// credential id. Fail-closed: `NotFound` when the id is unbound, `Forbidden`
    /// when it resolves to a different account, `InvalidValue` on a malformed id
    /// or an over-long label. Every other record field is preserved verbatim.
    pub fn webauthnRename(self: *Services, account: []const u8, cred_id_b64: []const u8, label: []const u8) ServiceError!void {
        if (!webauthn_creds.validCredIdB64(cred_id_b64)) return error.InvalidValue;
        if (!webauthn_creds.validLabel(label)) return error.InvalidValue;
        const key = try accountKey(account); // validates + lowercases

        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var cred_key_buf: [webauthn_creds.cred_key_max]u8 = undefined;
        const cred_key = webauthn_creds.credKey(&cred_key_buf, cred_id_b64) orelse return error.NotFound;
        const value = self.store.family(.props).get(cred_key) orelse return error.NotFound;
        const rec = webauthn_creds.decodeRecord(value) catch return error.InvalidRecord;
        if (!std.ascii.eqlIgnoreCase(rec.account, key.asSlice())) return error.Forbidden;

        // Encode the new label (base64url, delimiter-safe) and re-encode the
        // record, preserving every other field. `encodeRecord` copies rec's
        // borrowed fields into `rec_buf` BEFORE the put, so the borrow into the
        // store value never dangles across the write (matches webauthnUpdateSignCount).
        var label_b64_buf: [webauthn_creds.max_label_b64]u8 = undefined;
        const label_b64 = std.base64.url_safe_no_pad.Encoder.encode(label_b64_buf[0..std.base64.url_safe_no_pad.Encoder.calcSize(label.len)], label);
        var rec_buf: [webauthn_creds.record_value_max]u8 = undefined;
        const record = webauthn_creds.encodeRecord(rec.account, rec.sign_count, rec.created_unix, label_b64, rec.cose_key_b64, &rec_buf) catch
            return error.BufferTooSmall;
        try self.store.family(.props).put(cred_key, record);
    }

    /// List the passkeys bound to `account` into `out`, returning the populated
    /// prefix. Silently skips any list entry whose record is missing/corrupt.
    pub fn webauthnList(self: *Services, account: []const u8, out: []WebauthnListEntry) ServiceError![]const WebauthnListEntry {
        const key = try accountKey(account);

        self.lock.lockShared();
        defer self.lock.unlockShared();

        var list_key_buf: [webauthn_creds.account_list_key_max]u8 = undefined;
        const list_key = webauthn_creds.accountListKey(&list_key_buf, key.asSlice()) orelse return error.BufferTooSmall;
        const list = self.store.family(.props).get(list_key) orelse return out[0..0];

        var ids_buf: [webauthn_creds.max_creds_per_account][]const u8 = undefined;
        const ids = webauthn_creds.listIds(list, &ids_buf);
        var n: usize = 0;
        for (ids) |id| {
            if (n >= out.len) break;
            if (id.len > out[n].cred_id_buf.len) continue;
            var cred_key_buf: [webauthn_creds.cred_key_max]u8 = undefined;
            const cred_key = webauthn_creds.credKey(&cred_key_buf, id) orelse continue;
            const value = self.store.family(.props).get(cred_key) orelse continue;
            const rec = webauthn_creds.decodeRecord(value) catch continue;
            @memcpy(out[n].cred_id_buf[0..id.len], id);
            out[n].cred_id_len = id.len;
            const lbl = rec.decodeLabel(&out[n].label_buf) catch out[n].label_buf[0..0];
            out[n].label_len = lbl.len;
            out[n].sign_count = rec.sign_count;
            out[n].created_unix = rec.created_unix;
            n += 1;
        }
        return out[0..n];
    }

    /// The credential ids bound to `account`, copied into `out` (each entry's
    /// `credId()` is valid after the lock releases). Used to build the AUTH
    /// challenge's allow-list.
    pub fn webauthnCredIds(self: *Services, account: []const u8, out: []WebauthnListEntry) ServiceError![]const WebauthnListEntry {
        return self.webauthnList(account, out);
    }

    /// Delete a credential from `account`, identified by its credential id OR its
    /// label. Verifies ownership. `NotFound` when no matching credential exists;
    /// `Forbidden` when the id resolves to a different account.
    pub fn webauthnDelete(self: *Services, account: []const u8, id_or_label: []const u8) ServiceError!void {
        const key = try accountKey(account);

        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        // Resolve the target credential id: try a direct id match, else scan the
        // account's list for a label match.
        var list_key_buf: [webauthn_creds.account_list_key_max]u8 = undefined;
        const list_key = webauthn_creds.accountListKey(&list_key_buf, key.asSlice()) orelse return error.BufferTooSmall;
        const list = self.store.family(.props).get(list_key) orelse return error.NotFound;

        var target_buf: [webauthn_creds.max_cred_id_b64]u8 = undefined;
        var target_len: usize = 0;
        var ids_buf: [webauthn_creds.max_creds_per_account][]const u8 = undefined;
        const ids = webauthn_creds.listIds(list, &ids_buf);
        for (ids) |id| {
            if (std.mem.eql(u8, id, id_or_label)) {
                @memcpy(target_buf[0..id.len], id);
                target_len = id.len;
                break;
            }
        }
        if (target_len == 0) {
            // Label match: decode each record's label and compare.
            for (ids) |id| {
                var cred_key_buf: [webauthn_creds.cred_key_max]u8 = undefined;
                const cred_key = webauthn_creds.credKey(&cred_key_buf, id) orelse continue;
                const value = self.store.family(.props).get(cred_key) orelse continue;
                const rec = webauthn_creds.decodeRecord(value) catch continue;
                var lbl_buf: [webauthn_creds.max_label_bytes]u8 = undefined;
                const lbl = rec.decodeLabel(&lbl_buf) catch continue;
                if (lbl.len != 0 and std.mem.eql(u8, lbl, id_or_label)) {
                    @memcpy(target_buf[0..id.len], id);
                    target_len = id.len;
                    break;
                }
            }
        }
        if (target_len == 0) return error.NotFound;
        const target = target_buf[0..target_len];

        // Ownership: the record must belong to this account.
        var cred_key_buf: [webauthn_creds.cred_key_max]u8 = undefined;
        const cred_key = webauthn_creds.credKey(&cred_key_buf, target) orelse return error.NotFound;
        const value = self.store.family(.props).get(cred_key) orelse return error.NotFound;
        const rec = webauthn_creds.decodeRecord(value) catch return error.InvalidRecord;
        if (!std.ascii.eqlIgnoreCase(rec.account, key.asSlice())) return error.Forbidden;
        var cose_key_buf: [webauthn_creds.max_cose_key_bytes]u8 = undefined;
        const cose_key = rec.decodeCoseKey(&cose_key_buf) catch return error.InvalidRecord;

        // A passkey-only account must keep one credential. Removing the last
        // one would leave no way in except the recovery-code password reset.
        if (ids.len <= 1) {
            const owner = self.loadAccount(key.asSlice()) catch null;
            if (owner) |record| {
                if ((record.flags & account_flag_passkey_only) != 0) return error.Forbidden;
            }
        }

        // Remove from the list, then delete the record.
        var new_list_buf: [webauthn_creds.account_list_value_max]u8 = undefined;
        const new_list = (webauthn_creds.listRemove(list, target, &new_list_buf) catch return error.BufferTooSmall) orelse
            return error.NotFound;
        if (new_list.len == 0) {
            self.store.family(.props).delete(list_key) catch {};
        } else {
            try self.store.family(.props).put(list_key, new_list);
        }
        self.store.family(.props).delete(cred_key) catch {};
        self.recordKeyTransparency(key.asSlice(), .webauthn, .delete, target, cose_key, 0);
    }

    /// Refuse password-derived mechanisms for `account`. Requires at least one
    /// bound passkey, so a typo in a flags field cannot lock the account out.
    /// Not reachable from ACCOUNTSET. A later ceremony calls this only after
    /// the passkey has already verified. Also arms the operator step-up latch
    /// and revokes SASL session tokens in the same durable cut: a token minted
    /// before the lock is a password-equivalent re-entry credential.
    pub fn enablePasskeyOnly(self: *Services, account: []const u8, scratch: []u8) ServiceError!void {
        const key = try accountKey(account);
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;
        if (!self.passkeysBoundUnlocked(key.asSlice())) return error.Forbidden;
        var record = try self.loadAccount(key.asSlice());
        record.flags |= account_flag_passkey_only | account_flag_oper_stepup;
        const encoded = try encodeAccount(record, scratch);
        var account_token_key_buf: [session_token_account_key_max]u8 = undefined;
        const account_token_key = sessionTokenAccountKey(&account_token_key_buf, record.name.asSlice()) orelse return error.BufferTooSmall;
        var prepared = try self.store.prepareBatch(&.{
            .{ .family = .accounts, .kind = .put, .key = record.name.asSlice(), .value = encoded },
            .{ .family = .props, .kind = .delete, .key = account_token_key },
        });
        defer prepared.abort();
        try prepared.commit();
    }

    /// True when this account must not become a network operator on a password,
    /// SCRAM, recovery-code, or session-token session. A missing account is not
    /// latched, so an unknown name keeps the caller's ordinary not-found path.
    pub fn operStepUpRequired(self: *Services, account: []const u8) bool {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        const record = self.loadAccount(account) catch return false;
        return (record.flags & account_flags_sticky) != 0;
    }

    /// A verified passkey login retires the operator latch once password login
    /// is already allowed again. While the account is still passkey-only the
    /// latch stays, so the later recovery replacement re-arms it from that bit.
    /// A no-op when the latch is already clear.
    pub fn notePasskeyAuthentication(self: *Services, account: []const u8, scratch: []u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;
        var record = try self.loadAccount(account);
        if ((record.flags & (account_flag_suspended | account_flag_forbidden)) != 0 or self.accountForbiddenUnlocked(record.name.asSlice())) {
            return error.AuthFailed;
        }
        if ((record.flags & account_flag_oper_stepup) == 0) return;
        if ((record.flags & account_flag_passkey_only) != 0) return;
        record.flags &= ~account_flag_oper_stepup;
        try self.saveAccount(record, scratch);
    }

    fn passkeysBoundUnlocked(self: *Services, account: []const u8) bool {
        var list_key_buf: [webauthn_creds.account_list_key_max]u8 = undefined;
        const list_key = webauthn_creds.accountListKey(&list_key_buf, account) orelse return false;
        const list = self.store.family(.props).get(list_key) orelse return false;
        var ids_buf: [webauthn_creds.max_creds_per_account][]const u8 = undefined;
        const ids = webauthn_creds.listIds(list, &ids_buf);
        for (ids) |id| {
            var cred_key_buf: [webauthn_creds.cred_key_max]u8 = undefined;
            const cred_key = webauthn_creds.credKey(&cred_key_buf, id) orelse continue;
            if (self.store.family(.props).get(cred_key) != null) return true;
        }
        return false;
    }

    /// Mirror an account's derived SCRAM tuple into the durable store, keyed by
    /// account. Serializes BOTH the SHA-256 and (when provisioned) SHA-512
    /// material in a single backward-compatible record so a SCRAM-SHA-256 OR
    /// SCRAM-SHA-512 login resolves after a restart. Best-effort; the in-memory
    /// SCRAM store is authoritative live.
    fn persistScram(self: *Services, scram: *ScramStore, account: []const u8) void {
        const rec256 = scram.lookup(account) orelse return;
        var full = ScramStore.FullRecord{
            .salt = rec256.salt,
            .iterations = rec256.iterations,
            .stored_key = rec256.stored_key,
            .server_key = rec256.server_key,
        };
        if (scram.lookup512(account)) |rec512| {
            full.has_512 = true;
            full.stored_key_512 = rec512.stored_key;
            full.server_key_512 = rec512.server_key;
        }
        var vbuf: [ScramStore.serialized_max]u8 = undefined;
        const value = ScramStore.serializeFullRecord(full, &vbuf) orelse return;
        var kb: [scram_key_max]u8 = undefined;
        const key = scramKey(&kb, account) orelse return;
        self.store.family(.props).put(key, value) catch {};
    }

    /// A backfill loader for the SCRAM store that reads this services' durable
    /// mirror, so a SCRAM login resolves after a restart. The shared services
    /// lock covers both reading the durable tuple and publishing its owned
    /// cache copy. A reset cannot retire its salt or publish a successor between
    /// those operations. Lock order remains Services then SCRAM.
    pub fn scramLoader(self: *Services) ScramStore.Loader {
        return .{ .ptr = self, .loadFn = scramLoadThunk };
    }

    fn scramLoadThunk(ptr: *anyopaque, account: []const u8, destination: *ScramStore) bool {
        const self: *Services = @ptrCast(@alignCast(ptr));
        self.lock.lockShared();
        defer self.lock.unlockShared();
        if (self.store.preparedWritesPoisoned()) return false;
        var kb: [scram_key_max]u8 = undefined;
        const key = scramKey(&kb, account) orelse return false;
        const bytes = self.store.family(.props).get(key) orelse return false;
        const full = ScramStore.deserializeFullRecord(bytes) orelse return false;
        destination.importFullRecord(account, full) catch return false;
        return true;
    }

    /// The account a certfp is bound to, if any (SASL EXTERNAL verification).
    /// Falls back to the durable store when the in-memory cache is cold (e.g.
    /// immediately after a restart, before any CERTADD has repopulated it).
    pub fn accountForCertfp(self: *const Services, fingerprint: []const u8) ?[]const u8 {
        @constCast(&self.lock).lockShared();
        defer @constCast(&self.lock).unlockShared();

        if (self.store.preparedWritesPoisoned()) return null;

        return @constCast(self).accountForCertfpUnlocked(fingerprint) catch null;
    }

    /// Issue a durable SASL SESSION-TOKEN for an already-authenticated services
    /// account. The raw token is returned once to the caller; only SHA-256(token)
    /// and expiry metadata are stored.
    pub fn issueSessionToken(self: *Services, account: []const u8, now_unix: i64) ServiceError!SessionTokenIssue {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;

        const key = try accountKey(account);
        const value = self.store.family(.accounts).get(key.asSlice()) orelse return error.NotFound;
        const record = try decodeAccount(value);
        if ((record.flags & account_flag_suspended) != 0 or (record.flags & account_flag_forbidden) != 0) return error.AuthFailed;
        if ((record.flags & account_flag_passkey_only) != 0) return error.AuthFailed;

        var token: [session_token_len]u8 = undefined;
        defer secureZero(&token);
        @memcpy(token[0..session_token_prefix.len], session_token_prefix);
        var random: [session_token_random_len]u8 = undefined;
        self.store.io.randomSecure(&random) catch return error.RandomUnavailable;
        var random_hex = std.fmt.bytesToHex(random, .lower);
        @memcpy(token[session_token_prefix.len..], &random_hex);
        secureZero(random[0..]);
        secureZero(random_hex[0..]);

        var digest: [hash_len]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&token, &digest, .{});
        defer secureZero(digest[0..]);
        var hash_hex = std.fmt.bytesToHex(digest, .lower);
        defer secureZero(hash_hex[0..]);

        var acct_key_buf: [session_token_account_key_max]u8 = undefined;
        const acct_key = sessionTokenAccountKey(&acct_key_buf, key.asSlice()) orelse return error.BufferTooSmall;
        const expires_unix = std.math.add(i64, now_unix, default_session_token_ttl_seconds) catch return error.InvalidValue;
        var value_buf: [session_token_value_max]u8 = undefined;
        const encoded = try encodeSessionTokenRecord(record.name.asSlice(), expires_unix, hash_hex[0..], &value_buf);
        var token_key_buf: [session_token_key_max]u8 = undefined;
        const token_key = sessionTokenKey(&token_key_buf, hash_hex[0..]) orelse return error.BufferTooSmall;
        var mutations: [3]store_mod.BatchMutation = undefined;
        mutations[0] = .{ .family = .props, .kind = .put, .key = token_key, .value = encoded };
        mutations[1] = .{ .family = .props, .kind = .put, .key = acct_key, .value = hash_hex[0..] };
        var mutation_count: usize = 2;
        var old_token_key_buf: [session_token_key_max]u8 = undefined;
        if (self.store.family(.props).get(acct_key)) |old_hash| {
            if (old_hash.len == hash_hex_len and !std.mem.eql(u8, old_hash, &hash_hex)) {
                const old_token_key = sessionTokenKey(&old_token_key_buf, old_hash) orelse return error.BufferTooSmall;
                mutations[2] = .{ .family = .props, .kind = .delete, .key = old_token_key };
                mutation_count = 3;
            }
        }
        var prepared = try self.store.prepareBatch(mutations[0..mutation_count]);
        defer prepared.abort();
        try prepared.commit();

        return .{
            .account = record.name,
            .token = token,
            .expires_unix = expires_unix,
        };
    }

    /// Validate SASL SESSION-TOKEN credentials. `authcid` must be the account
    /// name bound to the token, and `account_out` receives the canonical account
    /// on success. Returns null for malformed, expired, missing, suspended, or
    /// mismatched tokens.
    pub fn validateSessionToken(
        self: *Services,
        authcid: []const u8,
        token: []const u8,
        now_unix: i64,
        account_out: []u8,
    ) ?[]const u8 {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        return self.validateSessionTokenLocked(authcid, token, now_unix, account_out);
    }

    /// Resolve the canonical account name owning an active `sst_` session
    /// token without requiring the caller to name the account up front.
    /// Returns null for malformed, unknown, revoked, expired, suspended,
    /// forbidden, or passkey-only tokens.
    pub fn lookupAccountBySessionToken(
        self: *Services,
        token: []const u8,
        now_unix: i64,
        account_out: []u8,
    ) ?[]const u8 {
        var acct_buf: [durable_oper_authority.max_account_len]u8 = undefined;
        {
            self.lock.lockShared();
            defer self.lock.unlockShared();
            if (self.store.preparedWritesPoisoned()) return null;
            if (!validSessionTokenText(token)) return null;

            var digest: [hash_len]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
            defer secureZero(digest[0..]);
            var hash_hex = std.fmt.bytesToHex(digest, .lower);
            defer secureZero(hash_hex[0..]);

            var token_key_buf: [session_token_key_max]u8 = undefined;
            const token_key = sessionTokenKey(&token_key_buf, hash_hex[0..]) orelse return null;
            const encoded = self.store.family(.props).get(token_key) orelse return null;
            const record = decodeSessionTokenRecord(encoded) catch return null;
            if (record.expires_unix <= now_unix) return null;
            const acct = record.account.asSlice();
            if (acct.len == 0 or acct.len > acct_buf.len) return null;
            @memcpy(acct_buf[0..acct.len], acct);
            const matched = self.validateSessionTokenLocked(acct_buf[0..acct.len], token, now_unix, account_out);
            return matched;
        }
    }

    fn validateSessionTokenLocked(
        self: *Services,
        authcid: []const u8,
        token: []const u8,
        now_unix: i64,
        account_out: []u8,
    ) ?[]const u8 {
        if (self.store.preparedWritesPoisoned()) return null;
        const key = accountKey(authcid) catch return null;
        if (self.store.family(.accounts).get(key.asSlice()) == null) return null;
        if (!validSessionTokenText(token)) return null;

        var digest: [hash_len]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        defer secureZero(digest[0..]);
        var hash_hex = std.fmt.bytesToHex(digest, .lower);
        defer secureZero(hash_hex[0..]);

        var acct_key_buf: [session_token_account_key_max]u8 = undefined;
        const acct_key = sessionTokenAccountKey(&acct_key_buf, key.asSlice()) orelse return null;
        const current_hash = self.store.family(.props).get(acct_key) orelse return null;
        if (current_hash.len != hash_hex_len) return null;
        var bound_hash: [hash_hex_len]u8 = undefined;
        @memcpy(&bound_hash, current_hash);
        defer secureZero(bound_hash[0..]);
        if (!std.crypto.timing_safe.eql([hash_hex_len]u8, bound_hash, hash_hex)) return null;

        var token_key_buf: [session_token_key_max]u8 = undefined;
        const token_key = sessionTokenKey(&token_key_buf, hash_hex[0..]) orelse return null;
        const encoded = self.store.family(.props).get(token_key) orelse return null;
        const record = decodeSessionTokenRecord(encoded) catch return null;
        if (record.expires_unix <= now_unix) return null;
        if (!std.mem.eql(u8, record.account.asSlice(), key.asSlice())) return null;

        var stored_hash: [hash_hex_len]u8 = undefined;
        if (record.hash.len != stored_hash.len) return null;
        @memcpy(&stored_hash, record.hash);
        defer secureZero(stored_hash[0..]);
        if (!std.crypto.timing_safe.eql([hash_hex_len]u8, stored_hash, hash_hex)) return null;

        const acct_value = self.store.family(.accounts).get(key.asSlice()) orelse return null;
        const acct_record = decodeAccount(acct_value) catch return null;
        if ((acct_record.flags & account_flag_suspended) != 0 or (acct_record.flags & account_flag_forbidden) != 0) return null;
        if ((acct_record.flags & account_flag_passkey_only) != 0) return null;
        if (acct_record.name.asSlice().len > account_out.len) return null;
        @memcpy(account_out[0..acct_record.name.asSlice().len], acct_record.name.asSlice());
        return account_out[0..acct_record.name.asSlice().len];
    }

    /// Revoke any active SASL session token for `account`. A session token is a
    /// password-equivalent re-entry credential, so it must not outlive a change
    /// to the account's second factor — call this when TOTP is enabled or
    /// disabled so a token minted under the old policy cannot bypass the new one.
    /// The account binding is the sole authority; orphan hash rows cannot
    /// authenticate. Revocation is synced, fallible, and idempotent.
    pub fn revokeSessionTokens(self: *Services, account: []const u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;
        const key = try accountKey(account);
        var acct_key_buf: [session_token_account_key_max]u8 = undefined;
        const acct_key = sessionTokenAccountKey(&acct_key_buf, key.asSlice()) orelse return error.BufferTooSmall;
        if (self.store.family(.props).get(acct_key) == null) return;
        var prepared = try self.store.prepareBatch(&.{
            .{ .family = .props, .kind = .delete, .key = acct_key },
        });
        defer prepared.abort();
        try prepared.commit();
    }

    fn accountForCertfpUnlocked(self: *Services, fingerprint: []const u8) ServiceError![]const u8 {
        const acct = try self.certfpOwnerUnlocked(fingerprint);
        const key = try accountKey(acct);
        if (self.store.family(.accounts).get(key.asSlice()) == null) return error.NotFound;
        if (try self.accountSuspendedUnlocked(acct)) return error.AuthFailed;
        // SASL EXTERNAL must honor an admin FORBID too — otherwise a certfp bound
        // before the forbid keeps logging the account in.
        if (self.accountForbiddenUnlocked(acct)) return error.AuthFailed;
        return acct;
    }

    fn certfpOwnerUnlocked(self: *Services, fingerprint: []const u8) ServiceError![]const u8 {
        if (self.certfp_binds) |binds| {
            if (binds.accountForFingerprint(fingerprint)) |acct| return acct;
        }
        var kb: [certfp_key_max]u8 = undefined;
        const k = certfpKey(&kb, fingerprint) orelse return error.NotFound;
        return self.store.family(.props).get(k) orelse error.NotFound;
    }

    pub fn registerAccount(self: *Services, name: []const u8, password: []const u8, scratch: []u8) ServiceError!CommandResult {
        return self.registerAccountWithEmail(name, password, null, false, scratch);
    }

    pub fn registerAccountWithEmail(
        self: *Services,
        name: []const u8,
        password: []const u8,
        email: ?[]const u8,
        email_verified: bool,
        scratch: []u8,
    ) ServiceError!CommandResult {
        return self.registerAccountWithEmailPolicy(name, password, email, email_verified, scratch, .production);
    }

    /// Only explicitly named allocation-sweep calls select reduced SCRAM work.
    /// Ordinary registration APIs retain production work even in test builds.
    pub const AllocationFailureSweep = if (@import("builtin").is_test) struct {
        pub fn registerAccount(self: *Services, name: []const u8, password: []const u8, scratch: []u8) ServiceError!CommandResult {
            return self.registerAccountWithEmailPolicy(name, password, null, false, scratch, .allocation_failure_sweep);
        }
    } else struct {};

    const RegistrationWorkPolicy = enum { production, allocation_failure_sweep };

    fn registerAccountWithEmailPolicy(self: *Services, name: []const u8, password: []const u8, email: ?[]const u8, email_verified: bool, scratch: []u8, comptime work_policy: RegistrationWorkPolicy) ServiceError!CommandResult {
        if (comptime !@import("builtin").is_test and work_policy != .production) @compileError("reduced registration work is test-only");
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        if (self.bound_state_context != null and self.store.preparedWritesPoisoned()) return error.StorePoisoned;
        const key = try accountKey(name);
        if (self.accountForbiddenUnlocked(key.asSlice())) return error.Forbidden;
        if (self.store.family(.accounts).get(key.asSlice()) != null) return error.AlreadyExists;
        try self.validateNewPassword(password);

        const phc = try hashPasswordArgon2(self.store.allocator, password, self.cfg.argon2_params);

        const record = AccountRecord{
            .name = AccountName.init(key.asSlice()) catch return error.InvalidName,
            .verifier = .{ .argon2id = phc },
            .email = if (email) |value| try validateEmail(value) else Email.empty(),
            .email_verified = email_verified and email != null,
        };
        const encoded = try encodeAccount(record, scratch);
        if (self.bound_state_context != null) {
            // The closed StateContext factory attaches no mutable credential
            // mirror. Stage every Store allocation before durable admission;
            // ambiguous IO keeps the original source poisoned for cold recovery.
            var prepared = try self.store.prepareBatch(&.{
                .{ .family = .accounts, .kind = .put, .key = key.asSlice(), .value = encoded },
            });
            defer prepared.abort();
            try prepared.commit();
        } else try self.store.family(.accounts).put(key.asSlice(), encoded);

        // Mirror the credential into the SCRAM store, if attached, so a
        // SCRAM-SHA-256 exchange can later verify this account. The canonical
        // (lowercased) name is used so SCRAM lookups match the account key. The
        // PLAIN record above is already persisted and authoritative; a SCRAM
        // mirror failure must not roll that back, so failures map to
        // error.InvalidRecord rather than leaving a half-registered account.
        if (self.scram) |scram| {
            if (comptime work_policy == .production) {
                scram.deriveAndStore(record.name.asSlice(), password) catch return error.InvalidRecord;
            } else {
                ScramStore.AllocationFailureSweep.deriveAndStore(scram, record.name.asSlice(), password) catch return error.InvalidRecord;
            }
            // Persist the derived SCRAM tuple so a SCRAM-SHA-256 login still works
            // after a restart (the in-memory store is otherwise re-seeded only on
            // a fresh register/identify). Best-effort: a mirror failure must not
            // roll back the already-persisted PLAIN account record.
            self.persistScram(scram, record.name.asSlice());
        }
        return .{ .registered_account = .{ .name = record.name } };
    }

    pub fn setAccountEmailPending(
        self: *Services,
        name: []const u8,
        email: []const u8,
        token: []const u8,
        issued_ms: u64,
        scratch: []u8,
    ) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var record = try self.loadAccount(name);
        record.email = try validateEmail(email);
        record.email_verified = false;
        try self.saveAccount(record, scratch);

        var key_buf: [verify_key_max]u8 = undefined;
        const key = verifyKey(&key_buf, record.name.asSlice()) orelse return error.BufferTooSmall;
        var value_buf: [verify_value_max]u8 = undefined;
        const value = try encodeVerify(record.name.asSlice(), record.email.asSlice(), token, issued_ms, 0, &value_buf);
        try self.store.family(.props).put(key, value);
    }

    /// Write the pending address and verify token, then mirror the token into
    /// RAM. A failed address write returns before `issue`, so no token exists.
    pub fn beginEmailVerification(
        self: *Services,
        verifies: *account_verify.VerifyStore,
        name: []const u8,
        email: []const u8,
        random_bytes: []const u8,
        issued_ms: u64,
        scratch: []u8,
    ) (ServiceError || account_verify.Error)![]const u8 {
        var hex_buf: [128]u8 = undefined;
        const token = account_verify.formatToken(random_bytes, &hex_buf) catch return error.BufferTooSmall;
        try self.setAccountEmailPending(name, email, token, issued_ms, scratch);
        return verifies.issue(name, email, random_bytes, issued_ms);
    }

    pub fn confirmAccountEmail(
        self: *Services,
        name: []const u8,
        token: []const u8,
        now_ms: u64,
        scratch: []u8,
    ) ServiceError!EmailVerifyResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const key = try accountKey(name);
        var verify_key_buf: [verify_key_max]u8 = undefined;
        const verify_key_text = verifyKey(&verify_key_buf, key.asSlice()) orelse return error.BufferTooSmall;
        const encoded = self.store.family(.props).get(verify_key_text) orelse return .no_pending;
        const pending = try decodeVerify(encoded);
        if (!std.ascii.eqlIgnoreCase(pending.account, key.asSlice())) return .no_pending;
        if (now_ms >= pending.issued_ms and now_ms - pending.issued_ms >= default_verify_ttl_ms) {
            try self.store.family(.props).delete(verify_key_text);
            return .expired;
        }
        if (pending.attempts >= default_verify_max_attempts) {
            try self.store.family(.props).delete(verify_key_text);
            return .locked;
        }
        if (!tokenMatches(pending.token, token)) {
            const next_attempts = pending.attempts +| 1;
            if (next_attempts >= default_verify_max_attempts) {
                try self.store.family(.props).delete(verify_key_text);
                return .locked;
            }
            var updated_buf: [verify_value_max]u8 = undefined;
            const updated = try encodeVerify(pending.account, pending.email, pending.token, pending.issued_ms, next_attempts, &updated_buf);
            try self.store.family(.props).put(verify_key_text, updated);
            return .bad_token;
        }

        var record = try self.loadAccount(key.asSlice());
        record.email = try validateEmail(pending.email);
        record.email_verified = true;
        try self.saveAccount(record, scratch);
        try self.store.family(.props).delete(verify_key_text);
        return .verified;
    }

    fn loginAuditKey(buf: []u8, account: []const u8) ?[]const u8 {
        if (account.len == 0 or account.len > account_max) return null;
        if (buf.len < login_audit_prefix.len + account.len) return null;
        @memcpy(buf[0..login_audit_prefix.len], login_audit_prefix);
        @memcpy(buf[login_audit_prefix.len..][0..account.len], account);
        return buf[0 .. login_audit_prefix.len + account.len];
    }

    fn loginMechanismFromByte(byte: u8) ?LoginMechanism {
        return switch (byte) {
            @backingInt(LoginMechanism.password) => .password,
            @backingInt(LoginMechanism.scram) => .scram,
            @backingInt(LoginMechanism.external) => .external,
            @backingInt(LoginMechanism.passkey) => .passkey,
            @backingInt(LoginMechanism.recovery) => .recovery,
            @backingInt(LoginMechanism.oauth) => .oauth,
            @backingInt(LoginMechanism.token) => .token,
            else => null,
        };
    }

    fn loginTlsFromByte(byte: u8) ?LoginTls {
        return switch (byte) {
            @backingInt(LoginTls.unknown) => .unknown,
            @backingInt(LoginTls.clear) => .clear,
            @backingInt(LoginTls.tls) => .tls,
            else => null,
        };
    }

    fn decodeLoginAuditRecord(raw: []const u8) ?LoginAuditEntry {
        if (raw.len != login_audit_record_len) return null;
        const mechanism = loginMechanismFromByte(raw[8]) orelse return null;
        const tls = loginTlsFromByte(raw[9]) orelse return null;
        var prefix: [8]u8 = @splat(0);
        @memcpy(&prefix, raw[11..19]);
        return .{
            .at_ms = std.mem.readInt(u64, raw[0..8], .little),
            .mechanism = mechanism,
            .tls = tls,
            .certfp_prefix = prefix,
            .certfp_len = @min(raw[10], 8),
        };
    }

    /// Append one successful login. The ring keeps `login_audit_cap` records and
    /// drops the oldest. A failure here must not fail the login that recorded it.
    /// `tls = unknown` is the honest value when the caller cannot see the socket.
    pub fn appendLoginAudit(self: *Services, account: []const u8, entry: LoginAuditEntry) ServiceError!void {
        const key_name = try accountKey(account);
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var key_buf: [login_audit_key_max]u8 = undefined;
        const key = loginAuditKey(&key_buf, key_name.asSlice()) orelse return error.BufferTooSmall;
        var blob: [login_audit_blob_max]u8 = undefined;
        var n: usize = 0;
        if (self.store.family(.props).get(key)) |existing| {
            const whole = (existing.len / login_audit_record_len) * login_audit_record_len;
            const records = whole / login_audit_record_len;
            const keep = if (records >= login_audit_cap) login_audit_cap - 1 else records;
            const drop = records - keep;
            const src = existing[drop * login_audit_record_len .. whole];
            @memcpy(blob[0..src.len], src);
            n = src.len;
        }
        var stamped = entry;
        if (stamped.at_ms == 0) stamped.at_ms = self.servicesNowMs();
        var rec: [login_audit_record_len]u8 = undefined;
        std.mem.writeInt(u64, rec[0..8], stamped.at_ms, .little);
        rec[8] = @backingInt(stamped.mechanism);
        rec[9] = @backingInt(stamped.tls);
        rec[10] = @min(stamped.certfp_len, 8);
        @memcpy(rec[11..19], &stamped.certfp_prefix);
        @memcpy(blob[n..][0..login_audit_record_len], &rec);
        n += login_audit_record_len;
        try self.store.family(.props).put(key, blob[0..n]);
    }

    /// Copy the account's login ring into `out`, oldest first and newest last.
    /// When `out` is shorter than the ring, the newest entries are kept.
    pub fn copyLoginAudit(self: *Services, account: []const u8, out: []LoginAuditEntry) ServiceError![]const LoginAuditEntry {
        const key_name = try accountKey(account);
        self.lock.lockShared();
        defer self.lock.unlockShared();

        var key_buf: [login_audit_key_max]u8 = undefined;
        const key = loginAuditKey(&key_buf, key_name.asSlice()) orelse return error.BufferTooSmall;
        const blob = self.store.family(.props).get(key) orelse return out[0..0];
        var decoded: [login_audit_cap]LoginAuditEntry = undefined;
        var count: usize = 0;
        var off: usize = 0;
        while (off + login_audit_record_len <= blob.len and count < login_audit_cap) : (off += login_audit_record_len) {
            if (decodeLoginAuditRecord(blob[off..][0..login_audit_record_len])) |row| {
                decoded[count] = row;
                count += 1;
            }
        }
        if (out.len == 0 or count == 0) return out[0..0];
        const start = if (count > out.len) count - out.len else 0;
        const kept = count - start;
        for (0..kept) |i| out[i] = decoded[start + i];
        return out[0..kept];
    }

    pub fn identifyAccount(self: *Services, name: []const u8, password: []const u8) ServiceError!CommandResult {
        return self.identifyAccountChecked(name, password, null);
    }

    pub fn identifyAccountForAttachment(self: *Services, name: []const u8, password: []const u8, proof: *PasswordVerifierProof) ServiceError!CommandResult {
        return self.identifyAccountChecked(name, password, proof);
    }

    pub fn passwordAttachmentProofMatches(self: *Services, account: []const u8, proof: PasswordVerifierProof) bool {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        if (self.store.preparedWritesPoisoned()) return false;
        const record = self.loadAccount(account) catch return false;
        return record.allowsPasswordLogin() and !self.accountForbiddenUnlocked(account) and
            std.crypto.timing_safe.eql([salt_len]u8, record.verifierSalt(), proof.salt);
    }

    /// Password login that records one audit row. Password checks that are not
    /// logins stay on `identifyAccount` and write nothing. `mechanism` is forced
    /// to password. `at_ms == 0` is stamped from the services clock.
    pub fn identifyAccountWithAudit(self: *Services, name: []const u8, password: []const u8, entry: LoginAuditEntry) ServiceError!CommandResult {
        const result = try self.identifyAccountChecked(name, password, null);
        switch (result) {
            .identified => |id| {
                var stamped = entry;
                stamped.mechanism = .password;
                self.appendLoginAudit(id.name.asSlice(), stamped) catch {};
            },
            else => {},
        }
        return result;
    }

    fn identifyAccountChecked(self: *Services, name: []const u8, password: []const u8, proof: ?*PasswordVerifierProof) ServiceError!CommandResult {
        var shared_held = true;
        self.lock.lockShared();
        defer if (shared_held) self.lock.unlockShared();

        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;

        const key = try accountKey(name);
        const value = self.store.family(.accounts).get(key.asSlice()) orelse {
            try rejectMissingAccount(self.store.allocator, password, self.cfg.argon2_params);
            return error.AuthFailed;
        };
        const record = try decodeAccount(value);
        try verifyPassword(self.store.allocator, record, password, self.cfg.pbkdf2_rounds);
        // A suspended OR admin-forbidden account cannot authenticate: FORBID must
        // lock the owner out of every credential path, matching issueSessionToken
        // and validateSessionToken which already reject both flags.
        if (!record.allowsPasswordLogin()) return error.AuthFailed;

        var proof_salt = record.verifierSalt();
        const needs_account_rehash = record.verifier == .pbkdf2;
        const needs_scram_upgrade = if (self.scram) |scram| blk: {
            if (scram.lookup(key.asSlice())) |rec256| {
                const rec512 = scram.lookup512(key.asSlice());
                break :blk rec512 == null or rec256.iterations < scram.derivationIterations();
            }
            var kb: [scram_key_max]u8 = undefined;
            const scram_key = scramKey(&kb, key.asSlice()) orelse break :blk false;
            const bytes = self.store.family(.props).get(scram_key) orelse break :blk true;
            const full = ScramStore.deserializeFullRecord(bytes) orelse break :blk true;
            break :blk !full.has_512 or full.iterations < scram.derivationIterations();
        } else false;

        if ((needs_account_rehash or needs_scram_upgrade) and !self.store.isReadOnly()) {
            shared_held = false;
            self.lock.unlockShared();
            self.lock.lockExclusive();
            defer self.lock.unlockExclusive();

            if (!self.store.preparedWritesPoisoned()) {
                if (self.loadAccount(key.asSlice())) |loaded| {
                    var current = loaded;
                    if (current.allowsPasswordLogin() and
                        std.crypto.timing_safe.eql([salt_len]u8, current.verifierSalt(), proof_salt))
                    {
                        if (needs_account_rehash and current.verifier == .pbkdf2) {
                            if (hashPasswordArgon2(self.store.allocator, password, self.cfg.argon2_params)) |new_phc| {
                                current.verifier = .{ .argon2id = new_phc };
                                var scratch: [record_max]u8 = undefined;
                                if (encodeAccount(current, &scratch)) |encoded| {
                                    const persisted: bool = if (self.bound_state_context != null) blk: {
                                        var prepared = self.store.prepareBatch(&.{
                                            .{ .family = .accounts, .kind = .put, .key = current.name.asSlice(), .value = encoded },
                                        }) catch break :blk false;
                                        defer prepared.abort();
                                        prepared.commit() catch break :blk false;
                                        break :blk true;
                                    } else blk: {
                                        self.store.family(.accounts).put(current.name.asSlice(), encoded) catch break :blk false;
                                        break :blk true;
                                    };
                                    if (persisted) proof_salt = current.verifierSalt();
                                } else |_| {}
                            } else |_| {}
                        }
                        if (needs_scram_upgrade and !self.store.preparedWritesPoisoned()) {
                            if (self.scram) |scram| {
                                const iters = scram.derivationIterations();
                                const derived = if (iters == scram_store_mod.default_iterations)
                                    scram.deriveAndStore(current.name.asSlice(), password)
                                else blk: {
                                    var scram_salt: [salt_len]u8 = undefined;
                                    defer secureZero(scram_salt[0..]);
                                    self.store.io.randomSecure(&scram_salt) catch self.store.io.random(&scram_salt);
                                    break :blk scram.storeWithSalt(current.name.asSlice(), password, &scram_salt, iters);
                                };
                                if (derived) |_| {
                                    self.persistScram(scram, current.name.asSlice());
                                } else |_| {}
                            }
                        }
                    }
                } else |_| {}
            }
        }
        if (proof) |out| out.* = .{ .salt = proof_salt };
        return .{ .identified = .{ .name = record.name } };
    }

    fn appendUniqueBatchDelete(
        mutations: []store_mod.BatchMutation,
        count: *usize,
        family: store_mod.Family,
        key: []const u8,
    ) ServiceError!void {
        for (mutations[0..count.*]) |existing| {
            if (existing.family == family and std.mem.eql(u8, existing.key, key)) return;
        }
        if (count.* >= mutations.len) return error.BufferTooSmall;
        mutations[count.*] = .{ .family = family, .kind = .delete, .key = key };
        count.* += 1;
    }

    pub fn dropAccount(self: *Services, name: []const u8, password: []const u8) ServiceError!CommandResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;

        const record = try self.loadAccount(name);
        try verifyPassword(self.store.allocator, record, password, self.cfg.pbkdf2_rounds);
        if (!record.allowsPasswordLogin() or self.accountForbiddenUnlocked(record.name.asSlice())) return error.AuthFailed;

        const acct = record.name.asSlice();
        var mutations: [store_contracts.max_batch_mutations]store_mod.BatchMutation = undefined;
        var mutation_count: usize = 0;

        try appendUniqueBatchDelete(&mutations, &mutation_count, .accounts, acct);

        var audit_key_buf: [login_audit_key_max]u8 = undefined;
        if (loginAuditKey(&audit_key_buf, acct)) |audit_key| {
            if (self.store.family(.props).get(audit_key) != null) {
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, audit_key);
            }
        }

        var totp_key_buf: [totp_key_max]u8 = undefined;
        if (totpKey(&totp_key_buf, acct)) |totp_key| {
            if (self.store.family(.props).get(totp_key) != null) {
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, totp_key);
            }
        }

        var rcd_key_buf: [rcd_key_max]u8 = undefined;
        if (rcdKey(&rcd_key_buf, acct)) |rcd_key| {
            if (self.store.family(.props).get(rcd_key) != null) {
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, rcd_key);
            }
        }

        var verify_key_buf: [verify_key_max]u8 = undefined;
        if (verifyKey(&verify_key_buf, acct)) |verify_key| {
            if (self.store.family(.props).get(verify_key) != null) {
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, verify_key);
            }
        }

        var scram_key_buf: [scram_key_max]u8 = undefined;
        if (scramKey(&scram_key_buf, acct)) |scram_key| {
            if (self.store.family(.props).get(scram_key) != null) {
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, scram_key);
            }
        }

        var session_acct_key_buf: [session_token_account_key_max]u8 = undefined;
        var session_tok_key_buf: [session_token_key_max]u8 = undefined;
        if (sessionTokenAccountKey(&session_acct_key_buf, acct)) |session_acct_key| {
            if (self.store.family(.props).get(session_acct_key)) |old_hash| {
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, session_acct_key);
                if (old_hash.len == hash_hex_len) {
                    if (sessionTokenKey(&session_tok_key_buf, old_hash)) |tok_key| {
                        if (self.store.family(.props).get(tok_key) != null) {
                            try appendUniqueBatchDelete(&mutations, &mutation_count, .props, tok_key);
                        }
                    }
                }
            }
        }

        var certfp_acct_key_buf: [certfp_account_key_max]u8 = undefined;
        if (certfpAccountKey(&certfp_acct_key_buf, acct)) |certfp_acct_key| {
            if (self.store.family(.props).get(certfp_acct_key) != null) {
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, certfp_acct_key);
            }
        }

        var webauthn_list_key_buf: [webauthn_creds.account_list_key_max]u8 = undefined;
        var webauthn_cred_key_bufs: [webauthn_creds.max_creds_per_account][webauthn_creds.cred_key_max]u8 = undefined;
        if (webauthn_creds.accountListKey(&webauthn_list_key_buf, acct)) |wa_list_key| {
            if (self.store.family(.props).get(wa_list_key)) |wa_list| {
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, wa_list_key);
                var ids_buf: [webauthn_creds.max_creds_per_account][]const u8 = undefined;
                const ids = webauthn_creds.listIds(wa_list, &ids_buf);
                for (ids, 0..) |id, idx| {
                    const cred_key = webauthn_creds.credKey(&webauthn_cred_key_bufs[idx], id) orelse continue;
                    const val = self.store.family(.props).get(cred_key) orelse continue;
                    const owns = if (webauthn_creds.decodeRecord(val)) |rec|
                        std.ascii.eqlIgnoreCase(rec.account, acct)
                    else |_|
                        true;
                    if (owns) try appendUniqueBatchDelete(&mutations, &mutation_count, .props, cred_key);
                }
            }
        }

        var props_it = self.store.maps[@backingInt(store_mod.Family.props)].map.iterator();
        while (props_it.next()) |entry| {
            const k = entry.key_ptr.*;
            if (std.mem.startsWith(u8, k, certfp_key_prefix)) {
                if (!std.ascii.eqlIgnoreCase(entry.value_ptr.*, acct)) continue;
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, k);
            } else if (std.mem.startsWith(u8, k, "webauthn:")) {
                const rec = webauthn_creds.decodeRecord(entry.value_ptr.*) catch continue;
                if (!std.ascii.eqlIgnoreCase(rec.account, acct)) continue;
                try appendUniqueBatchDelete(&mutations, &mutation_count, .props, k);
            }
        }

        var prepared = try self.store.prepareBatch(mutations[0..mutation_count]);
        defer prepared.abort();
        try prepared.commit();

        if (self.certfp_binds) |binds| _ = binds.unbindAccount(acct);
        if (self.scram) |scram| _ = scram.remove(acct);
        return .{ .dropped_account = .{ .name = record.name } };
    }

    /// Change an account's password after verifying the presented current one.
    /// Errors: AuthFailed (wrong current password), InvalidPassword (new fails the
    /// length policy or equals the current one). On success the new salt/hash,
    /// durable SCRAM mirror, and SASL session-token revocation commit atomically.
    /// All other account fields are preserved.
    pub fn changeAccountPassword(
        self: *Services,
        name: []const u8,
        old_password: []const u8,
        new_password: []const u8,
        scratch: []u8,
    ) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;

        var record = try self.loadAccount(name);
        try verifyPassword(self.store.allocator, record, old_password, self.cfg.pbkdf2_rounds);
        if (!record.allowsPasswordLogin() or self.accountForbiddenUnlocked(record.name.asSlice())) return error.AuthFailed;
        try self.validateNewPassword(new_password);
        // A change must actually change the password.
        if (std.mem.eql(u8, old_password, new_password)) return error.InvalidPassword;

        const phc = try hashPasswordArgon2(self.store.allocator, new_password, self.cfg.argon2_params);
        record.verifier = .{ .argon2id = phc };
        var salt: [salt_len]u8 = undefined;
        defer secureZero(salt[0..]);
        self.store.io.randomSecure(&salt) catch self.store.io.random(&salt);

        const encoded = try encodeAccount(record, scratch);
        var account_token_key_buf: [session_token_account_key_max]u8 = undefined;
        const account_token_key = sessionTokenAccountKey(&account_token_key_buf, record.name.asSlice()) orelse return error.BufferTooSmall;
        var scram_key_buf: [scram_key_max]u8 = undefined;
        const scram_key = scramKey(&scram_key_buf, record.name.asSlice()) orelse return error.BufferTooSmall;
        var scram_value_buf: [ScramStore.serialized_max]u8 = undefined;
        defer secureZero(&scram_value_buf);
        var scram_value: ?[]const u8 = null;
        var prepared_import: ?ScramStore.PreparedImport = null;
        defer if (prepared_import) |*prepared| prepared.abort();
        if (self.scram) |scram| {
            const iterations = scram.derivationIterations();
            var keys256 = sasl.deriveScramKeys(new_password, &salt, iterations) catch return error.InvalidRecord;
            defer keys256.wipe();
            var keys512 = sasl_scram512.deriveScramKeys(new_password, &salt, iterations) catch return error.InvalidRecord;
            defer keys512.wipe();
            var full = ScramStore.FullRecord{
                .salt = &salt,
                .iterations = iterations,
                .stored_key = keys256.stored_key,
                .server_key = keys256.server_key,
                .has_512 = true,
                .stored_key_512 = keys512.stored_key,
                .server_key_512 = keys512.server_key,
            };
            defer {
                secureZero(&full.stored_key);
                secureZero(&full.server_key);
                secureZero(&full.stored_key_512);
                secureZero(&full.server_key_512);
            }
            scram_value = ScramStore.serializeFullRecord(full, &scram_value_buf) orelse return error.InvalidRecord;
            prepared_import = scram.prepareImportFullRecord(record.name.asSlice(), full) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRecord,
            };
        }
        var prepared = try self.store.prepareBatch(&.{
            .{ .family = .accounts, .kind = .put, .key = record.name.asSlice(), .value = encoded },
            .{ .family = .props, .kind = if (scram_value == null) .delete else .put, .key = scram_key, .value = scram_value },
            .{ .family = .props, .kind = .delete, .key = account_token_key },
        });
        defer prepared.abort();
        try prepared.commit();
        if (prepared_import) |*candidate| candidate.commit();
    }

    /// Set an account's password WITHOUT verifying the current one — for an
    /// authenticated RECOVERY flow where the requester has already proven their
    /// identity by a non-knowledge factor (e.g. a connection authenticated by a
    /// client certificate bound to the account). Authorization is the CALLER's
    /// responsibility. The password, durable SCRAM mirror, and SASL token
    /// revocation commit together; the prepared SCRAM cache then publishes
    /// without allocation. Never expose it on a path that has not independently
    /// verified the requester.
    pub fn setAccountPasswordForced(
        self: *Services,
        name: []const u8,
        new_password: []const u8,
        scratch: []u8,
    ) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;

        var record = try self.loadAccount(name);
        try self.validateNewPassword(new_password);

        const phc = try hashPasswordArgon2(self.store.allocator, new_password, self.cfg.argon2_params);
        record.verifier = .{ .argon2id = phc };
        var salt: [salt_len]u8 = undefined;
        defer secureZero(salt[0..]);
        self.store.io.randomSecure(&salt) catch self.store.io.random(&salt);
        // Recovery replacement is the break-glass path back to a password.
        // It clears the passkey-only refusal. An account that was locked, or
        // that was already waiting on a passkey before operator elevation,
        // keeps the operator latch so this password is not an operator credential.
        const step_up = (record.flags & account_flags_sticky) != 0;
        record.flags &= ~account_flag_passkey_only;
        if (step_up) record.flags |= account_flag_oper_stepup;

        const encoded = try encodeAccount(record, scratch);
        var account_token_key_buf: [session_token_account_key_max]u8 = undefined;
        const account_token_key = sessionTokenAccountKey(&account_token_key_buf, record.name.asSlice()) orelse return error.BufferTooSmall;
        var scram_key_buf: [scram_key_max]u8 = undefined;
        const scram_key = scramKey(&scram_key_buf, record.name.asSlice()) orelse return error.BufferTooSmall;
        var scram_value_buf: [ScramStore.serialized_max]u8 = undefined;
        defer secureZero(&scram_value_buf);
        var scram_value: ?[]const u8 = null;
        var prepared_import: ?ScramStore.PreparedImport = null;
        defer if (prepared_import) |*prepared| prepared.abort();
        if (self.scram) |scram| {
            var keys256 = sasl.deriveScramKeys(new_password, &salt, scram_store_mod.default_iterations) catch return error.InvalidRecord;
            defer keys256.wipe();
            var keys512 = sasl_scram512.deriveScramKeys(new_password, &salt, scram_store_mod.default_iterations) catch return error.InvalidRecord;
            defer keys512.wipe();
            var full = ScramStore.FullRecord{
                .salt = &salt,
                .iterations = scram_store_mod.default_iterations,
                .stored_key = keys256.stored_key,
                .server_key = keys256.server_key,
                .has_512 = true,
                .stored_key_512 = keys512.stored_key,
                .server_key_512 = keys512.server_key,
            };
            defer {
                secureZero(&full.stored_key);
                secureZero(&full.server_key);
                secureZero(&full.stored_key_512);
                secureZero(&full.server_key_512);
            }
            scram_value = ScramStore.serializeFullRecord(full, &scram_value_buf) orelse return error.InvalidRecord;
            prepared_import = scram.prepareImportFullRecord(record.name.asSlice(), full) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRecord,
            };
        }
        var prepared = try self.store.prepareBatch(&.{
            .{ .family = .accounts, .kind = .put, .key = record.name.asSlice(), .value = encoded },
            .{ .family = .props, .kind = if (scram_value == null) .delete else .put, .key = scram_key, .value = scram_value },
            .{ .family = .props, .kind = .delete, .key = account_token_key },
        });
        defer prepared.abort();
        try prepared.commit();
        if (prepared_import) |*candidate| candidate.commit();
    }

    pub fn ghostAccount(self: *Services, name: []const u8, password: []const u8, nick: []const u8) ServiceError!CommandResult {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;

        const record = try self.loadAccount(name);
        try verifyPassword(self.store.allocator, record, password, self.cfg.pbkdf2_rounds);
        if ((record.flags & account_flag_passkey_only) != 0) return error.AuthFailed;
        const clean_nick = try validateNick(nick);
        return .{ .ghosted = .{ .account = record.name, .nick = clean_nick } };
    }

    pub fn setAccount(
        self: *Services,
        name: []const u8,
        password: []const u8,
        field: AccountSetField,
        scratch: []u8,
    ) ServiceError!CommandResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var record = self.loadAccount(name) catch |err| switch (err) {
            // A missing account must cost the same as a present account with a
            // wrong password so ACCOUNTSET cannot be used as a timing oracle to
            // enumerate registered accounts (handleAccountSet has no login
            // throttle and returns the identical ERR_PASSWDMISMATCH). Run the
            // dummy PBKDF2, matching identifyAccount, before returning NotFound.
            error.NotFound => {
                try rejectMissingAccount(self.store.allocator, password, self.cfg.argon2_params);
                return error.NotFound;
            },
            else => return err,
        };
        try verifyPassword(self.store.allocator, record, password, self.cfg.pbkdf2_rounds);
        if ((record.flags & account_flag_passkey_only) != 0) return error.AuthFailed;
        switch (field) {
            .email => |email| {
                record.email = try validateEmail(email);
                record.email_verified = false;
            },
            .flags => |flags| {
                const preserved = record.flags & account_flags_privileged;
                if ((flags & account_flags_privileged) != preserved) return error.Forbidden;
                const sticky = record.flags & account_flags_sticky;
                record.flags = preserved | sticky | (flags & ~(account_flags_privileged | account_flags_sticky));
            },
            // SECURE on/off. ENFORCE on/off is stored inverted (`enforce_off`) so
            // the default-0 record keeps today's always-on enforcement.
            .secure => |on| setFlag(&record.flags, account_flag_secure, on),
            .enforce => |on| setFlag(&record.flags, account_flag_enforce_off, !on),
        }
        const encoded = try encodeAccount(record, scratch);
        try self.store.family(.accounts).put(record.name.asSlice(), encoded);
        return .{ .set_account = record.info() };
    }

    pub fn accountInfo(self: *Services, name: []const u8) ServiceError!CommandResult {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const record = try self.loadAccount(name);
        return .{ .account_info = record.info() };
    }

    /// Server-side (no password) read of an account's nick-protection settings,
    /// for the registration sweep. An unknown account yields the protective
    /// default (ENFORCE on, SECURE off). ENFORCETIME is the configured grace,
    /// supplied by the caller as `enforce_seconds` since it is not per-account.
    pub fn accountSecurity(self: *Services, name: []const u8, enforce_seconds: u32) svc_enforce.AccountSecurity {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const key = accountKey(name) catch return .{ .enforce = true, .enforce_seconds = enforce_seconds };
        const value = self.store.family(.accounts).get(key.asSlice()) orelse
            return .{ .enforce = true, .enforce_seconds = enforce_seconds };
        const record = decodeAccount(value) catch
            return .{ .enforce = true, .enforce_seconds = enforce_seconds };
        return .{
            .secure = (record.flags & account_flag_secure) != 0,
            .enforce = (record.flags & account_flag_enforce_off) == 0,
            .enforce_seconds = enforce_seconds,
        };
    }

    pub fn setAccountSuspended(self: *Services, name: []const u8, suspended: bool, scratch: []u8) ServiceError!AccountAdminInfo {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var record = try self.loadAccount(name);
        setFlag(&record.flags, account_flag_suspended, suspended);
        try self.saveAccount(record, scratch);
        return record.adminInfo();
    }

    pub fn setAccountNoExpire(self: *Services, name: []const u8, noexpire: bool, scratch: []u8) ServiceError!AccountAdminInfo {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var record = try self.loadAccount(name);
        setFlag(&record.flags, account_flag_noexpire, noexpire);
        try self.saveAccount(record, scratch);
        return record.adminInfo();
    }

    /// Reserve or unreserve an account name. Registered accounts record the
    /// forbidden bit in their account record; unregistered names use a durable
    /// props-family reservation so REGISTER can reject the name later.
    pub fn setAccountForbidden(self: *Services, name: []const u8, forbidden: bool, scratch: []u8) ServiceError!AccountAdminInfo {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const key = try accountKey(name);
        var kb: [forbidden_account_key_max]u8 = undefined;
        const reservation_key = forbiddenAccountKey(&kb, key.asSlice()) orelse return error.BufferTooSmall;

        if (self.store.family(.accounts).get(key.asSlice())) |value| {
            var record = try decodeAccount(value);
            setFlag(&record.flags, account_flag_forbidden, forbidden);
            try self.saveAccount(record, scratch);
            if (forbidden) {
                try self.store.family(.props).put(reservation_key, "1");
            } else {
                try self.store.family(.props).delete(reservation_key);
            }
            return record.adminInfo();
        }

        if (forbidden) {
            try self.store.family(.props).put(reservation_key, "1");
            return .{ .name = key, .flags = account_flag_forbidden, .registered = false };
        }
        if (self.store.family(.props).get(reservation_key) == null) return error.NotFound;
        try self.store.family(.props).delete(reservation_key);
        return .{ .name = key, .registered = false };
    }

    pub fn adminAccountInfo(self: *Services, name: []const u8) ServiceError!AccountAdminInfo {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const key = try accountKey(name);
        if (self.store.family(.accounts).get(key.asSlice())) |value| {
            return (try decodeAccount(value)).adminInfo();
        }
        if (self.accountForbiddenUnlocked(key.asSlice())) {
            return .{ .name = key, .flags = account_flag_forbidden, .registered = false };
        }
        return error.NotFound;
    }

    pub fn registerChannel(self: *Services, channel: []const u8, founder: []const u8, scratch: []u8) ServiceError!CommandResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const channel_key = try channelKey(channel);
        if (self.store.family(.chanregs).get(channel_key.asSlice()) != null) return error.AlreadyExists;
        const founder_key = try accountKey(founder);
        if (self.store.family(.accounts).get(founder_key.asSlice()) == null) return error.NotFound;

        var generation: [generation_len]u8 = undefined;
        self.store.io.randomSecure(&generation) catch self.store.io.random(&generation);

        const record = ChannelRecord{
            .name = ChannelName.init(channel_key.asSlice()) catch return error.InvalidChannel,
            .founder = AccountName.init(founder_key.asSlice()) catch return error.InvalidName,
            .generation = generation,
        };
        const encoded = try encodeChannel(record, scratch);
        try self.store.family(.chanregs).put(record.name.asSlice(), encoded);
        _ = try self.putAccess(record, record.founder, .founder, scratch);

        if (self.state) |hook| try hook.createChannel(record.name.asSlice());

        return .{ .registered_channel = record.info() };
    }

    pub fn dropChannel(self: *Services, channel: []const u8, actor: []const u8) ServiceError!CommandResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const record = try self.loadChannel(channel);
        try self.requireAccess(record, actor, .founder);
        try self.store.family(.chanregs).delete(record.name.asSlice());
        // Durable channel properties belong to the registration. Best effort:
        // a leftover row is inert, since restore and persistence both require
        // the channel to be registered.
        _ = self.chanPropPurgeChannelLocked(record.name.asSlice()) catch 0;
        if (self.state) |hook| try hook.dropChannel(record.name.asSlice());
        return .{ .dropped_channel = .{ .name = record.name } };
    }

    /// Transfer founder ownership of a registered channel. Only the CURRENT founder
    /// may transfer; the new founder must be a registered account. The new founder
    /// also receives an explicit FOUNDER access grant.
    pub fn transferChannel(self: *Services, channel: []const u8, actor: []const u8, new_founder: []const u8, scratch: []u8) ServiceError!CommandResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var record = try self.loadChannel(channel);
        const actor_key = try accountKey(actor);
        if (!std.ascii.eqlIgnoreCase(record.founder.asSlice(), actor_key.asSlice())) return error.Forbidden;
        const nf_key = try accountKey(new_founder);
        if (self.store.family(.accounts).get(nf_key.asSlice()) == null) return error.NotFound;

        record.founder = nf_key;
        const encoded = try encodeChannel(record, scratch);
        try self.store.family(.chanregs).put(record.name.asSlice(), encoded);
        _ = try self.putAccess(record, record.founder, .founder, scratch);
        return .{ .registered_channel = record.info() };
    }

    pub fn channelAccess(
        self: *Services,
        channel: []const u8,
        actor: []const u8,
        target: []const u8,
        action: AccessAction,
        level: AccessLevel,
        scratch: []u8,
    ) ServiceError!CommandResult {
        switch (action) {
            .query => {
                self.lock.lockShared();
                defer self.lock.unlockShared();
                return self.channelAccessUnlocked(channel, actor, target, action, level, scratch);
            },
            .grant, .revoke => {
                self.lock.lockExclusive();
                defer self.lock.unlockExclusive();
                return self.channelAccessUnlocked(channel, actor, target, action, level, scratch);
            },
        }
    }

    pub fn channelAccessList(
        self: *Services,
        channel: []const u8,
        actor: []const u8,
        out: []AccessInfo,
    ) ServiceError![]AccessInfo {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const record = try self.loadChannel(channel);
        try self.requireAccess(record, actor, .admin);
        var prefix_buf: [key_max]u8 = undefined;
        const prefix = try prefixedKey(access_prefix, record.name.asSlice(), "", &prefix_buf);
        var count: usize = 0;
        var it = self.store.maps[@backingInt(channel_access_family)].map.iterator();
        while (it.next()) |entry| {
            if (!std.mem.startsWith(u8, entry.key_ptr.*, prefix)) continue;
            const access = try decodeAccess(entry.value_ptr.*);
            if (!sameBytes(generation_len, &access.generation, &record.generation)) continue;
            if (count >= out.len) return error.BufferTooSmall;
            out[count] = access.info();
            count += 1;
        }
        return out[0..count];
    }

    /// Return the registered channel's founder and access-listed accounts
    /// without requiring an admin actor. Used by internal notification fan-out
    /// (WebPush) so closed-tab mentions/calls reach only authorized accounts.
    pub fn listChannelNotificationAccounts(
        self: *Services,
        channel: []const u8,
        out: []AccountName,
    ) ServiceError![]AccountName {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const record = self.loadChannel(channel) catch return out[0..0];
        var count: usize = 0;
        if (count < out.len) {
            out[count] = record.founder;
            count += 1;
        }
        var prefix_buf: [key_max]u8 = undefined;
        const prefix = try prefixedKey(access_prefix, record.name.asSlice(), "", &prefix_buf);
        var it = self.store.maps[@backingInt(channel_access_family)].map.iterator();
        while (it.next()) |entry| {
            if (!std.mem.startsWith(u8, entry.key_ptr.*, prefix)) continue;
            const access = decodeAccess(entry.value_ptr.*) catch continue;
            if (!sameBytes(generation_len, &access.generation, &record.generation)) continue;
            var dup = false;
            for (out[0..count]) |existing| {
                if (std.ascii.eqlIgnoreCase(existing.asSlice(), access.account.asSlice())) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;
            if (count >= out.len) break;
            out[count] = access.account;
            count += 1;
        }
        return out[0..count];
    }

    fn channelAccessUnlocked(
        self: *Services,
        channel: []const u8,
        actor: []const u8,
        target: []const u8,
        action: AccessAction,
        level: AccessLevel,
        scratch: []u8,
    ) ServiceError!CommandResult {
        const record = try self.loadChannel(channel);
        // Authorize BEFORE probing target-account existence. All three actions
        // require .admin, so hoisting the gate above the `.accounts` lookup
        // closes a registration-enumeration oracle: without it a non-admin
        // actor distinguished a registered target (Forbidden) from an
        // unregistered one (NotFound) on a channel they do not administer.
        try self.requireAccess(record, actor, .admin);
        const target_key = try accountKey(target);
        if (self.store.family(.accounts).get(target_key.asSlice()) == null) return error.NotFound;

        switch (action) {
            .query => {
                const access = try self.loadAccess(record, target_key.asSlice());
                return .{ .access = access.info() };
            },
            .grant => {
                if (level == .founder) try self.requireAccess(record, actor, .founder);
                const access = try self.putAccess(record, AccountName.init(target_key.asSlice()) catch return error.InvalidName, level, scratch);
                return .{ .access = access.info() };
            },
            .revoke => {
                try self.requireAccess(record, actor, .admin);
                if (std.mem.eql(u8, target_key.asSlice(), record.founder.asSlice())) return error.Forbidden;
                const existing = try self.loadAccess(record, target_key.asSlice());
                var key_buf: [key_max]u8 = undefined;
                const key = try accessKey(record.name.asSlice(), target_key.asSlice(), &key_buf);
                try self.store.delete(channel_access_family, key);
                return .{ .access_revoked = existing.info() };
            },
        }
    }

    pub fn channelAkick(
        self: *Services,
        channel: []const u8,
        actor: []const u8,
        mask: []const u8,
        action: AkickAction,
        reason: []const u8,
        scratch: []u8,
    ) ServiceError!CommandResult {
        switch (action) {
            .query => {
                self.lock.lockShared();
                defer self.lock.unlockShared();
                return self.channelAkickUnlocked(channel, actor, mask, action, reason, scratch);
            },
            .add, .remove => {
                self.lock.lockExclusive();
                defer self.lock.unlockExclusive();
                return self.channelAkickUnlocked(channel, actor, mask, action, reason, scratch);
            },
        }
    }

    /// Admit the complete live rule before crossing the durable commit cut.
    /// The daemon serializes mutations of live for this entire call. Failed or
    /// ambiguous durable commits retain OroStore's poison/cold-reopen contract;
    /// they never publish the live candidate or attempt a compensating write.
    pub fn channelAkickAdd(
        self: *Services,
        live: *svc_akick.AkickStore,
        channel: []const u8,
        actor: []const u8,
        mask: []const u8,
        reason: []const u8,
        added_at_ms: i64,
        scratch: []u8,
    ) ServiceError!AkickInfo {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;

        const record = try self.loadChannel(channel);
        try self.requireAccess(record, actor, .admin);
        const actor_key = try accountKey(actor);
        const akick = AkickRecord{
            .channel = record.name,
            .mask = try validateMask(mask),
            .generation = record.generation,
            .setter = AccountName.init(actor_key.asSlice()) catch return error.InvalidName,
            .reason = try validateReason(reason),
        };
        try self.admitAkickAddUnlocked(record, akick.mask.asSlice());
        const encoded = try encodeAkick(akick, scratch);
        var key_buf: [key_max]u8 = undefined;
        const key = try akickKey(record.name.asSlice(), akick.mask.asSlice(), &key_buf);
        var live_add = try live.prepareAdd(record.name.asSlice(), akick.mask.asSlice(), akick.reason.asSlice(), actor, added_at_ms, null);
        defer live_add.abort();
        var durable_put = try self.store.preparePut(channel_access_family, key, encoded);
        defer durable_put.abort();
        try durable_put.commit();
        live_add.commit();
        return akick.info();
    }

    pub fn channelAkickList(
        self: *Services,
        channel: []const u8,
        actor: []const u8,
        out: []AkickInfo,
    ) ServiceError![]AkickInfo {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const record = try self.loadChannel(channel);
        try self.requireAccess(record, actor, .admin);
        var prefix_buf: [key_max]u8 = undefined;
        const prefix = try prefixedKey(akick_prefix, record.name.asSlice(), "", &prefix_buf);
        var count: usize = 0;
        var it = self.store.maps[@backingInt(channel_access_family)].map.iterator();
        while (it.next()) |entry| {
            if (!std.mem.startsWith(u8, entry.key_ptr.*, prefix)) continue;
            const akick = try decodeAkick(entry.value_ptr.*);
            if (!sameBytes(generation_len, &akick.generation, &record.generation)) continue;
            if (count >= out.len) return error.BufferTooSmall;
            out[count] = akick.info();
            count += 1;
        }
        return out[0..count];
    }

    /// Both ADD entry points author the same bounded, replayable rule set.
    /// Existing keys retain their historical spelling; identity comparison
    /// follows the live store's trim + ASCII-fold semantics.
    fn admitAkickAddUnlocked(self: *Services, record: ChannelRecord, mask: []const u8) ServiceError!void {
        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;
        const trimmed = try svc_akick.validateAddMask(mask);
        var prefix_buf: [key_max]u8 = undefined;
        const prefix = try prefixedKey(akick_prefix, record.name.asSlice(), "", &prefix_buf);
        var count: usize = 0;
        var duplicate = false;
        var it = self.store.maps[@backingInt(channel_access_family)].map.iterator();
        while (it.next()) |entry| {
            if (!std.mem.startsWith(u8, entry.key_ptr.*, prefix)) continue;
            const existing = try decodeAkick(entry.value_ptr.*);
            if (!sameBytes(generation_len, &existing.generation, &record.generation)) continue;
            const existing_mask = svc_akick.validateAddMask(existing.mask.asSlice()) catch return error.InvalidRecord;
            count += 1;
            duplicate = duplicate or std.ascii.eqlIgnoreCase(existing_mask, trimmed);
        }
        if (duplicate) return error.Duplicate;
        if (count >= svc_akick.default_max_per_channel) return error.ListFull;
    }

    fn channelAkickUnlocked(
        self: *Services,
        channel: []const u8,
        actor: []const u8,
        mask: []const u8,
        action: AkickAction,
        reason: []const u8,
        scratch: []u8,
    ) ServiceError!CommandResult {
        const record = try self.loadChannel(channel);
        const clean_mask = try validateMask(mask);
        switch (action) {
            .query => {
                // An AKICK mask + its reason text is moderation state: gate the
                // query with the same .admin requirement as the list-all sibling
                // (channelAkickList) so an actor with no access to the channel
                // cannot read back the ban list mask/reason.
                try self.requireAccess(record, actor, .admin);
                const akick = try self.loadAkick(record, clean_mask.asSlice());
                return .{ .akick = akick.info() };
            },
            .add => {
                try self.requireAccess(record, actor, .admin);
                const actor_key = try accountKey(actor);
                const akick = AkickRecord{
                    .channel = record.name,
                    .mask = clean_mask,
                    .generation = record.generation,
                    .setter = AccountName.init(actor_key.asSlice()) catch return error.InvalidName,
                    .reason = try validateReason(reason),
                };
                try self.admitAkickAddUnlocked(record, clean_mask.asSlice());
                const encoded = try encodeAkick(akick, scratch);
                var key_buf: [key_max]u8 = undefined;
                const key = try akickKey(record.name.asSlice(), clean_mask.asSlice(), &key_buf);
                try self.store.put(channel_access_family, key, encoded);
                return .{ .akick = akick.info() };
            },
            .remove => {
                try self.requireAccess(record, actor, .admin);
                const existing = try self.loadAkick(record, clean_mask.asSlice());
                var key_buf: [key_max]u8 = undefined;
                const key = try akickKey(record.name.asSlice(), clean_mask.asSlice(), &key_buf);
                try self.store.delete(channel_access_family, key);
                return .{ .akick_removed = existing.info() };
            },
        }
    }

    pub fn setChannel(
        self: *Services,
        channel: []const u8,
        actor: []const u8,
        field: ChannelSetField,
        scratch: []u8,
    ) ServiceError!CommandResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var record = try self.loadChannel(channel);
        try self.requireAccess(record, actor, .admin);
        switch (field) {
            .flags => |flags| record.flags = flags,
            .mlock => |spec| record.mlock = try validateMlock(spec),
        }
        const encoded = try encodeChannel(record, scratch);
        try self.store.family(.chanregs).put(record.name.asSlice(), encoded);
        return .{ .set_channel = record.info() };
    }

    /// Set or clear a single registered-channel boolean flag bit (TOPICLOCK /
    /// GUARD / PRIVATE) while preserving the others. Requires founder-or-admin
    /// ACCESS on the channel. Persists the record so the flag survives recreation.
    pub fn setChannelFlag(
        self: *Services,
        channel: []const u8,
        actor: []const u8,
        flag: u32,
        on: bool,
        scratch: []u8,
    ) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var record = try self.loadChannel(channel);
        try self.requireAccess(record, actor, .admin);
        if (on) {
            record.flags |= flag;
        } else {
            record.flags &= ~flag;
        }
        const encoded = try encodeChannel(record, scratch);
        try self.store.family(.chanregs).put(record.name.asSlice(), encoded);
    }

    /// True when `flag` is set on `channel`'s registration record. False for an
    /// unregistered channel (read-only, no lock contention on the live path).
    pub fn channelFlagSet(self: *Services, channel: []const u8, flag: u32) bool {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        const record = self.loadChannel(channel) catch return false;
        return (record.flags & flag) != 0;
    }

    pub fn channelInfo(self: *Services, channel: []const u8) ServiceError!CommandResult {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const record = try self.loadChannel(channel);
        return .{ .channel_info = record.info() };
    }

    pub fn channelAccessLevelFor(self: *Services, channel: []const u8, account: []const u8) ServiceError!?AccessLevel {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        const record = try self.loadChannel(channel);
        const key = try accountKey(account);
        if (std.mem.eql(u8, key.asSlice(), record.founder.asSlice())) return .founder;
        const access = self.loadAccess(record, key.asSlice()) catch |err| switch (err) {
            error.NotFound => return null,
            else => return err,
        };
        return access.level;
    }

    pub fn persistWard(self: *Services, ward: ReplayWard, scratch: []u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const key = try wardKey(ward.match, ward.pattern, scratch);
        var value_buf: [ward_value_max]u8 = undefined;
        const value = try encodeWard(ward, &value_buf);
        try self.store.family(.bans).put(key, value);
    }

    pub fn deleteWard(self: *Services, match: []const u8, pattern: []const u8, scratch: []u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const key = try wardKey(match, pattern, scratch);
        try self.store.family(.bans).delete(key);
    }

    /// Persist (add or replace) one server-level IRCX ACCESS / SACCESS entry so
    /// it survives restart and hot-rebuild. Mirrors `persistWard`: keyed by
    /// `saccess:<type>:<mask>` in the durable `bans` family. Idempotent — a
    /// re-add of the same type+mask overwrites the prior value.
    pub fn persistSaccess(self: *Services, entry: ReplaySaccess, scratch: []u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const key = try saccessKey(entry.entry_type, entry.mask, scratch);
        var value_buf: [saccess_value_max]u8 = undefined;
        const value = try encodeSaccess(entry, &value_buf);
        try self.store.family(.bans).put(key, value);
    }

    /// Remove one persisted SACCESS entry by type+mask. Restart-safe: a delete
    /// that mutated the live store is durably reflected.
    pub fn deleteSaccess(self: *Services, entry_type: []const u8, mask: []const u8, scratch: []u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        const key = try saccessKey(entry_type, mask, scratch);
        try self.store.family(.bans).delete(key);
    }

    /// Remove all persisted SACCESS entries (optionally one type). Mirrors the
    /// live `ServerAccessStore.clear` so a CLEAR is durable across restart.
    ///
    /// Keys are snapshotted into a caller-owned buffer BEFORE any delete: the
    /// store frees the map-owned key on delete, so deleting straight from a
    /// borrowed iterator key would be a use-after-free (the WAL/changefeed
    /// re-reads the key after the map entry is freed).
    pub fn clearSaccess(self: *Services, entry_type: ?[]const u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();

        var key_store: [256][saccess_key_max]u8 = undefined;
        var key_lens: [256]usize = undefined;
        var keys_len: usize = 0;
        {
            var it = self.store.maps[@backingInt(store_mod.Family.bans)].map.iterator();
            while (it.next()) |entry| {
                const key = entry.key_ptr.*;
                if (!std.mem.startsWith(u8, key, saccess_prefix)) continue;
                if (entry_type) |want| {
                    const decoded = decodeSaccess(entry.value_ptr.*) catch continue;
                    if (!std.ascii.eqlIgnoreCase(decoded.entry_type, want)) continue;
                }
                if (keys_len >= key_store.len or key.len > saccess_key_max) continue;
                @memcpy(key_store[keys_len][0..key.len], key);
                key_lens[keys_len] = key.len;
                keys_len += 1;
            }
        }
        for (0..keys_len) |idx| {
            self.store.family(.bans).delete(key_store[idx][0..key_lens[idx]]) catch {};
        }
    }

    // ── Account recognition masks (svc_acclist feature; RECOGNIZE command) ───────
    // Per-account hostmask list. Stored as ONE newline-joined value in the `.props`
    // family — durable, restart-safe, and isolated from account/channel records
    // (so it can never corrupt them). Matching uses `svc_acclist.globMatch`.
    const recognize_prefix = "rcg\x00";
    const recognize_max_masks: usize = svc_acclist.default_max_masks;
    const recognize_mask_max: usize = 128;
    const recognize_key_max: usize = recognize_prefix.len + account_max;
    const recognize_value_max: usize = recognize_max_masks * (recognize_mask_max + 1);

    pub const RecognizeAdd = enum { added, already_present, list_full, invalid_mask };

    fn recognizeKey(buf: []u8, account: []const u8) ?[]const u8 {
        if (account.len == 0 or account.len > account_max) return null;
        if (buf.len < recognize_prefix.len + account.len) return null;
        @memcpy(buf[0..recognize_prefix.len], recognize_prefix);
        for (account, 0..) |c, i| buf[recognize_prefix.len + i] = std.ascii.toLower(c);
        return buf[0 .. recognize_prefix.len + account.len];
    }

    fn validRecognizeMask(mask: []const u8) bool {
        if (mask.len == 0 or mask.len > recognize_mask_max) return false;
        for (mask) |c| {
            if (c < 0x20 or c == '\n' or c == 0) return false;
        }
        return true;
    }

    /// True if `hostmask` (nick!user@host) matches any recognition mask owned by
    /// `account`. Reads the durable mirror, so it is correct immediately after a
    /// restart with no in-memory warm-up.
    pub fn recognizeMatches(self: *Services, account: []const u8, hostmask: []const u8) bool {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        if (self.store.preparedWritesPoisoned()) return false;
        var kb: [recognize_key_max]u8 = undefined;
        const key = recognizeKey(&kb, account) orelse return false;
        const blob = self.store.family(.props).get(key) orelse return false;
        var it = std.mem.splitScalar(u8, blob, '\n');
        while (it.next()) |mask| {
            if (mask.len != 0 and svc_acclist.globMatch(mask, hostmask)) return true;
        }
        return false;
    }

    /// Copy the newline-joined recognition mask blob for `account` into `out`,
    /// returning the populated slice ("" when none). Used by RECOGNIZE LIST.
    pub fn recognizeBlob(self: *Services, account: []const u8, out: []u8) []const u8 {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [recognize_key_max]u8 = undefined;
        const key = recognizeKey(&kb, account) orelse return out[0..0];
        const blob = self.store.family(.props).get(key) orelse return out[0..0];
        const n = @min(blob.len, out.len);
        @memcpy(out[0..n], blob[0..n]);
        return out[0..n];
    }

    /// Add `mask` to `account`'s recognition list (durable). Idempotent; bounded
    /// by `recognize_max_masks`.
    pub fn recognizeAdd(self: *Services, account: []const u8, mask: []const u8) ServiceError!RecognizeAdd {
        if (!validRecognizeMask(mask)) return .invalid_mask;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [recognize_key_max]u8 = undefined;
        const key = recognizeKey(&kb, account) orelse return .invalid_mask;
        const existing = self.store.family(.props).get(key) orelse "";
        var count: usize = 0;
        var it = std.mem.splitScalar(u8, existing, '\n');
        while (it.next()) |m| {
            if (m.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(m, mask)) return .already_present;
            count += 1;
        }
        if (count >= recognize_max_masks) return .list_full;
        var vbuf: [recognize_value_max]u8 = undefined;
        var w = std.Io.Writer.fixed(&vbuf);
        if (existing.len != 0) {
            w.writeAll(existing) catch return .list_full;
            w.writeAll("\n") catch return .list_full;
        }
        w.writeAll(mask) catch return .list_full;
        try self.store.family(.props).put(key, w.buffered());
        return .added;
    }

    /// Remove `mask` from `account`'s recognition list (durable). Returns whether
    /// a mask was actually removed.
    pub fn recognizeDel(self: *Services, account: []const u8, mask: []const u8) ServiceError!bool {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [recognize_key_max]u8 = undefined;
        const key = recognizeKey(&kb, account) orelse return false;
        const existing = self.store.family(.props).get(key) orelse return false;
        var vbuf: [recognize_value_max]u8 = undefined;
        var w = std.Io.Writer.fixed(&vbuf);
        var found = false;
        var remaining: usize = 0;
        var it = std.mem.splitScalar(u8, existing, '\n');
        while (it.next()) |m| {
            if (m.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(m, mask)) {
                found = true;
                continue;
            }
            if (remaining != 0) w.writeAll("\n") catch return found;
            w.writeAll(m) catch return found;
            remaining += 1;
        }
        if (!found) return false;
        if (remaining == 0) {
            try self.store.family(.props).delete(key);
        } else {
            try self.store.family(.props).put(key, w.buffered());
        }
        return true;
    }

    // ── Durable account-scoped IRCv3 METADATA (web-client profiles) ─────────────
    // The live metadata store (server.metadata) is in-memory; these helpers mirror
    // a logged-in user's OWN metadata into the durable `.props` family keyed by
    // ACCOUNT, so a profile (avatar/display-name/…) survives a cold restart and is
    // restored into the live store on next login. Value = "<vis-token>\x00<value>".
    // Isolated key namespace ("mda\x00…") — never touches account/channel records.
    const metadata_prefix = "mda\x00";
    const metadata_key_max = 64;
    const metadata_value_max = 512;
    const metadata_full_key_max = metadata_prefix.len + account_max + 1 + metadata_key_max;

    fn metadataAccountPrefix(buf: []u8, account: []const u8) ?[]const u8 {
        if (account.len == 0 or account.len > account_max) return null;
        if (buf.len < metadata_prefix.len + account.len + 1) return null;
        @memcpy(buf[0..metadata_prefix.len], metadata_prefix);
        for (account, 0..) |c, i| buf[metadata_prefix.len + i] = std.ascii.toLower(c);
        buf[metadata_prefix.len + account.len] = 0;
        return buf[0 .. metadata_prefix.len + account.len + 1];
    }

    fn metadataKey(buf: []u8, account: []const u8, key: []const u8) ?[]const u8 {
        if (key.len == 0 or key.len > metadata_key_max) return null;
        var pb: [metadata_full_key_max]u8 = undefined;
        const prefix = metadataAccountPrefix(&pb, account) orelse return null;
        if (buf.len < prefix.len + key.len) return null;
        @memcpy(buf[0..prefix.len], prefix);
        @memcpy(buf[prefix.len .. prefix.len + key.len], key);
        return buf[0 .. prefix.len + key.len];
    }

    pub fn metadataPut(self: *Services, account: []const u8, key: []const u8, value: []const u8, vis_token: []const u8) ServiceError!void {
        if (value.len > metadata_value_max or vis_token.len == 0 or vis_token.len > 16) return;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [metadata_full_key_max]u8 = undefined;
        const k = metadataKey(&kb, account, key) orelse return;
        var vb: [metadata_value_max + 24]u8 = undefined;
        var w = std.Io.Writer.fixed(&vb);
        w.writeAll(vis_token) catch return;
        w.writeAll("\x00") catch return;
        w.writeAll(value) catch return;
        try self.store.family(.props).put(k, w.buffered());
    }

    pub fn metadataDelete(self: *Services, account: []const u8, key: []const u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [metadata_full_key_max]u8 = undefined;
        const k = metadataKey(&kb, account, key) orelse return;
        try self.store.family(.props).delete(k);
    }

    /// Invoke `cb(ctx, key, value, vis_token)` for every durable metadata entry
    /// owned by `account`. Used to restore a user's profile metadata at login.
    pub fn metadataForEach(self: *Services, account: []const u8, ctx: anytype, comptime cb: fn (@TypeOf(ctx), []const u8, []const u8, []const u8) void) void {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var pb: [metadata_full_key_max]u8 = undefined;
        const prefix = metadataAccountPrefix(&pb, account) orelse return;
        var it = self.store.maps[@backingInt(store_mod.Family.props)].map.iterator();
        while (it.next()) |entry| {
            const k = entry.key_ptr.*;
            if (!std.mem.startsWith(u8, k, prefix)) continue;
            const blob = entry.value_ptr.*;
            const sep = std.mem.indexOfScalar(u8, blob, 0) orelse continue;
            cb(ctx, k[prefix.len..], blob[sep + 1 ..], blob[0..sep]);
        }
    }

    // ── Durable IRCX channel PROP facts (survive a cold restart of every node) ──
    // One `.props` row per (channel, key) under "cprop\x00<lc chan>\x00<lc key>",
    // carrying the LWW clock (owner, hlc, present, origin node/pubkey/sig), the
    // display spellings and the value. Tombstones are persisted so a delete is
    // not resurrected on cold boot. Codec: `channel_prop_durable.zig`.
    pub const ChanPropRow = channel_prop_durable.Row;

    pub const ChanPropScan = struct {
        /// Rows decoded and handed to the callback.
        rows: usize = 0,
        /// `cprop` rows skipped because key or value failed strict decode.
        corrupt: usize = 0,
    };

    /// Durably upsert one channel PROP fact (present or tombstone). A
    /// non-persistable entity/key (secret, read-only/computed, MEMBERLIMIT,
    /// read markers, member entities) is a silent no-op so callers may invoke
    /// this on every accepted clock. A malformed row (bad owner/sig shape,
    /// tombstone carrying a value, exhausted hlc) is `error.InvalidValue`; a
    /// row exceeding the opened store's `max_record_bytes` is `RecordTooLarge`.
    pub fn chanPropPut(self: *Services, row: ChanPropRow) ServiceError!void {
        if (!channel_prop_durable.persistableEntity(row.channel, row.key)) return;
        var kb: [channel_prop_durable.max_row_key_len]u8 = undefined;
        const key = channel_prop_durable.writeRowKey(&kb, row.channel, row.key) orelse return;
        var vb: [channel_prop_durable.max_row_value_len]u8 = undefined;
        const value = channel_prop_durable.encode(&vb, row) catch return error.InvalidValue;
        const payload = store_contracts.payload_header_len + key.len + value.len;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        if (payload > self.store.admissionLimits().max_record_bytes) return error.RecordTooLarge;
        try self.store.family(.props).put(key, value);
    }

    /// Hard-remove one channel PROP row (no tombstone). Non-persistable
    /// entity/key is a no-op; deleting an absent row is a no-op.
    pub fn chanPropDelete(self: *Services, channel: []const u8, key: []const u8) ServiceError!void {
        var kb: [channel_prop_durable.max_row_key_len]u8 = undefined;
        const row_key = channel_prop_durable.writeRowKey(&kb, channel, key) orelse return;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        if (self.store.get(.props, row_key) == null) return;
        try self.store.family(.props).delete(row_key);
    }

    /// Invoke `cb(ctx, row)` for every durable channel PROP row (cold-boot
    /// restore). Slices in `row` borrow store memory and are valid only for the
    /// duration of the callback (copy what you keep). Runs under the shared
    /// lock: `cb` must not call back into `Services`.
    ///
    /// Corrupt rows are skipped and counted, not fatal. Precedent:
    /// `metadataForEach` / keeptopic restore skip undecodable rows, whereas
    /// fail-closed loaders (DPROP1 credential props, webpush prune) guard
    /// security authority. Channel props are public, non-authoritative LWW
    /// facts that the mesh re-converges; one bad row must not brick boot. The
    /// caller should log `corrupt > 0`.
    pub fn chanPropForEach(self: *Services, ctx: anytype, comptime cb: fn (@TypeOf(ctx), ChanPropRow) void) ChanPropScan {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var scan: ChanPropScan = .{};
        var it = self.store.maps[@backingInt(store_mod.Family.props)].map.iterator();
        while (it.next()) |entry| {
            const k = entry.key_ptr.*;
            if (!std.mem.startsWith(u8, k, channel_prop_durable.prefix)) continue;
            const row = channel_prop_durable.decodeStored(k, entry.value_ptr.*) catch {
                scan.corrupt += 1;
                continue;
            };
            scan.rows += 1;
            cb(ctx, row);
        }
        return scan;
    }

    /// Remove every durable PROP row (present and tombstone) of one channel.
    /// Returns the number of rows removed. Rows are deleted in atomic groups of
    /// up to four; an error mid-way leaves the remaining rows (idempotent retry).
    pub fn chanPropPurgeChannel(self: *Services, channel: []const u8) ServiceError!usize {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        return self.chanPropPurgeChannelLocked(channel);
    }

    /// `chanPropPurgeChannel` for a caller already holding the exclusive lock.
    fn chanPropPurgeChannelLocked(self: *Services, channel: []const u8) ServiceError!usize {
        var pb: [channel_prop_durable.max_channel_prefix_len]u8 = undefined;
        const chan_prefix = channel_prop_durable.writeChannelPrefix(&pb, channel) orelse return 0;
        var removed: usize = 0;
        while (true) {
            // Collect into stack copies first: the batch commit may replace tables,
            // so no iterator or borrowed key survives across it.
            var keys: [4][channel_prop_durable.max_row_key_len]u8 = undefined;
            var lens: [4]usize = undefined;
            var count: usize = 0;
            var it = self.store.maps[@backingInt(store_mod.Family.props)].map.iterator();
            while (it.next()) |entry| {
                const k = entry.key_ptr.*;
                if (!std.mem.startsWith(u8, k, chan_prefix)) continue;
                // Rows longer than the codec bound cannot be produced by
                // chanPropPut; leave them to fail decode (counted at boot).
                if (k.len > channel_prop_durable.max_row_key_len) continue;
                @memcpy(keys[count][0..k.len], k);
                lens[count] = k.len;
                count += 1;
                if (count == keys.len) break;
            }
            if (count == 0) return removed;
            var mutations: [4]store_mod.BatchMutation = undefined;
            for (0..count) |i| mutations[i] = .{ .family = .props, .kind = .delete, .key = keys[i][0..lens[i]] };
            var prepared = try self.store.prepareBatch(mutations[0..count]);
            defer prepared.deinit();
            try prepared.commit();
            removed += count;
        }
    }

    // ── Durable account-scoped SILENCE (ignore list survives reconnect/restart) ──
    // One newline-joined blob per account in `.props` ("sil\x00<account>"). The live
    // per-nick `server.silence` store is restored from this at login.
    const silence_prefix = "sil\x00";
    const silence_max_masks: usize = 64;
    const silence_mask_max: usize = 128;
    const silence_key_max: usize = silence_prefix.len + account_max;
    const silence_value_max: usize = silence_max_masks * (silence_mask_max + 1);

    fn silenceKey(buf: []u8, account: []const u8) ?[]const u8 {
        if (account.len == 0 or account.len > account_max) return null;
        if (buf.len < silence_prefix.len + account.len) return null;
        @memcpy(buf[0..silence_prefix.len], silence_prefix);
        for (account, 0..) |c, i| buf[silence_prefix.len + i] = std.ascii.toLower(c);
        return buf[0 .. silence_prefix.len + account.len];
    }

    pub fn silencePersistAdd(self: *Services, account: []const u8, mask: []const u8) ServiceError!void {
        if (mask.len == 0 or mask.len > silence_mask_max) return;
        for (mask) |c| if (c < 0x20 or c == '\n' or c == 0) return;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [silence_key_max]u8 = undefined;
        const k = silenceKey(&kb, account) orelse return;
        const existing = self.store.family(.props).get(k) orelse "";
        var count: usize = 0;
        var it = std.mem.splitScalar(u8, existing, '\n');
        while (it.next()) |m| {
            if (m.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(m, mask)) return;
            count += 1;
        }
        if (count >= silence_max_masks) return;
        var vb: [silence_value_max]u8 = undefined;
        var w = std.Io.Writer.fixed(&vb);
        if (existing.len != 0) {
            w.writeAll(existing) catch return;
            w.writeAll("\n") catch return;
        }
        w.writeAll(mask) catch return;
        try self.store.family(.props).put(k, w.buffered());
    }

    pub fn silencePersistDel(self: *Services, account: []const u8, mask: []const u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [silence_key_max]u8 = undefined;
        const k = silenceKey(&kb, account) orelse return;
        const existing = self.store.family(.props).get(k) orelse return;
        var vb: [silence_value_max]u8 = undefined;
        var w = std.Io.Writer.fixed(&vb);
        var remaining: usize = 0;
        var it = std.mem.splitScalar(u8, existing, '\n');
        while (it.next()) |m| {
            if (m.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(m, mask)) continue;
            if (remaining != 0) w.writeAll("\n") catch return;
            w.writeAll(m) catch return;
            remaining += 1;
        }
        if (remaining == 0) {
            try self.store.family(.props).delete(k);
        } else {
            try self.store.family(.props).put(k, w.buffered());
        }
    }

    /// Invoke `cb(ctx, mask)` for each persisted SILENCE mask owned by `account`.
    pub fn silenceForEach(self: *Services, account: []const u8, ctx: anytype, comptime cb: fn (@TypeOf(ctx), []const u8) void) void {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [silence_key_max]u8 = undefined;
        const k = silenceKey(&kb, account) orelse return;
        const blob = self.store.family(.props).get(k) orelse return;
        var it = std.mem.splitScalar(u8, blob, '\n');
        while (it.next()) |m| {
            if (m.len != 0) cb(ctx, m);
        }
    }

    // ── Durable Web Push subscriptions (per-account blob) ───────────────────────
    // One serialized subscription list per account in `.props` ("wps\x00<account>").
    // The blob format is owned by daemon/webpush.zig (encodeList/decodeList);
    // services just stores it. Same private-namespace rule as TOTP: never
    // reachable through the METADATA command surface.
    const webpush_prefix = "wps\x00";
    const webpush_key_max = webpush_prefix.len + account_max;
    /// 3 subscriptions × (512-byte endpoint + b64url keys + separators), rounded up.
    pub const webpush_value_max: usize = 4096;

    fn webpushKey(buf: []u8, account: []const u8) ?[]const u8 {
        if (account.len == 0 or account.len > account_max) return null;
        if (buf.len < webpush_prefix.len + account.len) return null;
        @memcpy(buf[0..webpush_prefix.len], webpush_prefix);
        for (account, 0..) |c, i| buf[webpush_prefix.len + i] = std.ascii.toLower(c);
        return buf[0 .. webpush_prefix.len + account.len];
    }

    /// Copy of the account's stored subscription blob (caller frees), or null.
    pub fn webpushGetAlloc(self: *Services, allocator: std.mem.Allocator, account: []const u8) ?[]u8 {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [webpush_key_max]u8 = undefined;
        const k = webpushKey(&kb, account) orelse return null;
        const blob = self.store.family(.props).get(k) orelse return null;
        return allocator.dupe(u8, blob) catch null;
    }

    /// Exact stored blob copy. Missing state alone returns null; source poison,
    /// invalid names and allocator failure remain explicit. Decode remains the
    /// typed consumer's obligation and malformed data is never called absent.
    pub fn webpushGetAllocStrict(self: *Services, allocator: std.mem.Allocator, account: []const u8) (ServiceError || std.mem.Allocator.Error)!?[]u8 {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;
        const canonical = try accountKey(account);
        var kb: [webpush_key_max]u8 = undefined;
        const k = webpushKey(&kb, canonical.asSlice()) orelse return error.InvalidName;
        const blob = self.store.family(.props).get(k) orelse return null;
        return try allocator.dupe(u8, blob);
    }

    /// Replace the account's subscription blob; empty blob deletes the record.
    pub fn webpushPut(self: *Services, account: []const u8, blob: []const u8) ServiceError!void {
        if (blob.len > webpush_value_max) return;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [webpush_key_max]u8 = undefined;
        const k = webpushKey(&kb, account) orelse return;
        if (blob.len == 0) {
            try self.store.family(.props).delete(k);
        } else {
            try self.store.family(.props).put(k, blob);
        }
    }

    /// Closed shared-context dispatch cannot turn invalid/oversized input into
    /// an accepted no-op. The actual source lock and fixed webpush namespace
    /// protect the original Store; these keys cannot address authority rows.
    /// All fallible staging precedes synced no-fail RAM publication. Ambiguous
    /// IO retains prior live state and poisons this exact Store until cold open.
    pub fn webpushPutStrict(self: *Services, account: []const u8, blob: []const u8) ServiceError!void {
        if (blob.len > webpush_value_max) return error.InvalidValue;
        const canonical = try accountKey(account);
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [webpush_key_max]u8 = undefined;
        const k = webpushKey(&kb, canonical.asSlice()) orelse return error.InvalidName;
        var prepared = try self.store.prepareBatch(&.{
            .{ .family = .props, .kind = if (blob.len == 0) .delete else .put, .key = k, .value = if (blob.len == 0) null else blob },
        });
        defer prepared.abort();
        try prepared.commit();
    }

    pub const WebpushPruneResult = struct {
        rows_examined: usize = 0,
        rows_changed: usize = 0,
        subscriptions_removed: usize = 0,
    };
    const WebpushPruneRow = struct {
        key: [webpush_key_max]u8,
        key_len: usize,
        blob: ?[]u8,

        fn before(_: void, a: WebpushPruneRow, b: WebpushPruneRow) bool {
            return std.mem.lessThan(u8, a.key[0..a.key_len], b.key[0..b.key_len]);
        }
    };

    /// Prune an original worker-owned dead-endpoint cut from EVERY actual
    /// private Webpush row in this Services' Store. The caller retains that
    /// cut until this entire operation succeeds; no input ownership is taken.
    /// All namespace rows strictly decode before the first mutation. Each
    /// prepared group is synced before publication. A later failure can leave
    /// a durable prefix of groups; retrying the complete cut is idempotent.
    /// Ambiguous write/sync poisons the original Store and requires cold reopen.
    /// The serialized Services lock also excludes concurrent subscription edits.
    pub fn webpushPruneDead(self: *Services, allocator: std.mem.Allocator, endpoints: []const []const u8) !WebpushPruneResult {
        return self.webpushPruneDeadImpl(allocator, endpoints, null);
    }
    /// Lifecycle consumer variant: use the original absolute source deadline.
    /// Deadline checks precede each staged row and each prepared commit. A
    /// completed sync can still leave a durable prefix before a later timeout;
    /// fsync itself is not made cancelable by this admission check.
    pub fn webpushPruneDeadUntil(self: *Services, allocator: std.mem.Allocator, endpoints: []const []const u8, deadline: std.Io.Clock.Timestamp) !WebpushPruneResult {
        if (deadline.clock != .awake) return error.InvalidDeadline;
        return self.webpushPruneDeadImpl(allocator, endpoints, deadline);
    }
    fn requireWebpushPruneDeadline(self: *Services, deadline: ?std.Io.Clock.Timestamp) !void {
        if (deadline) |until| if (std.Io.Clock.Timestamp.compare(std.Io.Clock.Timestamp.now(self.store.io, .awake), .gte, until)) return error.Timeout;
    }
    fn webpushPruneDeadImpl(self: *Services, allocator: std.mem.Allocator, endpoints: []const []const u8, deadline: ?std.Io.Clock.Timestamp) !WebpushPruneResult {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        try self.requireWebpushPruneDeadline(deadline);
        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;
        for (endpoints) |endpoint| if (!webpush_mod.validEndpoint(endpoint)) return error.InvalidValue;
        if (endpoints.len == 0) return .{};

        var rows: std.ArrayListUnmanaged(WebpushPruneRow) = .empty;
        defer {
            for (rows.items) |row| if (row.blob) |blob| {
                std.crypto.secureZero(u8, blob);
                allocator.free(blob);
            };
            rows.deinit(allocator);
        }
        var result: WebpushPruneResult = .{};
        var iterator = self.store.maps[@backingInt(store_mod.Family.props)].map.iterator();
        while (iterator.next()) |entry| {
            try self.requireWebpushPruneDeadline(deadline);
            const key = entry.key_ptr.*;
            if (!std.mem.startsWith(u8, key, webpush_prefix)) continue;
            const account = key[webpush_prefix.len..];
            const canonical = canonicalAccount(account) catch return error.InvalidRecord;
            if (!std.mem.eql(u8, canonical.asSlice(), account)) return error.InvalidRecord;
            const blob = entry.value_ptr.*;
            if (blob.len == 0 or blob.len > webpush_value_max) return error.InvalidRecord;
            const subs = try webpush_mod.decodeList(allocator, blob);
            defer {
                for (subs) |*sub| std.crypto.secureZero(u8, &sub.auth);
                webpush_mod.freeList(allocator, subs);
            }
            if (subs.len == 0 or subs.len > webpush_mod.max_subscriptions_per_account) return error.InvalidRecord;
            var kept: [webpush_mod.max_subscriptions_per_account]webpush_mod.Subscription = undefined;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&kept));
            var count: usize = 0;
            for (subs, 0..) |sub, index| {
                if (!webpush_mod.validEndpoint(sub.endpoint)) return error.InvalidRecord;
                for (subs[0..index]) |previous| if (std.mem.eql(u8, previous.endpoint, sub.endpoint)) return error.InvalidRecord;
                var dead = false;
                for (endpoints) |endpoint| if (std.mem.eql(u8, sub.endpoint, endpoint)) {
                    dead = true;
                    break;
                };
                if (!dead) {
                    kept[count] = sub;
                    count += 1;
                }
            }
            result.rows_examined = try std.math.add(usize, result.rows_examined, 1);
            if (count == subs.len) continue;
            const next_rows_changed = try std.math.add(usize, result.rows_changed, 1);
            const next_removed = try std.math.add(usize, result.subscriptions_removed, subs.len - count);
            var row: WebpushPruneRow = .{ .key = undefined, .key_len = key.len, .blob = null };
            @memcpy(row.key[0..key.len], key);
            if (count != 0) row.blob = try webpush_mod.encodeList(allocator, kept[0..count]);
            errdefer if (row.blob) |owned| {
                std.crypto.secureZero(u8, owned);
                allocator.free(owned);
            };
            try rows.append(allocator, row);
            result.rows_changed = next_rows_changed;
            result.subscriptions_removed = next_removed;
        }
        // Keys/blobs are independent of the Store iterator and of earlier
        // committed rows. Prepared WAL preflight/compaction may replace tables.
        std.mem.sort(WebpushPruneRow, rows.items, {}, WebpushPruneRow.before);
        var offset: usize = 0;
        while (offset < rows.items.len) {
            try self.requireWebpushPruneDeadline(deadline);
            // Current OroStore prepared groups support at most four mutations.
            var mutations: [4]store_mod.BatchMutation = undefined;
            const count = @min(mutations.len, rows.items.len - offset);
            for (rows.items[offset..][0..count], mutations[0..count]) |*row, *mutation| mutation.* = .{
                .family = .props,
                .kind = if (row.blob != null) .put else .delete,
                .key = row.key[0..row.key_len],
                .value = row.blob,
            };
            var prepared = try self.store.prepareBatch(mutations[0..count]);
            defer prepared.deinit();
            try self.requireWebpushPruneDeadline(deadline);
            try prepared.commit();
            offset += count;
        }
        return result;
    }

    // ── Durable account-scoped TOTP secret (2FA enrollment survives restart) ────
    // The base32 shared secret for an account's ACTIVE TOTP enrollment, stored in
    // the private `.props` family under "tot\x00<account>". This namespace is
    // NEVER exposed via the IRCv3 METADATA command (which reads only the "mda\x00"
    // prefix), so the secret is not client-readable — it is server-side state used
    // solely to verify a login second factor. Only a confirmed enrollment is
    // persisted; a pending (unconfirmed) secret lives only in the in-memory store.
    pub const totp_secret_max: usize = 64; // base32 of up to ~40 raw bytes
    const totp_prefix = "tot\x00";
    const totp_key_max: usize = totp_prefix.len + account_max;

    fn totpKey(buf: []u8, account: []const u8) ?[]const u8 {
        if (account.len == 0 or account.len > account_max) return null;
        if (buf.len < totp_prefix.len + account.len) return null;
        @memcpy(buf[0..totp_prefix.len], totp_prefix);
        for (account, 0..) |c, i| buf[totp_prefix.len + i] = std.ascii.toLower(c);
        return buf[0 .. totp_prefix.len + account.len];
    }

    /// Persist the active TOTP policy and revoke every SASL token minted under
    /// its predecessor in one synced record. All allocations precede that cut;
    /// preparation failures leave the old policy and token authority unchanged.
    /// Ambiguous writes poison authentication until cold WAL replay resolves
    /// which complete policy crossed the durability boundary.
    pub fn totpPolicyCommit(self: *Services, account: []const u8, secret_b32: ?[]const u8) ServiceError!void {
        if (secret_b32) |secret| {
            if (secret.len == 0 or secret.len > totp_secret_max) return error.InvalidValue;
        }
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;
        const canonical = try accountKey(account);
        var totp_key_buf: [totp_key_max]u8 = undefined;
        const totp_key = totpKey(&totp_key_buf, canonical.asSlice()) orelse return error.BufferTooSmall;
        var token_account_key_buf: [session_token_account_key_max]u8 = undefined;
        const token_account_key = sessionTokenAccountKey(&token_account_key_buf, canonical.asSlice()) orelse return error.BufferTooSmall;
        var prepared = try self.store.prepareBatch(&.{
            .{ .family = .props, .kind = if (secret_b32 == null) .delete else .put, .key = totp_key, .value = secret_b32 },
            .{ .family = .props, .kind = .delete, .key = token_account_key },
        });
        defer prepared.abort();
        try prepared.commit();
    }

    /// Persist the active secret and atomically invalidate prior SASL tokens.
    pub fn totpSecretPut(self: *Services, account: []const u8, secret_b32: []const u8) ServiceError!void {
        try self.totpPolicyCommit(account, secret_b32);
    }

    /// Copy the account's persisted TOTP secret into `out`, or null when none is
    /// stored (or it does not fit `out`). The returned slice aliases `out`.
    pub fn totpSecretGet(self: *Services, account: []const u8, out: []u8) ?[]const u8 {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [totp_key_max]u8 = undefined;
        const k = totpKey(&kb, account) orelse return null;
        const v = self.store.family(.props).get(k) orelse return null;
        if (v.len == 0 or v.len > out.len) return null;
        @memcpy(out[0..v.len], v);
        return out[0..v.len];
    }

    /// Remove the account's persisted TOTP secret (disable 2FA). Idempotent.
    pub fn totpSecretDelete(self: *Services, account: []const u8) ServiceError!void {
        try self.totpPolicyCommit(account, null);
    }

    /// True when the account has a persisted (active) TOTP secret.
    pub fn totpEnrolled(self: *Services, account: []const u8) bool {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [totp_key_max]u8 = undefined;
        const k = totpKey(&kb, account) orelse return false;
        return self.store.family(.props).get(k) != null;
    }

    // ── Account recovery codes (Era 2 B8) ───────────────────────────────────
    // Single-use offline login codes. Stored hashed under props key
    // "rcd\x00<account>" (never client-readable via METADATA). Format of value:
    // concatenation of remaining 32-byte SHA-256 digests (count = value.len/32).
    pub const recovery_code_count: usize = 10;
    pub const recovery_code_raw_len: usize = 10; // printable alnum body (no dashes)
    pub const recovery_digest_len: usize = 32;
    const rcd_prefix = "rcd\x00";
    const rcd_key_max: usize = rcd_prefix.len + account_max;
    const rcd_blob_max: usize = recovery_code_count * recovery_digest_len;

    fn rcdKey(buf: []u8, account: []const u8) ?[]const u8 {
        if (account.len == 0 or account.len > account_max) return null;
        if (buf.len < rcd_prefix.len + account.len) return null;
        @memcpy(buf[0..rcd_prefix.len], rcd_prefix);
        for (account, 0..) |c, i| buf[rcd_prefix.len + i] = std.ascii.toLower(c);
        return buf[0 .. rcd_prefix.len + account.len];
    }

    fn hashRecoveryCode(out: *[recovery_digest_len]u8, account: []const u8, code: []const u8) void {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update("onyx-recovery-v1|");
        // Domain-separate by account so a leaked digest cannot be replayed across accounts.
        var acc_l: [account_max]u8 = undefined;
        const n = @min(account.len, account_max);
        for (account[0..n], 0..) |c, i| acc_l[i] = std.ascii.toLower(c);
        h.update(acc_l[0..n]);
        h.update("|");
        h.update(code);
        h.final(out);
    }

    /// How many unused recovery codes remain (0 if none stored).
    pub fn recoveryCodesRemaining(self: *Services, account: []const u8) usize {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [rcd_key_max]u8 = undefined;
        const k = rcdKey(&kb, account) orelse return 0;
        const v = self.store.family(.props).get(k) orelse return 0;
        if (v.len % recovery_digest_len != 0) return 0;
        return v.len / recovery_digest_len;
    }

    /// Replace all recovery codes for `account` with `codes` (plaintext). Stores only digests.
    pub fn recoveryCodesReplace(self: *Services, account: []const u8, codes: []const []const u8) ServiceError!void {
        if (codes.len == 0 or codes.len > recovery_code_count) return error.InvalidRecord;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [rcd_key_max]u8 = undefined;
        const k = rcdKey(&kb, account) orelse return error.NotFound;
        var blob: [rcd_blob_max]u8 = undefined;
        var offset: usize = 0;
        for (codes) |code| {
            if (code.len == 0 or code.len > 64) return error.InvalidRecord;
            var dig: [recovery_digest_len]u8 = undefined;
            hashRecoveryCode(&dig, account, code);
            @memcpy(blob[offset .. offset + recovery_digest_len], &dig);
            offset += recovery_digest_len;
        }
        try self.store.family(.props).put(k, blob[0..offset]);
    }

    /// Delete all recovery codes for `account` (idempotent).
    pub fn recoveryCodesClear(self: *Services, account: []const u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [rcd_key_max]u8 = undefined;
        const k = rcdKey(&kb, account) orelse return;
        try self.store.family(.props).delete(k);
    }

    /// Consume one matching recovery code (constant-time scan). On success the
    /// digest is removed from the blob. Returns AuthFailed when none match.
    pub fn recoveryCodeConsume(self: *Services, account: []const u8, code: []const u8) ServiceError!void {
        if (code.len == 0 or code.len > 64) return error.AuthFailed;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        if (self.store.preparedWritesPoisoned()) return error.StorePoisoned;
        const acct_key = accountKey(account) catch return error.AuthFailed;
        if (self.store.family(.accounts).get(acct_key.asSlice()) == null) return error.AuthFailed;
        const suspended = self.accountSuspendedUnlocked(acct_key.asSlice()) catch return error.AuthFailed;
        if (suspended or self.accountForbiddenUnlocked(acct_key.asSlice())) return error.AuthFailed;
        var kb: [rcd_key_max]u8 = undefined;
        const k = rcdKey(&kb, account) orelse return error.NotFound;
        const v = self.store.family(.props).get(k) orelse return error.AuthFailed;
        if (v.len == 0 or v.len % recovery_digest_len != 0) return error.AuthFailed;
        var want: [recovery_digest_len]u8 = undefined;
        hashRecoveryCode(&want, account, code);
        var match_i: ?usize = null;
        var i: usize = 0;
        while (i < v.len) : (i += recovery_digest_len) {
            var dig: [recovery_digest_len]u8 = undefined;
            @memcpy(&dig, v[i .. i + recovery_digest_len]);
            if (std.crypto.timing_safe.eql([recovery_digest_len]u8, dig, want)) {
                // Prefer first match; keep scanning for constant-ish work.
                if (match_i == null) match_i = i;
            }
        }
        const hit = match_i orelse return error.AuthFailed;
        // Rewrite blob without the consumed digest.
        var new_blob: [rcd_blob_max]u8 = undefined;
        var w: usize = 0;
        i = 0;
        while (i < v.len) : (i += recovery_digest_len) {
            if (i == hit) continue;
            @memcpy(new_blob[w .. w + recovery_digest_len], v[i .. i + recovery_digest_len]);
            w += recovery_digest_len;
        }
        if (w == 0) {
            try self.store.family(.props).delete(k);
        } else {
            try self.store.family(.props).put(k, new_blob[0..w]);
        }
    }

    /// Invoke `cb(ctx, channel, level)` for every channel where `account` holds a
    /// live access grant — the durable reverse of `channelAccessList`, backing
    /// LISTCHANS. Stale grants (channel dropped, or dropped+re-registered) are
    /// skipped by re-checking the channel's current generation.
    pub fn channelsForAccount(self: *Services, account: []const u8, ctx: anytype, comptime cb: fn (@TypeOf(ctx), []const u8, AccessLevel) void) void {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var it = self.store.maps[@backingInt(channel_access_family)].map.iterator();
        while (it.next()) |entry| {
            if (!std.mem.startsWith(u8, entry.key_ptr.*, access_prefix)) continue;
            const access = decodeAccess(entry.value_ptr.*) catch continue;
            if (!std.ascii.eqlIgnoreCase(access.account.asSlice(), account)) continue;
            const record = self.loadChannel(access.channel.asSlice()) catch continue;
            if (!sameBytes(generation_len, &access.generation, &record.generation)) continue;
            cb(ctx, access.channel.asSlice(), access.level);
        }
    }

    // ── Durable per-channel bad-word filter (svc_chanbadwords; CHANBADWORDS) ─────
    // One newline-joined pattern blob per channel in `.props` ("cbw\x00<channel>"),
    // channel-op managed. A non-op/non-oper channel message containing any pattern
    // (case-insensitive substring, via svc_chanbadwords.containsIgnoreCase) is
    // blocked. Read straight from the store, so it is correct across restarts.
    const chanbadword_prefix = "cbw\x00";
    const chanbadword_max: usize = 64;
    const chanbadword_pattern_max: usize = 128;
    const chanbadword_key_max: usize = chanbadword_prefix.len + channel_max;
    const chanbadword_value_max: usize = chanbadword_max * (chanbadword_pattern_max + 1);

    fn chanBadwordKey(buf: []u8, channel: []const u8) ?[]const u8 {
        if (channel.len == 0 or channel.len > channel_max) return null;
        if (buf.len < chanbadword_prefix.len + channel.len) return null;
        @memcpy(buf[0..chanbadword_prefix.len], chanbadword_prefix);
        for (channel, 0..) |c, i| buf[chanbadword_prefix.len + i] = std.ascii.toLower(c);
        return buf[0 .. chanbadword_prefix.len + channel.len];
    }

    pub fn chanBadwordAdd(self: *Services, channel: []const u8, pattern: []const u8) ServiceError!bool {
        if (pattern.len == 0 or pattern.len > chanbadword_pattern_max) return false;
        for (pattern) |c| if (c < 0x20 or c == '\n' or c == 0) return false;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [chanbadword_key_max]u8 = undefined;
        const k = chanBadwordKey(&kb, channel) orelse return false;
        const existing = self.store.family(.props).get(k) orelse "";
        var count: usize = 0;
        var it = std.mem.splitScalar(u8, existing, '\n');
        while (it.next()) |p| {
            if (p.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(p, pattern)) return false;
            count += 1;
        }
        if (count >= chanbadword_max) return false;
        var vb: [chanbadword_value_max]u8 = undefined;
        var w = std.Io.Writer.fixed(&vb);
        if (existing.len != 0) {
            w.writeAll(existing) catch return false;
            w.writeAll("\n") catch return false;
        }
        w.writeAll(pattern) catch return false;
        try self.store.family(.props).put(k, w.buffered());
        return true;
    }

    pub fn chanBadwordDel(self: *Services, channel: []const u8, pattern: []const u8) ServiceError!bool {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [chanbadword_key_max]u8 = undefined;
        const k = chanBadwordKey(&kb, channel) orelse return false;
        const existing = self.store.family(.props).get(k) orelse return false;
        var vb: [chanbadword_value_max]u8 = undefined;
        var w = std.Io.Writer.fixed(&vb);
        var found = false;
        var remaining: usize = 0;
        var it = std.mem.splitScalar(u8, existing, '\n');
        while (it.next()) |p| {
            if (p.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(p, pattern)) {
                found = true;
                continue;
            }
            if (remaining != 0) w.writeAll("\n") catch return found;
            w.writeAll(p) catch return found;
            remaining += 1;
        }
        if (!found) return false;
        if (remaining == 0) {
            try self.store.family(.props).delete(k);
        } else {
            try self.store.family(.props).put(k, w.buffered());
        }
        return true;
    }

    pub fn chanBadwordForEach(self: *Services, channel: []const u8, ctx: anytype, comptime cb: fn (@TypeOf(ctx), []const u8) void) void {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [chanbadword_key_max]u8 = undefined;
        const k = chanBadwordKey(&kb, channel) orelse return;
        const blob = self.store.family(.props).get(k) orelse return;
        var it = std.mem.splitScalar(u8, blob, '\n');
        while (it.next()) |p| if (p.len != 0) cb(ctx, p);
    }

    /// True if `text` contains any of `channel`'s bad-word patterns. Read directly
    /// from the durable store (correct across restarts, no warm-up).
    pub fn chanBadwordMatches(self: *Services, channel: []const u8, text: []const u8) bool {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [chanbadword_key_max]u8 = undefined;
        const k = chanBadwordKey(&kb, channel) orelse return false;
        const blob = self.store.family(.props).get(k) orelse return false;
        var it = std.mem.splitScalar(u8, blob, '\n');
        while (it.next()) |p| {
            if (p.len != 0 and svc_chanbadwords.containsIgnoreCase(text, p)) return true;
        }
        return false;
    }

    // ── Durable KEEPTOPIC (registered-channel topic survives recreation) ────────
    // "ktp\x00<channel>" in `.props`: presence = enabled. The value is one of:
    //   • empty            — enabled but nothing saved yet.
    //   • legacy text      — a raw topic written by an older build (no metadata).
    //   • versioned blob   — [sentinel=0x01][ver=0x01][set_at i64 LE]
    //                        [setter_len u16 LE][setter][text]
    // Every new save writes a versioned blob, so a topic round-trips exactly
    // whatever its bytes (including a leading 0x01). The SOH (0x01) sentinel only
    // discriminates a LEGACY (pre-metadata) value from a versioned one. Decode is
    // fail-closed and fully bounds-checked: a sentinel-led value whose metadata is
    // malformed falls back to the legacy whole-value-is-text interpretation rather
    // than crashing or reading OOB. The sole residual ambiguity is an old legacy
    // value that both begins with 0x01 and happens to form a self-consistent
    // header — it decodes to a wrong setter/set-time (never a crash) for that one
    // pre-existing value; new saves are immune.
    const keeptopic_prefix = "ktp\x00";
    const keeptopic_key_max: usize = keeptopic_prefix.len + channel_max;
    const keeptopic_text_max: usize = 512; // topic TEXT cap (unchanged behaviour)
    const keeptopic_setter_max: usize = 256; // setter (nick!user@host) cap
    const keeptopic_meta_sentinel: u8 = 0x01;
    const keeptopic_meta_version: u8 = 1;
    // sentinel(1) + version(1) + set_at(8) + setter_len(2)
    const keeptopic_meta_header: usize = 12;
    const keeptopic_value_max: usize = keeptopic_meta_header + keeptopic_setter_max + keeptopic_text_max;

    /// Restored KEEPTOPIC state. `text`/`setter` slice into the caller's out
    /// buffers. `setter == null` signals a legacy/metadata-absent value: the
    /// caller restores the topic text and falls back to serverName()/now for the
    /// setter and set-time. `set_at` is meaningful only when `setter != null`.
    pub const KeepTopicRestore = struct {
        text: []const u8,
        setter: ?[]const u8,
        set_at: i64,
    };

    fn keepTopicKey(buf: []u8, channel: []const u8) ?[]const u8 {
        if (channel.len == 0 or channel.len > channel_max) return null;
        if (buf.len < keeptopic_prefix.len + channel.len) return null;
        @memcpy(buf[0..keeptopic_prefix.len], keeptopic_prefix);
        for (channel, 0..) |c, i| buf[keeptopic_prefix.len + i] = std.ascii.toLower(c);
        return buf[0 .. keeptopic_prefix.len + channel.len];
    }

    pub fn chanKeepTopicEnable(self: *Services, channel: []const u8, on: bool) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [keeptopic_key_max]u8 = undefined;
        const k = keepTopicKey(&kb, channel) orelse return;
        if (on) {
            if (self.store.family(.props).get(k) == null) try self.store.family(.props).put(k, "");
        } else {
            try self.store.family(.props).delete(k);
        }
    }

    /// Persist `topic` with the `setter` that set it and `set_at` (Unix seconds)
    /// for `channel` — only when KEEPTOPIC is enabled (key present). Oversize text
    /// (> keeptopic_text_max) is not persisted (unchanged behaviour); the setter
    /// is truncated to keeptopic_setter_max.
    pub fn chanKeepTopicSave(
        self: *Services,
        channel: []const u8,
        topic: []const u8,
        setter: []const u8,
        set_at: i64,
    ) ServiceError!void {
        if (topic.len > keeptopic_text_max) return;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [keeptopic_key_max]u8 = undefined;
        const k = keepTopicKey(&kb, channel) orelse return;
        if (self.store.family(.props).get(k) == null) return; // not enabled

        // An empty topic clears the remembered value: store the empty marker so
        // recreation restores nothing, matching the pre-metadata behaviour (a
        // metadata blob is never empty, so `get` returns null for this).
        if (topic.len == 0) {
            try self.store.family(.props).put(k, "");
            return;
        }

        const setter_clamped = setter[0..@min(setter.len, keeptopic_setter_max)];
        var blob: [keeptopic_value_max]u8 = undefined;
        blob[0] = keeptopic_meta_sentinel;
        blob[1] = keeptopic_meta_version;
        std.mem.writeInt(i64, blob[2..10], set_at, .little);
        std.mem.writeInt(u16, blob[10..12], @intCast(setter_clamped.len), .little);
        @memcpy(blob[keeptopic_meta_header .. keeptopic_meta_header + setter_clamped.len], setter_clamped);
        const text_off = keeptopic_meta_header + setter_clamped.len;
        @memcpy(blob[text_off .. text_off + topic.len], topic);
        try self.store.family(.props).put(k, blob[0 .. text_off + topic.len]);
    }

    /// Return the saved topic for `channel` when KEEPTOPIC is enabled and a
    /// non-empty value is stored; else null. `text`/`setter` slice into `text_out`
    /// / `setter_out`. A legacy (pre-metadata) value returns `setter == null`, so
    /// the caller falls back to serverName()/now — see KeepTopicRestore.
    pub fn chanKeepTopicGet(
        self: *Services,
        channel: []const u8,
        text_out: []u8,
        setter_out: []u8,
    ) ?KeepTopicRestore {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [keeptopic_key_max]u8 = undefined;
        const k = keepTopicKey(&kb, channel) orelse return null;
        const blob = self.store.family(.props).get(k) orelse return null;
        if (blob.len == 0) return null;

        // Versioned blob: decode fail-closed — malformed metadata falls through to
        // the legacy whole-value-is-text interpretation below. A decoded but empty
        // topic restores nothing (mirrors the empty-value case above).
        if (blob[0] == keeptopic_meta_sentinel) {
            if (decodeKeepTopicMeta(blob, text_out, setter_out)) |r| {
                return if (r.text.len == 0) null else r;
            }
        }

        // Legacy value (or malformed metadata): the whole value is the topic text,
        // with no setter/set_at — signal metadata absent.
        const n = @min(blob.len, text_out.len);
        @memcpy(text_out[0..n], blob[0..n]);
        return .{ .text = text_out[0..n], .setter = null, .set_at = 0 };
    }

    /// Decode a sentinel-led KEEPTOPIC value. Every field is bounds-checked; any
    /// malformation (short header, unknown version, setter length past the end)
    /// returns null so the caller falls back to the legacy text-only path.
    fn decodeKeepTopicMeta(blob: []const u8, text_out: []u8, setter_out: []u8) ?KeepTopicRestore {
        if (blob.len < keeptopic_meta_header) return null;
        if (blob[1] != keeptopic_meta_version) return null;
        const set_at = std.mem.readInt(i64, blob[2..10], .little);
        const setter_len: usize = std.mem.readInt(u16, blob[10..12], .little);
        const setter_end = keeptopic_meta_header + setter_len;
        if (setter_end > blob.len) return null; // truncated setter
        const setter = blob[keeptopic_meta_header..setter_end];
        const text = blob[setter_end..];
        const sn = @min(setter.len, setter_out.len);
        @memcpy(setter_out[0..sn], setter[0..sn]);
        const tn = @min(text.len, text_out.len);
        @memcpy(text_out[0..tn], text[0..tn]);
        return .{ .text = text_out[0..tn], .setter = setter_out[0..sn], .set_at = set_at };
    }

    // ── Durable registered-channel founder successor (svc_successor; SUCCESSOR) ──
    // The armed name lives at "suc\x00<channel>". A replacement lives at
    // "shp\x00<channel>" as little-endian ready_ms plus the account name, and
    // does not replace the armed name until `successor_hold_ms` has elapsed.
    // CLEAR during the hold deletes only the replacement. A drop during the
    // hold still reads the armed name. The first SET has no armed name, so it
    // cannot win a drop until the hold elapses.
    const successor_prefix = "suc\x00";
    const successor_pending_prefix = "shp\x00";
    const successor_key_max: usize = successor_prefix.len + channel_max;
    const successor_pending_key_max: usize = successor_pending_prefix.len + channel_max;

    fn successorKey(buf: []u8, channel: []const u8) ?[]const u8 {
        return successorPrefixedKey(buf, successor_prefix, channel);
    }

    fn successorPendingKey(buf: []u8, channel: []const u8) ?[]const u8 {
        return successorPrefixedKey(buf, successor_pending_prefix, channel);
    }

    fn successorPrefixedKey(buf: []u8, prefix: []const u8, channel: []const u8) ?[]const u8 {
        if (channel.len == 0 or channel.len > channel_max) return null;
        if (buf.len < prefix.len + channel.len) return null;
        @memcpy(buf[0..prefix.len], prefix);
        for (channel, 0..) |c, i| buf[prefix.len + i] = std.ascii.toLower(c);
        return buf[0 .. prefix.len + channel.len];
    }

    fn promoteReadySuccessorUnlocked(self: *Services, armed_key: []const u8, pending_key: []const u8) ServiceError!void {
        const blob = self.store.family(.props).get(pending_key) orelse return;
        if (blob.len <= 8 or blob.len > 8 + account_max) return;
        const ready = std.mem.readInt(u64, blob[0..8], .little);
        if (self.servicesNowMs() < ready) return;
        var name_buf: [account_max]u8 = undefined;
        const name_len = blob.len - 8;
        @memcpy(name_buf[0..name_len], blob[8..]);
        try self.store.family(.props).put(armed_key, name_buf[0..name_len]);
        try self.store.family(.props).delete(pending_key);
    }

    fn copyBoundedProp(self: *Services, key: []const u8, dest: []u8) ?[]const u8 {
        const blob = self.store.family(.props).get(key) orelse return null;
        if (blob.len == 0 or blob.len > dest.len) return null;
        @memcpy(dest[0..blob.len], blob);
        return dest[0..blob.len];
    }

    /// Queue `account` as `channel`'s successor. Replacing an armed successor
    /// waits `successor_hold_ms`. Setting the armed account again cancels that
    /// wait. A clock that cannot represent the deadline arms the name immediately.
    pub fn channelSuccessorSet(self: *Services, channel: []const u8, account: []const u8) ServiceError!void {
        const acc = try accountKey(account);
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var armed_key_buf: [successor_key_max]u8 = undefined;
        const armed_key = successorKey(&armed_key_buf, channel) orelse return error.InvalidChannel;
        var pending_key_buf: [successor_pending_key_max]u8 = undefined;
        const pending_key = successorPendingKey(&pending_key_buf, channel) orelse return error.InvalidChannel;
        // A matured replacement is the successor a new hold has to beat. Fold
        // it into the armed key before comparing, or the next SET would hide
        // it behind the previous armed name.
        try self.promoteReadySuccessorUnlocked(armed_key, pending_key);

        var armed_buf: [account_max]u8 = undefined;
        if (self.copyBoundedProp(armed_key, &armed_buf)) |armed| {
            if (std.mem.eql(u8, armed, acc.asSlice())) {
                if (self.store.family(.props).get(pending_key) != null) {
                    try self.store.family(.props).delete(pending_key);
                }
                return;
            }
        }

        const ready = std.math.add(u64, self.servicesNowMs(), successor_hold_ms) catch {
            try self.store.family(.props).put(armed_key, acc.asSlice());
            if (self.store.family(.props).get(pending_key) != null) {
                try self.store.family(.props).delete(pending_key);
            }
            return;
        };
        var value: [8 + account_max]u8 = undefined;
        std.mem.writeInt(u64, value[0..8], ready, .little);
        const name = acc.asSlice();
        @memcpy(value[8..][0..name.len], name);
        try self.store.family(.props).put(pending_key, value[0 .. 8 + name.len]);
    }

    /// Cancel an unready replacement, or remove the armed successor once the
    /// replacement is ready (or when nothing is waiting).
    pub fn channelSuccessorClear(self: *Services, channel: []const u8) ServiceError!void {
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var pending_key_buf: [successor_pending_key_max]u8 = undefined;
        const pending_key = successorPendingKey(&pending_key_buf, channel) orelse return;
        var armed_key_buf: [successor_key_max]u8 = undefined;
        const armed_key = successorKey(&armed_key_buf, channel) orelse return;

        var hold_until: ?u64 = null;
        if (self.store.family(.props).get(pending_key)) |blob| {
            if (blob.len > 8 and blob.len <= 8 + account_max) {
                hold_until = std.mem.readInt(u64, blob[0..8], .little);
            }
        }
        if (hold_until) |at| {
            if (self.servicesNowMs() < at) {
                try self.store.family(.props).delete(pending_key);
                return;
            }
        }
        if (self.store.family(.props).get(pending_key) != null) {
            try self.store.family(.props).delete(pending_key);
        }
        if (self.store.family(.props).get(armed_key) != null) {
            try self.store.family(.props).delete(armed_key);
        }
    }

    /// Copy the successor account into `out`. An unready replacement is hidden.
    /// A ready replacement is the name returned. Null when neither is visible.
    pub fn channelSuccessorGet(self: *Services, channel: []const u8, out: []u8) ?[]const u8 {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var pending_key_buf: [successor_pending_key_max]u8 = undefined;
        if (successorPendingKey(&pending_key_buf, channel)) |pending_key| {
            if (self.store.family(.props).get(pending_key)) |blob| {
                if (blob.len > 8 and blob.len <= 8 + account_max) {
                    const ready = std.mem.readInt(u64, blob[0..8], .little);
                    const account = blob[8..];
                    if (self.servicesNowMs() >= ready and out.len != 0) {
                        const n = @min(account.len, out.len);
                        @memcpy(out[0..n], account[0..n]);
                        return out[0..n];
                    }
                }
            }
        }
        var armed_key_buf: [successor_key_max]u8 = undefined;
        const armed_key = successorKey(&armed_key_buf, channel) orelse return null;
        const blob = self.store.family(.props).get(armed_key) orelse return null;
        if (blob.len == 0 or out.len == 0) return null;
        const n = @min(blob.len, out.len);
        @memcpy(out[0..n], blob[0..n]);
        return out[0..n];
    }

    // ── Durable registered-channel metadata (CHANNEL SET DESC / URL) ────────────
    // Free-text channel metadata in `.props` keyed by "<tag>\x00<channel>". DESC
    // is a human description; URL is a homepage link. Empty value clears the key.
    const meta_value_max: usize = 400;

    fn metaKey(buf: []u8, tag: []const u8, channel: []const u8) ?[]const u8 {
        if (channel.len == 0 or channel.len > channel_max) return null;
        if (buf.len < tag.len + channel.len) return null;
        @memcpy(buf[0..tag.len], tag);
        for (channel, 0..) |c, i| buf[tag.len + i] = std.ascii.toLower(c);
        return buf[0 .. tag.len + channel.len];
    }

    fn chanMetaSet(self: *Services, tag: []const u8, channel: []const u8, value: []const u8) ServiceError!void {
        if (value.len > meta_value_max) return error.InvalidChannel;
        self.lock.lockExclusive();
        defer self.lock.unlockExclusive();
        var kb: [16 + channel_max]u8 = undefined;
        const k = metaKey(&kb, tag, channel) orelse return error.InvalidChannel;
        if (value.len == 0) {
            try self.store.family(.props).delete(k);
        } else {
            try self.store.family(.props).put(k, value);
        }
    }

    fn chanMetaGet(self: *Services, tag: []const u8, channel: []const u8, out: []u8) ?[]const u8 {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        var kb: [16 + channel_max]u8 = undefined;
        const k = metaKey(&kb, tag, channel) orelse return null;
        const blob = self.store.family(.props).get(k) orelse return null;
        if (blob.len == 0) return null;
        const n = @min(blob.len, out.len);
        @memcpy(out[0..n], blob[0..n]);
        return out[0..n];
    }

    /// Set (or clear, when empty) `channel`'s human description (CHANNEL SET DESC).
    pub fn chanDescSet(self: *Services, channel: []const u8, value: []const u8) ServiceError!void {
        return self.chanMetaSet("desc\x00", channel, value);
    }

    /// Copy `channel`'s description into `out`, or null if unset.
    pub fn chanDescGet(self: *Services, channel: []const u8, out: []u8) ?[]const u8 {
        return self.chanMetaGet("desc\x00", channel, out);
    }

    /// Set (or clear, when empty) `channel`'s homepage URL (CHANNEL SET URL).
    pub fn chanUrlSet(self: *Services, channel: []const u8, value: []const u8) ServiceError!void {
        return self.chanMetaSet("url\x00", channel, value);
    }

    /// Copy `channel`'s URL into `out`, or null if unset.
    pub fn chanUrlGet(self: *Services, channel: []const u8, out: []u8) ?[]const u8 {
        return self.chanMetaGet("url\x00", channel, out);
    }

    pub fn replayLiveState(self: *Services, sink: LiveReplaySink) ServiceError!LiveReplaySummary {
        self.lock.lockShared();
        defer self.lock.unlockShared();

        var summary = LiveReplaySummary{};
        {
            var it = self.store.maps[@backingInt(store_mod.Family.chanregs)].map.iterator();
            while (it.next()) |entry| {
                const record = decodeChannel(entry.value_ptr.*) catch continue;
                try sink.channel(sink.ptr, record.name.asSlice(), record.mlock.asSlice());
                summary.channels += 1;
                if (record.mlock.asSlice().len != 0) summary.mlocks += 1;
            }
        }
        if (sink.akick) |on_akick| {
            var it = self.store.maps[@backingInt(channel_access_family)].map.iterator();
            while (it.next()) |entry| {
                if (!std.mem.startsWith(u8, entry.key_ptr.*, akick_prefix)) continue;
                const akick = decodeAkick(entry.value_ptr.*) catch continue;
                const channel = self.loadChannel(akick.channel.asSlice()) catch continue;
                if (!sameBytes(generation_len, &akick.generation, &channel.generation)) continue;
                try on_akick(sink.ptr, akick.channel.asSlice(), akick.mask.asSlice(), akick.reason.asSlice(), akick.setter.asSlice());
                summary.akicks += 1;
            }
        }
        if (sink.ward) |on_ward| {
            var it = self.store.maps[@backingInt(store_mod.Family.bans)].map.iterator();
            while (it.next()) |entry| {
                if (!std.mem.startsWith(u8, entry.key_ptr.*, ward_prefix)) continue;
                const ward = decodeWard(entry.value_ptr.*) catch continue;
                try on_ward(sink.ptr, ward);
                summary.wards += 1;
            }
        }
        if (sink.saccess) |on_saccess| {
            var it = self.store.maps[@backingInt(store_mod.Family.bans)].map.iterator();
            while (it.next()) |entry| {
                if (!std.mem.startsWith(u8, entry.key_ptr.*, saccess_prefix)) continue;
                const sa = decodeSaccess(entry.value_ptr.*) catch continue;
                try on_saccess(sink.ptr, sa);
                summary.saccesses += 1;
            }
        }
        return summary;
    }

    fn addCertfpListEntry(self: *Services, account: []const u8, fingerprint: []const u8) ServiceError!void {
        const key = try accountKey(account);
        var kb: [certfp_account_key_max]u8 = undefined;
        const list_key = certfpAccountKey(&kb, key.asSlice()) orelse return error.BufferTooSmall;
        const existing = self.store.family(.props).get(list_key) orelse "";

        var it = std.mem.splitScalar(u8, existing, '\n');
        while (it.next()) |fp| {
            if (std.ascii.eqlIgnoreCase(fp, fingerprint)) return;
        }

        var out: [certfp_list_value_max]u8 = undefined;
        if (existing.len == 0) {
            const value = std.fmt.bufPrint(&out, "{s}", .{fingerprint}) catch return error.BufferTooSmall;
            try self.store.family(.props).put(list_key, value);
            return;
        }
        const value = std.fmt.bufPrint(&out, "{s}\n{s}", .{ existing, fingerprint }) catch return error.BufferTooSmall;
        try self.store.family(.props).put(list_key, value);
    }

    fn removeCertfpListEntry(self: *Services, account: []const u8, fingerprint: []const u8) ServiceError!void {
        var kb: [certfp_account_key_max]u8 = undefined;
        const list_key = certfpAccountKey(&kb, account) orelse return error.BufferTooSmall;
        const existing = self.store.family(.props).get(list_key) orelse return error.NotFound;

        var out: [certfp_list_value_max]u8 = undefined;
        var len: usize = 0;
        var removed = false;
        var it = std.mem.splitScalar(u8, existing, '\n');
        while (it.next()) |fp| {
            if (fp.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(fp, fingerprint)) {
                removed = true;
                continue;
            }
            if (len != 0) {
                if (len >= out.len) return error.BufferTooSmall;
                out[len] = '\n';
                len += 1;
            }
            if (len + fp.len > out.len) return error.BufferTooSmall;
            @memcpy(out[len..][0..fp.len], fp);
            len += fp.len;
        }
        if (!removed) return error.NotFound;
        if (len == 0) {
            try self.store.family(.props).delete(list_key);
        } else {
            try self.store.family(.props).put(list_key, out[0..len]);
        }
    }

    fn observationFactHash(
        account: []const u8,
        kind: key_transparency.CredentialKind,
        action: key_transparency.Action,
        key_id: []const u8,
        material: []const u8,
        origin: ?ObservationOrigin,
    ) key_transparency.Hash {
        if (origin) |src| {
            return key_transparency.factObservationHash(.{
                .account = account,
                .kind = kind,
                .action = action,
                .key_id = key_id,
                .hlc = src.hlc,
                .origin_node = src.origin_node,
                .origin_pubkey = src.origin_pubkey,
            }, material);
        }
        return key_transparency.materialHash(material);
    }

    fn recordKeyTransparency(
        self: *Services,
        account: []const u8,
        kind: key_transparency.CredentialKind,
        action: key_transparency.Action,
        key_id: []const u8,
        material: []const u8,
        timestamp_ms: i64,
    ) void {
        self.commitKeyTransparency(account, kind, action, key_id, material, timestamp_ms) catch {};
    }

    fn commitKeyTransparency(
        self: *Services,
        account: []const u8,
        kind: key_transparency.CredentialKind,
        action: key_transparency.Action,
        key_id: []const u8,
        material: []const u8,
        timestamp_ms: i64,
    ) KeyTransparencyRecordError!void {
        return self.commitKeyTransparencyHashed(
            account,
            kind,
            action,
            key_id,
            key_transparency.materialHash(material),
            timestamp_ms,
        );
    }

    fn commitKeyTransparencyHashed(
        self: *Services,
        account: []const u8,
        kind: key_transparency.CredentialKind,
        action: key_transparency.Action,
        key_id: []const u8,
        key_hash: key_transparency.Hash,
        timestamp_ms: i64,
    ) KeyTransparencyRecordError!void {
        const log = self.key_transparency orelse return;
        if (log.unusable) return error.Unavailable;
        const canonical = accountKey(account) catch return error.InvalidName;
        const event = key_transparency.Event{
            .account = canonical.asSlice(),
            .kind = kind,
            .action = action,
            .key_id = key_id,
            .key_hash = key_hash,
            .timestamp_ms = timestamp_ms,
        };
        const owned = try key_transparency.ownedFromEvent(event);
        if (log.hasDigest(owned.leaf)) return;
        const result = try log.appendOwned(owned);
        if (result.duplicate) return;
        key_transparency_store.commit(self.store, result.position, owned, result.root) catch |err| {
            // Observational: do not roll back a recorded observation. Durable
            // miss makes the log unavailable rather than inventing a successful
            // undo of a mutation the caller may already have applied.
            log.unusable = true;
            return err;
        };
    }

    /// Fail-closed authentication gate: whether `account` must be denied every
    /// credential path because it is SUSPENDED or FORBIDDEN, or because the
    /// store crossed an ambiguous durable authentication boundary. This is the shared
    /// chokepoint the SASL success path consults so SCRAM / OAUTHBEARER — whose
    /// proof/token verification never consults account status — cannot bind a
    /// locked account. Fail-closed: an account whose status cannot be decoded
    /// reads as blocked. An unknown/unregistered name that carries no forbid
    /// reservation is not blocked (guests and unknown authcids pass).
    pub fn accountAuthBlocked(self: *Services, account: []const u8) bool {
        self.lock.lockShared();
        defer self.lock.unlockShared();
        if (self.store.preparedWritesPoisoned()) return true;
        // A decode failure on the suspend check is treated as blocked.
        const suspended = self.accountSuspendedUnlocked(account) catch return true;
        if (suspended) return true;
        return self.accountForbiddenUnlocked(account);
    }

    pub fn accountIsRegistered(self: *Services, account: []const u8) bool {
        const key = accountKey(account) catch return false;
        self.lock.lockShared();
        defer self.lock.unlockShared();
        return self.store.family(.accounts).get(key.asSlice()) != null;
    }

    fn accountSuspendedUnlocked(self: *Services, account: []const u8) ServiceError!bool {
        const key = try accountKey(account);
        const value = self.store.family(.accounts).get(key.asSlice()) orelse return false;
        const record = try decodeAccount(value);
        return (record.flags & account_flag_suspended) != 0;
    }

    fn accountForbiddenUnlocked(self: *Services, account: []const u8) bool {
        const key = accountKey(account) catch return false;
        if (self.store.family(.accounts).get(key.asSlice())) |value| {
            const record = decodeAccount(value) catch return false;
            if ((record.flags & account_flag_forbidden) != 0) return true;
        }
        var kb: [forbidden_account_key_max]u8 = undefined;
        const reservation_key = forbiddenAccountKey(&kb, key.asSlice()) orelse return false;
        return self.store.family(.props).get(reservation_key) != null;
    }

    fn loadAccount(self: *Services, name: []const u8) ServiceError!AccountRecord {
        const key = try accountKey(name);
        const value = self.store.family(.accounts).get(key.asSlice()) orelse return error.NotFound;
        return decodeAccount(value);
    }

    fn saveAccount(self: *Services, record: AccountRecord, scratch: []u8) ServiceError!void {
        const encoded = try encodeAccount(record, scratch);
        try self.store.family(.accounts).put(record.name.asSlice(), encoded);
    }

    fn loadChannel(self: *Services, channel: []const u8) ServiceError!ChannelRecord {
        const key = try channelKey(channel);
        const value = self.store.family(.chanregs).get(key.asSlice()) orelse return error.NotFound;
        return decodeChannel(value);
    }

    /// Whether `channel` has a durable registration (a `.chanregs` record).
    /// Used to decide a channel still "exists" for stats even when momentarily
    /// empty; a malformed name is simply not registered.
    pub fn channelIsRegistered(self: *Services, channel: []const u8) bool {
        const key = channelKey(channel) catch return false;
        return self.store.family(.chanregs).get(key.asSlice()) != null;
    }

    fn putAccess(
        self: *Services,
        channel: ChannelRecord,
        account: AccountName,
        level: AccessLevel,
        scratch: []u8,
    ) ServiceError!AccessRecord {
        const record = AccessRecord{
            .channel = channel.name,
            .account = account,
            .generation = channel.generation,
            .level = level,
        };
        const encoded = try encodeAccess(record, scratch);
        var key_buf: [key_max]u8 = undefined;
        const key = try accessKey(channel.name.asSlice(), account.asSlice(), &key_buf);
        try self.store.put(channel_access_family, key, encoded);
        return record;
    }

    fn loadAccess(self: *Services, channel: ChannelRecord, account: []const u8) ServiceError!AccessRecord {
        var key_buf: [key_max]u8 = undefined;
        const key = try accessKey(channel.name.asSlice(), account, &key_buf);
        const value = self.store.get(channel_access_family, key) orelse return error.NotFound;
        const record = try decodeAccess(value);
        if (!sameBytes(generation_len, &record.generation, &channel.generation)) return error.NotFound;
        return record;
    }

    fn loadAkick(self: *Services, channel: ChannelRecord, mask: []const u8) ServiceError!AkickRecord {
        var key_buf: [key_max]u8 = undefined;
        const key = try akickKey(channel.name.asSlice(), mask, &key_buf);
        const value = self.store.get(channel_access_family, key) orelse return error.NotFound;
        const record = try decodeAkick(value);
        if (!sameBytes(generation_len, &record.generation, &channel.generation)) return error.NotFound;
        return record;
    }

    fn requireAccess(self: *Services, channel: ChannelRecord, actor: []const u8, needed: AccessLevel) ServiceError!void {
        const actor_key = try accountKey(actor);
        if (std.mem.eql(u8, actor_key.asSlice(), channel.founder.asSlice())) return;
        const access = self.loadAccess(channel, actor_key.asSlice()) catch |err| switch (err) {
            error.NotFound => return error.Forbidden,
            else => return err,
        };
        if (!access.level.allows(needed)) return error.Forbidden;
    }

    pub const DirectoryReconcile = struct { copied: usize };

    /// Copy account verifiers, channel registrations, ACCESS rows, and AKICK
    /// rows that one store lacks. The account bytes are the stored salt and
    /// hash. A key that both stores already hold with different bytes is left
    /// untouched and the call fails closed before any copy.
    pub fn reconcileDirectory(self: *Services, peer: *Services) !DirectoryReconcile {
        if (self == peer or self.store == peer.store) return .{ .copied = 0 };
        const self_first = @intFromPtr(self) <= @intFromPtr(peer);
        if (self_first) {
            self.lock.lockExclusive();
            peer.lock.lockExclusive();
        } else {
            peer.lock.lockExclusive();
            self.lock.lockExclusive();
        }
        defer {
            self.lock.unlockExclusive();
            peer.lock.unlockExclusive();
        }
        if (directoryConflicts(self.store, peer.store)) return error.DirectoryDisagreement;
        const copied = try copyMissingDirectory(self.store, peer.store) + try copyMissingDirectory(peer.store, self.store);
        return .{ .copied = copied };
    }
};

const DirectoryFamily = struct {
    family: store_mod.Family,
    prefix: ?[]const u8,
};

const directory_families = [_]DirectoryFamily{
    .{ .family = .accounts, .prefix = null },
    .{ .family = .chanregs, .prefix = null },
    .{ .family = .props, .prefix = access_prefix },
    .{ .family = .props, .prefix = akick_prefix },
};

fn directoryKeyIncluded(key: []const u8, prefix: ?[]const u8) bool {
    if (prefix) |wanted| return std.mem.startsWith(u8, key, wanted);
    return true;
}

fn directoryConflicts(left: *OroStore, right: *OroStore) bool {
    for (directory_families) |spec| {
        var it = left.maps[@backingInt(spec.family)].map.iterator();
        while (it.next()) |entry| {
            if (!directoryKeyIncluded(entry.key_ptr.*, spec.prefix)) continue;
            const other = right.get(spec.family, entry.key_ptr.*) orelse continue;
            if (!std.mem.eql(u8, other, entry.value_ptr.*)) return true;
        }
    }
    return false;
}

fn copyMissingDirectory(dst: *OroStore, src: *OroStore) !usize {
    var copied: usize = 0;
    for (directory_families) |spec| {
        var it = src.maps[@backingInt(spec.family)].map.iterator();
        while (it.next()) |entry| {
            if (!directoryKeyIncluded(entry.key_ptr.*, spec.prefix)) continue;
            if (dst.get(spec.family, entry.key_ptr.*) != null) continue;
            try dst.put(spec.family, entry.key_ptr.*, entry.value_ptr.*);
            copied += 1;
        }
    }
    return copied;
}

fn validatePassword(password: []const u8) ServiceError!void {
    try validatePasswordPolicy(password, default_password_min_len, default_password_max_len);
}

fn validatePasswordPolicy(password: []const u8, min_len: usize, max_len: usize) ServiceError!void {
    if (password.len < min_len or password.len > max_len) return error.InvalidPassword;
    for (password) |byte| if (byte == 0 or byte == '\n' or byte == '\r') return error.InvalidPassword;
}

fn validateEmail(input: []const u8) ServiceError!Email {
    if (input.len == 0) return Email.empty();
    if (input.len > email_max or hasCtlOrSep(input)) return error.InvalidValue;
    return Email.init(input) catch error.InvalidValue;
}

fn validateMlock(input: []const u8) ServiceError!Mlock {
    if (input.len == 0) return Mlock.empty();
    if (input.len > mlock_max or hasCtlOrSep(input)) return error.InvalidValue;
    return Mlock.init(input) catch error.InvalidValue;
}

fn validateReason(input: []const u8) ServiceError!Reason {
    if (input.len > reason_max or hasCtlOrSep(input)) return error.InvalidValue;
    return Reason.init(input) catch error.InvalidValue;
}

fn validateNick(input: []const u8) ServiceError!NickName {
    if (input.len == 0 or input.len > nick_max or hasCtlOrSep(input)) return error.InvalidName;
    for (input) |byte| if (byte == ' ' or byte == ',') return error.InvalidName;
    return NickName.init(input) catch error.InvalidName;
}

fn validateMask(input: []const u8) ServiceError!Mask {
    if (input.len == 0 or input.len > mask_max or hasCtlOrSep(input)) return error.InvalidValue;
    return Mask.init(input) catch error.InvalidValue;
}

/// Durable-store key prefix for certfp→account bindings (props family). The
/// prefix keeps these out of the channel-access keyspace that shares `.props`.
const certfp_key_prefix = "certfp:";
const certfp_key_max = certfp_key_prefix.len + 128;
const certfp_account_key_prefix = "certfps:";
const certfp_account_key_max = certfp_account_key_prefix.len + account_max;
const certfp_list_value_max = 16 * 64 + 15;
const forbidden_account_key_prefix = "acctforbid:";
const forbidden_account_key_max = forbidden_account_key_prefix.len + account_max;
const verify_key_max = verify_prefix.len + account_max;
const verify_value_max = verify_version.len + 1 + account_max + 1 + email_max + 1 + 128 + 1 + 20 + 1 + 10;
const default_verify_ttl_ms: u64 = 15 * 60 * 1000;
const ward_key_max = ward_prefix.len + 16 + 1 + 256;
const ward_value_max = ward_version.len + 1 + 16 + 1 + 256 + 1 + 16 + 1 + 16 + 1 + 20 + 1 + 20 + 1 + 64 + 1 + 512;

// SACCESS persistence sizing. Entry-type token <= 9 ("NOCHANNEL"); mask is the
// IRCX access mask (DEFAULT_MAX_MASK_BYTES = 128); reason <= 256; duration is a
// u64 (<= 20 digits). Generous bounds keep this restart-safe under any config.
const saccess_type_max = 16;
const saccess_mask_max = 256;
const saccess_reason_max = 512;
const saccess_key_max = saccess_prefix.len + saccess_type_max + 1 + saccess_mask_max;
const saccess_value_max = saccess_version_v2.len + 1 + saccess_type_max + 1 + saccess_mask_max + 1 + 20 + 1 + 20 + 1 + saccess_reason_max;
const session_token_version = "T1";
const session_token_key_prefix = "sessiontok:";
const session_token_account_key_prefix = "sessiontokacct:";
const session_token_key_max = session_token_key_prefix.len + hash_hex_len;
const session_token_account_key_max = session_token_account_key_prefix.len + account_max;
const session_token_value_max = session_token_version.len + 1 + account_max + 1 + 20 + 1 + hash_hex_len;

const SessionTokenRecord = struct {
    account: AccountName,
    expires_unix: i64,
    hash: []const u8,
};

fn secureZero(buf: []u8) void {
    for (buf) |*byte| {
        const vp: *volatile u8 = @ptrCast(byte);
        vp.* = 0;
    }
}

/// Build the props-family key for a certfp binding, or null if it would not fit.
fn certfpKey(buf: []u8, fingerprint: []const u8) ?[]const u8 {
    return std.fmt.bufPrint(buf, certfp_key_prefix ++ "{s}", .{fingerprint}) catch null;
}

fn certfpAccountKey(buf: []u8, account: []const u8) ?[]const u8 {
    return std.fmt.bufPrint(buf, certfp_account_key_prefix ++ "{s}", .{account}) catch null;
}

fn forbiddenAccountKey(buf: []u8, account: []const u8) ?[]const u8 {
    return std.fmt.bufPrint(buf, forbidden_account_key_prefix ++ "{s}", .{account}) catch null;
}

fn verifyKey(buf: []u8, account: []const u8) ?[]const u8 {
    return std.fmt.bufPrint(buf, verify_prefix ++ "{s}", .{account}) catch null;
}

/// Durable-store key prefix for persisted SCRAM credential tuples (props family).
const scram_key_prefix = "scram:";
const scram_key_max = scram_key_prefix.len + account_max;

/// Build the props-family key for an account's SCRAM tuple, or null if too long.
fn scramKey(buf: []u8, account: []const u8) ?[]const u8 {
    return std.fmt.bufPrint(buf, scram_key_prefix ++ "{s}", .{account}) catch null;
}

fn sessionTokenKey(buf: []u8, hash_hex: []const u8) ?[]const u8 {
    if (hash_hex.len != hash_hex_len) return null;
    return std.fmt.bufPrint(buf, session_token_key_prefix ++ "{s}", .{hash_hex}) catch null;
}

fn sessionTokenAccountKey(buf: []u8, account: []const u8) ?[]const u8 {
    return std.fmt.bufPrint(buf, session_token_account_key_prefix ++ "{s}", .{account}) catch null;
}

fn encodeSessionTokenRecord(account: []const u8, expires_unix: i64, hash_hex: []const u8, scratch: []u8) ServiceError![]const u8 {
    if (hash_hex.len != hash_hex_len) return error.InvalidRecord;
    return std.fmt.bufPrint(
        scratch,
        "{s}|{s}|{d}|{s}",
        .{ session_token_version, account, expires_unix, hash_hex },
    ) catch error.BufferTooSmall;
}

fn decodeSessionTokenRecord(value: []const u8) ServiceError!SessionTokenRecord {
    var it = std.mem.splitScalar(u8, value, '|');
    const version = it.next() orelse return error.InvalidRecord;
    if (!std.mem.eql(u8, version, session_token_version)) return error.InvalidRecord;
    const account = try accountKey(it.next() orelse return error.InvalidRecord);
    const expires_unix = std.fmt.parseInt(i64, it.next() orelse return error.InvalidRecord, 10) catch return error.InvalidRecord;
    const hash_hex = it.next() orelse return error.InvalidRecord;
    if (it.next() != null) return error.InvalidRecord;
    if (hash_hex.len != hash_hex_len) return error.InvalidRecord;
    for (hash_hex) |ch| if (!std.ascii.isHex(ch)) return error.InvalidRecord;
    return .{ .account = account, .expires_unix = expires_unix, .hash = hash_hex };
}

fn validSessionTokenText(token: []const u8) bool {
    if (token.len != session_token_len) return false;
    if (!std.mem.eql(u8, token[0..session_token_prefix.len], session_token_prefix)) return false;
    for (token[session_token_prefix.len..]) |ch| {
        if (!std.ascii.isHex(ch)) return false;
    }
    return true;
}

fn accountKey(input: []const u8) ServiceError!AccountName {
    if (input.len == 0 or input.len > account_max) return error.InvalidName;
    var out = AccountName{};
    for (input, 0..) |byte, idx| {
        if (!isAccountChar(byte)) return error.InvalidName;
        out.bytes[idx] = asciiLower(byte);
    }
    out.len = @intCast(input.len);
    return out;
}

/// Canonicalize an account exactly as account storage, SCRAM provisioning, and
/// service authentication do. Daemon admission paths use this instead of
/// growing a second, subtly different account-name policy.
pub fn canonicalAccount(input: []const u8) ServiceError!AccountName {
    return accountKey(input);
}

fn channelKey(input: []const u8) ServiceError!ChannelName {
    if (input.len < 2 or input.len > channel_max or input[0] != '#') return error.InvalidChannel;
    var out = ChannelName{};
    for (input, 0..) |byte, idx| {
        if (byte <= 0x20 or byte == 0x7f or byte == '|' or byte == ',' or byte == ':') return error.InvalidChannel;
        out.bytes[idx] = asciiLower(byte);
    }
    out.len = @intCast(input.len);
    return out;
}

fn isAccountChar(byte: u8) bool {
    return (byte >= 'a' and byte <= 'z') or
        (byte >= 'A' and byte <= 'Z') or
        (byte >= '0' and byte <= '9') or
        byte == '_' or byte == '-' or byte == '.';
}

fn asciiLower(byte: u8) u8 {
    if (byte >= 'A' and byte <= 'Z') return byte + ('a' - 'A');
    return byte;
}

fn setFlag(flags: *u32, bit: u32, enabled: bool) void {
    if (enabled) {
        flags.* |= bit;
    } else {
        flags.* &= ~bit;
    }
}

fn hasCtlOrSep(input: []const u8) bool {
    for (input) |byte| if (byte < 0x20 or byte == 0x7f or byte == '|') return true;
    return false;
}

fn hashPassword(out: *[hash_len]u8, password: []const u8, salt: *const [salt_len]u8, rounds: u32) ServiceError!void {
    try std.crypto.pwhash.pbkdf2(out, password, salt, rounds, std.crypto.auth.hmac.sha2.HmacSha256);
}

fn hashPasswordArgon2(allocator: std.mem.Allocator, password: []const u8, params: argon2_kdf.Params) ServiceError!InlineText(phc_max) {
    const phc = argon2_kdf.hash(allocator, password, params) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRecord,
    };
    defer {
        secureZero(phc);
        allocator.free(phc);
    }
    if (!std.mem.startsWith(u8, phc, "$argon2id$") or hasCtlOrSep(phc)) return error.InvalidRecord;
    return InlineText(phc_max).init(phc) catch return error.InvalidRecord;
}

fn verifyPassword(allocator: std.mem.Allocator, record: AccountRecord, password: []const u8, rounds: u32) ServiceError!void {
    try validatePassword(password);
    switch (record.verifier) {
        .pbkdf2 => |p| {
            var candidate: [hash_len]u8 = undefined;
            defer secureZero(candidate[0..]);
            try hashPassword(&candidate, password, &p.salt, rounds);
            if (!std.crypto.timing_safe.eql([hash_len]u8, candidate, p.hash)) return error.AuthFailed;
        },
        .argon2id => |phc| {
            const ok = argon2_kdf.verify(allocator, password, phc.asSlice()) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRecord,
            };
            if (!ok) return error.AuthFailed;
        },
    }
}

fn rejectMissingAccount(allocator: std.mem.Allocator, password: []const u8, params: argon2_kdf.Params) ServiceError!void {
    try validatePassword(password);
    var candidate: [hash_len]u8 = undefined;
    defer secureZero(candidate[0..]);
    argon2_kdf.deriveKey(allocator, &candidate, password, &missing_account_salt, params) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRecord,
    };
}

fn encodeAccount(record: AccountRecord, scratch: []u8) ServiceError![]const u8 {
    return switch (record.verifier) {
        .pbkdf2 => |p| blk: {
            var salt_hex = std.fmt.bytesToHex(p.salt, .lower);
            var hash_hex = std.fmt.bytesToHex(p.hash, .lower);
            break :blk std.fmt.bufPrint(
                scratch,
                "{s}|{s}|{s}|{s}|{}|{s}|{}",
                .{ account_version_v2, record.name.asSlice(), &salt_hex, &hash_hex, record.flags, record.email.asSlice(), record.email_verified },
            ) catch error.BufferTooSmall;
        },
        .argon2id => |phc| std.fmt.bufPrint(
            scratch,
            "{s}|{s}|{s}|{}|{s}|{}",
            .{ account_version_v3, record.name.asSlice(), phc.asSlice(), record.flags, record.email.asSlice(), record.email_verified },
        ) catch error.BufferTooSmall,
    };
}

fn decodeAccount(value: []const u8) ServiceError!AccountRecord {
    var it = std.mem.splitScalar(u8, value, '|');
    const version = it.next() orelse return error.InvalidRecord;
    const is_v1 = std.mem.eql(u8, version, account_version);
    const is_v2 = std.mem.eql(u8, version, account_version_v2);
    const is_v3 = std.mem.eql(u8, version, account_version_v3);
    if (!is_v1 and !is_v2 and !is_v3) return error.InvalidRecord;
    const name = try accountKey(it.next() orelse return error.InvalidRecord);
    if (is_v3) {
        const phc_text = it.next() orelse return error.InvalidRecord;
        const flags_text = it.next() orelse return error.InvalidRecord;
        const email_text = it.next() orelse "";
        const verified_text = it.next() orelse return error.InvalidRecord;
        if (it.next() != null) return error.InvalidRecord;
        if (!std.mem.startsWith(u8, phc_text, "$argon2id$") or hasCtlOrSep(phc_text)) return error.InvalidRecord;
        const phc = InlineText(phc_max).init(phc_text) catch return error.InvalidRecord;
        return .{
            .name = name,
            .verifier = .{ .argon2id = phc },
            .flags = std.fmt.parseInt(u32, flags_text, 10) catch return error.InvalidRecord,
            .email = try validateEmail(email_text),
            .email_verified = std.mem.eql(u8, verified_text, "true"),
        };
    }
    const salt_hex = it.next() orelse return error.InvalidRecord;
    const hash_hex = it.next() orelse return error.InvalidRecord;
    const flags_text = it.next() orelse return error.InvalidRecord;
    const email_text = it.next() orelse "";
    const verified_text = if (is_v2) it.next() orelse return error.InvalidRecord else "false";
    if (it.next() != null) return error.InvalidRecord;
    if (salt_hex.len != salt_hex_len or hash_hex.len != hash_hex_len) return error.InvalidRecord;

    var salt: [salt_len]u8 = undefined;
    var hash: [hash_len]u8 = undefined;
    _ = std.fmt.hexToBytes(&salt, salt_hex) catch return error.InvalidRecord;
    _ = std.fmt.hexToBytes(&hash, hash_hex) catch return error.InvalidRecord;
    return .{
        .name = name,
        .verifier = .{ .pbkdf2 = .{ .salt = salt, .hash = hash } },
        .flags = std.fmt.parseInt(u32, flags_text, 10) catch return error.InvalidRecord,
        .email = try validateEmail(email_text),
        .email_verified = std.mem.eql(u8, verified_text, "true"),
    };
}

fn encodeChannel(record: ChannelRecord, scratch: []u8) ServiceError![]const u8 {
    var gen_hex = std.fmt.bytesToHex(record.generation, .lower);
    return std.fmt.bufPrint(
        scratch,
        "{s}|{s}|{s}|{s}|{}|{s}",
        .{ channel_version_v2, record.name.asSlice(), record.founder.asSlice(), &gen_hex, record.flags, record.mlock.asSlice() },
    ) catch error.BufferTooSmall;
}

fn decodeChannel(value: []const u8) ServiceError!ChannelRecord {
    var it = std.mem.splitScalar(u8, value, '|');
    const version = it.next() orelse return error.InvalidRecord;
    const is_v1 = std.mem.eql(u8, version, channel_version);
    const is_v2 = std.mem.eql(u8, version, channel_version_v2);
    if (!is_v1 and !is_v2) return error.InvalidRecord;
    const name = try channelKey(it.next() orelse return error.InvalidRecord);
    const founder = try accountKey(it.next() orelse return error.InvalidRecord);
    const gen_hex = it.next() orelse return error.InvalidRecord;
    const flags_text = it.next() orelse return error.InvalidRecord;
    const mlock_text = if (is_v2) it.next() orelse return error.InvalidRecord else "";
    if (it.next() != null or gen_hex.len != generation_hex_len) return error.InvalidRecord;
    var record = ChannelRecord{
        .name = name,
        .founder = founder,
        .generation = undefined,
        .flags = std.fmt.parseInt(u32, flags_text, 10) catch return error.InvalidRecord,
        .mlock = try validateMlock(mlock_text),
    };
    _ = std.fmt.hexToBytes(&record.generation, gen_hex) catch return error.InvalidRecord;
    return record;
}

fn encodeAccess(record: AccessRecord, scratch: []u8) ServiceError![]const u8 {
    var gen_hex = std.fmt.bytesToHex(record.generation, .lower);
    return std.fmt.bufPrint(
        scratch,
        "{s}|{s}|{s}|{s}|{}",
        .{ access_version, record.channel.asSlice(), record.account.asSlice(), &gen_hex, @backingInt(record.level) },
    ) catch error.BufferTooSmall;
}

fn decodeAccess(value: []const u8) ServiceError!AccessRecord {
    var it = std.mem.splitScalar(u8, value, '|');
    if (!std.mem.eql(u8, it.next() orelse return error.InvalidRecord, access_version)) return error.InvalidRecord;
    const channel = try channelKey(it.next() orelse return error.InvalidRecord);
    const account = try accountKey(it.next() orelse return error.InvalidRecord);
    const gen_hex = it.next() orelse return error.InvalidRecord;
    const level_text = it.next() orelse return error.InvalidRecord;
    if (it.next() != null or gen_hex.len != generation_hex_len) return error.InvalidRecord;
    var record = AccessRecord{
        .channel = channel,
        .account = account,
        .generation = undefined,
        .level = levelFromInt(std.fmt.parseInt(u8, level_text, 10) catch return error.InvalidRecord) orelse return error.InvalidRecord,
    };
    _ = std.fmt.hexToBytes(&record.generation, gen_hex) catch return error.InvalidRecord;
    return record;
}

fn encodeAkick(record: AkickRecord, scratch: []u8) ServiceError![]const u8 {
    var gen_hex = std.fmt.bytesToHex(record.generation, .lower);
    return std.fmt.bufPrint(
        scratch,
        "{s}|{s}|{s}|{s}|{s}|{s}",
        .{ akick_version, record.channel.asSlice(), record.mask.asSlice(), &gen_hex, record.setter.asSlice(), record.reason.asSlice() },
    ) catch error.BufferTooSmall;
}

fn decodeAkick(value: []const u8) ServiceError!AkickRecord {
    var it = std.mem.splitScalar(u8, value, '|');
    if (!std.mem.eql(u8, it.next() orelse return error.InvalidRecord, akick_version)) return error.InvalidRecord;
    const channel = try channelKey(it.next() orelse return error.InvalidRecord);
    const mask = try validateMask(it.next() orelse return error.InvalidRecord);
    const gen_hex = it.next() orelse return error.InvalidRecord;
    const setter = try accountKey(it.next() orelse return error.InvalidRecord);
    const reason = try validateReason(it.next() orelse "");
    if (it.next() != null or gen_hex.len != generation_hex_len) return error.InvalidRecord;
    var record = AkickRecord{
        .channel = channel,
        .mask = mask,
        .generation = undefined,
        .setter = setter,
        .reason = reason,
    };
    _ = std.fmt.hexToBytes(&record.generation, gen_hex) catch return error.InvalidRecord;
    return record;
}

const PendingVerify = struct {
    account: []const u8,
    email: []const u8,
    token: []const u8,
    issued_ms: u64,
    attempts: u32 = 0,
};

fn encodeVerify(account: []const u8, email: []const u8, token: []const u8, issued_ms: u64, attempts: u32, out: []u8) ServiceError![]const u8 {
    if (hasCtlOrSep(token) or token.len == 0 or token.len > 128) return error.InvalidValue;
    return std.fmt.bufPrint(out, "{s}|{s}|{s}|{s}|{d}|{d}", .{ verify_version, account, email, token, issued_ms, attempts }) catch error.BufferTooSmall;
}

fn decodeVerify(value: []const u8) ServiceError!PendingVerify {
    var it = std.mem.splitScalar(u8, value, '|');
    if (!std.mem.eql(u8, it.next() orelse return error.InvalidRecord, verify_version)) return error.InvalidRecord;
    const account = it.next() orelse return error.InvalidRecord;
    const email = it.next() orelse return error.InvalidRecord;
    const token = it.next() orelse return error.InvalidRecord;
    const issued_text = it.next() orelse return error.InvalidRecord;
    const attempts: u32 = if (it.next()) |att_text|
        std.fmt.parseInt(u32, att_text, 10) catch return error.InvalidRecord
    else
        0;
    if (it.next() != null) return error.InvalidRecord;
    _ = try accountKey(account);
    _ = try validateEmail(email);
    if (hasCtlOrSep(token) or token.len == 0 or token.len > 128) return error.InvalidRecord;
    return .{
        .account = account,
        .email = email,
        .token = token,
        .issued_ms = std.fmt.parseInt(u64, issued_text, 10) catch return error.InvalidRecord,
        .attempts = attempts,
    };
}

fn tokenMatches(expected: []const u8, actual: []const u8) bool {
    if (expected.len != actual.len) return false;
    return std.crypto.timing_safe.compare(u8, expected, actual, .big) == .eq;
}

fn validateWardField(value: []const u8, max_len: usize) ServiceError!void {
    if (value.len == 0 or value.len > max_len) return error.InvalidValue;
    if (hasCtlOrSep(value)) return error.InvalidValue;
}

fn validateWardOptionalField(value: []const u8, max_len: usize) ServiceError!void {
    if (value.len > max_len) return error.InvalidValue;
    if (hasCtlOrSep(value)) return error.InvalidValue;
}

fn wardKey(match: []const u8, pattern: []const u8, out: []u8) ServiceError![]const u8 {
    try validateWardField(match, 16);
    try validateWardField(pattern, 256);
    if (ward_prefix.len + match.len + 1 + pattern.len > @min(out.len, ward_key_max)) return error.BufferTooSmall;
    return std.fmt.bufPrint(out, ward_prefix ++ "{s}:{s}", .{ match, pattern }) catch error.BufferTooSmall;
}

fn encodeWard(ward: ReplayWard, out: []u8) ServiceError![]const u8 {
    try validateWardField(ward.match, 16);
    try validateWardField(ward.pattern, 256);
    try validateWardField(ward.scope, 16);
    try validateWardField(ward.action, 16);
    try validateWardOptionalField(ward.setter, 64);
    try validateWardOptionalField(ward.reason, 512);
    return std.fmt.bufPrint(
        out,
        "{s}|{s}|{s}|{s}|{s}|{d}|{d}|{s}|{s}",
        .{
            ward_version,
            ward.match,
            ward.pattern,
            ward.scope,
            ward.action,
            ward.created_ms,
            ward.expires_ms,
            ward.setter,
            ward.reason,
        },
    ) catch error.BufferTooSmall;
}

fn decodeWard(value: []const u8) ServiceError!ReplayWard {
    var it = std.mem.splitScalar(u8, value, '|');
    if (!std.mem.eql(u8, it.next() orelse return error.InvalidRecord, ward_version)) return error.InvalidRecord;
    const match = it.next() orelse return error.InvalidRecord;
    const pattern = it.next() orelse return error.InvalidRecord;
    const scope = it.next() orelse return error.InvalidRecord;
    const action = it.next() orelse return error.InvalidRecord;
    const created = it.next() orelse return error.InvalidRecord;
    const expires = it.next() orelse return error.InvalidRecord;
    const setter = it.next() orelse "";
    const reason = it.next() orelse "";
    if (it.next() != null) return error.InvalidRecord;
    try validateWardField(match, 16);
    try validateWardField(pattern, 256);
    try validateWardField(scope, 16);
    try validateWardField(action, 16);
    try validateWardOptionalField(setter, 64);
    try validateWardOptionalField(reason, 512);
    return .{
        .match = match,
        .pattern = pattern,
        .scope = scope,
        .action = action,
        .created_ms = std.fmt.parseInt(i64, created, 10) catch return error.InvalidRecord,
        .expires_ms = std.fmt.parseInt(i64, expires, 10) catch return error.InvalidRecord,
        .setter = setter,
        .reason = reason,
    };
}

fn saccessKey(entry_type: []const u8, mask: []const u8, out: []u8) ServiceError![]const u8 {
    try validateWardField(entry_type, saccess_type_max);
    try validateWardField(mask, saccess_mask_max);
    if (saccess_prefix.len + entry_type.len + 1 + mask.len > @min(out.len, saccess_key_max)) return error.BufferTooSmall;
    return std.fmt.bufPrint(out, saccess_prefix ++ "{s}:{s}", .{ entry_type, mask }) catch error.BufferTooSmall;
}

fn encodeSaccess(entry: ReplaySaccess, out: []u8) ServiceError![]const u8 {
    try validateWardField(entry.entry_type, saccess_type_max);
    try validateWardField(entry.mask, saccess_mask_max);
    try validateWardOptionalField(entry.reason, saccess_reason_max);
    return std.fmt.bufPrint(
        out,
        "{s}|{s}|{s}|{d}|{d}|{s}",
        .{ saccess_version_v2, entry.entry_type, entry.mask, entry.duration, entry.expires_at, entry.reason },
    ) catch error.BufferTooSmall;
}

fn decodeSaccess(value: []const u8) ServiceError!ReplaySaccess {
    var it = std.mem.splitScalar(u8, value, '|');
    const ver = it.next() orelse return error.InvalidRecord;
    const is_v1 = std.mem.eql(u8, ver, saccess_version);
    const is_v2 = std.mem.eql(u8, ver, saccess_version_v2);
    if (!is_v1 and !is_v2) return error.InvalidRecord;
    const entry_type = it.next() orelse return error.InvalidRecord;
    const mask = it.next() orelse return error.InvalidRecord;
    const duration = it.next() orelse return error.InvalidRecord;
    const expires_at = if (is_v2) (it.next() orelse return error.InvalidRecord) else "0";
    const reason = it.next() orelse "";
    if (it.next() != null) return error.InvalidRecord;
    try validateWardField(entry_type, saccess_type_max);
    try validateWardField(mask, saccess_mask_max);
    try validateWardOptionalField(reason, saccess_reason_max);
    return .{
        .entry_type = entry_type,
        .mask = mask,
        .duration = std.fmt.parseInt(u64, duration, 10) catch return error.InvalidRecord,
        .expires_at = std.fmt.parseInt(u64, expires_at, 10) catch return error.InvalidRecord,
        .reason = reason,
    };
}

fn levelFromInt(value: u8) ?AccessLevel {
    return switch (value) {
        @backingInt(AccessLevel.voice) => .voice,
        @backingInt(AccessLevel.op) => .op,
        @backingInt(AccessLevel.admin) => .admin,
        @backingInt(AccessLevel.founder) => .founder,
        else => null,
    };
}

fn accessKey(channel: []const u8, account: []const u8, out: []u8) ServiceError![]const u8 {
    return prefixedKey(access_prefix, channel, account, out);
}

fn akickKey(channel: []const u8, mask: []const u8, out: []u8) ServiceError![]const u8 {
    return prefixedKey(akick_prefix, channel, mask, out);
}

fn prefixedKey(prefix: []const u8, channel: []const u8, tail: []const u8, out: []u8) ServiceError![]const u8 {
    if (prefix.len + channel.len + 1 + tail.len > out.len) return error.BufferTooSmall;
    var len: usize = 0;
    @memcpy(out[len..][0..prefix.len], prefix);
    len += prefix.len;
    @memcpy(out[len..][0..channel.len], channel);
    len += channel.len;
    out[len] = ':';
    len += 1;
    @memcpy(out[len..][0..tail.len], tail);
    len += tail.len;
    return out[0..len];
}

fn sameBytes(comptime len: usize, a: *const [len]u8, b: *const [len]u8) bool {
    return std.crypto.timing_safe.eql([len]u8, a.*, b.*);
}

fn openTestStore(tmp: std.testing.TmpDir, name: []const u8) !OroStore {
    return OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, name);
}

const webpush_prune_accounts = [_][]const u8{ "alpha", "beta", "delta", "epsilon", "gamma", "zeta" };
const webpush_prune_dead = [_][]const u8{ "https://push.example.test/dead-one", "https://push.example.test/dead-two", "https://push.example.test/dead-one" };
const webpush_prune_live = "https://push.example.test/live";

fn webpushPruneTestBlob(allocator: std.mem.Allocator, endpoints: []const []const u8) ![]u8 {
    const ecdsa = @import("../crypto/ecdsa_p256.zig");
    const pair = try ecdsa.KeyPair.fromSecretKey(try ecdsa.SecretKey.fromBytes(@splat(1)));
    var subs: [webpush_mod.max_subscriptions_per_account]webpush_mod.Subscription = undefined;
    for (endpoints, subs[0..endpoints.len]) |endpoint, *sub| sub.* = .{
        .endpoint = @constCast(endpoint),
        .ua_public = pair.public_key.toUncompressedSec1(),
        .auth = @splat(7),
    };
    return webpush_mod.encodeList(allocator, subs[0..endpoints.len]);
}
fn webpushPruneTestSeed(services: *Services) !void {
    var scratch: [record_max]u8 = undefined;
    for (webpush_prune_accounts, 0..) |account, index| {
        _ = try services.registerAccount(account, "test-password", &scratch);
        const endpoints: []const []const u8 = if (index == 0)
            &.{ webpush_prune_dead[0], webpush_prune_dead[1] }
        else
            &.{ webpush_prune_dead[0], webpush_prune_live, webpush_prune_dead[1] };
        const blob = try webpushPruneTestBlob(std.testing.allocator, endpoints);
        defer std.testing.allocator.free(blob);
        try services.webpushPut(account, blob);
    }
    _ = try services.registerAccount("untouched", "test-password", &scratch);
    const live = try webpushPruneTestBlob(std.testing.allocator, &.{webpush_prune_live});
    defer std.testing.allocator.free(live);
    try services.webpushPut("untouched", live);
    try services.store.family(.props).put("mda\x00alpha\x00ordinary", "keep unrelated property");
}
/// Every examined row must equal its exact predecessor or its exact pruned
/// successor. An atomic group's publication is all four rows or none.
fn webpushPruneTestProgress(services: *Services) !usize {
    const live = try webpushPruneTestBlob(std.testing.allocator, &.{webpush_prune_live});
    defer std.testing.allocator.free(live);
    var changed: usize = 0;
    for (webpush_prune_accounts, 0..) |account, index| {
        var key_buf: [Services.webpush_key_max]u8 = undefined;
        const key = Services.webpushKey(&key_buf, account).?;
        const current = services.store.family(.props).get(key);
        if (index == 0 and current == null) {
            changed += 1;
            continue;
        }
        const actual = current orelse return error.MissingWebpushSubscription;
        if (index != 0 and std.mem.eql(u8, actual, live)) {
            changed += 1;
            continue;
        }
        const expected = try webpushPruneTestBlob(std.testing.allocator, if (index == 0)
            &.{ webpush_prune_dead[0], webpush_prune_dead[1] }
        else
            &.{ webpush_prune_dead[0], webpush_prune_live, webpush_prune_dead[1] });
        defer std.testing.allocator.free(expected);
        try std.testing.expectEqualStrings(expected, actual);
    }
    try std.testing.expectEqualStrings(live, services.store.family(.props).get("wps\x00untouched") orelse return error.MissingWebpushSubscription);
    try std.testing.expectEqualStrings("keep unrelated property", services.store.family(.props).get("mda\x00alpha\x00ordinary") orelse return error.MissingUnrelatedProperty);
    return changed;
}

test "webpush reconciliation: real all-account private rows commit synced groups and cold reopen exact subscriptions" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var store = try openTestStore(tmp, "webpush-prune.wal");
        defer store.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        try webpushPruneTestSeed(&services);
        const result = try services.webpushPruneDead(std.testing.allocator, &webpush_prune_dead);
        try std.testing.expectEqual(@as(usize, 7), result.rows_examined);
        try std.testing.expectEqual(@as(usize, 6), result.rows_changed);
        try std.testing.expectEqual(@as(usize, 12), result.subscriptions_removed);
        try std.testing.expectEqual(@as(usize, 6), try webpushPruneTestProgress(&services));
        const sequence = store.next_seq;
        const offset = store.wal_offset;
        const repeated = try services.webpushPruneDead(std.testing.allocator, &webpush_prune_dead);
        try std.testing.expectEqual(@as(usize, 0), repeated.rows_changed);
        try std.testing.expectEqual(sequence, store.next_seq);
        try std.testing.expectEqual(offset, store.wal_offset);
    }
    var reopened = try openTestStore(tmp, "webpush-prune.wal");
    defer reopened.deinit();
    var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
    try std.testing.expectEqual(@as(usize, 6), try webpushPruneTestProgress(&cold));
    _ = try cold.identifyAccount("alpha", "test-password");
}

test "webpush reconciliation: every allocator failure retains exact old or synced-prefix rows and complete cut retries same Store with cold replay" {
    var failures: usize = 0;
    var prefix_failures: usize = 0;
    for (0..256) |index| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .resize_fail_index = 0 });
        var store = try OroStore.open(failing.allocator(), std.testing.io, tmp.dir, "webpush-oom.wal");
        defer store.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        try webpushPruneTestSeed(&services);
        const sequence = store.next_seq;
        const before = try tmp.dir.readFileAlloc(std.testing.io, "webpush-oom.wal", std.testing.allocator, .unlimited);
        defer std.testing.allocator.free(before);
        failing.fail_index = failing.alloc_index + index;
        var induced = false;
        _ = services.webpushPruneDead(failing.allocator(), &webpush_prune_dead) catch |err| blk: {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            failing.fail_index = std.math.maxInt(usize);
            try std.testing.expect(!store.preparedWritesPoisoned());
            const progress = try webpushPruneTestProgress(&services);
            try std.testing.expect(progress == 0 or progress == 4);
            try std.testing.expectEqual(sequence + progress, store.next_seq);
            if (progress == 0) {
                const after = try tmp.dir.readFileAlloc(std.testing.io, "webpush-oom.wal", std.testing.allocator, .unlimited);
                defer std.testing.allocator.free(after);
                try std.testing.expectEqualSlices(u8, before, after);
            } else prefix_failures += 1;
            // Original live row publication agrees with actual synced WAL.
            {
                var reopened = try OroStore.openReadOnlyWithConfig(std.testing.allocator, std.testing.io, tmp.dir, "webpush-oom.wal", .{});
                defer reopened.deinit();
                var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
                try std.testing.expectEqual(progress, try webpushPruneTestProgress(&cold));
            }
            // Retry the SAME live original Store. An independent read-only
            // replay proves the synced result; no owner is substituted.
            _ = try services.webpushPruneDead(failing.allocator(), &webpush_prune_dead);
            try std.testing.expectEqual(@as(usize, 6), try webpushPruneTestProgress(&services));
            {
                var reopened = try OroStore.openReadOnlyWithConfig(std.testing.allocator, std.testing.io, tmp.dir, "webpush-oom.wal", .{});
                defer reopened.deinit();
                var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
                try std.testing.expectEqual(@as(usize, 6), try webpushPruneTestProgress(&cold));
            }
            failures += 1;
            induced = true;
            break :blk Services.WebpushPruneResult{};
        };
        if (!induced) {
            try std.testing.expectEqual(@as(usize, 6), try webpushPruneTestProgress(&services));
            try std.testing.expect(failures > 0 and prefix_failures > 0);
            std.debug.print("webpush reconciliation: {d} allocator failures including {d} synced-prefix retries\n", .{ failures, prefix_failures });
            return;
        }
    }
    return error.FailureSweepDidNotComplete;
}

test "webpush reconciliation: failed short and uncertain sync preserve live predecessor and require actual poisoned Store cold reopen" {
    const cases = [_]struct { fault: store_mod.PreparedIoFault, durable_rows: usize }{
        .{ .fault = .{ .write = .failed }, .durable_rows = 0 },
        .{ .fault = .{ .write = .short }, .durable_rows = 0 },
        .{ .fault = .{ .sync = true }, .durable_rows = 4 },
    };
    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var store = try openTestStore(tmp, "webpush-io.wal");
            defer store.deinit();
            var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
            try webpushPruneTestSeed(&services);
            const sequence = store.next_seq;
            const offset = store.wal_offset;
            store.setPreparedIoFault(case.fault);
            try std.testing.expectError(error.IoAmbiguous, services.webpushPruneDead(std.testing.allocator, &webpush_prune_dead));
            try std.testing.expect(store.preparedWritesPoisoned());
            try std.testing.expectEqual(@as(usize, 0), try webpushPruneTestProgress(&services));
            try std.testing.expectEqual(sequence, store.next_seq);
            try std.testing.expectEqual(offset, store.wal_offset);
            try std.testing.expectError(error.StorePoisoned, services.webpushPruneDead(std.testing.allocator, &webpush_prune_dead));
        }
        var reopened = try openTestStore(tmp, "webpush-io.wal");
        defer reopened.deinit();
        var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
        try std.testing.expectEqual(case.durable_rows, try webpushPruneTestProgress(&cold));
        _ = try cold.webpushPruneDead(std.testing.allocator, &webpush_prune_dead);
        try std.testing.expectEqual(@as(usize, 6), try webpushPruneTestProgress(&cold));
    }
}

test "webpush reconciliation: malformed private rows fail before any pruning and unrelated namespaces stay outside the cut" {
    const faults = [_]struct { key: []const u8, value: []const u8 }{
        .{ .key = "wps\x00bad", .value = "not a subscription" },
        .{ .key = "wps\x00BAD", .value = "" },
        .{ .key = "wps\x00", .value = "" },
    };
    for (faults) |fault| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try openTestStore(tmp, "webpush-malformed.wal");
        defer store.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        try webpushPruneTestSeed(&services);
        try store.family(.props).put(fault.key, fault.value);
        const sequence = store.next_seq;
        const before = try tmp.dir.readFileAlloc(std.testing.io, "webpush-malformed.wal", std.testing.allocator, .unlimited);
        defer std.testing.allocator.free(before);
        if (services.webpushPruneDead(std.testing.allocator, &webpush_prune_dead)) |_| return error.ExpectedMalformedRecord else |err| try std.testing.expect(err == error.InvalidRecord or err == error.MalformedRecord);
        try std.testing.expectEqual(@as(usize, 0), try webpushPruneTestProgress(&services));
        try std.testing.expectEqual(sequence, store.next_seq);
        const after = try tmp.dir.readFileAlloc(std.testing.io, "webpush-malformed.wal", std.testing.allocator, .unlimited);
        defer std.testing.allocator.free(after);
        try std.testing.expectEqualSlices(u8, before, after);
    }
}

test "webpush reconciliation: original absolute deadline rejects before allocation or durable mutation and a fresh deadline admits exact pruning" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "webpush-deadline.wal");
    defer store.deinit();
    var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    try webpushPruneTestSeed(&services);
    const sequence = store.next_seq;
    const before = try tmp.dir.readFileAlloc(std.testing.io, "webpush-deadline.wal", std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(before);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    const expired: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = .zero };
    try std.testing.expectError(error.Timeout, services.webpushPruneDeadUntil(failing.allocator(), &webpush_prune_dead, expired));
    const wrong: std.Io.Clock.Timestamp = .{ .clock = .real, .raw = .zero };
    try std.testing.expectError(error.InvalidDeadline, services.webpushPruneDeadUntil(failing.allocator(), &webpush_prune_dead, wrong));
    try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(sequence, store.next_seq);
    try std.testing.expectEqual(@as(usize, 0), try webpushPruneTestProgress(&services));
    const after = try tmp.dir.readFileAlloc(std.testing.io, "webpush-deadline.wal", std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
    const fresh: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = std.Io.Clock.awake.now(std.testing.io).addDuration(.fromMilliseconds(5000)) };
    const result = try services.webpushPruneDeadUntil(std.testing.allocator, &webpush_prune_dead, fresh);
    try std.testing.expectEqual(@as(usize, 6), result.rows_changed);
    try std.testing.expectEqual(@as(usize, 6), try webpushPruneTestProgress(&services));
}

fn durableServicesEvent(
    seed_byte: u8,
    account: []const u8,
    key: []const u8,
    hlc: u64,
    present: bool,
    value: []const u8,
) !entity_prop_event.EntityPropEvent {
    return durableServicesEventWithOwner(seed_byte, account, account, key, hlc, present, value);
}

fn durableServicesEventWithOwner(
    seed_byte: u8,
    account: []const u8,
    owner: []const u8,
    key: []const u8,
    hlc: u64,
    present: bool,
    value: []const u8,
) !entity_prop_event.EntityPropEvent {
    var kp = try sign.KeyPair.fromSeed(@as([sign.seed_len]u8, @splat(seed_byte)));
    defer kp.deinit();
    const public_key = kp.public_key;
    var event = entity_prop_event.EntityPropEvent{
        .present = present,
        .kind = .user,
        .origin_node = entity_prop_event.originShortId(public_key),
        .hlc = hlc,
        .entity = account,
        .key = key,
        .value = value,
        .owner = owner,
    };
    const transcript = try entity_prop_event.originTranscript(std.testing.allocator, event);
    defer std.testing.allocator.free(transcript);
    const signature = try kp.signCtx(entity_prop_event.sign_domain, transcript);
    event.origin_pubkey = try std.testing.allocator.dupe(u8, &public_key);
    errdefer std.testing.allocator.free(event.origin_pubkey);
    event.origin_sig = try std.testing.allocator.dupe(u8, &signature);
    return event;
}

fn freeDurableServicesEvent(event: entity_prop_event.EntityPropEvent) void {
    std.testing.allocator.free(event.origin_pubkey);
    std.testing.allocator.free(event.origin_sig);
}

test "DPROP Services canonical account uses service account policy" {
    const canonical = try canonicalAccount("Alice.EXAMPLE-1");
    try std.testing.expectEqualStrings("alice.example-1", canonical.asSlice());
    try std.testing.expectError(error.InvalidName, canonicalAccount("bad account"));
}

test "DPROP Services durable commit survives OroStore reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const event = try durableServicesEvent(0x81, "alice", "e2ee.device.phone", 51, true, "mls-x25519:abcd+/=");
    defer freeDurableServicesEvent(event);
    const config = durable_credential_props.Config{ .local_origin_node = event.origin_node };

    {
        var store = try openTestStore(tmp, "services-dprop-reopen.wal");
        defer store.deinit();
        var state = try durable_credential_props.State.init(std.testing.allocator, config);
        defer state.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = Services.init(&store, null);
        services.attachDurableCredentialProps(&state);
        services.attachKeyTransparencyLog(&kt);

        const committed = services.commitLocalDurableDeviceFact(event);
        switch (committed) {
            .committed => |result| try std.testing.expectEqual(
                Services.DurableDeviceFactKeyTransparency.recorded,
                result.key_transparency,
            ),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(usize, 1), state.count());
        try std.testing.expectEqualStrings(
            state.snapshot(),
            store.family(.props).get(durable_credential_props.store_key) orelse return error.TestUnexpectedResult,
        );
    }

    {
        var store = try openTestStore(tmp, "services-dprop-reopen.wal");
        defer store.deinit();
        const image = store.family(.props).get(durable_credential_props.store_key) orelse return error.TestUnexpectedResult;
        var restored = try durable_credential_props.decode(std.testing.allocator, config, image);
        defer restored.deinit();
        try std.testing.expectEqual(@as(usize, 1), restored.count());
        try std.testing.expectEqual(@as(u64, 51), restored.maxHlc());
        try std.testing.expectEqualStrings(
            "mls-x25519:abcd+/=",
            restored.get("alice", "e2ee.device.phone").?.value,
        );
    }
}

test "DPROP Services precommit rejection is inert and reservations clean up" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-dprop-preadmit.wal");
    defer store.deinit();
    const event = try durableServicesEvent(0x82, "alice", "e2ee.device.phone", 61, true, "mls-x25519:abcd+/=");
    defer freeDurableServicesEvent(event);
    const mismatched_owner = try durableServicesEventWithOwner(
        0x82,
        "alice",
        "mallory",
        "e2ee.device.phone",
        60,
        true,
        "mls-x25519:abcd+/=",
    );
    defer freeDurableServicesEvent(mismatched_owner);
    var state = try durable_credential_props.State.init(std.testing.allocator, .{ .local_origin_node = event.origin_node });
    defer state.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachDurableCredentialProps(&state);
    services.attachKeyTransparencyLog(&kt);

    const owner_rejected = services.commitLocalDurableDeviceFact(mismatched_owner);
    try std.testing.expectEqual(
        Services.DurableDeviceFactPreadmission.invalid_fact,
        owner_rejected.preadmission,
    );
    try std.testing.expectEqual(@as(usize, 0), state.count());
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    try std.testing.expect(store.family(.props).get(durable_credential_props.store_key) == null);

    var invalid = event;
    invalid.key = "STATUS";
    const rejected = services.commitLocalDurableDeviceFact(invalid);
    try std.testing.expectEqual(
        Services.DurableDeviceFactPreadmission.invalid_fact,
        rejected.preadmission,
    );
    try std.testing.expectEqual(@as(usize, 0), state.count());
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    try std.testing.expect(store.family(.props).get(durable_credential_props.store_key) == null);

    const committed = services.commitLocalDurableDeviceFact(event);
    try std.testing.expect(committed == .committed);
    try std.testing.expectEqual(
        Services.DurableDeviceFactKeyTransparency.recorded,
        committed.committed.key_transparency,
    );
    try std.testing.expectEqual(@as(usize, 1), state.count());
    try std.testing.expect(services.commitLocalDurableDeviceFact(event) == .replay);
    try std.testing.expectEqual(@as(usize, 1), state.count());
}

test "DPROP Services ambiguous prepared write requires reopen without publishing state" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const event = try durableServicesEvent(0x83, "alice", "e2ee.device.phone", 71, true, "mls-x25519:abcd+/=");
    defer freeDurableServicesEvent(event);
    const config = durable_credential_props.Config{ .local_origin_node = event.origin_node };

    {
        var store = try openTestStore(tmp, "services-dprop-ambiguous.wal");
        defer store.deinit();
        var state = try durable_credential_props.State.init(std.testing.allocator, config);
        defer state.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = Services.init(&store, null);
        services.attachDurableCredentialProps(&state);
        services.attachKeyTransparencyLog(&kt);
        store.setPreparedIoFault(.{ .sync = true });

        const outcome = services.commitLocalDurableDeviceFact(event);
        try std.testing.expectEqual(
            Services.DurableDeviceFactRestart.ambiguous_store,
            outcome.restart_required,
        );
        try std.testing.expect(store.preparedWritesPoisoned());
        try std.testing.expectEqual(@as(usize, 0), state.count());
        try std.testing.expectEqual(@as(usize, 0), kt.len());
        try std.testing.expect(store.family(.props).get(durable_credential_props.store_key) == null);
        const second = services.commitLocalDurableDeviceFact(event);
        try std.testing.expectEqual(
            Services.DurableDeviceFactRestart.fatal_store,
            second.restart_required,
        );
        try std.testing.expectEqual(@as(usize, 0), state.count());
        try std.testing.expectEqual(@as(usize, 0), kt.len());
    }

    {
        var store = try openTestStore(tmp, "services-dprop-ambiguous.wal");
        defer store.deinit();
        const image = store.family(.props).get(durable_credential_props.store_key) orelse return error.TestUnexpectedResult;
        var restored = try durable_credential_props.decode(std.testing.allocator, config, image);
        defer restored.deinit();
        try std.testing.expectEqual(@as(usize, 1), restored.count());
        try std.testing.expectEqualStrings("alice", restored.factAt(0).?.entity);
    }
}

test "DPROP Services failed and torn prepared writes reopen absent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const event = try durableServicesEvent(0x85, "alice", "e2ee.device.phone", 91, true, "mls-x25519:abcd+/=");
    defer freeDurableServicesEvent(event);
    const config = durable_credential_props.Config{ .local_origin_node = event.origin_node };
    const cases = [_]struct {
        wal_name: []const u8,
        fault: store_mod.PreparedIoFault,
    }{
        .{ .wal_name = "services-dprop-write-failed.wal", .fault = .{ .write = .failed } },
        .{ .wal_name = "services-dprop-write-short.wal", .fault = .{ .write = .short } },
    };

    for (cases) |case| {
        {
            var store = try openTestStore(tmp, case.wal_name);
            defer store.deinit();
            var state = try durable_credential_props.State.init(std.testing.allocator, config);
            defer state.deinit();
            var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
            defer kt.deinit();
            var services = Services.init(&store, null);
            services.attachDurableCredentialProps(&state);
            services.attachKeyTransparencyLog(&kt);
            store.setPreparedIoFault(case.fault);

            const outcome = services.commitLocalDurableDeviceFact(event);
            try std.testing.expectEqual(
                Services.DurableDeviceFactRestart.ambiguous_store,
                outcome.restart_required,
            );
            try std.testing.expect(store.preparedWritesPoisoned());
            try std.testing.expectEqual(@as(usize, 0), state.count());
            try std.testing.expectEqual(@as(usize, 0), kt.len());
            try std.testing.expect(store.family(.props).get(durable_credential_props.store_key) == null);
            const second = services.commitLocalDurableDeviceFact(event);
            try std.testing.expectEqual(
                Services.DurableDeviceFactRestart.fatal_store,
                second.restart_required,
            );
        }

        var reopened = try openTestStore(tmp, case.wal_name);
        defer reopened.deinit();
        try std.testing.expect(reopened.family(.props).get(durable_credential_props.store_key) == null);
    }
}

test "DPROP Services failed prepared overwrite preserves old snapshot on reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const old_event = try durableServicesEvent(0x87, "alice", "e2ee.device.phone", 110, true, "mls-x25519:old+/=");
    defer freeDurableServicesEvent(old_event);
    const new_event = try durableServicesEvent(0x87, "alice", "e2ee.device.phone", 111, true, "mls-x25519:new+/=");
    defer freeDurableServicesEvent(new_event);
    const config = durable_credential_props.Config{ .local_origin_node = old_event.origin_node };

    {
        var store = try openTestStore(tmp, "services-dprop-write-failed-old.wal");
        defer store.deinit();
        var state = try durable_credential_props.State.init(std.testing.allocator, config);
        defer state.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = Services.init(&store, null);
        services.attachDurableCredentialProps(&state);
        services.attachKeyTransparencyLog(&kt);
        try std.testing.expect(services.commitLocalDurableDeviceFact(old_event) == .committed);
        try std.testing.expectEqual(@as(usize, 1), kt.len());

        store.setPreparedIoFault(.{ .write = .failed });
        const outcome = services.commitLocalDurableDeviceFact(new_event);
        try std.testing.expectEqual(
            Services.DurableDeviceFactRestart.ambiguous_store,
            outcome.restart_required,
        );
        try std.testing.expectEqualStrings(
            "mls-x25519:old+/=",
            state.get("alice", "e2ee.device.phone").?.value,
        );
        try std.testing.expectEqual(@as(usize, 1), kt.len());
    }

    var reopened = try openTestStore(tmp, "services-dprop-write-failed-old.wal");
    defer reopened.deinit();
    const image = reopened.family(.props).get(durable_credential_props.store_key) orelse return error.TestUnexpectedResult;
    var restored = try durable_credential_props.decode(std.testing.allocator, config, image);
    defer restored.deinit();
    try std.testing.expectEqualStrings(
        "mls-x25519:old+/=",
        restored.get("alice", "e2ee.device.phone").?.value,
    );
}

test "DPROP Services undersized store rejection is inert and unpoisoned" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try OroStore.openWithConfig(
        std.testing.allocator,
        std.testing.io,
        tmp.dir,
        "services-dprop-too-small.wal",
        .{ .max_record_bytes = 16 },
    );
    defer store.deinit();
    const event = try durableServicesEvent(0x86, "alice", "e2ee.device.phone", 101, true, "mls-x25519:abcd+/=");
    defer freeDurableServicesEvent(event);
    var state = try durable_credential_props.State.init(std.testing.allocator, .{ .local_origin_node = event.origin_node });
    defer state.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachDurableCredentialProps(&state);
    services.attachKeyTransparencyLog(&kt);

    const outcome = services.commitLocalDurableDeviceFact(event);
    try std.testing.expectEqual(
        Services.DurableDeviceFactPreadmission.capacity,
        outcome.preadmission,
    );
    try std.testing.expect(!store.preparedWritesPoisoned());
    try std.testing.expectEqual(@as(usize, 0), state.count());
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    try std.testing.expect(store.family(.props).get(durable_credential_props.store_key) == null);
}

test "DPROP Services key transparency failure cannot roll back durable fact" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-dprop-kt-failure.wal");
    defer store.deinit();
    const event = try durableServicesEvent(0x84, "alice", "e2ee.device.phone", 81, true, "mls-x25519:abcd+/=");
    defer freeDurableServicesEvent(event);
    var state = try durable_credential_props.State.init(std.testing.allocator, .{ .local_origin_node = event.origin_node });
    defer state.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachDurableCredentialProps(&state);
    services.attachKeyTransparencyLog(&kt);
    kt.unusable = true;

    const outcome = services.commitLocalDurableDeviceFact(event);
    try std.testing.expectEqual(
        Services.DurableDeviceFactKeyTransparency.unavailable,
        outcome.committed.key_transparency,
    );
    try std.testing.expectEqual(@as(usize, 1), state.count());
    try std.testing.expect(store.family(.props).get(durable_credential_props.store_key) != null);
    try std.testing.expectEqual(@as(usize, 0), kt.len());
}

test "register and identify account" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-account.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    const registered = try services.registerAccount("Alice", "correct horse battery staple", &scratch);
    try std.testing.expectEqualStrings("alice", registered.registered_account.name.asSlice());

    const identified = try services.identifyAccount("ALICE", "correct horse battery staple");
    try std.testing.expectEqualStrings("alice", identified.identified.name.asSlice());
}

test "services passkey-only successor hold and login audit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-passkey-successor.wal");
    defer store.deinit();
    var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scram = ScramStore.init(std.testing.allocator);
    defer scram.deinit();
    services.attachScramStore(&scram);
    var scratch: [record_max]u8 = undefined;
    const password = "correct horse battery staple";
    _ = try services.registerAccount("Alice", password, &scratch);
    _ = try services.registerAccount("Bob", password, &scratch);
    try std.testing.expect(scram.resolve("alice") != null);

    services.clock_override_ms.store(1_000, .release);
    var rows: [login_audit_cap]LoginAuditEntry = undefined;
    var i: usize = 0;
    while (i < 9) : (i += 1) {
        services.clock_override_ms.store(1_000 + @as(u64, @intCast(i)), .release);
        const identified = try services.identifyAccountWithAudit("alice", password, .{
            .at_ms = services.clock_override_ms.load(.acquire),
            .tls = .unknown,
        });
        try std.testing.expectEqualStrings("alice", identified.identified.name.asSlice());
    }
    const unchecked = try services.copyLoginAudit("alice", &rows);
    try std.testing.expectEqual(login_audit_cap, unchecked.len);
    try std.testing.expectEqual(@as(u64, 1_001), unchecked[0].at_ms);
    _ = try services.identifyAccount("alice", password);
    const still = try services.copyLoginAudit("alice", &rows);
    try std.testing.expectEqual(@as(u64, 1_001), still[0].at_ms);
    try std.testing.expectEqual(@as(u64, 1_008), still[still.len - 1].at_ms);
    const got = try services.copyLoginAudit("alice", &rows);
    try std.testing.expectEqual(login_audit_cap, got.len);
    try std.testing.expectEqual(@as(u64, 1_001), got[0].at_ms);
    try std.testing.expectEqual(@as(u64, 1_008), got[got.len - 1].at_ms);
    try std.testing.expectEqual(LoginMechanism.password, got[0].mechanism);
    try std.testing.expectEqual(LoginTls.unknown, got[0].tls);

    var prefix: [8]u8 = @splat(0);
    @memcpy(prefix[0..4], "abcd");
    try services.appendLoginAudit("alice", .{
        .at_ms = 9_000,
        .mechanism = .passkey,
        .tls = .tls,
        .certfp_prefix = prefix,
        .certfp_len = 4,
    });
    const audited = try services.copyLoginAudit("ALICE", &rows);
    try std.testing.expectEqual(login_audit_cap, audited.len);
    try std.testing.expectEqual(@as(u64, 1_002), audited[0].at_ms);
    try std.testing.expectEqual(LoginMechanism.passkey, audited[audited.len - 1].mechanism);
    try std.testing.expectEqual(LoginTls.tls, audited[audited.len - 1].tls);
    try std.testing.expectEqual(@as(u8, 4), audited[audited.len - 1].certfp_len);
    try std.testing.expectEqualStrings("abcd", audited[audited.len - 1].certfp_prefix[0..4]);

    services.clock_override_ms.store(5_000, .release);
    var out: [account_max]u8 = undefined;
    try std.testing.expect(services.channelSuccessorGet("#Room", &out) == null);
    try services.channelSuccessorSet("#Room", "Alice");
    try std.testing.expect(services.channelSuccessorGet("#room", &out) == null);
    services.clock_override_ms.store(5_000 + successor_hold_ms - 1, .release);
    try std.testing.expect(services.channelSuccessorGet("#room", &out) == null);
    services.clock_override_ms.store(5_000 + successor_hold_ms, .release);
    try std.testing.expectEqualStrings("alice", services.channelSuccessorGet("#room", &out).?);

    const replace_at: u64 = 5_000 + successor_hold_ms;
    try services.channelSuccessorSet("#room", "Bob");
    try std.testing.expectEqualStrings("alice", services.channelSuccessorGet("#room", &out).?);
    try services.channelSuccessorSet("#room", "alice");
    services.clock_override_ms.store(replace_at + successor_hold_ms, .release);
    try std.testing.expectEqualStrings("alice", services.channelSuccessorGet("#room", &out).?);

    const second = services.clock_override_ms.load(.acquire);
    try services.channelSuccessorSet("#room", "bob");
    services.clock_override_ms.store(second + successor_hold_ms - 1, .release);
    try services.channelSuccessorClear("#room");
    try std.testing.expectEqualStrings("alice", services.channelSuccessorGet("#room", &out).?);
    services.clock_override_ms.store(second + successor_hold_ms, .release);
    try std.testing.expectEqualStrings("alice", services.channelSuccessorGet("#room", &out).?);

    const third = services.clock_override_ms.load(.acquire);
    try services.channelSuccessorSet("#room", "Bob");
    services.clock_override_ms.store(third + successor_hold_ms, .release);
    try std.testing.expectEqualStrings("bob", services.channelSuccessorGet("#room", &out).?);
    try services.channelSuccessorSet("#room", "bob");
    try std.testing.expectEqualStrings("bob", services.channelSuccessorGet("#room", &out).?);
    const fourth = services.clock_override_ms.load(.acquire);
    try services.channelSuccessorSet("#room", "Alice");
    services.clock_override_ms.store(fourth + 1, .release);
    try std.testing.expectEqualStrings("bob", services.channelSuccessorGet("#room", &out).?);
    try services.channelSuccessorClear("#room");
    try std.testing.expectEqualStrings("bob", services.channelSuccessorGet("#room", &out).?);
    try services.channelSuccessorClear("#room");
    try std.testing.expect(services.channelSuccessorGet("#room", &out) == null);

    try std.testing.expectError(error.Forbidden, services.enablePasskeyOnly("alice", &scratch));
    try services.webauthnBind("alice", "abc", "k", 0, "", 1);
    try services.webauthnBind("alice", "def", "k", 0, "lap", 1);
    const issued = try services.issueSessionToken("alice", 1_000);
    var token_account: [account_max]u8 = undefined;
    try std.testing.expect(services.validateSessionToken("alice", issued.tokenSlice(), 1_001, &token_account) != null);
    try services.enablePasskeyOnly("alice", &scratch);
    try std.testing.expect(services.operStepUpRequired("alice"));
    try std.testing.expect(services.validateSessionToken("alice", issued.tokenSlice(), 1_001, &token_account) == null);
    try std.testing.expectError(error.AuthFailed, services.issueSessionToken("alice", 1_002));
    try std.testing.expectError(error.AuthFailed, services.identifyAccount("alice", password));
    try std.testing.expectError(error.AuthFailed, services.dropAccount("alice", password));
    try std.testing.expectError(error.AuthFailed, services.changeAccountPassword("alice", password, "another correct horse battery", &scratch));
    try std.testing.expectError(error.AuthFailed, services.ghostAccount("alice", password, "Other"));
    try std.testing.expectError(error.AuthFailed, services.setAccount("alice", password, .{ .flags = 0 }, &scratch));
    try std.testing.expect(scram.resolve("alice") == null);
    try services.webauthnDelete("alice", "abc");
    try std.testing.expectError(error.Forbidden, services.webauthnDelete("alice", "def"));

    const flagged = try services.setAccount("bob", password, .{ .flags = account_flag_passkey_only | account_flag_oper_stepup | account_flag_secure }, &scratch);
    try std.testing.expect((flagged.set_account.flags & account_flag_passkey_only) == 0);
    try std.testing.expect((flagged.set_account.flags & account_flag_oper_stepup) == 0);
    try std.testing.expect((flagged.set_account.flags & account_flag_secure) != 0);

    try services.setAccountPasswordForced("alice", password, &scratch);
    const restored = try services.identifyAccount("alice", password);
    try std.testing.expectEqualStrings("alice", restored.identified.name.asSlice());
    try std.testing.expect(scram.resolve("alice") != null);
    try services.webauthnDelete("alice", "def");
    const info = try services.accountInfo("alice");
    try std.testing.expect((info.account_info.flags & account_flag_passkey_only) == 0);
    try std.testing.expect((info.account_info.flags & account_flag_oper_stepup) != 0);
    const kept = try services.setAccount("alice", password, .{ .flags = 0 }, &scratch);
    try std.testing.expect((kept.set_account.flags & account_flag_oper_stepup) != 0);
    try services.notePasskeyAuthentication("alice", &scratch);
    const cleared = try services.accountInfo("alice");
    try std.testing.expect((cleared.account_info.flags & account_flag_oper_stepup) == 0);
    try services.setAccountPasswordForced("bob", password, &scratch);
    const bob_info = try services.accountInfo("bob");
    try std.testing.expect((bob_info.account_info.flags & account_flag_oper_stepup) == 0);
    try std.testing.expect(!services.operStepUpRequired("bob"));
}

test "channel SET flags and DESC/URL persist and round-trip" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-channel-set.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("admin", "correct horse battery staple", &scratch);
    _ = try services.registerChannel("#room", "admin", &scratch);

    // Flags start clear, set independently, and persist without clobbering siblings.
    try std.testing.expect(!services.channelFlagSet("#room", channel_flag_topiclock));
    try services.setChannelFlag("#room", "admin", channel_flag_topiclock, true, &scratch);
    try services.setChannelFlag("#room", "admin", channel_flag_private, true, &scratch);
    try std.testing.expect(services.channelFlagSet("#room", channel_flag_topiclock));
    try std.testing.expect(services.channelFlagSet("#room", channel_flag_private));
    try std.testing.expect(!services.channelFlagSet("#room", channel_flag_guard));

    // Clearing one leaves the other intact.
    try services.setChannelFlag("#room", "admin", channel_flag_topiclock, false, &scratch);
    try std.testing.expect(!services.channelFlagSet("#room", channel_flag_topiclock));
    try std.testing.expect(services.channelFlagSet("#room", channel_flag_private));

    // DESC / URL round-trip and clear on empty.
    var out: [512]u8 = undefined;
    try std.testing.expect(services.chanDescGet("#room", &out) == null);
    try services.chanDescSet("#room", "Our room");
    try std.testing.expectEqualStrings("Our room", services.chanDescGet("#room", &out).?);
    try services.chanUrlSet("#room", "https://example.test");
    try std.testing.expectEqualStrings("https://example.test", services.chanUrlGet("#room", &out).?);
    try services.chanDescSet("#room", "");
    try std.testing.expect(services.chanDescGet("#room", &out) == null);

    // A non-founder/non-admin actor cannot set flags.
    _ = try services.registerAccount("mallory", "another correct horse battery", &scratch);
    try std.testing.expectError(error.Forbidden, services.setChannelFlag("#room", "mallory", channel_flag_guard, true, &scratch));
}

test "wrong password is rejected" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-wrong-pass.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    try std.testing.expectError(error.AuthFailed, services.identifyAccount("alice", "wrong horse battery staple"));
}

test "missing identify collapses to auth failed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-missing-identify.wal");
    defer store.deinit();
    var services = Services.init(&store, null);

    try std.testing.expectError(error.AuthFailed, services.identifyAccount("missing", "correct horse battery staple"));
}

test "session tokens issue, validate by hash, and expire" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-session-token.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("Alice", "correct horse battery staple", &scratch);
    const issued = try services.issueSessionToken("alice", 1000);
    try std.testing.expectEqualStrings("alice", issued.account.asSlice());
    try std.testing.expect(std.mem.startsWith(u8, issued.tokenSlice(), session_token_prefix));

    var account_out: [account_max]u8 = undefined;
    const account = services.validateSessionToken("ALICE", issued.tokenSlice(), 1001, &account_out) orelse return error.ExpectedValidToken;
    try std.testing.expectEqualStrings("alice", account);
    try std.testing.expect(services.validateSessionToken("bob", issued.tokenSlice(), 1001, &account_out) == null);
    try std.testing.expect(services.validateSessionToken("alice", "sst_ffffffffffffffffffffffffffffffff", 1001, &account_out) == null);
    try std.testing.expect(services.validateSessionToken("alice", issued.tokenSlice(), issued.expires_unix, &account_out) == null);
}

test "session token validation refuses orphan records after rotation and revocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-session-token-orphan.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;
    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    const old = try services.issueSessionToken("alice", 1000);
    var digest: [hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(old.tokenSlice(), &digest, .{});
    const old_hash = std.fmt.bytesToHex(digest, .lower);
    var old_key_buf: [session_token_key_max]u8 = undefined;
    const old_key = sessionTokenKey(&old_key_buf, &old_hash) orelse return error.BufferTooSmall;
    const old_record = try std.testing.allocator.dupe(u8, store.family(.props).get(old_key).?);
    defer std.testing.allocator.free(old_record);
    const current = try services.issueSessionToken("alice", 1001);
    // Recreate exactly the row a failed physical deletion would leave behind.
    try store.family(.props).put(old_key, old_record);
    var account_out: [account_max]u8 = undefined;
    try std.testing.expect(services.validateSessionToken("alice", old.tokenSlice(), 1002, &account_out) == null);
    try std.testing.expect(services.validateSessionToken("alice", current.tokenSlice(), 1002, &account_out) != null);
    var account_key_buf: [session_token_account_key_max]u8 = undefined;
    const account_key = sessionTokenAccountKey(&account_key_buf, "alice") orelse return error.BufferTooSmall;
    try store.family(.props).delete(account_key);
    try std.testing.expect(services.validateSessionToken("alice", old.tokenSlice(), 1002, &account_out) == null);
    try std.testing.expect(services.validateSessionToken("alice", current.tokenSlice(), 1002, &account_out) == null);
    try store.family(.props).put(account_key, "malformed");
    try std.testing.expect(services.validateSessionToken("alice", current.tokenSlice(), 1002, &account_out) == null);
}

test "corrupt account record is rejected" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-corrupt-account.wal");
    defer store.deinit();
    var services = Services.init(&store, null);

    try store.family(.accounts).put("alice", "A1|alice|not-a-salt|not-a-hash|0|");
    try std.testing.expectError(error.InvalidRecord, services.identifyAccount("alice", "correct horse battery staple"));
}

test "account persists across store reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-persist.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var scratch: [record_max]u8 = undefined;
        _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
        _ = try services.setAccount("alice", "correct horse battery staple", .{ .email = "alice@example.test" }, &scratch);
    }
    {
        var store = try openTestStore(tmp, "services-persist.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        const result = try services.accountInfo("ALICE");
        try std.testing.expectEqualStrings("alice@example.test", result.account_info.email.asSlice());
        _ = try services.identifyAccount("alice", "correct horse battery staple");
    }
}

test "recognize masks: add/match/list/delete and persist across reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-recognize.wal");
        defer store.deinit();
        var services = Services.init(&store, null);

        try std.testing.expectEqual(Services.RecognizeAdd.added, try services.recognizeAdd("kain", "*!*@*.example.net"));
        try std.testing.expectEqual(Services.RecognizeAdd.added, try services.recognizeAdd("kain", "kain!*@host"));
        // case-insensitive account + mask dedupe
        try std.testing.expectEqual(Services.RecognizeAdd.already_present, try services.recognizeAdd("KAIN", "*!*@*.EXAMPLE.net"));
        try std.testing.expectEqual(Services.RecognizeAdd.invalid_mask, try services.recognizeAdd("kain", ""));

        try std.testing.expect(services.recognizeMatches("kain", "kain!user@gw.example.net"));
        try std.testing.expect(!services.recognizeMatches("kain", "kain!user@other.org"));
        try std.testing.expect(!services.recognizeMatches("nobody", "kain!user@gw.example.net"));

        try std.testing.expect(try services.recognizeDel("kain", "kain!*@host"));
        try std.testing.expect(!try services.recognizeDel("kain", "kain!*@host"));
    }
    {
        // reopen: the remaining mask survived durably; the deleted one did not.
        var store = try openTestStore(tmp, "services-recognize.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try std.testing.expect(services.recognizeMatches("kain", "anyone!x@host.example.net"));
        var lb: [512]u8 = undefined;
        const blob = services.recognizeBlob("kain", &lb);
        try std.testing.expect(std.mem.indexOf(u8, blob, "*!*@*.example.net") != null);
        try std.testing.expect(std.mem.indexOf(u8, blob, "kain!*@host") == null);
    }
}

test "account metadata: put/delete persist; restore via forEach across reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-acctmeta.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try services.metadataPut("kain", "avatar", "https://x/a.png", "*");
        try services.metadataPut("kain", "display-name", "Kain", "*");
        try services.metadataDelete("kain", "avatar"); // remove one
    }
    {
        var store = try openTestStore(tmp, "services-acctmeta.wal");
        defer store.deinit();
        var services = Services.init(&store, null);

        var count: usize = 0;
        var ok_display = false;
        const Ctx = struct { count: *usize, ok: *bool };
        services.metadataForEach("KAIN", Ctx{ .count = &count, .ok = &ok_display }, struct {
            fn cb(c: Ctx, key: []const u8, value: []const u8, vis: []const u8) void {
                c.count.* += 1;
                if (std.mem.eql(u8, key, "display-name") and std.mem.eql(u8, value, "Kain") and std.mem.eql(u8, vis, "*")) c.ok.* = true;
            }
        }.cb);
        // avatar was deleted; only display-name survives, with value + visibility intact.
        try std.testing.expectEqual(@as(usize, 1), count);
        try std.testing.expect(ok_display);
    }
}

test "account silence: add/remove persist; restore via forEach across reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-acctsilence.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try services.silencePersistAdd("kain", "*!*@spam.example");
        try services.silencePersistAdd("kain", "troll!*@*");
        try services.silencePersistAdd("KAIN", "*!*@SPAM.example"); // case-insensitive dup: no-op
        try services.silencePersistDel("kain", "troll!*@*");
    }
    {
        var store = try openTestStore(tmp, "services-acctsilence.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var count: usize = 0;
        var ok = false;
        const Ctx = struct { count: *usize, ok: *bool };
        services.silenceForEach("kain", Ctx{ .count = &count, .ok = &ok }, struct {
            fn cb(c: Ctx, mask: []const u8) void {
                c.count.* += 1;
                if (std.mem.eql(u8, mask, "*!*@spam.example")) c.ok.* = true;
            }
        }.cb);
        try std.testing.expectEqual(@as(usize, 1), count); // troll removed; one survives
        try std.testing.expect(ok);
    }
}

test "account TOTP secret: put/get/delete persist across reopen; case-insensitive" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const secret_b32 = "MZXW6YTBOI======";

    {
        var store = try openTestStore(tmp, "services-accttotp.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try std.testing.expect(!services.totpEnrolled("kain"));
        try services.totpSecretPut("kain", secret_b32);
        try std.testing.expect(services.totpEnrolled("KAIN")); // case-insensitive key
    }
    {
        var store = try openTestStore(tmp, "services-accttotp.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        // Secret survives a cold reopen and is readable by the verifier.
        var buf: [Services.totp_secret_max]u8 = undefined;
        try std.testing.expectEqualStrings(secret_b32, services.totpSecretGet("kain", &buf).?);
        // Disable removes it.
        try services.totpSecretDelete("KAIN");
        try std.testing.expect(!services.totpEnrolled("kain"));
        try std.testing.expect(services.totpSecretGet("kain", &buf) == null);
    }
}

const AuthAtomicTestOperation = enum { enable, disable, replace, revoke, rotate, reset };
const auth_atomic_old_secret = "JBSWY3DPEHPK3PXP";
const auth_atomic_new_secret = "MZXW6YTBOI======";
const auth_atomic_old_password = "correct horse battery staple";
const auth_atomic_new_password = "a replacement password value";

fn authAtomicTestApply(services: *Services, operation: AuthAtomicTestOperation) !?SessionTokenIssue {
    switch (operation) {
        .enable, .replace => try services.totpPolicyCommit("ALICE", auth_atomic_new_secret),
        .disable => try services.totpPolicyCommit("ALICE", null),
        .revoke => try services.revokeSessionTokens("ALICE"),
        .rotate => return try services.issueSessionToken("ALICE", 1001),
        .reset => {
            var scratch: [record_max]u8 = undefined;
            try services.setAccountPasswordForced("ALICE", auth_atomic_new_password, &scratch);
        },
    }
    return null;
}

fn authAtomicTestExpectSecret(services: *Services, expected: ?[]const u8) !void {
    var out: [Services.totp_secret_max]u8 = undefined;
    const actual = services.totpSecretGet("ALICE", &out);
    if (expected) |secret| {
        try std.testing.expectEqualStrings(secret, actual orelse return error.MissingTotpPolicy);
        try std.testing.expect(services.totpEnrolled("alice"));
    } else {
        try std.testing.expect(actual == null);
        try std.testing.expect(!services.totpEnrolled("alice"));
    }
}

fn authAtomicTestExpectApplied(
    services: *Services,
    operation: AuthAtomicTestOperation,
    old: SessionTokenIssue,
    replacement: ?SessionTokenIssue,
) !void {
    var out: [account_max]u8 = undefined;
    try std.testing.expect(services.authenticationAvailable());
    try std.testing.expect(services.validateSessionToken("alice", old.tokenSlice(), 1002, &out) == null);
    if (replacement) |token| try std.testing.expect(services.validateSessionToken("alice", token.tokenSlice(), 1002, &out) != null);
    const expected_secret: ?[]const u8 = switch (operation) {
        .enable, .replace => auth_atomic_new_secret,
        .disable => null,
        else => auth_atomic_old_secret,
    };
    try authAtomicTestExpectSecret(services, expected_secret);
    if (operation == .reset) {
        try std.testing.expectError(error.AuthFailed, services.identifyAccount("alice", auth_atomic_old_password));
        _ = try services.identifyAccount("alice", auth_atomic_new_password);
        try std.testing.expect(services.store.family(.props).get("scram:alice") == null);
    }
}

test "TOTP Services atomic policy revocation issuance and reset allocation failures retry and reopen" {
    for (std.meta.tags(AuthAtomicTestOperation)) |operation| {
        var failed: usize = 0;
        var failure_index: usize = 0;
        while (failure_index < 128) : (failure_index += 1) {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .resize_fail_index = 0 });
            var store = try OroStore.open(failing.allocator(), std.testing.io, tmp.dir, "auth-atomic-oom.wal");
            defer store.deinit();
            var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
            var scratch: [record_max]u8 = undefined;
            _ = try services.registerAccount("alice", auth_atomic_old_password, &scratch);
            const old_secret: ?[]const u8 = if (operation == .enable) null else auth_atomic_old_secret;
            if (old_secret) |secret| try services.totpSecretPut("alice", secret);
            if (operation == .reset) try store.family(.props).put("scram:alice", "stale credential mirror");
            const old = try services.issueSessionToken("alice", 1000);
            const seq_before = store.next_seq;
            const offset_before = store.wal_offset;
            const change_count_before = store.changeCount();
            const before = try tmp.dir.readFileAlloc(std.testing.io, "auth-atomic-oom.wal", std.testing.allocator, .unlimited);
            defer std.testing.allocator.free(before);
            failing.fail_index = failing.alloc_index + failure_index;

            const replacement = authAtomicTestApply(&services, operation) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expect(failing.has_induced_failure);
                failing.fail_index = std.math.maxInt(usize);
                try std.testing.expect(services.authenticationAvailable());
                try authAtomicTestExpectSecret(&services, old_secret);
                var out: [account_max]u8 = undefined;
                try std.testing.expect(services.validateSessionToken("alice", old.tokenSlice(), 1002, &out) != null);
                _ = try services.identifyAccount("alice", auth_atomic_old_password);
                try std.testing.expectEqual(seq_before, store.next_seq);
                try std.testing.expectEqual(offset_before, store.wal_offset);
                try std.testing.expectEqual(change_count_before, store.changeCount());
                const after = try tmp.dir.readFileAlloc(std.testing.io, "auth-atomic-oom.wal", std.testing.allocator, .unlimited);
                defer std.testing.allocator.free(after);
                try std.testing.expectEqualSlices(u8, before, after);
                {
                    var reopened = try openTestStore(tmp, "auth-atomic-oom.wal");
                    defer reopened.deinit();
                    var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
                    try authAtomicTestExpectSecret(&cold, old_secret);
                    try std.testing.expect(cold.validateSessionToken("alice", old.tokenSlice(), 1002, &out) != null);
                    _ = try cold.identifyAccount("alice", auth_atomic_old_password);
                }
                const retried = try authAtomicTestApply(&services, operation);
                try authAtomicTestExpectApplied(&services, operation, old, retried);
                {
                    var reopened = try openTestStore(tmp, "auth-atomic-oom.wal");
                    defer reopened.deinit();
                    var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
                    try authAtomicTestExpectApplied(&cold, operation, old, retried);
                }
                failed += 1;
                continue;
            };
            failing.fail_index = std.math.maxInt(usize);
            try std.testing.expect(!failing.has_induced_failure);
            try authAtomicTestExpectApplied(&services, operation, old, replacement);
            try std.testing.expect(failed > 0);
            std.debug.print("TOTP atomic {s}: {d} induced allocation failures, retries, and cold reopens\n", .{ @tagName(operation), failed });
            break;
        } else return error.FailureSweepDidNotComplete;
    }
}

test "TOTP Services atomic policy write and sync ambiguity deny every auth until reopen" {
    const cases = [_]struct { fault: store_mod.PreparedIoFault, committed: bool }{
        .{ .fault = .{ .write = .failed }, .committed = false },
        .{ .fault = .{ .write = .short }, .committed = false },
        .{ .fault = .{ .sync = true }, .committed = true },
    };
    for (std.meta.tags(AuthAtomicTestOperation)) |operation| {
        for (cases) |case| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var old: SessionTokenIssue = undefined;
            const old_secret: ?[]const u8 = if (operation == .enable) null else auth_atomic_old_secret;
            {
                var store = try openTestStore(tmp, "auth-atomic-io.wal");
                defer store.deinit();
                var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
                var scratch: [record_max]u8 = undefined;
                _ = try services.registerAccount("alice", auth_atomic_old_password, &scratch);
                if (old_secret) |secret| try services.totpSecretPut("alice", secret);
                old = try services.issueSessionToken("alice", 1000);
                const fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
                var fingerprint_key: [certfp_key_max]u8 = undefined;
                try store.family(.props).put(certfpKey(&fingerprint_key, fingerprint).?, "alice");
                _ = try services.recognizeAdd("alice", "*!*@example.test");
                try services.recoveryCodesReplace("alice", &.{"RECOVERYXX"});
                const cose = [_]u8{ 0xA5, 0x01, 0x02, 0x03 };
                try services.webauthnBind("alice", "credAAA", &cose, 1, "factor", 1);
                var credential: Services.WebauthnCredential = undefined;
                try services.webauthnLookup("credAAA", &credential);
                var scram_record_buf: [ScramStore.serialized_max]u8 = undefined;
                const scram_record = ScramStore.serializeFullRecord(.{
                    .salt = "old-scram-salt16",
                    .iterations = scram_store_mod.min_iterations,
                    .stored_key = @splat(1),
                    .server_key = @splat(2),
                }, &scram_record_buf).?;
                try store.family(.props).put("scram:alice", scram_record);
                const loader = services.scramLoader();
                var backfill_destination = ScramStore.init(std.testing.allocator);
                defer backfill_destination.deinit();
                try std.testing.expect(loader.loadFn(loader.ptr, "alice", &backfill_destination));
                const seq_before = store.next_seq;
                const offset_before = store.wal_offset;
                const count_before = store.changeCount();
                store.setPreparedIoFault(case.fault);
                try std.testing.expectError(error.IoAmbiguous, authAtomicTestApply(&services, operation));
                try std.testing.expect(!services.authenticationAvailable());
                try std.testing.expect(services.accountAuthBlocked("alice"));
                try std.testing.expect(services.accountAuthBlocked("unknown"));
                try std.testing.expectError(error.StorePoisoned, services.identifyAccount("alice", auth_atomic_old_password));
                try std.testing.expectError(error.StorePoisoned, services.ghostAccount("alice", auth_atomic_old_password, "alice"));
                try std.testing.expect(services.accountForCertfp(fingerprint) == null);
                try std.testing.expect(!services.recognizeMatches("alice", "alice!user@example.test"));
                try std.testing.expectError(error.StorePoisoned, services.recoveryCodeConsume("alice", "RECOVERYXX"));
                try std.testing.expectError(error.StorePoisoned, services.webauthnLookup("credAAA", &credential));
                try std.testing.expect(!loader.loadFn(loader.ptr, "alice", &backfill_destination));
                var out: [account_max]u8 = undefined;
                try std.testing.expect(services.validateSessionToken("alice", old.tokenSlice(), 1002, &out) == null);
                try std.testing.expectError(error.StorePoisoned, services.issueSessionToken("alice", 1002));
                try std.testing.expectError(error.StorePoisoned, services.revokeSessionTokens("alice"));
                try std.testing.expectError(error.StorePoisoned, services.totpPolicyCommit("alice", auth_atomic_new_secret));
                try authAtomicTestExpectSecret(&services, old_secret);
                try std.testing.expectEqual(seq_before, store.next_seq);
                try std.testing.expectEqual(offset_before, store.wal_offset);
                try std.testing.expectEqual(count_before, store.changeCount());
            }
            var reopened = try openTestStore(tmp, "auth-atomic-io.wal");
            defer reopened.deinit();
            var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
            var out: [account_max]u8 = undefined;
            try std.testing.expect(cold.authenticationAvailable());
            if (case.committed) {
                try authAtomicTestExpectApplied(&cold, operation, old, null);
            } else {
                try authAtomicTestExpectSecret(&cold, old_secret);
                try std.testing.expect(cold.validateSessionToken("alice", old.tokenSlice(), 1002, &out) != null);
                _ = try cold.identifyAccount("alice", auth_atomic_old_password);
                const retried = try authAtomicTestApply(&cold, operation);
                try authAtomicTestExpectApplied(&cold, operation, old, retried);
            }
        }
    }
}

test "TOTP Services atomic admission rejection preserves policy and token authority" {
    const rejection_kinds = enum { record_limit, wal_limit, sequence_limit, read_only };
    for (std.meta.tags(rejection_kinds)) |rejection| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try openTestStore(tmp, "auth-atomic-admission.wal");
        defer store.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var scratch: [record_max]u8 = undefined;
        _ = try services.registerAccount("alice", auth_atomic_old_password, &scratch);
        try services.totpSecretPut("alice", auth_atomic_old_secret);
        const old = try services.issueSessionToken("alice", 1000);
        const cfg_before = store.cfg;
        const seq_before = store.next_seq;
        const offset_before = store.wal_offset;
        const feed_before = store.changeCount();
        const before = try tmp.dir.readFileAlloc(std.testing.io, "auth-atomic-admission.wal", std.testing.allocator, .unlimited);
        defer std.testing.allocator.free(before);
        const expected: ServiceError = switch (rejection) {
            .record_limit => expected: {
                store.cfg.max_record_bytes = 1;
                break :expected error.RecordTooLarge;
            },
            .wal_limit => expected: {
                store.cfg.max_wal_bytes = 1;
                break :expected error.RecordTooLarge;
            },
            .sequence_limit => expected: {
                store.next_seq = std.math.maxInt(u64);
                break :expected error.SequenceExhausted;
            },
            .read_only => expected: {
                store.staged_read_only = true;
                break :expected error.ReadOnlyStore;
            },
        };
        try std.testing.expectError(expected, services.totpPolicyCommit("alice", auth_atomic_new_secret));
        store.cfg = cfg_before;
        store.next_seq = seq_before;
        store.staged_read_only = false;
        try std.testing.expect(services.authenticationAvailable());
        try authAtomicTestExpectSecret(&services, auth_atomic_old_secret);
        var out: [account_max]u8 = undefined;
        try std.testing.expect(services.validateSessionToken("alice", old.tokenSlice(), 1002, &out) != null);
        try std.testing.expectEqual(offset_before, store.wal_offset);
        try std.testing.expectEqual(feed_before, store.changeCount());
        const after = try tmp.dir.readFileAlloc(std.testing.io, "auth-atomic-admission.wal", std.testing.allocator, .unlimited);
        defer std.testing.allocator.free(after);
        try std.testing.expectEqualSlices(u8, before, after);
        try services.totpPolicyCommit("alice", auth_atomic_new_secret);
        try authAtomicTestExpectApplied(&services, .replace, old, null);
    }
}

test "TOTP Services forced reset reserves SCRAM cache before durable mutation and reopens exact tuple" {
    for ([_]bool{ true, false }) |fail_cache| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try openTestStore(tmp, "auth-reset-scram.wal");
        defer store.deinit();
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var scram = ScramStore.initWithIterationsForTesting(failing.allocator(), scram_store_mod.min_iterations);
        defer scram.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var scratch: [record_max]u8 = undefined;
        _ = try services.registerAccount("alice", auth_atomic_old_password, &scratch);
        try scram.storeWithSalt("alice", auth_atomic_old_password, "old-scram-salt16", scram_store_mod.min_iterations);
        services.attachScramStore(&scram);
        services.persistScram(&scram, "alice");
        const old_record = scram.lookup("alice").?;
        const old_512 = scram.lookup512("alice").?;
        const old_token = try services.issueSessionToken("alice", 1000);
        const before = try tmp.dir.readFileAlloc(std.testing.io, "auth-reset-scram.wal", std.testing.allocator, .unlimited);
        defer std.testing.allocator.free(before);
        const cfg_before = store.cfg;
        if (fail_cache) {
            failing.fail_index = failing.alloc_index;
            try std.testing.expectError(error.OutOfMemory, services.setAccountPasswordForced("alice", auth_atomic_new_password, &scratch));
            failing.fail_index = std.math.maxInt(usize);
        } else {
            store.cfg.max_record_bytes = 1;
            try std.testing.expectError(error.RecordTooLarge, services.setAccountPasswordForced("alice", auth_atomic_new_password, &scratch));
            store.cfg = cfg_before;
        }
        const unchanged = scram.lookup("alice").?;
        const unchanged_512 = scram.lookup512("alice").?;
        try std.testing.expectEqualSlices(u8, &old_record.stored_key, &unchanged.stored_key);
        try std.testing.expectEqualSlices(u8, &old_record.server_key, &unchanged.server_key);
        try std.testing.expectEqualSlices(u8, &old_512.stored_key, &unchanged_512.stored_key);
        try std.testing.expectEqualSlices(u8, &old_512.server_key, &unchanged_512.server_key);
        _ = try services.identifyAccount("alice", auth_atomic_old_password);
        var out: [account_max]u8 = undefined;
        try std.testing.expect(services.validateSessionToken("alice", old_token.tokenSlice(), 1002, &out) != null);
        const after = try tmp.dir.readFileAlloc(std.testing.io, "auth-reset-scram.wal", std.testing.allocator, .unlimited);
        defer std.testing.allocator.free(after);
        try std.testing.expectEqualSlices(u8, before, after);

        try services.setAccountPasswordForced("alice", auth_atomic_new_password, &scratch);
        const current = scram.lookup("alice").?;
        const current_512 = scram.lookup512("alice").?;
        try std.testing.expect(!std.mem.eql(u8, &old_record.stored_key, &current.stored_key));
        try std.testing.expect(!std.mem.eql(u8, &old_512.stored_key, &current_512.stored_key));
        var expected_256 = try sasl.deriveScramKeys(auth_atomic_new_password, current.salt, current.iterations);
        defer expected_256.wipe();
        var expected_512 = try sasl_scram512.deriveScramKeys(auth_atomic_new_password, current_512.salt, current_512.iterations);
        defer expected_512.wipe();
        try std.testing.expectEqualSlices(u8, &expected_256.stored_key, &current.stored_key);
        try std.testing.expectEqualSlices(u8, &expected_512.stored_key, &current_512.stored_key);
        try std.testing.expectError(error.AuthFailed, services.identifyAccount("alice", auth_atomic_old_password));
        _ = try services.identifyAccount("alice", auth_atomic_new_password);
        try std.testing.expect(services.validateSessionToken("alice", old_token.tokenSlice(), 1002, &out) == null);
        var reopened = try openTestStore(tmp, "auth-reset-scram.wal");
        defer reopened.deinit();
        var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
        var cold_scram = ScramStore.init(std.testing.allocator);
        defer cold_scram.deinit();
        cold_scram.setLoader(cold.scramLoader());
        const restored = cold_scram.resolve("alice").?;
        const restored_512 = cold_scram.resolve512("alice").?;
        try std.testing.expectEqualSlices(u8, current.salt, restored.salt);
        try std.testing.expectEqual(current.iterations, restored.iterations);
        try std.testing.expectEqualSlices(u8, &current.stored_key, &restored.stored_key);
        try std.testing.expectEqualSlices(u8, &current.server_key, &restored.server_key);
        try std.testing.expectEqualSlices(u8, &current_512.stored_key, &restored_512.stored_key);
        try std.testing.expectEqualSlices(u8, &current_512.server_key, &restored_512.server_key);
        _ = try cold.identifyAccount("alice", auth_atomic_new_password);
        try std.testing.expect(cold.validateSessionToken("alice", old_token.tokenSlice(), 1002, &out) == null);
    }
}

test "TOTP Services forced reset ambiguity preserves live SCRAM and replays one complete credential policy" {
    const cases = [_]struct { fault: store_mod.PreparedIoFault, committed: bool }{
        .{ .fault = .{ .write = .failed }, .committed = false },
        .{ .fault = .{ .write = .short }, .committed = false },
        .{ .fault = .{ .sync = true }, .committed = true },
    };
    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var old_token: SessionTokenIssue = undefined;
        var old_key: [scram_store_mod.digest_len]u8 = undefined;
        {
            var store = try openTestStore(tmp, "auth-reset-scram-io.wal");
            defer store.deinit();
            var scram = ScramStore.init(std.testing.allocator);
            defer scram.deinit();
            var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
            var scratch: [record_max]u8 = undefined;
            _ = try services.registerAccount("alice", auth_atomic_old_password, &scratch);
            try scram.storeWithSalt("alice", auth_atomic_old_password, "old-scram-salt16", scram_store_mod.min_iterations);
            services.attachScramStore(&scram);
            services.persistScram(&scram, "alice");
            old_key = scram.lookup("alice").?.stored_key;
            old_token = try services.issueSessionToken("alice", 1000);
            store.setPreparedIoFault(case.fault);
            try std.testing.expectError(error.IoAmbiguous, services.setAccountPasswordForced("alice", auth_atomic_new_password, &scratch));
            try std.testing.expect(!services.authenticationAvailable());
            try std.testing.expect(services.accountAuthBlocked("alice"));
            try std.testing.expectEqualSlices(u8, &old_key, &scram.lookup("alice").?.stored_key);
            try std.testing.expectError(error.StorePoisoned, services.identifyAccount("alice", auth_atomic_old_password));
        }
        var reopened = try openTestStore(tmp, "auth-reset-scram-io.wal");
        defer reopened.deinit();
        var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
        var cold_scram = ScramStore.init(std.testing.allocator);
        defer cold_scram.deinit();
        cold_scram.setLoader(cold.scramLoader());
        const restored = cold_scram.resolve("alice").?;
        const restored_512 = cold_scram.resolve512("alice").?;
        const accepted_password = if (case.committed) auth_atomic_new_password else auth_atomic_old_password;
        var keys256 = try sasl.deriveScramKeys(accepted_password, restored.salt, restored.iterations);
        defer keys256.wipe();
        var keys512 = try sasl_scram512.deriveScramKeys(accepted_password, restored_512.salt, restored_512.iterations);
        defer keys512.wipe();
        try std.testing.expectEqualSlices(u8, &keys256.stored_key, &restored.stored_key);
        try std.testing.expectEqualSlices(u8, &keys512.stored_key, &restored_512.stored_key);
        try std.testing.expect(cold.authenticationAvailable());
        _ = try cold.identifyAccount("alice", accepted_password);
        var out: [account_max]u8 = undefined;
        try std.testing.expectEqual(!case.committed, cold.validateSessionToken("alice", old_token.tokenSlice(), 1002, &out) != null);
        try std.testing.expectEqual(!case.committed, std.mem.eql(u8, &old_key, &restored.stored_key));
    }
}

test "TOTP Services SCRAM backfill holds durable borrow through cache publication and serializes reset" {
    const PausingAllocator = struct {
        entered: std.atomic.Value(bool) = .init(false),
        release: std.atomic.Value(bool) = .init(false),

        fn allocate(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (!self.entered.swap(true, .acq_rel)) {
                while (!self.release.load(.acquire)) std.Thread.yield() catch {};
            }
            return std.testing.allocator.rawAlloc(len, alignment, ra);
        }

        fn resize(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) bool {
            return std.testing.allocator.rawResize(memory, alignment, len, ra);
        }

        fn remap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
            return std.testing.allocator.rawRemap(memory, alignment, len, ra);
        }

        fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
            std.testing.allocator.rawFree(memory, alignment, ra);
        }

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = allocate, .resize = resize, .remap = remap, .free = free } };
        }
    };
    const Reader = struct {
        scram: *ScramStore,
        loaded: bool = false,

        fn run(self: *@This()) void {
            self.loaded = self.scram.resolve("alice") != null;
        }
    };
    const Reset = struct {
        services: *Services,
        completed: bool = false,

        fn run(self: *@This()) void {
            var scratch: [record_max]u8 = undefined;
            self.services.setAccountPasswordForced("alice", auth_atomic_new_password, &scratch) catch return;
            self.completed = true;
        }
    };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "auth-backfill-reset.wal");
    defer store.deinit();
    var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [record_max]u8 = undefined;
    _ = try services.registerAccount("alice", auth_atomic_old_password, &scratch);
    var fixture_scram = ScramStore.init(std.testing.allocator);
    defer fixture_scram.deinit();
    try fixture_scram.storeWithSalt("alice", auth_atomic_old_password, "old-scram-salt16", scram_store_mod.min_iterations);
    services.persistScram(&fixture_scram, "alice");
    const old_token = try services.issueSessionToken("alice", 1000);
    var pausing: PausingAllocator = .{};
    var destination = ScramStore.init(pausing.allocator());
    defer destination.deinit();
    destination.setLoader(services.scramLoader());
    services.attachScramStore(&destination);
    var reader_context = Reader{ .scram = &destination };
    var reader = try std.Thread.spawn(.{}, Reader.run, .{&reader_context});
    var reader_joined = false;
    defer if (!reader_joined) {
        pausing.release.store(true, .release);
        reader.join();
    };
    while (!pausing.entered.load(.acquire)) std.Thread.yield() catch {};
    const shared_lock_held = !services.lock.tryLockExclusive();
    if (!shared_lock_held) services.lock.unlockExclusive();
    var reset_context = Reset{ .services = &services };
    var reset = try std.Thread.spawn(.{}, Reset.run, .{&reset_context});
    if (shared_lock_held) {
        // The pending exclusive writer is observable without sleep or a
        // scheduling guess. It cannot pass the loader's durable borrow cut.
        while (services.lock.writers_waiting.load(.acquire) == 0) std.Thread.yield() catch {};
    }
    pausing.release.store(true, .release);
    reader.join();
    reader_joined = true;
    reset.join();
    try std.testing.expect(shared_lock_held);
    try std.testing.expect(reader_context.loaded);
    try std.testing.expect(reset_context.completed);
    const current = destination.lookup("alice").?;
    const current_512 = destination.lookup512("alice").?;
    var expected_256 = try sasl.deriveScramKeys(auth_atomic_new_password, current.salt, current.iterations);
    defer expected_256.wipe();
    var expected_512 = try sasl_scram512.deriveScramKeys(auth_atomic_new_password, current_512.salt, current_512.iterations);
    defer expected_512.wipe();
    try std.testing.expectEqualSlices(u8, &expected_256.stored_key, &current.stored_key);
    try std.testing.expectEqualSlices(u8, &expected_512.stored_key, &current_512.stored_key);
    try std.testing.expectError(error.AuthFailed, services.identifyAccount("alice", auth_atomic_old_password));
    _ = try services.identifyAccount("alice", auth_atomic_new_password);
    var out: [account_max]u8 = undefined;
    try std.testing.expect(services.validateSessionToken("alice", old_token.tokenSlice(), 1002, &out) == null);

    var reopened = try openTestStore(tmp, "auth-backfill-reset.wal");
    defer reopened.deinit();
    var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
    var cold_scram = ScramStore.init(std.testing.allocator);
    defer cold_scram.deinit();
    cold_scram.setLoader(cold.scramLoader());
    const restored = cold_scram.resolve("alice").?;
    const restored_512 = cold_scram.resolve512("alice").?;
    try std.testing.expectEqualSlices(u8, current.salt, restored.salt);
    try std.testing.expectEqualSlices(u8, &current.stored_key, &restored.stored_key);
    try std.testing.expectEqualSlices(u8, &current_512.stored_key, &restored_512.stored_key);
    _ = try cold.identifyAccount("alice", auth_atomic_new_password);
    try std.testing.expect(cold.validateSessionToken("alice", old_token.tokenSlice(), 1002, &out) == null);
}

test "recovery codes: generate, consume, remaining, clear" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-recovery.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;
    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);

    try std.testing.expectEqual(@as(usize, 0), services.recoveryCodesRemaining("alice"));
    const codes = [_][]const u8{ "ABCDEFGHJK", "MN01234567", "PQRSTVWXYZ" };
    try services.recoveryCodesReplace("alice", &codes);
    try std.testing.expectEqual(@as(usize, 3), services.recoveryCodesRemaining("ALICE"));

    try services.recoveryCodeConsume("alice", "MN01234567");
    try std.testing.expectEqual(@as(usize, 2), services.recoveryCodesRemaining("alice"));
    // Already spent
    try std.testing.expectError(error.AuthFailed, services.recoveryCodeConsume("alice", "MN01234567"));
    try services.recoveryCodeConsume("alice", "ABCDEFGHJK");
    try services.recoveryCodeConsume("alice", "PQRSTVWXYZ");
    try std.testing.expectEqual(@as(usize, 0), services.recoveryCodesRemaining("alice"));

    try services.recoveryCodesReplace("alice", &codes);
    try services.recoveryCodesClear("alice");
    try std.testing.expectEqual(@as(usize, 0), services.recoveryCodesRemaining("alice"));
}

test "channelsForAccount: durable reverse access lookup (LISTCHANS)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-listchans.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerAccount("bob", "another good passphrase here", &scratch);
    _ = try services.registerChannel("#onyx", "alice", &scratch);
    _ = try services.channelAccess("#onyx", "alice", "bob", .grant, .op, &scratch);

    var count: usize = 0;
    var found_op = false;
    const Ctx = struct { count: *usize, found: *bool };
    services.channelsForAccount("BOB", Ctx{ .count = &count, .found = &found_op }, struct {
        fn cb(c: Ctx, channel: []const u8, level: AccessLevel) void {
            c.count.* += 1;
            if (std.ascii.eqlIgnoreCase(channel, "#onyx") and level == .op) c.found.* = true;
        }
    }.cb);
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expect(found_op);
}

test "channel bad-words: add/match/remove persist across reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var store = try openTestStore(tmp, "services-chanbadwords.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try std.testing.expect(try services.chanBadwordAdd("#chan", "spam"));
        try std.testing.expect(try services.chanBadwordAdd("#chan", "scam"));
        try std.testing.expect(!try services.chanBadwordAdd("#CHAN", "SPAM")); // case-insensitive dup
        try std.testing.expect(services.chanBadwordMatches("#chan", "buy this SpAm now"));
        try std.testing.expect(!services.chanBadwordMatches("#chan", "a clean message"));
        try std.testing.expect(try services.chanBadwordDel("#chan", "spam"));
    }
    {
        var store = try openTestStore(tmp, "services-chanbadwords.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try std.testing.expect(!services.chanBadwordMatches("#chan", "buy this spam now")); // removed
        try std.testing.expect(services.chanBadwordMatches("#chan", "a scam here")); // survived
    }
}

const ChanPropCollect = struct {
    const Entry = struct { channel: []u8, key: []u8, value: []u8, owner: []u8, hlc: u64, present: bool, origin_node: u64, signed: bool };
    list: std.ArrayListUnmanaged(Entry) = .empty,
    failed: bool = false,

    fn cb(self: *ChanPropCollect, row: Services.ChanPropRow) void {
        const a = std.testing.allocator;
        const channel = a.dupe(u8, row.channel) catch return self.fail();
        const key = a.dupe(u8, row.key) catch return self.fail();
        const value = a.dupe(u8, row.value) catch return self.fail();
        const owner = a.dupe(u8, row.owner) catch return self.fail();
        self.list.append(a, .{
            .channel = channel,
            .key = key,
            .value = value,
            .owner = owner,
            .hlc = row.hlc,
            .present = row.present,
            .origin_node = row.origin_node,
            .signed = row.origin_sig.len != 0,
        }) catch return self.fail();
    }
    fn fail(self: *ChanPropCollect) void {
        self.failed = true;
    }
    fn find(self: *const ChanPropCollect, channel: []const u8, key: []const u8) ?Entry {
        for (self.list.items) |e| if (std.ascii.eqlIgnoreCase(e.channel, channel) and std.ascii.eqlIgnoreCase(e.key, key)) return e;
        return null;
    }
    fn deinit(self: *ChanPropCollect) void {
        const a = std.testing.allocator;
        for (self.list.items) |e| {
            a.free(e.channel);
            a.free(e.key);
            a.free(e.value);
            a.free(e.owner);
        }
        self.list.deinit(a);
    }
};

fn chanPropTestRow(channel: []const u8, key: []const u8, value: []const u8, hlc: u64, present: bool) Services.ChanPropRow {
    const S = struct {
        const pk: [32]u8 = @splat(0x41);
        const sig: [64]u8 = @splat(0x52);
    };
    return .{
        .channel = channel,
        .key = key,
        .owner = "nick!u@h",
        .hlc = hlc,
        .present = present,
        .origin_node = 77,
        .origin_pubkey = &S.pk,
        .origin_sig = &S.sig,
        .value = value,
    };
}

test "chanProp: put/forEach/delete/purge round-trip, tombstones and non-persistable keys" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-chanprop.wal");
    defer store.deinit();
    var services = Services.init(&store, null);

    try services.chanPropPut(chanPropTestRow("#Comic", "bk", "stage01", 10, true));
    try services.chanPropPut(chanPropTestRow("#Comic", "TOPIC", "hello", 11, true));
    try services.chanPropPut(chanPropTestRow("#Comic", "SUBJECT", "", 12, false)); // tombstone
    try services.chanPropPut(chanPropTestRow("#other", "ONJOIN", "welcome", 13, true));
    // LWW overwrite of the same (case-folded) identity replaces the row.
    try services.chanPropPut(chanPropTestRow("#COMIC", "BK", "stage02", 14, true));
    // Non-persistable entities are silent no-ops.
    try services.chanPropPut(chanPropTestRow("#Comic", "OWNERKEY", "secret", 15, true));
    try services.chanPropPut(chanPropTestRow("#Comic", "MEMBERLIMIT", "5", 16, true));
    try services.chanPropPut(chanPropTestRow("#Comic", "MEMBERCOUNT", "5", 17, true));
    try services.chanPropPut(chanPropTestRow("#Comic:nick", "TOPIC", "x", 18, true));
    // Malformed rows are refused.
    try std.testing.expectError(error.InvalidValue, services.chanPropPut(chanPropTestRow("#Comic", "TOPIC", "x", 19, false)));
    // Unrelated `.props` namespaces are not visited.
    try services.metadataPut("alice", "cprop", "v", "*");

    {
        var c: ChanPropCollect = .{};
        defer c.deinit();
        const scan = services.chanPropForEach(&c, ChanPropCollect.cb);
        try std.testing.expect(!c.failed);
        try std.testing.expectEqual(@as(usize, 4), scan.rows);
        try std.testing.expectEqual(@as(usize, 0), scan.corrupt);
        const bk = c.find("#comic", "bk").?;
        try std.testing.expectEqualStrings("stage02", bk.value);
        try std.testing.expectEqualStrings("#COMIC", bk.channel); // latest display spelling
        try std.testing.expectEqual(@as(u64, 14), bk.hlc);
        try std.testing.expect(bk.signed);
        try std.testing.expectEqual(@as(u64, 77), bk.origin_node);
        const subject = c.find("#comic", "subject").?;
        try std.testing.expect(!subject.present);
        try std.testing.expectEqual(@as(u64, 12), subject.hlc);
        try std.testing.expect(c.find("#comic", "ownerkey") == null);
    }

    // Corrupt row: skipped and counted, never fatal.
    try store.family(.props).put("cprop\x00#comic\x00pics", "\x01garbage");
    try services.chanPropDelete("#COMIC", "TOPIC");
    try services.chanPropDelete("#comic", "never-set");
    {
        var c: ChanPropCollect = .{};
        defer c.deinit();
        const scan = services.chanPropForEach(&c, ChanPropCollect.cb);
        try std.testing.expectEqual(@as(usize, 3), scan.rows);
        try std.testing.expectEqual(@as(usize, 1), scan.corrupt);
        try std.testing.expect(c.find("#comic", "topic") == null);
    }

    // Purge one channel removes present, tombstone and corrupt rows; other
    // channels and other namespaces survive.
    for (0..6) |i| {
        var kb: [16]u8 = undefined;
        const k = try std.fmt.bufPrint(&kb, "custom{d}", .{i});
        try services.chanPropPut(chanPropTestRow("#comic", k, "v", 20 + i, true));
    }
    try std.testing.expectEqual(@as(usize, 9), try services.chanPropPurgeChannel("#Comic"));
    try std.testing.expectEqual(@as(usize, 0), try services.chanPropPurgeChannel("#Comic"));
    try std.testing.expectEqual(@as(usize, 0), try services.chanPropPurgeChannel("#c:m"));
    {
        var c: ChanPropCollect = .{};
        defer c.deinit();
        const scan = services.chanPropForEach(&c, ChanPropCollect.cb);
        try std.testing.expectEqual(@as(usize, 1), scan.rows);
        try std.testing.expectEqual(@as(usize, 0), scan.corrupt);
        try std.testing.expectEqualStrings("welcome", c.find("#other", "onjoin").?.value);
    }
    try std.testing.expect(store.get(.props, "mda\x00alice\x00cprop") != null);
}

test "chanProp: rows and tombstones survive store close/reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var store = try openTestStore(tmp, "services-chanprop-reopen.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try services.chanPropPut(chanPropTestRow("#Comic", "bk", "stage01", 10, true));
        try services.chanPropPut(chanPropTestRow("#Comic", "TOPIC", "", 11, false));
        var unsigned = chanPropTestRow("&Local", "ONPART", "bye", 12, true);
        unsigned.origin_pubkey = "";
        unsigned.origin_sig = "";
        try services.chanPropPut(unsigned);
    }
    {
        var store = try openTestStore(tmp, "services-chanprop-reopen.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var c: ChanPropCollect = .{};
        defer c.deinit();
        const scan = services.chanPropForEach(&c, ChanPropCollect.cb);
        try std.testing.expectEqual(@as(usize, 3), scan.rows);
        try std.testing.expectEqual(@as(usize, 0), scan.corrupt);
        const bk = c.find("#comic", "bk").?;
        try std.testing.expectEqualStrings("stage01", bk.value);
        try std.testing.expectEqualStrings("nick!u@h", bk.owner);
        try std.testing.expect(bk.signed and bk.present);
        const topic = c.find("#comic", "topic").?;
        try std.testing.expect(!topic.present);
        try std.testing.expectEqualStrings("", topic.value);
        const onpart = c.find("&local", "onpart").?;
        try std.testing.expect(!onpart.signed);
        try std.testing.expectEqualStrings("&Local", onpart.channel);
    }
}

test "chanProp: put respects the opened store max_record_bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-chanprop-limit.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    store.cfg.max_record_bytes = 64;
    try std.testing.expectError(error.RecordTooLarge, services.chanPropPut(chanPropTestRow("#Comic", "bk", "stage01", 10, true)));
    var c: ChanPropCollect = .{};
    defer c.deinit();
    try std.testing.expectEqual(@as(usize, 0), services.chanPropForEach(&c, ChanPropCollect.cb).rows);
}

test "keeptopic: enable/save/get persist across reopen; save is a no-op when off" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var store = try openTestStore(tmp, "services-keeptopic.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var t: [128]u8 = undefined;
        var s: [128]u8 = undefined;
        // off by default; save does nothing while off
        try std.testing.expect(services.chanKeepTopicGet("#chan", &t, &s) == null);
        try services.chanKeepTopicSave("#chan", "ignored", "nick!u@h", 100);
        try std.testing.expect(services.chanKeepTopicGet("#chan", &t, &s) == null);
        // enable then save
        try services.chanKeepTopicEnable("#chan", true);
        try services.chanKeepTopicSave("#chan", "the topic", "nick!u@h", 100);
        const got = services.chanKeepTopicGet("#CHAN", &t, &s) orelse return error.TestUnexpectedResult; // case-insensitive
        try std.testing.expectEqualStrings("the topic", got.text);
    }
    {
        var store = try openTestStore(tmp, "services-keeptopic.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var t: [128]u8 = undefined;
        var s: [128]u8 = undefined;
        const got = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("the topic", got.text); // survived reopen
        try std.testing.expectEqualStrings("nick!u@h", got.setter.?);
        try std.testing.expectEqual(@as(i64, 100), got.set_at);
        try services.chanKeepTopicEnable("#chan", false);
        try std.testing.expect(services.chanKeepTopicGet("#chan", &t, &s) == null); // disabled -> gone
    }
}

test "keeptopic: setter and set-time round-trip exactly, and survive reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var store = try openTestStore(tmp, "services-keeptopic-meta.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try services.chanKeepTopicEnable("#chan", true);
        try services.chanKeepTopicSave("#chan", "hello world", "alice!a@host.example", 1_700_000_000);
        var t: [512]u8 = undefined;
        var s: [256]u8 = undefined;
        const r = services.chanKeepTopicGet("#CHAN", &t, &s) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("hello world", r.text);
        try std.testing.expectEqualStrings("alice!a@host.example", r.setter.?);
        try std.testing.expectEqual(@as(i64, 1_700_000_000), r.set_at);
    }
    {
        var store = try openTestStore(tmp, "services-keeptopic-meta.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var t: [512]u8 = undefined;
        var s: [256]u8 = undefined;
        const r = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("hello world", r.text); // survived reopen
        try std.testing.expectEqualStrings("alice!a@host.example", r.setter.?);
        try std.testing.expectEqual(@as(i64, 1_700_000_000), r.set_at);
    }
}

test "keeptopic: legacy raw-text blob decodes as text-only with metadata absent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-keeptopic-legacy.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    try services.chanKeepTopicEnable("#chan", true);

    // Write a legacy value directly (raw topic bytes, no sentinel/metadata) under
    // the exact ktp key, as an older build would have stored it.
    var kb: [Services.keeptopic_key_max]u8 = undefined;
    const key = Services.keepTopicKey(&kb, "#chan").?;
    try store.family(.props).put(key, "an old topic set before metadata");

    var t: [512]u8 = undefined;
    var s: [256]u8 = undefined;
    const r = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("an old topic set before metadata", r.text);
    try std.testing.expect(r.setter == null); // metadata absent -> caller uses serverName()/now
}

test "keeptopic: malformed metadata fails closed to text-only, no crash" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-keeptopic-malformed.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    try services.chanKeepTopicEnable("#chan", true);

    var kb: [Services.keeptopic_key_max]u8 = undefined;
    const key = Services.keepTopicKey(&kb, "#chan").?;
    var t: [512]u8 = undefined;
    var s: [256]u8 = undefined;

    // Case 1: sentinel + version present but the fixed header is truncated (< 12).
    const short_header = [_]u8{ 0x01, 0x01, 0x00, 0x00 };
    try store.family(.props).put(key, &short_header);
    const r1 = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
    try std.testing.expect(r1.setter == null); // fell back to legacy text-only
    try std.testing.expectEqualSlices(u8, &short_header, r1.text);

    // Case 2: full 12-byte header but setter_len points past the end of the value.
    var bad_setter_len: [12]u8 = @splat(0);
    bad_setter_len[0] = 0x01; // sentinel
    bad_setter_len[1] = 0x01; // version
    // set_at bytes [2..10] left 0; setter_len (u16 LE at [10..12]) = 100, but no
    // setter bytes follow -> setter_end (112) > blob.len (12).
    std.mem.writeInt(u16, bad_setter_len[10..12], 100, .little);
    try store.family(.props).put(key, &bad_setter_len);
    const r2 = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
    try std.testing.expect(r2.setter == null); // fell back to legacy text-only
    try std.testing.expectEqualSlices(u8, &bad_setter_len, r2.text);

    // Case 3: unknown version -> fail closed to text-only.
    var bad_version: [12]u8 = @splat(0);
    bad_version[0] = 0x01; // sentinel
    bad_version[1] = 0xFF; // unknown version
    try store.family(.props).put(key, &bad_version);
    const r3 = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
    try std.testing.expect(r3.setter == null);
    try std.testing.expectEqualSlices(u8, &bad_version, r3.text);
}

test "keeptopic: setter truncated to cap; oversize text not persisted" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-keeptopic-caps.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    try services.chanKeepTopicEnable("#chan", true);

    var t: [512]u8 = undefined;
    var s: [256]u8 = undefined;

    // A setter over the 256-byte cap is truncated to the cap.
    var long_setter: [400]u8 = undefined;
    @memset(&long_setter, 'x');
    try services.chanKeepTopicSave("#chan", "topic", &long_setter, 42);
    const r = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("topic", r.text);
    try std.testing.expectEqual(@as(usize, 256), r.setter.?.len); // truncated to keeptopic_setter_max
    try std.testing.expectEqual(@as(i64, 42), r.set_at);

    // A topic over the 512-byte text cap is a no-op (unchanged behaviour): the
    // prior saved value stays intact.
    var long_text: [600]u8 = undefined;
    @memset(&long_text, 't');
    try services.chanKeepTopicSave("#chan", &long_text, "bob!b@h", 43);
    const r2 = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("topic", r2.text); // oversize text rejected, prior value kept
    try std.testing.expectEqual(@as(i64, 42), r2.set_at);
}

test "keeptopic: a legacy value beginning with the sentinel fails closed to text-only" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-keeptopic-legacy-sentinel.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    try services.chanKeepTopicEnable("#chan", true);

    // A pre-metadata topic that legitimately begins with SOH (0x01) but is NOT a
    // valid versioned blob (byte[1] is not the format version) must fall back to
    // legacy text — bounds-checked, no crash, whole value returned as text with
    // metadata absent so the caller uses serverName()/now.
    var kb: [Services.keeptopic_key_max]u8 = undefined;
    const key = Services.keepTopicKey(&kb, "#chan").?;
    const legacy = "\x01ACTION waves at the channel from before metadata existed";
    try store.family(.props).put(key, legacy);

    var t: [512]u8 = undefined;
    var s: [256]u8 = undefined;
    const r = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
    try std.testing.expect(r.setter == null);
    try std.testing.expectEqualStrings(legacy, r.text);
}

test "keeptopic: saving an empty topic clears an enabled channel's remembered value" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-keeptopic-clear.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    try services.chanKeepTopicEnable("#chan", true);

    var t: [512]u8 = undefined;
    var s: [256]u8 = undefined;
    // Remember a topic, then clear it with an empty save.
    try services.chanKeepTopicSave("#chan", "remembered", "alice!a@h", 500);
    _ = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
    try services.chanKeepTopicSave("#chan", "", "alice!a@h", 600);
    // Cleared: recreation restores nothing, but KEEPTOPIC stays enabled.
    try std.testing.expect(services.chanKeepTopicGet("#chan", &t, &s) == null);
    // Still enabled -> a fresh save is remembered again.
    try services.chanKeepTopicSave("#chan", "again", "bob!b@h", 700);
    const r = services.chanKeepTopicGet("#chan", &t, &s) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("again", r.text);
    try std.testing.expectEqualStrings("bob!b@h", r.setter.?);
    try std.testing.expectEqual(@as(i64, 700), r.set_at);
}

test "channel transfer: only the founder may hand ownership to a registered account" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-chantransfer.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerAccount("bob", "another good passphrase here", &scratch);
    _ = try services.registerChannel("#onyx", "alice", &scratch);

    try std.testing.expectError(error.Forbidden, services.transferChannel("#onyx", "bob", "bob", &scratch)); // not founder
    try std.testing.expectError(error.NotFound, services.transferChannel("#onyx", "alice", "carol", &scratch)); // unknown target
    const res = try services.transferChannel("#onyx", "alice", "bob", &scratch);
    try std.testing.expectEqualStrings("bob", res.registered_channel.founder.asSlice());
    // ownership moved: alice can no longer transfer
    try std.testing.expectError(error.Forbidden, services.transferChannel("#onyx", "alice", "alice", &scratch));
}

test "account email verification persists across store reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-email-verify.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var scratch: [record_max]u8 = undefined;

        _ = try services.registerAccountWithEmail("Alice", "correct horse battery staple", "alice@example.test", false, &scratch);
        var info = try services.accountInfo("alice");
        try std.testing.expectEqualStrings("alice@example.test", info.account_info.email.asSlice());
        try std.testing.expect(!info.account_info.email_verified);

        try services.setAccountEmailPending("alice", "alice@example.test", "abc123", 10, &scratch);
    }
    {
        var store = try openTestStore(tmp, "services-email-verify.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var scratch: [record_max]u8 = undefined;

        try std.testing.expectEqual(EmailVerifyResult.bad_token, try services.confirmAccountEmail("ALICE", "wrong", 11, &scratch));
        var info = try services.accountInfo("alice");
        try std.testing.expect(!info.account_info.email_verified);

        try std.testing.expectEqual(EmailVerifyResult.verified, try services.confirmAccountEmail("ALICE", "abc123", 12, &scratch));
        info = try services.accountInfo("alice");
        try std.testing.expectEqualStrings("alice@example.test", info.account_info.email.asSlice());
        try std.testing.expect(info.account_info.email_verified);
        try std.testing.expectEqual(EmailVerifyResult.no_pending, try services.confirmAccountEmail("ALICE", "abc123", 13, &scratch));
    }
}

test "DST GAP-D7 a failed pending-address write issues no verification token" {
    std.debug.print("GAP-D7 branch=a failed pending-address write issues no verification token; live mail stays off\n", .{});
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "gap-d7-verify.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;
    _ = try services.registerAccountWithEmail("alice", "correct horse battery staple", "alice@example.test", false, &scratch);
    var verifies = account_verify.VerifyStore.init(std.testing.allocator, .{ .token_bytes = 16 });
    defer verifies.deinit();
    var random: [16]u8 = undefined;
    @memset(&random, 0xab);

    store.cfg.max_record_bytes = 8;
    try std.testing.expectError(error.RecordTooLarge, services.beginEmailVerification(&verifies, "alice", "other@example.test", &random, 10, &scratch));
    try std.testing.expect(!verifies.isPending("alice"));
    try std.testing.expectEqual(EmailVerifyResult.no_pending, try services.confirmAccountEmail("alice", "abcd", 11, &scratch));
    var info = try services.accountInfo("alice");
    try std.testing.expectEqualStrings("alice@example.test", info.account_info.email.asSlice());

    store.cfg.max_record_bytes = 16 * 1024 * 1024;
    const token = try services.beginEmailVerification(&verifies, "alice", "other@example.test", &random, 12, &scratch);
    try std.testing.expect(verifies.isPending("alice"));
    try std.testing.expectEqual(EmailVerifyResult.verified, try services.confirmAccountEmail("alice", token, 13, &scratch));
    info = try services.accountInfo("alice");
    try std.testing.expectEqualStrings("other@example.test", info.account_info.email.asSlice());
    try std.testing.expect(info.account_info.email_verified);
}

test "certfp binding persists across store reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fp = &@as([64]u8, @splat('a')); // 64-hex placeholder fingerprint

    {
        var store = try openTestStore(tmp, "services-certfp.wal");
        defer store.deinit();
        var binds = certfp_bind_mod.CertfpBindStore.init(std.testing.allocator);
        defer binds.deinit();
        var services = Services.init(&store, null);
        services.attachCertfpBinds(&binds);
        var scratch: [record_max]u8 = undefined;
        _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
        try services.bindCertfp("alice", fp);
        try std.testing.expectEqualStrings("alice", services.accountForCertfp(fp).?);
    }
    {
        // Reopen with a COLD in-memory cache: the binding must come from the
        // durable store via the lazy fallback.
        var store = try openTestStore(tmp, "services-certfp.wal");
        defer store.deinit();
        var binds = certfp_bind_mod.CertfpBindStore.init(std.testing.allocator);
        defer binds.deinit();
        var services = Services.init(&store, null);
        services.attachCertfpBinds(&binds);
        try std.testing.expectEqualStrings("alice", services.accountForCertfp(fp).?);
        // An unknown fingerprint still returns null.
        try std.testing.expect(services.accountForCertfp(&@as([64]u8, @splat('b'))) == null);
    }
}

test "certfp list and delete enforce account ownership" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fp_alice = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const fp_bob = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    var store = try openTestStore(tmp, "services-certfp-list.wal");
    defer store.deinit();
    var binds = certfp_bind_mod.CertfpBindStore.init(std.testing.allocator);
    defer binds.deinit();
    var services = Services.init(&store, null);
    services.attachCertfpBinds(&binds);

    try services.bindCertfp("alice", fp_alice);
    try services.bindCertfp("bob", fp_bob);

    var listed_buf: [4][]const u8 = undefined;
    var listed = try services.listCertfps("alice", listed_buf[0..]);
    try std.testing.expectEqual(@as(usize, 1), listed.len);
    try std.testing.expectEqualStrings(fp_alice, listed[0]);

    try std.testing.expectError(error.Forbidden, services.deleteCertfp("alice", fp_bob));
    try services.deleteCertfp("alice", fp_alice);
    listed = try services.listCertfps("alice", listed_buf[0..]);
    try std.testing.expectEqual(@as(usize, 0), listed.len);
    try std.testing.expect(services.accountForCertfp(fp_alice) == null);
}

test "KEYTRANS log records certfp and passkey binding changes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-key-transparency.wal");
    defer store.deinit();
    var binds = certfp_bind_mod.CertfpBindStore.init(std.testing.allocator);
    defer binds.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachCertfpBinds(&binds);
    services.attachKeyTransparencyLog(&kt);

    const fp = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const cose = [_]u8{ 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01 };
    try services.bindCertfp("Alice", fp);
    try services.webauthnBind("Alice", "credAAA", &cose, 5, "phone", 1_700_000_000);
    try services.webauthnDelete("Alice", "credAAA");
    try services.deleteCertfp("Alice", fp);

    try std.testing.expectEqual(@as(usize, 4), kt.len());
    const root = kt.root();
    const webauthn_bind = key_transparency.Event{
        .account = "alice",
        .kind = .webauthn,
        .action = .bind,
        .key_id = "credAAA",
        .key_hash = key_transparency.materialHash(&cose),
        .timestamp_ms = 1_700_000_000_000,
    };
    var proof = try kt.proof(1);
    defer proof.deinit(std.testing.allocator);
    try std.testing.expect(key_transparency.verifyInclusion(root, webauthn_bind, proof, 1, kt.len()));

    var snapshot = try services.keyTransparencyProof(std.testing.allocator, 1);
    defer snapshot.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), snapshot.position);
    try std.testing.expectEqual(@as(usize, 4), snapshot.size);
    try std.testing.expectEqualSlices(u8, &root, &snapshot.root);
    try std.testing.expect(snapshot.path.len != 0);
    try std.testing.expectError(error.IndexOutOfRange, services.keyTransparencyProof(std.testing.allocator, 99));
}

test "KEYTRANS log records external E2EE device and identity changes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-key-transparency-external.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);

    try services.recordExternalKeyTransparencyEvent(
        "Alice",
        .e2ee_device,
        .bind,
        "phone",
        "mls-x25519:device-public-key",
        10,
    );
    try services.recordExternalKeyTransparencyEvent(
        "ALICE",
        .identity,
        .delete,
        "primary",
        "identity-public-key",
        20,
    );

    try std.testing.expectEqual(@as(usize, 2), kt.len());
    const root = kt.root();
    const identity_delete = key_transparency.Event{
        .account = "alice",
        .kind = .identity,
        .action = .delete,
        .key_id = "primary",
        .key_hash = key_transparency.materialHash("identity-public-key"),
        .timestamp_ms = 20,
    };
    var proof = try kt.proof(1);
    defer proof.deinit(std.testing.allocator);
    try std.testing.expect(key_transparency.verifyInclusion(
        root,
        identity_delete,
        proof,
        1,
        kt.len(),
    ));
}

test "KEYTRANS store restores events across reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var store = try openTestStore(tmp, "services-kt-restart.wal");
        defer store.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = Services.init(&store, null);
        services.attachKeyTransparencyLog(&kt);
        try services.recordExternalKeyTransparencyEvent("Alice", .e2ee_device, .bind, "phone", "v1", 10);
        try services.recordExternalKeyTransparencyEvent("Alice", .e2ee_device, .delete, "phone", "v1", 20);
        try std.testing.expectEqual(@as(usize, 2), kt.len());
    }

    var store = try openTestStore(tmp, "services-kt-restart.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try std.testing.expectEqual(@as(usize, 2), kt.len());

    const ev = try services.keyTransparencyEvent(0);
    try std.testing.expectEqualStrings("alice", ev.event.account());
    try std.testing.expectEqual(key_transparency.CredentialKind.e2ee_device, ev.event.kind);
    try std.testing.expectEqual(key_transparency.Action.bind, ev.event.action);
    try std.testing.expectEqualStrings("phone", ev.event.keyId());
    try std.testing.expectEqualSlices(u8, &key_transparency.materialHash("v1"), &ev.event.key_hash);
    try std.testing.expectEqualSlices(u8, &key_transparency.eventDigest(ev.event.asEvent()), &ev.event.leaf);

    const device = try services.keyTransparencyDevice("ALICE", "phone");
    try std.testing.expectEqual(key_transparency.Action.delete, device.observation);
    try std.testing.expectEqual(@as(usize, 1), device.position);
    try std.testing.expectError(error.NotFound, services.keyTransparencyDevice("alice", "missing"));

    const cmp = try services.keyTransparencyConsistency(1);
    try std.testing.expectEqual(key_transparency.PrefixStatus.match, cmp.prefix);
    try std.testing.expectEqual(@as(usize, 1), cmp.old_size);
    try std.testing.expectEqual(@as(usize, 2), cmp.size);
}

test "KEYTRANS add then delete lookup and unknown device" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-kt-device.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);

    try std.testing.expectError(error.NotFound, services.keyTransparencyDevice("alice", "phone"));
    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "phone", "pub", 1);
    const bound = try services.keyTransparencyDevice("alice", "phone");
    try std.testing.expectEqual(key_transparency.Action.bind, bound.observation);
    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .delete, "phone", "pub", 2);
    const deleted = try services.keyTransparencyDevice("alice", "phone");
    try std.testing.expectEqual(key_transparency.Action.delete, deleted.observation);
}

test "KEYTRANS unusable store fails required E2EE records" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-kt-unusable.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "phone", "pub", 1);

    var ev_key: [key_transparency_store.event_key_len]u8 = undefined;
    try store.family(.props).put(key_transparency_store.eventKey(0, &ev_key), "junk");

    var kt2 = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt2.deinit();
    var services2 = Services.init(&store, null);
    services2.attachKeyTransparencyLog(&kt2);
    try std.testing.expect(kt2.unusable);
    try std.testing.expectError(
        error.Unavailable,
        services2.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "tablet", "pub", 2),
    );
    try std.testing.expectEqual(@as(usize, 0), kt2.len());
}

test "KEYTRANS consistency missing checkpoint is UNKNOWN_CHECKPOINT" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-kt-unknown-ckpt.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    _ = try kt.append(.{
        .account = "alice",
        .kind = .e2ee_device,
        .action = .bind,
        .key_id = "phone",
        .key_hash = key_transparency.materialHash("pub"),
        .timestamp_ms = 1,
    });
    try std.testing.expectError(error.UnknownCheckpoint, services.keyTransparencyConsistency(1));
    const empty = try services.keyTransparencyConsistency(0);
    try std.testing.expectEqual(key_transparency.PrefixStatus.match, empty.prefix);
}

test "KEYTRANS consistency corrupt checkpoint is CORRUPT" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-kt-corrupt-ckpt.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "phone", "pub", 1);

    var ckpt_key: [key_transparency_store.checkpoint_key_len]u8 = undefined;
    try store.family(.props).put(key_transparency_store.checkpointKey(1, &ckpt_key), "junk");
    try std.testing.expectError(error.Corrupt, services.keyTransparencyConsistency(1));
}

test "KEYTRANS observe is best-effort when log is unusable" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-kt-observe-best-effort.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "phone", "pub", 1);
    var ev_key: [key_transparency_store.event_key_len]u8 = undefined;
    try store.family(.props).put(key_transparency_store.eventKey(0, &ev_key), "junk");

    var kt2 = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt2.deinit();
    var services2 = Services.init(&store, null);
    services2.attachKeyTransparencyLog(&kt2);
    try std.testing.expect(kt2.unusable);
    services2.observeKeyTransparencyEvent("alice", .e2ee_device, .bind, "tablet", "pub", 2);
    try std.testing.expectEqual(@as(usize, 0), kt2.len());
    try std.testing.expect(kt2.unusable);
}

test "KEYTRANS replay of the same observational event does not grow the log" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-kt-replay.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "phone", "pub", 77);
    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "phone", "pub", 77);
    try std.testing.expectEqual(@as(usize, 1), kt.len());
}

test "KEYTRANS accepted facts with origin use exact identity for bind and delete" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-kt-fact-id.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);

    const origin_a = Services.ObservationOrigin{ .hlc = 50, .origin_node = 1, .origin_pubkey = "pk1" };
    const origin_b = Services.ObservationOrigin{ .hlc = 50, .origin_node = 2, .origin_pubkey = "pk2" };
    services.observeKeyTransparencyFact("Alice", .e2ee_device, .bind, "phone", "mat", 50, origin_a);
    services.observeKeyTransparencyFact("Alice", .e2ee_device, .bind, "phone", "mat", 50, origin_a);
    try std.testing.expectEqual(@as(usize, 1), kt.len());
    services.observeKeyTransparencyFact("Alice", .e2ee_device, .bind, "phone", "mat", 50, origin_b);
    try std.testing.expectEqual(@as(usize, 2), kt.len());
    services.observeKeyTransparencyFact("Alice", .e2ee_device, .delete, "phone", "", 50, origin_a);
    try std.testing.expectEqual(@as(usize, 3), kt.len());
    services.observeKeyTransparencyFact("Alice", .e2ee_device, .delete, "phone", "", 50, origin_a);
    try std.testing.expectEqual(@as(usize, 3), kt.len());

    const expected_bind = key_transparency.factObservationHash(.{
        .account = "alice",
        .kind = .e2ee_device,
        .action = .bind,
        .key_id = "phone",
        .hlc = 50,
        .origin_node = 1,
        .origin_pubkey = "pk1",
    }, "mat");
    try std.testing.expectEqualSlices(u8, &expected_bind, &(try kt.eventAt(0)).key_hash);
    const expected_del = key_transparency.factObservationHash(.{
        .account = "alice",
        .kind = .e2ee_device,
        .action = .delete,
        .key_id = "phone",
        .hlc = 50,
        .origin_node = 1,
        .origin_pubkey = "pk1",
    }, "");
    try std.testing.expectEqualSlices(u8, &expected_del, &(try kt.eventAt(2)).key_hash);
}

test "KEYTRANS cold restart keeps different-origin facts distinct" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const wal_name = "services-kt-origin-restart.wal";
    {
        var store = try openTestStore(tmp, wal_name);
        defer store.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = Services.init(&store, null);
        services.attachKeyTransparencyLog(&kt);
        services.observeKeyTransparencyFact("alice", .e2ee_device, .bind, "phone", "mat", 9, .{
            .hlc = 9,
            .origin_node = 1,
            .origin_pubkey = "a",
        });
        try std.testing.expectEqual(@as(usize, 1), kt.len());
    }
    var store = try openTestStore(tmp, wal_name);
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try std.testing.expectEqual(@as(usize, 1), kt.len());
    services.observeKeyTransparencyFact("alice", .e2ee_device, .bind, "phone", "mat", 9, .{
        .hlc = 9,
        .origin_node = 2,
        .origin_pubkey = "b",
    });
    try std.testing.expectEqual(@as(usize, 2), kt.len());
    services.observeKeyTransparencyFact("alice", .e2ee_device, .bind, "phone", "mat", 9, .{
        .hlc = 9,
        .origin_node = 1,
        .origin_pubkey = "a",
    });
    try std.testing.expectEqual(@as(usize, 2), kt.len());
}

test "KEYTRANS local certfp records still hash material only" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-kt-certfp-material.wal");
    defer store.deinit();
    var binds = certfp_bind_mod.CertfpBindStore.init(std.testing.allocator);
    defer binds.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachCertfpBinds(&binds);
    services.attachKeyTransparencyLog(&kt);
    const fp = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    try services.bindCertfp("alice", fp);
    try std.testing.expectEqual(@as(usize, 1), kt.len());
    try std.testing.expectEqualSlices(u8, &key_transparency.materialHash(fp), &(try kt.eventAt(0)).key_hash);
}

test "KEYTRANS observe without origin keeps material hash for bind" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-kt-no-origin.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    services.observeKeyTransparencyEvent("alice", .identity, .bind, "primary", "pub", 3);
    try std.testing.expectEqualSlices(u8, &key_transparency.materialHash("pub"), &(try kt.eventAt(0)).key_hash);
}

test "webauthn bind/lookup/list/delete round-trip" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-webauthn.wal");
    defer store.deinit();
    var services = Services.init(&store, null);

    const cose = [_]u8{ 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01 }; // arbitrary COSE-ish bytes
    try services.webauthnBind("alice", "credAAA", &cose, 5, "phone", 1_700_000_000);

    // Lookup by id copies out account + COSE key + counter + label.
    var cred: Services.WebauthnCredential = .{};
    try services.webauthnLookup("credAAA", &cred);
    try std.testing.expectEqualStrings("alice", cred.account());
    try std.testing.expectEqual(@as(u32, 5), cred.sign_count);
    try std.testing.expectEqualSlices(u8, &cose, cred.coseKey());
    try std.testing.expectEqualStrings("phone", cred.label());

    // Duplicate id is rejected.
    try std.testing.expectError(error.AlreadyExists, services.webauthnBind("alice", "credAAA", &cose, 1, "dup", 1));

    // A second credential lists both.
    try services.webauthnBind("alice", "credBBB", &cose, 0, "laptop", 1_700_000_100);
    var entries: [8]Services.WebauthnListEntry = undefined;
    const listed = try services.webauthnList("alice", entries[0..]);
    try std.testing.expectEqual(@as(usize, 2), listed.len);

    // Update the counter (monotonic caller-enforced) and read it back.
    try services.webauthnUpdateSignCount("credAAA", 9);
    try services.webauthnLookup("credAAA", &cred);
    try std.testing.expectEqual(@as(u32, 9), cred.sign_count);

    // Delete by label; the other credential survives.
    try services.webauthnDelete("alice", "laptop");
    try std.testing.expectError(error.NotFound, services.webauthnLookup("credBBB", &cred));
    const after = try services.webauthnList("alice", entries[0..]);
    try std.testing.expectEqual(@as(usize, 1), after.len);
    try std.testing.expectEqualStrings("credAAA", after[0].credId());

    // Delete by id.
    try services.webauthnDelete("alice", "credAAA");
    try std.testing.expectError(error.NotFound, services.webauthnLookup("credAAA", &cred));
    const empty = try services.webauthnList("alice", entries[0..]);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
}

test "webauthn rename relabels, preserves fields, and enforces ownership" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-webauthn-rename.wal");
    defer store.deinit();
    var services = Services.init(&store, null);

    const cose = [_]u8{ 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01 };
    try services.webauthnBind("alice", "credAAA", &cose, 5, "phone", 1_700_000_000);

    // Rename preserves sign_count, created_unix, and the COSE key verbatim.
    try services.webauthnRename("alice", "credAAA", "work-laptop");
    var cred: Services.WebauthnCredential = .{};
    try services.webauthnLookup("credAAA", &cred);
    try std.testing.expectEqualStrings("work-laptop", cred.label());
    try std.testing.expectEqual(@as(u32, 5), cred.sign_count);
    try std.testing.expectEqual(@as(i64, 1_700_000_000), cred.created_unix);
    try std.testing.expectEqualSlices(u8, &cose, cred.coseKey());

    // An unbound id is NotFound; a foreign owner is Forbidden (no relabel).
    try std.testing.expectError(error.NotFound, services.webauthnRename("alice", "credZZZ", "ghost"));
    try services.webauthnBind("bob", "credBBB", &cose, 0, "bob-key", 1_700_000_100);
    try std.testing.expectError(error.Forbidden, services.webauthnRename("alice", "credBBB", "steal"));
    try services.webauthnLookup("credBBB", &cred);
    try std.testing.expectEqualStrings("bob-key", cred.label());
}

// FIX 2 premise: AUTH-FINISH logs in via `finishLogin(cred.account())`, not the
// client-echoed AUTH argument. This proves cred.account() is the CANONICAL,
// lowercased stored owner even when the credential was bound (and later named at
// AUTH time) with a different case, and that the case-insensitive binding gate
// still admits the case-variant client argument.
test "WEBAUTHN AUTH-FINISH: cred.account() is the canonical lowercased owner, not the client case-variant" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-webauthn-canonical.wal");
    defer store.deinit();
    var services = Services.init(&store, null);

    const cose = [_]u8{ 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01 };
    // Bind with a mixed-case account; the store lowercases it at bind time.
    try services.webauthnBind("MixedCase", "credCANON", &cose, 1, "phone", 1_700_000_000);

    var cred: Services.WebauthnCredential = .{};
    try services.webauthnLookup("credCANON", &cred);
    // The value finishLogin now receives is the canonical lowercase owner.
    try std.testing.expectEqualStrings("mixedcase", cred.account());

    // A different-CASE AUTH argument still passes the eqlIgnoreCase binding gate,
    // so login proceeds — but as the canonical owner, never the client string.
    const client_auth_arg = "MIXEDCASE";
    try std.testing.expect(std.ascii.eqlIgnoreCase(cred.account(), client_auth_arg));
    try std.testing.expect(!std.mem.eql(u8, cred.account(), client_auth_arg));

    // A genuinely different account fails the binding gate (credential mismatch).
    try std.testing.expect(!std.ascii.eqlIgnoreCase(cred.account(), "eve"));
}

test "webauthn credential persists across a store reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cose = [_]u8{ 0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06 };

    {
        var store = try openTestStore(tmp, "services-webauthn-persist.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try services.webauthnBind("bob", "credPERSIST", &cose, 3, "yubikey", 1_700_000_200);
    }

    // Reopen from the WAL: the credential must be recoverable.
    var store = try openTestStore(tmp, "services-webauthn-persist.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var cred: Services.WebauthnCredential = .{};
    try services.webauthnLookup("credPERSIST", &cred);
    try std.testing.expectEqualStrings("bob", cred.account());
    try std.testing.expectEqual(@as(u32, 3), cred.sign_count);
    try std.testing.expectEqualSlices(u8, &cose, cred.coseKey());
    try std.testing.expectEqualStrings("yubikey", cred.label());

    var entries: [4]Services.WebauthnListEntry = undefined;
    const listed = try services.webauthnList("bob", entries[0..]);
    try std.testing.expectEqual(@as(usize, 1), listed.len);
    try std.testing.expectEqualStrings("credPERSIST", listed[0].credId());
}

test "webauthn delete enforces account ownership" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-webauthn-own.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    const cose = [_]u8{ 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01 };

    try services.webauthnBind("alice", "credA", &cose, 0, "", 1);
    try services.webauthnBind("bob", "credB", &cose, 0, "", 1);

    // alice cannot delete bob's credential id (not in her list → NotFound).
    try std.testing.expectError(error.NotFound, services.webauthnDelete("alice", "credB"));
    // bob's credential is intact.
    var cred: Services.WebauthnCredential = .{};
    try services.webauthnLookup("credB", &cred);
    try std.testing.expectEqualStrings("bob", cred.account());
}

test "webauthn bind fail-closed on malformed id / oversized key" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-webauthn-bad.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    const cose = [_]u8{ 0xa5, 0x01 };

    try std.testing.expectError(error.InvalidValue, services.webauthnBind("alice", "bad/id", &cose, 0, "", 1)); // '/' not url-safe
    try std.testing.expectError(error.InvalidValue, services.webauthnBind("alice", "", &cose, 0, "", 1)); // empty id
    var big: [webauthn_creds.max_cose_key_bytes + 1]u8 = @splat(0);
    try std.testing.expectError(error.InvalidValue, services.webauthnBind("alice", "credX", &big, 0, "", 1)); // oversized key
    var lbl: [webauthn_creds.max_label_bytes + 1]u8 = @splat('x');
    try std.testing.expectError(error.InvalidValue, services.webauthnBind("alice", "credY", &cose, 0, &lbl, 1)); // oversized label
}

test "account lifecycle flags round-trip and persist" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-account-lifecycle.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var scratch: [record_max]u8 = undefined;

        _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
        var info = try services.setAccountSuspended("alice", true, &scratch);
        try std.testing.expect(info.suspended());
        try std.testing.expectError(error.AuthFailed, services.identifyAccount("alice", "correct horse battery staple"));

        info = try services.setAccountSuspended("alice", false, &scratch);
        try std.testing.expect(!info.suspended());
        _ = try services.identifyAccount("alice", "correct horse battery staple");

        info = try services.setAccountForbidden("alice", true, &scratch);
        try std.testing.expect(info.forbidden());
        info = try services.setAccountNoExpire("alice", true, &scratch);
        try std.testing.expect(info.noexpire());

        const reserved = try services.setAccountForbidden("Reserved", true, &scratch);
        try std.testing.expect(!reserved.registered);
        try std.testing.expect(reserved.forbidden());
        try std.testing.expectError(error.Forbidden, services.registerAccount("reserved", "correct horse battery staple", &scratch));
    }
    {
        var store = try openTestStore(tmp, "services-account-lifecycle.wal");
        defer store.deinit();
        var services = Services.init(&store, null);

        const info = try services.adminAccountInfo("ALICE");
        try std.testing.expect(info.registered);
        try std.testing.expect(info.forbidden());
        try std.testing.expect(info.noexpire());
        try std.testing.expect(!info.suspended());

        const reserved = try services.adminAccountInfo("reserved");
        try std.testing.expect(!reserved.registered);
        try std.testing.expect(reserved.forbidden());
    }
}

test "forbidden account is locked out of every login path" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-forbidden-login.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);

    // Bind a certfp to alice through the durable props mirror; certfpOwnerUnlocked
    // falls back to it when the in-memory cache is cold, so this exercises the
    // SASL EXTERNAL lookup without a live CertfpBindStore.
    const fp = "aa:bb:cc:dd";
    var kb: [certfp_key_max]u8 = undefined;
    const k = certfpKey(&kb, fp).?;
    try store.family(.props).put(k, "alice");
    try std.testing.expectEqualStrings("alice", services.accountForCertfp(fp).?);

    // An admin FORBID on a registered account must lock it out of EVERY login
    // path, exactly as the session-token paths (issue/validate) already do.
    const info = try services.setAccountForbidden("alice", true, &scratch);
    try std.testing.expect(info.forbidden());

    // Password / SASL PLAIN both route through identifyAccount.
    try std.testing.expectError(error.AuthFailed, services.identifyAccount("alice", "correct horse battery staple"));
    // A minted session token must also refuse to issue for a forbidden account.
    try std.testing.expectError(error.AuthFailed, services.issueSessionToken("alice", 1000));
    // Client-cert (SASL EXTERNAL).
    try std.testing.expect(services.accountForCertfp(fp) == null);

    // UNFORBID restores authentication on both credential paths.
    _ = try services.setAccountForbidden("alice", false, &scratch);
    _ = try services.identifyAccount("alice", "correct horse battery staple");
    try std.testing.expectEqualStrings("alice", services.accountForCertfp(fp).?);
}

test "accountAuthBlocked gates the SASL success chokepoint on suspend and forbid" {
    // The shared fail-closed predicate consulted at SASL success so that SCRAM /
    // OAUTHBEARER (whose proof/token verification never consults account status)
    // cannot bind a SUSPENDED or FORBIDDEN account. Mirrors the FORBID lockout
    // test above, but targets the status accessor the chokepoint reuses.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-authblocked.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);

    // A healthy registered account is not blocked.
    try std.testing.expect(!services.accountAuthBlocked("alice"));
    // An account that does not exist is not blocked (guest/unknown authcid).
    try std.testing.expect(!services.accountAuthBlocked("nobody"));

    // SUSPEND blocks; UNSUSPEND restores.
    _ = try services.setAccountSuspended("alice", true, &scratch);
    try std.testing.expect(services.accountAuthBlocked("alice"));
    _ = try services.setAccountSuspended("alice", false, &scratch);
    try std.testing.expect(!services.accountAuthBlocked("alice"));

    // FORBID blocks; UNFORBID restores.
    _ = try services.setAccountForbidden("alice", true, &scratch);
    try std.testing.expect(services.accountAuthBlocked("alice"));
    _ = try services.setAccountForbidden("alice", false, &scratch);
    try std.testing.expect(!services.accountAuthBlocked("alice"));

    // A FORBID reservation on a never-registered name still blocks (the loser of
    // a nick forbid must not slip through a credential path either).
    _ = try services.setAccountForbidden("ghostname", true, &scratch);
    try std.testing.expect(services.accountAuthBlocked("ghostname"));
}

test "GAP-P0b accountIsRegistered requires a real account record" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-oauth-known.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    try std.testing.expect(!services.accountIsRegistered("Alice"));
    try std.testing.expect(!services.accountIsRegistered("bad/name"));
    _ = try services.setAccountForbidden("reserved", true, &scratch);
    try std.testing.expect(!services.accountIsRegistered("reserved"));
    _ = try services.registerAccount("Alice", "correct horse battery staple", &scratch);
    try std.testing.expect(services.accountIsRegistered("alice"));
    try std.testing.expect(services.accountIsRegistered("ALICE"));
}

test "setAccount refuses password-holder lifecycle flag changes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-accountset-lifecycle-denied.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    try std.testing.expectError(error.Forbidden, services.setAccount("alice", "correct horse battery staple", .{ .flags = account_flag_suspended }, &scratch));
    try std.testing.expectError(error.Forbidden, services.setAccount("alice", "correct horse battery staple", .{ .flags = account_flag_noexpire }, &scratch));

    const display_pref: u32 = 1 << 8;
    const changed = try services.setAccount("alice", "correct horse battery staple", .{ .flags = display_pref }, &scratch);
    try std.testing.expectEqual(display_pref, changed.set_account.flags);

    var admin = try services.setAccountNoExpire("alice", true, &scratch);
    try std.testing.expect(admin.noexpire());
    try std.testing.expectError(error.Forbidden, services.setAccount("alice", "correct horse battery staple", .{ .flags = display_pref }, &scratch));

    const with_pref = try services.setAccount("alice", "correct horse battery staple", .{ .flags = display_pref | account_flag_noexpire }, &scratch);
    try std.testing.expectEqual(display_pref | account_flag_noexpire, with_pref.set_account.flags);
    admin = try services.adminAccountInfo("alice");
    try std.testing.expect(admin.noexpire());
}

test "ghostAccount authenticates account separately from target nick" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-ghost-nick.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    const ghosted = try services.ghostAccount("alice", "correct horse battery staple", "AwayNick");
    try std.testing.expectEqualStrings("alice", ghosted.ghosted.account.asSlice());
    try std.testing.expectEqualStrings("AwayNick", ghosted.ghosted.nick.asSlice());
    try std.testing.expectError(error.NotFound, services.ghostAccount("AwayNick", "correct horse battery staple", "AwayNick"));
}

test "scram credentials persist across store reopen via loader" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-scram.wal");
        defer store.deinit();
        var scram = ScramStore.init(std.testing.allocator);
        defer scram.deinit();
        var services = Services.init(&store, null);
        services.attachScramStore(&scram);
        var scratch: [record_max]u8 = undefined;
        _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
        try std.testing.expect(scram.lookup("alice") != null);
    }
    {
        // Reopen with a COLD in-memory SCRAM store + the durable loader.
        var store = try openTestStore(tmp, "services-scram.wal");
        defer store.deinit();
        var scram = ScramStore.init(std.testing.allocator);
        defer scram.deinit();
        var services = Services.init(&store, null);
        services.attachScramStore(&scram);
        scram.setLoader(services.scramLoader());
        try std.testing.expect(scram.lookup("alice") == null); // cold cache
        try std.testing.expect(scram.resolve("alice") != null); // backfilled from disk
        try std.testing.expect(scram.resolve("nobody") == null);
    }
}

test "channel register and access grant" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-channel.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerAccount("bob", "another correct battery staple", &scratch);
    const registered = try services.registerChannel("#Onyx", "alice", &scratch);
    try std.testing.expectEqualStrings("#onyx", registered.registered_channel.name.asSlice());
    try std.testing.expectEqualStrings("alice", registered.registered_channel.founder.asSlice());

    const granted = try services.channelAccess("#onyx", "alice", "bob", .grant, .op, &scratch);
    try std.testing.expectEqual(AccessLevel.op, granted.access.level);

    // The founder (admin+) may read back another account's access level.
    const queried = try services.channelAccess("#onyx", "alice", "bob", .query, .voice, &scratch);
    try std.testing.expectEqual(AccessLevel.op, queried.access.level);
    // But an actor lacking .admin (op-level bob) may NOT probe access state.
    try std.testing.expectError(error.Forbidden, services.channelAccess("#onyx", "bob", "bob", .query, .voice, &scratch));
}

test "channel mlock access akick and ward replay from durable services" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-live-replay.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var scratch: [record_max]u8 = undefined;

        _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
        _ = try services.registerAccount("bob", "another correct battery staple", &scratch);
        _ = try services.registerChannel("#Onyx", "alice", &scratch);
        _ = try services.setChannel("#onyx", "alice", .{ .mlock = "+nt-k" }, &scratch);
        _ = try services.channelAccess("#onyx", "alice", "bob", .grant, .op, &scratch);
        _ = try services.channelAkick("#onyx", "alice", "Bad!*@*", .add, "go away", &scratch);
        try services.persistWard(.{
            .match = "mask",
            .pattern = "Bad!*@*",
            .scope = "node",
            .action = "expel",
            .reason = "spam",
            .setter = "alice",
            .created_ms = 111,
            .expires_ms = 222,
        }, &scratch);
    }

    {
        var store = try openTestStore(tmp, "services-live-replay.wal");
        defer store.deinit();
        var services = Services.init(&store, null);

        const info = try services.channelInfo("#onyx");
        try std.testing.expectEqualStrings("+nt-k", info.channel_info.mlock.asSlice());
        try std.testing.expectEqual(AccessLevel.op, (try services.channelAccessLevelFor("#onyx", "bob")).?);

        const ReplayRecorder = struct {
            channel: [channel_max]u8 = @splat(0),
            channel_len: usize = 0,
            mlock: [mlock_max]u8 = @splat(0),
            mlock_len: usize = 0,
            akick_channel: [channel_max]u8 = @splat(0),
            akick_channel_len: usize = 0,
            akick_mask: [mask_max]u8 = @splat(0),
            akick_mask_len: usize = 0,
            akick_reason: [reason_max]u8 = @splat(0),
            akick_reason_len: usize = 0,
            ward_match: [16]u8 = @splat(0),
            ward_match_len: usize = 0,
            ward_pattern: [mask_max]u8 = @splat(0),
            ward_pattern_len: usize = 0,
            ward_reason: [reason_max]u8 = @splat(0),
            ward_reason_len: usize = 0,

            fn copyInto(dst: []u8, len: *usize, value: []const u8) ServiceError!void {
                if (value.len > dst.len) return error.BufferTooSmall;
                @memcpy(dst[0..value.len], value);
                len.* = value.len;
            }

            fn onChannel(ctx: *anyopaque, channel: []const u8, mlock: []const u8) ServiceError!void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                try copyInto(&self.channel, &self.channel_len, channel);
                try copyInto(&self.mlock, &self.mlock_len, mlock);
            }

            fn onAkick(ctx: *anyopaque, channel: []const u8, mask: []const u8, reason: []const u8, _: []const u8) ServiceError!void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                try copyInto(&self.akick_channel, &self.akick_channel_len, channel);
                try copyInto(&self.akick_mask, &self.akick_mask_len, mask);
                try copyInto(&self.akick_reason, &self.akick_reason_len, reason);
            }

            fn onWard(ctx: *anyopaque, ward: ReplayWard) ServiceError!void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                try copyInto(&self.ward_match, &self.ward_match_len, ward.match);
                try copyInto(&self.ward_pattern, &self.ward_pattern_len, ward.pattern);
                try copyInto(&self.ward_reason, &self.ward_reason_len, ward.reason);
            }
        };
        var recorder = ReplayRecorder{};
        const summary = try services.replayLiveState(.{
            .ptr = &recorder,
            .channel = ReplayRecorder.onChannel,
            .akick = ReplayRecorder.onAkick,
            .ward = ReplayRecorder.onWard,
        });
        try std.testing.expectEqual(@as(usize, 1), summary.channels);
        try std.testing.expectEqual(@as(usize, 1), summary.mlocks);
        try std.testing.expectEqual(@as(usize, 1), summary.akicks);
        try std.testing.expectEqual(@as(usize, 1), summary.wards);
        try std.testing.expectEqualStrings("#onyx", recorder.channel[0..recorder.channel_len]);
        try std.testing.expectEqualStrings("+nt-k", recorder.mlock[0..recorder.mlock_len]);
        try std.testing.expectEqualStrings("#onyx", recorder.akick_channel[0..recorder.akick_channel_len]);
        try std.testing.expectEqualStrings("Bad!*@*", recorder.akick_mask[0..recorder.akick_mask_len]);
        try std.testing.expectEqualStrings("go away", recorder.akick_reason[0..recorder.akick_reason_len]);
        try std.testing.expectEqualStrings("mask", recorder.ward_match[0..recorder.ward_match_len]);
        try std.testing.expectEqualStrings("Bad!*@*", recorder.ward_pattern[0..recorder.ward_pattern_len]);
        try std.testing.expectEqualStrings("spam", recorder.ward_reason[0..recorder.ward_reason_len]);
    }
}

test "SACCESS entries persist across a WAL reopen and replay" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-saccess-replay.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        var scratch: [record_max]u8 = undefined;

        try services.persistSaccess(.{ .entry_type = "DENY", .mask = "bad!*@*", .duration = 60, .reason = "abuse" }, &scratch);
        try services.persistSaccess(.{ .entry_type = "GRANT", .mask = "trusted!*@*" }, &scratch);
        try services.persistSaccess(.{ .entry_type = "GAG", .mask = "noisy!*@*" }, &scratch);
        // A deleted entry must not survive the reopen.
        try services.persistSaccess(.{ .entry_type = "DENY", .mask = "temp!*@*" }, &scratch);
        try services.deleteSaccess("DENY", "temp!*@*", &scratch);
        // A re-add of the same type+mask is idempotent (overwrite, not duplicate).
        try services.persistSaccess(.{ .entry_type = "GAG", .mask = "noisy!*@*", .reason = "updated" }, &scratch);
    }

    {
        // Reopen the WAL — this is the actual "restart": state comes only from disk.
        var store = try openTestStore(tmp, "services-saccess-replay.wal");
        defer store.deinit();
        var services = Services.init(&store, null);

        const Recorder = struct {
            count: usize = 0,
            deny_mask: [256]u8 = @splat(0),
            deny_mask_len: usize = 0,
            deny_duration: u64 = 0,
            deny_reason: [512]u8 = @splat(0),
            deny_reason_len: usize = 0,
            saw_grant: bool = false,
            saw_gag: bool = false,
            gag_reason: [512]u8 = @splat(0),
            gag_reason_len: usize = 0,
            saw_temp: bool = false,

            fn onChannel(_: *anyopaque, _: []const u8, _: []const u8) ServiceError!void {}

            fn onSaccess(ctx: *anyopaque, entry: ReplaySaccess) ServiceError!void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                self.count += 1;
                if (std.mem.eql(u8, entry.entry_type, "DENY") and std.mem.eql(u8, entry.mask, "bad!*@*")) {
                    @memcpy(self.deny_mask[0..entry.mask.len], entry.mask);
                    self.deny_mask_len = entry.mask.len;
                    self.deny_duration = entry.duration;
                    @memcpy(self.deny_reason[0..entry.reason.len], entry.reason);
                    self.deny_reason_len = entry.reason.len;
                }
                if (std.mem.eql(u8, entry.entry_type, "DENY") and std.mem.eql(u8, entry.mask, "temp!*@*")) self.saw_temp = true;
                if (std.mem.eql(u8, entry.entry_type, "GRANT")) self.saw_grant = true;
                if (std.mem.eql(u8, entry.entry_type, "GAG")) {
                    self.saw_gag = true;
                    @memcpy(self.gag_reason[0..entry.reason.len], entry.reason);
                    self.gag_reason_len = entry.reason.len;
                }
            }
        };
        var recorder = Recorder{};
        const summary = try services.replayLiveState(.{
            .ptr = &recorder,
            .channel = Recorder.onChannel,
            .saccess = Recorder.onSaccess,
        });

        // 3 survivors: DENY bad, GRANT trusted, GAG noisy (temp DENY was deleted,
        // and the duplicate GAG add overwrote rather than added).
        try std.testing.expectEqual(@as(usize, 3), summary.saccesses);
        try std.testing.expectEqual(@as(usize, 3), recorder.count);
        try std.testing.expectEqualStrings("bad!*@*", recorder.deny_mask[0..recorder.deny_mask_len]);
        try std.testing.expectEqual(@as(u64, 60), recorder.deny_duration);
        try std.testing.expectEqualStrings("abuse", recorder.deny_reason[0..recorder.deny_reason_len]);
        try std.testing.expect(recorder.saw_grant);
        try std.testing.expect(recorder.saw_gag);
        try std.testing.expectEqualStrings("updated", recorder.gag_reason[0..recorder.gag_reason_len]);
        try std.testing.expect(!recorder.saw_temp);
    }
}

test "SACCESS codec round-trips and rejects malformed records" {
    var key_buf: [saccess_key_max]u8 = undefined;
    const key = try saccessKey("DENY", "bad!*@*", &key_buf);
    try std.testing.expectEqualStrings("saccess:DENY:bad!*@*", key);

    var val_buf: [saccess_value_max]u8 = undefined;
    const encoded = try encodeSaccess(.{ .entry_type = "GAG", .mask = "x!*@*", .duration = 7, .expires_at = 1_700_000_420, .reason = "hush" }, &val_buf);
    const decoded = try decodeSaccess(encoded);
    try std.testing.expectEqualStrings("GAG", decoded.entry_type);
    try std.testing.expectEqualStrings("x!*@*", decoded.mask);
    try std.testing.expectEqual(@as(u64, 7), decoded.duration);
    try std.testing.expectEqual(@as(u64, 1_700_000_420), decoded.expires_at);
    try std.testing.expectEqualStrings("hush", decoded.reason);

    // Legacy S1 records decode with expires_at = 0.
    const legacy = try decodeSaccess("S1|DENY|old!*@*|5|legacy");
    try std.testing.expectEqualStrings("DENY", legacy.entry_type);
    try std.testing.expectEqual(@as(u64, 5), legacy.duration);
    try std.testing.expectEqual(@as(u64, 0), legacy.expires_at);
    try std.testing.expectEqualStrings("legacy", legacy.reason);

    // A pipe in a field would corrupt the delimiter; encode rejects it.
    try std.testing.expectError(error.InvalidValue, encodeSaccess(.{ .entry_type = "DENY", .mask = "a|b", .duration = 0, .reason = "" }, &val_buf));
    // Wrong version / truncated record is rejected on decode.
    try std.testing.expectError(error.InvalidRecord, decodeSaccess("S9|DENY|m|0|"));
    try std.testing.expectError(error.InvalidRecord, decodeSaccess("S1|DENY"));
}

test "non-admin channel mutations are forbidden" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-channel-forbidden.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerAccount("bob", "another correct battery staple", &scratch);
    _ = try services.registerAccount("carol", "carol correct battery staple", &scratch);
    _ = try services.registerChannel("#onyx", "alice", &scratch);

    try std.testing.expectError(error.Forbidden, services.channelAccess("#onyx", "bob", "carol", .grant, .op, &scratch));
    try std.testing.expectError(error.Forbidden, services.channelAccess("#onyx", "bob", "carol", .revoke, .op, &scratch));
    try std.testing.expectError(error.Forbidden, services.channelAkick("#onyx", "bob", "*!*@bad.test", .add, "bad", &scratch));
    try std.testing.expectError(error.Forbidden, services.channelAkick("#onyx", "bob", "*!*@bad.test", .remove, "", &scratch));
}

test "channel access and akick query require admin" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-query-gate.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerAccount("bob", "another correct battery staple", &scratch);
    _ = try services.registerAccount("mallory", "a third correct battery staple", &scratch);
    _ = try services.registerChannel("#Onyx", "alice", &scratch);
    _ = try services.channelAccess("#onyx", "alice", "bob", .grant, .op, &scratch);
    _ = try services.channelAkick("#onyx", "alice", "Bad!*@*", .add, "go away", &scratch);

    // mallory has NO access to #onyx: both query paths must be Forbidden and
    // must not leak the access level or the akick mask/reason.
    try std.testing.expectError(error.Forbidden, services.channelAccess("#onyx", "mallory", "bob", .query, .voice, &scratch));
    try std.testing.expectError(error.Forbidden, services.channelAkick("#onyx", "mallory", "Bad!*@*", .query, "", &scratch));

    // bob holds op (below .admin): still Forbidden on either query.
    try std.testing.expectError(error.Forbidden, services.channelAccess("#onyx", "bob", "bob", .query, .voice, &scratch));
    try std.testing.expectError(error.Forbidden, services.channelAkick("#onyx", "bob", "Bad!*@*", .query, "", &scratch));

    // A non-admin querying an UNREGISTERED target must get Forbidden, NOT
    // NotFound: the .admin gate is hoisted above the target-account existence
    // probe so the reply cannot distinguish a registered from an unregistered
    // account (a registration-enumeration oracle). Pre-hoist this returned
    // error.NotFound.
    try std.testing.expectError(error.Forbidden, services.channelAccess("#onyx", "mallory", "no_such_account", .query, .voice, &scratch));

    // The founder (admin+) may still read both back.
    const acc = try services.channelAccess("#onyx", "alice", "bob", .query, .voice, &scratch);
    try std.testing.expectEqual(AccessLevel.op, acc.access.level);
    const ak = try services.channelAkick("#onyx", "alice", "Bad!*@*", .query, "", &scratch);
    try std.testing.expectEqualStrings("go away", ak.akick.reason.asSlice());
}

test "setAccount on a missing account runs the dummy hash reject path" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-setaccount-missing.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    // A missing account must take the same rejection path (dummy PBKDF2) as a
    // present account with the wrong password so ACCOUNTSET is not a timing
    // oracle. Structurally we assert both reach the credential-failure surface
    // rather than a fast NotFound short-circuit: a MISSING account with a
    // policy-passing password returns NotFound (after the dummy hash), and a
    // PRESENT account with a wrong password returns AuthFailed.
    try std.testing.expectError(error.NotFound, services.setAccount(
        "ghost",
        "correct horse battery staple",
        .{ .email = "ghost@example.test" },
        &scratch,
    ));

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    try std.testing.expectError(error.AuthFailed, services.setAccount(
        "alice",
        "wrong horse battery staple",
        .{ .email = "alice@example.test" },
        &scratch,
    ));

    // A password that fails the length/char policy short-circuits identically
    // on both the missing and present paths (validatePassword precedes any
    // hashing in both rejectMissingAccount and verifyPassword).
    try std.testing.expectError(error.InvalidPassword, services.setAccount(
        "ghost",
        "x",
        .{ .email = "ghost@example.test" },
        &scratch,
    ));
}

test "missing access and akick removals return not found" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-channel-missing-remove.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerAccount("bob", "another correct battery staple", &scratch);
    _ = try services.registerChannel("#onyx", "alice", &scratch);

    try std.testing.expectError(error.NotFound, services.channelAccess("#onyx", "alice", "bob", .revoke, .op, &scratch));
    try std.testing.expectError(error.NotFound, services.channelAkick("#onyx", "alice", "*!*@missing.test", .remove, "", &scratch));
}

test "drop account and channel" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-drop.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerChannel("#onyx", "alice", &scratch);
    _ = try services.dropChannel("#onyx", "alice");
    try std.testing.expectError(error.NotFound, services.channelInfo("#onyx"));

    _ = try services.dropAccount("alice", "correct horse battery staple");
    try std.testing.expectError(error.NotFound, services.accountInfo("alice"));
}

test "state hook fires on channel register and drop" {
    const Recorder = struct {
        created: [64]u8 = undefined,
        created_len: usize = 0,
        dropped: [64]u8 = undefined,
        dropped_len: usize = 0,

        fn onCreate(ctx: *anyopaque, channel: []const u8) ServiceError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            @memcpy(self.created[0..channel.len], channel);
            self.created_len = channel.len;
        }
        fn onDrop(ctx: *anyopaque, channel: []const u8) ServiceError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            @memcpy(self.dropped[0..channel.len], channel);
            self.dropped_len = channel.len;
        }
    };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-hook.wal");
    defer store.deinit();

    var rec = Recorder{};
    var services = Services.init(&store, .{
        .ptr = &rec,
        .create_channel = Recorder.onCreate,
        .drop_channel = Recorder.onDrop,
    });
    var scratch: [record_max]u8 = undefined;

    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerChannel("#Onyx", "alice", &scratch);
    // The canonical (lowercased) channel name is bridged to the live world.
    try std.testing.expectEqualStrings("#onyx", rec.created[0..rec.created_len]);
    try std.testing.expectEqual(@as(usize, 0), rec.dropped_len);

    _ = try services.dropChannel("#onyx", "alice");
    try std.testing.expectEqualStrings("#onyx", rec.dropped[0..rec.dropped_len]);
}

test "Config default preserves historical account policy" {
    const cfg = Config{};
    try std.testing.expectEqual(default_pbkdf2_rounds, cfg.pbkdf2_rounds);
    try std.testing.expectEqual(@as(u32, 100_000), cfg.pbkdf2_rounds);
    try std.testing.expectEqual(default_password_min_len, cfg.password_min_len);
    try std.testing.expectEqual(default_password_max_len, cfg.password_max_len);
}

test "Config.applyToml overlays account password policy" {
    var doc = try toml.parse(
        std.testing.allocator,
        "[accounts]\npbkdf2_rounds = 250000\npassword_min_len = 12\npassword_max_len = 1024\n",
    );
    defer doc.deinit(std.testing.allocator);

    var cfg = Config{};
    cfg.applyToml(&doc);
    try std.testing.expectEqual(@as(u32, 250_000), cfg.pbkdf2_rounds);
    try std.testing.expectEqual(@as(usize, 12), cfg.password_min_len);
    try std.testing.expectEqual(@as(usize, 1024), cfg.password_max_len);
}

test "Config.applyToml leaves defaults when keys absent" {
    var doc = try toml.parse(std.testing.allocator, "[server]\nname = \"x\"\n");
    defer doc.deinit(std.testing.allocator);

    var cfg = Config{};
    cfg.applyToml(&doc);
    try std.testing.expectEqual(default_pbkdf2_rounds, cfg.pbkdf2_rounds);
    try std.testing.expectEqual(default_password_min_len, cfg.password_min_len);
    try std.testing.expectEqual(default_password_max_len, cfg.password_max_len);
}

test "Config.applyToml ignores out-of-range rounds" {
    var doc = try toml.parse(std.testing.allocator, "[accounts]\npbkdf2_rounds = 0\n");
    defer doc.deinit(std.testing.allocator);

    var cfg = Config{};
    cfg.applyToml(&doc);
    try std.testing.expectEqual(default_pbkdf2_rounds, cfg.pbkdf2_rounds);
}

test "registerAccount mirrors SCRAM credentials when a store is attached" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-scram-mirror.wal");
    defer store.deinit();

    var scram = ScramStore.init(std.testing.allocator);
    defer scram.deinit();

    var services = Services.init(&store, null);
    services.attachScramStore(&scram);
    var scratch: [record_max]u8 = undefined;

    // Registration provisions both the PLAIN record and the SCRAM mirror.
    _ = try services.registerAccount("Alice", "correct horse battery staple", &scratch);
    const record = scram.lookup("alice");
    try std.testing.expect(record != null);
    try std.testing.expect(record.?.salt.len != 0);
    // The PLAIN path still verifies against the persistent account record.
    _ = try services.identifyAccount("alice", "correct horse battery staple");
}

test "registerAccount without a SCRAM store leaves SCRAM unprovisioned" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-scram-absent.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var scratch: [record_max]u8 = undefined;

    // No store attached: registration succeeds with historical behaviour intact.
    const registered = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    try std.testing.expectEqualStrings("alice", registered.registered_account.name.asSlice());
    try std.testing.expect(services.scram == null);
}

test "initWithConfig threads custom account policy into hashing and password validation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-cfg-rounds.wal");
    defer store.deinit();
    var services = Services.initWithConfig(&store, null, .{
        .pbkdf2_rounds = 4096,
        .password_min_len = 12,
        .password_max_len = 32,
    });
    var scratch: [record_max]u8 = undefined;

    try std.testing.expectError(error.InvalidPassword, services.registerAccount("too_short", "short", &scratch));
    try std.testing.expectError(error.InvalidPassword, services.registerAccount("too_long", "this password is longer than twenty four bytes", &scratch));
    _ = try services.registerAccount("Bob", "correct horse battery staple", &scratch);
    const identified = try services.identifyAccount("bob", "correct horse battery staple");
    try std.testing.expectEqualStrings("bob", identified.identified.name.asSlice());
}

const ServicesMtCtx = struct {
    services: *Services,
    writer_id: usize,
    iters: usize,
    failures: *std.atomic.Value(u32),

    fn accountName(out: *[account_max]u8, writer_id: usize, i: usize) []const u8 {
        return std.fmt.bufPrint(out, "svc{d}_{d}", .{ writer_id, i }) catch unreachable;
    }

    fn writer(ctx: *ServicesMtCtx) void {
        var scratch: [record_max]u8 = undefined;
        var name_buf: [account_max]u8 = undefined;
        var i: usize = 0;
        while (i < ctx.iters) : (i += 1) {
            const name = accountName(&name_buf, ctx.writer_id, i);
            _ = ctx.services.registerAccount(name, "correct horse battery staple", &scratch) catch {
                _ = ctx.failures.fetchAdd(1, .monotonic);
                return;
            };
            _ = ctx.services.setAccount(name, "correct horse battery staple", .{ .email = "thread@example.test" }, &scratch) catch {
                _ = ctx.failures.fetchAdd(1, .monotonic);
                return;
            };
        }
    }

    fn reader(ctx: *ServicesMtCtx) void {
        var i: usize = 0;
        while (i < ctx.iters * 4) : (i += 1) {
            _ = ctx.services.identifyAccount("seed", "correct horse battery staple") catch {
                _ = ctx.failures.fetchAdd(1, .monotonic);
                return;
            };
            const info = ctx.services.accountInfo("seed") catch {
                _ = ctx.failures.fetchAdd(1, .monotonic);
                return;
            };
            if (!std.mem.eql(u8, info.account_info.name.asSlice(), "seed")) {
                _ = ctx.failures.fetchAdd(1, .monotonic);
                return;
            }
            _ = ctx.services.ghostAccount("seed", "correct horse battery staple", "SeedNick") catch {
                _ = ctx.failures.fetchAdd(1, .monotonic);
                return;
            };
        }
    }
};

test "Services concurrent account writers and readers preserve account records" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-concurrent.wal");
    defer store.deinit();
    var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 16 });
    var scratch: [record_max]u8 = undefined;
    _ = try services.registerAccount("seed", "correct horse battery staple", &scratch);

    const writers = 4;
    const readers = 4;
    const iters = 16;
    var failures = std.atomic.Value(u32).init(0);
    var ctxs: [writers]ServicesMtCtx = undefined;
    for (0..writers) |i| {
        ctxs[i] = .{ .services = &services, .writer_id = i, .iters = iters, .failures = &failures };
    }

    var threads: [writers + readers]std.Thread = undefined;
    var spawned: usize = 0;
    errdefer for (threads[0..spawned]) |t| t.join();
    for (0..writers) |i| {
        threads[spawned] = std.Thread.spawn(.{}, ServicesMtCtx.writer, .{&ctxs[i]}) catch return error.SkipZigTest;
        spawned += 1;
    }
    for (0..readers) |i| {
        threads[spawned] = std.Thread.spawn(.{}, ServicesMtCtx.reader, .{&ctxs[i % writers]}) catch return error.SkipZigTest;
        spawned += 1;
    }
    for (threads[0..spawned]) |t| t.join();

    try std.testing.expectEqual(@as(u32, 0), failures.load(.monotonic));
    var name_buf: [account_max]u8 = undefined;
    for (0..writers) |w| {
        for (0..iters) |i| {
            const name = ServicesMtCtx.accountName(&name_buf, w, i);
            const info = try services.accountInfo(name);
            try std.testing.expectEqualStrings("thread@example.test", info.account_info.email.asSlice());
        }
    }
}

const Ocg2ProvMtCtx = struct {
    services: *Services,
    successor_wire: []const u8,
    failures: *std.atomic.Value(u32),
    result: oper_session_provenance.DurableOperLookup = .absent,

    fn writer(ctx: *Ocg2ProvMtCtx) void {
        switch (ctx.services.commitDurableOperRecord(ctx.successor_wire, 2_001)) {
            .committed => {},
            else => _ = ctx.failures.fetchAdd(1, .monotonic),
        }
    }

    fn reader(ctx: *Ocg2ProvMtCtx) void {
        for (0..32) |_| {
            const lookup = ctx.services.inspectDurableOperAuthority("alice", 2_001);
            switch (lookup) {
                .active => |grant| {
                    if (!std.mem.eql(u8, grant.account(), "alice") or
                        !(std.mem.eql(u8, grant.title(), "Initial") or std.mem.eql(u8, grant.title(), "Successor")))
                        _ = ctx.failures.fetchAdd(1, .monotonic);
                },
                else => _ = ctx.failures.fetchAdd(1, .monotonic),
            }
            // Keep the last copied result in caller-owned inline storage.  The
            // writer may replace the durable record concurrently; no borrowed
            // state slice is allowed to escape inspectDurableOperAuthority.
            ctx.result = lookup;
        }
    }
};

fn markDurableOperUnavailableAfterCopy(ctx: *anyopaque) void {
    const services: *Services = @ptrCast(@alignCast(ctx));
    services.markDurableOperUnavailableForTest();
}

fn signOcg2RaceWire(
    kp: std.crypto.sign.Ed25519.KeyPair,
    authority: durable_oper_authority.Config,
    account: []const u8,
    revision: u64,
    kind: oper_cred_share.Ocg2Kind,
    title: []const u8,
    issued_ms: u64,
    expiry_ms: u64,
    out: []u8,
) ![]const u8 {
    return out[0..try oper_cred_share.signOcg2(kp, .{
        .kind = kind,
        .account = account,
        .revision = revision,
        .privilege_bits = if (kind == .grant) 1 << 3 else 0,
        .class = if (kind == .grant) "moderator" else "",
        .title = if (kind == .grant) title else "",
        .authority_node_id = authority.authority_node_id,
        .authority_pubkey = authority.authority_pubkey,
        .issued_ms = issued_ms,
        .expiry_ms = if (kind == .grant) expiry_ms else 0,
    }, issued_ms, out)];
}

const Ocg2AfterCopyAction = enum {
    successor,
    tombstone,
    equivocation,
    unrelated_account,
    two_successors,
};

const Ocg2AfterCopyRaceCtx = struct {
    services: *Services,
    action: Ocg2AfterCopyAction,
    wires: [2][]const u8,
    calls: usize = 0,

    fn hook(ctx: *anyopaque) void {
        const self: *Ocg2AfterCopyRaceCtx = @ptrCast(@alignCast(ctx));
        defer self.calls += 1;
        switch (self.action) {
            .two_successors => if (self.calls < 2) {
                _ = self.services.commitDurableOperRecord(self.wires[self.calls], 1_000);
            },
            else => if (self.calls == 0) {
                _ = self.services.commitDurableOperRecord(self.wires[0], 1_000);
            },
        }
    }

    fn asHook(self: *Ocg2AfterCopyRaceCtx) AfterCopyHook {
        return .{ .callback = hook, .context = self };
    }
};

test "OCG2PROV Services copied lookup races a later merge without borrowed slices" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xB2)));
    const public_key = kp.public_key.toBytes();
    const authority_config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2prov-race.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, authority_config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_wire: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "alice",
        .revision = 1,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = "Initial",
        .authority_node_id = authority_config.authority_node_id,
        .authority_pubkey = authority_config.authority_pubkey,
        .issued_ms = 1_000,
        .expiry_ms = 6_000,
    }, 1_000, &initial_wire);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial_wire[0..initial_len], 1_000));

    var successor_wire: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "alice",
        .revision = 2,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = "Successor",
        .authority_node_id = authority_config.authority_node_id,
        .authority_pubkey = authority_config.authority_pubkey,
        .issued_ms = 2_001,
        .expiry_ms = 7_000,
    }, 2_001, &successor_wire);
    var failures = std.atomic.Value(u32).init(0);
    var ctx = Ocg2ProvMtCtx{
        .services = &services,
        .successor_wire = successor_wire[0..successor_len],
        .failures = &failures,
    };
    var reader = try std.Thread.spawn(.{}, Ocg2ProvMtCtx.reader, .{&ctx});
    var writer = try std.Thread.spawn(.{}, Ocg2ProvMtCtx.writer, .{&ctx});
    reader.join();
    writer.join();

    try std.testing.expectEqual(@as(u32, 0), failures.load(.monotonic));
    switch (ctx.result) {
        .active => |grant| {
            try std.testing.expectEqualStrings("alice", grant.account());
            try std.testing.expect(std.mem.eql(u8, grant.title(), "Initial") or std.mem.eql(u8, grant.title(), "Successor"));
        },
        else => return error.TestUnexpectedResult,
    }
    // The detached copy remains readable after the writer has committed its
    // successor, proving that no state-owned slice escaped the locked read.
    const final = services.inspectDurableOperAuthority("alice", 2_001);
    switch (final) {
        .active => |grant| try std.testing.expectEqualStrings("Successor", grant.title()),
        else => return error.TestUnexpectedResult,
    }
    switch (ctx.result) {
        .active => |grant| try std.testing.expect(std.mem.eql(u8, grant.title(), "Initial") or std.mem.eql(u8, grant.title(), "Successor")),
        else => return error.TestUnexpectedResult,
    }
}

test "OCG2PROV Services detached lookup observes unavailable transition after copy" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xB3)));
    const public_key = kp.public_key.toBytes();
    const authority_config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2prov-unavailable-race.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, authority_config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var wire: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const wire_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "alice",
        .revision = 1,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = "Initial",
        .authority_node_id = authority_config.authority_node_id,
        .authority_pubkey = authority_config.authority_pubkey,
        .issued_ms = 1_000,
        .expiry_ms = 6_000,
    }, 1_000, &wire);
    try std.testing.expectEqual(
        Services.DurableOperMergeOutcome.committed,
        services.commitDurableOperRecord(wire[0..wire_len], 1_000),
    );

    const result = services.inspectDurableOperAuthorityInner(
        "alice",
        1_000,
        .{ .callback = markDurableOperUnavailableAfterCopy, .context = &services },
    );
    try std.testing.expectEqual(oper_session_provenance.DurableOperLookup.unavailable, result);
    try std.testing.expect(!state.servingAvailable());
    try std.testing.expectEqual(@as(u64, 1), services.durable_oper_availability_epoch);
}

test "OCG2PROV post-copy same-account successor never returns predecessor" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xC1)));
    const public_key = kp.public_key.toBytes();
    const authority = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2-race-successor.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, authority);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(kp, authority, "alice", 1, .grant, "Initial", 1_000, 6_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    var successor_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor = try signOcg2RaceWire(kp, authority, "alice", 2, .grant, "Successor", 1_000, 7_000, &successor_buf);
    var race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .successor, .wires = .{ successor, "" } };

    const lookup = services.inspectDurableOperAuthorityInner("alice", 1_000, race.asHook());
    switch (lookup) {
        .active => |grant| {
            try std.testing.expectEqualStrings("Successor", grant.title());
            try std.testing.expectEqual(@as(u64, 2), grant.revision);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 2), race.calls);
    try std.testing.expectEqual(@as(u64, 2), state.latest("alice").?.revision);
}

test "OCG2PROV post-copy same-account tombstone never returns predecessor" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xC2)));
    const public_key = kp.public_key.toBytes();
    const authority = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2-race-tombstone.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, authority);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(kp, authority, "alice", 1, .grant, "Initial", 1_000, 6_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    var tombstone_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const tombstone = try signOcg2RaceWire(kp, authority, "alice", 2, .tombstone, "", 1_000, 0, &tombstone_buf);
    var race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .tombstone, .wires = .{ tombstone, "" } };

    const lookup = services.inspectDurableOperAuthorityInner("alice", 1_000, race.asHook());
    try std.testing.expectEqual(oper_session_provenance.DurableOperLookup.tombstone, lookup);
    try std.testing.expectEqual(@as(usize, 1), race.calls);
    try std.testing.expectEqual(oper_cred_share.Ocg2Kind.tombstone, state.latest("alice").?.kind);
}

test "OCG2PROV post-copy same-revision equivocation never returns predecessor" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xC3)));
    const public_key = kp.public_key.toBytes();
    const authority = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2-race-equivocation.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, authority);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(kp, authority, "alice", 1, .grant, "Initial", 1_000, 6_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    var conflict_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const conflict = try signOcg2RaceWire(kp, authority, "alice", 1, .grant, "Conflict", 1_000, 6_000, &conflict_buf);
    var race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .equivocation, .wires = .{ conflict, "" } };

    const lookup = services.inspectDurableOperAuthorityInner("alice", 1_000, race.asHook());
    try std.testing.expectEqual(oper_session_provenance.DurableOperLookup.equivocation, lookup);
    try std.testing.expectEqual(@as(usize, 1), race.calls);
    try std.testing.expect(state.latest("alice").?.equivocation);
}

test "OCG2PROV post-copy unrelated-account merge may preserve predecessor" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xC4)));
    const public_key = kp.public_key.toBytes();
    const authority = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2-race-unrelated.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, authority);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(kp, authority, "alice", 1, .grant, "Initial", 1_000, 6_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    var bob_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const bob = try signOcg2RaceWire(kp, authority, "bob", 1, .grant, "Bob", 1_000, 6_000, &bob_buf);
    var race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .unrelated_account, .wires = .{ bob, "" } };

    const lookup = services.inspectDurableOperAuthorityInner("alice", 1_000, race.asHook());
    switch (lookup) {
        .active => |grant| {
            try std.testing.expectEqualStrings("Initial", grant.title());
            try std.testing.expectEqual(@as(u64, 1), grant.revision);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 1), race.calls);
    try std.testing.expectEqual(@as(u64, 1), state.latest("bob").?.revision);
}

test "OCG2PROV post-copy second same-account instability fails unavailable" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xC5)));
    const public_key = kp.public_key.toBytes();
    const authority = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2-race-unstable.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, authority);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(kp, authority, "alice", 1, .grant, "Initial", 1_000, 6_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    var successor_one_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor_one = try signOcg2RaceWire(kp, authority, "alice", 2, .grant, "Successor One", 1_000, 6_000, &successor_one_buf);
    var successor_two_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor_two = try signOcg2RaceWire(kp, authority, "alice", 3, .grant, "Successor Two", 1_000, 6_000, &successor_two_buf);
    var race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .two_successors, .wires = .{ successor_one, successor_two } };

    const lookup = services.inspectDurableOperAuthorityInner("alice", 1_000, race.asHook());
    try std.testing.expectEqual(oper_session_provenance.DurableOperLookup.unavailable, lookup);
    try std.testing.expectEqual(@as(usize, 2), race.calls);
    try std.testing.expectEqual(@as(u64, 3), state.latest("alice").?.revision);
}

test "OCG2AUTH Services durable commit revision restart and ambiguous poison" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xA1)));
    const public_key = kp.public_key.toBytes();
    const authority_config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var wire_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const wire_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "alice",
        .revision = 1,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = "Moderator",
        .authority_node_id = authority_config.authority_node_id,
        .authority_pubkey = authority_config.authority_pubkey,
        .issued_ms = 1000,
        .expiry_ms = 5000,
    }, 1000, &wire_buf);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var store = try openTestStore(tmp, "services-ocg2auth.wal");
        defer store.deinit();
        var state = try durable_oper_authority.State.init(std.testing.allocator, authority_config);
        defer state.deinit();
        var services = Services.init(&store, null);
        services.attachDurableOperAuthorityForTest(&state);
        try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(wire_buf[0..wire_len], 1000));
        const revision = services.allocateDurableOperRevision("alice");
        switch (revision) {
            .committed => |value| try std.testing.expectEqual(@as(u64, 2), value),
            else => return error.TestUnexpectedResult,
        }
    }
    {
        var reopened = try openTestStore(tmp, "services-ocg2auth.wal");
        defer reopened.deinit();
        const image = reopened.get(.props, durable_oper_authority.snapshot_key) orelse return error.TestUnexpectedResult;
        var restored = try durable_oper_authority.decode(std.testing.allocator, authority_config, image);
        defer restored.deinit();
        var next = try restored.prepareRevision("alice");
        defer next.update.abort();
        try std.testing.expectEqual(@as(u64, 3), next.revision);
    }

    var poison_store = try openTestStore(tmp, "services-ocg2auth-poison.wal");
    defer poison_store.deinit();
    var poison_state = try durable_oper_authority.State.init(std.testing.allocator, authority_config);
    defer poison_state.deinit();
    var poisoned_services = Services.init(&poison_store, null);
    poisoned_services.attachDurableOperAuthorityForTest(&poison_state);
    poison_store.setPreparedIoFault(.{ .sync = true });
    const ambiguous = poisoned_services.commitDurableOperRecord(wire_buf[0..wire_len], 1000);
    switch (ambiguous) {
        .restart_required => |reason| try std.testing.expectEqual(Services.DurableOperRestart.ambiguous_store, reason),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!poison_state.servingAvailable());
    try std.testing.expect(poison_state.effective("alice", 1000) == null);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.unavailable, poisoned_services.commitDurableOperRecord(wire_buf[0..wire_len], 1000));

    var constrained_store = try store_mod.OroStore.openWithConfig(std.testing.allocator, std.testing.io, tmp.dir, "services-ocg2auth-capacity.wal", .{
        .max_record_bytes = 64,
    });
    defer constrained_store.deinit();
    var constrained_state = try durable_oper_authority.State.init(std.testing.allocator, authority_config);
    defer constrained_state.deinit();
    var constrained_services = Services.init(&constrained_store, null);
    constrained_services.attachDurableOperAuthorityForTest(&constrained_state);
    const rejected = constrained_services.commitDurableOperRecord(wire_buf[0..wire_len], 1000);
    switch (rejected) {
        .preadmission => |reason| try std.testing.expectEqual(Services.DurableOperPreadmission.capacity, reason),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), constrained_state.count());
    try std.testing.expect(constrained_state.servingAvailable());
    try std.testing.expect(constrained_store.get(.props, durable_oper_authority.snapshot_key) == null);
}

test "OCG2AUTH Services activation requires exact durable image and rejects unavailable duplicate receiver" {
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xA5)));
    const public_key = kp.public_key.toBytes();
    const authority_config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2-activation.wal");
    defer store.deinit();
    var state = try durable_oper_authority_boot.initialize(std.testing.allocator, &store, authority_config);
    defer state.deinit();

    var services = Services.init(&store, null);
    try services.activateDurableOperAuthority(&state);
    try std.testing.expectError(error.AlreadyActive, services.activateDurableOperAuthority(&state));
    switch (services.reserveDurableOperSecurityTime(1_000, 5_000)) {
        .committed => {},
        else => return error.TestUnexpectedResult,
    }

    var unavailable = try durable_oper_authority_boot.load(std.testing.allocator, &store, authority_config);
    defer unavailable.deinit();
    unavailable.markUnavailable();
    var unavailable_services = Services.init(&store, null);
    try std.testing.expectError(
        error.AuthorityUnavailable,
        unavailable_services.activateDurableOperAuthority(&unavailable),
    );

    var other_store = try openTestStore(tmp, "services-ocg2-receiver-empty.wal");
    defer other_store.deinit();
    var receiver_services = Services.init(&other_store, null);
    try std.testing.expectError(
        error.MissingDurableMarker,
        receiver_services.activateDurableOperAuthority(&state),
    );
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.disabled, receiver_services.commitDurableOperRecord("", 0));
}

test "OCG2PROV Services copied lookup classifies lifecycle and survives later merge" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xB1)));
    const public_key = kp.public_key.toBytes();
    const authority_config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2prov.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, authority_config);
    defer state.deinit();
    var services = Services.init(&store, null);

    try std.testing.expectEqual(oper_session_provenance.DurableOperLookup.disabled, services.inspectDurableOperAuthority("alice", 1000));
    services.attachDurableOperAuthorityForTest(&state);
    try std.testing.expectEqual(oper_session_provenance.DurableOperLookup.absent, services.inspectDurableOperAuthority("alice", 1000));

    var future_wire: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const future_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "alice",
        .revision = 1,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = "Future",
        .authority_node_id = authority_config.authority_node_id,
        .authority_pubkey = authority_config.authority_pubkey,
        .issued_ms = 2000,
        .expiry_ms = 5000,
    }, 1000, &future_wire);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(future_wire[0..future_len], 1000));
    try std.testing.expectEqual(oper_session_provenance.DurableOperLookup.not_yet_valid, services.inspectDurableOperAuthority("alice", 1000));
    const copied = services.inspectDurableOperAuthority("alice", 2000);
    switch (copied) {
        .active => |grant| {
            try std.testing.expectEqualStrings("alice", grant.account());
            try std.testing.expectEqualStrings("Future", grant.title());
            try std.testing.expectEqual(@as(u64, 1), grant.revision);
            try std.testing.expectEqual(@as(u64, 2000), grant.issued_ms);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(oper_session_provenance.DurableOperLookup.expired, services.inspectDurableOperAuthority("alice", 5000));

    var successor_wire: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "alice",
        .revision = 2,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = "Successor",
        .authority_node_id = authority_config.authority_node_id,
        .authority_pubkey = authority_config.authority_pubkey,
        .issued_ms = 2001,
        .expiry_ms = 6000,
    }, 2001, &successor_wire);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(successor_wire[0..successor_len], 2001));
    switch (copied) {
        .active => |grant| try std.testing.expectEqualStrings("Future", grant.title()),
        else => return error.TestUnexpectedResult,
    }

    var tombstone_wire: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const tombstone_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .tombstone,
        .account = "bob",
        .revision = 1,
        .privilege_bits = 0,
        .class = "",
        .title = "",
        .authority_node_id = authority_config.authority_node_id,
        .authority_pubkey = authority_config.authority_pubkey,
        .issued_ms = 2000,
        .expiry_ms = 0,
    }, 2000, &tombstone_wire);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(tombstone_wire[0..tombstone_len], 2000));
    try std.testing.expectEqual(oper_session_provenance.DurableOperLookup.tombstone, services.inspectDurableOperAuthority("bob", 2000));
}

test "OCG2CLOCK Services reservation cut rollback restart and boundary" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xD1)));
    const public_key = kp.public_key.toBytes();
    const config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-ocg2clock.wal");
        var state = try durable_oper_authority.State.init(std.testing.allocator, config);
        var services = Services.init(&store, null);
        defer state.deinit();
        services.attachInactiveDurableOperAuthorityForTest(&state);

        try std.testing.expectEqual(Services.DurableOperSecurityNow.unavailable, services.durableOperSecurityNow(1_000, 0));
        switch (services.reserveDurableOperSecurityTime(1_000, 5_000)) {
            .committed => |until| try std.testing.expectEqual(@as(u64, 5_000), until),
            else => return error.TestUnexpectedResult,
        }
        switch (services.durableOperSecurityNow(1_000, 0)) {
            .now => |effective| try std.testing.expectEqual(@as(u64, 1_000), effective),
            else => return error.TestUnexpectedResult,
        }
        switch (services.durableOperSecurityNow(1_000, 1)) {
            .now => |effective| try std.testing.expectEqual(@as(u64, 1_001), effective),
            else => return error.TestUnexpectedResult,
        }
        switch (services.durableOperSecurityNow(900, 2)) {
            .now => |effective| try std.testing.expectEqual(@as(u64, 1_002), effective),
            else => return error.TestUnexpectedResult,
        }
        switch (services.durableOperSecurityNow(1_000, 4_000)) {
            .now => |effective| try std.testing.expectEqual(@as(u64, 5_000), effective),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(Services.DurableOperSecurityNow.unavailable, services.durableOperSecurityNow(1_000, 4_001));
        try std.testing.expectEqual(Services.DurableOperSecurityNow.unavailable, services.durableOperSecurityNow(5_001, 0));
        switch (services.reserveDurableOperSecurityTime(1_000, 4_999)) {
            .preadmission => |reason| try std.testing.expectEqual(Services.DurableOperPreadmission.invalid_record, reason),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(u64, 5_000), state.securityReservedUntil());

        store.setPreparedIoFault(.{ .sync = true });
        switch (services.reserveDurableOperSecurityTime(1_000, 6_000)) {
            .restart_required => |reason| try std.testing.expectEqual(Services.DurableOperRestart.ambiguous_store, reason),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(!state.servingAvailable());
        try std.testing.expectEqual(@as(u64, 5_000), state.securityReservedUntil());
        store.deinit();
    }

    var reopened = try openTestStore(tmp, "services-ocg2clock.wal");
    defer reopened.deinit();
    const snapshot = reopened.get(.props, durable_oper_authority.snapshot_key) orelse return error.TestUnexpectedResult;
    var restored = try durable_oper_authority.decode(std.testing.allocator, config, snapshot);
    defer restored.deinit();
    try std.testing.expect(restored.servingAvailable());
    // The ambiguous sync may have crossed the store cut.  Recovery trusts WAL
    // replay rather than the unavailable in-memory predecessor and therefore
    // restores the candidate horizon if it was durable.
    try std.testing.expectEqual(@as(u64, 6_000), restored.securityReservedUntil());
    var restored_services = Services.init(&reopened, null);
    restored_services.attachDurableOperAuthorityForTest(&restored);
    switch (restored_services.durableOperSecurityNow(1_000, 0)) {
        .now => |effective| try std.testing.expectEqual(@as(u64, 6_000), effective),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(Services.DurableOperSecurityNow.unavailable, restored_services.durableOperSecurityNow(1_000, 1));
    // A restart begins at the last durable horizon.  Reserving the next window
    // preserves that boot anchor in memory while advancing the next restart's
    // durable floor.
    switch (restored_services.reserveDurableOperSecurityTime(1_000, 9_000)) {
        .committed => {},
        else => return error.TestUnexpectedResult,
    }
    switch (restored_services.durableOperSecurityNow(1_000, 1)) {
        .now => |effective| try std.testing.expectEqual(@as(u64, 6_001), effective),
        else => return error.TestUnexpectedResult,
    }
}

test "OCG2CLOCK reservation write short and sync ambiguity resolve only by reopen" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xD3)));
    const public_key = kp.public_key.toBytes();
    const config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    const cases = [_]struct {
        name: []const u8,
        fault: store_mod.PreparedIoFault,
        candidate_replays: bool,
    }{
        .{ .name = "ocg2clock-write-failed.wal", .fault = .{ .write = .failed }, .candidate_replays = false },
        .{ .name = "ocg2clock-write-short.wal", .fault = .{ .write = .short }, .candidate_replays = false },
        .{ .name = "ocg2clock-sync.wal", .fault = .{ .sync = true }, .candidate_replays = true },
    };

    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var store = try openTestStore(tmp, case.name);
            var state = try durable_oper_authority_boot.initialize(std.testing.allocator, &store, config);
            defer state.deinit();
            var services = Services.init(&store, null);
            try services.activateDurableOperAuthority(&state);
            store.setPreparedIoFault(case.fault);
            switch (services.reserveDurableOperSecurityTime(1_000, 5_000)) {
                .restart_required => |reason| try std.testing.expectEqual(Services.DurableOperRestart.ambiguous_store, reason),
                else => return error.TestUnexpectedResult,
            }
            try std.testing.expect(!state.servingAvailable());
            try std.testing.expectEqual(@as(u64, 0), state.securityReservedUntil());
            try std.testing.expectEqual(@as(u64, 1), services.durable_oper_availability_epoch);
            store.deinit();
        }

        var reopened = try openTestStore(tmp, case.name);
        defer reopened.deinit();
        var restored = try durable_oper_authority_boot.load(std.testing.allocator, &reopened, config);
        defer restored.deinit();
        if (case.candidate_replays) {
            try std.testing.expect(restored.servingAvailable());
            try std.testing.expect(restored.securityTimeAuthorized());
            try std.testing.expectEqual(@as(u64, 5_000), restored.securityFloor());
            try std.testing.expectEqual(@as(u64, 5_000), restored.securityReservedUntil());
        } else {
            try std.testing.expect(!restored.servingAvailable());
            try std.testing.expect(!restored.securityTimeAuthorized());
            try std.testing.expectEqual(@as(u64, 0), restored.securityFloor());
            try std.testing.expectEqual(@as(u64, 0), restored.securityReservedUntil());
        }
    }
}

test "OCG2CLOCK security time max u64 boundary and overflow fail closed" {
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xD4)));
    const public_key = kp.public_key.toBytes();
    const config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2clock-max.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachInactiveDurableOperAuthorityForTest(&state);
    const max = std.math.maxInt(u64);
    switch (services.reserveDurableOperSecurityTime(max - 2, max)) {
        .committed => {},
        else => return error.TestUnexpectedResult,
    }
    switch (services.durableOperSecurityNow(max - 2, 0)) {
        .now => |value| try std.testing.expectEqual(max - 2, value),
        else => return error.TestUnexpectedResult,
    }
    switch (services.durableOperSecurityNow(max - 3, 1)) {
        .now => |value| try std.testing.expectEqual(max - 1, value),
        else => return error.TestUnexpectedResult,
    }
    switch (services.durableOperSecurityNow(max - 3, 2)) {
        .now => |value| try std.testing.expectEqual(max, value),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(Services.DurableOperSecurityNow.unavailable, services.durableOperSecurityNow(max - 3, 3));

    var fresh = try durable_oper_authority.State.init(std.testing.allocator, config);
    defer fresh.deinit();
    var fresh_services = Services.init(&store, null);
    fresh_services.attachInactiveDurableOperAuthorityForTest(&fresh);
    switch (fresh_services.reserveDurableOperSecurityTime(max, max)) {
        .preadmission => |reason| try std.testing.expectEqual(Services.DurableOperPreadmission.exhausted, reason),
        else => return error.TestUnexpectedResult,
    }
}

test "OCG2CLOCK full reservation cut is allocation-failure atomic" {
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xD5)));
    const public_key = kp.public_key.toBytes();
    const config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    const Sweep = struct {
        fn run(allocator: std.mem.Allocator, cfg: durable_oper_authority.Config) !void {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var store = try store_mod.OroStore.openWithConfig(
                allocator,
                std.testing.io,
                tmp.dir,
                "services-ocg2clock-alloc.wal",
                .{},
            );
            defer store.deinit();
            var state = try durable_oper_authority_boot.initialize(allocator, &store, cfg);
            defer state.deinit();
            var services = Services.init(&store, null);
            try services.activateDurableOperAuthority(&state);
            switch (services.reserveDurableOperSecurityTime(1_000, 5_000)) {
                .committed => {},
                .preadmission => |reason| if (reason == .out_of_memory) return error.OutOfMemory else return error.TestUnexpectedResult,
                else => return error.TestUnexpectedResult,
            }
            try std.testing.expectEqual(@as(u64, 5_000), state.securityFloor());
            try std.testing.expectEqual(@as(u64, 5_000), state.securityReservedUntil());
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Sweep.run, .{config});
}

test "OCG2TXN Services copied active terminal identities are exact and canonical" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xD2)));
    const public_key = kp.public_key.toBytes();
    const config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2txn.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, config);
    defer state.deinit();
    var services = Services.init(&store, null);
    try std.testing.expectEqual(Services.DurableOperTransaction.disabled, services.inspectDurableOperTransaction("alice", 1_000));
    services.attachDurableOperAuthorityForTest(&state);
    try std.testing.expectEqual(Services.DurableOperTransaction.absent, services.inspectDurableOperTransaction("alice", 1_000));

    var grant_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const grant_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "alice",
        .revision = 1,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = "Exact",
        .authority_node_id = config.authority_node_id,
        .authority_pubkey = config.authority_pubkey,
        .issued_ms = 1_000,
        .expiry_ms = 5_000,
    }, 1_000, &grant_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(grant_buf[0..grant_len], 1_000));
    const grant_wire = grant_buf[0..grant_len];
    switch (services.inspectDurableOperTransaction("ALICE", 1_000)) {
        .active => |copy| {
            try std.testing.expectEqualStrings("alice", copy.account());
            try std.testing.expectEqual(@as(u64, 1), copy.revision);
            try std.testing.expectEqual(oper_cred_share.Ocg2Kind.grant, copy.kind);
            try std.testing.expectEqual(@as(u64, 1_000), copy.issued_ms);
            try std.testing.expectEqual(@as(u64, 5_000), copy.expiry_ms);
            try std.testing.expectEqual(config.authority_node_id, copy.authority_node_id);
            try std.testing.expectEqualSlices(u8, &config.authority_pubkey, &copy.authority_pubkey);
            var expected_blake3: [durable_oper_authority.digest_len]u8 = undefined;
            std.crypto.hash.Blake3.hash(grant_wire, &expected_blake3, .{});
            try std.testing.expectEqualSlices(u8, &expected_blake3, &copy.digest);
            var expected_sha256: [durable_oper_authority.digest_len]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(grant_wire, &expected_sha256, .{});
            try std.testing.expectEqualSlices(u8, &expected_sha256, &copy.wire_sha256);
            try std.testing.expectEqualSlices(u8, grant_wire, copy.signedWire());
            try std.testing.expect(std.mem.allEqual(u8, &copy.conflict_digest, 0));
        },
        else => return error.TestUnexpectedResult,
    }

    var successor_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor = try signOcg2RaceWire(kp, config, "alice", 2, .grant, "Successor", 1_000, 6_000, &successor_buf);
    var stable_race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .successor, .wires = .{ successor, "" } };
    switch (services.inspectDurableOperTransactionInner("alice", 1_000, stable_race.asHook())) {
        .active => |copy| {
            try std.testing.expectEqual(@as(u64, 2), copy.revision);
            try std.testing.expectEqualStrings("alice", copy.account());
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 2), stable_race.calls);

    var car_initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const car_initial = try signOcg2RaceWire(kp, config, "car", 1, .grant, "Initial", 1_000, 6_000, &car_initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(car_initial, 1_000));
    var car_successor_one_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const car_successor_one = try signOcg2RaceWire(kp, config, "car", 2, .grant, "One", 1_000, 6_000, &car_successor_one_buf);
    var car_successor_two_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const car_successor_two = try signOcg2RaceWire(kp, config, "car", 3, .grant, "Two", 1_000, 6_000, &car_successor_two_buf);
    var unstable_race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .two_successors, .wires = .{ car_successor_one, car_successor_two } };
    try std.testing.expectEqual(
        Services.DurableOperTransaction.unavailable,
        services.inspectDurableOperTransactionInner("car", 1_000, unstable_race.asHook()),
    );
    try std.testing.expectEqual(@as(usize, 2), unstable_race.calls);
    try std.testing.expectEqual(@as(u64, 3), state.latest("car").?.revision);

    var tombstone_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const tombstone_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .tombstone,
        .account = "alice",
        .revision = 3,
        .privilege_bits = 0,
        .class = "",
        .title = "",
        .authority_node_id = config.authority_node_id,
        .authority_pubkey = config.authority_pubkey,
        .issued_ms = 1_100,
        .expiry_ms = 0,
    }, 1_100, &tombstone_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(tombstone_buf[0..tombstone_len], 1_100));
    switch (services.inspectDurableOperTransaction("alice", 1_100)) {
        .tombstone => |copy| {
            try std.testing.expectEqualStrings("alice", copy.account());
            try std.testing.expectEqual(oper_cred_share.Ocg2Kind.tombstone, copy.kind);
            try std.testing.expectEqual(config.authority_node_id, copy.authority_node_id);
            try std.testing.expectEqualSlices(u8, &config.authority_pubkey, &copy.authority_pubkey);
            try std.testing.expectEqualSlices(u8, tombstone_buf[0..tombstone_len], copy.signedWire());
            var tombstone_blake3: [durable_oper_authority.digest_len]u8 = undefined;
            std.crypto.hash.Blake3.hash(copy.signedWire(), &tombstone_blake3, .{});
            try std.testing.expectEqualSlices(u8, &tombstone_blake3, &copy.digest);
            var tombstone_sha256: [durable_oper_authority.digest_len]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(copy.signedWire(), &tombstone_sha256, .{});
            try std.testing.expectEqualSlices(u8, &tombstone_sha256, &copy.wire_sha256);
            try std.testing.expect(std.mem.allEqual(u8, &copy.conflict_digest, 0));
        },
        else => return error.TestUnexpectedResult,
    }

    var first_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const first_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "bob",
        .revision = 1,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = "First",
        .authority_node_id = config.authority_node_id,
        .authority_pubkey = config.authority_pubkey,
        .issued_ms = 1_000,
        .expiry_ms = 5_000,
    }, 1_000, &first_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(first_buf[0..first_len], 1_000));
    var conflict_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const conflict_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "bob",
        .revision = 1,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = "Conflict",
        .authority_node_id = config.authority_node_id,
        .authority_pubkey = config.authority_pubkey,
        .issued_ms = 1_000,
        .expiry_ms = 5_000,
    }, 1_000, &conflict_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.equivocation_committed, services.commitDurableOperRecord(conflict_buf[0..conflict_len], 1_000));
    switch (services.inspectDurableOperTransaction("BOB", 1_000)) {
        .equivocation => |copy| {
            try std.testing.expectEqualStrings("bob", copy.account());
            try std.testing.expect(copy.equivocation);
            try std.testing.expectEqual(config.authority_node_id, copy.authority_node_id);
            try std.testing.expectEqualSlices(u8, &config.authority_pubkey, &copy.authority_pubkey);
            try std.testing.expect(!std.mem.allEqual(u8, &copy.conflict_digest, 0));
            try std.testing.expect(!std.mem.eql(u8, &copy.digest, &copy.conflict_digest));
            try std.testing.expect(copy.signedWire().len != 0);
            var stored_blake3: [durable_oper_authority.digest_len]u8 = undefined;
            std.crypto.hash.Blake3.hash(copy.signedWire(), &stored_blake3, .{});
            try std.testing.expectEqualSlices(u8, &stored_blake3, &copy.digest);
            var stored_sha256: [durable_oper_authority.digest_len]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(copy.signedWire(), &stored_sha256, .{});
            try std.testing.expectEqualSlices(u8, &stored_sha256, &copy.wire_sha256);
            var first_digest: [durable_oper_authority.digest_len]u8 = undefined;
            std.crypto.hash.Blake3.hash(first_buf[0..first_len], &first_digest, .{});
            var conflicting_digest: [durable_oper_authority.digest_len]u8 = undefined;
            std.crypto.hash.Blake3.hash(conflict_buf[0..conflict_len], &conflicting_digest, .{});
            const low = if (std.mem.order(u8, &first_digest, &conflicting_digest) == .lt) first_digest else conflicting_digest;
            const high = if (std.mem.order(u8, &first_digest, &conflicting_digest) == .lt) conflicting_digest else first_digest;
            try std.testing.expectEqualSlices(u8, &low, &copy.digest);
            try std.testing.expectEqualSlices(u8, &high, &copy.conflict_digest);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "OCG2ISSUER Services authority match and one-way fail-closed" {
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xE1)));
    const public_key = kp.public_key.toBytes();
    const config = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
        .authority_pubkey = public_key,
    };
    const other_kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xE2)));
    const other_key = other_kp.public_key.toBytes();
    const other = durable_oper_authority.Config{
        .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(other_key)),
        .authority_pubkey = other_key,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-ocg2issuer-match.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    try std.testing.expectEqual(Services.DurableOperAuthorityMatch.disabled, services.matchDurableOperAuthority(config));
    services.failClosedDurableOperAuthority();
    try std.testing.expectEqual(Services.DurableOperAuthorityMatch.disabled, services.matchDurableOperAuthority(config));

    var inactive = try durable_oper_authority.State.init(std.testing.allocator, config);
    defer inactive.deinit();
    services.attachInactiveDurableOperAuthorityForTest(&inactive);
    try std.testing.expectEqual(Services.DurableOperAuthorityMatch.unavailable, services.matchDurableOperAuthority(config));
    switch (services.reserveDurableOperSecurityTime(1_000, 5_000)) {
        .committed => {},
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(Services.DurableOperAuthorityMatch.ready, services.matchDurableOperAuthority(config));
    try std.testing.expectEqual(Services.DurableOperAuthorityMatch.mismatch, services.matchDurableOperAuthority(other));
    try std.testing.expectEqual(Services.DurableOperAuthorityMatch.mismatch, services.matchDurableOperAuthority(.{
        .authority_node_id = 0,
        .authority_pubkey = public_key,
    }));
    const epoch = services.durable_oper_availability_epoch;
    services.failClosedDurableOperAuthority();
    try std.testing.expect(!inactive.servingAvailable());
    try std.testing.expectEqual(epoch + 1, services.durable_oper_availability_epoch);
    try std.testing.expectEqual(Services.DurableOperAuthorityMatch.unavailable, services.matchDurableOperAuthority(config));
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.unavailable, services.commitDurableOperRecord("", 1_000));
    services.failClosedDurableOperAuthority();
    try std.testing.expectEqual(epoch + 2, services.durable_oper_availability_epoch);
    try std.testing.expectEqual(Services.DurableOperAuthorityMatch.unavailable, services.matchDurableOperAuthority(config));
}

const S6c2Horizon = struct {
    kp: std.crypto.sign.Ed25519.KeyPair,
    config: durable_oper_authority.Config,

    fn init(seed: u8) !S6c2Horizon {
        const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(seed)));
        const public_key = kp.public_key.toBytes();
        return .{
            .kp = kp,
            .config = .{
                .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
                .authority_pubkey = public_key,
            },
        };
    }
};

fn expectHorizonCopy(
    copy: Services.DurableOperSecurityHorizonCopy,
    effective_ms: u64,
    floor_ms: u64,
    reserved_until_ms: u64,
) !void {
    try std.testing.expectEqual(effective_ms, copy.effective_now_ms);
    try std.testing.expectEqual(floor_ms, copy.security_floor_ms);
    try std.testing.expectEqual(reserved_until_ms, copy.reserved_until_ms);
    try std.testing.expectEqual(reserved_until_ms - effective_ms, copy.remaining_ms);
}

test "S6C2 Services horizon constants match the frozen window" {
    try std.testing.expectEqual(@as(u64, 3_600_000), Services.durable_oper_security_horizon_renewal_threshold_ms);
    try std.testing.expectEqual(@as(u64, 90_000_000), Services.durable_oper_security_horizon_window_ms);
    try std.testing.expectEqual(
        oper_cred_share.ocg2_max_ttl_ms + Services.durable_oper_security_horizon_renewal_threshold_ms,
        Services.durable_oper_security_horizon_window_ms,
    );
}

test "S6C2 Services ensure first use requires zero elapsed then renews the window" {
    const auth = try S6c2Horizon.init(0xA1);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c2-first.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    try std.testing.expectEqual(Services.DurableOperSecurityHorizonResult.disabled, services.ensureDurableOperSecurityHorizon(1_000, 0));

    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    services.attachInactiveDurableOperAuthorityForTest(&state);
    switch (services.ensureDurableOperSecurityHorizon(1_000, 1)) {
        .preadmission => |reason| try std.testing.expectEqual(Services.DurableOperPreadmission.invalid_record, reason),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!state.security_clock_started);
    try std.testing.expectEqual(@as(u64, 0), state.securityReservedUntil());
    try std.testing.expectEqual(Services.DurableOperSecurityNow.unavailable, services.durableOperSecurityNow(1_000, 0));

    const window = Services.durable_oper_security_horizon_window_ms;
    switch (services.ensureDurableOperSecurityHorizon(1_000, 0)) {
        .renewed => |copy| try expectHorizonCopy(copy, 1_000, 1_000 + window, 1_000 + window),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(state.security_clock_started);
    try std.testing.expectEqual(1_000 + window, state.securityReservedUntil());
    try std.testing.expectEqual(@as(u64, 1_000), state.security_last_effective_ms);
    switch (services.ensureDurableOperSecurityHorizon(1_000, 0)) {
        .current => |copy| try expectHorizonCopy(copy, 1_000, 1_000 + window, 1_000 + window),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(1_000 + window, state.securityReservedUntil());
}

test "S6C2 Services ensure remaining 1h+1 stays current and 1h below and zero renew" {
    const auth = try S6c2Horizon.init(0xA2);
    const threshold = Services.durable_oper_security_horizon_renewal_threshold_ms;
    const window = Services.durable_oper_security_horizon_window_ms;
    const raw: u64 = 10_000;

    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try openTestStore(tmp, "services-s6c2-plus1.wal");
        defer store.deinit();
        var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
        defer state.deinit();
        var services = Services.init(&store, null);
        services.attachInactiveDurableOperAuthorityForTest(&state);
        switch (services.reserveDurableOperSecurityTime(raw, raw + threshold + 1)) {
            .committed => {},
            else => return error.TestUnexpectedResult,
        }
        switch (services.ensureDurableOperSecurityHorizon(raw, 0)) {
            .current => |copy| try expectHorizonCopy(copy, raw, raw + threshold + 1, raw + threshold + 1),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(raw + threshold + 1, state.securityReservedUntil());
    }

    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try openTestStore(tmp, "services-s6c2-1h.wal");
        defer store.deinit();
        var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
        defer state.deinit();
        var services = Services.init(&store, null);
        services.attachInactiveDurableOperAuthorityForTest(&state);
        switch (services.reserveDurableOperSecurityTime(raw, raw + threshold)) {
            .committed => {},
            else => return error.TestUnexpectedResult,
        }
        const expected = raw + threshold + window;
        switch (services.ensureDurableOperSecurityHorizon(raw, 0)) {
            .renewed => |copy| try expectHorizonCopy(copy, raw, expected, expected),
            else => return error.TestUnexpectedResult,
        }
    }

    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try openTestStore(tmp, "services-s6c2-below.wal");
        defer store.deinit();
        var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
        defer state.deinit();
        var services = Services.init(&store, null);
        services.attachInactiveDurableOperAuthorityForTest(&state);
        switch (services.reserveDurableOperSecurityTime(raw, raw + threshold - 1)) {
            .committed => {},
            else => return error.TestUnexpectedResult,
        }
        const expected = raw + threshold - 1 + window;
        switch (services.ensureDurableOperSecurityHorizon(raw, 0)) {
            .renewed => |copy| try expectHorizonCopy(copy, raw, expected, expected),
            else => return error.TestUnexpectedResult,
        }
    }

    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try openTestStore(tmp, "services-s6c2-zero.wal");
        defer store.deinit();
        var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
        defer state.deinit();
        var services = Services.init(&store, null);
        services.attachInactiveDurableOperAuthorityForTest(&state);
        switch (services.reserveDurableOperSecurityTime(raw, raw + window)) {
            .committed => {},
            else => return error.TestUnexpectedResult,
        }
        switch (services.ensureDurableOperSecurityHorizon(raw, 0)) {
            .current => |copy| try expectHorizonCopy(copy, raw, raw + window, raw + window),
            else => return error.TestUnexpectedResult,
        }
        const expected = raw + window + window;
        switch (services.ensureDurableOperSecurityHorizon(raw, window)) {
            .renewed => |copy| try expectHorizonCopy(copy, raw + window, expected, expected),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(raw + window, state.security_last_effective_ms);
    }
}

test "S6C2 Services ensure reopen raw forward rollback and monotonic crossing" {
    const auth = try S6c2Horizon.init(0xA3);
    const threshold = Services.durable_oper_security_horizon_renewal_threshold_ms;
    const window = Services.durable_oper_security_horizon_window_ms;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var store = try openTestStore(tmp, "services-s6c2-clock.wal");
        var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
        var services = Services.init(&store, null);
        defer state.deinit();
        services.attachInactiveDurableOperAuthorityForTest(&state);
        switch (services.ensureDurableOperSecurityHorizon(1_000, 0)) {
            .renewed => |copy| try expectHorizonCopy(copy, 1_000, 1_000 + window, 1_000 + window),
            else => return error.TestUnexpectedResult,
        }
        switch (services.ensureDurableOperSecurityHorizon(2_000, 0)) {
            .current => |copy| try expectHorizonCopy(copy, 2_000, 1_000 + window, 1_000 + window),
            else => return error.TestUnexpectedResult,
        }
        switch (services.ensureDurableOperSecurityHorizon(900, 5)) {
            .current => |copy| try expectHorizonCopy(copy, 2_000, 1_000 + window, 1_000 + window),
            else => return error.TestUnexpectedResult,
        }
        switch (services.ensureDurableOperSecurityHorizon(900, 1_005)) {
            .current => |copy| try expectHorizonCopy(copy, 2_005, 1_000 + window, 1_000 + window),
            else => return error.TestUnexpectedResult,
        }
        store.deinit();
    }

    var reopened = try openTestStore(tmp, "services-s6c2-clock.wal");
    defer reopened.deinit();
    const snapshot = reopened.get(.props, durable_oper_authority.snapshot_key) orelse return error.TestUnexpectedResult;
    var restored = try durable_oper_authority.decode(std.testing.allocator, auth.config, snapshot);
    defer restored.deinit();
    try std.testing.expect(!restored.security_clock_started);
    var restored_services = Services.init(&reopened, null);
    restored_services.attachInactiveDurableOperAuthorityForTest(&restored);
    switch (restored_services.ensureDurableOperSecurityHorizon(1_000, 1)) {
        .preadmission => |reason| try std.testing.expectEqual(Services.DurableOperPreadmission.invalid_record, reason),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!restored.security_clock_started);
    const reopen_effective = restored.securityFloor();
    const reopen_target = reopen_effective + window;
    switch (restored_services.ensureDurableOperSecurityHorizon(1_000, 0)) {
        .renewed => |copy| try expectHorizonCopy(copy, reopen_effective, reopen_target, reopen_target),
        else => return error.TestUnexpectedResult,
    }

    var cross_store = try openTestStore(tmp, "services-s6c2-cross.wal");
    defer cross_store.deinit();
    var cross_state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer cross_state.deinit();
    var cross_services = Services.init(&cross_store, null);
    cross_services.attachInactiveDurableOperAuthorityForTest(&cross_state);
    switch (cross_services.reserveDurableOperSecurityTime(1_000, 1_000 + threshold + 5)) {
        .committed => {},
        else => return error.TestUnexpectedResult,
    }
    switch (cross_services.ensureDurableOperSecurityHorizon(1_000, 0)) {
        .current => |copy| try std.testing.expectEqual(threshold + 5, copy.remaining_ms),
        else => return error.TestUnexpectedResult,
    }
    const crossed = 1_000 + threshold + 5 + window;
    switch (cross_services.ensureDurableOperSecurityHorizon(1_000, 6)) {
        .renewed => |copy| try expectHorizonCopy(copy, 1_006, crossed, crossed),
        else => return error.TestUnexpectedResult,
    }
}

test "S6C2 Services ensure established beyond horizon is sticky fatal" {
    const auth = try S6c2Horizon.init(0xA4);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c2-fatal.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachInactiveDurableOperAuthorityForTest(&state);
    switch (services.reserveDurableOperSecurityTime(1_000, 5_000)) {
        .committed => {},
        else => return error.TestUnexpectedResult,
    }
    const epoch = services.durable_oper_availability_epoch;
    switch (services.ensureDurableOperSecurityHorizon(1_000, 4_001)) {
        .restart_required => |reason| try std.testing.expectEqual(Services.DurableOperRestart.fatal_state, reason),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!state.servingAvailable());
    try std.testing.expectEqual(epoch + 1, services.durable_oper_availability_epoch);
    try std.testing.expectEqual(@as(u64, 5_000), state.securityReservedUntil());
    try std.testing.expectEqual(Services.DurableOperSecurityHorizonResult.unavailable, services.ensureDurableOperSecurityHorizon(1_000, 0));
    try std.testing.expectEqual(Services.DurableOperSecurityNow.unavailable, services.durableOperSecurityNow(1_000, 0));
}

test "S6C2 Services ensure overflow and first-sample errors are preadmission" {
    const auth = try S6c2Horizon.init(0xA5);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c2-overflow.wal");
    defer store.deinit();
    const max = std.math.maxInt(u64);

    {
        var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
        defer state.deinit();
        var services = Services.init(&store, null);
        services.attachInactiveDurableOperAuthorityForTest(&state);
        switch (services.ensureDurableOperSecurityHorizon(1_000, 1)) {
            .preadmission => |reason| try std.testing.expectEqual(Services.DurableOperPreadmission.invalid_record, reason),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(!state.security_clock_started);
    }

    {
        var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
        defer state.deinit();
        var services = Services.init(&store, null);
        services.attachInactiveDurableOperAuthorityForTest(&state);
        switch (services.reserveDurableOperSecurityTime(max - 2, max)) {
            .committed => {},
            else => return error.TestUnexpectedResult,
        }
        switch (services.ensureDurableOperSecurityHorizon(max - 2, 3)) {
            .preadmission => |reason| try std.testing.expectEqual(Services.DurableOperPreadmission.exhausted, reason),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(max, state.securityReservedUntil());
        try std.testing.expect(state.servingAvailable());
    }

    {
        var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
        defer state.deinit();
        var services = Services.init(&store, null);
        services.attachInactiveDurableOperAuthorityForTest(&state);
        switch (services.reserveDurableOperSecurityTime(max - 1_000, max)) {
            .committed => {},
            else => return error.TestUnexpectedResult,
        }
        switch (services.ensureDurableOperSecurityHorizon(max - 1_000, 0)) {
            .preadmission => |reason| try std.testing.expectEqual(Services.DurableOperPreadmission.exhausted, reason),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(max, state.securityReservedUntil());
        try std.testing.expectEqual(max - 1_000, state.security_last_effective_ms);
    }
}

test "S6C2 Services ensure OOM and store faults expose no projection" {
    const auth = try S6c2Horizon.init(0xA6);
    const cases = [_]struct {
        name: []const u8,
        fault: store_mod.PreparedIoFault,
        candidate_replays: bool,
    }{
        .{ .name = "services-s6c2-write-failed.wal", .fault = .{ .write = .failed }, .candidate_replays = false },
        .{ .name = "services-s6c2-write-short.wal", .fault = .{ .write = .short }, .candidate_replays = false },
        .{ .name = "services-s6c2-sync.wal", .fault = .{ .sync = true }, .candidate_replays = true },
    };

    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var store = try openTestStore(tmp, case.name);
            var state = try durable_oper_authority_boot.initialize(std.testing.allocator, &store, auth.config);
            defer state.deinit();
            var services = Services.init(&store, null);
            try services.activateDurableOperAuthority(&state);
            store.setPreparedIoFault(case.fault);
            switch (services.ensureDurableOperSecurityHorizon(1_000, 0)) {
                .restart_required => |reason| try std.testing.expectEqual(Services.DurableOperRestart.ambiguous_store, reason),
                else => return error.TestUnexpectedResult,
            }
            try std.testing.expect(!state.servingAvailable());
            try std.testing.expect(!state.security_clock_started);
            try std.testing.expectEqual(@as(u64, 0), state.securityReservedUntil());
            try std.testing.expectEqual(@as(u64, 0), state.security_last_effective_ms);
            try std.testing.expectEqual(Services.DurableOperSecurityNow.unavailable, services.durableOperSecurityNow(1_000, 0));
            store.deinit();
        }

        var reopened = try openTestStore(tmp, case.name);
        defer reopened.deinit();
        var restored = try durable_oper_authority_boot.load(std.testing.allocator, &reopened, auth.config);
        defer restored.deinit();
        if (case.candidate_replays) {
            try std.testing.expect(restored.servingAvailable());
            try std.testing.expectEqual(1_000 + Services.durable_oper_security_horizon_window_ms, restored.securityReservedUntil());
        } else {
            try std.testing.expect(!restored.servingAvailable());
            try std.testing.expectEqual(@as(u64, 0), restored.securityReservedUntil());
        }
    }
}

test "S6C2 Services ensure full cut is allocation-failure atomic" {
    const auth = try S6c2Horizon.init(0xA7);
    const Sweep = struct {
        fn run(allocator: std.mem.Allocator, cfg: durable_oper_authority.Config) !void {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var store = try store_mod.OroStore.openWithConfig(
                allocator,
                std.testing.io,
                tmp.dir,
                "services-s6c2-alloc.wal",
                .{},
            );
            defer store.deinit();
            var state = try durable_oper_authority_boot.initialize(allocator, &store, cfg);
            defer state.deinit();
            var services = Services.init(&store, null);
            try services.activateDurableOperAuthority(&state);
            switch (services.ensureDurableOperSecurityHorizon(1_000, 0)) {
                .renewed => |copy| {
                    try expectHorizonCopy(
                        copy,
                        1_000,
                        1_000 + Services.durable_oper_security_horizon_window_ms,
                        1_000 + Services.durable_oper_security_horizon_window_ms,
                    );
                },
                .preadmission => |reason| if (reason == .out_of_memory) return error.OutOfMemory else return error.TestUnexpectedResult,
                else => return error.TestUnexpectedResult,
            }
            try std.testing.expectEqual(1_000 + Services.durable_oper_security_horizon_window_ms, state.securityFloor());
            try std.testing.expectEqual(@as(u64, 1_000), state.security_last_effective_ms);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Sweep.run, .{auth.config});
}

test "S6C2 Services ensure concurrent current and renew serialize" {
    const auth = try S6c2Horizon.init(0xA8);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c2-conc.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachInactiveDurableOperAuthorityForTest(&state);

    const Worker = struct {
        services: *Services,
        result: Services.DurableOperSecurityHorizonResult = .disabled,
        fn run(self: *@This()) void {
            self.result = self.services.ensureDurableOperSecurityHorizon(1_000, 0);
        }
    };
    var workers = [_]Worker{
        .{ .services = &services },
        .{ .services = &services },
    };
    var threads: [workers.len]std.Thread = undefined;
    var spawned: usize = 0;
    errdefer for (threads[0..spawned]) |thread| thread.join();
    for (&workers, 0..) |*worker, index| {
        threads[index] = std.Thread.spawn(.{}, Worker.run, .{worker}) catch return error.SkipZigTest;
        spawned += 1;
    }
    for (threads[0..spawned]) |thread| thread.join();

    var renewed: usize = 0;
    var current: usize = 0;
    for (workers) |worker| {
        switch (worker.result) {
            .renewed => renewed += 1,
            .current => current += 1,
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqual(@as(usize, 1), renewed);
    try std.testing.expectEqual(@as(usize, 1), current);
    try std.testing.expectEqual(1_000 + Services.durable_oper_security_horizon_window_ms, state.securityReservedUntil());
    try std.testing.expectEqual(@as(u64, 1_000), state.security_last_effective_ms);
}

test "S6C2 Services copyDurableOperTransactions empty exact over under and all kinds" {
    const auth = try S6c2Horizon.init(0xA9);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c2-list.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    var empty_disabled: [1]Services.DurableOperTransactionCopy = .{.{ .revision = 9 }};
    try std.testing.expectEqual(Services.DurableOperTransactionsResult.disabled, services.copyDurableOperTransactions(&empty_disabled));
    try std.testing.expectEqual(@as(u64, 9), empty_disabled[0].revision);

    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    services.attachInactiveDurableOperAuthorityForTest(&state);
    switch (services.copyDurableOperTransactions(empty_disabled[0..0])) {
        .copied => |n| try std.testing.expectEqual(@as(usize, 0), n),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(u64, 9), empty_disabled[0].revision);

    services.attachDurableOperAuthorityForTest(&state);
    var car_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const car = try signOcg2RaceWire(auth.kp, auth.config, "car", 1, .grant, "Future", 4_000, 9_000, &car_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(car, 1_000));
    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Live", 1_000, 5_000, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 1_000));
    var zed_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const zed = try signOcg2RaceWire(auth.kp, auth.config, "zed", 1, .tombstone, "", 1_200, 0, &zed_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(zed, 1_200));
    var bob_first_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const bob_first = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "First", 1_000, 5_000, &bob_first_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(bob_first, 1_000));
    var bob_conflict_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const bob_conflict = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "Conflict", 1_000, 5_000, &bob_conflict_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.equivocation_committed, services.commitDurableOperRecord(bob_conflict, 1_000));

    const sentinel = Services.DurableOperTransactionCopy{ .revision = 11 };
    var under = [_]Services.DurableOperTransactionCopy{sentinel};
    switch (services.copyDurableOperTransactions(&under)) {
        .preadmission => |reason| try std.testing.expectEqual(Services.DurableOperPreadmission.capacity, reason),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(u64, 11), under[0].revision);
    try std.testing.expectEqual(@as(usize, 0), under[0].account_len);

    var exact: [4]Services.DurableOperTransactionCopy = .{ sentinel, sentinel, sentinel, sentinel };
    switch (services.copyDurableOperTransactions(&exact)) {
        .copied => |n| try std.testing.expectEqual(@as(usize, 4), n),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqualStrings("alice", exact[0].account());
    try std.testing.expectEqualStrings("bob", exact[1].account());
    try std.testing.expectEqualStrings("car", exact[2].account());
    try std.testing.expectEqualStrings("zed", exact[3].account());
    try std.testing.expectEqualSlices(u8, alice, exact[0].signedWire());
    try std.testing.expect(exact[1].equivocation);
    try std.testing.expectEqualSlices(u8, car, exact[2].signedWire());
    try std.testing.expectEqual(oper_cred_share.Ocg2Kind.tombstone, exact[3].kind);
    try std.testing.expectEqual(auth.config.authority_node_id, exact[0].authority_node_id);
    try std.testing.expectEqualSlices(u8, &auth.config.authority_pubkey, &exact[0].authority_pubkey);
    try std.testing.expect(exact[0].signedWire().ptr != alice.ptr);

    var over: [5]Services.DurableOperTransactionCopy = .{ sentinel, sentinel, sentinel, sentinel, sentinel };
    switch (services.copyDurableOperTransactions(&over)) {
        .copied => |n| try std.testing.expectEqual(@as(usize, 4), n),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(u64, 11), over[4].revision);
}

test "S6C2 Services copyDurableOperTransactions lifetime and invariant fatal" {
    const auth = try S6c2Horizon.init(0xAA);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c2-life.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Owned", 1_000, 5_000, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 1_000));
    var held: [1]Services.DurableOperTransactionCopy = undefined;
    switch (services.copyDurableOperTransactions(&held)) {
        .copied => |n| try std.testing.expectEqual(@as(usize, 1), n),
        else => return error.TestUnexpectedResult,
    }
    var successor_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor = try signOcg2RaceWire(auth.kp, auth.config, "alice", 2, .grant, "Next", 1_100, 6_000, &successor_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(successor, 1_100));
    try std.testing.expectEqual(@as(u64, 1), held[0].revision);
    try std.testing.expectEqualSlices(u8, alice, held[0].signedWire());

    state.testXorRecordDigest(0);
    const epoch = services.durable_oper_availability_epoch;
    switch (services.copyDurableOperTransactions(&held)) {
        .restart_required => |reason| try std.testing.expectEqual(Services.DurableOperRestart.fatal_state, reason),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!state.servingAvailable());
    try std.testing.expectEqual(epoch + 1, services.durable_oper_availability_epoch);
    try std.testing.expectEqual(Services.DurableOperTransactionsResult.unavailable, services.copyDurableOperTransactions(&held));
}

const S6c5Auth = struct {
    kp: std.crypto.sign.Ed25519.KeyPair,
    config: durable_oper_authority.Config,

    fn init(seed: u8) !S6c5Auth {
        const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(seed)));
        const public_key = kp.public_key.toBytes();
        return .{
            .kp = kp,
            .config = .{
                .authority_node_id = node_short_id_mod.shortId(node_identity_mod.nodeIdFromPublicKey(public_key)),
                .authority_pubkey = public_key,
            },
        };
    }
};

fn s6c5WorkFromCopy(
    copy: durable_oper_authority.TransactionCopy,
    now_ms: u64,
    cause: ocg2_reconcile_workset.Cause,
) !ocg2_reconcile_workset.WorkItem {
    var hints: [1]ocg2_reconcile_schedule.ReinspectHint = undefined;
    switch (ocg2_reconcile_schedule.build((&copy)[0..1], now_ms, &hints)) {
        .complete => {},
        else => return error.TestUnexpectedResult,
    }
    var expected = ocg2_reconcile_workset.BaselineEntry{
        .revision = hints[0].revision,
        .digest = hints[0].digest,
        .wire_sha256 = hints[0].wire_sha256,
        .phase = hints[0].phase,
        .next_transition_ms = hints[0].next_transition_ms,
        .account_len = hints[0].account_len,
    };
    @memcpy(expected.account_buf[0..hints[0].account_len], hints[0].account_buf[0..hints[0].account_len]);
    return .{ .cause = cause, .expected = expected };
}

fn s6c5Copied(services: *Services, out: []Services.DurableOperTransactionCopy) ![]Services.DurableOperTransactionCopy {
    switch (services.copyDurableOperTransactions(out)) {
        .copied => |n| return out[0..n],
        else => return error.TestUnexpectedResult,
    }
}

fn s6c5WorkForAccount(
    services: *Services,
    account: []const u8,
    now_ms: u64,
    cause: ocg2_reconcile_workset.Cause,
) !ocg2_reconcile_workset.WorkItem {
    var copies: [durable_oper_authority.max_records]Services.DurableOperTransactionCopy = undefined;
    const listed = try s6c5Copied(services, &copies);
    for (listed) |copy| {
        if (std.mem.eql(u8, copy.account(), account)) return s6c5WorkFromCopy(copy, now_ms, cause);
    }
    return error.TestUnexpectedResult;
}

fn s6c5XorConflictDigest(state: *durable_oper_authority.State, account: []const u8) void {
    for (state.records.items) |*record| {
        if (std.mem.eql(u8, record.account, account)) {
            record.conflict_digest = record.digest;
            return;
        }
    }
}

const S6c5MtCtx = struct {
    services: *Services,
    expected: ocg2_reconcile_workset.WorkItem,
    successor_wire: []const u8,
    failures: *std.atomic.Value(u32),
    published: *std.atomic.Value(bool),
    last: Services.DurableOperReconcileObservation = .disabled,
    saw_stale_after_publish: bool = false,

    fn writer(ctx: *S6c5MtCtx) void {
        switch (ctx.services.commitDurableOperRecord(ctx.successor_wire, 2_001)) {
            .committed => {},
            else => _ = ctx.failures.fetchAdd(1, .monotonic),
        }
        ctx.published.store(true, .release);
    }

    fn observeStale(ctx: *S6c5MtCtx, began_after_publish: bool) void {
        const observed = ctx.services.inspectDurableOperReconcileWork(ctx.expected, 2_001);
        if (began_after_publish) {
            switch (observed) {
                .superseded => {},
                else => _ = ctx.failures.fetchAdd(1, .monotonic),
            }
            ctx.saw_stale_after_publish = true;
        } else {
            switch (observed) {
                .matched_active => |grant| {
                    if (!std.mem.eql(u8, grant.account(), "alice") or
                        !std.mem.eql(u8, grant.title(), "Initial") or
                        grant.revision != 1)
                        _ = ctx.failures.fetchAdd(1, .monotonic);
                },
                .superseded => {},
                else => _ = ctx.failures.fetchAdd(1, .monotonic),
            }
        }
        ctx.last = observed;
    }

    fn reader(ctx: *S6c5MtCtx) void {
        for (0..32) |_| {
            ctx.observeStale(ctx.published.load(.acquire));
        }
        while (!ctx.published.load(.acquire)) {
            std.atomic.spinLoopHint();
        }
        ctx.observeStale(true);
    }
};

test "S6C5 Services disabled unavailable and missing expected are observational" {
    const auth = try S6c5Auth.init(0x51);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-disabled.wal");
    defer store.deinit();
    var services = Services.init(&store, null);

    var expected = ocg2_reconcile_workset.BaselineEntry{
        .revision = 1,
        .phase = .expired,
        .account_len = 5,
    };
    @memcpy(expected.account_buf[0..5], "alice");
    const work = ocg2_reconcile_workset.WorkItem{ .cause = .inventory_added, .expected = expected };
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.disabled, services.inspectDurableOperReconcileWork(work, 1_000));

    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    services.attachInactiveDurableOperAuthorityForTest(&state);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.authority_unavailable, services.inspectDurableOperReconcileWork(work, 1_000));

    services.attachDurableOperAuthorityForTest(&state);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.authority_unavailable, services.inspectDurableOperReconcileWork(work, 1_000));

    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Live", 1_000, 5_000, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 1_000));
    var bob_expected = expected;
    bob_expected.account_buf[0] = 'b';
    bob_expected.account_buf[1] = 'o';
    bob_expected.account_buf[2] = 'b';
    bob_expected.account_len = 3;
    try std.testing.expectEqual(
        Services.DurableOperReconcileObservation.authority_unavailable,
        services.inspectDurableOperReconcileWork(.{ .expected = bob_expected }, 1_000),
    );
}

test "S6C5 Services exact active copy wire and authority" {
    const auth = try S6c5Auth.init(0x52);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-active.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Moderator", 1_000, 5_000, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 1_000));
    const work = try s6c5WorkForAccount(&services, "alice", 1_000, .inventory_added);
    switch (services.inspectDurableOperReconcileWork(work, 1_000)) {
        .matched_active => |grant| {
            try std.testing.expectEqualStrings("alice", grant.account());
            try std.testing.expectEqualStrings("moderator", grant.class());
            try std.testing.expectEqualStrings("Moderator", grant.title());
            try std.testing.expectEqual(@as(u64, 1), grant.revision);
            try std.testing.expectEqual(@as(u64, 1_000), grant.issued_ms);
            try std.testing.expectEqual(@as(u64, 5_000), grant.expiry_ms);
            try std.testing.expectEqual(auth.config.authority_node_id, grant.authority_node_id);
            try std.testing.expectEqualSlices(u8, &auth.config.authority_pubkey, &grant.authority_pubkey);
            try std.testing.expectEqualSlices(u8, alice, grant.signedWire());
            try std.testing.expect(grant.signedWire().ptr != alice.ptr);
            try std.testing.expectEqualSlices(u8, &work.expected.digest, &grant.digest);
            try std.testing.expectEqualSlices(u8, &work.expected.wire_sha256, &grant.wire_sha256);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "S6C5 Services time boundaries future exact issue active exact expiry expired" {
    const auth = try S6c5Auth.init(0x53);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-time.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Clock", 1_000, 5_000, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 1_000));

    const future = try s6c5WorkForAccount(&services, "alice", 999, .temporal_transition);
    try std.testing.expectEqual(ocg2_reconcile_schedule.Phase.not_yet_valid, future.expected.phase);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.matched_not_yet_valid, services.inspectDurableOperReconcileWork(future, 999));

    const at_issue = try s6c5WorkForAccount(&services, "alice", 1_000, .temporal_transition);
    try std.testing.expectEqual(ocg2_reconcile_schedule.Phase.active, at_issue.expected.phase);
    switch (services.inspectDurableOperReconcileWork(at_issue, 1_000)) {
        .matched_active => |grant| try std.testing.expectEqualStrings("Clock", grant.title()),
        else => return error.TestUnexpectedResult,
    }

    const mid = try s6c5WorkForAccount(&services, "alice", 2_500, .inventory_added);
    switch (services.inspectDurableOperReconcileWork(mid, 2_500)) {
        .matched_active => |grant| try std.testing.expectEqual(@as(u64, 1), grant.revision),
        else => return error.TestUnexpectedResult,
    }

    const last_active = try s6c5WorkForAccount(&services, "alice", 4_999, .inventory_added);
    switch (services.inspectDurableOperReconcileWork(last_active, 4_999)) {
        .matched_active => {},
        else => return error.TestUnexpectedResult,
    }

    const at_expiry = try s6c5WorkForAccount(&services, "alice", 5_000, .temporal_transition);
    try std.testing.expectEqual(ocg2_reconcile_schedule.Phase.expired, at_expiry.expected.phase);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.matched_expired, services.inspectDurableOperReconcileWork(at_expiry, 5_000));

    const later = try s6c5WorkForAccount(&services, "alice", 6_000, .inventory_added);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.matched_expired, services.inspectDurableOperReconcileWork(later, 6_000));
}

test "S6C5 Services tombstone equivocation and every C4 cause" {
    const auth = try S6c5Auth.init(0x54);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-terminal.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var tomb_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const tomb = try signOcg2RaceWire(auth.kp, auth.config, "zed", 1, .tombstone, "", 1_200, 0, &tomb_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(tomb, 1_200));
    const tomb_work = try s6c5WorkForAccount(&services, "zed", 1_200, .inventory_added);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.matched_tombstone, services.inspectDurableOperReconcileWork(tomb_work, 1_200));

    var first_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const first = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "First", 1_000, 5_000, &first_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(first, 1_000));
    var conflict_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const conflict = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "Conflict", 1_000, 5_000, &conflict_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.equivocation_committed, services.commitDurableOperRecord(conflict, 1_000));
    const equiv_work = try s6c5WorkForAccount(&services, "bob", 1_000, .equivocation);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.matched_equivocation, services.inspectDurableOperReconcileWork(equiv_work, 1_000));

    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Cause", 1_000, 5_000, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 1_000));
    for ([_]ocg2_reconcile_workset.Cause{ .inventory_added, .successor, .equivocation, .temporal_transition }) |cause| {
        const work = try s6c5WorkForAccount(&services, "alice", 1_000, cause);
        switch (services.inspectDurableOperReconcileWork(work, 1_000)) {
            .matched_active => |grant| try std.testing.expectEqualStrings("Cause", grant.title()),
            else => return error.TestUnexpectedResult,
        }
    }
}

fn accessListsMatch(left: []const AccessInfo, right: []const AccessInfo) bool {
    if (left.len != right.len) return false;
    for (left) |row| {
        var found = false;
        for (right) |other| {
            if (row.level == other.level and
                std.mem.eql(u8, row.account.asSlice(), other.account.asSlice()) and
                std.mem.eql(u8, row.channel.asSlice(), other.channel.asSlice()))
            {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn akickListsMatch(left: []const AkickInfo, right: []const AkickInfo) bool {
    if (left.len != right.len) return false;
    for (left) |row| {
        var found = false;
        for (right) |other| {
            if (std.mem.eql(u8, row.mask.asSlice(), other.mask.asSlice()) and
                std.mem.eql(u8, row.reason.asSlice(), other.reason.asSlice()) and
                std.mem.eql(u8, row.setter.asSlice(), other.setter.asSlice()) and
                std.mem.eql(u8, row.channel.asSlice(), other.channel.asSlice()))
            {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

test "DST GAP-A9 account verifiers and channel AKICK replicate and disagree fail closed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const password = "correct horse battery staple";
    const fast = Config{ .pbkdf2_rounds = 1 };

    var home_store = try openTestStore(tmp, "gap-a9-home.wal");
    defer home_store.deinit();
    var peer_store = try openTestStore(tmp, "gap-a9-peer.wal");
    defer peer_store.deinit();
    var home = Services.initWithConfig(&home_store, null, fast);
    var peer = Services.initWithConfig(&peer_store, null, fast);
    var scratch: [record_max]u8 = undefined;

    _ = try home.registerAccount("alice", password, &scratch);
    _ = try home.registerAccount("bob", "another good passphrase", &scratch);
    _ = try home.registerChannel("#room", "alice", &scratch);
    _ = try home.channelAccess("#room", "alice", "bob", .grant, .op, &scratch);
    _ = try home.channelAkick("#room", "alice", "*!*@spam.example", .add, "spam", &scratch);
    try home_store.family(.props).put("scram:alice", "not-a-verifier");

    const synced = try home.reconcileDirectory(&peer);
    try std.testing.expect(synced.copied > 0);
    const again = try peer.reconcileDirectory(&home);
    try std.testing.expectEqual(@as(usize, 0), again.copied);

    const stored = peer_store.family(.accounts).get("alice") orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, stored, password) == null);
    try std.testing.expect(std.mem.startsWith(u8, stored, "A3|alice|$argon2id$"));
    try std.testing.expect(peer_store.family(.props).get("scram:alice") == null);

    switch (try peer.identifyAccount("Alice", password)) {
        .identified => |acct| try std.testing.expectEqualStrings("alice", acct.name.asSlice()),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectError(error.AuthFailed, peer.identifyAccount("alice", "wrong password"));

    switch (try peer.channelInfo("#room")) {
        .channel_info => |info| try std.testing.expectEqualStrings("alice", info.founder.asSlice()),
        else => return error.TestUnexpectedResult,
    }
    var home_access: [8]AccessInfo = undefined;
    var peer_access: [8]AccessInfo = undefined;
    const home_list = try home.channelAccessList("#room", "alice", &home_access);
    const peer_list = try peer.channelAccessList("#room", "alice", &peer_access);
    try std.testing.expect(accessListsMatch(home_list, peer_list));
    try std.testing.expectEqual(@as(usize, 2), peer_list.len);

    var home_akick: [4]AkickInfo = undefined;
    var peer_akick: [4]AkickInfo = undefined;
    const home_kicks = try home.channelAkickList("#room", "alice", &home_akick);
    const peer_kicks = try peer.channelAkickList("#room", "alice", &peer_akick);
    try std.testing.expect(akickListsMatch(home_kicks, peer_kicks));
    try std.testing.expectEqual(@as(usize, 1), peer_kicks.len);

    var drifted_home = try openTestStore(tmp, "gap-a9-drift-home.wal");
    defer drifted_home.deinit();
    var drifted_peer = try openTestStore(tmp, "gap-a9-drift-peer.wal");
    defer drifted_peer.deinit();
    var left = Services.initWithConfig(&drifted_home, null, fast);
    var right = Services.initWithConfig(&drifted_peer, null, fast);
    _ = try left.registerAccount("carol", "left-side passphrase", &scratch);
    _ = try right.registerAccount("carol", "right-side passphrase", &scratch);
    const left_before = try std.testing.allocator.dupe(u8, drifted_home.family(.accounts).get("carol").?);
    defer std.testing.allocator.free(left_before);
    const right_before = try std.testing.allocator.dupe(u8, drifted_peer.family(.accounts).get("carol").?);
    defer std.testing.allocator.free(right_before);

    try std.testing.expectError(error.DirectoryDisagreement, left.reconcileDirectory(&right));
    try std.testing.expectEqualStrings(left_before, drifted_home.family(.accounts).get("carol").?);
    try std.testing.expectEqualStrings(right_before, drifted_peer.family(.accounts).get("carol").?);
    switch (try left.identifyAccount("carol", "left-side passphrase")) {
        .identified => {},
        else => return error.TestUnexpectedResult,
    }
    switch (try right.identifyAccount("carol", "right-side passphrase")) {
        .identified => {},
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectError(error.AuthFailed, right.identifyAccount("carol", "left-side passphrase"));
}

test "S6C5 Services malformed expected is invalid_work without state access" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-malformed.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    const epoch = services.durable_oper_availability_epoch;
    var valid = ocg2_reconcile_workset.BaselineEntry{
        .revision = 1,
        .phase = .expired,
        .account_len = 5,
    };
    @memcpy(valid.account_buf[0..5], "alice");

    var empty = valid;
    empty.account_len = 0;
    var too_long = valid;
    too_long.account_len = durable_oper_authority.max_account_len + 1;
    var overflow = valid;
    overflow.account_len = std.math.maxInt(usize);
    var upper = valid;
    upper.account_buf[0] = 'A';
    var punct = valid;
    punct.account_buf[0] = '!';
    var zero_rev = valid;
    zero_rev.revision = 0;
    var active_null = valid;
    active_null.phase = .active;
    active_null.next_transition_ms = null;
    var active_past = valid;
    active_past.phase = .active;
    active_past.next_transition_ms = 1_000;
    var future_null = valid;
    future_null.phase = .not_yet_valid;
    future_null.next_transition_ms = null;
    var expired_deadline = valid;
    expired_deadline.next_transition_ms = 9_000;
    var tomb_deadline = valid;
    tomb_deadline.phase = .tombstone;
    tomb_deadline.next_transition_ms = 4_000;
    var equiv_deadline = valid;
    equiv_deadline.phase = .equivocation;
    equiv_deadline.next_transition_ms = 4_000;

    const cases = [_]ocg2_reconcile_workset.BaselineEntry{
        empty,
        too_long,
        overflow,
        upper,
        punct,
        zero_rev,
        active_null,
        active_past,
        future_null,
        expired_deadline,
        tomb_deadline,
        equiv_deadline,
    };
    for (cases) |expected| {
        try std.testing.expectEqual(
            Services.DurableOperReconcileObservation.invalid_work,
            services.inspectDurableOperReconcileWork(.{ .expected = expected }, 1_000),
        );
    }
    try std.testing.expectEqual(epoch, services.durable_oper_availability_epoch);
    try std.testing.expect(services.durable_oper_authority_state == null);
}

test "S6C5 Services each identity mismatch is superseded" {
    const auth = try S6c5Auth.init(0x55);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-mismatch.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Live", 1_000, 5_000, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 1_000));
    var bob_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const bob = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "Other", 1_000, 5_000, &bob_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(bob, 1_000));

    const base = try s6c5WorkForAccount(&services, "alice", 1_000, .inventory_added);
    var account = base;
    @memcpy(account.expected.account_buf[0..3], "bob");
    account.expected.account_len = 3;
    var revision = base;
    revision.expected.revision = 9;
    var digest = base;
    digest.expected.digest[0] ^= 0xff;
    var sha = base;
    sha.expected.wire_sha256[0] ^= 0xff;
    var phase = base;
    phase.expected.phase = .expired;
    phase.expected.next_transition_ms = null;
    var deadline = base;
    deadline.expected.next_transition_ms = 9_000;

    for ([_]ocg2_reconcile_workset.WorkItem{ account, revision, digest, sha, phase, deadline }) |work| {
        try std.testing.expectEqual(Services.DurableOperReconcileObservation.superseded, services.inspectDurableOperReconcileWork(work, 1_000));
    }
}

test "S6C5 Services stable successor tombstone and equivocation are superseded" {
    const auth = try S6c5Auth.init(0x56);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-supersede.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Initial", 1_000, 6_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    const stale = try s6c5WorkForAccount(&services, "alice", 1_000, .successor);

    var successor_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor = try signOcg2RaceWire(auth.kp, auth.config, "alice", 2, .grant, "Successor", 1_000, 7_000, &successor_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(successor, 1_000));
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.superseded, services.inspectDurableOperReconcileWork(stale, 1_000));

    var tomb_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const tomb = try signOcg2RaceWire(auth.kp, auth.config, "alice", 3, .tombstone, "", 1_000, 0, &tomb_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(tomb, 1_000));
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.superseded, services.inspectDurableOperReconcileWork(stale, 1_000));

    var first_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const first = try signOcg2RaceWire(auth.kp, auth.config, "carol", 1, .grant, "First", 1_000, 5_000, &first_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(first, 1_000));
    const carol_stale = try s6c5WorkForAccount(&services, "carol", 1_000, .equivocation);
    var conflict_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const conflict = try signOcg2RaceWire(auth.kp, auth.config, "carol", 1, .grant, "Conflict", 1_000, 5_000, &conflict_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.equivocation_committed, services.commitDurableOperRecord(conflict, 1_000));
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.superseded, services.inspectDurableOperReconcileWork(carol_stale, 1_000));
}

test "S6C5 Services signature authority wire tuple and conflict corruption are unavailable" {
    const auth = try S6c5Auth.init(0x57);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-corrupt.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Live", 1_000, 5_000, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 1_000));
    const work = try s6c5WorkForAccount(&services, "alice", 1_000, .inventory_added);

    const view = state.latest("alice").?;
    @constCast(view.wire)[view.wire.len - 1] ^= 0x01;
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.authority_unavailable, services.inspectDurableOperReconcileWork(work, 1_000));
    @constCast(view.wire)[view.wire.len - 1] ^= 0x01;

    const saved_node = state.config.authority_node_id;
    state.config.authority_node_id ^= 1;
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.authority_unavailable, services.inspectDurableOperReconcileWork(work, 1_000));
    state.config.authority_node_id = saved_node;

    state.testXorRecordDigest(0);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.authority_unavailable, services.inspectDurableOperReconcileWork(work, 1_000));
    state.testXorRecordDigest(0);

    var first_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const first = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "First", 1_000, 5_000, &first_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(first, 1_000));
    var conflict_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const conflict = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "Conflict", 1_000, 5_000, &conflict_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.equivocation_committed, services.commitDurableOperRecord(conflict, 1_000));
    const equiv_work = try s6c5WorkForAccount(&services, "bob", 1_000, .equivocation);
    s6c5XorConflictDigest(&state, "bob");
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.authority_unavailable, services.inspectDurableOperReconcileWork(equiv_work, 1_000));
}

test "S6C5 Services post-copy races successor tombstone equivocation and unrelated" {
    const auth = try S6c5Auth.init(0x58);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-races.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Initial", 1_000, 6_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    const expected = try s6c5WorkForAccount(&services, "alice", 1_000, .successor);

    var successor_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor = try signOcg2RaceWire(auth.kp, auth.config, "alice", 2, .grant, "Successor", 1_000, 7_000, &successor_buf);
    var successor_race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .successor, .wires = .{ successor, "" } };
    try std.testing.expectEqual(
        Services.DurableOperReconcileObservation.superseded,
        services.inspectDurableOperReconcileWorkInner(expected, 1_000, successor_race.asHook()),
    );

    var tess_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const tess = try signOcg2RaceWire(auth.kp, auth.config, "tess", 1, .grant, "Tess", 1_000, 6_000, &tess_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(tess, 1_000));
    var tomb_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const tomb = try signOcg2RaceWire(auth.kp, auth.config, "tess", 2, .tombstone, "", 1_000, 0, &tomb_buf);
    const tomb_expected = try s6c5WorkForAccount(&services, "tess", 1_000, .successor);
    var tomb_race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .tombstone, .wires = .{ tomb, "" } };
    try std.testing.expectEqual(
        Services.DurableOperReconcileObservation.superseded,
        services.inspectDurableOperReconcileWorkInner(tomb_expected, 1_000, tomb_race.asHook()),
    );

    var first_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const first = try signOcg2RaceWire(auth.kp, auth.config, "carol", 1, .grant, "First", 1_000, 5_000, &first_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(first, 1_000));
    var conflict_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const conflict = try signOcg2RaceWire(auth.kp, auth.config, "carol", 1, .grant, "Conflict", 1_000, 5_000, &conflict_buf);
    const carol_expected = try s6c5WorkForAccount(&services, "carol", 1_000, .equivocation);
    var equiv_race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .equivocation, .wires = .{ conflict, "" } };
    try std.testing.expectEqual(
        Services.DurableOperReconcileObservation.superseded,
        services.inspectDurableOperReconcileWorkInner(carol_expected, 1_000, equiv_race.asHook()),
    );

    var dave_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const dave = try signOcg2RaceWire(auth.kp, auth.config, "dave", 1, .grant, "Dave", 1_000, 6_000, &dave_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(dave, 1_000));
    const dave_expected = try s6c5WorkForAccount(&services, "dave", 1_000, .inventory_added);
    var eve_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const eve = try signOcg2RaceWire(auth.kp, auth.config, "eve", 1, .grant, "Eve", 1_000, 6_000, &eve_buf);
    var unrelated = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .unrelated_account, .wires = .{ eve, "" } };
    switch (services.inspectDurableOperReconcileWorkInner(dave_expected, 1_000, unrelated.asHook())) {
        .matched_active => |grant| {
            try std.testing.expectEqualStrings("Dave", grant.title());
            try std.testing.expectEqual(@as(u64, 1), grant.revision);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(u64, 1), state.latest("eve").?.revision);
}

test "S6C5 Services second instability and epoch change are unavailable" {
    const auth = try S6c5Auth.init(0x59);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-unstable.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Initial", 1_000, 6_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    const expected = try s6c5WorkForAccount(&services, "alice", 1_000, .successor);
    var one_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const one = try signOcg2RaceWire(auth.kp, auth.config, "alice", 2, .grant, "One", 1_000, 6_000, &one_buf);
    var two_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const two = try signOcg2RaceWire(auth.kp, auth.config, "alice", 3, .grant, "Two", 1_000, 6_000, &two_buf);
    var race = Ocg2AfterCopyRaceCtx{ .services = &services, .action = .two_successors, .wires = .{ one, two } };
    try std.testing.expectEqual(
        Services.DurableOperReconcileObservation.authority_unavailable,
        services.inspectDurableOperReconcileWorkInner(expected, 1_000, race.asHook()),
    );
    try std.testing.expectEqual(@as(usize, 2), race.calls);

    var bob_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const bob = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "Bob", 1_000, 6_000, &bob_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(bob, 1_000));
    const bob_expected = try s6c5WorkForAccount(&services, "bob", 1_000, .inventory_added);
    const epoch = services.durable_oper_availability_epoch;
    try std.testing.expectEqual(
        Services.DurableOperReconcileObservation.authority_unavailable,
        services.inspectDurableOperReconcileWorkInner(
            bob_expected,
            1_000,
            .{ .callback = markDurableOperUnavailableAfterCopy, .context = &services },
        ),
    );
    try std.testing.expect(!state.servingAvailable());
    try std.testing.expectEqual(epoch + 1, services.durable_oper_availability_epoch);
}

test "S6C5 Services active copy outlives later merge and inspect performs no allocator activity" {
    const public_info = @typeInfo(@TypeOf(Services.inspectDurableOperReconcileWork)).@"fn";
    const inner_info = @typeInfo(@TypeOf(Services.inspectDurableOperReconcileWorkInner)).@"fn";
    inline for (public_info.param_types ++ inner_info.param_types) |param_type| {
        try std.testing.expect(param_type != std.mem.Allocator);
    }
    try std.testing.expect(public_info.return_type != std.mem.Allocator);
    try std.testing.expect(inner_info.return_type != std.mem.Allocator);

    const src = @embedFile("services.zig");
    const public_fn = "pub fn inspectDurableOperReconcileWork(";
    const inner_fn = "fn inspectDurableOperReconcileWorkInner(";
    const live_fn = "fn ocg2ReconcileCopyStillLive(";
    const next_fn = "fn inspectDurableOperTransactionInner(";
    const public_at = std.mem.indexOf(u8, src, public_fn) orelse return error.TestUnexpectedResult;
    const inner_at = std.mem.indexOf(u8, src, inner_fn) orelse return error.TestUnexpectedResult;
    const live_at = std.mem.indexOf(u8, src, live_fn) orelse return error.TestUnexpectedResult;
    const next_at = std.mem.indexOf(u8, src, next_fn) orelse return error.TestUnexpectedResult;
    try std.testing.expect(public_at < inner_at and inner_at < live_at and live_at < next_at);
    inline for (.{ src[inner_at..next_at], src[public_at .. std.mem.indexOf(u8, src[public_at..], "comptime {").? + public_at] }) |body| {
        inline for (.{ "allocator(", ".allocator", "alloc(", "create(", "dupe(" }) |needle| {
            try std.testing.expect(std.mem.indexOf(u8, body, needle) == null);
        }
    }

    const auth = try S6c5Auth.init(0x5A);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-life.wal");
    defer store.deinit();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var state = try durable_oper_authority.State.init(failing.allocator(), auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Owned", 1_000, 5_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    const work = try s6c5WorkForAccount(&services, "alice", 1_000, .inventory_added);

    const allocs_before = failing.allocations;
    const bytes_before = failing.allocated_bytes;
    const index_before = failing.alloc_index;
    const resize_before = failing.resize_index;
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;

    const observed = services.inspectDurableOperReconcileWork(work, 1_000);
    try std.testing.expectEqual(allocs_before, failing.allocations);
    try std.testing.expectEqual(bytes_before, failing.allocated_bytes);
    try std.testing.expectEqual(index_before, failing.alloc_index);
    try std.testing.expectEqual(resize_before, failing.resize_index);
    try std.testing.expect(!failing.has_induced_failure);
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);

    switch (observed) {
        .matched_active => |grant| {
            var successor_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
            const successor = try signOcg2RaceWire(auth.kp, auth.config, "alice", 2, .grant, "Next", 1_100, 6_000, &successor_buf);
            try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(successor, 1_100));
            try std.testing.expectEqualStrings("Owned", grant.title());
            try std.testing.expectEqual(@as(u64, 1), grant.revision);
            try std.testing.expectEqualSlices(u8, initial, grant.signedWire());
        },
        else => return error.TestUnexpectedResult,
    }
}

test "S6C5 Services inspect leaves snapshot WAL sequence and security clock identical" {
    const auth = try S6c5Auth.init(0x5B);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-identity.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Clock", 1_000, 5_000, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 1_000));
    const work = try s6c5WorkForAccount(&services, "alice", 1_000, .inventory_added);

    const snap_before = try std.testing.allocator.dupe(u8, state.snapshot());
    defer std.testing.allocator.free(snap_before);
    const seq_before = store.next_seq;
    const wal_before = store.wal_offset;
    const gen_before = store.next_prepared_generation;
    const state_gen = state.generation;
    const state_epoch = state.epoch;
    const floor = state.securityFloor();
    const reserved = state.securityReservedUntil();
    const last = state.security_last_effective_ms;
    const boot = state.security_boot_effective_ms;
    const avail = services.durable_oper_availability_epoch;
    const count = state.count();

    switch (services.inspectDurableOperReconcileWork(work, 1_000)) {
        .matched_active => {},
        else => return error.TestUnexpectedResult,
    }

    try std.testing.expectEqualSlices(u8, snap_before, state.snapshot());
    try std.testing.expectEqual(seq_before, store.next_seq);
    try std.testing.expectEqual(wal_before, store.wal_offset);
    try std.testing.expectEqual(gen_before, store.next_prepared_generation);
    try std.testing.expectEqual(state_gen, state.generation);
    try std.testing.expectEqual(state_epoch, state.epoch);
    try std.testing.expectEqual(floor, state.securityFloor());
    try std.testing.expectEqual(reserved, state.securityReservedUntil());
    try std.testing.expectEqual(last, state.security_last_effective_ms);
    try std.testing.expectEqual(boot, state.security_boot_effective_ms);
    try std.testing.expectEqual(avail, services.durable_oper_availability_epoch);
    try std.testing.expectEqual(count, state.count());
    try std.testing.expect(state.servingAvailable());
}

test "S6C5 Services concurrent reader writer never returns a predecessor grant" {
    const auth = try S6c5Auth.init(0x5C);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-conc.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var initial_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const initial = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Initial", 1_000, 6_000, &initial_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(initial, 1_000));
    const expected = try s6c5WorkForAccount(&services, "alice", 2_001, .successor);
    var successor_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const successor = try signOcg2RaceWire(auth.kp, auth.config, "alice", 2, .grant, "Successor", 2_001, 7_000, &successor_buf);

    var failures = std.atomic.Value(u32).init(0);
    var published = std.atomic.Value(bool).init(false);
    var ctx = S6c5MtCtx{
        .services = &services,
        .expected = expected,
        .successor_wire = successor,
        .failures = &failures,
        .published = &published,
    };
    var reader = try std.Thread.spawn(.{}, S6c5MtCtx.reader, .{&ctx});
    var writer = try std.Thread.spawn(.{}, S6c5MtCtx.writer, .{&ctx});
    reader.join();
    writer.join();
    try std.testing.expectEqual(@as(u32, 0), failures.load(.monotonic));
    try std.testing.expect(published.load(.acquire));
    try std.testing.expect(ctx.saw_stale_after_publish);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.superseded, ctx.last);
    try std.testing.expectEqual(Services.DurableOperReconcileObservation.superseded, services.inspectDurableOperReconcileWork(expected, 2_001));
    const live = try s6c5WorkForAccount(&services, "alice", 2_001, .successor);
    switch (services.inspectDurableOperReconcileWork(live, 2_001)) {
        .matched_active => |grant| {
            try std.testing.expectEqualStrings("Successor", grant.title());
            try std.testing.expectEqual(@as(u64, 2), grant.revision);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "S6C5 Services C2 C3 C4 C5 integration covers all phases and the 256 bound" {
    const auth = try S6c5Auth.init(0x5D);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "services-s6c5-integrate.wal");
    defer store.deinit();
    var state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer state.deinit();
    var services = Services.init(&store, null);
    services.attachDurableOperAuthorityForTest(&state);

    var alice_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const alice = try signOcg2RaceWire(auth.kp, auth.config, "alice", 1, .grant, "Expired", 500, 900, &alice_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(alice, 500));
    var bob_first_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const bob_first = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "First", 1_000, 5_000, &bob_first_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(bob_first, 1_000));
    var bob_conflict_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const bob_conflict = try signOcg2RaceWire(auth.kp, auth.config, "bob", 1, .grant, "Conflict", 1_000, 5_000, &bob_conflict_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.equivocation_committed, services.commitDurableOperRecord(bob_conflict, 1_000));
    var car_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const car = try signOcg2RaceWire(auth.kp, auth.config, "car", 1, .grant, "Future", 4_000, 9_000, &car_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(car, 1_000));
    var zed_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const zed = try signOcg2RaceWire(auth.kp, auth.config, "zed", 1, .tombstone, "", 1_200, 0, &zed_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(zed, 1_200));
    var live_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const live = try signOcg2RaceWire(auth.kp, auth.config, "mia", 1, .grant, "Live", 1_000, 5_000, &live_buf);
    try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, services.commitDurableOperRecord(live, 1_000));

    var copies: [6]Services.DurableOperTransactionCopy = undefined;
    const listed = try s6c5Copied(&services, &copies);
    try std.testing.expectEqual(@as(usize, 5), listed.len);
    var hints: [5]ocg2_reconcile_schedule.ReinspectHint = undefined;
    try std.testing.expectEqual(std.meta.Tag(ocg2_reconcile_schedule.BuildResult).complete, std.meta.activeTag(ocg2_reconcile_schedule.build(listed, 1_000, &hints)));
    var candidates: [5]ocg2_reconcile_workset.BaselineEntry = undefined;
    var work: [5]ocg2_reconcile_workset.WorkItem = undefined;
    try std.testing.expectEqual(
        std.meta.Tag(ocg2_reconcile_workset.BuildResult).complete,
        std.meta.activeTag(ocg2_reconcile_workset.build(&.{}, null, &hints, 1_000, &candidates, &work)),
    );
    var saw_expired = false;
    var saw_equiv = false;
    var saw_future = false;
    var saw_tomb = false;
    var saw_active = false;
    for (work) |item| {
        switch (services.inspectDurableOperReconcileWork(item, 1_000)) {
            .matched_expired => saw_expired = true,
            .matched_equivocation => saw_equiv = true,
            .matched_not_yet_valid => saw_future = true,
            .matched_tombstone => saw_tomb = true,
            .matched_active => saw_active = true,
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(saw_expired and saw_equiv and saw_future and saw_tomb and saw_active);

    var full_state = try durable_oper_authority.State.init(std.testing.allocator, auth.config);
    defer full_state.deinit();
    var full_store = try openTestStore(tmp, "services-s6c5-256.wal");
    defer full_store.deinit();
    var full = Services.init(&full_store, null);
    full.attachDurableOperAuthorityForTest(&full_state);
    var i: usize = 0;
    while (i < durable_oper_authority.max_records) : (i += 1) {
        var name = [4]u8{ 'n', '0', '0', '0' };
        var value = i;
        name[3] = '0' + @as(u8, @intCast(value % 10));
        value /= 10;
        name[2] = '0' + @as(u8, @intCast(value % 10));
        value /= 10;
        name[1] = '0' + @as(u8, @intCast(value % 10));
        var wire_buf: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
        const wire = try signOcg2RaceWire(auth.kp, auth.config, &name, 1, .grant, "N", 1_000, 5_000, &wire_buf);
        try std.testing.expectEqual(Services.DurableOperMergeOutcome.committed, full.commitDurableOperRecord(wire, 1_000));
    }
    var full_copies: [durable_oper_authority.max_records]Services.DurableOperTransactionCopy = undefined;
    const full_listed = try s6c5Copied(&full, &full_copies);
    try std.testing.expectEqual(durable_oper_authority.max_records, full_listed.len);
    var full_hints: [durable_oper_authority.max_records]ocg2_reconcile_schedule.ReinspectHint = undefined;
    try std.testing.expectEqual(
        std.meta.Tag(ocg2_reconcile_schedule.BuildResult).complete,
        std.meta.activeTag(ocg2_reconcile_schedule.build(full_listed, 1_000, &full_hints)),
    );
    var full_candidates: [durable_oper_authority.max_records]ocg2_reconcile_workset.BaselineEntry = undefined;
    var full_work: [durable_oper_authority.max_records]ocg2_reconcile_workset.WorkItem = undefined;
    try std.testing.expectEqual(
        std.meta.Tag(ocg2_reconcile_workset.BuildResult).complete,
        std.meta.activeTag(ocg2_reconcile_workset.build(&.{}, null, &full_hints, 1_000, &full_candidates, &full_work)),
    );
    try std.testing.expectEqual(durable_oper_authority.max_records, full_work.len);
    for (full_work) |item| {
        switch (full.inspectDurableOperReconcileWork(item, 1_000)) {
            .matched_active => |grant| try std.testing.expectEqual(@as(u64, 1), grant.revision),
            else => return error.TestUnexpectedResult,
        }
    }
}

test "S6C5 Services reflection keeps C4 private and production callers at zero" {
    try std.testing.expect(!@hasDecl(Services, "WorkItem"));
    try std.testing.expect(!@hasDecl(Services, "BaselineEntry"));
    try std.testing.expect(!@hasDecl(Services, "Cause"));
    try std.testing.expect(!@hasDecl(Services, "ReinspectHint"));
    try std.testing.expect(!@hasDecl(Services, "ocg2_reconcile_workset"));
    try std.testing.expect(!@hasDecl(Services, "ocg2_reconcile_schedule"));
    try std.testing.expect(!@hasDecl(Services, "AfterCopyHook"));
    try std.testing.expect(@hasDecl(Services, "DurableOperReconcileObservation"));
    try std.testing.expect(@hasDecl(Services, "inspectDurableOperReconcileWork"));
    const public_decls = @typeInfo(Services).@"struct".decl_names;
    var saw_observation = false;
    var saw_inspect = false;
    inline for (public_decls) |name| {
        try std.testing.expect(!std.mem.eql(u8, name, "inspectDurableOperReconcileWorkInner"));
        try std.testing.expect(!std.mem.eql(u8, name, "WorkItem"));
        try std.testing.expect(!std.mem.eql(u8, name, "BaselineEntry"));
        try std.testing.expect(!std.mem.eql(u8, name, "AfterCopyHook"));
        if (std.mem.eql(u8, name, "DurableOperReconcileObservation")) saw_observation = true;
        if (std.mem.eql(u8, name, "inspectDurableOperReconcileWork")) saw_inspect = true;
    }
    try std.testing.expect(saw_observation and saw_inspect);
    inline for (.{
        "applyDurableOperReconcileWork",
        "executeDurableOperReconcileWork",
        "grantDurableOperReconcileWork",
        "revokeDurableOperReconcileWork",
        "acknowledgeDurableOperReconcileWork",
        "reconcileDurableOperWork",
    }) |name| {
        try std.testing.expect(!@hasDecl(Services, name));
    }

    const src = @embedFile("services.zig");
    const test_mark = "const S6c5Auth = struct";
    const split = std.mem.indexOf(u8, src, test_mark) orelse return error.TestUnexpectedResult;
    const production = src[0..split];
    const call = ".inspectDurableOperReconcileWork(";
    var search: usize = 0;
    var production_calls: usize = 0;
    while (std.mem.indexOfPos(u8, production, search, call)) |at| {
        const after = production[at + ".inspectDurableOperReconcileWork".len ..];
        if (!std.mem.startsWith(u8, after, "Inner")) production_calls += 1;
        search = at + call.len;
    }
    try std.testing.expectEqual(@as(usize, 0), production_calls);
}

test "services shared context strict webpush copy distinguishes source poison allocation failure malformed data and absence" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "strict-copy.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    try std.testing.expect((try services.legacyStore()) == &store);
    try std.testing.expect((try services.webpushGetAllocStrict(std.testing.allocator, "alice")) == null);
    try services.webpushPutStrict("alice", "malformed original subscription image");
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, services.webpushGetAllocStrict(failing.allocator(), "alice"));
    const exact = (try services.webpushGetAllocStrict(std.testing.allocator, "alice")).?;
    defer std.testing.allocator.free(exact);
    try std.testing.expectEqualStrings("malformed original subscription image", exact);
    try std.testing.expectError(error.InvalidName, services.webpushGetAllocStrict(std.testing.allocator, "invalid name"));
    var plan = try store.prepareBatch(&.{.{ .family = .props, .kind = .put, .key = "source", .value = "uncertain" }});
    defer plan.abort();
    store.setPreparedIoFault(.{ .sync = true });
    try std.testing.expectError(error.IoAmbiguous, plan.commit());
    try std.testing.expectError(error.StorePoisoned, services.webpushGetAllocStrict(std.testing.allocator, "alice"));
}

test "services shared context strict webpush mutation refuses invalid or oversized input and retains legacy unbound access" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "strict-put.wal");
    defer store.deinit();
    var services = Services.init(&store, null);
    try services.webpushPutStrict("alice", "original");
    const before = store.next_seq;
    try std.testing.expectError(error.InvalidName, services.webpushPutStrict("invalid name", "replacement"));
    var oversized: [Services.webpush_value_max + 1]u8 = @splat('x');
    try std.testing.expectError(error.InvalidValue, services.webpushPutStrict("alice", &oversized));
    try std.testing.expectEqual(before, store.next_seq);
    const value = (try services.webpushGetAllocStrict(std.testing.allocator, "alice")).?;
    defer std.testing.allocator.free(value);
    try std.testing.expectEqualStrings("original", value);
    try std.testing.expect((try services.legacyStore()) == &store);
}

test "channel AKICK atomic add rejects duplicate and overflow without durable replacement" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var store = try openTestStore(tmp, "akick-atomic.wal");
        defer store.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var live = svc_akick.AkickStore.initCapacity(std.testing.allocator, 1);
        defer live.deinit();
        var scratch: [record_max]u8 = undefined;
        _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
        _ = try services.registerChannel("#Onyx", "alice", &scratch);
        const original = try services.channelAkickAdd(&live, "#ONYX", "alice", "Bad!*@*", "original", 17, &scratch);
        try std.testing.expectEqualStrings("original", original.reason.asSlice());
        try std.testing.expectError(error.Duplicate, services.channelAkickAdd(&live, "#onyx", "alice", "BAD!*@*", "replacement", 22, &scratch));
        try std.testing.expectError(error.ListFull, services.channelAkickAdd(&live, "#onyx", "alice", "other!*@*", "overflow", 23, &scratch));
        const persisted = try services.channelAkick("#onyx", "alice", "Bad!*@*", .query, "", &scratch);
        try std.testing.expectEqualStrings("original", persisted.akick.reason.asSlice());
        try std.testing.expectEqualStrings("alice", persisted.akick.setter.asSlice());
        try std.testing.expectError(error.NotFound, services.channelAkick("#onyx", "alice", "BAD!*@*", .query, "", &scratch));
        try std.testing.expectError(error.NotFound, services.channelAkick("#onyx", "alice", "other!*@*", .query, "", &scratch));
        try std.testing.expectEqual(@as(usize, 1), live.count("#onyx"));
        try std.testing.expectEqualStrings("original", live.list("#onyx")[0].reason);
        try std.testing.expectEqual(@as(i64, 17), live.list("#onyx")[0].added_at_ms);
    }
    {
        var store = try openTestStore(tmp, "akick-atomic.wal");
        defer store.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var entries: [2]AkickInfo = undefined;
        const reopened = try services.channelAkickList("#onyx", "alice", &entries);
        try std.testing.expectEqual(@as(usize, 1), reopened.len);
        try std.testing.expectEqualStrings("Bad!*@*", reopened[0].mask.asSlice());
        try std.testing.expectEqualStrings("original", reopened[0].reason.asSlice());
        try std.testing.expectEqualStrings("alice", reopened[0].setter.asSlice());
    }
}

test "channel AKICK atomic add aborts live preparation on durable rejection" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openTestStore(tmp, "akick-atomic-rejection.wal");
    defer store.deinit();
    var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var live = svc_akick.AkickStore.init(std.testing.allocator);
    defer live.deinit();
    var scratch: [record_max]u8 = undefined;
    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerChannel("#onyx", "alice", &scratch);
    store.staged_read_only = true;
    try std.testing.expectError(error.ReadOnlyStore, services.channelAkickAdd(&live, "#onyx", "alice", "bad!*@*", "reason", 17, &scratch));
    try std.testing.expectEqual(@as(usize, 0), live.channels.count());
    try std.testing.expectError(error.NotFound, services.channelAkick("#onyx", "alice", "bad!*@*", .query, "", &scratch));
    store.staged_read_only = false;
    _ = try services.channelAkickAdd(&live, "#onyx", "alice", "bad!*@*", "retry", 22, &scratch);
    try std.testing.expectEqualStrings("retry", live.list("#onyx")[0].reason);
}

test "channel AKICK durable-only add shares live duplicate grammar and capacity" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var store = try openTestStore(tmp, "akick-durable-admission.wal");
        defer store.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var scratch: [record_max]u8 = undefined;
        _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
        _ = try services.registerChannel("#onyx", "alice", &scratch);
        try std.testing.expectError(error.InvalidMask, services.channelAkick("#onyx", "alice", "   ", .add, "invalid", &scratch));
        try std.testing.expectError(error.InvalidMask, services.channelAkick("#onyx", "alice", " Account: ", .add, "invalid", &scratch));
        _ = try services.channelAkick("#onyx", "alice", "Bad!*@*", .add, "original", &scratch);
        try std.testing.expectError(error.Duplicate, services.channelAkick("#onyx", "alice", " BAD!*@* ", .add, "replacement", &scratch));
        const unchanged = try services.channelAkick("#onyx", "alice", "Bad!*@*", .query, "", &scratch);
        try std.testing.expectEqualStrings("original", unchanged.akick.reason.asSlice());
        try std.testing.expectEqualStrings("alice", unchanged.akick.setter.asSlice());

        var mask_buf: [64]u8 = undefined;
        for (1..svc_akick.default_max_per_channel) |idx| {
            const mask = try std.fmt.bufPrint(&mask_buf, "rule{d}!*@*", .{idx});
            _ = try services.channelAkick("#onyx", "alice", mask, .add, "bounded", &scratch);
        }
        try std.testing.expectError(error.Duplicate, services.channelAkick("#onyx", "alice", "bad!*@*", .add, "replacement", &scratch));
        try std.testing.expectError(error.ListFull, services.channelAkick("#onyx", "alice", "overflow!*@*", .add, "overflow", &scratch));
        var live = svc_akick.AkickStore.init(std.testing.allocator);
        defer live.deinit();
        try std.testing.expectError(error.ListFull, services.channelAkickAdd(&live, "#onyx", "alice", "overflow!*@*", "overflow", 17, &scratch));
        try std.testing.expectError(error.Duplicate, services.channelAkickAdd(&live, "#onyx", "alice", "bad!*@*", "replacement", 17, &scratch));
        try std.testing.expectEqual(@as(usize, 0), live.channels.count());
    }
    {
        var store = try openTestStore(tmp, "akick-durable-admission.wal");
        defer store.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var entries: [svc_akick.default_max_per_channel]AkickInfo = undefined;
        const reopened = try services.channelAkickList("#onyx", "alice", &entries);
        try std.testing.expectEqual(svc_akick.default_max_per_channel, reopened.len);
        var scratch: [record_max]u8 = undefined;
        const original = try services.channelAkick("#onyx", "alice", "Bad!*@*", .query, "", &scratch);
        try std.testing.expectEqualStrings("original", original.akick.reason.asSlice());
        try std.testing.expectError(error.NotFound, services.channelAkick("#onyx", "alice", "overflow!*@*", .query, "", &scratch));
    }
}

test "channel AKICK atomic ambiguous IO retains live rules and resolves only on reopen" {
    const cases = [_]struct {
        name: []const u8,
        fault: store_mod.PreparedIoFault,
        candidate_replays: bool,
    }{
        .{ .name = "akick-atomic-write-failed.wal", .fault = .{ .write = .failed }, .candidate_replays = false },
        .{ .name = "akick-atomic-write-short.wal", .fault = .{ .write = .short }, .candidate_replays = false },
        .{ .name = "akick-atomic-sync.wal", .fault = .{ .sync = true }, .candidate_replays = true },
    };
    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var store = try openTestStore(tmp, case.name);
            defer store.deinit();
            var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
            var live = svc_akick.AkickStore.init(std.testing.allocator);
            defer live.deinit();
            var scratch: [record_max]u8 = undefined;
            _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
            _ = try services.registerChannel("#onyx", "alice", &scratch);
            _ = try services.channelAkickAdd(&live, "#onyx", "alice", "original!*@*", "original", 17, &scratch);
            const next_seq = store.next_seq;
            const change_count = store.changeCount();
            const original_mask = live.list("#onyx")[0].mask.ptr;
            store.setPreparedIoFault(case.fault);
            try std.testing.expectError(error.IoAmbiguous, services.channelAkickAdd(&live, "#onyx", "alice", "candidate!*@*", "candidate", 22, &scratch));
            try std.testing.expect(store.preparedWritesPoisoned());
            try std.testing.expectEqual(next_seq, store.next_seq);
            try std.testing.expectEqual(change_count, store.changeCount());
            try std.testing.expectEqual(@as(usize, 1), live.count("#onyx"));
            try std.testing.expectEqual(original_mask, live.list("#onyx")[0].mask.ptr);
            try std.testing.expectEqualStrings("original", live.list("#onyx")[0].reason);
            try std.testing.expectEqualStrings("alice", live.list("#onyx")[0].setter);
            try std.testing.expectEqual(@as(i64, 17), live.list("#onyx")[0].added_at_ms);
            try std.testing.expectError(error.NotFound, services.channelAkick("#onyx", "alice", "candidate!*@*", .query, "", &scratch));
            store.setPreparedIoFault(.{});
            try std.testing.expectError(error.StorePoisoned, services.channelAkickAdd(&live, "#onyx", "alice", "retry!*@*", "blocked", 23, &scratch));
            try std.testing.expectError(error.StorePoisoned, services.channelAkick("#onyx", "alice", "retry!*@*", .add, "blocked", &scratch));
        }
        {
            var reopened = try openTestStore(tmp, case.name);
            defer reopened.deinit();
            var services = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
            var scratch: [record_max]u8 = undefined;
            const original = try services.channelAkick("#onyx", "alice", "original!*@*", .query, "", &scratch);
            try std.testing.expectEqualStrings("original", original.akick.reason.asSlice());
            if (case.candidate_replays) {
                const candidate = try services.channelAkick("#onyx", "alice", "candidate!*@*", .query, "", &scratch);
                try std.testing.expectEqualStrings("candidate", candidate.akick.reason.asSlice());
                try std.testing.expectEqualStrings("alice", candidate.akick.setter.asSlice());
            } else {
                try std.testing.expectError(error.NotFound, services.channelAkick("#onyx", "alice", "candidate!*@*", .query, "", &scratch));
            }
            try std.testing.expectError(error.NotFound, services.channelAkick("#onyx", "alice", "retry!*@*", .query, "", &scratch));
            var entries: [3]AkickInfo = undefined;
            const rows = try services.channelAkickList("#onyx", "alice", &entries);
            try std.testing.expectEqual(@as(usize, if (case.candidate_replays) 2 else 1), rows.len);
        }
    }
}

test "confirmAccountEmail locks and purges durable challenge after 5 failed attempts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var scratch: [record_max]u8 = undefined;

    {
        var store = try openTestStore(tmp, "verify-lockout.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
        try services.setAccountEmailPending("alice", "alice@example.test", "secret-tok", 100, &scratch);

        var i: usize = 0;
        while (i < 4) : (i += 1) {
            try std.testing.expectEqual(EmailVerifyResult.bad_token, try services.confirmAccountEmail("alice", "wrong-tok", 101 + i, &scratch));
        }
    }

    // Reopen across restart: attempts=4 persisted, so the 5th bad attempt locks and purges.
    {
        var store = try openTestStore(tmp, "verify-lockout.wal");
        defer store.deinit();
        var services = Services.init(&store, null);
        try std.testing.expectEqual(EmailVerifyResult.locked, try services.confirmAccountEmail("alice", "wrong-tok", 106, &scratch));
        // Even supplying the real token afterwards returns .no_pending (challenge purged).
        try std.testing.expectEqual(EmailVerifyResult.no_pending, try services.confirmAccountEmail("alice", "secret-tok", 107, &scratch));
        const info = try services.accountInfo("alice");
        try std.testing.expect(!info.account_info.email_verified);
    }
}

test "dropAccount purges all secondary credentials atomically and rejects suspended/forbidden/poisoned accounts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-drop-complete.wal");
    defer store.deinit();
    var scram = ScramStore.initWithIterationsForTesting(std.testing.allocator, scram_store_mod.min_iterations);
    defer scram.deinit();
    var binds = certfp_bind_mod.CertfpBindStore.init(std.testing.allocator);
    defer binds.deinit();
    var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    services.attachScramStore(&scram);
    services.attachCertfpBinds(&binds);
    scram.setLoader(services.scramLoader());

    var scratch: [record_max]u8 = undefined;
    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    _ = try services.registerAccount("bob", "another horse battery staple", &scratch);

    const fp_alice = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const fp_bob = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    try services.bindCertfp("alice", fp_alice);
    try services.bindCertfp("bob", fp_bob);

    const cose = [_]u8{ 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01 };
    try services.webauthnBind("alice", "credAlice1", &cose, 1, "alice-key", 1_700_000_000);
    try services.webauthnBind("bob", "credBob1", &cose, 1, "bob-key", 1_700_000_000);
    try services.totpSecretPut("alice", "JBSWY3DPEHPK3PXP");
    try services.recoveryCodesReplace("alice", &.{ "CODEONE111", "CODETWO222" });
    try services.setAccountEmailPending("alice", "alice@example.test", "tok12345", 100, &scratch);
    try services.appendLoginAudit("alice", .{ .at_ms = 500, .mechanism = .password, .tls = .tls });
    const issued = try services.issueSessionToken("alice", 1000);

    // Suspended and forbidden accounts cannot self-DROP, nor authenticate via recovery/passkey.
    _ = try services.setAccountSuspended("alice", true, &scratch);
    try std.testing.expectError(error.AuthFailed, services.dropAccount("alice", "correct horse battery staple"));
    try std.testing.expectError(error.AuthFailed, services.recoveryCodeConsume("alice", "CODEONE111"));
    var cred: Services.WebauthnCredential = .{};
    try std.testing.expectError(error.AuthFailed, services.webauthnLookup("credAlice1", &cred));
    try std.testing.expectError(error.AuthFailed, services.notePasskeyAuthentication("alice", &scratch));
    try std.testing.expectEqual(@as(usize, 2), services.recoveryCodesRemaining("alice"));
    _ = try services.setAccountSuspended("alice", false, &scratch);

    _ = try services.setAccountForbidden("alice", true, &scratch);
    try std.testing.expectError(error.AuthFailed, services.dropAccount("alice", "correct horse battery staple"));
    try std.testing.expectError(error.AuthFailed, services.recoveryCodeConsume("alice", "CODEONE111"));
    try std.testing.expectError(error.AuthFailed, services.webauthnLookup("credAlice1", &cred));
    try std.testing.expectError(error.AuthFailed, services.notePasskeyAuthentication("alice", &scratch));
    try std.testing.expectEqual(@as(usize, 2), services.recoveryCodesRemaining("alice"));
    _ = try services.setAccountForbidden("alice", false, &scratch);

    // Drop alice cleanly.
    _ = try services.dropAccount("alice", "correct horse battery staple");

    // All credentials and secondary state for alice must be gone in RAM and durable store.
    try std.testing.expect(!services.accountIsRegistered("alice"));
    try std.testing.expect(services.accountForCertfp(fp_alice) == null);
    try std.testing.expect(binds.accountForFingerprint(fp_alice) == null);
    try std.testing.expect(scram.lookup("alice") == null);
    try std.testing.expect(scram.resolve("alice") == null);
    var tok_out: [account_max]u8 = undefined;
    try std.testing.expect(services.validateSessionToken("alice", issued.tokenSlice(), 1001, &tok_out) == null);
    var totp_out: [Services.totp_secret_max]u8 = undefined;
    try std.testing.expect(services.totpSecretGet("alice", &totp_out) == null);
    try std.testing.expectEqual(@as(usize, 0), services.recoveryCodesRemaining("alice"));
    try std.testing.expectError(error.AuthFailed, services.recoveryCodeConsume("alice", "CODEONE111"));
    try std.testing.expectError(error.NotFound, services.webauthnLookup("credAlice1", &cred));
    try std.testing.expectEqual(EmailVerifyResult.no_pending, try services.confirmAccountEmail("alice", "tok12345", 101, &scratch));
    var audit_out: [4]LoginAuditEntry = undefined;
    try std.testing.expectEqual(@as(usize, 0), (try services.copyLoginAudit("alice", &audit_out)).len);

    // Bob's credentials must remain untouched.
    try std.testing.expectEqualStrings("bob", services.accountForCertfp(fp_bob).?);
    try services.webauthnLookup("credBob1", &cred);
    try std.testing.expectEqualStrings("bob", cred.account());

    // Re-registering alice must not inherit any prior credentials, 2FA, or session token.
    _ = try services.registerAccount("alice", "brand new password phrase", &scratch);
    try std.testing.expect(services.accountForCertfp(fp_alice) == null);
    try std.testing.expect(services.validateSessionToken("alice", issued.tokenSlice(), 1002, &tok_out) == null);
    try std.testing.expect(services.totpSecretGet("alice", &totp_out) == null);
    try std.testing.expectEqual(@as(usize, 0), services.recoveryCodesRemaining("alice"));
    try std.testing.expectError(error.NotFound, services.webauthnLookup("credAlice1", &cred));

    // Poisoned store must fail closed on dropAccount.
    var plan = try store.prepareBatch(&.{.{ .family = .props, .kind = .put, .key = "poison:drop", .value = "x" }});
    defer plan.abort();
    store.setPreparedIoFault(.{ .sync = true });
    try std.testing.expectError(error.IoAmbiguous, plan.commit());
    store.setPreparedIoFault(.{});
    try std.testing.expectError(error.StorePoisoned, services.dropAccount("alice", "brand new password phrase"));
}

test "changeAccountPassword revokes session tokens atomically and rejects poisoned/suspended stores" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-changepass.wal");
    defer store.deinit();
    var scram = ScramStore.initWithIterationsForTesting(std.testing.allocator, scram_store_mod.min_iterations);
    defer scram.deinit();
    var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    services.attachScramStore(&scram);
    scram.setLoader(services.scramLoader());

    var scratch: [record_max]u8 = undefined;
    _ = try services.registerAccount("alice", "old password phrase", &scratch);
    const tok = try services.issueSessionToken("alice", 1000);
    var out: [account_max]u8 = undefined;
    try std.testing.expectEqualStrings("alice", services.validateSessionToken("alice", tok.tokenSlice(), 1001, &out).?);

    // Suspended accounts cannot change password.
    _ = try services.setAccountSuspended("alice", true, &scratch);
    try std.testing.expectError(error.AuthFailed, services.changeAccountPassword("alice", "old password phrase", "new password phrase", &scratch));
    _ = try services.setAccountSuspended("alice", false, &scratch);

    // Successful password change revokes the previously issued SASL session token.
    try services.changeAccountPassword("alice", "old password phrase", "new password phrase", &scratch);
    try std.testing.expect(services.validateSessionToken("alice", tok.tokenSlice(), 1002, &out) == null);
    _ = try services.identifyAccount("alice", "new password phrase");
    try std.testing.expect(scram.lookup("alice") != null);

    // Poisoned store must fail closed.
    var plan = try store.prepareBatch(&.{.{ .family = .props, .kind = .put, .key = "poison:chg", .value = "x" }});
    defer plan.abort();
    store.setPreparedIoFault(.{ .sync = true });
    try std.testing.expectError(error.IoAmbiguous, plan.commit());
    store.setPreparedIoFault(.{});
    try std.testing.expectError(error.StorePoisoned, services.changeAccountPassword("alice", "new password phrase", "third password phrase", &scratch));
}

test "stale SCRAM or session-token state fails closed when .accounts row is absent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try openTestStore(tmp, "services-stale-absent.wal");
    defer store.deinit();
    var scram = ScramStore.initWithIterationsForTesting(std.testing.allocator, scram_store_mod.min_iterations);
    defer scram.deinit();
    var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    services.attachScramStore(&scram);
    scram.setLoader(services.scramLoader());

    var scratch: [record_max]u8 = undefined;
    _ = try services.registerAccount("alice", "stale cred test phrase", &scratch);
    const tok = try services.issueSessionToken("alice", 1000);
    const rec = scram.lookup("alice") orelse return error.TestUnexpectedResult;
    const fp = sasl.fingerprintScramCredential(.sha256, rec.salt, rec.iterations, &rec.stored_key, &rec.server_key) orelse return error.TestUnexpectedResult;

    // Control: while .accounts/alice exists, both SCRAM fingerprint and session token succeed.
    try std.testing.expect(services.scramCredentialMatches("alice", fp));
    var out: [account_max]u8 = undefined;
    try std.testing.expectEqualStrings("alice", services.validateSessionToken("alice", tok.tokenSlice(), 1001, &out).?);

    // Delete ONLY .accounts/alice directly, leaving stale SCRAM and session-token .props entries.
    var del_acct = try store.prepareBatch(&.{.{ .family = .accounts, .kind = .delete, .key = "alice" }});
    defer del_acct.abort();
    try del_acct.commit();

    try std.testing.expect(scram.lookup("alice") != null);
    try std.testing.expect(!services.scramCredentialMatches("alice", fp));
    try std.testing.expect(services.validateSessionToken("alice", tok.tokenSlice(), 1001, &out) == null);
}

test "Argon2id A3 account registration, legacy A1/A2 transparent rehash, SCRAM upgrade, and proof invalidation" {
    try std.testing.expectEqual(@as(u32, 64 * 1024), production_argon2_params.m);
    try std.testing.expectEqual(@as(u32, 2), production_argon2_params.t);
    try std.testing.expectEqual(@as(u32, 1), production_argon2_params.p);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var scratch: [record_max]u8 = undefined;
    {
        var store = try openTestStore(tmp, "services-argon2-a3.wal");
        defer store.deinit();
        var scram = ScramStore.initWithIterationsForTesting(std.testing.allocator, scram_store_mod.min_iterations);
        defer scram.deinit();
        var services = Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        services.attachScramStore(&scram);
        scram.setLoader(services.scramLoader());

        // New registration stores A3|$argon2id$...
        _ = try services.registerAccount("carol", "correct horse battery staple", &scratch);
        const carol_raw = store.family(.accounts).get("carol").?;
        try std.testing.expect(std.mem.startsWith(u8, carol_raw, "A3|carol|$argon2id$"));
        _ = try services.identifyAccount("carol", "correct horse battery staple");
        try std.testing.expectError(error.AuthFailed, services.identifyAccount("carol", "wrong password value"));

        // Seed legacy A1 and A2 PBKDF2 records directly in the store.
        const salt_a1: [salt_len]u8 = @splat(0x11);
        var hash_a1: [hash_len]u8 = undefined;
        try hashPassword(&hash_a1, "legacy password one", &salt_a1, 1);
        const salt_a1_hex = std.fmt.bytesToHex(salt_a1, .lower);
        const hash_a1_hex = std.fmt.bytesToHex(hash_a1, .lower);
        var legacy_buf: [record_max]u8 = undefined;
        const a1_row = try std.fmt.bufPrint(&legacy_buf, "A1|alice|{s}|{s}|0|alice@example.test", .{ &salt_a1_hex, &hash_a1_hex });
        try store.family(.accounts).put("alice", a1_row);

        const salt_a2: [salt_len]u8 = @splat(0x22);
        var hash_a2: [hash_len]u8 = undefined;
        try hashPassword(&hash_a2, "legacy password two", &salt_a2, 1);
        const salt_a2_hex = std.fmt.bytesToHex(salt_a2, .lower);
        const hash_a2_hex = std.fmt.bytesToHex(hash_a2, .lower);
        const a2_row = try std.fmt.bufPrint(&legacy_buf, "A2|bob|{s}|{s}|0|bob@example.test|true", .{ &salt_a2_hex, &hash_a2_hex });
        try store.family(.accounts).put("bob", a2_row);

        // First login authenticates A1 and A2, transparently rehashes to A3,
        // and backfills missing SCRAM (both SHA-256 and SHA-512).
        var proof: PasswordVerifierProof = .{};
        _ = try services.identifyAccountForAttachment("alice", "legacy password one", &proof);
        const alice_after = store.family(.accounts).get("alice").?;
        try std.testing.expect(std.mem.startsWith(u8, alice_after, "A3|alice|$argon2id$"));
        try std.testing.expect(services.passwordAttachmentProofMatches("alice", proof));
        try std.testing.expect(scram.lookup("alice") != null);
        try std.testing.expect(scram.lookup512("alice") != null);

        _ = try services.identifyAccount("bob", "legacy password two");
        const bob_after = store.family(.accounts).get("bob").?;
        try std.testing.expect(std.mem.startsWith(u8, bob_after, "A3|bob|$argon2id$"));
        try std.testing.expect(std.mem.endsWith(u8, bob_after, "|bob@example.test|true"));
        try std.testing.expect(scram.lookup512("bob") != null);

        // Changing password rotates the A3 PHC hash and invalidates the proof.
        try services.changeAccountPassword("alice", "legacy password one", "brand new secret phrase", &scratch);
        try std.testing.expect(!services.passwordAttachmentProofMatches("alice", proof));
        try std.testing.expectError(error.AuthFailed, services.identifyAccount("alice", "legacy password one"));
    }

    // Cold reopen confirms upgraded A3 records and SCRAM rows persist cleanly.
    var reopened = try openTestStore(tmp, "services-argon2-a3.wal");
    defer reopened.deinit();
    var cold_scram = ScramStore.initWithIterationsForTesting(std.testing.allocator, scram_store_mod.min_iterations);
    defer cold_scram.deinit();
    var cold = Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
    cold.attachScramStore(&cold_scram);
    cold_scram.setLoader(cold.scramLoader());
    _ = try cold.identifyAccount("alice", "brand new secret phrase");
    _ = try cold.identifyAccount("bob", "legacy password two");
    _ = try cold.identifyAccount("carol", "correct horse battery staple");
    try std.testing.expect(cold_scram.resolve512("alice") != null);
    try std.testing.expect(cold_scram.resolve512("bob") != null);
}
