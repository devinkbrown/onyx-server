// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Standalone next-major ML-DSA credential rotation registry.
//!
//! The registry owns its configured service scope and trust anchor. It keeps
//! at most one active, staged, and draining credential. Pins are fixed-size,
//! single-use leases: each binds a generation, owner, role, name, SNI, scheme,
//! digest kind, certificate fingerprint, and monotonic deadline. No pin holds
//! a borrowed leaf slice; `pin` copies the DER into caller storage.

const std = @import("std");
const onyx_server = @import("onyx_server");
const credential = @import("armor_mldsa_credential.zig");
const revocation = @import("armor_mldsa_revocation.zig");

const x509 = onyx_server.crypto.x509;
const x509_verify = onyx_server.crypto.x509_verify;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const tls_cert_message = onyx_server.proto.tls_cert_message;

pub const Role = credential.Role;
pub const Digest = credential.Digest;
pub const Identity = credential.Identity;
pub const CertificateVerify = tls_cert_message.CertificateVerify;
pub const GenerationId = u64;
pub const PinId = u64;
pub const OwnerId = u64;

/// Fixed table bounds keep pin and withdrawal bookkeeping allocation-free.
pub const max_pins = 8;
pub const max_withdrawn = 16;
pub const max_dns_name_len = 253;

pub const DigestKind = enum { sha256, sha384 };

pub const PinRequest = struct {
    owner: OwnerId,
    role: Role,
    name: []const u8,
    sni: []const u8,
    scheme: SignatureScheme,
    digest_kind: DigestKind,
    monotonic_deadline: u64,
};

pub const Pinned = struct {
    id: PinId,
    generation: GenerationId,
    /// Exact number of bytes copied to the caller's leaf buffer.
    leaf_len: usize,
};

pub const SignRequest = struct {
    pin_id: PinId,
    owner: OwnerId,
    role: Role,
    name: []const u8,
    sni: []const u8,
    scheme: SignatureScheme,
    digest: Digest,
};

const Slot = struct {
    id: GenerationId,
    /// Stable allocation: moving a Slot never copies a live private seed.
    value: *credential.Credential,
};

const Pin = struct {
    id: PinId,
    generation: GenerationId,
    owner: OwnerId,
    scheme: SignatureScheme,
    role: Role,
    name_len: u16,
    name: [max_dns_name_len]u8,
    sni_len: u16,
    sni: [max_dns_name_len]u8,
    fingerprint: [32]u8,
    digest_kind: DigestKind,
    monotonic_deadline: u64,
};

var global_id_source: std.atomic.Value(u64) = .init(1);

/// IDs are process-wide and never wrap or reuse, so a PinId cannot alias in a
/// second registry even when the owner and generation number look the same.
fn nextId() error{IdExhausted}!u64 {
    var current = global_id_source.load(.monotonic);
    while (true) {
        if (current == std.math.maxInt(u64)) return error.IdExhausted;
        if (global_id_source.cmpxchgWeak(current, current + 1, .monotonic, .monotonic) == null)
            return current;
        current = global_id_source.load(.monotonic);
    }
}

pub const Registry = struct {
    allocator: std.mem.Allocator,
    _identity: Identity,
    _expected_server_sni: []u8,
    _anchor_der: []u8,
    _crl_status: ?revocation.Status = null,
    _crl_floor: u160 = 0,
    _crl_required: bool = false,
    _crl_blocked: bool = false,
    active: ?Slot = null,
    staged: ?Slot = null,
    draining: ?Slot = null,
    pins: [max_pins]?Pin = @splat(null),
    withdrawn_fingerprints: [max_withdrawn]?[32]u8 = @splat(null),
    withdrawal_saturated: bool = false,

    /// Build an owned immutable service scope and trust root. The anchor is
    /// parsed, checked for its CA/key-usage profile, and verified self-signed.
    pub fn init(
        allocator: std.mem.Allocator,
        identity: Identity,
        expected_server_sni: []const u8,
        anchor_der: []const u8,
        now: i64,
    ) !Registry {
        try validateConfig(identity, expected_server_sni, anchor_der, now);

        const owned_name = try allocator.dupe(u8, identity.dns);
        errdefer allocator.free(owned_name);
        const owned_sni = try allocator.dupe(u8, expected_server_sni);
        errdefer allocator.free(owned_sni);
        const owned_anchor = try allocator.dupe(u8, anchor_der);
        errdefer allocator.free(owned_anchor);

        return .{
            .allocator = allocator,
            ._identity = .{ .role = identity.role, .dns = owned_name, .scheme = identity.scheme },
            ._expected_server_sni = owned_sni,
            ._anchor_der = owned_anchor,
        };
    }

    /// Deinitialize all credentials, pins, and owned configuration.
    pub fn deinit(self: *Registry) void {
        self.clearAllPins();
        if (self._crl_status) |*status| status.deinit();
        self._crl_status = null;
        self.destroySlot(&self.active);
        self.destroySlot(&self.staged);
        self.destroySlot(&self.draining);
        for (&self.withdrawn_fingerprints) |*entry| {
            if (entry.*) |*fingerprint| std.crypto.secureZero(u8, fingerprint);
            entry.* = null;
        }
        self.allocator.free(self._identity.dns);
        self.allocator.free(self._expected_server_sni);
        self.allocator.free(self._anchor_der);
        self._identity.dns = &.{};
        self._expected_server_sni = &.{};
        self._anchor_der = &.{};
    }

    /// Install or refresh the required direct-issuer CRL. The operator floor
    /// advances before any validation and never decreases after a failed try.
    /// A failed install blocks registry use and clears every outstanding pin;
    /// a successful refresh withdraws only the generations listed as revoked.
    pub fn installCrl(self: *Registry, crl_der: []const u8, min_number: u160, now: i64) !void {
        self._crl_required = true;
        self._crl_floor = @max(self._crl_floor, min_number);
        self._crl_blocked = true;
        errdefer self.clearAllPins();

        var candidate = try revocation.Status.init(self.allocator, self._anchor_der, crl_der, self._crl_floor, now);
        var candidate_owned = true;
        errdefer if (candidate_owned) candidate.deinit();

        if (self._crl_status) |current| {
            if (candidate.number <= current.number) return error.CrlNumberTooLow;
            if (candidate.this_update < current.this_update or candidate.next_update < current.next_update)
                return error.CrlUpdateRollback;
        }

        var revoked_ids: [3]GenerationId = undefined;
        var revoked_count: usize = 0;
        inline for (.{ self.active, self.staged, self.draining }) |entry| {
            if (entry) |slot| {
                candidate.checkAt(slot.value.leaf_der, now) catch |err| switch (err) {
                    error.WithdrawnCredential => {
                        revoked_ids[revoked_count] = slot.id;
                        revoked_count += 1;
                    },
                    else => return err,
                };
            }
        }

        if (self._crl_status) |*status| status.deinit();
        self._crl_status = candidate;
        candidate_owned = false;
        self._crl_blocked = false;
        for (revoked_ids[0..revoked_count]) |id| self.withdraw(id) catch unreachable;
    }

    /// Record an issuer-CRL acquisition failure without dropping the last
    /// accepted snapshot. The registry remains required and blocked until a
    /// later authenticated CRL meets the retained operator floor.
    pub fn rejectCrl(self: *Registry, min_number: u160) void {
        self._crl_required = true;
        self._crl_floor = @max(self._crl_floor, min_number);
        self._crl_blocked = true;
        self.clearAllPins();
    }

    /// Number in the retained authenticated snapshot, including while a bad
    /// refresh is blocking use. Null means no CRL has ever been accepted.
    pub fn installedCrlNumber(self: *const Registry) ?u160 {
        if (self._crl_status) |status| return status.number;
        return null;
    }

    /// Exclusive wall-clock boundary for scheduling a replacement. A
    /// retained snapshot alone never grants permission to pin or sign.
    pub fn installedCrlNextUpdate(self: *const Registry) ?i64 {
        if (self._crl_status) |*status| return status.next_update;
        return null;
    }

    /// Validate a candidate credential before publishing it as staged.
    /// `key_info` is consumed and wiped on every path. The leaf DER is borrowed
    /// only for the duration of this call; Credential owns its accepted copy.
    pub fn stage(self: *Registry, leaf_der: []const u8, key_info: []u8, now: i64) !GenerationId {
        defer std.crypto.secureZero(u8, key_info);

        try self.requireCrlCurrent(now);
        try self.checkCredentialStatus(leaf_der, now);
        if (self.staged != null) return error.StagedGenerationExists;
        if (self.withdrawal_saturated) return error.WithdrawalDenylistFull;
        if (leaf_der.len == 0) return error.EmptyCertificate;
        if (leaf_der.len > x509.MaxDerLen) return error.CertificateTooLarge;

        const candidate = try self.allocator.create(credential.Credential);
        candidate.* = .{};
        errdefer self.allocator.destroy(candidate);
        errdefer candidate.deinit();
        try candidate.init(self.allocator, self._identity, self._anchor_der, leaf_der, key_info, now);

        if (self.isWithdrawn(&candidate.fingerprint)) return error.WithdrawnCredential;
        if (self.hasFingerprint(&candidate.fingerprint)) return error.DuplicateCredential;
        if (!hasWithdrawalCapacity(self.withdrawnCount(), self.liveSlotCount() + 1))
            return error.WithdrawalCapacityReserved;

        const id = try nextId();
        self.staged = .{ .id = id, .value = candidate };
        return id;
    }

    /// Atomically promote the staged generation. The prior draining generation
    /// is released only when it has no live pins; a pinned older generation
    /// blocks activation and remains available to its existing handshakes.
    pub fn activate(self: *Registry, id: GenerationId, now: i64) !void {
        try self.requireCrlCurrent(now);
        const candidate = if (self.staged) |*slot| blk: {
            if (slot.id != id) return error.NotStagedGeneration;
            try slot.value.checkAt(now);
            try self.checkCredentialStatus(slot.value.leaf_der, now);
            break :blk slot;
        } else return error.NotStagedGeneration;

        if (self.draining) |*old| {
            if (self.hasPinsFor(old.id)) return error.DrainingGenerationPinned;
            old.value.deinit();
            self.allocator.destroy(old.value);
            self.draining = null;
        }

        if (self.active) |*old_active| {
            self.draining = old_active.*;
            self.active = null;
        }
        self.active = candidate.*;
        self.staged = null;
    }

    /// Return to the retained predecessor. Only the current draining slot is a
    /// predecessor; a withdrawn or already released generation cannot return.
    pub fn rollback(self: *Registry, id: GenerationId, now: i64) !void {
        try self.requireCrlCurrent(now);
        const predecessor = if (self.draining) |*slot| blk: {
            if (slot.id != id) return error.NotRetainedPredecessor;
            try slot.value.checkAt(now);
            try self.checkCredentialStatus(slot.value.leaf_der, now);
            break :blk slot;
        } else return error.NotRetainedPredecessor;

        if (self.active) |*current| {
            const old_current = current.*;
            self.active = predecessor.*;
            self.draining = old_current;
        } else {
            self.active = predecessor.*;
            self.draining = null;
        }
    }

    /// Withdraw one known generation. Stage reserves denylist capacity for all
    /// live generations. If an impossible saturated state is encountered, the
    /// target is still removed and future staging remains fail-closed.
    pub fn withdraw(self: *Registry, id: GenerationId) !void {
        const slot = self.findSlot(id) orelse return error.UnknownGeneration;
        const fingerprint = slot.value.fingerprint;
        var already_denied = false;
        var free_index: ?usize = null;
        for (self.withdrawn_fingerprints, 0..) |entry, index| {
            if (entry) |stored| {
                if (std.mem.eql(u8, &stored, &fingerprint)) already_denied = true;
            } else if (free_index == null) {
                free_index = index;
            }
        }
        if (!already_denied and free_index == null) self.withdrawal_saturated = true;

        if (!already_denied and free_index != null) self.withdrawn_fingerprints[free_index.?] = fingerprint;
        self.invalidateGenerationPins(id);
        if (self.active) |active| {
            if (active.id == id) {
                self.destroySlot(&self.active);
                return;
            }
        }
        if (self.staged) |staged| {
            if (staged.id == id) {
                self.destroySlot(&self.staged);
                return;
            }
        }
        if (self.draining) |draining| {
            if (draining.id == id) self.destroySlot(&self.draining);
        }
    }

    /// Pin the active generation and copy its leaf DER into caller storage.
    /// Expired entries are reaped before owner/capacity checks.
    pub fn pin(
        self: *Registry,
        request: PinRequest,
        wall_now: i64,
        monotonic_now: u64,
        leaf_out: []u8,
    ) !Pinned {
        _ = self.reapExpired(monotonic_now);
        try self.requireCrlCurrent(wall_now);
        try self.checkScope(request.role, request.name, request.sni, request.scheme);
        if (request.monotonic_deadline <= monotonic_now) return error.InvalidDeadline;

        const active = if (self.active) |*slot| slot else return error.NoActiveGeneration;
        try active.value.checkAt(wall_now);
        if (leaf_out.len < active.value.leaf_der.len) return error.CertificateBufferTooSmall;

        var free_index: ?usize = null;
        for (self.pins, 0..) |entry, index| {
            if (entry) |existing| {
                if (existing.owner == request.owner) return error.OwnerAlreadyPinned;
            } else if (free_index == null) {
                free_index = index;
            }
        }
        const index = free_index orelse return error.PinCapacity;
        const id = try nextId();

        var stored_name: [max_dns_name_len]u8 = @splat(0);
        var stored_sni: [max_dns_name_len]u8 = @splat(0);
        @memcpy(stored_name[0..request.name.len], request.name);
        @memcpy(stored_sni[0..request.sni.len], request.sni);
        self.pins[index] = .{
            .id = id,
            .generation = active.id,
            .owner = request.owner,
            .scheme = request.scheme,
            .role = request.role,
            .name_len = @intCast(request.name.len),
            .name = stored_name,
            .sni_len = @intCast(request.sni.len),
            .sni = stored_sni,
            .fingerprint = active.value.fingerprint,
            .digest_kind = request.digest_kind,
            .monotonic_deadline = request.monotonic_deadline,
        };
        @memcpy(leaf_out[0..active.value.leaf_der.len], active.value.leaf_der);
        return .{ .id = id, .generation = active.id, .leaf_len = active.value.leaf_der.len };
    }

    /// Consume a matching pin and sign only the credential's typed TLS
    /// CertificateVerify input. Correct-owner attempts consume the pin even if
    /// a binding was forged; wrong-owner attempts cannot cancel another lease.
    pub fn sign(
        self: *Registry,
        request: SignRequest,
        wall_now: i64,
        monotonic_now: u64,
        signature_out: []u8,
    ) !CertificateVerify {
        const index = self.findPinIndex(request.pin_id) orelse {
            _ = self.reapExpired(monotonic_now);
            return error.PinNotFound;
        };
        const stored = self.pins[index].?;
        if (monotonic_now >= stored.monotonic_deadline) {
            self.clearPin(index);
            _ = self.reapExpired(monotonic_now);
            return error.PinExpired;
        }
        _ = self.reapExpired(monotonic_now);
        if (stored.owner != request.owner) return error.WrongOwner;

        self.clearPin(index);
        if (!self.matchesPin(stored, request)) return error.PinBindingMismatch;
        try self.requireCrlCurrent(wall_now);

        const slot = self.findSlot(stored.generation) orelse return error.PinGenerationUnavailable;
        const value = slot.value;
        if (!std.mem.eql(u8, &value.fingerprint, &stored.fingerprint)) return error.PinCredentialMismatch;
        if (value.identity.role != stored.role or value.identity.scheme != stored.scheme or
            !std.mem.eql(u8, value.identity.dns, stored.name[0..stored.name_len]))
            return error.PinCredentialMismatch;
        try self.checkCredentialStatus(value.leaf_der, wall_now);
        try value.checkAt(wall_now);

        const signature_len = try value.signCertificateVerify(request.digest, wall_now, signature_out);
        return .{ .scheme = request.scheme.toInt(), .signature = signature_out[0..signature_len] };
    }

    /// Cancel a pin owned by `owner`. Reaping is explicit and also happens in
    /// pin/sign, so callers can periodically release idle expired entries.
    pub fn cancel(self: *Registry, id: PinId, owner: OwnerId, monotonic_now: u64) !void {
        const index = self.findPinIndex(id) orelse {
            _ = self.reapExpired(monotonic_now);
            return error.PinNotFound;
        };
        const stored = self.pins[index].?;
        if (stored.owner != owner) return error.WrongOwner;
        self.clearPin(index);
        _ = self.reapExpired(monotonic_now);
    }

    /// Release all pins whose deadline has arrived. Returns the number cleared.
    pub fn reapExpired(self: *Registry, monotonic_now: u64) usize {
        var cleared: usize = 0;
        for (self.pins, 0..) |entry, index| {
            if (entry) |pin_record| {
                if (monotonic_now >= pin_record.monotonic_deadline) {
                    self.clearPin(index);
                    cleared += 1;
                }
            }
        }
        return cleared;
    }

    pub fn activeGeneration(self: *const Registry) ?GenerationId {
        return if (self.active) |slot| slot.id else null;
    }

    pub fn stagedGeneration(self: *const Registry) ?GenerationId {
        return if (self.staged) |slot| slot.id else null;
    }

    pub fn drainingGeneration(self: *const Registry) ?GenerationId {
        return if (self.draining) |slot| slot.id else null;
    }

    pub fn scope(self: *const Registry) Identity {
        return self._identity;
    }

    pub fn expectedServerSni(self: *const Registry) []const u8 {
        return self._expected_server_sni;
    }

    /// The immutable direct issuer trust anchor owned by this registry. The
    /// slice remains valid until registry teardown.
    pub fn issuerDer(self: *const Registry) []const u8 {
        return self._anchor_der;
    }

    /// Return the TLS certificate-signature scheme used by the active leaf's
    /// bound direct issuer. Credential admission authenticates both DER values;
    /// this classification only chooses among the server engine's supported
    /// issuer-signature paths.
    pub fn activeIssuerScheme(self: *const Registry) !SignatureScheme {
        const active = self.active orelse return error.NoActiveGeneration;
        if (!active.value.initialized) return error.UninitializedCredential;
        if (self._anchor_der.len == 0) return error.MissingIssuerCertificate;

        const classification = try x509_verify.classifyCertificateSignature(active.value.leaf_der, self._anchor_der);
        const raw_scheme = classification.scheme orelse return error.UnsupportedIssuerSignatureScheme;
        const scheme = SignatureScheme.fromInt(raw_scheme);
        return switch (scheme) {
            .ed25519, .ecdsa_secp256r1_sha256, .mldsa44, .mldsa65, .mldsa87 => scheme,
            else => error.UnsupportedIssuerSignatureScheme,
        };
    }

    fn requireCrlCurrent(self: *const Registry, now: i64) !void {
        if (!self._crl_required) return;
        if (self._crl_blocked) return error.CrlUnavailable;
        const status = self._crl_status orelse return error.CrlUnavailable;
        try status.checkCurrent(now);
    }

    fn checkCredentialStatus(self: *const Registry, leaf_der: []const u8, now: i64) !void {
        if (!self._crl_required) return;
        if (self._crl_blocked) return error.CrlUnavailable;
        const status = self._crl_status orelse return error.CrlUnavailable;
        try status.checkAt(leaf_der, now);
    }

    fn checkScope(self: *const Registry, role: Role, name: []const u8, sni: []const u8, scheme: SignatureScheme) !void {
        if (role != self._identity.role or !std.mem.eql(u8, name, self._identity.dns)) return error.IdentityMismatch;
        if (!std.mem.eql(u8, sni, self._expected_server_sni)) return error.ServerNameMismatch;
        if (scheme != self._identity.scheme) return error.SignatureSchemeMismatch;
    }

    fn matchesPin(self: *const Registry, pin_record: Pin, request: SignRequest) bool {
        _ = self;
        if (pin_record.id != request.pin_id or pin_record.owner != request.owner or
            pin_record.role != request.role or pin_record.scheme != request.scheme or
            pin_record.digest_kind != digestKind(request.digest)) return false;
        return std.mem.eql(u8, pin_record.name[0..pin_record.name_len], request.name) and
            std.mem.eql(u8, pin_record.sni[0..pin_record.sni_len], request.sni);
    }

    fn findPinIndex(self: *const Registry, id: PinId) ?usize {
        for (self.pins, 0..) |entry, index| {
            if (entry) |pin_record| if (pin_record.id == id) return index;
        }
        return null;
    }

    fn hasPinsFor(self: *const Registry, generation: GenerationId) bool {
        for (self.pins) |entry| {
            if (entry) |pin_record| if (pin_record.generation == generation) return true;
        }
        return false;
    }

    fn invalidateGenerationPins(self: *Registry, generation: GenerationId) void {
        for (self.pins, 0..) |entry, index| {
            if (entry) |pin_record| if (pin_record.generation == generation) self.clearPin(index);
        }
    }

    fn clearAllPins(self: *Registry) void {
        for (self.pins, 0..) |entry, index| {
            if (entry != null) self.clearPin(index);
        }
    }

    fn clearPin(self: *Registry, index: usize) void {
        if (self.pins[index]) |*pin_record| std.crypto.secureZero(u8, std.mem.asBytes(pin_record));
        self.pins[index] = null;
    }

    fn hasFingerprint(self: *const Registry, fingerprint: *const [32]u8) bool {
        inline for (.{ self.active, self.staged, self.draining }) |entry| {
            if (entry) |slot| if (std.mem.eql(u8, &slot.value.fingerprint, fingerprint)) return true;
        }
        return false;
    }

    fn isWithdrawn(self: *const Registry, fingerprint: *const [32]u8) bool {
        for (self.withdrawn_fingerprints) |entry| {
            if (entry) |stored| if (std.mem.eql(u8, &stored, fingerprint)) return true;
        }
        return false;
    }

    fn findSlot(self: *Registry, id: GenerationId) ?*Slot {
        if (self.active) |*slot| if (slot.id == id) return slot;
        if (self.staged) |*slot| if (slot.id == id) return slot;
        if (self.draining) |*slot| if (slot.id == id) return slot;
        return null;
    }

    fn destroySlot(self: *Registry, slot: *?Slot) void {
        if (slot.*) |*value| {
            value.value.deinit();
            self.allocator.destroy(value.value);
        }
        slot.* = null;
    }

    fn withdrawnCount(self: *const Registry) usize {
        var count: usize = 0;
        for (self.withdrawn_fingerprints) |entry| if (entry != null) {
            count += 1;
        };
        return count;
    }

    fn liveSlotCount(self: *const Registry) usize {
        return @as(usize, @intFromBool(self.active != null)) +
            @as(usize, @intFromBool(self.staged != null)) +
            @as(usize, @intFromBool(self.draining != null));
    }
};

fn digestKind(digest: Digest) DigestKind {
    return switch (digest) {
        .sha256 => .sha256,
        .sha384 => .sha384,
    };
}

fn validateConfig(identity: Identity, expected_server_sni: []const u8, anchor_der: []const u8, now: i64) !void {
    if (!credential.validDnsName(identity.dns) or !credential.validDnsName(expected_server_sni))
        return error.InvalidServiceScope;
    if (identity.role == .server and !std.mem.eql(u8, identity.dns, expected_server_sni))
        return error.ServerNameMismatch;
    if (!isSupportedSchemeForRole(identity.role, identity.scheme)) return error.UnsupportedSignatureScheme;
    if (anchor_der.len == 0) return error.InvalidTrustAnchor;
    if (anchor_der.len > x509.MaxDerLen) return error.CertificateTooLarge;

    const root = try x509.parse(anchor_der);
    if (!root.basic_constraints_ca or !root.key_usage_present or !root.key_usage_cert_sign or root.eku_present)
        return error.InvalidTrustAnchor;
    const issuer_key = credential.parseIssuerKey(root.spki_der) catch |err| switch (err) {
        error.UnsupportedIssuerKey => return error.InvalidTrustAnchor,
        else => return err,
    };
    if (issuer_key.scheme == .mldsa44 or issuer_key.scheme == .mldsa65 or issuer_key.scheme == .mldsa87)
        credential.requireMldsaKeyUsage(root.tbs_der) catch return error.InvalidTrustAnchor;
    try x509_verify.validateParsedAt(root, now);
    try x509_verify.verifySelfSigned(anchor_der);
}

fn hasWithdrawalCapacity(denied_count: usize, live_slots_after_stage: usize) bool {
    return denied_count <= max_withdrawn and live_slots_after_stage <= max_withdrawn - denied_count;
}

fn isSupportedSchemeForRole(role: Role, scheme: SignatureScheme) bool {
    return scheme == .mldsa44 or scheme == .mldsa65 or scheme == .mldsa87 or
        (role == .server and scheme == .ed25519);
}

test "registry ID source never wraps or reuses identifiers" {
    const first = try nextId();
    const second = try nextId();
    try std.testing.expect(second > first);
}

test "withdrawal capacity is reserved for every live generation before stage" {
    try std.testing.expect(hasWithdrawalCapacity(0, 3));
    try std.testing.expect(hasWithdrawalCapacity(max_withdrawn - 3, 3));
    try std.testing.expect(!hasWithdrawalCapacity(max_withdrawn - 2, 3));
    try std.testing.expect(!hasWithdrawalCapacity(max_withdrawn + 1, 0));
}

test "registry allows Ed25519 only for server credential scope" {
    try std.testing.expectError(
        error.UnsupportedSignatureScheme,
        validateConfig(.{ .role = .client, .dns = "client.armor.test", .scheme = .ed25519 }, "localhost", &.{}, 1_800_000_000),
    );
    try std.testing.expectError(
        error.InvalidTrustAnchor,
        validateConfig(.{ .role = .server, .dns = "localhost", .scheme = .ed25519 }, "localhost", &.{}, 1_800_000_000),
    );
}

test "active issuer scheme classifies only supported signatures from the bound issuer" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const now: i64 = 1_800_000_000;
    const issuer_key = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x61)));
    const leaf_key = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x62)));

    var issuer_buf: [1024]u8 = undefined;
    const issuer_der = try x509_verify.mintEd25519CertExt(
        &issuer_buf,
        "Armor test issuer",
        "Armor test issuer",
        issuer_key.public_key.toBytes(),
        issuer_key,
        now - 1000,
        now + 100_000,
        .{ .is_ca = true },
    );
    var leaf_buf: [1024]u8 = undefined;
    const leaf_der = try x509_verify.mintEd25519CertExt(
        &leaf_buf,
        "Armor test issuer",
        "localhost",
        leaf_key.public_key.toBytes(),
        issuer_key,
        now - 1000,
        now + 100_000,
        .{ .dns_names = &.{"localhost"} },
    );

    var accepted: credential.Credential = .{
        .identity = .{ .role = .server, .dns = "localhost", .scheme = .ed25519 },
        .leaf_der = leaf_der,
        .initialized = true,
    };
    var registry: Registry = undefined;
    registry._anchor_der = &.{};
    registry.active = .{ .id = 1, .value = &accepted };
    try std.testing.expectError(error.MissingIssuerCertificate, registry.activeIssuerScheme());
    registry._anchor_der = issuer_buf[0..issuer_der.len];
    try std.testing.expectEqual(SignatureScheme.ed25519, try registry.activeIssuerScheme());

    var unsupported_leaf_buf: [1024]u8 = undefined;
    @memcpy(unsupported_leaf_buf[0..leaf_der.len], leaf_der);
    const parsed_leaf = try x509.parse(leaf_der);
    const oid_offset = @intFromPtr(parsed_leaf.signature_algorithm_oid.ptr) - @intFromPtr(leaf_der.ptr);
    unsupported_leaf_buf[oid_offset + 2] = 0x71;
    const ed25519_oid_tlv = [_]u8{ 0x06, 0x03, 0x2B, 0x65, 0x70 };
    const tbs_oid_offset = std.mem.indexOf(u8, parsed_leaf.tbs_der, &ed25519_oid_tlv).?;
    const tbs_offset = @intFromPtr(parsed_leaf.tbs_der.ptr) - @intFromPtr(leaf_der.ptr);
    unsupported_leaf_buf[tbs_offset + tbs_oid_offset + 4] = 0x71;
    accepted.leaf_der = unsupported_leaf_buf[0..leaf_der.len];
    try std.testing.expectError(error.UnsupportedIssuerSignatureScheme, registry.activeIssuerScheme());

    registry.active = null;
    try std.testing.expectError(error.NoActiveGeneration, registry.activeIssuerScheme());
}

test {
    std.testing.refAllDecls(revocation);
}
