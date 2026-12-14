// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Mooring S2S secure-channel handshake.
//!
//! This is a compact Noise-IK-shaped AKE for Onyx Server S2S. Ed25519 is the
//! static node identity and signs transport prekeys plus transcripts; X-Wing
//! transport prekeys provide the hybrid KEM entropy. The initiator node id and
//! MeshPass bytes are only present inside encrypted M1.
const std = @import("std");

const hash = @import("hash.zig");
const Secret = @import("secret.zig").Secret;
const sign = @import("sign.zig");
const pq_sign = @import("pq_sign.zig");
const xwing = @import("xwing.zig");
const toml = @import("../proto/toml.zig");
const meshpass = @import("../proto/meshpass.zig");

const Allocator = std.mem.Allocator;
const Blake3 = std.crypto.hash.Blake3;
const ChaCha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Hkdf = hash.HkdfSha256;

pub const NodeId = [20]u8;
pub const RealmId = [32]u8;
pub const RootKey = Secret([32]u8);
pub const ChainKey = Secret([ChaCha.key_length]u8);
pub const Nonce96 = [ChaCha.nonce_length]u8;

pub const protocol_version: u16 = 1;

/// Historic default for the maximum accepted mesh-password length.
pub const default_max_meshpass_len: usize = 4096;

/// Operationally tunable max Mooring mesh-password length accepted in the
/// handshake. Overridable via `[tls].mooring_max_meshpass_len`; defaults
/// preserve prior behavior.
pub var max_meshpass_len: usize = default_max_meshpass_len;

/// Overlay `[tls].mooring_max_meshpass_len` onto the module-level meshpass cap.
/// Absent or zero values leave the current cap unchanged (behavior preserved).
pub fn applyToml(doc: *const toml.Document) void {
    if (doc.getUint("tls.mooring_max_meshpass_len")) |v| {
        if (v != 0) max_meshpass_len = @intCast(v);
    }
}

const magic = "MZTH";
const msg_m1: u8 = 1;
const msg_m2: u8 = 2;
const schema_m1: u16 = 0x3002;
const schema_m2: u16 = 0x3003;
const prekey_domain = "tsumugi-prekey-v1";
const m1_sig_domain = "tsumugi-m1-v1";
const m2_sig_domain = "tsumugi-m2-v1";
const prekey_pq_sig_domain = "tsumugi-prekey-mldsa65-v1";
const m1_pq_sig_domain = "tsumugi-m1-mldsa65-v1";
const m2_pq_sig_domain = "tsumugi-m2-mldsa65-v1";

/// Domain separator for canonical hybrid Ed25519 + ML-DSA-65 trust-root digests.
pub const hybrid_root_domain = "onyx-mooring-hybrid-root-v1\x00";

/// Feature bit advertising hybrid Ed25519 + ML-DSA-65 node authentication.
pub const feature_pq_auth_mldsa65: u128 = 1 << 1;

/// Compute the canonical 32-byte hybrid trust-root digest binding a node's
/// Ed25519 and ML-DSA-65 static public keys:
/// `BLAKE3(hybrid_root_domain || ed25519_pk || pq_pk)`.
pub fn hybridRootDigest(ed25519_pk: sign.PublicKey, pq_pk: pq_sign.PublicKey) [32]u8 {
    var h = Blake3.init(.{});
    h.update(hybrid_root_domain);
    h.update(&ed25519_pk);
    h.update(&pq_pk);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

/// Return true iff `roots` is empty (pinning disabled) or `(ed25519_pk, pq_pk)`
/// matches an entry in `roots` in constant time across all entries.
pub fn pqRootAllowed(roots: []const [32]u8, ed25519_pk: sign.PublicKey, pq_pk: ?pq_sign.PublicKey) bool {
    if (roots.len == 0) return true;
    const pq_key = pq_pk orelse return false;
    const got = hybridRootDigest(ed25519_pk, pq_key);
    var matched: u8 = 0;
    for (roots) |root| {
        matched |= @intFromBool(std.crypto.timing_safe.eql([32]u8, got, root));
    }
    return matched != 0;
}

pub const State = enum { idle, m1_sent, m1_recv, m2_sent, established };

pub const Error = error{
    InvalidState,
    InvalidMessage,
    UnsupportedVersion,
    WrongPrekey,
    RealmMismatch,
    PrekeyExpired,
    IdentityMismatch,
    BadSignature,
    PqAuthRequired,
    AuthFailed,
    DowngradeAttempt,
    NoCommonBands,
    MeshPassTooLarge,
    MeshPassMismatch,
    MeshPassTokenMissing,
    MeshPassTokenInvalid,
    ReplayDetected,
} || Allocator.Error || xwing.Error || sign.SignError || sign.VerifyError || pq_sign.Error || hash.HkdfError;

pub const M1ReplayGuard = struct {
    pub const capacity: usize = 256;
    pub const default_ttl_ms: u64 = 5 * 60 * 1000;

    const Entry = struct {
        digest: [32]u8 = @splat(0),
        seen_at_ms: u64 = 0,
        expires_at_ms: u64 = 0,
        occupied: bool = false,
    };

    entries: [capacity]Entry = @splat(.{}),
    cursor: usize = 0,
    ttl_ms: u64 = default_ttl_ms,

    pub fn contains(self: *const M1ReplayGuard, digest: [32]u8, now_ms: u64) bool {
        for (&self.entries) |*e| {
            if (e.occupied and now_ms <= e.expires_at_ms and std.crypto.timing_safe.eql([32]u8, e.digest, digest)) {
                return true;
            }
        }
        return false;
    }

    pub fn record(self: *M1ReplayGuard, digest: [32]u8, now_ms: u64) void {
        for (&self.entries) |*e| {
            if (!e.occupied or now_ms > e.expires_at_ms) {
                e.* = .{
                    .digest = digest,
                    .seen_at_ms = now_ms,
                    .expires_at_ms = now_ms +| self.ttl_ms,
                    .occupied = true,
                };
                return;
            }
        }
        self.entries[self.cursor] = .{
            .digest = digest,
            .seen_at_ms = now_ms,
            .expires_at_ms = now_ms +| self.ttl_ms,
            .occupied = true,
        };
        self.cursor = (self.cursor + 1) % capacity;
    }
};

pub const Config = struct {
    realm: RealmId,
    supported_bands: u128,
    supported_features: u128 = 0,
    require_pq_auth: bool = false,
    trusted_pq_roots: []const [32]u8 = &.{},
    mesh_pass: []const u8 = &.{},
    meshpass_roots: []const meshpass.TrustRoot = &.{},
    now_ms: u64 = 0,
    m1_replay_guard: ?*M1ReplayGuard = null,
};

pub const Established = struct {
    root_key: RootKey,
    send_key: ChainKey,
    recv_key: ChainKey,
    send_nonce: Nonce96,
    recv_nonce: Nonce96,
    peer_node_id: NodeId,
    /// The peer's authenticated raw Ed25519 signing public key (verified against
    /// `peer_node_id` during the AKE). Used to verify peer-signed artifacts such
    /// as cross-mesh operator grants.
    peer_node_key: sign.PublicKey,
    accepted_bands: u128,
    accepted_features: u128,
    /// MeshPass frame-family rights admitted for this peer. Zero means the peer
    /// was not admitted by a signed MeshPass token and no token-scoped runtime
    /// frame-family policy applies on this link.
    admitted_frame_families: u32 = 0,

    pub fn deinit(self: *Established) void {
        self.root_key.wipe();
        self.send_key.wipe();
        self.recv_key.wipe();
    }

    /// Fixed serialized size of an Established (see `serialize`).
    pub const serialized_len: usize =
        32 + 32 + 32 + // root_key, send_key, recv_key
        @sizeOf(Nonce96) + @sizeOf(Nonce96) + // send_nonce, recv_nonce
        @sizeOf(NodeId) + 32 + // peer_node_id, peer_node_key
        16 + 16 + 4; // accepted_bands, accepted_features (u128 each), admitted_frame_families

    /// Serialize the post-AKE directional secrets + peer identity into `out`
    /// (must be `serialized_len`). Used ONLY by the Helix s2s-link capsule to
    /// resume an established mesh link across a hot upgrade — this hands over the
    /// live record keys, so the buffer is capsule-sealed and never touches disk.
    pub fn serialize(self: *const Established, out: *[serialized_len]u8) void {
        var p: usize = 0;
        const put = struct {
            fn bytes(dst: *[serialized_len]u8, off: *usize, b: []const u8) void {
                @memcpy(dst[off.*..][0..b.len], b);
                off.* += b.len;
            }
        };
        var root_k = self.root_key.declassify();
        defer secureZero(&root_k);
        var send_k = self.send_key.declassify();
        defer secureZero(&send_k);
        var recv_k = self.recv_key.declassify();
        defer secureZero(&recv_k);
        put.bytes(out, &p, &root_k);
        put.bytes(out, &p, &send_k);
        put.bytes(out, &p, &recv_k);
        put.bytes(out, &p, &self.send_nonce);
        put.bytes(out, &p, &self.recv_nonce);
        put.bytes(out, &p, &self.peer_node_id);
        put.bytes(out, &p, &self.peer_node_key);
        std.mem.writeInt(u128, out[p..][0..16], self.accepted_bands, .little);
        p += 16;
        std.mem.writeInt(u128, out[p..][0..16], self.accepted_features, .little);
        p += 16;
        std.mem.writeInt(u32, out[p..][0..4], self.admitted_frame_families, .little);
        p += 4;
        std.debug.assert(p == serialized_len);
    }

    /// Inverse of `serialize`. Reconstructs the Established directly (no AKE).
    pub fn deserialize(in: *const [serialized_len]u8) Established {
        var p: usize = 0;
        const take = struct {
            fn arr(comptime n: usize, src: *const [serialized_len]u8, off: *usize) [n]u8 {
                var a: [n]u8 = undefined;
                @memcpy(&a, src[off.*..][0..n]);
                off.* += n;
                return a;
            }
        };
        var root = take.arr(32, in, &p);
        defer secureZero(&root);
        var send_k = take.arr(32, in, &p);
        defer secureZero(&send_k);
        var recv_k = take.arr(32, in, &p);
        defer secureZero(&recv_k);
        const send_n = take.arr(@sizeOf(Nonce96), in, &p);
        const recv_n = take.arr(@sizeOf(Nonce96), in, &p);
        const peer_id = take.arr(@sizeOf(NodeId), in, &p);
        const peer_key = take.arr(32, in, &p);
        const bands = std.mem.readInt(u128, in[p..][0..16], .little);
        p += 16;
        const features = std.mem.readInt(u128, in[p..][0..16], .little);
        p += 16;
        const admitted_frame_families = std.mem.readInt(u32, in[p..][0..4], .little);
        p += 4;
        return .{
            .root_key = RootKey.init(root),
            .send_key = ChainKey.init(send_k),
            .recv_key = ChainKey.init(recv_k),
            .send_nonce = send_n,
            .recv_nonce = recv_n,
            .peer_node_id = peer_id,
            .peer_node_key = peer_key,
            .accepted_bands = bands,
            .accepted_features = features,
            .admitted_frame_families = admitted_frame_families,
        };
    }

    /// AEAD-seal one post-handshake record with the send direction's key.
    ///
    /// The record nonce is the handshake-derived base `send_nonce` with a 64-bit
    /// little-endian counter mixed (added) into its low 8 bytes — `counter`
    /// strictly increments per record so no (key, nonce) pair is ever reused.
    /// Writes `pt.len + tag_length` bytes into `out` (which must be exactly that
    /// long) and never mutates session state.
    pub fn sealRecord(self: *const Established, counter: u64, aad: []const u8, pt: []const u8, out: []u8) void {
        std.debug.assert(out.len == pt.len + ChaCha.tag_length);
        const nonce = recordNonce(self.send_nonce, counter);
        var key: [ChaCha.key_length]u8 = self.send_key.declassify();
        defer secureZero(&key);
        ChaCha.encrypt(out[0..pt.len], out[pt.len..][0..ChaCha.tag_length], pt, aad, nonce, key);
    }

    /// AEAD-open one post-handshake record with the recv direction's key. The
    /// nonce derivation mirrors `sealRecord` against `recv_nonce`. Returns
    /// `error.AuthFailed` on tag mismatch (tamper / desync) without writing any
    /// plaintext; `out` must be exactly `ct.len` bytes.
    pub fn openRecord(self: *const Established, counter: u64, aad: []const u8, ct: []const u8, tag: [ChaCha.tag_length]u8, out: []u8) error{AuthFailed}!void {
        std.debug.assert(out.len == ct.len);
        const nonce = recordNonce(self.recv_nonce, counter);
        var key: [ChaCha.key_length]u8 = self.recv_key.declassify();
        defer secureZero(&key);
        ChaCha.decrypt(out, ct, tag, aad, nonce, key) catch return error.AuthFailed;
    }
};

/// Mix a per-record counter into a base 96-bit nonce: add the 64-bit LE counter
/// into the low 8 bytes (wrapping), leaving the high 4 bytes from the base. The
/// base nonces are independent per direction, so initiator and responder never
/// collide for a given counter.
fn recordNonce(base: Nonce96, counter: u64) Nonce96 {
    var nonce = base;
    const low = std.mem.readInt(u64, nonce[0..8], .little);
    std.mem.writeInt(u64, nonce[0..8], low +% counter, .little);
    return nonce;
}

pub const SignedPrekey = struct {
    realm: RealmId,
    node_key: sign.PublicKey,
    node_id: NodeId,
    prekey_id: u64,
    public_key: xwing.PublicKey,
    not_before_ms: u64,
    not_after_ms: u64,
    usage_bits: u16,
    supported_bands: u128,
    supported_features: u128,
    sig: sign.Signature,
    pq_public_key: ?pq_sign.PublicKey = null,
    pq_sig: ?pq_sign.Signature = null,

    pub fn create(
        node: *const sign.KeyPair,
        kem: *const xwing.KeyPair,
        realm: RealmId,
        prekey_id: u64,
        now_ms: u64,
        ttl_ms: u64,
        usage_bits: u16,
        supported_bands: u128,
        supported_features: u128,
    ) Error!SignedPrekey {
        if ((supported_features & feature_pq_auth_mldsa65) != 0) return error.InvalidState;
        const not_after = std.math.add(u64, now_ms, ttl_ms) catch return error.InvalidMessage;
        var out = SignedPrekey{
            .realm = realm,
            .node_key = node.public_key,
            .node_id = nodeIdFromKey(node.public_key),
            .prekey_id = prekey_id,
            .public_key = kem.public_key,
            .not_before_ms = now_ms,
            .not_after_ms = not_after,
            .usage_bits = usage_bits,
            .supported_bands = supported_bands,
            .supported_features = supported_features,
            .sig = @as([sign.signature_len]u8, @splat(0)),
            .pq_public_key = null,
            .pq_sig = null,
        };
        const digest = prekeyDigest(&out);
        out.sig = try node.signCtx(prekey_domain, &digest);
        return out;
    }

    pub fn createHybrid(
        node: *const sign.KeyPair,
        pq_node: *const pq_sign.KeyPair,
        kem: *const xwing.KeyPair,
        realm: RealmId,
        prekey_id: u64,
        now_ms: u64,
        ttl_ms: u64,
        usage_bits: u16,
        supported_bands: u128,
        supported_features: u128,
    ) Error!SignedPrekey {
        const not_after = std.math.add(u64, now_ms, ttl_ms) catch return error.InvalidMessage;
        var out = SignedPrekey{
            .realm = realm,
            .node_key = node.public_key,
            .node_id = nodeIdFromKey(node.public_key),
            .prekey_id = prekey_id,
            .public_key = kem.public_key,
            .not_before_ms = now_ms,
            .not_after_ms = not_after,
            .usage_bits = usage_bits,
            .supported_bands = supported_bands,
            .supported_features = supported_features | feature_pq_auth_mldsa65,
            .sig = @as([sign.signature_len]u8, @splat(0)),
            .pq_public_key = pq_node.public_key,
            .pq_sig = null,
        };
        const digest = prekeyDigest(&out);
        out.sig = try node.signCtx(prekey_domain, &digest);
        out.pq_sig = try pq_node.signCtx(prekey_pq_sig_domain, &digest, null);
        return out;
    }

    pub fn verify(self: *const SignedPrekey, now_ms: u64) Error!void {
        if (!std.mem.eql(u8, &self.node_id, &nodeIdFromKey(self.node_key))) return error.IdentityMismatch;
        if (now_ms < self.not_before_ms or now_ms > self.not_after_ms) return error.PrekeyExpired;
        const digest = prekeyDigest(self);
        if (!try sign.verifyCtx(prekey_domain, &digest, self.sig, self.node_key)) return error.BadSignature;
        if ((self.supported_features & feature_pq_auth_mldsa65) != 0) {
            const pq_pk = self.pq_public_key orelse return error.BadSignature;
            const pq_sig = self.pq_sig orelse return error.BadSignature;
            if (!pq_sign.verifyCtx(prekey_pq_sig_domain, &digest, pq_sig, pq_pk)) return error.BadSignature;
        }
    }
};

pub const Initiator = struct {
    allocator: Allocator,
    local_node: *const sign.KeyPair,
    local_pq_node: ?*const pq_sign.KeyPair = null,
    local_prekey: SignedPrekey,
    local_prekey_secret: *const xwing.SecretKey,
    responder_prekey: SignedPrekey,
    cfg: Config,
    state: State = .idle,
    m1_wire: []u8 = &.{},
    first_secret: ?xwing.SharedSecret = null,

    pub fn init(
        allocator: Allocator,
        local_node: *const sign.KeyPair,
        local_prekey: SignedPrekey,
        local_prekey_secret: *const xwing.SecretKey,
        responder_prekey: SignedPrekey,
        cfg: Config,
    ) Initiator {
        return .{
            .allocator = allocator,
            .local_node = local_node,
            .local_prekey = local_prekey,
            .local_prekey_secret = local_prekey_secret,
            .responder_prekey = responder_prekey,
            .cfg = cfg,
        };
    }

    pub fn initWithPq(
        allocator: Allocator,
        local_node: *const sign.KeyPair,
        local_pq_node: *const pq_sign.KeyPair,
        local_prekey: SignedPrekey,
        local_prekey_secret: *const xwing.SecretKey,
        responder_prekey: SignedPrekey,
        cfg: Config,
    ) Initiator {
        return .{
            .allocator = allocator,
            .local_node = local_node,
            .local_pq_node = local_pq_node,
            .local_prekey = local_prekey,
            .local_prekey_secret = local_prekey_secret,
            .responder_prekey = responder_prekey,
            .cfg = cfg,
        };
    }

    pub fn setPqKey(self: *Initiator, local_pq_node: *const pq_sign.KeyPair) void {
        self.local_pq_node = local_pq_node;
    }

    pub fn deinit(self: *Initiator) void {
        self.allocator.free(self.m1_wire);
        if (self.first_secret) |*s| s.wipe();
    }

    pub fn start(self: *Initiator, rng: std.Io) Error![]u8 {
        if (self.state != .idle) return error.InvalidState;
        try self.responder_prekey.verify(self.cfg.now_ms);
        try self.local_prekey.verify(self.cfg.now_ms);
        if (!std.mem.eql(u8, &self.cfg.realm, &self.responder_prekey.realm)) return error.RealmMismatch;
        if (self.cfg.mesh_pass.len > max_meshpass_len) return error.MeshPassTooLarge;
        const expected_features = self.cfg.supported_features & self.responder_prekey.supported_features;
        if ((self.cfg.require_pq_auth or self.cfg.trusted_pq_roots.len != 0) and (expected_features & feature_pq_auth_mldsa65) == 0) {
            return error.PqAuthRequired;
        }
        if (self.cfg.trusted_pq_roots.len != 0 and !pqRootAllowed(self.cfg.trusted_pq_roots, self.responder_prekey.node_key, self.responder_prekey.pq_public_key)) {
            return error.IdentityMismatch;
        }
        if ((expected_features & feature_pq_auth_mldsa65) != 0) {
            if (self.local_pq_node == null or (self.local_prekey.supported_features & feature_pq_auth_mldsa65) == 0) {
                return error.InvalidState;
            }
        }

        var enc = try xwing.encapsulate(self.responder_prekey.public_key, rng);
        errdefer enc.wipe();

        var prefix = std.ArrayList(u8).empty;
        defer prefix.deinit(self.allocator);
        try writeHeader(&prefix, self.allocator, msg_m1, protocol_version);
        try writeU64(&prefix, self.allocator, self.responder_prekey.prekey_id);
        try prefix.appendSlice(self.allocator, &enc.ciphertext);
        const nonce = nonceFrom("M1 nonce", &enc.shared, prefix.items);
        try prefix.appendSlice(self.allocator, &nonce);

        const payload = try self.buildM1PayloadWithRng(prefix.items, rng);
        defer {
            secureZero(payload);
            self.allocator.free(payload);
        }
        const sealed = try sealPayload(self.allocator, &enc.shared, "M1 key", prefix.items, payload);
        defer self.allocator.free(sealed);
        if (sealed.len - ChaCha.tag_length > std.math.maxInt(u16)) return error.MeshPassTooLarge;

        var out = std.ArrayList(u8).empty;
        errdefer out.deinit(self.allocator);
        try out.appendSlice(self.allocator, prefix.items);
        try writeU16(&out, self.allocator, @intCast(sealed.len - ChaCha.tag_length));
        try out.appendSlice(self.allocator, sealed);

        self.m1_wire = try self.allocator.dupe(u8, out.items);
        self.first_secret = enc.shared;
        self.state = .m1_sent;
        return out.toOwnedSlice(self.allocator);
    }

    pub fn recv(self: *Initiator, bytes: []const u8) Error!Established {
        if (self.state != .m1_sent) return error.InvalidState;
        var first = self.first_secret orelse return error.InvalidState;
        defer first.wipe();
        self.first_secret = null;

        const m2 = try parseM2(bytes);
        var second = try xwing.decapsulate(self.local_prekey_secret, m2.ct);
        defer second.wipe();

        var m2_secret = m2Secret(&first, &second, self.m1_wire, m2.prefix);
        const plaintext = try openPayload(self.allocator, &m2_secret, "M2 key", m2.prefix, m2.enc, m2.tag);
        defer {
            secureZero(plaintext);
            self.allocator.free(plaintext);
        }
        defer m2_secret.wipe();

        const body = try decodeM2Payload(plaintext);
        if (!std.mem.eql(u8, &body.node_id, &nodeIdFromKey(body.node_key))) return error.IdentityMismatch;
        if (!std.mem.eql(u8, &body.node_id, &self.responder_prekey.node_id)) return error.IdentityMismatch;
        if (!std.crypto.timing_safe.eql([sign.public_key_len]u8, body.node_key, self.responder_prekey.node_key)) return error.IdentityMismatch;
        const expected_bands = self.cfg.supported_bands & self.responder_prekey.supported_bands;
        const expected_features = self.cfg.supported_features & self.responder_prekey.supported_features;
        if (expected_bands == 0) return error.NoCommonBands;
        if ((self.cfg.require_pq_auth or self.cfg.trusted_pq_roots.len != 0) and (expected_features & feature_pq_auth_mldsa65) == 0) return error.PqAuthRequired;
        if (self.cfg.trusted_pq_roots.len != 0 and !pqRootAllowed(self.cfg.trusted_pq_roots, body.node_key, self.responder_prekey.pq_public_key)) {
            return error.IdentityMismatch;
        }
        if (body.accepted_bands != expected_bands or body.accepted_features != expected_features) return error.DowngradeAttempt;
        const sig_digest = digest2(self.m1_wire, m2.prefix, body.signed);
        if (!try sign.verifyCtx(m2_sig_domain, &sig_digest, body.sig, body.node_key)) return error.BadSignature;
        if ((expected_features & feature_pq_auth_mldsa65) != 0) {
            const pq_pk = self.responder_prekey.pq_public_key orelse return error.BadSignature;
            const pq_sig = body.pq_sig orelse return error.BadSignature;
            if (!pq_sign.verifyCtx(m2_pq_sig_domain, &sig_digest, pq_sig, pq_pk)) return error.BadSignature;
        }

        self.state = .established;
        return deriveEstablished(.initiator, &first, &second, self.m1_wire, bytes, body.node_id, body.node_key, body.accepted_bands, body.accepted_features, 0);
    }

    fn buildM1Payload(self: *Initiator, prefix: []const u8) Error![]u8 {
        return self.buildM1PayloadWithRng(prefix, null);
    }

    fn buildM1PayloadWithRng(self: *Initiator, prefix: []const u8, rng: ?std.Io) Error![]u8 {
        const expected_bands = self.cfg.supported_bands & self.responder_prekey.supported_bands;
        if (expected_bands == 0) return error.NoCommonBands;
        const expected_features = self.cfg.supported_features & self.responder_prekey.supported_features;

        var body = std.ArrayList(u8).empty;
        errdefer body.deinit(self.allocator);
        try writeU16(&body, self.allocator, schema_m1);
        try body.appendSlice(self.allocator, &nodeIdFromKey(self.local_node.public_key));
        try body.appendSlice(self.allocator, &self.local_node.public_key);
        try encodePrekey(&body, self.allocator, &self.local_prekey);
        try writeU128(&body, self.allocator, expected_bands);
        try writeU128(&body, self.allocator, expected_features);
        try writeU64(&body, self.allocator, self.cfg.now_ms);
        try writeBytes16(&body, self.allocator, self.cfg.mesh_pass);

        const sig_digest = digest2(prefix, body.items, "");
        const sig = try self.local_node.signCtx(m1_sig_domain, &sig_digest);
        try body.appendSlice(self.allocator, &sig);
        if ((expected_features & feature_pq_auth_mldsa65) != 0) {
            const pq_node = self.local_pq_node orelse return error.InvalidState;
            const pq_sig = try pq_node.signCtx(m1_pq_sig_domain, &sig_digest, rng);
            try body.appendSlice(self.allocator, &pq_sig);
        }
        return body.toOwnedSlice(self.allocator);
    }
};

pub const Responder = struct {
    allocator: Allocator,
    local_node: *const sign.KeyPair,
    local_pq_node: ?*const pq_sign.KeyPair = null,
    local_prekey: SignedPrekey,
    local_prekey_secret: *const xwing.SecretKey,
    cfg: Config,
    state: State = .idle,
    established: ?Established = null,

    pub fn init(
        allocator: Allocator,
        local_node: *const sign.KeyPair,
        local_prekey: SignedPrekey,
        local_prekey_secret: *const xwing.SecretKey,
        cfg: Config,
    ) Responder {
        return .{ .allocator = allocator, .local_node = local_node, .local_prekey = local_prekey, .local_prekey_secret = local_prekey_secret, .cfg = cfg };
    }

    pub fn initWithPq(
        allocator: Allocator,
        local_node: *const sign.KeyPair,
        local_pq_node: *const pq_sign.KeyPair,
        local_prekey: SignedPrekey,
        local_prekey_secret: *const xwing.SecretKey,
        cfg: Config,
    ) Responder {
        return .{ .allocator = allocator, .local_node = local_node, .local_pq_node = local_pq_node, .local_prekey = local_prekey, .local_prekey_secret = local_prekey_secret, .cfg = cfg };
    }

    pub fn setPqKey(self: *Responder, local_pq_node: *const pq_sign.KeyPair) void {
        self.local_pq_node = local_pq_node;
    }

    pub fn deinit(self: *Responder) void {
        if (self.established) |*e| e.deinit();
    }

    pub fn recv(self: *Responder, bytes: []const u8, rng: std.Io) Error![]u8 {
        if (self.state != .idle) return error.InvalidState;
        var m1_digest: [32]u8 = undefined;
        Blake3.hash(bytes, &m1_digest, .{});
        if (self.cfg.m1_replay_guard) |guard| {
            if (guard.contains(m1_digest, self.cfg.now_ms)) return error.ReplayDetected;
        }
        try self.local_prekey.verify(self.cfg.now_ms);
        const m1 = try parseM1(bytes);
        if (m1.version != protocol_version) return error.UnsupportedVersion;
        if (m1.prekey_id != self.local_prekey.prekey_id) return error.WrongPrekey;

        var first = try xwing.decapsulate(self.local_prekey_secret, m1.ct);
        defer first.wipe();
        const plaintext = try openPayload(self.allocator, &first, "M1 key", m1.prefix, m1.enc, m1.tag);
        defer {
            secureZero(plaintext);
            self.allocator.free(plaintext);
        }
        const body = try decodeM1Payload(plaintext);
        if (self.cfg.m1_replay_guard) |guard| {
            const skew_ms = if (self.cfg.now_ms >= body.timestamp_ms)
                self.cfg.now_ms - body.timestamp_ms
            else
                body.timestamp_ms - self.cfg.now_ms;
            if (skew_ms > guard.ttl_ms) return error.PrekeyExpired;
        }
        try body.prekey.verify(self.cfg.now_ms);
        if (!std.mem.eql(u8, &body.prekey.realm, &self.cfg.realm)) return error.RealmMismatch;
        if (!std.mem.eql(u8, &body.node_id, &nodeIdFromKey(body.node_key))) return error.IdentityMismatch;
        if (!std.mem.eql(u8, &body.node_id, &body.prekey.node_id)) return error.IdentityMismatch;
        if (!std.crypto.timing_safe.eql([sign.public_key_len]u8, body.node_key, body.prekey.node_key)) return error.IdentityMismatch;
        const expected_bands = self.local_prekey.supported_bands & body.prekey.supported_bands;
        const expected_features = self.local_prekey.supported_features & body.prekey.supported_features;
        if (expected_bands == 0) return error.NoCommonBands;
        if ((self.cfg.require_pq_auth or self.cfg.trusted_pq_roots.len != 0) and (expected_features & feature_pq_auth_mldsa65) == 0) return error.PqAuthRequired;
        if (self.cfg.trusted_pq_roots.len != 0 and !pqRootAllowed(self.cfg.trusted_pq_roots, body.node_key, body.prekey.pq_public_key)) {
            return error.IdentityMismatch;
        }
        if (body.requested_bands != expected_bands or body.requested_features != expected_features) return error.DowngradeAttempt;
        const sig_digest = digest2(m1.prefix, body.signed, "");
        if (!try sign.verifyCtx(m1_sig_domain, &sig_digest, body.sig, body.node_key)) return error.BadSignature;
        if ((expected_features & feature_pq_auth_mldsa65) != 0) {
            if (self.local_pq_node == null) return error.InvalidState;
            const pq_pk = body.prekey.pq_public_key orelse return error.BadSignature;
            const pq_sig = body.pq_sig orelse return error.BadSignature;
            if (!pq_sign.verifyCtx(m1_pq_sig_domain, &sig_digest, pq_sig, pq_pk)) return error.BadSignature;
        }

        // Admission gate. Signer roots switch MeshPass into capability-token
        // mode: the encrypted M1 bytes must be a signed token for the peer's
        // authenticated node key, with enough frame-family authority to run S2S.
        // Without signer roots, keep the existing shared-secret gate.
        const admitted_frame_families: u32 = if (self.cfg.meshpass_roots.len != 0) blk: {
            const fields = try verifyMeshPassToken(self.cfg.meshpass_roots, self.cfg.now_ms, body.mesh_pass, body.node_key);
            break :blk fields.allowed_frame_families;
        } else if (self.cfg.mesh_pass.len != 0 and
            !constantTimeEqlBytes(body.mesh_pass, self.cfg.mesh_pass))
        {
            return error.MeshPassMismatch;
        } else 0;

        if (self.cfg.m1_replay_guard) |guard| {
            guard.record(m1_digest, self.cfg.now_ms);
        }
        self.state = .m1_recv;
        var enc2 = try xwing.encapsulate(body.prekey.public_key, rng);
        defer enc2.wipe();
        var prefix = std.ArrayList(u8).empty;
        defer prefix.deinit(self.allocator);
        try writeHeader(&prefix, self.allocator, msg_m2, protocol_version);
        try prefix.appendSlice(self.allocator, &enc2.ciphertext);
        const nonce = nonceFrom("M2 nonce", &enc2.shared, prefix.items);
        try prefix.appendSlice(self.allocator, &nonce);
        const m2_secret_value = m2Secret(&first, &enc2.shared, bytes, prefix.items);
        var m2_secret = m2_secret_value;
        defer m2_secret.wipe();

        const payload = try self.buildM2Payload(prefix.items, bytes, body.node_id, expected_bands, expected_features, rng);
        defer self.allocator.free(payload);
        const sealed = try sealPayload(self.allocator, &m2_secret, "M2 key", prefix.items, payload);
        defer self.allocator.free(sealed);
        if (sealed.len - ChaCha.tag_length > std.math.maxInt(u16)) return error.MeshPassTooLarge;

        var out = std.ArrayList(u8).empty;
        errdefer out.deinit(self.allocator);
        try out.appendSlice(self.allocator, prefix.items);
        try writeU16(&out, self.allocator, @intCast(sealed.len - ChaCha.tag_length));
        try out.appendSlice(self.allocator, sealed);
        const wire = try out.toOwnedSlice(self.allocator);
        errdefer self.allocator.free(wire);
        self.established = try deriveEstablished(.responder, &first, &enc2.shared, bytes, wire, body.node_id, body.node_key, expected_bands, expected_features, admitted_frame_families);
        self.state = .m2_sent;
        return wire;
    }

    fn buildM2Payload(
        self: *Responder,
        prefix: []const u8,
        m1_wire: []const u8,
        peer: NodeId,
        bands: u128,
        features: u128,
        rng: std.Io,
    ) Error![]u8 {
        _ = peer;
        var body = std.ArrayList(u8).empty;
        errdefer body.deinit(self.allocator);
        try writeU16(&body, self.allocator, schema_m2);
        try body.appendSlice(self.allocator, &nodeIdFromKey(self.local_node.public_key));
        try body.appendSlice(self.allocator, &self.local_node.public_key);
        try writeU128(&body, self.allocator, bands);
        try writeU128(&body, self.allocator, features);
        try writeU64(&body, self.allocator, self.cfg.now_ms);
        try writeU32(&body, self.allocator, 0);
        try writeU32(&body, self.allocator, 0);
        const sig_digest = digest2(m1_wire, prefix, body.items);
        const sig = try self.local_node.signCtx(m2_sig_domain, &sig_digest);
        try body.appendSlice(self.allocator, &sig);
        if ((features & feature_pq_auth_mldsa65) != 0) {
            const pq_node = self.local_pq_node orelse return error.InvalidState;
            const pq_sig = try pq_node.signCtx(m2_pq_sig_domain, &sig_digest, rng);
            try body.appendSlice(self.allocator, &pq_sig);
        }
        return body.toOwnedSlice(self.allocator);
    }
};

const Role = enum { initiator, responder };
const ParsedM1 = struct { version: u16, prekey_id: u64, ct: xwing.Ciphertext, prefix: []const u8, enc: []const u8, tag: [ChaCha.tag_length]u8 };
const ParsedM2 = struct { ct: xwing.Ciphertext, prefix: []const u8, enc: []const u8, tag: [ChaCha.tag_length]u8 };
const M1Body = struct { signed: []const u8, node_id: NodeId, node_key: sign.PublicKey, prekey: SignedPrekey, requested_bands: u128, requested_features: u128, timestamp_ms: u64, mesh_pass: []const u8, sig: sign.Signature, pq_sig: ?pq_sign.Signature = null };
const M2Body = struct { signed: []const u8, node_id: NodeId, node_key: sign.PublicKey, accepted_bands: u128, accepted_features: u128, sig: sign.Signature, pq_sig: ?pq_sign.Signature = null };

fn nodeIdFromKey(pk: sign.PublicKey) NodeId {
    var full: [Blake3.digest_length]u8 = undefined;
    Blake3.hash(&pk, &full, .{});
    return full[0..20].*;
}

fn prekeyDigest(p: *const SignedPrekey) [32]u8 {
    var h = Blake3.init(.{});
    h.update("MZ-TSUMUGI-PREKEY-v1");
    h.update(&p.realm);
    h.update(&p.node_key);
    h.update(&p.node_id);
    updateInt(u64, &h, p.prekey_id);
    h.update(&p.public_key);
    updateInt(u64, &h, p.not_before_ms);
    updateInt(u64, &h, p.not_after_ms);
    updateInt(u16, &h, p.usage_bits);
    updateInt(u128, &h, p.supported_bands);
    updateInt(u128, &h, p.supported_features);
    if ((p.supported_features & feature_pq_auth_mldsa65) != 0) {
        if (p.pq_public_key) |*pq_pk| h.update(pq_pk);
    }
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

fn digest2(a: []const u8, b: []const u8, c: []const u8) [32]u8 {
    var h = Blake3.init(.{});
    h.update("MZ-TSUMUGI-TRANSCRIPT-v1");
    h.update(a);
    h.update(b);
    h.update(c);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

fn updateInt(comptime T: type, h: *Blake3, value: T) void {
    var b: [@divExact(@typeInfo(T).int.bits, 8)]u8 = undefined;
    std.mem.writeInt(T, &b, value, .little);
    h.update(&b);
}

fn deriveEstablished(role: Role, first: *const xwing.SharedSecret, second: *const xwing.SharedSecret, m1: []const u8, m2: []const u8, peer: NodeId, peer_key: sign.PublicKey, bands: u128, features: u128, admitted_frame_families: u32) Error!Established {
    var hs: [32]u8 = undefined;
    var f_bytes = first.declassify();
    defer secureZero(&f_bytes);
    var s_bytes = second.declassify();
    defer secureZero(&s_bytes);
    var h = Blake3.init(.{});
    h.update("MZ-TSUMUGI-XWING-IK-v1");
    h.update(&f_bytes);
    h.update(&s_bytes);
    h.update(m1);
    h.update(m2);
    h.final(&hs);
    var root = Hkdf.extractRaw("MZ root", &hs);
    errdefer root.wipe();
    secureZero(&hs);

    var c2s_key: [32]u8 = undefined;
    var s2c_key: [32]u8 = undefined;
    var c2s_nonce: [12]u8 = undefined;
    var s2c_nonce: [12]u8 = undefined;
    // ChainKey.init copies the bytes into the Secret(T), so wiping the raw stack
    // arrays afterward is safe. Nonces are public and are not wiped.
    defer secureZero(&c2s_key);
    defer secureZero(&s2c_key);
    try Hkdf.expand(&root, "c2s aead key gen0", &c2s_key);
    try Hkdf.expand(&root, "s2c aead key gen0", &s2c_key);
    try Hkdf.expand(&root, "c2s nonce gen0", &c2s_nonce);
    try Hkdf.expand(&root, "s2c nonce gen0", &s2c_nonce);

    return switch (role) {
        .initiator => .{ .root_key = root, .send_key = ChainKey.init(c2s_key), .recv_key = ChainKey.init(s2c_key), .send_nonce = c2s_nonce, .recv_nonce = s2c_nonce, .peer_node_id = peer, .peer_node_key = peer_key, .accepted_bands = bands, .accepted_features = features, .admitted_frame_families = admitted_frame_families },
        .responder => .{ .root_key = root, .send_key = ChainKey.init(s2c_key), .recv_key = ChainKey.init(c2s_key), .send_nonce = s2c_nonce, .recv_nonce = c2s_nonce, .peer_node_id = peer, .peer_node_key = peer_key, .accepted_bands = bands, .accepted_features = features, .admitted_frame_families = admitted_frame_families },
    };
}

fn m2Secret(first: *const xwing.SharedSecret, second: *const xwing.SharedSecret, m1: []const u8, prefix: []const u8) xwing.SharedSecret {
    var f_bytes = first.declassify();
    defer secureZero(&f_bytes);
    var s_bytes = second.declassify();
    defer secureZero(&s_bytes);
    var h = Blake3.init(.{});
    h.update("MZ-TSUMUGI-M2-SECRET-v1");
    h.update(&f_bytes);
    h.update(&s_bytes);
    h.update(m1);
    h.update(prefix);
    var out: [32]u8 = undefined;
    h.final(&out);
    // SharedSecret.init copies the bytes; wipe the raw stack residue afterward.
    defer secureZero(&out);
    return xwing.SharedSecret.init(out);
}

fn nonceFrom(comptime label: []const u8, secret: *const xwing.SharedSecret, aad: []const u8) [12]u8 {
    var sec_bytes = secret.declassify();
    defer secureZero(&sec_bytes);
    var h = Blake3.init(.{});
    h.update(label);
    h.update(&sec_bytes);
    h.update(aad);
    var full: [32]u8 = undefined;
    h.final(&full);
    return full[0..12].*;
}

fn sealPayload(allocator: Allocator, secret: *const xwing.SharedSecret, comptime label: []const u8, aad: []const u8, pt: []const u8) Error![]u8 {
    var key: [32]u8 = undefined;
    deriveHandshakeKey(secret, label, aad, &key);
    defer secureZero(&key);
    var out = try allocator.alloc(u8, pt.len + ChaCha.tag_length);
    errdefer allocator.free(out);
    const nonce = nonceFrom(label ++ " nonce", secret, aad);
    ChaCha.encrypt(out[0..pt.len], out[pt.len..][0..ChaCha.tag_length], pt, aad, nonce, key);
    return out;
}

fn openPayload(allocator: Allocator, secret: *const xwing.SharedSecret, comptime label: []const u8, aad: []const u8, ct: []const u8, tag: [ChaCha.tag_length]u8) Error![]u8 {
    var key: [32]u8 = undefined;
    deriveHandshakeKey(secret, label, aad, &key);
    defer secureZero(&key);
    const out = try allocator.alloc(u8, ct.len);
    errdefer allocator.free(out);
    const nonce = nonceFrom(label ++ " nonce", secret, aad);
    ChaCha.decrypt(out, ct, tag, aad, nonce, key) catch return error.AuthFailed;
    return out;
}

fn deriveHandshakeKey(secret: *const xwing.SharedSecret, comptime label: []const u8, aad: []const u8, out: *[32]u8) void {
    var salt: [32]u8 = undefined;
    var h = Blake3.init(.{});
    h.update(label);
    h.update(aad);
    h.final(&salt);
    var sec_bytes = secret.declassify();
    defer secureZero(&sec_bytes);
    var prk = Hkdf.extractRaw(&salt, &sec_bytes);
    defer prk.wipe();
    Hkdf.expand(&prk, label, out) catch unreachable;
}

fn writeHeader(out: *std.ArrayList(u8), allocator: Allocator, typ: u8, version: u16) Error!void {
    try out.appendSlice(allocator, magic);
    try out.append(allocator, typ);
    try writeU16(out, allocator, version);
}

fn writeU16(out: *std.ArrayList(u8), allocator: Allocator, v: u16) Error!void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, v, .little);
    try out.appendSlice(allocator, &b);
}
fn writeU32(out: *std.ArrayList(u8), allocator: Allocator, v: u32) Error!void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .little);
    try out.appendSlice(allocator, &b);
}
fn writeU64(out: *std.ArrayList(u8), allocator: Allocator, v: u64) Error!void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, .little);
    try out.appendSlice(allocator, &b);
}
fn writeU128(out: *std.ArrayList(u8), allocator: Allocator, v: u128) Error!void {
    var b: [16]u8 = undefined;
    std.mem.writeInt(u128, &b, v, .little);
    try out.appendSlice(allocator, &b);
}
fn writeBytes16(out: *std.ArrayList(u8), allocator: Allocator, bytes: []const u8) Error!void {
    if (bytes.len > std.math.maxInt(u16)) return error.MeshPassTooLarge;
    try writeU16(out, allocator, @intCast(bytes.len));
    try out.appendSlice(allocator, bytes);
}

/// Serialize a signed prekey to a standalone byte buffer (caller owns it). Used
/// by the S2S TOFU preamble, where the responder announces its prekey before the
/// IK handshake so the initiator need not know it in advance.
pub fn encodeSignedPrekey(allocator: Allocator, p: *const SignedPrekey) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try encodePrekey(&out, allocator, p);
    return out.toOwnedSlice(allocator);
}

/// Parse a signed prekey from bytes produced by `encodeSignedPrekey`. The caller
/// MUST then `verify` it (signature + validity window) before trusting it.
pub fn decodeSignedPrekey(bytes: []const u8) Error!SignedPrekey {
    var r = Reader{ .buf = bytes };
    const p = try decodePrekey(&r);
    if (r.pos != bytes.len) return error.InvalidMessage;
    return p;
}

fn encodePrekey(out: *std.ArrayList(u8), allocator: Allocator, p: *const SignedPrekey) Error!void {
    try out.appendSlice(allocator, &p.realm);
    try out.appendSlice(allocator, &p.node_key);
    try out.appendSlice(allocator, &p.node_id);
    try writeU64(out, allocator, p.prekey_id);
    try out.appendSlice(allocator, &p.public_key);
    try writeU64(out, allocator, p.not_before_ms);
    try writeU64(out, allocator, p.not_after_ms);
    try writeU16(out, allocator, p.usage_bits);
    try writeU128(out, allocator, p.supported_bands);
    try writeU128(out, allocator, p.supported_features);
    try out.appendSlice(allocator, &p.sig);
    if ((p.supported_features & feature_pq_auth_mldsa65) != 0) {
        const pq_pk = p.pq_public_key orelse return error.InvalidState;
        const pq_sig = p.pq_sig orelse return error.InvalidState;
        try out.appendSlice(allocator, &pq_pk);
        try out.appendSlice(allocator, &pq_sig);
    }
}

const Reader = struct {
    buf: []const u8,
    pos: usize = 0,
    fn take(self: *Reader, n: usize) Error![]const u8 {
        if (self.pos + n > self.buf.len) return error.InvalidMessage;
        defer self.pos += n;
        return self.buf[self.pos..][0..n];
    }
    fn readU16(self: *Reader) Error!u16 {
        return std.mem.readInt(u16, (try self.take(2))[0..2], .little);
    }
    fn readU32(self: *Reader) Error!u32 {
        return std.mem.readInt(u32, (try self.take(4))[0..4], .little);
    }
    fn readU64(self: *Reader) Error!u64 {
        return std.mem.readInt(u64, (try self.take(8))[0..8], .little);
    }
    fn readU128(self: *Reader) Error!u128 {
        return std.mem.readInt(u128, (try self.take(16))[0..16], .little);
    }
};

fn parseM1(bytes: []const u8) Error!ParsedM1 {
    var r = Reader{ .buf = bytes };
    if (!std.mem.eql(u8, try r.take(4), magic)) return error.InvalidMessage;
    if ((try r.take(1))[0] != msg_m1) return error.InvalidMessage;
    const version = try r.readU16();
    const prekey_id = try r.readU64();
    const ct = (try r.take(xwing.ciphertext_len))[0..xwing.ciphertext_len].*;
    _ = try r.take(12);
    const prefix_len = r.pos;
    const enc_len = try r.readU16();
    const enc = try r.take(enc_len);
    const tag = (try r.take(ChaCha.tag_length))[0..ChaCha.tag_length].*;
    if (r.pos != bytes.len) return error.InvalidMessage;
    return .{ .version = version, .prekey_id = prekey_id, .ct = ct, .prefix = bytes[0..prefix_len], .enc = enc, .tag = tag };
}

fn parseM2(bytes: []const u8) Error!ParsedM2 {
    var r = Reader{ .buf = bytes };
    if (!std.mem.eql(u8, try r.take(4), magic)) return error.InvalidMessage;
    if ((try r.take(1))[0] != msg_m2) return error.InvalidMessage;
    if (try r.readU16() != protocol_version) return error.UnsupportedVersion;
    const ct = (try r.take(xwing.ciphertext_len))[0..xwing.ciphertext_len].*;
    _ = try r.take(12);
    const prefix_len = r.pos;
    const enc_len = try r.readU16();
    const enc = try r.take(enc_len);
    const tag = (try r.take(ChaCha.tag_length))[0..ChaCha.tag_length].*;
    if (r.pos != bytes.len) return error.InvalidMessage;
    return .{ .ct = ct, .prefix = bytes[0..prefix_len], .enc = enc, .tag = tag };
}

fn decodePrekey(r: *Reader) Error!SignedPrekey {
    var p: SignedPrekey = undefined;
    p.realm = (try r.take(32))[0..32].*;
    p.node_key = (try r.take(sign.public_key_len))[0..sign.public_key_len].*;
    p.node_id = (try r.take(20))[0..20].*;
    p.prekey_id = try r.readU64();
    p.public_key = (try r.take(xwing.public_key_len))[0..xwing.public_key_len].*;
    p.not_before_ms = try r.readU64();
    p.not_after_ms = try r.readU64();
    p.usage_bits = try r.readU16();
    p.supported_bands = try r.readU128();
    p.supported_features = try r.readU128();
    p.sig = (try r.take(sign.signature_len))[0..sign.signature_len].*;
    if ((p.supported_features & feature_pq_auth_mldsa65) != 0) {
        p.pq_public_key = (try r.take(pq_sign.public_key_len))[0..pq_sign.public_key_len].*;
        p.pq_sig = (try r.take(pq_sign.signature_len))[0..pq_sign.signature_len].*;
    } else {
        p.pq_public_key = null;
        p.pq_sig = null;
    }
    return p;
}

fn decodeM1Payload(bytes: []const u8) Error!M1Body {
    var r = Reader{ .buf = bytes };
    if (try r.readU16() != schema_m1) return error.InvalidMessage;
    const node_id = (try r.take(20))[0..20].*;
    const node_key = (try r.take(sign.public_key_len))[0..sign.public_key_len].*;
    const prekey = try decodePrekey(&r);
    const requested_bands = try r.readU128();
    const requested_features = try r.readU128();
    const timestamp_ms = try r.readU64();
    const pass_len = try r.readU16();
    if (pass_len > max_meshpass_len) return error.MeshPassTooLarge;
    const mesh_pass = try r.take(pass_len);
    const signed = bytes[0..r.pos];
    const sig = (try r.take(sign.signature_len))[0..sign.signature_len].*;
    const pq_sig: ?pq_sign.Signature = if ((requested_features & feature_pq_auth_mldsa65) != 0)
        (try r.take(pq_sign.signature_len))[0..pq_sign.signature_len].*
    else
        null;
    if (r.pos != bytes.len) return error.InvalidMessage;
    return .{ .signed = signed, .node_id = node_id, .node_key = node_key, .prekey = prekey, .requested_bands = requested_bands, .requested_features = requested_features, .timestamp_ms = timestamp_ms, .mesh_pass = mesh_pass, .sig = sig, .pq_sig = pq_sig };
}

fn decodeM2Payload(bytes: []const u8) Error!M2Body {
    var r = Reader{ .buf = bytes };
    if (try r.readU16() != schema_m2) return error.InvalidMessage;
    const node_id = (try r.take(20))[0..20].*;
    const node_key = (try r.take(sign.public_key_len))[0..sign.public_key_len].*;
    const accepted_bands = try r.readU128();
    const accepted_features = try r.readU128();
    _ = try r.readU64();
    _ = try r.readU32();
    _ = try r.readU32();
    const signed = bytes[0..r.pos];
    const sig = (try r.take(sign.signature_len))[0..sign.signature_len].*;
    const pq_sig: ?pq_sign.Signature = if ((accepted_features & feature_pq_auth_mldsa65) != 0)
        (try r.take(pq_sign.signature_len))[0..pq_sign.signature_len].*
    else
        null;
    if (r.pos != bytes.len) return error.InvalidMessage;
    return .{ .signed = signed, .node_id = node_id, .node_key = node_key, .accepted_bands = accepted_bands, .accepted_features = accepted_features, .sig = sig, .pq_sig = pq_sig };
}

fn secureZero(buf: []u8) void {
    for (buf) |*b| {
        const vp: *volatile u8 = @ptrCast(b);
        vp.* = 0;
    }
}

fn contains(haystack: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, haystack, needle) != null;
}

/// Length-checked constant-time byte compare for the MeshPass shared secret.
/// The length branch is unavoidable for variable-length secrets; the per-byte
/// loop runs in time independent of where a mismatch occurs.
fn constantTimeEqlBytes(a: []const u8, b: []const u8) bool {
    const max_len = @max(a.len, b.len);
    var diff: u8 = if (a.len == b.len) 0 else 1;
    var i: usize = 0;
    while (i < max_len) : (i += 1) {
        const av: u8 = if (i < a.len) a[i] else 0;
        const bv: u8 = if (i < b.len) b[i] else 0;
        diff |= (av ^ bv);
    }
    return diff == 0;
}

fn verifyMeshPassToken(
    roots: []const meshpass.TrustRoot,
    now_ms: u64,
    token_bytes: []const u8,
    peer_node_key: sign.PublicKey,
) Error!meshpass.Fields {
    if (token_bytes.len == 0) return error.MeshPassTokenMissing;
    const token = meshpass.decode(token_bytes) catch return error.MeshPassTokenInvalid;
    const required = meshpass.frameFamilies(&.{ .control, .sync, .mooring });
    for (roots) |root| {
        const fields = meshpass.bindDecodedToken(token, root, now_ms, peer_node_key, required) catch continue;
        if (!meshpass.hasRole(fields, .relay)) return error.MeshPassTokenInvalid;
        return fields;
    }
    return error.MeshPassTokenInvalid;
}

fn makeFixture(allocator: Allocator) !struct {
    i_node: sign.KeyPair,
    r_node: sign.KeyPair,
    i_kem: xwing.KeyPair,
    r_kem: xwing.KeyPair,
    i_pre: SignedPrekey,
    r_pre: SignedPrekey,
    cfg_i: Config,
    cfg_r: Config,
    allocator: Allocator,
    fn deinit(self: *@This()) void {
        self.i_node.deinit();
        self.r_node.deinit();
        self.i_kem.wipe();
        self.r_kem.wipe();
    }
} {
    const realm = @as([32]u8, @splat(0xA1));
    var i_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x11)));
    var r_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x22)));
    var i_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x33)));
    var r_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x44)));
    const bands: u128 = 0b1111;
    const features: u128 = 0b101;
    return .{
        .i_node = i_node,
        .r_node = r_node,
        .i_kem = i_kem,
        .r_kem = r_kem,
        .i_pre = try SignedPrekey.create(&i_node, &i_kem, realm, 1, 10, 1000, 1, bands, features),
        .r_pre = try SignedPrekey.create(&r_node, &r_kem, realm, 2, 10, 1000, 1, bands, features),
        .cfg_i = .{ .realm = realm, .supported_bands = bands, .supported_features = features, .mesh_pass = "meshpass secret", .now_ms = 20 },
        .cfg_r = .{ .realm = realm, .supported_bands = bands, .supported_features = features, .now_ms = 20 },
        .allocator = allocator,
    };
}

const DeterministicIo = struct {
    s: u64,
    fn io(self: *DeterministicIo) std.Io {
        return .{ .userdata = self, .vtable = &vtable };
    }
    fn random(userdata: ?*anyopaque, buffer: []u8) void {
        var self: *DeterministicIo = @ptrCast(@alignCast(userdata.?));
        for (buffer) |*b| {
            self.s = self.s *% 6364136223846793005 +% 1442695040888963407;
            b.* = @truncate(self.s >> 56);
        }
    }
    const vtable: std.Io.VTable = blk: {
        var vt = std.Io.failing.vtable.*;
        vt.random = random;
        break :blk vt;
    };
};

test "established record layer round-trips and rejects tamper across counters" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    var rng = DeterministicIo{ .s = 0x6161 };
    var initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, fx.cfg_i);
    defer initr.deinit();
    var respr = Responder.init(std.testing.allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, fx.cfg_r);
    defer respr.deinit();
    const m1 = try initr.start(rng.io());
    defer std.testing.allocator.free(m1);
    const m2 = try respr.recv(m1, rng.io());
    defer std.testing.allocator.free(m2);
    var est_i = try initr.recv(m2);
    defer est_i.deinit();
    const est_r = &respr.established.?;

    // Initiator seals two records with distinct counters; responder opens with
    // its recv key (== initiator send key) and the same counters.
    const messages = [_][]const u8{ "hello mesh", "" };
    inline for (messages, 0..) |pt, idx| {
        const counter: u64 = idx;
        var sealed: [pt.len + ChaCha.tag_length]u8 = undefined;
        est_i.sealRecord(counter, "aad", pt, &sealed);
        // Ciphertext is not the plaintext.
        if (pt.len != 0) try std.testing.expect(!std.mem.eql(u8, pt, sealed[0..pt.len]));
        const ct = sealed[0..pt.len];
        const tag = sealed[pt.len..][0..ChaCha.tag_length].*;
        var opened: [pt.len]u8 = undefined;
        try est_r.openRecord(counter, "aad", ct, tag, &opened);
        try std.testing.expectEqualSlices(u8, pt, &opened);

        // A flipped tag bit fails authentication.
        if (pt.len != 0) {
            var bad_tag = tag;
            bad_tag[0] ^= 1;
            try std.testing.expectError(error.AuthFailed, est_r.openRecord(counter, "aad", ct, bad_tag, &opened));
            // Wrong counter (nonce desync) also fails.
            try std.testing.expectError(error.AuthFailed, est_r.openRecord(counter + 1, "aad", ct, tag, &opened));
        }
    }
}

test "serialized Established resumes the record layer with counter continuity" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    var rng = DeterministicIo{ .s = 0x7abc };
    var initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, fx.cfg_i);
    defer initr.deinit();
    var respr = Responder.init(std.testing.allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, fx.cfg_r);
    defer respr.deinit();
    const m1 = try initr.start(rng.io());
    defer std.testing.allocator.free(m1);
    const m2 = try respr.recv(m1, rng.io());
    defer std.testing.allocator.free(m2);
    var est_i = try initr.recv(m2);
    defer est_i.deinit();
    const est_r = &respr.established.?;

    // Advance the live send side a few records so resume must continue mid-stream,
    // not from counter 0. The exact plaintext/counter pairing is what a resumed
    // link must reproduce byte-for-byte or the peer's open desyncs (nonce reuse or
    // AuthFailed).
    inline for (.{ "burst-0", "burst-1", "burst-2" }, 0..) |pt, c| {
        var sealed: [pt.len + ChaCha.tag_length]u8 = undefined;
        est_i.sealRecord(c, "aad", pt, &sealed);
        var opened: [pt.len]u8 = undefined;
        try est_r.openRecord(c, "aad", sealed[0..pt.len], sealed[pt.len..][0..ChaCha.tag_length].*, &opened);
        try std.testing.expectEqualSlices(u8, pt, &opened);
    }

    // Serialize the initiator's Established at the exact wire size, then rebuild a
    // fresh copy from those bytes — the Helix s2s-link capsule path.
    var buf: [Established.serialized_len]u8 = undefined;
    est_i.serialize(&buf);
    var est_i2 = Established.deserialize(&buf);
    defer est_i2.deinit();

    // Every directional secret + identity survives the round-trip verbatim.
    try std.testing.expectEqualSlices(u8, &est_i.send_key.declassify(), &est_i2.send_key.declassify());
    try std.testing.expectEqualSlices(u8, &est_i.recv_key.declassify(), &est_i2.recv_key.declassify());
    try std.testing.expectEqualSlices(u8, &est_i.root_key.declassify(), &est_i2.root_key.declassify());
    try std.testing.expectEqualSlices(u8, &est_i.send_nonce, &est_i2.send_nonce);
    try std.testing.expectEqualSlices(u8, &est_i.recv_nonce, &est_i2.recv_nonce);
    try std.testing.expectEqualSlices(u8, &est_i.peer_node_id, &est_i2.peer_node_id);
    try std.testing.expectEqualSlices(u8, &est_i.peer_node_key, &est_i2.peer_node_key);
    try std.testing.expectEqual(est_i.accepted_bands, est_i2.accepted_bands);
    try std.testing.expectEqual(est_i.accepted_features, est_i2.accepted_features);

    // The resumed copy continues the SAME counter stream: record #3 sealed by the
    // rebuilt Established opens under the untouched peer at counter 3. This is the
    // property the whole zero-drop upgrade rests on — the peer never re-handshaked
    // and validates the next record against its live recv counter.
    const next = "post-resume";
    var sealed3: [next.len + ChaCha.tag_length]u8 = undefined;
    est_i2.sealRecord(3, "aad", next, &sealed3);
    var opened3: [next.len]u8 = undefined;
    try est_r.openRecord(3, "aad", sealed3[0..next.len], sealed3[next.len..][0..ChaCha.tag_length].*, &opened3);
    try std.testing.expectEqualSlices(u8, next, &opened3);

    // And the resumed copy opens what the peer seals next (recv direction intact).
    const reply = "peer-reply";
    var rsealed: [reply.len + ChaCha.tag_length]u8 = undefined;
    est_r.sealRecord(0, "aad", reply, &rsealed);
    var ropened: [reply.len]u8 = undefined;
    try est_i2.openRecord(0, "aad", rsealed[0..reply.len], rsealed[reply.len..][0..ChaCha.tag_length].*, &ropened);
    try std.testing.expectEqualSlices(u8, reply, &ropened);
}

test "two parties complete Mooring handshake and derive crossed keys" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    var rng = DeterministicIo{ .s = 0x1234 };
    var initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, fx.cfg_i);
    defer initr.deinit();
    var respr = Responder.init(std.testing.allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, fx.cfg_r);
    defer respr.deinit();

    const m1 = try initr.start(rng.io());
    defer std.testing.allocator.free(m1);
    const m2 = try respr.recv(m1, rng.io());
    defer std.testing.allocator.free(m2);
    var est_i = try initr.recv(m2);
    defer est_i.deinit();
    const est_r = &respr.established.?;

    try std.testing.expectEqualSlices(u8, &est_i.send_key.declassify(), &est_r.recv_key.declassify());
    try std.testing.expectEqualSlices(u8, &est_i.recv_key.declassify(), &est_r.send_key.declassify());
    try std.testing.expectEqualSlices(u8, &fx.r_pre.node_id, &est_i.peer_node_id);
    try std.testing.expectEqualSlices(u8, &fx.i_pre.node_id, &est_r.peer_node_id);
}

// Drive a fresh Initiator->Responder M1 exchange with the given MeshPass on
// each side, returning the responder's recv() result (M2 wire or an error).
// Frees the M1 and any returned M2 itself so callers only assert.
fn meshPassHandshakeResult(
    allocator: Allocator,
    fx: anytype,
    initiator_pass: []const u8,
    responder_pass: []const u8,
    seed: u64,
) Error!void {
    var rng = DeterministicIo{ .s = seed };
    var cfg_i = fx.cfg_i;
    cfg_i.mesh_pass = initiator_pass;
    var cfg_r = fx.cfg_r;
    cfg_r.mesh_pass = responder_pass;

    var initr = Initiator.init(allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, cfg_i);
    defer initr.deinit();
    var respr = Responder.init(allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, cfg_r);
    defer respr.deinit();

    const m1 = try initr.start(rng.io());
    defer allocator.free(m1);
    const m2 = try respr.recv(m1, rng.io());
    allocator.free(m2);
}

fn meshPassTokenHandshakeResult(
    allocator: Allocator,
    fx: anytype,
    initiator_pass: []const u8,
    roots: []const meshpass.TrustRoot,
    seed: u64,
) Error!void {
    var rng = DeterministicIo{ .s = seed };
    var cfg_i = fx.cfg_i;
    cfg_i.mesh_pass = initiator_pass;
    var cfg_r = fx.cfg_r;
    cfg_r.meshpass_roots = roots;

    var initr = Initiator.init(allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, cfg_i);
    defer initr.deinit();
    var respr = Responder.init(allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, cfg_r);
    defer respr.deinit();

    const m1 = try initr.start(rng.io());
    defer allocator.free(m1);
    const m2 = try respr.recv(m1, rng.io());
    allocator.free(m2);
}

test "matching MeshPass on both nodes completes the handshake" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    try meshPassHandshakeResult(std.testing.allocator, &fx, "shared mesh secret", "shared mesh secret", 0x1111);
}

test "mismatched MeshPass is rejected after the M1 signature verifies" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    try std.testing.expectError(
        error.MeshPassMismatch,
        meshPassHandshakeResult(std.testing.allocator, &fx, "node-a secret", "node-b secret", 0x2222),
    );
}

test "unconfigured responder MeshPass fails open and accepts a configured peer" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    // Backward-compat rollout: an upgraded node presenting a secret must still
    // link with a peer that has not yet set [mesh].mesh_pass.
    try meshPassHandshakeResult(std.testing.allocator, &fx, "node-a secret", "", 0x3333);
}

test "signed MeshPass token admits a peer bound to the initiator node key" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    const issuer = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x61)));
    const token = try meshpass.issue(issuer, .{
        .node_pubkey = fx.i_node.public_key,
        .realm = "local",
        .roles = meshpass.roles(&.{.relay}),
        .issued_ms = 10,
        .expiry_ms = 100,
        .allowed_frame_families = meshpass.frameFamilies(&.{ .control, .sync, .irc_app, .mooring }),
        .max_fanout = 8,
    });
    var token_buf: [meshpass.max_token_len]u8 = undefined;
    const token_bytes = token_buf[0..try meshpass.encode(&token_buf, token)];
    const roots = [_]meshpass.TrustRoot{.{ .public_key = issuer.public_key.toBytes(), .realm = "local" }};

    try meshPassTokenHandshakeResult(std.testing.allocator, &fx, token_bytes, &roots, 0x4444);
}

test "signed MeshPass transport token establishes and carries runtime frame-family rights" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    const issuer = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x65)));
    const admitted = meshpass.frameFamilies(&.{ .control, .sync, .mooring });
    const token = try meshpass.issue(issuer, .{
        .node_pubkey = fx.i_node.public_key,
        .realm = "local",
        .roles = meshpass.roles(&.{.relay}),
        .issued_ms = 10,
        .expiry_ms = 100,
        .allowed_frame_families = admitted,
        .max_fanout = 8,
    });
    var token_buf: [meshpass.max_token_len]u8 = undefined;
    const token_bytes = token_buf[0..try meshpass.encode(&token_buf, token)];
    const roots = [_]meshpass.TrustRoot{.{ .public_key = issuer.public_key.toBytes(), .realm = "local" }};

    var rng = DeterministicIo{ .s = 0x4545 };
    var cfg_i = fx.cfg_i;
    cfg_i.mesh_pass = token_bytes;
    var cfg_r = fx.cfg_r;
    cfg_r.meshpass_roots = &roots;

    var initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, cfg_i);
    defer initr.deinit();
    var respr = Responder.init(std.testing.allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, cfg_r);
    defer respr.deinit();

    const m1 = try initr.start(rng.io());
    defer std.testing.allocator.free(m1);
    const m2 = try respr.recv(m1, rng.io());
    defer std.testing.allocator.free(m2);
    try std.testing.expectEqual(admitted, respr.established.?.admitted_frame_families);
}

test "signed MeshPass admission requires a token when roots are configured" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    const issuer = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x62)));
    const roots = [_]meshpass.TrustRoot{.{ .public_key = issuer.public_key.toBytes(), .realm = "local" }};

    try std.testing.expectError(
        error.MeshPassTokenMissing,
        meshPassTokenHandshakeResult(std.testing.allocator, &fx, "", &roots, 0x5555),
    );
}

test "signed MeshPass admission rejects peer key mismatch" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    const issuer = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x63)));
    var other = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x64)));
    defer other.deinit();
    var token_buf: [meshpass.max_token_len]u8 = undefined;
    const token = try meshpass.issue(issuer, .{
        .node_pubkey = other.public_key,
        .realm = "local",
        .roles = meshpass.roles(&.{.relay}),
        .issued_ms = 10,
        .expiry_ms = 100,
        .allowed_frame_families = meshpass.frameFamilies(&.{ .control, .sync, .irc_app, .mooring }),
        .max_fanout = 8,
    });
    const token_bytes = token_buf[0..try meshpass.encode(&token_buf, token)];
    const roots = [_]meshpass.TrustRoot{.{ .public_key = issuer.public_key.toBytes(), .realm = "local" }};

    try std.testing.expectError(
        error.MeshPassTokenInvalid,
        meshPassTokenHandshakeResult(std.testing.allocator, &fx, token_bytes, &roots, 0x6666),
    );
}

test "configured responder rejects a peer that presents no MeshPass" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    // Fail closed: a responder that requires a secret must not accept an empty one.
    try std.testing.expectError(
        error.MeshPassMismatch,
        meshPassHandshakeResult(std.testing.allocator, &fx, "", "responder secret", 0x4444),
    );
}

test "signed prekey encode/decode round-trips, verifies, and rejects truncation" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    const bytes = try encodeSignedPrekey(std.testing.allocator, &fx.i_pre);
    defer std.testing.allocator.free(bytes);

    const decoded = try decodeSignedPrekey(bytes);
    try decoded.verify(500); // within the prekey's [10, 1010] validity window
    try std.testing.expectEqualSlices(u8, &fx.i_pre.node_id, &decoded.node_id);
    try std.testing.expectError(error.InvalidMessage, decodeSignedPrekey(bytes[0 .. bytes.len - 1]));
}

test "tampered transcript signature fails" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    var rng = DeterministicIo{ .s = 0x5555 };
    var initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, fx.cfg_i);
    defer initr.deinit();
    var respr = Responder.init(std.testing.allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, fx.cfg_r);
    defer respr.deinit();
    const m1 = try initr.start(rng.io());
    defer std.testing.allocator.free(m1);
    var m2 = try respr.recv(m1, rng.io());
    defer std.testing.allocator.free(m2);
    m2[m2.len - 1] ^= 1;
    try std.testing.expectError(error.AuthFailed, initr.recv(m2));
}

test "downgrade attempt fails" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    var rng = DeterministicIo{ .s = 0x7777 };
    fx.cfg_i.supported_bands = 0b0011;
    var initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, fx.cfg_i);
    defer initr.deinit();
    var respr = Responder.init(std.testing.allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, fx.cfg_r);
    defer respr.deinit();
    const m1 = try initr.start(rng.io());
    defer std.testing.allocator.free(m1);
    try std.testing.expectError(error.DowngradeAttempt, respr.recv(m1, rng.io()));
}

test "initiator identity and MeshPass are not cleartext in M1" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();
    var rng = DeterministicIo{ .s = 0x9999 };
    var initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, fx.cfg_i);
    defer initr.deinit();
    const m1 = try initr.start(rng.io());
    defer std.testing.allocator.free(m1);
    try std.testing.expect(!contains(m1, &fx.i_pre.node_id));
    try std.testing.expect(!contains(m1, &fx.i_node.public_key));
    try std.testing.expect(!contains(m1, fx.cfg_i.mesh_pass));
}

test "applyToml overrides mooring_max_meshpass_len and restores cleanly" {
    const saved = max_meshpass_len;
    defer max_meshpass_len = saved; // never leak the override into other tests
    const allocator = std.testing.allocator;

    var doc = try toml.parse(allocator, "[tls]\nmooring_max_meshpass_len = 512\n");
    defer doc.deinit(allocator);
    applyToml(&doc);
    try std.testing.expectEqual(@as(usize, 512), max_meshpass_len);

    // Absent / zero leaves the current value unchanged.
    max_meshpass_len = default_max_meshpass_len;
    var zero = try toml.parse(allocator, "[tls]\nmooring_max_meshpass_len = 0\n");
    defer zero.deinit(allocator);
    applyToml(&zero);
    try std.testing.expectEqual(default_max_meshpass_len, max_meshpass_len);
}

test "responder M1 decode rejects oversized MeshPass and accepts capped pass" {
    const saved = max_meshpass_len;
    defer max_meshpass_len = saved;
    max_meshpass_len = 4;

    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();

    var ok_cfg = fx.cfg_i;
    ok_cfg.mesh_pass = "pass";
    var ok_initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, ok_cfg);
    const ok_payload = try ok_initr.buildM1Payload("test-prefix");
    defer std.testing.allocator.free(ok_payload);
    const ok_body = try decodeM1Payload(ok_payload);
    try std.testing.expectEqualSlices(u8, &fx.i_pre.node_id, &ok_body.node_id);

    var oversized_cfg = fx.cfg_i;
    oversized_cfg.mesh_pass = "pass!";
    var oversized_initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, oversized_cfg);
    const oversized_payload = try oversized_initr.buildM1Payload("test-prefix");
    defer std.testing.allocator.free(oversized_payload);
    try std.testing.expectError(error.MeshPassTooLarge, decodeM1Payload(oversized_payload));
}

test "M1ReplayGuard rejects replayed M1 and SignedPrekey rejects overflowing ttl" {
    var fx = try makeFixture(std.testing.allocator);
    defer fx.deinit();

    // Overflowing ttl fails closed instead of trapping.
    try std.testing.expectError(
        error.InvalidMessage,
        SignedPrekey.create(&fx.i_node, &fx.i_kem, fx.cfg_r.realm, 9, std.math.maxInt(u64) - 10, 100, 1, 1, 1),
    );

    var guard = M1ReplayGuard{};
    var cfg_r = fx.cfg_r;
    cfg_r.m1_replay_guard = &guard;

    var initr = Initiator.init(std.testing.allocator, &fx.i_node, fx.i_pre, &fx.i_kem.secret_key, fx.r_pre, fx.cfg_i);
    defer initr.deinit();
    const m1 = try initr.start(std.testing.io);
    defer std.testing.allocator.free(m1);

    var r1 = Responder.init(std.testing.allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, cfg_r);
    defer r1.deinit();
    const m2 = try r1.recv(m1, std.testing.io);
    defer std.testing.allocator.free(m2);

    var r2 = Responder.init(std.testing.allocator, &fx.r_node, fx.r_pre, &fx.r_kem.secret_key, cfg_r);
    defer r2.deinit();
    try std.testing.expectError(error.ReplayDetected, r2.recv(m1, std.testing.io));
}

test "hybrid Ed25519 + ML-DSA-65 Mooring handshake negotiates PQ auth and rejects PQ signature tamper" {
    const realm = @as([32]u8, @splat(0xB2));
    var i_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x11)));
    defer i_node.deinit();
    var r_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x22)));
    defer r_node.deinit();
    var i_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x31)));
    defer i_pq.deinit();
    var r_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x41)));
    defer r_pq.deinit();
    var i_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x33)));
    defer i_kem.wipe();
    var r_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x44)));
    defer r_kem.wipe();

    const bands: u128 = 0b1111;
    const features: u128 = 0b1 | feature_pq_auth_mldsa65;
    const i_pre = try SignedPrekey.createHybrid(&i_node, &i_pq, &i_kem, realm, 1, 10, 1000, 1, bands, features);
    const r_pre = try SignedPrekey.createHybrid(&r_node, &r_pq, &r_kem, realm, 2, 10, 1000, 1, bands, features);
    try i_pre.verify(20);
    try r_pre.verify(20);

    // Encode/decode roundtrip preserves PQ public key and signature.
    const r_pre_wire = try encodeSignedPrekey(std.testing.allocator, &r_pre);
    defer std.testing.allocator.free(r_pre_wire);
    const r_pre_decoded = try decodeSignedPrekey(r_pre_wire);
    try r_pre_decoded.verify(20);

    // Tampering the ML-DSA-65 prekey signature fails even when Ed25519 sig is valid.
    var bad_r_pre = r_pre_decoded;
    bad_r_pre.pq_sig.?[0] ^= 0x01;
    try std.testing.expectError(error.BadSignature, bad_r_pre.verify(20));

    var rng = DeterministicIo{ .s = 0x5151 };
    const cfg_i = Config{ .realm = realm, .supported_bands = bands, .supported_features = features, .require_pq_auth = true, .mesh_pass = "meshpass secret", .now_ms = 20 };
    const cfg_r = Config{ .realm = realm, .supported_bands = bands, .supported_features = features, .require_pq_auth = true, .now_ms = 20 };

    var initr = Initiator.initWithPq(std.testing.allocator, &i_node, &i_pq, i_pre, &i_kem.secret_key, r_pre_decoded, cfg_i);
    defer initr.deinit();
    var respr = Responder.initWithPq(std.testing.allocator, &r_node, &r_pq, r_pre, &r_kem.secret_key, cfg_r);
    defer respr.deinit();

    const m1 = try initr.start(rng.io());
    defer std.testing.allocator.free(m1);
    const m2 = try respr.recv(m1, rng.io());
    defer std.testing.allocator.free(m2);
    var est_i = try initr.recv(m2);
    defer est_i.deinit();
    const est_r = &respr.established.?;

    try std.testing.expect((est_i.accepted_features & feature_pq_auth_mldsa65) != 0);
    try std.testing.expect((est_r.accepted_features & feature_pq_auth_mldsa65) != 0);
    try std.testing.expectEqualSlices(u8, &est_i.send_key.declassify(), &est_r.recv_key.declassify());

    // Tampering M1 PQ signature (mismatched ML-DSA-65 signer key while Ed25519 & prekey remain valid)
    var wrong_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x99)));
    defer wrong_pq.deinit();
    var bad_m1_initr = Initiator.initWithPq(std.testing.allocator, &i_node, &wrong_pq, i_pre, &i_kem.secret_key, r_pre_decoded, cfg_i);
    defer bad_m1_initr.deinit();
    const bad_m1 = try bad_m1_initr.start(rng.io());
    defer std.testing.allocator.free(bad_m1);
    var m1_check_respr = Responder.initWithPq(std.testing.allocator, &r_node, &r_pq, r_pre, &r_kem.secret_key, cfg_r);
    defer m1_check_respr.deinit();
    try std.testing.expectError(error.BadSignature, m1_check_respr.recv(bad_m1, rng.io()));

    // Tampering M2 PQ signature (mismatched ML-DSA-65 signer on responder while Ed25519 & prekey remain valid)
    var m2_check_initr = Initiator.initWithPq(std.testing.allocator, &i_node, &i_pq, i_pre, &i_kem.secret_key, r_pre_decoded, cfg_i);
    defer m2_check_initr.deinit();
    const good_m1_for_m2 = try m2_check_initr.start(rng.io());
    defer std.testing.allocator.free(good_m1_for_m2);
    var bad_m2_respr = Responder.initWithPq(std.testing.allocator, &r_node, &wrong_pq, r_pre, &r_kem.secret_key, cfg_r);
    defer bad_m2_respr.deinit();
    const bad_m2 = try bad_m2_respr.recv(good_m1_for_m2, rng.io());
    defer std.testing.allocator.free(bad_m2);
    try std.testing.expectError(error.BadSignature, m2_check_initr.recv(bad_m2));
}

test "hybrid Mooring mixed-peer negotiation falls back cleanly unless require_pq_auth is set" {
    const realm = @as([32]u8, @splat(0xB3));
    var i_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x12)));
    defer i_node.deinit();
    var r_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x23)));
    defer r_node.deinit();
    var r_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x42)));
    defer r_pq.deinit();
    var i_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x34)));
    defer i_kem.wipe();
    var r_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x45)));
    defer r_kem.wipe();

    const bands: u128 = 0b1111;
    const i_pre = try SignedPrekey.create(&i_node, &i_kem, realm, 1, 10, 1000, 1, bands, 0b1);
    const r_pre = try SignedPrekey.createHybrid(&r_node, &r_pq, &r_kem, realm, 2, 10, 1000, 1, bands, 0b1 | feature_pq_auth_mldsa65);

    var rng = DeterministicIo{ .s = 0x6161 };
    const cfg_i = Config{ .realm = realm, .supported_bands = bands, .supported_features = 0b1, .require_pq_auth = false, .now_ms = 20 };
    const cfg_r = Config{ .realm = realm, .supported_bands = bands, .supported_features = 0b1 | feature_pq_auth_mldsa65, .require_pq_auth = false, .now_ms = 20 };

    // Permissive peers negotiate classical features cleanly.
    var initr = Initiator.init(std.testing.allocator, &i_node, i_pre, &i_kem.secret_key, r_pre, cfg_i);
    defer initr.deinit();
    var respr = Responder.initWithPq(std.testing.allocator, &r_node, &r_pq, r_pre, &r_kem.secret_key, cfg_r);
    defer respr.deinit();
    const m1 = try initr.start(rng.io());
    defer std.testing.allocator.free(m1);
    const m2 = try respr.recv(m1, rng.io());
    defer std.testing.allocator.free(m2);
    var est_i = try initr.recv(m2);
    defer est_i.deinit();
    try std.testing.expectEqual(@as(u128, 0b1), est_i.accepted_features);

    // Responder requiring PQ auth refuses classical-only initiator.
    var strict_cfg_r = cfg_r;
    strict_cfg_r.require_pq_auth = true;
    var initr_strict_test = Initiator.init(std.testing.allocator, &i_node, i_pre, &i_kem.secret_key, r_pre, cfg_i);
    defer initr_strict_test.deinit();
    var respr_strict = Responder.initWithPq(std.testing.allocator, &r_node, &r_pq, r_pre, &r_kem.secret_key, strict_cfg_r);
    defer respr_strict.deinit();
    const m1_s = try initr_strict_test.start(rng.io());
    defer std.testing.allocator.free(m1_s);
    try std.testing.expectError(error.PqAuthRequired, respr_strict.recv(m1_s, rng.io()));

    // Initiator requiring PQ auth refuses classical-only responder.
    const r_classical_pre = try SignedPrekey.create(&r_node, &r_kem, realm, 3, 10, 1000, 1, bands, 0b1);
    var strict_cfg_i = cfg_i;
    strict_cfg_i.supported_features = 0b1 | feature_pq_auth_mldsa65;
    strict_cfg_i.require_pq_auth = true;
    var initr_fail = Initiator.init(std.testing.allocator, &i_node, i_pre, &i_kem.secret_key, r_classical_pre, strict_cfg_i);
    defer initr_fail.deinit();
    try std.testing.expectError(error.PqAuthRequired, initr_fail.start(rng.io()));
}

test "Initiator.start returns MeshPassTooLarge instead of panicking when M1 payload exceeds u16 wire length" {
    const saved = max_meshpass_len;
    defer max_meshpass_len = saved;
    max_meshpass_len = std.math.maxInt(u16);

    const allocator = std.testing.allocator;
    const realm = @as([32]u8, @splat(0xC4));
    var i_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x15)));
    defer i_node.deinit();
    var r_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x26)));
    defer r_node.deinit();
    var i_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x37)));
    defer i_pq.deinit();
    var r_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x48)));
    defer r_pq.deinit();
    var i_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x59)));
    defer i_kem.wipe();
    var r_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x6A)));
    defer r_kem.wipe();

    const bands: u128 = 0b1111;
    const hybrid_features: u128 = 0b1 | feature_pq_auth_mldsa65;
    const i_pre_hybrid = try SignedPrekey.createHybrid(&i_node, &i_pq, &i_kem, realm, 1, 10, 1000, 1, bands, hybrid_features);
    const r_pre_hybrid = try SignedPrekey.createHybrid(&r_node, &r_pq, &r_kem, realm, 2, 10, 1000, 1, bands, hybrid_features);

    // Hybrid PQ M1 adds ~10 KiB of prekey + signatures, so a 60,000-byte
    // mesh_pass exceeds u16 M1 payload length despite fitting in max_meshpass_len.
    const big_hybrid_pass = try allocator.alloc(u8, 60_000);
    defer allocator.free(big_hybrid_pass);
    @memset(big_hybrid_pass, 'P');

    var rng = DeterministicIo{ .s = 0x7171 };
    const cfg_hybrid = Config{
        .realm = realm,
        .supported_bands = bands,
        .supported_features = hybrid_features,
        .require_pq_auth = true,
        .mesh_pass = big_hybrid_pass,
        .now_ms = 20,
    };
    var initr_hybrid = Initiator.initWithPq(allocator, &i_node, &i_pq, i_pre_hybrid, &i_kem.secret_key, r_pre_hybrid, cfg_hybrid);
    defer initr_hybrid.deinit();
    try std.testing.expectError(error.MeshPassTooLarge, initr_hybrid.start(rng.io()));
    try std.testing.expectEqual(State.idle, initr_hybrid.state);

    // Classical M1 framing also overflows u16 when mesh_pass is near 65535.
    const i_pre_cls = try SignedPrekey.create(&i_node, &i_kem, realm, 3, 10, 1000, 1, bands, 0b1);
    const r_pre_cls = try SignedPrekey.create(&r_node, &r_kem, realm, 4, 10, 1000, 1, bands, 0b1);
    const big_cls_pass = try allocator.alloc(u8, 65_000);
    defer allocator.free(big_cls_pass);
    @memset(big_cls_pass, 'C');
    const cfg_cls = Config{
        .realm = realm,
        .supported_bands = bands,
        .supported_features = 0b1,
        .mesh_pass = big_cls_pass,
        .now_ms = 20,
    };
    var initr_cls = Initiator.init(allocator, &i_node, i_pre_cls, &i_kem.secret_key, r_pre_cls, cfg_cls);
    defer initr_cls.deinit();
    try std.testing.expectError(error.MeshPassTooLarge, initr_cls.start(rng.io()));
    try std.testing.expectEqual(State.idle, initr_cls.state);
}

test "hybridRootDigest domain-separates Ed25519 + ML-DSA-65 keys and pqRootAllowed enforces pins" {
    try std.testing.expectEqualStrings("onyx-mooring-hybrid-root-v1\x00", hybrid_root_domain);
    try std.testing.expectEqual(@as(usize, 28), hybrid_root_domain.len);
    // Helix s2s_snapshot compatibility: Established wire size must remain unchanged.
    try std.testing.expectEqual(@as(usize, 208), Established.serialized_len);

    var ed_a = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x11)));
    defer ed_a.deinit();
    var ed_b = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x22)));
    defer ed_b.deinit();
    var pq_a = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x33)));
    defer pq_a.deinit();
    var pq_b = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x44)));
    defer pq_b.deinit();

    const digest_aa = hybridRootDigest(ed_a.public_key, pq_a.public_key);
    var expected: [32]u8 = undefined;
    var h = Blake3.init(.{});
    h.update(hybrid_root_domain);
    h.update(&ed_a.public_key);
    h.update(&pq_a.public_key);
    h.final(&expected);
    try std.testing.expectEqualSlices(u8, &expected, &digest_aa);

    // Changing either Ed25519 or ML-DSA-65 public key changes the digest.
    const digest_ab = hybridRootDigest(ed_a.public_key, pq_b.public_key);
    const digest_ba = hybridRootDigest(ed_b.public_key, pq_a.public_key);
    try std.testing.expect(!std.mem.eql(u8, &digest_aa, &digest_ab));
    try std.testing.expect(!std.mem.eql(u8, &digest_aa, &digest_ba));

    // Empty root list disables pinning (even for classical-only peers).
    try std.testing.expect(pqRootAllowed(&.{}, ed_a.public_key, null));
    try std.testing.expect(pqRootAllowed(&.{}, ed_a.public_key, pq_a.public_key));

    // Non-empty root list fails closed on null PQ key and on mismatched PQ or Ed25519 key.
    const roots = [_][32]u8{ digest_ba, digest_aa };
    try std.testing.expect(!pqRootAllowed(&roots, ed_a.public_key, null));
    try std.testing.expect(pqRootAllowed(&roots, ed_a.public_key, pq_a.public_key));
    try std.testing.expect(pqRootAllowed(&roots, ed_b.public_key, pq_a.public_key));
    try std.testing.expect(!pqRootAllowed(&roots, ed_a.public_key, pq_b.public_key));
}

test "Mooring trusted_pq_roots pins hybrid identities and blocks quantum-MITM key substitution" {
    const allocator = std.testing.allocator;
    const realm = @as([32]u8, @splat(0xD1));
    var i_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x11)));
    defer i_node.deinit();
    var r_node = try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x22)));
    defer r_node.deinit();
    var i_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x31)));
    defer i_pq.deinit();
    var r_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x41)));
    defer r_pq.deinit();
    var mitm_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0x99)));
    defer mitm_pq.deinit();
    var i_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x51)));
    defer i_kem.wipe();
    var r_kem = try xwing.KeyPair.generateDeterministic(@as([32]u8, @splat(0x61)));
    defer r_kem.wipe();

    const bands: u128 = 0b1111;
    const pq_features: u128 = 0b1 | feature_pq_auth_mldsa65;
    const i_pre = try SignedPrekey.createHybrid(&i_node, &i_pq, &i_kem, realm, 1, 10, 1000, 1, bands, pq_features);
    const r_pre = try SignedPrekey.createHybrid(&r_node, &r_pq, &r_kem, realm, 2, 10, 1000, 1, bands, pq_features);
    const i_root = [_][32]u8{hybridRootDigest(i_node.public_key, i_pq.public_key)};
    const r_root = [_][32]u8{hybridRootDigest(r_node.public_key, r_pq.public_key)};

    var rng = DeterministicIo{ .s = 0x8181 };
    const cfg_i = Config{
        .realm = realm,
        .supported_bands = bands,
        .supported_features = pq_features,
        .require_pq_auth = true,
        .trusted_pq_roots = &r_root,
        .now_ms = 20,
    };
    const cfg_r = Config{
        .realm = realm,
        .supported_bands = bands,
        .supported_features = pq_features,
        .require_pq_auth = true,
        .trusted_pq_roots = &i_root,
        .now_ms = 20,
    };

    // 1. Pinned genuine hybrid peers establish cleanly.
    {
        var initr = Initiator.initWithPq(allocator, &i_node, &i_pq, i_pre, &i_kem.secret_key, r_pre, cfg_i);
        defer initr.deinit();
        var respr = Responder.initWithPq(allocator, &r_node, &r_pq, r_pre, &r_kem.secret_key, cfg_r);
        defer respr.deinit();
        const m1 = try initr.start(rng.io());
        defer allocator.free(m1);
        const m2 = try respr.recv(m1, rng.io());
        defer allocator.free(m2);
        var est_i = try initr.recv(m2);
        defer est_i.deinit();
        try std.testing.expectEqualSlices(u8, &est_i.send_key.declassify(), &respr.established.?.recv_key.declassify());
    }

    // 2. Quantum-MITM on responder: attacker has victim responder's Ed25519 key
    //    and substitutes a fresh ML-DSA-65 keypair. Initiator.start fails closed
    //    with IdentityMismatch BEFORE sending M1.
    {
        const mitm_r_pre = try SignedPrekey.createHybrid(&r_node, &mitm_pq, &r_kem, realm, 3, 10, 1000, 1, bands, pq_features);
        try mitm_r_pre.verify(20);
        var initr = Initiator.initWithPq(allocator, &i_node, &i_pq, i_pre, &i_kem.secret_key, mitm_r_pre, cfg_i);
        defer initr.deinit();
        try std.testing.expectError(error.IdentityMismatch, initr.start(rng.io()));
        try std.testing.expectEqual(State.idle, initr.state);
    }

    // 3. Initiator.recv also enforces trusted_pq_roots on M2 if pin changes.
    {
        var initr = Initiator.initWithPq(allocator, &i_node, &i_pq, i_pre, &i_kem.secret_key, r_pre, cfg_i);
        defer initr.deinit();
        var respr = Responder.initWithPq(allocator, &r_node, &r_pq, r_pre, &r_kem.secret_key, cfg_r);
        defer respr.deinit();
        const m1 = try initr.start(rng.io());
        defer allocator.free(m1);
        const m2 = try respr.recv(m1, rng.io());
        defer allocator.free(m2);
        // Pin no longer matches responder's hybrid digest before M2 verification.
        initr.cfg.trusted_pq_roots = &i_root;
        try std.testing.expectError(error.IdentityMismatch, initr.recv(m2));
        try std.testing.expectEqual(State.m1_sent, initr.state);
    }

    // 4. Quantum-MITM on initiator: attacker has victim initiator's Ed25519 key
    //    and substitutes a fresh ML-DSA-65 keypair. Responder.recv fails closed
    //    with IdentityMismatch BEFORE recording M1 in replay guard or emitting M2.
    {
        const mitm_i_pre = try SignedPrekey.createHybrid(&i_node, &mitm_pq, &i_kem, realm, 4, 10, 1000, 1, bands, pq_features);
        try mitm_i_pre.verify(20);
        var mitm_initr = Initiator.initWithPq(allocator, &i_node, &mitm_pq, mitm_i_pre, &i_kem.secret_key, r_pre, cfg_i);
        defer mitm_initr.deinit();
        const mitm_m1 = try mitm_initr.start(rng.io());
        defer allocator.free(mitm_m1);

        var guard = M1ReplayGuard{};
        var guarded_cfg_r = cfg_r;
        guarded_cfg_r.m1_replay_guard = &guard;
        var respr = Responder.initWithPq(allocator, &r_node, &r_pq, r_pre, &r_kem.secret_key, guarded_cfg_r);
        defer respr.deinit();
        try std.testing.expectError(error.IdentityMismatch, respr.recv(mitm_m1, rng.io()));
        try std.testing.expectEqual(State.idle, respr.state);
        try std.testing.expect(respr.established == null);

        var m1_digest: [32]u8 = undefined;
        Blake3.hash(mitm_m1, &m1_digest, .{});
        try std.testing.expect(!guard.contains(m1_digest, 20));
    }

    // 5. Classical-only peer is rejected with PqAuthRequired whenever
    //    trusted_pq_roots is non-empty, even if require_pq_auth = false.
    {
        const r_cls_pre = try SignedPrekey.create(&r_node, &r_kem, realm, 5, 10, 1000, 1, bands, 0b1);
        var pin_only_cfg_i = cfg_i;
        pin_only_cfg_i.require_pq_auth = false;
        var initr = Initiator.initWithPq(allocator, &i_node, &i_pq, i_pre, &i_kem.secret_key, r_cls_pre, pin_only_cfg_i);
        defer initr.deinit();
        try std.testing.expectError(error.PqAuthRequired, initr.start(rng.io()));
        try std.testing.expectEqual(State.idle, initr.state);

        const i_cls_pre = try SignedPrekey.create(&i_node, &i_kem, realm, 6, 10, 1000, 1, bands, 0b1);
        const cls_cfg_i = Config{ .realm = realm, .supported_bands = bands, .supported_features = 0b1, .now_ms = 20 };
        var cls_initr = Initiator.init(allocator, &i_node, i_cls_pre, &i_kem.secret_key, r_pre, cls_cfg_i);
        defer cls_initr.deinit();
        const cls_m1 = try cls_initr.start(rng.io());
        defer allocator.free(cls_m1);

        var guard = M1ReplayGuard{};
        var pin_only_cfg_r = cfg_r;
        pin_only_cfg_r.require_pq_auth = false;
        pin_only_cfg_r.m1_replay_guard = &guard;
        var respr = Responder.initWithPq(allocator, &r_node, &r_pq, r_pre, &r_kem.secret_key, pin_only_cfg_r);
        defer respr.deinit();
        try std.testing.expectError(error.PqAuthRequired, respr.recv(cls_m1, rng.io()));
        try std.testing.expectEqual(State.idle, respr.state);
        var cls_digest: [32]u8 = undefined;
        Blake3.hash(cls_m1, &cls_digest, .{});
        try std.testing.expect(!guard.contains(cls_digest, 20));
    }
}
