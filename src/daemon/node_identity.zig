// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Daemon node identity: derive the Mooring handshake material from config.
//!
//! The sovereign identity is a 32-byte Ed25519 seed (config `node.secret_key`,
//! hex). From it we deterministically derive everything `SecureLink` needs to run
//! the PQ-hybrid AKE on the live S2S path:
//!   * the Ed25519 static keypair (signs prekeys + transcripts),
//!   * an X-Wing KEM keypair (seed = BLAKE3("MZ-KEM" ++ seed), domain-separated
//!     so the KEM key can't be confused with the signing key),
//!   * the 20-byte node id = BLAKE3-160(Ed25519 public key) — Onyx Server's sole
//!     identity (matches mooring_handshake's convention),
//!   * the realm id = BLAKE3(realm string), so an operator can name a realm
//!     ("local") and get a stable 32-byte RealmId.
//!
//! Holding the seed, both peers derive identical prekeys, so the handshake is
//! reproducible and the derived `node_id`/`shortId` agree across the mesh.
const std = @import("std");

const sign = @import("../crypto/sign.zig");
const pq_sign = @import("../crypto/pq_sign.zig");
const xwing = @import("../crypto/xwing.zig");
const hs = @import("../crypto/mooring_handshake.zig");
const node_short_id = @import("../crypto/node_short_id.zig");

const Blake3 = std.crypto.hash.Blake3;

pub const Error = error{ BadSeed, BadRealm, SecretPageUnavailable } || std.crypto.errors.IdentityElementError || xwing.Error || pq_sign.Error;

pub const NodeIdentity = struct {
    sign_kp: sign.KeyPair,
    pq_sign_kp: pq_sign.KeyPair,
    kem_kp: xwing.KeyPair,
    node_id: [20]u8,
    realm: [32]u8,

    pub fn deinit(self: *NodeIdentity) void {
        self.sign_kp.deinit();
        self.pq_sign_kp.deinit();
        self.kem_kp.wipe();
        self.* = undefined;
    }

    /// The u64 mesh routing handle for this node (matches the peer-side bridge).
    pub fn shortId(self: *const NodeIdentity) u64 {
        return node_short_id.shortId(self.node_id);
    }

    /// Canonical 32-byte hybrid trust-root digest binding this node's Ed25519
    /// and ML-DSA-65 signing public keys.
    pub fn hybridRootDigest(self: *const NodeIdentity) [32]u8 {
        return hs.hybridRootDigest(self.sign_kp.public_key, self.pq_sign_kp.public_key);
    }

    /// Lowercase hex spelling of `hybridRootDigest` (64 characters).
    pub fn hybridRootDigestHex(self: *const NodeIdentity) [64]u8 {
        return std.fmt.bytesToHex(self.hybridRootDigest(), .lower);
    }

    /// Build a signed prekey for this node (the AKE's transport prekey).
    pub fn signedPrekey(
        self: *const NodeIdentity,
        prekey_id: u64,
        now_ms: u64,
        ttl_ms: u64,
        bands: u128,
        features: u128,
    ) hs.Error!hs.SignedPrekey {
        if ((features & hs.feature_pq_auth_mldsa65) != 0) {
            return hs.SignedPrekey.createHybrid(&self.sign_kp, &self.pq_sign_kp, &self.kem_kp, self.realm, prekey_id, now_ms, ttl_ms, 1, bands, features);
        }
        return hs.SignedPrekey.create(&self.sign_kp, &self.kem_kp, self.realm, prekey_id, now_ms, ttl_ms, 1, bands, features);
    }
};

fn realmId(realm: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Blake3.hash(realm, &out, .{});
    return out;
}

fn nodeIdFromKey(pk: sign.PublicKey) [20]u8 {
    var full: [32]u8 = undefined;
    Blake3.hash(&pk, &full, .{});
    return full[0..20].*;
}

/// Derive Onyx Server's canonical 20-byte node id from an Ed25519 public key.
pub fn nodeIdFromPublicKey(pk: sign.PublicKey) [20]u8 {
    return nodeIdFromKey(pk);
}

/// Decode a 32-byte hybrid Ed25519 + ML-DSA-65 trust-root digest from 64-char
/// hex or standard base64, stripping an optional `"hybrid:"` (case-insensitive)
/// prefix. Returns `null` on empty, wrong-length, or malformed input.
pub fn decodeHybridRootDigest(text: []const u8) ?[32]u8 {
    const prefix = "hybrid:";
    const body = if (text.len >= prefix.len and std.ascii.eqlIgnoreCase(text[0..prefix.len], prefix))
        text[prefix.len..]
    else
        text;
    if (body.len == 0) return null;
    var out: [32]u8 = undefined;
    if (body.len == out.len * 2) {
        _ = std.fmt.hexToBytes(&out, body) catch return null;
        return out;
    }
    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(body) catch return null;
    if (decoded_len != out.len) return null;
    std.base64.standard.Decoder.decode(&out, body) catch return null;
    return out;
}

fn kemSeed(seed: *const [32]u8) [32]u8 {
    var h = Blake3.init(.{});
    h.update("MZ-KEM");
    h.update(seed);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

fn pqSignSeed(seed: *const [32]u8) [32]u8 {
    var h = Blake3.init(.{});
    h.update("MZ-MLDSA65");
    h.update(seed);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

/// Derive a full identity from a raw 32-byte Ed25519 seed and a realm name.
pub fn fromSeed(seed: [32]u8, realm: []const u8) Error!NodeIdentity {
    // Work from one mutable stack copy and wipe it (and the derived KEM/PQ-sign
    // seeds) on every exit; by-value copies inside callees are theirs.
    var seed_local = seed;
    defer std.crypto.secureZero(u8, &seed_local);
    var kem_seed = kemSeed(&seed_local);
    defer std.crypto.secureZero(u8, &kem_seed);
    var pq_seed = pqSignSeed(&seed_local);
    defer std.crypto.secureZero(u8, &pq_seed);
    var sign_kp = try sign.KeyPair.fromSeed(seed_local);
    errdefer sign_kp.deinit();
    var pq_sign_kp = try pq_sign.KeyPair.fromSeed(pq_seed);
    errdefer pq_sign_kp.deinit();
    const kem_kp = try xwing.KeyPair.generateDeterministic(kem_seed);
    return .{
        .sign_kp = sign_kp,
        .pq_sign_kp = pq_sign_kp,
        .kem_kp = kem_kp,
        .node_id = nodeIdFromKey(sign_kp.public_key),
        .realm = realmId(realm),
    };
}

/// Derive an identity from config: `secret_hex` is the 64-char hex of the 32-byte
/// seed (`node.secret_key`); `realm` is `mesh.realm`.
pub fn fromConfig(secret_hex: []const u8, realm: []const u8) Error!NodeIdentity {
    if (secret_hex.len != 64) return error.BadSeed;
    var seed: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    _ = std.fmt.hexToBytes(&seed, secret_hex) catch return error.BadSeed;
    return fromSeed(seed, realm);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "fromSeed is deterministic and yields a usable, verifiable prekey" {
    const seed = @as([32]u8, @splat(0x42));
    var id1 = try fromSeed(seed, "local");
    defer id1.deinit();
    var id2 = try fromSeed(seed, "local");
    defer id2.deinit();

    try testing.expectEqualSlices(u8, &id1.node_id, &id2.node_id);
    try testing.expectEqual(id1.shortId(), id2.shortId());
    try testing.expectEqualSlices(u8, &id1.realm, &id2.realm);

    // The derived prekey verifies against its own embedded identity.
    const pre = try id1.signedPrekey(1, 1000, 10_000, 0b1111, 0b1);
    try pre.verify(1500);
    try testing.expectEqualSlices(u8, &id1.node_id, &pre.node_id);
}

test "distinct seeds give distinct node ids; distinct realms give distinct realm ids" {
    var a = try fromSeed(@as([32]u8, @splat(1)), "local");
    defer a.deinit();
    var b = try fromSeed(@as([32]u8, @splat(2)), "local");
    defer b.deinit();
    try testing.expect(!std.mem.eql(u8, &a.node_id, &b.node_id));

    var c = try fromSeed(@as([32]u8, @splat(1)), "other-realm");
    defer c.deinit();
    try testing.expectEqualSlices(u8, &a.node_id, &c.node_id); // same seed -> same node id
    try testing.expect(!std.mem.eql(u8, &a.realm, &c.realm)); // different realm
}

test "fromConfig parses a hex seed and rejects bad input" {
    const hex = &repeatBytes("42", 32); // 64 hex chars
    var id = try fromConfig(hex, "local");
    defer id.deinit();
    try testing.expectEqual((try fromSeed(@as([32]u8, @splat(0x42)), "local")).shortId(), id.shortId());

    try testing.expectError(error.BadSeed, fromConfig("abcd", "local")); // too short
    try testing.expectError(error.BadSeed, fromConfig(&repeatBytes("zz", 32), "local")); // non-hex
}

test "fromSeed derives deterministic domain-separated ML-DSA-65 identity and hybrid prekey" {
    const seed = @as([32]u8, @splat(0x73));
    var id1 = try fromSeed(seed, "local");
    defer id1.deinit();
    var id2 = try fromSeed(seed, "local");
    defer id2.deinit();

    try testing.expectEqualSlices(u8, &id1.pq_sign_kp.public_key, &id2.pq_sign_kp.public_key);
    try testing.expect(!std.mem.eql(u8, &id1.pq_sign_kp.public_key[0..32].*, &id1.sign_kp.public_key));

    const pre = try id1.signedPrekey(7, 1000, 10_000, 0b1111, 0b1 | hs.feature_pq_auth_mldsa65);
    try pre.verify(1500);
    try testing.expect(pre.pq_public_key != null);
    try testing.expectEqualSlices(u8, &id1.pq_sign_kp.public_key, &pre.pq_public_key.?);
}

test "hybridRootDigest, hybridRootDigestHex, and decodeHybridRootDigest round-trip hex, base64, and hybrid: prefix" {
    var id1 = try fromSeed(@as([32]u8, @splat(0x74)), "local");
    defer id1.deinit();
    var id2 = try fromSeed(@as([32]u8, @splat(0x75)), "local");
    defer id2.deinit();

    const digest = id1.hybridRootDigest();
    const expected = hs.hybridRootDigest(id1.sign_kp.public_key, id1.pq_sign_kp.public_key);
    try testing.expectEqualSlices(u8, &expected, &digest);
    try testing.expect(!std.mem.eql(u8, &digest, &id2.hybridRootDigest()));

    const hex_lower = id1.hybridRootDigestHex();
    try testing.expectEqualSlices(u8, &digest, &(decodeHybridRootDigest(&hex_lower) orelse return error.TestUnexpectedResult));

    const hex_upper = std.fmt.bytesToHex(digest, .upper);
    try testing.expectEqualSlices(u8, &digest, &(decodeHybridRootDigest(&hex_upper) orelse return error.TestUnexpectedResult));

    var prefixed_lower: [7 + 64]u8 = undefined;
    @memcpy(prefixed_lower[0..7], "hybrid:");
    @memcpy(prefixed_lower[7..], &hex_lower);
    try testing.expectEqualSlices(u8, &digest, &(decodeHybridRootDigest(&prefixed_lower) orelse return error.TestUnexpectedResult));

    var prefixed_upper: [7 + 64]u8 = undefined;
    @memcpy(prefixed_upper[0..7], "HYBRID:");
    @memcpy(prefixed_upper[7..], &hex_upper);
    try testing.expectEqualSlices(u8, &digest, &(decodeHybridRootDigest(&prefixed_upper) orelse return error.TestUnexpectedResult));

    var b64_buf: [std.base64.standard.Encoder.calcSize(32)]u8 = undefined;
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, &digest);
    try testing.expectEqualSlices(u8, &digest, &(decodeHybridRootDigest(b64) orelse return error.TestUnexpectedResult));

    var prefixed_b64: [7 + b64_buf.len]u8 = undefined;
    @memcpy(prefixed_b64[0..7], "Hybrid:");
    @memcpy(prefixed_b64[7..], b64);
    try testing.expectEqualSlices(u8, &digest, &(decodeHybridRootDigest(&prefixed_b64) orelse return error.TestUnexpectedResult));

    // Reject empty, prefix-only, malformed hex, wrong-length base64, and double prefix.
    try testing.expect(decodeHybridRootDigest("") == null);
    try testing.expect(decodeHybridRootDigest("hybrid:") == null);
    try testing.expect(decodeHybridRootDigest("abcd") == null);
    try testing.expect(decodeHybridRootDigest(&repeatBytes("zz", 32)) == null);
    try testing.expect(decodeHybridRootDigest("hybrid:hybrid:" ++ repeatBytes("aa", 32)) == null);
    try testing.expect(decodeHybridRootDigest(" " ++ repeatBytes("aa", 32)) == null);
    var short_b64_buf: [std.base64.standard.Encoder.calcSize(31)]u8 = undefined;
    const short_b64 = std.base64.standard.Encoder.encode(&short_b64_buf, digest[0..31]);
    try testing.expect(decodeHybridRootDigest(short_b64) == null);
    var bad_b64 = b64_buf;
    bad_b64[0] = '!';
    try testing.expect(decodeHybridRootDigest(&bad_b64) == null);
}

fn repeatBytes(comptime s: []const u8, comptime n: usize) [s.len * n]u8 {
    var b: [s.len * n]u8 = undefined;
    for (0..n) |i| @memcpy(b[i * s.len ..][0..s.len], s);
    return b;
}
