// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! ML-DSA-65 (FIPS 204) post-quantum digital signatures for hybrid node
//! authentication alongside Ed25519.
//!
//! Keys are kept compact as `(public_key, seed)` using `Secret(Seed)` so
//! identity structures avoid carrying pre-expanded ~40 KiB lattice matrices.
//! Expanded keypairs are materialized transiently during key derivation and
//! signing, then securely zeroed before returning.

const std = @import("std");
const Secret = @import("secret.zig").Secret;
const ml_dsa = @import("ml_dsa.zig");

pub const Scheme = std.crypto.sign.mldsa.MLDSA65;
pub const public_key_len = Scheme.PublicKey.encoded_length;
pub const signature_len = Scheme.Signature.encoded_length;
pub const seed_len = 32;

pub const PublicKey = [public_key_len]u8;
pub const Signature = [signature_len]u8;
pub const Seed = [seed_len]u8;

pub const Error = error{ ContextTooLong, InvalidEncoding, BadSignature };

/// Compact ML-DSA-65 identity keypair storing the encoded public key and
/// wrapped 32-byte generation seed.
pub const KeyPair = struct {
    public_key: PublicKey,
    seed: Secret(Seed),

    /// Deterministically derive an ML-DSA-65 keypair from a 32-byte seed.
    pub fn fromSeed(seed: Seed) Error!KeyPair {
        var s = seed;
        defer std.crypto.secureZero(u8, &s);
        var kp = Scheme.KeyPair.generateDeterministic(s) catch return error.InvalidEncoding;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
        return .{
            .public_key = kp.public_key.toBytes(),
            .seed = Secret(Seed).init(s),
        };
    }

    /// Zeroize the stored secret seed and public key.
    pub fn deinit(self: *KeyPair) void {
        self.seed.wipe();
        std.crypto.secureZero(u8, &self.public_key);
    }

    /// Sign `msg` under FIPS 204 pure context `domain` (<= 255 bytes).
    /// When `rng` is non-null, hedged FIPS 204 signing randomness is used.
    pub fn signCtx(self: *const KeyPair, domain: []const u8, msg: []const u8, rng: ?std.Io) Error!Signature {
        if (domain.len > 255) return error.ContextTooLong;
        var s = self.seed.declassify();
        defer std.crypto.secureZero(u8, &s);
        var kp = Scheme.KeyPair.generateDeterministic(s) catch return error.InvalidEncoding;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));

        const sig = if (rng) |io| blk: {
            var noise: [Scheme.noise_length]u8 = undefined;
            io.random(&noise);
            defer std.crypto.secureZero(u8, &noise);
            break :blk kp.signWithContext(msg, noise, domain) catch return error.ContextTooLong;
        } else kp.signWithContext(msg, null, domain) catch return error.ContextTooLong;
        return sig.toBytes();
    }
};

/// Verify a pure FIPS 204 ML-DSA-65 signature with context `domain`.
pub fn verifyCtx(domain: []const u8, msg: []const u8, sig_bytes: Signature, pk_bytes: PublicKey) bool {
    if (domain.len > 255) return false;
    const pk = Scheme.PublicKey.fromBytes(pk_bytes) catch return false;
    const sig = Scheme.Signature.fromBytes(sig_bytes) catch return false;
    sig.verifyWithContext(msg, pk, domain) catch return false;
    return true;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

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

test "pq_sign ML-DSA-65 deterministic and hedged round-trip, tamper, and domain separation" {
    var kp = try KeyPair.fromSeed(@splat(0x42));
    defer kp.deinit();

    const msg = "onyx-server hybrid post-quantum node transcript";
    const ctx = "tsumugi-m1-mldsa65-v1";

    const det_sig = try kp.signCtx(ctx, msg, null);
    try testing.expect(verifyCtx(ctx, msg, det_sig, kp.public_key));

    var rng = DeterministicIo{ .s = 0x9E3779B97F4A7C15 };
    const hedged_sig = try kp.signCtx(ctx, msg, rng.io());
    try testing.expect(verifyCtx(ctx, msg, hedged_sig, kp.public_key));

    // Context / domain mismatch must fail.
    try testing.expect(!verifyCtx("tsumugi-m2-mldsa65-v1", msg, det_sig, kp.public_key));

    // Message tamper must fail.
    var bad_msg: [msg.len]u8 = msg.*;
    bad_msg[0] ^= 1;
    try testing.expect(!verifyCtx(ctx, &bad_msg, det_sig, kp.public_key));

    // Signature tamper must fail.
    var bad_sig = det_sig;
    bad_sig[0] ^= 1;
    try testing.expect(!verifyCtx(ctx, msg, bad_sig, kp.public_key));

    // Wrong public key must fail.
    var other = try KeyPair.fromSeed(@splat(0x43));
    defer other.deinit();
    try testing.expect(!verifyCtx(ctx, msg, det_sig, other.public_key));

    // Over-long context fails cleanly.
    const long_ctx: [256]u8 = @splat('a');
    try testing.expectError(error.ContextTooLong, kp.signCtx(&long_ctx, msg, null));
    try testing.expect(!verifyCtx(&long_ctx, msg, det_sig, kp.public_key));
}

test "pq_sign signatures verify under independent ACVP-gated ml_dsa.verify65" {
    var kp = try KeyPair.fromSeed(@splat(0x5A));
    defer kp.deinit();

    const msg = "independent FIPS 204 cross-verification vector";
    const ctx = "tsumugi-m1-mldsa65-v1";
    const sig = try kp.signCtx(ctx, msg, null);

    try testing.expect(verifyCtx(ctx, msg, sig, kp.public_key));
    try testing.expect(ml_dsa.verify65(&kp.public_key, msg, ctx, &sig));
    try testing.expect(!ml_dsa.verify65(&kp.public_key, msg, "wrong-ctx", &sig));
}
