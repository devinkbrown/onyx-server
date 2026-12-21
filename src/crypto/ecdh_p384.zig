// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Ephemeral ECDH over NIST P-384 (secp384r1) for TLS 1.3 `SecP384r1MLKEM1024`.
//!
//! Mirrors `ecdh_p256.zig`: every secret-scalar operation (`[d]G` and `[d]Q`)
//! executes on the constant-time arithmetic in `p384_ct.zig`. Public peer
//! points are validated against SEC1 uncompressed encoding, curve membership,
//! and non-identity before multiplication.

const std = @import("std");
const random_mod = @import("random.zig");
const p384_ct = @import("p384_ct.zig");

const P384 = std.crypto.ecc.P384;
const scalar = P384.scalar;

/// Length of a P-384 scalar / shared secret X-coordinate in bytes.
pub const scalar_length: usize = 48;
/// Length of an uncompressed SEC1 public key (`0x04 || X || Y`).
pub const public_length: usize = 97;
const sec1_uncompressed_prefix: u8 = 0x04;

pub const EcdhError = error{
    InvalidPrivateKey,
    InvalidPublicKey,
    IdentityElement,
    EntropyUnavailable,
};

pub const KeyPair = struct {
    secret: [scalar_length]u8,
    public_sec1: [public_length]u8,

    pub fn wipe(self: *KeyPair) void {
        std.crypto.secureZero(u8, &self.secret);
    }
};

comptime {
    if (@bitSizeOf(usize) != 64) {
        @compileError("ecdh_p384 targets 64-bit platforms only");
    }
}

fn osEntropy(buf: []u8) EcdhError!void {
    random_mod.fillOsEntropy(buf) catch return error.EntropyUnavailable;
}

fn derivePublic(secret: [scalar_length]u8) EcdhError![public_length]u8 {
    var point = p384_ct.mulBaseCt(secret);
    defer point.wipe();
    const aff = point.affine() orelse return error.InvalidPrivateKey;
    return [_]u8{sec1_uncompressed_prefix} ++ aff.x ++ aff.y;
}

fn validateScalar(secret: [scalar_length]u8) EcdhError!void {
    scalar.rejectNonCanonical(secret, .big) catch return error.InvalidPrivateKey;
    var is_zero: u8 = 0;
    for (secret) |b| is_zero |= b;
    if (is_zero == 0) return error.InvalidPrivateKey;
}

pub fn generate() EcdhError!KeyPair {
    var seed: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try osEntropy(&seed);

    var csprng = std.Random.DefaultCsprng.init(seed);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&csprng));
    const rng = csprng.random();

    var attempts: usize = 0;
    while (attempts < 128) : (attempts += 1) {
        var candidate: [scalar_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &candidate);
        rng.bytes(&candidate);
        validateScalar(candidate) catch continue;
        const public_sec1 = try derivePublic(candidate);
        return KeyPair{ .secret = candidate, .public_sec1 = public_sec1 };
    }
    return error.EntropyUnavailable;
}

pub fn generateDeterministic(seed: [scalar_length]u8) EcdhError!KeyPair {
    var secret = p384_ct.Scalar.fromBytesReduce(seed).toBytes();
    defer std.crypto.secureZero(u8, &secret);
    try validateScalar(secret);
    const public_sec1 = try derivePublic(secret);
    return KeyPair{ .secret = secret, .public_sec1 = public_sec1 };
}

pub fn parsePoint(sec1: [public_length]u8) EcdhError!P384 {
    if (sec1[0] != sec1_uncompressed_prefix) return error.InvalidPublicKey;
    const point = P384.fromSec1(&sec1) catch return error.InvalidPublicKey;
    point.rejectIdentity() catch return error.IdentityElement;
    return point;
}

pub fn sharedSecret(
    my_secret: [scalar_length]u8,
    peer_sec1: [public_length]u8,
) EcdhError![scalar_length]u8 {
    try validateScalar(my_secret);
    _ = try parsePoint(peer_sec1);
    const peer = p384_ct.Point.fromAffine(peer_sec1[1..49].*, peer_sec1[49..97].*) orelse
        return error.InvalidPublicKey;
    return p384_ct.ecdhX(peer, my_secret) orelse error.IdentityElement;
}

// -- Tests -------------------------------------------------------------------

const testing = std.testing;

test "P-384 two key pairs derive the same shared secret" {
    var a = try generate();
    defer a.wipe();
    var b = try generate();
    defer b.wipe();
    const ab = try sharedSecret(a.secret, b.public_sec1);
    const ba = try sharedSecret(b.secret, a.public_sec1);
    try testing.expectEqualSlices(u8, &ab, &ba);
    var nonzero: u8 = 0;
    for (ab) |x| nonzero |= x;
    try testing.expect(nonzero != 0);
}

test "P-384 deterministic key generation and validation" {
    const a = try generateDeterministic(@splat(0x11));
    const b = try generateDeterministic(@splat(0x22));
    const a2 = try generateDeterministic(@splat(0x11));
    try testing.expectEqualSlices(u8, &a.secret, &a2.secret);
    try testing.expectEqualSlices(u8, &a.public_sec1, &a2.public_sec1);
    const ab = try sharedSecret(a.secret, b.public_sec1);
    const ba = try sharedSecret(b.secret, a.public_sec1);
    try testing.expectEqualSlices(u8, &ab, &ba);

    var bad = b.public_sec1;
    bad[0] = 0x02;
    try testing.expectError(error.InvalidPublicKey, parsePoint(bad));
    bad = b.public_sec1;
    bad[96] ^= 1;
    try testing.expectError(error.InvalidPublicKey, parsePoint(bad));
    try testing.expectError(error.InvalidPrivateKey, sharedSecret(@splat(0), b.public_sec1));
}
