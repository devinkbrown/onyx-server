// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! ML-DSA TLS 1.3 CertificateVerify signing (draft-ietf-tls-mldsa-06 / RFC 9881).
//!
//! Kept separate from `ml_dsa.zig` so `ml_dsa.zig` stays verification-only.
//! Accepts only canonical RFC 9881 §6 seed-only PKCS#8 `PrivateKeyInfo`
//! (54 bytes: absent AlgorithmIdentifier parameters and `[0]` 32-byte seed).
//! Pure ML-DSA uses the empty FIPS 204 context `""` because the TLS context
//! string is already part of the CertificateVerify input.
const std = @import("std");
const random_mod = @import("random.zig");
const tls_mldsa = @import("tls_mldsa.zig");
const Scheme = @import("../proto/tls_signature_scheme.zig").SignatureScheme;

const MLDSA44 = std.crypto.sign.mldsa.MLDSA44;
const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

/// Canonical RFC 9881 §6 seed-only PrivateKeyInfo DER length.
pub const private_key_info_len: usize = 54;
const private_key_info_prefix_len: usize = 22;
pub const seed_len: usize = 32;
pub const max_signature_len: usize = MLDSA87.Signature.encoded_length; // 4627

pub const Error = error{
    InvalidPrivateKeyInfo,
    UnsupportedScheme,
    LeafKeyMismatch,
    OutputTooSmall,
    SigningFailed,
    SelfVerifyFailed,
};

fn privateKeyInfoPrefix(scheme: Scheme) [private_key_info_prefix_len]u8 {
    const oid_tail: u8 = switch (scheme) {
        .mldsa44 => 0x11,
        .mldsa65 => 0x12,
        .mldsa87 => 0x13,
        else => unreachable,
    };
    return .{
        0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0B,     0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid_tail, 0x04, 0x22, 0x80, 0x20,
    };
}

/// True if `der` matches the canonical 54-byte RFC 9881 §6 seed-only prefix
/// for one of ML-DSA-44/65/87.
pub fn isSeedOnlyPkcs8Der(der: []const u8) bool {
    if (der.len != private_key_info_len) return false;
    inline for (.{ Scheme.mldsa44, Scheme.mldsa65, Scheme.mldsa87 }) |s| {
        const prefix = privateKeyInfoPrefix(s);
        if (std.mem.eql(u8, der[0..private_key_info_prefix_len], &prefix)) return true;
    }
    return false;
}

/// Encode a canonical 54-byte RFC 9881 §6 seed-only PKCS#8 `PrivateKeyInfo`
/// DER for ML-DSA-44/65/87. Takes `seed` by pointer to avoid extra copies.
pub fn encodeSeedOnlyPkcs8Der(scheme: Scheme, seed: *const [seed_len]u8) Error![private_key_info_len]u8 {
    switch (scheme) {
        .mldsa44, .mldsa65, .mldsa87 => {},
        else => return error.UnsupportedScheme,
    }
    var der: [private_key_info_len]u8 = undefined;
    const prefix = privateKeyInfoPrefix(scheme);
    @memcpy(der[0..private_key_info_prefix_len], &prefix);
    @memcpy(der[private_key_info_prefix_len..private_key_info_len], seed);
    return der;
}

pub const SigningKey = struct {
    scheme: Scheme,
    seed: [seed_len]u8,

    /// Construct from a raw 32-byte FIPS 204 seed for one of ML-DSA-44/65/87.
    pub fn fromSeed(scheme: Scheme, seed: [seed_len]u8) Error!SigningKey {
        switch (scheme) {
            .mldsa44, .mldsa65, .mldsa87 => {},
            else => return error.UnsupportedScheme,
        }
        return .{ .scheme = scheme, .seed = seed };
    }

    /// Parse a canonical RFC 9881 §6 seed-only PKCS#8 `PrivateKeyInfo` DER.
    /// Rejects non-canonical lengths, NULL/present parameters, and expanded-only
    /// private keys.
    pub fn fromPkcs8Der(der: []const u8) Error!SigningKey {
        if (der.len != private_key_info_len) return error.InvalidPrivateKeyInfo;
        inline for (.{ Scheme.mldsa44, Scheme.mldsa65, Scheme.mldsa87 }) |s| {
            const prefix = privateKeyInfoPrefix(s);
            if (std.mem.eql(u8, der[0..private_key_info_prefix_len], &prefix)) {
                var seed: [seed_len]u8 = undefined;
                @memcpy(&seed, der[private_key_info_prefix_len..private_key_info_len]);
                return .{ .scheme = s, .seed = seed };
            }
        }
        return error.InvalidPrivateKeyInfo;
    }

    /// Verify that this signing key derives the exact public key embedded in
    /// the leaf certificate's RFC 9881 SubjectPublicKeyInfo DER.
    pub fn matchesLeafSpki(self: *const SigningKey, spki_der: []const u8) bool {
        const leaf = tls_mldsa.parseSpki(spki_der) catch return false;
        if (leaf.scheme != self.scheme) return false;
        return switch (self.scheme) {
            .mldsa44 => matchesVariant(MLDSA44, self.seed, leaf.bytes),
            .mldsa65 => matchesVariant(MLDSA65, self.seed, leaf.bytes),
            .mldsa87 => matchesVariant(MLDSA87, self.seed, leaf.bytes),
            else => false,
        };
    }

    /// Produce the public key bytes encoded for RFC 9881 SPKI.
    pub fn publicKeyLen(self: *const SigningKey) usize {
        return switch (self.scheme) {
            .mldsa44 => MLDSA44.PublicKey.encoded_length,
            .mldsa65 => MLDSA65.PublicKey.encoded_length,
            .mldsa87 => MLDSA87.PublicKey.encoded_length,
            else => 0,
        };
    }

    /// Derive the FIPS 204 public key bytes into `out` and wipe the temporary
    /// keypair before returning.
    pub fn publicKeyBytes(self: *const SigningKey, out: []u8) Error!usize {
        return switch (self.scheme) {
            .mldsa44 => derivePublicVariant(MLDSA44, self.seed, out),
            .mldsa65 => derivePublicVariant(MLDSA65, self.seed, out),
            .mldsa87 => derivePublicVariant(MLDSA87, self.seed, out),
            else => error.UnsupportedScheme,
        };
    }

    /// Encode canonical RFC 9881 `SubjectPublicKeyInfo` DER:
    /// `SEQUENCE { AlgorithmIdentifier, BIT STRING (0x00 || pk) }`.
    pub fn encodeSpkiDer(self: *const SigningKey, out: []u8) Error![]const u8 {
        const alg = try algorithmIdentifierDer(self.scheme);
        const pk_len = self.publicKeyLen();
        if (pk_len == 0) return error.UnsupportedScheme;
        const bit_payload_len = pk_len + 1;
        const body_len = alg.len + 4 + bit_payload_len;
        const total_len = 4 + body_len;
        if (out.len < total_len) return error.OutputTooSmall;

        out[0] = 0x30;
        out[1] = 0x82;
        std.mem.writeInt(u16, out[2..4], @intCast(body_len), .big);
        @memcpy(out[4 .. 4 + alg.len], &alg);
        const bs_off = 4 + alg.len;
        out[bs_off] = 0x03;
        out[bs_off + 1] = 0x82;
        std.mem.writeInt(u16, out[bs_off + 2 .. bs_off + 4], @intCast(bit_payload_len), .big);
        out[bs_off + 4] = 0x00;
        const wrote = try self.publicKeyBytes(out[bs_off + 5 .. bs_off + 5 + pk_len]);
        std.debug.assert(wrote == pk_len);
        return out[0..total_len];
    }

    /// Sign a TLS 1.3 CertificateVerify input using pure ML-DSA with the empty
    /// FIPS 204 context `""` and self-verify before copying bytes to `out`.
    pub fn signCertificateVerify(
        self: *const SigningKey,
        input: []const u8,
        out: []u8,
    ) Error!usize {
        var noise: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &noise);
        random_mod.fillOsEntropy(&noise) catch return error.SigningFailed;
        return self.signCertificateVerifyWithNoise(input, out, noise);
    }

    /// Deterministic CertificateVerify signing (empty context `""`, self-verified).
    pub fn signCertificateVerifyDeterministic(
        self: *const SigningKey,
        input: []const u8,
        out: []u8,
    ) Error!usize {
        return self.signCertificateVerifyWithNoise(input, out, null);
    }

    fn signCertificateVerifyWithNoise(
        self: *const SigningKey,
        input: []const u8,
        out: []u8,
        noise: ?[32]u8,
    ) Error!usize {
        return switch (self.scheme) {
            .mldsa44 => signVariant(MLDSA44, self.seed, input, out, noise),
            .mldsa65 => signVariant(MLDSA65, self.seed, input, out, noise),
            .mldsa87 => signVariant(MLDSA87, self.seed, input, out, noise),
            else => error.UnsupportedScheme,
        };
    }

    pub fn wipe(self: *SigningKey) void {
        std.crypto.secureZero(u8, &self.seed);
        self.* = undefined;
    }
};

/// Canonical RFC 9881 `AlgorithmIdentifier` DER for ML-DSA-44/65/87 (absent parameters).
pub fn algorithmIdentifierDer(scheme: Scheme) Error![13]u8 {
    const oid_tail: u8 = switch (scheme) {
        .mldsa44 => 0x11,
        .mldsa65 => 0x12,
        .mldsa87 => 0x13,
        else => return error.UnsupportedScheme,
    };
    return .{
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid_tail,
    };
}

fn derivePublicVariant(comptime Dsa: type, seed: [seed_len]u8, out: []u8) Error!usize {
    if (out.len < Dsa.PublicKey.encoded_length) return error.OutputTooSmall;
    var kp = Dsa.KeyPair.generateDeterministic(seed) catch return error.SigningFailed;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    var pk = kp.public_key.toBytes();
    defer std.crypto.secureZero(u8, &pk);
    @memcpy(out[0..pk.len], &pk);
    return pk.len;
}

fn matchesVariant(comptime Dsa: type, seed: [seed_len]u8, leaf_bytes: []const u8) bool {
    if (leaf_bytes.len != Dsa.PublicKey.encoded_length) return false;
    var kp = Dsa.KeyPair.generateDeterministic(seed) catch return false;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    var pk = kp.public_key.toBytes();
    defer std.crypto.secureZero(u8, &pk);
    return std.mem.eql(u8, &pk, leaf_bytes);
}

fn signVariant(
    comptime Dsa: type,
    seed: [seed_len]u8,
    input: []const u8,
    out: []u8,
    noise: ?[32]u8,
) Error!usize {
    if (out.len < Dsa.Signature.encoded_length) return error.OutputTooSmall;
    var kp = Dsa.KeyPair.generateDeterministic(seed) catch return error.SigningFailed;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    var sig = kp.signWithContext(input, noise, "") catch return error.SigningFailed;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&sig));
    sig.verifyWithContext(input, kp.public_key, "") catch return error.SelfVerifyFailed;
    var sig_bytes = sig.toBytes();
    defer std.crypto.secureZero(u8, &sig_bytes);
    @memcpy(out[0..sig_bytes.len], &sig_bytes);
    return sig_bytes.len;
}

test "tls_mldsa_sign: RFC 9881 seed-only PKCS#8 parse, SPKI match, and pure sign/verify" {
    const testing = std.testing;
    const cases = [_]struct { scheme: Scheme, tail: u8, sig_len: usize }{
        .{ .scheme = .mldsa44, .tail = 0x11, .sig_len = MLDSA44.Signature.encoded_length },
        .{ .scheme = .mldsa65, .tail = 0x12, .sig_len = MLDSA65.Signature.encoded_length },
        .{ .scheme = .mldsa87, .tail = 0x13, .sig_len = MLDSA87.Signature.encoded_length },
    };
    const input = "TLS 1.3, server CertificateVerify test";
    for (cases, 0..) |c, idx| {
        const seed: [32]u8 = @splat(@intCast(0x41 + idx));
        var der: [private_key_info_len]u8 = undefined;
        @memcpy(der[0..private_key_info_prefix_len], &privateKeyInfoPrefix(c.scheme));
        @memcpy(der[private_key_info_prefix_len..], &seed);
        try testing.expect(isSeedOnlyPkcs8Der(&der));

        var key = try SigningKey.fromPkcs8Der(&der);
        defer key.wipe();
        try testing.expectEqual(c.scheme, key.scheme);

        var sig_buf: [max_signature_len]u8 = undefined;
        const n = try key.signCertificateVerifyDeterministic(input, &sig_buf);
        try testing.expectEqual(c.sig_len, n);

        // Verify via tls_mldsa.KeyView (pure empty context).
        switch (c.scheme) {
            .mldsa44 => {
                const kp = try MLDSA44.KeyPair.generateDeterministic(seed);
                const pk = kp.public_key.toBytes();
                try (tls_mldsa.KeyView{ .scheme = .mldsa44, .bytes = &pk }).verify(.mldsa44, input, sig_buf[0..n]);
                try testing.expect(matchesVariant(MLDSA44, seed, &pk));
            },
            .mldsa65 => {
                const kp = try MLDSA65.KeyPair.generateDeterministic(seed);
                const pk = kp.public_key.toBytes();
                try (tls_mldsa.KeyView{ .scheme = .mldsa65, .bytes = &pk }).verify(.mldsa65, input, sig_buf[0..n]);
                try testing.expect(matchesVariant(MLDSA65, seed, &pk));
            },
            .mldsa87 => {
                const kp = try MLDSA87.KeyPair.generateDeterministic(seed);
                const pk = kp.public_key.toBytes();
                try (tls_mldsa.KeyView{ .scheme = .mldsa87, .bytes = &pk }).verify(.mldsa87, input, sig_buf[0..n]);
                try testing.expect(matchesVariant(MLDSA87, seed, &pk));
            },
            else => unreachable,
        }

        // Reject tampered OID and truncated input.
        der[17] = 0x19;
        try testing.expect(!isSeedOnlyPkcs8Der(&der));
        try testing.expectError(error.InvalidPrivateKeyInfo, SigningKey.fromPkcs8Der(&der));
        try testing.expectError(error.InvalidPrivateKeyInfo, SigningKey.fromPkcs8Der(der[0 .. der.len - 1]));
    }
}

test "Wave 40: tls_mldsa_sign encodeSpkiDer round-trips through tls_mldsa.parseSpki" {
    const testing = std.testing;
    const schemes = [_]Scheme{ .mldsa44, .mldsa65, .mldsa87 };
    for (schemes, 0..) |scheme, idx| {
        const seed: [32]u8 = @splat(@intCast(0x71 + idx));
        var key = try SigningKey.fromSeed(scheme, seed);
        defer key.wipe();
        var spki_buf: [2624]u8 = undefined;
        const spki = try key.encodeSpkiDer(&spki_buf);
        const parsed = try tls_mldsa.parseSpki(spki);
        try testing.expectEqual(scheme, parsed.scheme);
        try testing.expectEqual(key.publicKeyLen(), parsed.bytes.len);
        try testing.expect(key.matchesLeafSpki(spki));
        try testing.expectError(error.OutputTooSmall, key.encodeSpkiDer(spki_buf[0 .. spki.len - 1]));
    }
}
