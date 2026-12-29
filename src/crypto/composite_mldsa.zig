// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Composite ML-DSA X.509 & TLS 1.3 signatures (RFC 10073 /
//! draft-ietf-tls-composite-mldsa).
//!
//! Pure-Zig, strict AND-verification of both the ML-DSA and traditional
//! components with RFC 10073 §5 message representative:
//!
//!   M' = "CompositeAlgorithmSignatures2025" || Label || len(ctx) || ctx || PH(M)
//!   ML-DSA.Verify(pk_mldsa, M', sig_mldsa, ctx = Label)
//!   Trad.Verify(pk_trad, M', sig_trad)
//!
//! AlgorithmIdentifier parameters MUST be absent (not even ASN.1 NULL).
const std = @import("std");
const random_mod = @import("random.zig");
const p256_ct = @import("p256_ct.zig");
const p384_ct = @import("p384_ct.zig");

const MLDSA44 = std.crypto.sign.mldsa.MLDSA44;
const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
const Ed25519 = std.crypto.sign.Ed25519;
const EcdsaP256Sha256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP256Sha512 = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P256, std.crypto.hash.sha2.Sha512);
const EcdsaP384Sha512 = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P384, std.crypto.hash.sha2.Sha512);
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha512 = std.crypto.hash.sha2.Sha512;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;

pub const domain_prefix = "CompositeAlgorithmSignatures2025";
pub const max_context_len: usize = 255;
pub const max_m_prime_len: usize = domain_prefix.len + 40 + 1 + max_context_len + 64;
pub const max_signature_len: usize = MLDSA87.Signature.encoded_length + EcdsaP384Sha512.Signature.der_encoded_length_max;

pub const Error = error{
    UnsupportedAlgorithm,
    InvalidAlgorithmParameters,
    InvalidDer,
    InvalidPublicKey,
    InvalidSignature,
    InvalidContext,
    OutputTooSmall,
    SigningFailed,
};

pub const Profile = enum(u16) {
    mldsa44_ed25519_sha512 = 0x090a,
    mldsa65_ed25519_sha512 = 0x090b,
    mldsa44_ecdsa_p256_sha256 = 0x090c,
    mldsa65_ecdsa_p256_sha512 = 0x090d,
    mldsa65_ecdsa_p384_sha512 = 0x090e,
    mldsa87_ecdsa_p384_sha512 = 0x090f,

    pub fn fromTlsScheme(value: u16) ?Profile {
        return switch (value) {
            0x090a => .mldsa44_ed25519_sha512,
            0x090b => .mldsa65_ed25519_sha512,
            0x090c => .mldsa44_ecdsa_p256_sha256,
            0x090d => .mldsa65_ecdsa_p256_sha512,
            0x090e => .mldsa65_ecdsa_p384_sha512,
            0x090f => .mldsa87_ecdsa_p384_sha512,
            else => null,
        };
    }

    pub fn toTlsScheme(self: Profile) u16 {
        return @backingInt(self);
    }

    /// DER OID value bytes (without tag/length) for RFC 10073 §8 (1.3.6.1.5.5.7.6.X).
    pub fn oid(self: Profile) []const u8 {
        return switch (self) {
            .mldsa44_ed25519_sha512 => &.{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27 }, // .39
            .mldsa44_ecdsa_p256_sha256 => &.{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x28 }, // .40
            .mldsa65_ecdsa_p256_sha512 => &.{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2D }, // .45
            .mldsa65_ecdsa_p384_sha512 => &.{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2E }, // .46
            .mldsa65_ed25519_sha512 => &.{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30 }, // .48
            .mldsa87_ecdsa_p384_sha512 => &.{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31 }, // .49
        };
    }

    pub fn fromOid(oid_bytes: []const u8) ?Profile {
        inline for (std.meta.tags(Profile)) |p| {
            if (std.mem.eql(u8, oid_bytes, p.oid())) return p;
        }
        return null;
    }

    pub fn label(self: Profile) []const u8 {
        return switch (self) {
            .mldsa44_ed25519_sha512 => "COMPSIG-MLDSA44-Ed25519-SHA512",
            .mldsa44_ecdsa_p256_sha256 => "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
            .mldsa65_ecdsa_p256_sha512 => "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
            .mldsa65_ecdsa_p384_sha512 => "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
            .mldsa65_ed25519_sha512 => "COMPSIG-MLDSA65-Ed25519-SHA512",
            .mldsa87_ecdsa_p384_sha512 => "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        };
    }

    pub fn mldsaPublicKeyLen(self: Profile) usize {
        return switch (self) {
            .mldsa44_ed25519_sha512, .mldsa44_ecdsa_p256_sha256 => MLDSA44.PublicKey.encoded_length,
            .mldsa65_ed25519_sha512, .mldsa65_ecdsa_p256_sha512, .mldsa65_ecdsa_p384_sha512 => MLDSA65.PublicKey.encoded_length,
            .mldsa87_ecdsa_p384_sha512 => MLDSA87.PublicKey.encoded_length,
        };
    }

    pub fn mldsaSignatureLen(self: Profile) usize {
        return switch (self) {
            .mldsa44_ed25519_sha512, .mldsa44_ecdsa_p256_sha256 => MLDSA44.Signature.encoded_length,
            .mldsa65_ed25519_sha512, .mldsa65_ecdsa_p256_sha512, .mldsa65_ecdsa_p384_sha512 => MLDSA65.Signature.encoded_length,
            .mldsa87_ecdsa_p384_sha512 => MLDSA87.Signature.encoded_length,
        };
    }

    pub fn tradPublicKeyLen(self: Profile) usize {
        return switch (self) {
            .mldsa44_ed25519_sha512, .mldsa65_ed25519_sha512 => Ed25519.PublicKey.encoded_length, // 32
            .mldsa44_ecdsa_p256_sha256, .mldsa65_ecdsa_p256_sha512 => 65, // uncompressed SEC1 P-256
            .mldsa65_ecdsa_p384_sha512, .mldsa87_ecdsa_p384_sha512 => 97, // uncompressed SEC1 P-384
        };
    }

    pub fn publicKeyLen(self: Profile) usize {
        return self.mldsaPublicKeyLen() + self.tradPublicKeyLen();
    }
};

pub const PublicKeyView = struct {
    profile: Profile,
    mldsa_pk: []const u8,
    trad_pk: []const u8,

    /// Strict AND-verification of a composite signature over `message` with
    /// optional `ctx` (empty for X.509 and TLS 1.3 CertificateVerify).
    pub fn verify(self: PublicKeyView, message: []const u8, ctx: []const u8, sig: []const u8) Error!void {
        const mldsa_sig_len = self.profile.mldsaSignatureLen();
        if (sig.len <= mldsa_sig_len) return error.InvalidSignature;
        var mp_buf: [max_m_prime_len]u8 = undefined;
        const m_prime = try buildMPrime(&mp_buf, self.profile, message, ctx);
        const mldsa_sig = sig[0..mldsa_sig_len];
        const trad_sig = sig[mldsa_sig_len..];
        const inner_ctx = self.profile.label();

        const mldsa_ok = switch (self.profile) {
            .mldsa44_ed25519_sha512, .mldsa44_ecdsa_p256_sha256 => verifyMldsa(MLDSA44, self.mldsa_pk, m_prime, inner_ctx, mldsa_sig),
            .mldsa65_ed25519_sha512, .mldsa65_ecdsa_p256_sha512, .mldsa65_ecdsa_p384_sha512 => verifyMldsa(MLDSA65, self.mldsa_pk, m_prime, inner_ctx, mldsa_sig),
            .mldsa87_ecdsa_p384_sha512 => verifyMldsa(MLDSA87, self.mldsa_pk, m_prime, inner_ctx, mldsa_sig),
        };
        const trad_ok = switch (self.profile) {
            .mldsa44_ed25519_sha512, .mldsa65_ed25519_sha512 => verifyEd25519(self.trad_pk, m_prime, trad_sig),
            .mldsa44_ecdsa_p256_sha256 => verifyEcdsa(EcdsaP256Sha256, self.trad_pk, m_prime, trad_sig),
            .mldsa65_ecdsa_p256_sha512 => verifyEcdsa(EcdsaP256Sha512, self.trad_pk, m_prime, trad_sig),
            .mldsa65_ecdsa_p384_sha512, .mldsa87_ecdsa_p384_sha512 => verifyEcdsa(EcdsaP384Sha512, self.trad_pk, m_prime, trad_sig),
        };
        if (!mldsa_ok or !trad_ok) return error.InvalidSignature;
    }
};

pub const SigningKey = struct {
    profile: Profile,
    mldsa_seed: [32]u8,
    trad_seed: [48]u8,

    /// Hedged signing for live TLS/X.509 credentials using OS entropy for both
    /// ML-DSA noise (FIPS 204 §5.2) and ECDSA hedged nonce derivation.
    pub fn sign(self: *const SigningKey, message: []const u8, ctx: []const u8, out: []u8) Error!usize {
        var entropy: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &entropy);
        random_mod.fillOsEntropy(&entropy) catch return error.SigningFailed;
        return self.signWithNoise(message, ctx, out, entropy[0..32].*, entropy[32..64].*);
    }

    /// Deterministic signing for test vectors and reproducible checks.
    pub fn signDeterministic(self: *const SigningKey, message: []const u8, ctx: []const u8, out: []u8) Error!usize {
        return self.signWithNoise(message, ctx, out, null, null);
    }

    fn signWithNoise(self: *const SigningKey, message: []const u8, ctx: []const u8, out: []u8, mldsa_noise: ?[32]u8, ecdsa_noise: ?[32]u8) Error!usize {
        var mp_buf: [max_m_prime_len]u8 = undefined;
        const m_prime = try buildMPrime(&mp_buf, self.profile, message, ctx);
        const inner_ctx = self.profile.label();
        const mldsa_sig_len = self.profile.mldsaSignatureLen();
        if (out.len < mldsa_sig_len) return error.OutputTooSmall;

        const m_len = switch (self.profile) {
            .mldsa44_ed25519_sha512, .mldsa44_ecdsa_p256_sha256 => try signMldsa(MLDSA44, self.mldsa_seed, m_prime, inner_ctx, mldsa_noise, out[0..mldsa_sig_len]),
            .mldsa65_ed25519_sha512, .mldsa65_ecdsa_p256_sha512, .mldsa65_ecdsa_p384_sha512 => try signMldsa(MLDSA65, self.mldsa_seed, m_prime, inner_ctx, mldsa_noise, out[0..mldsa_sig_len]),
            .mldsa87_ecdsa_p384_sha512 => try signMldsa(MLDSA87, self.mldsa_seed, m_prime, inner_ctx, mldsa_noise, out[0..mldsa_sig_len]),
        };
        const t_len = switch (self.profile) {
            .mldsa44_ed25519_sha512, .mldsa65_ed25519_sha512 => try signEd25519(self.trad_seed[0..32].*, m_prime, out[m_len..]),
            .mldsa44_ecdsa_p256_sha256 => try signEcdsaP256Ct(Sha256, self.trad_seed[0..32].*, m_prime, ecdsa_noise, out[m_len..]),
            .mldsa65_ecdsa_p256_sha512 => try signEcdsaP256Ct(Sha512, self.trad_seed[0..32].*, m_prime, ecdsa_noise, out[m_len..]),
            .mldsa65_ecdsa_p384_sha512, .mldsa87_ecdsa_p384_sha512 => try signEcdsaP384Ct(self.trad_seed, m_prime, ecdsa_noise, out[m_len..]),
        };
        return m_len + t_len;
    }

    /// Return true iff `spki_der` encodes this exact profile and both derived
    /// public keys (ML-DSA and traditional) match byte-for-byte.
    pub fn matchesLeafSpki(self: *const SigningKey, spki_der: []const u8) bool {
        const view = parseSpki(spki_der) catch return false;
        if (view.profile != self.profile) return false;
        const m_ok = switch (self.profile) {
            .mldsa44_ed25519_sha512, .mldsa44_ecdsa_p256_sha256 => mldsaMatchesSpki(MLDSA44, self.mldsa_seed, view.mldsa_pk),
            .mldsa65_ed25519_sha512, .mldsa65_ecdsa_p256_sha512, .mldsa65_ecdsa_p384_sha512 => mldsaMatchesSpki(MLDSA65, self.mldsa_seed, view.mldsa_pk),
            .mldsa87_ecdsa_p384_sha512 => mldsaMatchesSpki(MLDSA87, self.mldsa_seed, view.mldsa_pk),
        };
        const t_ok = switch (self.profile) {
            .mldsa44_ed25519_sha512, .mldsa65_ed25519_sha512 => ed25519MatchesSpki(self.trad_seed[0..32].*, view.trad_pk),
            .mldsa44_ecdsa_p256_sha256 => ecdsaMatchesSpki(EcdsaP256Sha256, self.trad_seed[0..32].*, view.trad_pk),
            .mldsa65_ecdsa_p256_sha512 => ecdsaMatchesSpki(EcdsaP256Sha512, self.trad_seed[0..32].*, view.trad_pk),
            .mldsa65_ecdsa_p384_sha512, .mldsa87_ecdsa_p384_sha512 => ecdsaMatchesSpki(EcdsaP384Sha512, self.trad_seed, view.trad_pk),
        };
        return m_ok and t_ok;
    }

    pub fn wipe(self: *SigningKey) void {
        std.crypto.secureZero(u8, &self.mldsa_seed);
        std.crypto.secureZero(u8, &self.trad_seed);
        self.* = undefined;
    }
};

/// Build the RFC 10073 §5 message representative:
/// `M' = "CompositeAlgorithmSignatures2025" || Label || len(ctx) || ctx || PH(M)`.
pub fn buildMPrime(out: *[max_m_prime_len]u8, profile: Profile, message: []const u8, ctx: []const u8) Error![]const u8 {
    if (ctx.len > max_context_len) return error.InvalidContext;
    var pos: usize = 0;
    @memcpy(out[pos..][0..domain_prefix.len], domain_prefix);
    pos += domain_prefix.len;
    const lbl = profile.label();
    @memcpy(out[pos..][0..lbl.len], lbl);
    pos += lbl.len;
    out[pos] = @intCast(ctx.len);
    pos += 1;
    @memcpy(out[pos..][0..ctx.len], ctx);
    pos += ctx.len;
    switch (profile) {
        .mldsa44_ecdsa_p256_sha256 => {
            var digest: [32]u8 = undefined;
            Sha256.hash(message, &digest, .{});
            @memcpy(out[pos..][0..digest.len], &digest);
            pos += digest.len;
        },
        else => {
            var digest: [64]u8 = undefined;
            Sha512.hash(message, &digest, .{});
            @memcpy(out[pos..][0..digest.len], &digest);
            pos += digest.len;
        },
    }
    return out[0..pos];
}

/// Parse a DER `SubjectPublicKeyInfo` for any RFC 10073 composite ML-DSA profile.
/// Rejects present AlgorithmIdentifier parameters (including ASN.1 NULL) and
/// non-zero BIT STRING unused-bits.
pub fn parseSpki(der: []const u8) Error!PublicKeyView {
    const seq = readTlv(der, 0x30) catch return error.InvalidDer;
    if (seq.rest.len != 0) return error.InvalidDer;
    const alg = readTlv(seq.body, 0x30) catch return error.InvalidDer;
    const oid_tlv = readTlv(alg.body, 0x06) catch return error.InvalidDer;
    const profile = Profile.fromOid(oid_tlv.body) orelse return error.UnsupportedAlgorithm;
    // RFC 10073 §8: parameters MUST be absent.
    if (oid_tlv.rest.len != 0) return error.InvalidAlgorithmParameters;
    const bitstr = readTlv(alg.rest, 0x03) catch return error.InvalidDer;
    if (bitstr.rest.len != 0 or bitstr.body.len < 1 or bitstr.body[0] != 0) return error.InvalidDer;
    const raw = bitstr.body[1..];
    if (raw.len != profile.publicKeyLen()) return error.InvalidPublicKey;
    const m_len = profile.mldsaPublicKeyLen();
    return .{
        .profile = profile,
        .mldsa_pk = raw[0..m_len],
        .trad_pk = raw[m_len..],
    };
}

/// Split a raw composite public key (`ml_dsa_pk || trad_pk`) for a known profile.
pub fn splitPublicKey(profile: Profile, raw: []const u8) Error!PublicKeyView {
    if (raw.len != profile.publicKeyLen()) return error.InvalidPublicKey;
    const m_len = profile.mldsaPublicKeyLen();
    return .{
        .profile = profile,
        .mldsa_pk = raw[0..m_len],
        .trad_pk = raw[m_len..],
    };
}

fn verifyMldsa(comptime Dsa: type, pk_bytes: []const u8, msg: []const u8, ctx: []const u8, sig_bytes: []const u8) bool {
    if (pk_bytes.len != Dsa.PublicKey.encoded_length or sig_bytes.len != Dsa.Signature.encoded_length) return false;
    const pk = Dsa.PublicKey.fromBytes(pk_bytes[0..Dsa.PublicKey.encoded_length].*) catch return false;
    const sig = Dsa.Signature.fromBytes(sig_bytes[0..Dsa.Signature.encoded_length].*) catch return false;
    sig.verifyWithContext(msg, pk, ctx) catch return false;
    return true;
}

fn mldsaMatchesSpki(comptime Dsa: type, seed: [32]u8, expected_pk: []const u8) bool {
    if (expected_pk.len != Dsa.PublicKey.encoded_length) return false;
    var kp = Dsa.KeyPair.generateDeterministic(seed) catch return false;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    const derived = kp.public_key.toBytes();
    return std.crypto.timing_safe.eql([Dsa.PublicKey.encoded_length]u8, derived, expected_pk[0..Dsa.PublicKey.encoded_length].*);
}

fn ed25519MatchesSpki(seed: [32]u8, expected_pk: []const u8) bool {
    if (expected_pk.len != Ed25519.PublicKey.encoded_length) return false;
    var kp = Ed25519.KeyPair.generateDeterministic(seed) catch return false;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    const derived = kp.public_key.toBytes();
    return std.crypto.timing_safe.eql([Ed25519.PublicKey.encoded_length]u8, derived, expected_pk[0..Ed25519.PublicKey.encoded_length].*);
}

fn ecdsaMatchesSpki(comptime EcdsaScheme: type, seed: [EcdsaScheme.SecretKey.encoded_length]u8, expected_pk: []const u8) bool {
    if (comptime EcdsaScheme.SecretKey.encoded_length == 32) {
        if (expected_pk.len != 65) return false;
        var d = p256_ct.Scalar.fromBytes(seed) orelse return false;
        defer d.wipe();
        if (d.isZeroBit() == 1) return false;
        var q = p256_ct.mulBaseCt(seed);
        defer q.wipe();
        const aff = q.affine() orelse return false;
        const derived = [_]u8{0x04} ++ aff.x ++ aff.y;
        return std.crypto.timing_safe.eql([65]u8, derived, expected_pk[0..65].*);
    } else if (comptime EcdsaScheme.SecretKey.encoded_length == 48) {
        if (expected_pk.len != 97) return false;
        var d = p384_ct.Scalar.fromBytes(seed) orelse return false;
        defer d.wipe();
        if (d.isZeroBit() == 1) return false;
        var q = p384_ct.mulBaseCt(seed);
        defer q.wipe();
        const aff = q.affine() orelse return false;
        const derived = [_]u8{0x04} ++ aff.x ++ aff.y;
        return std.crypto.timing_safe.eql([97]u8, derived, expected_pk[0..97].*);
    } else {
        @compileError("unsupported ECDSA curve size in composite_mldsa");
    }
}

fn signMldsa(comptime Dsa: type, seed: [32]u8, msg: []const u8, ctx: []const u8, noise: ?[32]u8, out: []u8) Error!usize {
    var kp = Dsa.KeyPair.generateDeterministic(seed) catch return error.SigningFailed;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    var sig = kp.signWithContext(msg, noise, ctx) catch return error.SigningFailed;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&sig));
    const bytes = sig.toBytes();
    if (out.len < bytes.len) return error.OutputTooSmall;
    @memcpy(out[0..bytes.len], &bytes);
    return bytes.len;
}

fn verifyEd25519(pk_bytes: []const u8, msg: []const u8, sig_bytes: []const u8) bool {
    if (pk_bytes.len != Ed25519.PublicKey.encoded_length or sig_bytes.len != Ed25519.Signature.encoded_length) return false;
    const pk = Ed25519.PublicKey.fromBytes(pk_bytes[0..Ed25519.PublicKey.encoded_length].*) catch return false;
    const sig = Ed25519.Signature.fromBytes(sig_bytes[0..Ed25519.Signature.encoded_length].*);
    sig.verify(msg, pk) catch return false;
    return true;
}

fn signEd25519(seed: [32]u8, msg: []const u8, out: []u8) Error!usize {
    if (out.len < Ed25519.Signature.encoded_length) return error.OutputTooSmall;
    var kp = Ed25519.KeyPair.generateDeterministic(seed) catch return error.SigningFailed;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    const sig = kp.sign(msg, null) catch return error.SigningFailed;
    const bytes = sig.toBytes();
    @memcpy(out[0..bytes.len], &bytes);
    return bytes.len;
}

fn verifyEcdsa(comptime EcdsaScheme: type, pk_bytes: []const u8, msg: []const u8, sig_bytes: []const u8) bool {
    const pk = EcdsaScheme.PublicKey.fromSec1(pk_bytes) catch return false;
    const sig = EcdsaScheme.Signature.fromDer(sig_bytes) catch return false;
    sig.verify(msg, pk) catch return false;
    return true;
}

fn deriveNonceCt(
    comptime Hmac: type,
    comptime scalar_len: usize,
    comptime Scalar: type,
    comptime h_len: usize,
    h: [h_len]u8,
    secret_key: [scalar_len]u8,
    noise: ?[32]u8,
) [scalar_len]u8 {
    const v_len = Hmac.mac_length;
    var key: [v_len]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key);
    var m: [v_len + 1 + 32 + scalar_len + h_len]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &m);
    const m_v = m[0..v_len];
    const m_i = &m[v_len];
    @memset(m_v, 0x01);
    m_i.* = 0x00;
    if (noise) |n| @memcpy(m[v_len + 1 ..][0..32], &n);
    @memcpy(m[v_len + 1 + 32 ..][0..scalar_len], &secret_key);
    @memcpy(m[m.len - h_len ..], &h);

    var tmp: [v_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &tmp);
    Hmac.create(&tmp, &m, &key);
    key = tmp;
    Hmac.create(&tmp, m_v, &key);
    m_v.* = tmp;
    m_i.* = 0x01;
    Hmac.create(&tmp, &m, &key);
    key = tmp;
    Hmac.create(&tmp, m_v, &key);
    m_v.* = tmp;
    while (true) {
        Hmac.create(&tmp, m_v, &key);
        m_v.* = tmp;
        const cand_bytes: [scalar_len]u8 = m_v[0..scalar_len].*;
        if (Scalar.fromBytes(cand_bytes)) |cand| {
            if (cand.isZeroBit() == 0) return cand_bytes;
        }
        m_i.* = 0x00;
        Hmac.create(&tmp, m[0 .. v_len + 1], &key);
        key = tmp;
        Hmac.create(&tmp, m_v, &key);
        m_v.* = tmp;
    }
}

fn encodeDerScalarPair(comptime scalar_len: usize, r: *const [scalar_len]u8, s: *const [scalar_len]u8, out: []u8) Error!usize {
    var r_first: usize = 0;
    while (r_first < scalar_len - 1 and r[r_first] == 0) r_first += 1;
    const r_pad = @intFromBool(r[r_first] & 0x80 != 0);
    const r_content = (scalar_len - r_first) + r_pad;

    var s_first: usize = 0;
    while (s_first < scalar_len - 1 and s[s_first] == 0) s_first += 1;
    const s_pad = @intFromBool(s[s_first] & 0x80 != 0);
    const s_content = (scalar_len - s_first) + s_pad;

    const seq_body = 2 + r_content + 2 + s_content;
    var seq_len_hdr: [3]u8 = undefined;
    const hdr_len = encodeLen(&seq_len_hdr, seq_body);
    const total = 1 + hdr_len + seq_body;
    if (out.len < total) return error.OutputTooSmall;

    var pos: usize = 0;
    out[pos] = 0x30;
    pos += 1;
    @memcpy(out[pos..][0..hdr_len], seq_len_hdr[0..hdr_len]);
    pos += hdr_len;

    out[pos] = 0x02;
    out[pos + 1] = @intCast(r_content);
    pos += 2;
    if (r_pad != 0) {
        out[pos] = 0;
        pos += 1;
    }
    @memcpy(out[pos..][0 .. scalar_len - r_first], r[r_first..]);
    pos += scalar_len - r_first;

    out[pos] = 0x02;
    out[pos + 1] = @intCast(s_content);
    pos += 2;
    if (s_pad != 0) {
        out[pos] = 0;
        pos += 1;
    }
    @memcpy(out[pos..][0 .. scalar_len - s_first], s[s_first..]);
    pos += scalar_len - s_first;
    return pos;
}

fn signEcdsaP256Ct(comptime Hash: type, seed: [32]u8, msg: []const u8, noise: ?[32]u8, out: []u8) Error!usize {
    var d = p256_ct.Scalar.fromBytes(seed) orelse return error.SigningFailed;
    defer d.wipe();
    if (d.isZeroBit() == 1) return error.SigningFailed;

    var digest: [Hash.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    Hash.hash(msg, &digest, .{});
    const Hmac = if (comptime Hash.digest_length == 32) HmacSha256 else HmacSha512;
    var k_bytes = deriveNonceCt(Hmac, 32, p256_ct.Scalar, Hash.digest_length, digest, seed, noise);
    defer std.crypto.secureZero(u8, &k_bytes);

    var k = p256_ct.Scalar.fromBytes(k_bytes) orelse return error.SigningFailed;
    defer k.wipe();
    if (k.isZeroBit() == 1) return error.SigningFailed;

    var big_r = p256_ct.mulBaseCt(k_bytes);
    defer big_r.wipe();
    const r_aff = big_r.affine() orelse return error.SigningFailed;
    const r = p256_ct.Scalar.fromBytesReduce(r_aff.x);
    if (r.isZeroBit() == 1) return error.SigningFailed;

    const e = p256_ct.Scalar.fromBytesReduce(digest[0..32].*);
    var k_inv = k.invert();
    defer k_inv.wipe();
    var rd = r.mul(d);
    defer rd.wipe();
    const s = k_inv.mul(e.add(rd));
    if (s.isZeroBit() == 1) return error.SigningFailed;

    const r_bytes = r.toBytes();
    const s_bytes = s.toBytes();
    return encodeDerScalarPair(32, &r_bytes, &s_bytes, out);
}

fn signEcdsaP384Ct(seed: [48]u8, msg: []const u8, noise: ?[32]u8, out: []u8) Error!usize {
    var d = p384_ct.Scalar.fromBytes(seed) orelse return error.SigningFailed;
    defer d.wipe();
    if (d.isZeroBit() == 1) return error.SigningFailed;

    var digest: [Sha512.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    Sha512.hash(msg, &digest, .{});
    var k_bytes = deriveNonceCt(HmacSha512, 48, p384_ct.Scalar, Sha512.digest_length, digest, seed, noise);
    defer std.crypto.secureZero(u8, &k_bytes);

    var k = p384_ct.Scalar.fromBytes(k_bytes) orelse return error.SigningFailed;
    defer k.wipe();
    if (k.isZeroBit() == 1) return error.SigningFailed;

    var big_r = p384_ct.mulBaseCt(k_bytes);
    defer big_r.wipe();
    const r_aff = big_r.affine() orelse return error.SigningFailed;
    const r = p384_ct.Scalar.fromBytesReduce(r_aff.x);
    if (r.isZeroBit() == 1) return error.SigningFailed;

    const e = p384_ct.Scalar.fromBytesReduce(digest[0..48].*);
    var k_inv = k.invert();
    defer k_inv.wipe();
    var rd = r.mul(d);
    defer rd.wipe();
    const s = k_inv.mul(e.add(rd));
    if (s.isZeroBit() == 1) return error.SigningFailed;

    const r_bytes = r.toBytes();
    const s_bytes = s.toBytes();
    return encodeDerScalarPair(48, &r_bytes, &s_bytes, out);
}

/// Deterministic constant-time ECDSA-P384-SHA512 signing (RFC 6979-style
/// HMAC-SHA512 nonce derivation on `p384_ct`), exposed for standalone CT
/// verification without ML-DSA rejection-sampling variance.
pub fn signEcdsaP384Deterministic(seed: [48]u8, msg: []const u8, out: []u8) Error!usize {
    return signEcdsaP384Ct(seed, msg, null, out);
}

const Tlv = struct { body: []const u8, rest: []const u8 };

fn readTlv(input: []const u8, expected_tag: u8) Error!Tlv {
    if (input.len < 2 or input[0] != expected_tag) return error.InvalidDer;
    var len: usize = 0;
    var off: usize = 2;
    if (input[1] < 0x80) {
        len = input[1];
    } else {
        const nbytes = input[1] & 0x7f;
        if (nbytes == 0 or nbytes > 3 or input.len < 2 + nbytes) return error.InvalidDer;
        off = 2 + nbytes;
        for (input[2..off]) |b| len = (len << 8) | b;
        // Reject non-canonical DER lengths (short form < 0x80; minimal long form).
        if (len < 0x80) return error.InvalidDer;
        if (nbytes >= 2 and input[2] == 0) return error.InvalidDer;
    }
    if (input.len - off < len) return error.InvalidDer;
    return .{ .body = input[off .. off + len], .rest = input[off + len ..] };
}

fn encodeLen(out: []u8, len: usize) usize {
    if (len < 0x80) {
        out[0] = @intCast(len);
        return 1;
    }
    if (len <= 0xff) {
        out[0] = 0x81;
        out[1] = @intCast(len);
        return 2;
    }
    out[0] = 0x82;
    out[1] = @intCast(len >> 8);
    out[2] = @intCast(len & 0xff);
    return 3;
}

test "composite_mldsa: all 6 RFC 10073 profiles round-trip, reject independent tampering and NULL params" {
    const testing = std.testing;
    const msg = "RFC 10073 composite signature test message";
    inline for (std.meta.tags(Profile)) |profile| {
        const m_seed: [32]u8 = @splat(0x21);
        var t_seed: [48]u8 = @splat(0x55);
        t_seed[0] = 0x11; // valid non-zero P-256/P-384 scalar
        var sk = SigningKey{ .profile = profile, .mldsa_seed = m_seed, .trad_seed = t_seed };
        defer sk.wipe();

        var sig_buf: [max_signature_len]u8 = undefined;
        const sig_len = try sk.signDeterministic(msg, "", &sig_buf);

        var pk_buf: [4096]u8 = undefined;
        const m_len = profile.mldsaPublicKeyLen();
        const t_len = profile.tradPublicKeyLen();
        switch (profile) {
            .mldsa44_ed25519_sha512 => {
                const mk = try MLDSA44.KeyPair.generateDeterministic(m_seed);
                @memcpy(pk_buf[0..m_len], &mk.public_key.toBytes());
                const tk = try Ed25519.KeyPair.generateDeterministic(t_seed[0..32].*);
                @memcpy(pk_buf[m_len..][0..t_len], &tk.public_key.toBytes());
            },
            .mldsa65_ed25519_sha512 => {
                const mk = try MLDSA65.KeyPair.generateDeterministic(m_seed);
                @memcpy(pk_buf[0..m_len], &mk.public_key.toBytes());
                const tk = try Ed25519.KeyPair.generateDeterministic(t_seed[0..32].*);
                @memcpy(pk_buf[m_len..][0..t_len], &tk.public_key.toBytes());
            },
            .mldsa44_ecdsa_p256_sha256 => {
                const mk = try MLDSA44.KeyPair.generateDeterministic(m_seed);
                @memcpy(pk_buf[0..m_len], &mk.public_key.toBytes());
                const tk = try EcdsaP256Sha256.KeyPair.fromSecretKey(try EcdsaP256Sha256.SecretKey.fromBytes(t_seed[0..32].*));
                @memcpy(pk_buf[m_len..][0..t_len], &tk.public_key.toUncompressedSec1());
            },
            .mldsa65_ecdsa_p256_sha512 => {
                const mk = try MLDSA65.KeyPair.generateDeterministic(m_seed);
                @memcpy(pk_buf[0..m_len], &mk.public_key.toBytes());
                const tk = try EcdsaP256Sha512.KeyPair.fromSecretKey(try EcdsaP256Sha512.SecretKey.fromBytes(t_seed[0..32].*));
                @memcpy(pk_buf[m_len..][0..t_len], &tk.public_key.toUncompressedSec1());
            },
            .mldsa65_ecdsa_p384_sha512 => {
                const mk = try MLDSA65.KeyPair.generateDeterministic(m_seed);
                @memcpy(pk_buf[0..m_len], &mk.public_key.toBytes());
                const tk = try EcdsaP384Sha512.KeyPair.fromSecretKey(try EcdsaP384Sha512.SecretKey.fromBytes(t_seed));
                @memcpy(pk_buf[m_len..][0..t_len], &tk.public_key.toUncompressedSec1());
            },
            .mldsa87_ecdsa_p384_sha512 => {
                const mk = try MLDSA87.KeyPair.generateDeterministic(m_seed);
                @memcpy(pk_buf[0..m_len], &mk.public_key.toBytes());
                const tk = try EcdsaP384Sha512.KeyPair.fromSecretKey(try EcdsaP384Sha512.SecretKey.fromBytes(t_seed));
                @memcpy(pk_buf[m_len..][0..t_len], &tk.public_key.toUncompressedSec1());
            },
        }

        const view = try splitPublicKey(profile, pk_buf[0 .. m_len + t_len]);
        try view.verify(msg, "", sig_buf[0..sig_len]);

        // Tampering ML-DSA half alone must fail.
        sig_buf[0] ^= 0x01;
        try testing.expectError(error.InvalidSignature, view.verify(msg, "", sig_buf[0..sig_len]));
        sig_buf[0] ^= 0x01;

        // Tampering traditional half alone must fail.
        sig_buf[sig_len - 1] ^= 0x01;
        try testing.expectError(error.InvalidSignature, view.verify(msg, "", sig_buf[0..sig_len]));
        sig_buf[sig_len - 1] ^= 0x01;

        // Wrong context must fail.
        try testing.expectError(error.InvalidSignature, view.verify(msg, "other", sig_buf[0..sig_len]));

        // Wrap in canonical SPKI DER and verify parseSpki succeeds, then reject NULL params.
        var spki_buf: [4200]u8 = undefined;
        var bit_hdr: [4]u8 = undefined;
        bit_hdr[0] = 0x03;
        const bh_len = 1 + encodeLen(bit_hdr[1..], 1 + m_len + t_len);
        const alg_inner_len = 2 + profile.oid().len;
        const seq_body_len = 2 + alg_inner_len + bh_len + 1 + m_len + t_len;
        var p: usize = 0;
        spki_buf[p] = 0x30;
        p += 1;
        p += encodeLen(spki_buf[p..], seq_body_len);
        spki_buf[p] = 0x30;
        spki_buf[p + 1] = @intCast(alg_inner_len);
        spki_buf[p + 2] = 0x06;
        spki_buf[p + 3] = @intCast(profile.oid().len);
        p += 4;
        @memcpy(spki_buf[p..][0..profile.oid().len], profile.oid());
        p += profile.oid().len;
        @memcpy(spki_buf[p..][0..bh_len], bit_hdr[0..bh_len]);
        p += bh_len;
        spki_buf[p] = 0x00;
        p += 1;
        @memcpy(spki_buf[p..][0 .. m_len + t_len], pk_buf[0 .. m_len + t_len]);
        p += m_len + t_len;
        const parsed = try parseSpki(spki_buf[0..p]);
        try testing.expectEqual(profile, parsed.profile);
        try parsed.verify(msg, "", sig_buf[0..sig_len]);

        // Verify matchesLeafSpki accepts matching seeds and rejects tampered seeds.
        try testing.expect(sk.matchesLeafSpki(spki_buf[0..p]));
        var bad_sk = sk;
        bad_sk.mldsa_seed[0] ^= 0xff;
        try testing.expect(!bad_sk.matchesLeafSpki(spki_buf[0..p]));
        bad_sk = sk;
        bad_sk.trad_seed[0] ^= 0xff;
        try testing.expect(!bad_sk.matchesLeafSpki(spki_buf[0..p]));

        // Verify hedged live signing verifies strictly against the same SPKI.
        var hedged_buf: [max_signature_len]u8 = undefined;
        const hedged_len = try sk.sign(msg, "", &hedged_buf);
        try parsed.verify(msg, "", hedged_buf[0..hedged_len]);

        // Reject NULL parameters inside AlgorithmIdentifier.
        var bad_spki: [4200]u8 = undefined;
        const bad_alg_inner_len = alg_inner_len + 2;
        const bad_seq_body_len = seq_body_len + 2;
        var q: usize = 0;
        bad_spki[q] = 0x30;
        q += 1;
        q += encodeLen(bad_spki[q..], bad_seq_body_len);
        bad_spki[q] = 0x30;
        bad_spki[q + 1] = @intCast(bad_alg_inner_len);
        bad_spki[q + 2] = 0x06;
        bad_spki[q + 3] = @intCast(profile.oid().len);
        q += 4;
        @memcpy(bad_spki[q..][0..profile.oid().len], profile.oid());
        q += profile.oid().len;
        bad_spki[q] = 0x05;
        bad_spki[q + 1] = 0x00;
        q += 2;
        @memcpy(bad_spki[q..][0..bh_len], bit_hdr[0..bh_len]);
        q += bh_len;
        bad_spki[q] = 0x00;
        q += 1;
        @memcpy(bad_spki[q..][0 .. m_len + t_len], pk_buf[0 .. m_len + t_len]);
        q += m_len + t_len;
        try testing.expectError(error.InvalidAlgorithmParameters, parseSpki(bad_spki[0..q]));
    }
    // Reject non-canonical multi-byte DER lengths (e.g. 0x82 0x00 0x01).
    try testing.expectError(error.InvalidDer, readTlv(&.{ 0x30, 0x82, 0x00, 0x01, 0x00 }, 0x30));
    try testing.expectError(error.InvalidDer, readTlv(&.{ 0x30, 0x83, 0x00, 0x01, 0x00 }, 0x30));

    // Reject zero and >= n scalars in constant-time ECDSA SPKI matching and signing.
    var zero_sk = SigningKey{ .profile = .mldsa44_ecdsa_p256_sha256, .mldsa_seed = @splat(0x21), .trad_seed = @splat(0) };
    defer zero_sk.wipe();
    var out_buf: [max_signature_len]u8 = undefined;
    var zero_p256: [65]u8 = @splat(0);
    zero_p256[0] = 0x04;
    var zero_p384: [97]u8 = @splat(0);
    zero_p384[0] = 0x04;
    try testing.expectError(error.SigningFailed, zero_sk.signDeterministic(msg, "", &out_buf));
    try testing.expect(!ecdsaMatchesSpki(EcdsaP256Sha256, @splat(0), &zero_p256));
    try testing.expect(!ecdsaMatchesSpki(EcdsaP384Sha512, @splat(0), &zero_p384));
    var p256_n: [32]u8 = undefined;
    std.mem.writeInt(u256, &p256_n, p256_ct.n_int, .big);
    try testing.expect(!ecdsaMatchesSpki(EcdsaP256Sha256, p256_n, &zero_p256));
    var p384_n: [48]u8 = undefined;
    std.mem.writeInt(u384, &p384_n, p384_ct.n_int, .big);
    try testing.expect(!ecdsaMatchesSpki(EcdsaP384Sha512, p384_n, &zero_p384));
}
