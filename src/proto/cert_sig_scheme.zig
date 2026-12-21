// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Map an X.509 certificate's outer `signatureAlgorithm` AlgorithmIdentifier
//! to the TLS `SignatureScheme` code point it corresponds to, for
//! `signature_algorithms_cert` enforcement.
//!
//! `signature_algorithms_cert` constrains the algorithms used to sign the
//! CERTIFICATES in a chain (as opposed to `signature_algorithms`, which
//! constrains the CertificateVerify signature). To decide whether a presented
//! chain conforms to a peer's advertised cert-scheme list, each chain
//! certificate's `signatureAlgorithm` OID must be classified as the TLS
//! `SignatureScheme` a peer would name for it.
//!
//! This module is deliberately fail-closed: an AlgorithmIdentifier it does not
//! model, or whose parameters do not match the certificate profile, maps to
//! `null` ("unclassifiable"). ECDSA and RSASSA-PSS need parsed parameters and issuer key
//! information, so its classifier lives beside those parsers in x509_verify.zig.
//! A caller enforcing conformance must treat an unclassifiable non-exempt
//! certificate as NON-conforming rather than guessing.
//!
//! Pure logic: no I/O, no clock, no RNG, no allocation. Only `std` is imported.
const std = @import("std");

/// TLS 1.3 `SignatureScheme` wire code points (RFC 8446 §4.2.3 + IANA registry)
/// that a certificate can be signed with. The PKCS#1 `rsa_pkcs1_*` schemes are
/// legacy for CertificateVerify but remain valid inside certificate chains.
pub const rsa_pkcs1_sha256: u16 = 0x0401;
pub const rsa_pkcs1_sha384: u16 = 0x0501;
pub const rsa_pkcs1_sha512: u16 = 0x0601;
pub const ecdsa_secp256r1_sha256: u16 = 0x0403;
pub const ecdsa_secp384r1_sha384: u16 = 0x0503;
pub const ed25519: u16 = 0x0807;
pub const rsa_pss_rsae_sha256: u16 = 0x0804;
pub const rsa_pss_rsae_sha384: u16 = 0x0805;
pub const rsa_pss_rsae_sha512: u16 = 0x0806;
pub const mldsa44: u16 = 0x0904;
pub const mldsa65: u16 = 0x0905;
pub const mldsa87: u16 = 0x0906;
pub const mldsa44_ed25519_sha512: u16 = 0x090a;
pub const mldsa65_ed25519_sha512: u16 = 0x090b;
pub const mldsa44_ecdsa_p256_sha256: u16 = 0x090c;
pub const mldsa65_ecdsa_p256_sha512: u16 = 0x090d;
pub const mldsa65_ecdsa_p384_sha512: u16 = 0x090e;
pub const mldsa87_ecdsa_p384_sha512: u16 = 0x090f;

// Certificate `signatureAlgorithm` OIDs (the outer AlgorithmIdentifier), as raw
// DER OID bytes (tag/length stripped) — matching `x509.Certificate.signature_algorithm_oid`.
const oid_rsa_sha256 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B }; // sha256WithRSAEncryption
const oid_rsa_sha384 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C }; // sha384WithRSAEncryption
const oid_rsa_sha512 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D }; // sha512WithRSAEncryption
const oid_ecdsa_sha256 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 }; // ecdsa-with-SHA256
const oid_ecdsa_sha384 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 }; // ecdsa-with-SHA384
const oid_ed25519 = [_]u8{ 0x2B, 0x65, 0x70 }; // id-Ed25519
const oid_mldsa44 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
const oid_mldsa65 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
const oid_mldsa87 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13 };
const oid_mldsa44_ed25519_sha512 = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27 };
const oid_mldsa44_ecdsa_p256_sha256 = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x28 };
const oid_mldsa65_ecdsa_p256_sha512 = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2D };
const oid_mldsa65_ecdsa_p384_sha512 = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2E };
const oid_mldsa65_ed25519_sha512 = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30 };
const oid_mldsa87_ecdsa_p384_sha512 = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31 };
const der_null = [_]u8{ 0x05, 0x00 };

/// Classify an exact certificate signature AlgorithmIdentifier. `params` is
/// the raw DER parameter TLV (including tag and length), or `null` when absent.
/// ECDSA and RSASSA-PSS need issuer key information. x509_verify checks the
/// named curve or the RSA key type together with the signature parameters.
pub fn schemeForCertAlgorithm(oid: []const u8, params: ?[]const u8) ?u16 {
    if (std.mem.eql(u8, oid, &oid_ed25519)) {
        if (params != null) return null;
        return ed25519;
    }
    if (std.mem.eql(u8, oid, &oid_rsa_sha256)) {
        if (!hasNullOrAbsent(params)) return null;
        return rsa_pkcs1_sha256;
    }
    if (std.mem.eql(u8, oid, &oid_rsa_sha384)) {
        if (!hasNullOrAbsent(params)) return null;
        return rsa_pkcs1_sha384;
    }
    if (std.mem.eql(u8, oid, &oid_rsa_sha512)) {
        if (!hasNullOrAbsent(params)) return null;
        return rsa_pkcs1_sha512;
    }
    if (params != null) return null;
    if (std.mem.eql(u8, oid, &oid_mldsa44)) return mldsa44;
    if (std.mem.eql(u8, oid, &oid_mldsa65)) return mldsa65;
    if (std.mem.eql(u8, oid, &oid_mldsa87)) return mldsa87;
    if (std.mem.eql(u8, oid, &oid_mldsa44_ed25519_sha512)) return mldsa44_ed25519_sha512;
    if (std.mem.eql(u8, oid, &oid_mldsa44_ecdsa_p256_sha256)) return mldsa44_ecdsa_p256_sha256;
    if (std.mem.eql(u8, oid, &oid_mldsa65_ecdsa_p256_sha512)) return mldsa65_ecdsa_p256_sha512;
    if (std.mem.eql(u8, oid, &oid_mldsa65_ecdsa_p384_sha512)) return mldsa65_ecdsa_p384_sha512;
    if (std.mem.eql(u8, oid, &oid_mldsa65_ed25519_sha512)) return mldsa65_ed25519_sha512;
    if (std.mem.eql(u8, oid, &oid_mldsa87_ecdsa_p384_sha512)) return mldsa87_ecdsa_p384_sha512;
    return null;
}

fn hasNullOrAbsent(params: ?[]const u8) bool {
    const der = params orelse return true;
    return std.mem.eql(u8, der, &der_null);
}

/// Legacy OID-only classifier. It cannot validate AlgorithmIdentifier
/// parameters, so security-sensitive callers should use
/// `schemeForCertAlgorithm` or x509_verify's issuer-aware classifier instead.
/// ML-DSA and RSASSA-PSS deliberately remain unclassified here.
pub fn schemeForCertOid(oid: []const u8) ?u16 {
    // The old API has no parameter argument. Preserve its historical mappings
    // for callers during migration; it is not suitable for an enforced policy.
    if (std.mem.eql(u8, oid, &oid_ed25519)) return ed25519;
    if (std.mem.eql(u8, oid, &oid_ecdsa_sha256)) return ecdsa_secp256r1_sha256;
    if (std.mem.eql(u8, oid, &oid_ecdsa_sha384)) return ecdsa_secp384r1_sha384;
    if (std.mem.eql(u8, oid, &oid_rsa_sha256)) return rsa_pkcs1_sha256;
    if (std.mem.eql(u8, oid, &oid_rsa_sha384)) return rsa_pkcs1_sha384;
    if (std.mem.eql(u8, oid, &oid_rsa_sha512)) return rsa_pkcs1_sha512;
    return null;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
const testing = std.testing;

test "tls signature_algorithms_cert: classifies the classical certificate signatureAlgorithm OIDs" {
    try testing.expectEqual(@as(?u16, ed25519), schemeForCertOid(&oid_ed25519));
    try testing.expectEqual(@as(?u16, ecdsa_secp256r1_sha256), schemeForCertOid(&oid_ecdsa_sha256));
    try testing.expectEqual(@as(?u16, ecdsa_secp384r1_sha384), schemeForCertOid(&oid_ecdsa_sha384));
    try testing.expectEqual(@as(?u16, rsa_pkcs1_sha256), schemeForCertOid(&oid_rsa_sha256));
    try testing.expectEqual(@as(?u16, rsa_pkcs1_sha384), schemeForCertOid(&oid_rsa_sha384));
    try testing.expectEqual(@as(?u16, rsa_pkcs1_sha512), schemeForCertOid(&oid_rsa_sha512));
}

test "tls signature_algorithms_cert: unmodeled OIDs (RSASSA-PSS, PQ, empty, garbage) classify as null" {
    // id-RSASSA-PSS (1.2.840.113549.1.1.10) — hash lives in params, not modeled.
    const pss = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
    try testing.expectEqual(@as(?u16, null), schemeForCertOid(&pss));
    // id-ML-DSA-65 (2.16.840.1.101.3.4.3.18).
    const mldsa = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
    try testing.expectEqual(@as(?u16, null), schemeForCertOid(&mldsa));
    try testing.expectEqual(@as(?u16, null), schemeForCertOid(&.{}));
    try testing.expectEqual(@as(?u16, null), schemeForCertOid(&[_]u8{ 0x00, 0x01, 0x02 }));
    // A prefix of a real OID must NOT match (exact-equality only).
    try testing.expectEqual(@as(?u16, null), schemeForCertOid(oid_ed25519[0..2]));
}

test "tls signature_algorithms_cert: AlgorithmIdentifier parameters are exact" {
    try testing.expectEqual(@as(?u16, null), schemeForCertAlgorithm(&oid_ed25519, &der_null));
    try testing.expectEqual(@as(?u16, null), schemeForCertAlgorithm(&oid_ecdsa_sha256, &der_null));
    try testing.expectEqual(@as(?u16, rsa_pkcs1_sha256), schemeForCertAlgorithm(&oid_rsa_sha256, null));
    try testing.expectEqual(@as(?u16, rsa_pkcs1_sha256), schemeForCertAlgorithm(&oid_rsa_sha256, &der_null));
    try testing.expectEqual(@as(?u16, null), schemeForCertAlgorithm(&oid_rsa_sha256, &[_]u8{ 0x05, 0x01, 0x00 }));

    try testing.expectEqual(@as(?u16, mldsa44), schemeForCertAlgorithm(&oid_mldsa44, null));
    try testing.expectEqual(@as(?u16, mldsa65), schemeForCertAlgorithm(&oid_mldsa65, null));
    try testing.expectEqual(@as(?u16, mldsa87), schemeForCertAlgorithm(&oid_mldsa87, null));
    try testing.expectEqual(@as(?u16, null), schemeForCertAlgorithm(&oid_mldsa44, &der_null));
}
