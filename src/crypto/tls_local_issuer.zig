// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Validate the direct issuer of an experimental local TLS identity and
//! classify the certificate signature scheme the peer must accept.
//!
//! This is intentionally separate from the shipped TLS chain policy. It is
//! used only by Armor v2's local proof path, where the wire carries the leaf
//! alone and the immutable issuer is obtained from the local identity provider.

const x509 = @import("x509.zig");
const x509_verify = @import("x509_verify.zig");
const ecdsa_p256 = @import("ecdsa_p256.zig");
const tls_signature_scheme = @import("../proto/tls_signature_scheme.zig");

pub const Error = error{
    BadLeaf,
    BadIssuer,
    IssuerMismatch,
    BadIssuerProfile,
    BadSignature,
    UnsupportedSignatureAlgorithm,
};

/// Verify and classify one direct leaf-to-issuer certificate link.
///
/// The issuer must be a CA permitted to sign certificates, the X.509 names
/// must link, and the leaf's signed TBSCertificate must verify under that
/// issuer's public key. Ed25519, ECDSA-P256/SHA-256, and ML-DSA-44/65/87
/// certificate signatures are accepted for this local proof mode.
pub fn classify(leaf_der: []const u8, issuer_der: []const u8) Error!tls_signature_scheme.SignatureScheme {
    if (leaf_der.len == 0) return error.BadLeaf;
    if (issuer_der.len == 0) return error.BadIssuer;

    const leaf_link = x509_verify.linkInfo(leaf_der) catch return error.BadLeaf;
    const issuer_link = x509_verify.linkInfo(issuer_der) catch return error.BadIssuer;
    if (!x509_verify.namesEqual(leaf_link.issuer_der, issuer_link.subject_der))
        return error.IssuerMismatch;

    const issuer = x509.parse(issuer_der) catch return error.BadIssuer;
    if (!issuer.basic_constraints_ca or !issuer.key_usage_present or
        !issuer.key_usage_cert_sign or issuer.eku_present)
    {
        return error.BadIssuerProfile;
    }

    x509_verify.verifySignedBy(leaf_link, issuer_link) catch return error.BadSignature;

    const signature = x509_verify.classifyCertificateSignature(leaf_der, issuer_der) catch
        return error.BadLeaf;
    return switch (signature.scheme orelse return error.UnsupportedSignatureAlgorithm) {
        @backingInt(tls_signature_scheme.SignatureScheme.ed25519) => .ed25519,
        @backingInt(tls_signature_scheme.SignatureScheme.ecdsa_secp256r1_sha256) => .ecdsa_secp256r1_sha256,
        @backingInt(tls_signature_scheme.SignatureScheme.mldsa44) => .mldsa44,
        @backingInt(tls_signature_scheme.SignatureScheme.mldsa65) => .mldsa65,
        @backingInt(tls_signature_scheme.SignatureScheme.mldsa87) => .mldsa87,
        else => error.UnsupportedSignatureAlgorithm,
    };
}

const TestEcdsaP384 = @import("std").crypto.sign.ecdsa.EcdsaP384Sha384;
const TestSigner = union(enum) {
    ed25519: @import("std").crypto.sign.Ed25519.KeyPair,
    p256: ecdsa_p256.KeyPair,
    p384: TestEcdsaP384.KeyPair,
};

const TestDerWriter = struct {
    buf: []u8,
    pos: usize = 0,

    fn bytes(self: *const TestDerWriter) []const u8 {
        return self.buf[0..self.pos];
    }

    fn raw(self: *TestDerWriter, value: []const u8) error{NoSpaceLeft}!void {
        if (value.len > self.buf.len - self.pos) return error.NoSpaceLeft;
        @memcpy(self.buf[self.pos..][0..value.len], value);
        self.pos += value.len;
    }

    fn byte(self: *TestDerWriter, value: u8) error{NoSpaceLeft}!void {
        if (self.pos == self.buf.len) return error.NoSpaceLeft;
        self.buf[self.pos] = value;
        self.pos += 1;
    }

    fn length(self: *TestDerWriter, value: usize) error{NoSpaceLeft}!void {
        if (value < 0x80) return self.byte(@intCast(value));
        if (value <= 0xff) {
            try self.byte(0x81);
            return self.byte(@intCast(value & 0xff));
        }
        if (value <= 0xffff) {
            try self.byte(0x82);
            try self.byte(@intCast(value >> 8));
            return self.byte(@intCast(value & 0xff));
        }
        if (value <= 0xff_ffff) {
            try self.byte(0x83);
            try self.byte(@intCast(value >> 16));
            try self.byte(@intCast((value >> 8) & 0xff));
            return self.byte(@intCast(value & 0xff));
        }
        return error.NoSpaceLeft;
    }

    fn tlv(self: *TestDerWriter, tag: u8, value: []const u8) error{NoSpaceLeft}!void {
        try self.byte(tag);
        try self.length(value.len);
        try self.raw(value);
    }
};

fn testSignatureAlgorithm(signer: TestSigner, out: []u8) error{NoSpaceLeft}![]const u8 {
    const oid = switch (signer) {
        .ed25519 => &[_]u8{ 0x2b, 0x65, 0x70 },
        .p256 => &[_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 },
        .p384 => &[_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03 },
    };
    var body_buf: [32]u8 = undefined;
    var body = TestDerWriter{ .buf = &body_buf };
    try body.tlv(0x06, oid);
    var sequence = TestDerWriter{ .buf = out };
    try sequence.tlv(0x30, body.bytes());
    return sequence.bytes();
}

fn testSubjectSpki(signer: TestSigner, out: []u8) error{NoSpaceLeft}![]const u8 {
    var alg_body_buf: [32]u8 = undefined;
    var alg_body = TestDerWriter{ .buf = &alg_body_buf };
    var key_bits_buf: [100]u8 = undefined;
    var key_bits = TestDerWriter{ .buf = &key_bits_buf };
    switch (signer) {
        .ed25519 => |key| {
            try alg_body.tlv(0x06, &.{ 0x2b, 0x65, 0x70 });
            try key_bits.byte(0);
            try key_bits.raw(&key.public_key.toBytes());
        },
        .p256 => |key| {
            try alg_body.tlv(0x06, &.{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 });
            try alg_body.tlv(0x06, &.{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 });
            try key_bits.byte(0);
            try key_bits.raw(&key.public_key.toUncompressedSec1());
        },
        .p384 => |key| {
            try alg_body.tlv(0x06, &.{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 });
            try alg_body.tlv(0x06, &.{ 0x2b, 0x81, 0x04, 0x00, 0x22 });
            try key_bits.byte(0);
            try key_bits.raw(&key.public_key.toUncompressedSec1());
        },
    }
    var alg_buf: [40]u8 = undefined;
    var alg = TestDerWriter{ .buf = &alg_buf };
    try alg.tlv(0x30, alg_body.bytes());
    var spki_body_buf: [160]u8 = undefined;
    var spki_body = TestDerWriter{ .buf = &spki_body_buf };
    try spki_body.raw(alg.bytes());
    try spki_body.tlv(0x03, key_bits.bytes());
    var spki = TestDerWriter{ .buf = out };
    try spki.tlv(0x30, spki_body.bytes());
    return spki.bytes();
}

fn testName(out: []u8, common_name: []const u8) error{NoSpaceLeft}![]const u8 {
    var attr_body_buf: [320]u8 = undefined;
    var attr_body = TestDerWriter{ .buf = &attr_body_buf };
    try attr_body.tlv(0x06, &.{ 0x55, 0x04, 0x03 });
    try attr_body.tlv(0x0c, common_name);
    var attr_buf: [360]u8 = undefined;
    var attr = TestDerWriter{ .buf = &attr_buf };
    try attr.tlv(0x30, attr_body.bytes());
    var rdn_buf: [380]u8 = undefined;
    var rdn = TestDerWriter{ .buf = &rdn_buf };
    try rdn.tlv(0x31, attr.bytes());
    var name = TestDerWriter{ .buf = out };
    try name.tlv(0x30, rdn.bytes());
    return name.bytes();
}

fn testSign(signer: TestSigner, message: []const u8, out: []u8) ![]const u8 {
    switch (signer) {
        .ed25519 => |key| {
            const sig = (key.sign(message, null) catch return error.TestUnexpectedResult).toBytes();
            if (sig.len > out.len) return error.NoSpaceLeft;
            @memcpy(out[0..sig.len], &sig);
            return out[0..sig.len];
        },
        .p256 => |key| {
            const sig = ecdsa_p256.sign(message, key) catch return error.TestUnexpectedResult;
            return ecdsa_p256.signatureToDer(sig, out) catch return error.TestUnexpectedResult;
        },
        .p384 => |key| {
            const sig = key.sign(message, null) catch return error.TestUnexpectedResult;
            var der_buf: [TestEcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
            const der = sig.toDer(&der_buf);
            if (der.len > out.len) return error.NoSpaceLeft;
            @memcpy(out[0..der.len], der);
            return out[0..der.len];
        },
    }
}

fn testMintCertificate(
    out: []u8,
    issuer_name: []const u8,
    subject_name: []const u8,
    subject_spki: []const u8,
    signer: TestSigner,
    is_ca: bool,
    key_cert_sign: bool,
) ![]const u8 {
    var algorithm_buf: [48]u8 = undefined;
    const algorithm = try testSignatureAlgorithm(signer, &algorithm_buf);
    var issuer_buf: [384]u8 = undefined;
    const issuer = try testName(&issuer_buf, issuer_name);
    var subject_buf: [384]u8 = undefined;
    const subject = try testName(&subject_buf, subject_name);

    var validity_body_buf: [64]u8 = undefined;
    var validity_body = TestDerWriter{ .buf = &validity_body_buf };
    try validity_body.tlv(0x17, "240101000000Z");
    try validity_body.tlv(0x17, "301231235959Z");
    var validity_buf: [80]u8 = undefined;
    var validity = TestDerWriter{ .buf = &validity_buf };
    try validity.tlv(0x30, validity_body.bytes());

    var ext_body_buf: [160]u8 = undefined;
    var ext_body = TestDerWriter{ .buf = &ext_body_buf };
    if (is_ca) {
        const basic_constraints = [_]u8{ 0x30, 0x03, 0x01, 0x01, 0xff };
        var bc_body_buf: [48]u8 = undefined;
        var bc_body = TestDerWriter{ .buf = &bc_body_buf };
        try bc_body.tlv(0x06, &.{ 0x55, 0x1d, 0x13 });
        try bc_body.tlv(0x01, &.{0xff});
        try bc_body.tlv(0x04, &basic_constraints);
        var bc_buf: [64]u8 = undefined;
        var bc = TestDerWriter{ .buf = &bc_buf };
        try bc.tlv(0x30, bc_body.bytes());
        try ext_body.raw(bc.bytes());
    }
    if (key_cert_sign) {
        const key_usage = [_]u8{ 0x03, 0x02, 0x02, 0x04 };
        var ku_body_buf: [48]u8 = undefined;
        var ku_body = TestDerWriter{ .buf = &ku_body_buf };
        try ku_body.tlv(0x06, &.{ 0x55, 0x1d, 0x0f });
        try ku_body.tlv(0x01, &.{0xff});
        try ku_body.tlv(0x04, &key_usage);
        var ku_buf: [64]u8 = undefined;
        var ku = TestDerWriter{ .buf = &ku_buf };
        try ku.tlv(0x30, ku_body.bytes());
        try ext_body.raw(ku.bytes());
    }
    var extensions_buf: [192]u8 = undefined;
    var extensions = TestDerWriter{ .buf = &extensions_buf };
    try extensions.tlv(0x30, ext_body.bytes());

    var tbs_body_buf: [1800]u8 = undefined;
    var tbs_body = TestDerWriter{ .buf = &tbs_body_buf };
    var version_buf: [8]u8 = undefined;
    var version = TestDerWriter{ .buf = &version_buf };
    try version.tlv(0x02, &.{0x02});
    try tbs_body.tlv(0xa0, version.bytes());
    try tbs_body.tlv(0x02, &.{0x01});
    try tbs_body.raw(algorithm);
    try tbs_body.raw(issuer);
    try tbs_body.raw(validity.bytes());
    try tbs_body.raw(subject);
    try tbs_body.raw(subject_spki);
    if (is_ca or key_cert_sign) try tbs_body.tlv(0xa3, extensions.bytes());

    var tbs_buf: [2000]u8 = undefined;
    var tbs = TestDerWriter{ .buf = &tbs_buf };
    try tbs.tlv(0x30, tbs_body.bytes());
    var signature_buf: [128]u8 = undefined;
    const signature = try testSign(signer, tbs.bytes(), &signature_buf);
    var signature_bits_buf: [132]u8 = undefined;
    var signature_bits = TestDerWriter{ .buf = &signature_bits_buf };
    try signature_bits.byte(0);
    try signature_bits.raw(signature);

    var cert_body_buf: [2300]u8 = undefined;
    var cert_body = TestDerWriter{ .buf = &cert_body_buf };
    try cert_body.raw(tbs.bytes());
    try cert_body.raw(algorithm);
    try cert_body.tlv(0x03, signature_bits.bytes());
    var cert = TestDerWriter{ .buf = out };
    try cert.tlv(0x30, cert_body.bytes());
    return cert.bytes();
}

fn testMintIssuer(out: []u8, name: []const u8, signer: TestSigner, valid_ca: bool) ![]const u8 {
    var spki_buf: [160]u8 = undefined;
    const spki = try testSubjectSpki(signer, &spki_buf);
    return testMintCertificate(out, name, name, spki, signer, valid_ca, valid_ca);
}

test "local issuer classifier verifies Ed25519 and P-256 links" {
    const std = @import("std");
    const testing = std.testing;

    const ed_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x2a));
    const ed_leaf_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x2b));
    var ed_leaf_spki_buf: [160]u8 = undefined;
    const ed_leaf_spki = try testSubjectSpki(.{ .ed25519 = ed_leaf_key }, &ed_leaf_spki_buf);
    var ed_ca_buf: [2048]u8 = undefined;
    var ed_leaf_buf: [2048]u8 = undefined;
    const ed_ca = try testMintIssuer(&ed_ca_buf, "Local Ed CA", .{ .ed25519 = ed_key }, true);
    const ed_leaf = try testMintCertificate(&ed_leaf_buf, "Local Ed CA", "local-ed.test", ed_leaf_spki, .{ .ed25519 = ed_key }, false, false);
    try testing.expectEqual(tls_signature_scheme.SignatureScheme.ed25519, try classify(ed_leaf, ed_ca));

    const p256_key = try ecdsa_p256.generateDeterministic(@splat(0x2c));
    const p256_leaf_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x2d));
    var p256_leaf_spki_buf: [160]u8 = undefined;
    const p256_leaf_spki = try testSubjectSpki(.{ .ed25519 = p256_leaf_key }, &p256_leaf_spki_buf);
    var p256_ca_buf: [2048]u8 = undefined;
    var p256_leaf_buf: [2048]u8 = undefined;
    const p256_ca = try testMintIssuer(&p256_ca_buf, "Local P256 CA", .{ .p256 = p256_key }, true);
    const p256_leaf = try testMintCertificate(&p256_leaf_buf, "Local P256 CA", "local-p256.test", p256_leaf_spki, .{ .p256 = p256_key }, false, false);
    try testing.expectEqual(
        tls_signature_scheme.SignatureScheme.ecdsa_secp256r1_sha256,
        try classify(p256_leaf, p256_ca),
    );
}

test "local issuer classifier rejects mismatched, wrong, missing, and non-CA issuers" {
    const std = @import("std");
    const testing = std.testing;

    const issuer_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x3a));
    const wrong_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x3c));
    const leaf_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x3d));
    var leaf_spki_buf: [160]u8 = undefined;
    const leaf_spki = try testSubjectSpki(.{ .ed25519 = leaf_key }, &leaf_spki_buf);
    var leaf_buf: [2048]u8 = undefined;
    var ca_buf: [2048]u8 = undefined;
    var mismatch_buf: [2048]u8 = undefined;
    var wrong_buf: [2048]u8 = undefined;
    var non_ca_buf: [2048]u8 = undefined;
    const leaf = try testMintCertificate(&leaf_buf, "Local CA", "local.test", leaf_spki, .{ .ed25519 = issuer_key }, false, false);
    const ca = try testMintIssuer(&ca_buf, "Local CA", .{ .ed25519 = issuer_key }, true);
    const mismatched_ca = try testMintIssuer(&mismatch_buf, "Other CA", .{ .ed25519 = wrong_key }, true);
    const wrong_same_name_ca = try testMintIssuer(&wrong_buf, "Local CA", .{ .ed25519 = wrong_key }, true);
    const non_ca = try testMintIssuer(&non_ca_buf, "Local CA", .{ .ed25519 = issuer_key }, false);

    try testing.expectError(error.BadIssuer, classify(leaf, &.{}));
    try testing.expectError(error.IssuerMismatch, classify(leaf, mismatched_ca));
    try testing.expectError(error.BadSignature, classify(leaf, wrong_same_name_ca));
    try testing.expectError(error.BadIssuerProfile, classify(leaf, non_ca));
    try testing.expectEqual(tls_signature_scheme.SignatureScheme.ed25519, try classify(leaf, ca));
}

test "local issuer classifier rejects a verified but unsupported issuer signature algorithm" {
    const std = @import("std");
    const testing = std.testing;
    const p384_key = try TestEcdsaP384.KeyPair.generateDeterministic(@splat(0x4a));
    const leaf_key = try @import("std").crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x4b));
    var leaf_spki_buf: [160]u8 = undefined;
    const leaf_spki = try testSubjectSpki(.{ .ed25519 = leaf_key }, &leaf_spki_buf);
    var p384_ca_buf: [2048]u8 = undefined;
    var p384_leaf_buf: [2048]u8 = undefined;
    const ca = try testMintIssuer(&p384_ca_buf, "Local P384 CA", .{ .p384 = p384_key }, true);
    const leaf = try testMintCertificate(&p384_leaf_buf, "Local P384 CA", "local-p384.test", leaf_spki, .{ .p384 = p384_key }, false, false);
    try testing.expectError(error.UnsupportedSignatureAlgorithm, classify(leaf, ca));
}
