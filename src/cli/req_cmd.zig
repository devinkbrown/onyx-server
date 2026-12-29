// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `armor req` — PKCS#10 CSR generation from an existing private key.
//!
//! The CSR structure comes from src/proto/csr.zig (`certificationRequestInfo`
//! + `assemble`); signing is substrate-only (crypto/ecdsa_p256.zig `sign` +
//! `signatureToDer`, or crypto/sign.zig Ed25519). This module adds only the
//! SubjectPublicKeyInfo templates (fixed DER prefixes, mirroring the
//! file-private `ecP256Spki` in src/daemon/acme_client.zig:543 — exporting it
//! is a noted substrate gap) and argument plumbing.

const std = @import("std");
const onyx_server = @import("onyx_server");
const common = @import("common.zig");
const pkey_cmd = @import("pkey_cmd.zig");

const csr = onyx_server.proto.csr;
const x509_cert = onyx_server.proto.x509_cert;
const pem = onyx_server.proto.pem;
const ec_pkcs = onyx_server.proto.ec_pkcs;
const ecdsa_p256 = onyx_server.crypto.ecdsa_p256;
const ed25519 = onyx_server.crypto.sign;
const tls_mldsa = onyx_server.crypto.tls_mldsa;
const tls_mldsa_sign = onyx_server.crypto.tls_mldsa_sign;

const Allocator = std.mem.Allocator;
const Writer = common.Writer;

/// DER AlgorithmIdentifier for ecdsa-with-SHA256 (1.2.840.10045.4.3.2).
const ecdsa_sha256_sig_alg = [_]u8{ 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
/// DER AlgorithmIdentifier for Ed25519 (1.3.101.112).
const ed25519_sig_alg = [_]u8{ 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70 };

pub const Options = struct {
    key_path: []const u8 = "",
    common_name: []const u8 = "",
    /// SubjectAltName dNSName entries (`-dns`, repeatable). When empty the CN
    /// is used as the sole SAN — RFC 6125 clients ignore the CN.
    dns_names: [max_dns]([]const u8) = undefined,
    dns_count: usize = 0,
    out_path: ?[]const u8 = null,
    self_signed: bool = false,
    days: u32 = 365,
    days_set: bool = false,
    is_ca: bool = false,

    pub const max_dns = 16;

    pub fn dns(self: *const Options) []const []const u8 {
        return self.dns_names[0..self.dns_count];
    }
};

pub fn usage(w: *Writer) Writer.Error!void {
    try w.writeAll(
        \\usage: armor req -key <path> -cn <name> [-dns <name>]... [-x509 [-days <N>] [-ca]] [-out <path>]
        \\  -key <path>   signing key PEM (EC PRIVATE KEY, PKCS#8 Ed25519, or PKCS#8 ML-DSA-44/65/87)
        \\  -cn <name>    subject common name (required)
        \\  -dns <name>   SAN dNSName (repeatable; default: the CN for leaves)
        \\  -x509         output a self-signed X.509 v3 certificate instead of a CSR
        \\  -days <N>     certificate validity in days (1..3650, default 365; requires -x509)
        \\  -ca           mark self-signed certificate as a CA (requires -x509)
        \\  -out <path>   write the PEM output there; default stdout
        \\
    );
}

pub fn parseArgs(args: []const []const u8) common.Error!Options {
    var opts = Options{};
    var cur = common.ArgCursor{ .args = args };
    while (cur.next()) |a| {
        if (std.mem.eql(u8, a, "-key")) {
            opts.key_path = try cur.value();
        } else if (std.mem.eql(u8, a, "-cn")) {
            opts.common_name = try cur.value();
        } else if (std.mem.eql(u8, a, "-dns")) {
            if (opts.dns_count == Options.max_dns) return error.Usage;
            opts.dns_names[opts.dns_count] = try cur.value();
            opts.dns_count += 1;
        } else if (std.mem.eql(u8, a, "-x509")) {
            opts.self_signed = true;
        } else if (std.mem.eql(u8, a, "-days")) {
            const raw = try cur.value();
            const parsed = std.fmt.parseInt(u32, raw, 10) catch return error.Usage;
            if (parsed == 0 or parsed > 3650) return error.Usage;
            opts.days = parsed;
            opts.days_set = true;
        } else if (std.mem.eql(u8, a, "-ca")) {
            opts.is_ca = true;
        } else if (std.mem.eql(u8, a, "-out")) {
            opts.out_path = try cur.value();
        } else if (std.mem.eql(u8, a, "-passin")) {
            return error.NotImplemented; // no encrypted-key support; never argv
        } else {
            return error.Usage;
        }
    }
    if (opts.key_path.len == 0 or opts.common_name.len == 0) return error.Usage;
    if (!opts.self_signed and (opts.is_ca or opts.days_set)) return error.Usage;
    return opts;
}

/// DER SubjectPublicKeyInfo for an uncompressed P-256 point (91 bytes).
/// Mirrors src/daemon/acme_client.zig `ecP256Spki` (file-private there).
fn ecP256Spki(sec1: [65]u8) [91]u8 {
    var out: [91]u8 = .{
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00,
    } ++ @as([65]u8, @splat(0));
    @memcpy(out[26..91], &sec1);
    return out;
}

/// DER SubjectPublicKeyInfo for a raw Ed25519 public key (44 bytes, RFC 8410).
fn ed25519Spki(public: [32]u8) [44]u8 {
    var out: [44]u8 = [_]u8{
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    } ++ @as([32]u8, @splat(0));
    @memcpy(out[12..44], &public);
    return out;
}

/// Build and sign the CSR from key PEM text; returns the CSR PEM in `out_buf`.
/// Split from `run` so tests drive it without touching the filesystem.
pub fn buildCsrPem(key_text: []const u8, cn: []const u8, dns_names: []const []const u8, out_buf: []u8) ![]const u8 {
    const default_san = [_][]const u8{cn};
    const sans: []const []const u8 = if (dns_names.len == 0) &default_san else dns_names;

    var der_buf: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &der_buf);
    var cri_buf: [8192]u8 = undefined;
    var csr_buf: [13312]u8 = undefined;

    if (pem.decode(key_text, "EC PRIVATE KEY", &der_buf)) |key_der| {
        var scalar = try ec_pkcs.parseScalar(key_der);
        defer std.crypto.secureZero(u8, &scalar);
        var sk = try ecdsa_p256.SecretKey.fromBytes(scalar);
        defer ecdsa_p256.wipeSecretKey(&sk);
        var kp = try ecdsa_p256.keyPairFromSecretKey(sk);
        defer ecdsa_p256.wipeKeyPair(&kp);

        const spki = ecP256Spki(kp.public_key.toUncompressedSec1());
        const cri = try csr.certificationRequestInfo(&cri_buf, .{
            .common_name = cn,
            .dns_names = sans,
            .spki_der = &spki,
        });
        const sig = try ecdsa_p256.sign(cri, kp);
        var sig_der_buf: [ecdsa_p256.Signature.der_encoded_length_max]u8 = undefined;
        const sig_der = try ecdsa_p256.signatureToDer(sig, &sig_der_buf);
        const csr_der = try csr.assemble(&csr_buf, cri, &ecdsa_sha256_sig_alg, sig_der);
        return pem.encode(out_buf, "CERTIFICATE REQUEST", csr_der);
    } else |_| {}

    if (pem.decode(key_text, "PRIVATE KEY", &der_buf)) |key_der| {
        if (tls_mldsa_sign.isSeedOnlyPkcs8Der(key_der)) {
            var mldsa_key = try tls_mldsa_sign.SigningKey.fromPkcs8Der(key_der);
            defer mldsa_key.wipe();
            var spki_buf: [2624]u8 = undefined;
            const spki = try mldsa_key.encodeSpkiDer(&spki_buf);
            const cri = try csr.certificationRequestInfo(&cri_buf, .{
                .common_name = cn,
                .dns_names = sans,
                .spki_der = spki,
            });
            var sig_buf: [tls_mldsa_sign.max_signature_len]u8 = undefined;
            const sig_len = try mldsa_key.signCertificateVerify(cri, &sig_buf);
            const sig_alg = try tls_mldsa_sign.algorithmIdentifierDer(mldsa_key.scheme);
            const csr_der = try csr.assemble(&csr_buf, cri, &sig_alg, sig_buf[0..sig_len]);
            return pem.encode(out_buf, "CERTIFICATE REQUEST", csr_der);
        }

        var seed = try parseSeed(key_der);
        defer std.crypto.secureZero(u8, &seed);
        var kp = try ed25519.KeyPair.fromSeed(seed);
        defer kp.deinit();

        const spki = ed25519Spki(kp.public_key);
        const cri = try csr.certificationRequestInfo(&cri_buf, .{
            .common_name = cn,
            .dns_names = sans,
            .spki_der = &spki,
        });
        const sig = try kp.sign(cri);
        const csr_der = try csr.assemble(&csr_buf, cri, &ed25519_sig_alg, &sig);
        return pem.encode(out_buf, "CERTIFICATE REQUEST", csr_der);
    } else |_| {}

    return error.UnsupportedKey;
}

/// Build and sign a self-signed X.509 v3 certificate from key PEM text.
/// Returns the CERTIFICATE PEM slice inside `out_buf`.
pub fn buildSelfSignedCertPem(
    io: std.Io,
    key_text: []const u8,
    cn: []const u8,
    dns_names: []const []const u8,
    not_before_unix: i64,
    days: u32,
    is_ca: bool,
    out_buf: []u8,
) ![]const u8 {
    if (days == 0 or days > 3650) return error.Usage;
    const default_san = [_][]const u8{cn};
    const sans: []const []const u8 = if (dns_names.len == 0 and !is_ca) &default_san else dns_names;
    const not_after_unix = std.math.add(i64, not_before_unix, @as(i64, days) * 86_400) catch return error.InvalidValidity;

    var serial: [16]u8 = undefined;
    io.random(&serial);
    serial[0] = (serial[0] & 0x7f) | 0x01; // positive, non-zero, minimal 16-byte serial

    var der_buf: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &der_buf);
    var tbs_buf: [8192]u8 = undefined;
    var cert_buf: [13312]u8 = undefined;

    if (pem.decode(key_text, "EC PRIVATE KEY", &der_buf)) |key_der| {
        var scalar = try ec_pkcs.parseScalar(key_der);
        defer std.crypto.secureZero(u8, &scalar);
        var sk = try ecdsa_p256.SecretKey.fromBytes(scalar);
        defer ecdsa_p256.wipeSecretKey(&sk);
        var kp = try ecdsa_p256.keyPairFromSecretKey(sk);
        defer ecdsa_p256.wipeKeyPair(&kp);

        const spki = ecP256Spki(kp.public_key.toUncompressedSec1());
        const tbs = try x509_cert.tbsCertificate(&tbs_buf, .{
            .serial_number = &serial,
            .common_name = cn,
            .dns_names = sans,
            .not_before_unix = not_before_unix,
            .not_after_unix = not_after_unix,
            .sig_alg_der = &ecdsa_sha256_sig_alg,
            .spki_der = &spki,
            .is_ca = is_ca,
        });
        const sig = try ecdsa_p256.sign(tbs, kp);
        var sig_der_buf: [ecdsa_p256.Signature.der_encoded_length_max]u8 = undefined;
        const sig_der = try ecdsa_p256.signatureToDer(sig, &sig_der_buf);
        const cert_der = try x509_cert.assemble(&cert_buf, tbs, &ecdsa_sha256_sig_alg, sig_der);
        return pem.encode(out_buf, "CERTIFICATE", cert_der);
    } else |_| {}

    if (pem.decode(key_text, "PRIVATE KEY", &der_buf)) |key_der| {
        if (tls_mldsa_sign.isSeedOnlyPkcs8Der(key_der)) {
            var mldsa_key = try tls_mldsa_sign.SigningKey.fromPkcs8Der(key_der);
            defer mldsa_key.wipe();
            var spki_buf: [2624]u8 = undefined;
            const spki = try mldsa_key.encodeSpkiDer(&spki_buf);
            const sig_alg = try tls_mldsa_sign.algorithmIdentifierDer(mldsa_key.scheme);
            const tbs = try x509_cert.tbsCertificate(&tbs_buf, .{
                .serial_number = &serial,
                .common_name = cn,
                .dns_names = sans,
                .not_before_unix = not_before_unix,
                .not_after_unix = not_after_unix,
                .sig_alg_der = &sig_alg,
                .spki_der = spki,
                .is_ca = is_ca,
            });
            var sig_buf: [tls_mldsa_sign.max_signature_len]u8 = undefined;
            // Pure ML-DSA empty FIPS 204 context matches draft-ietf-lamps-dilithium-certificates.
            const sig_len = try mldsa_key.signCertificateVerify(tbs, &sig_buf);
            const cert_der = try x509_cert.assemble(&cert_buf, tbs, &sig_alg, sig_buf[0..sig_len]);
            return pem.encode(out_buf, "CERTIFICATE", cert_der);
        }

        var seed = try parseSeed(key_der);
        defer std.crypto.secureZero(u8, &seed);
        var kp = try ed25519.KeyPair.fromSeed(seed);
        defer kp.deinit();

        const spki = ed25519Spki(kp.public_key);
        const tbs = try x509_cert.tbsCertificate(&tbs_buf, .{
            .serial_number = &serial,
            .common_name = cn,
            .dns_names = sans,
            .not_before_unix = not_before_unix,
            .not_after_unix = not_after_unix,
            .sig_alg_der = &ed25519_sig_alg,
            .spki_der = &spki,
            .is_ca = is_ca,
        });
        const sig = try kp.sign(tbs);
        const cert_der = try x509_cert.assemble(&cert_buf, tbs, &ed25519_sig_alg, &sig);
        return pem.encode(out_buf, "CERTIFICATE", cert_der);
    } else |_| {}

    return error.UnsupportedKey;
}

fn parseSeed(der: []const u8) ![32]u8 {
    // pkey_cmd's fail-closed walk is the CLI's single PKCS#8 Ed25519 parser.
    return pkey_cmd.parseEd25519Pkcs8(der);
}

pub fn run(gpa: Allocator, io: std.Io, opts: Options, out: *Writer) !void {
    const key_text = try common.readInput(gpa, io, opts.key_path);
    defer {
        std.crypto.secureZero(u8, key_text);
        gpa.free(key_text);
    }
    var out_buf: [18432]u8 = undefined;
    const output_pem = if (opts.self_signed)
        try buildSelfSignedCertPem(io, key_text, opts.common_name, opts.dns(), common.wallClockSeconds(), opts.days, opts.is_ca, &out_buf)
    else
        try buildCsrPem(key_text, opts.common_name, opts.dns(), &out_buf);
    if (opts.out_path) |path| {
        try common.writePublicFile(io, std.Io.Dir.cwd(), path, output_pem);
    } else {
        try out.writeAll(output_pem);
    }
}

// ===========================================================================
// Tests
// ===========================================================================

const testing = std.testing;
const x509 = onyx_server.crypto.x509;

test "armorcli req builds a verifiable ECDSA P-256 CSR" {
    // Arrange: a fresh EC key from genpkey.
    var key_buf: [512]u8 = undefined;
    const key_pem = try pkey_cmd.generatePem(std.testing.io, .ec, &key_buf);

    // Act
    var csr_pem_buf: [4096]u8 = undefined;
    const csr_pem = try buildCsrPem(key_pem, "req.armorcli.test", &.{ "req.armorcli.test", "alt.test" }, &csr_pem_buf);

    // Assert: PEM label + the signature verifies against the embedded SPKI.
    try testing.expect(std.mem.startsWith(u8, csr_pem, "-----BEGIN CERTIFICATE REQUEST-----"));
    var der_buf: [4096]u8 = undefined;
    const csr_der = try pem.decode(csr_pem, "CERTIFICATE REQUEST", &der_buf);

    var top = x509.DerReader.init(csr_der);
    const outer = try top.readExpected(x509.Tag.sequence);
    try top.expectEmpty();
    var body = try top.child(outer);
    const cri = try body.readExpected(x509.Tag.sequence);
    _ = try body.readExpected(x509.Tag.sequence); // signatureAlgorithm
    const sig_bits = try body.readExpected(x509.Tag.bit_string);
    try body.expectEmpty();

    // Extract the SPKI from the CRI (4th field: version, subject, spki, attrs).
    var cri_body = try body.child(cri);
    _ = try cri_body.readExpected(x509.Tag.integer);
    _ = try cri_body.readExpected(x509.Tag.sequence);
    const spki = try cri_body.readExpected(x509.Tag.sequence);
    const spk = try x509.extractPublicKey(spki.raw);
    const point = try ecdsa_p256.parsePublicKeySec1(spk.ecdsa_p256);

    const sig = try ecdsa_p256.signatureFromDer(sig_bits.value[1..]);
    try testing.expect(ecdsa_p256.verify(sig, cri.raw, point));
}

test "armorcli req builds a verifiable Ed25519 CSR" {
    var key_buf: [512]u8 = undefined;
    const key_pem = try pkey_cmd.generatePem(std.testing.io, .ed25519, &key_buf);

    var csr_pem_buf: [4096]u8 = undefined;
    const csr_pem = try buildCsrPem(key_pem, "ed.armorcli.test", &.{}, &csr_pem_buf);

    var der_buf: [4096]u8 = undefined;
    const csr_der = try pem.decode(csr_pem, "CERTIFICATE REQUEST", &der_buf);
    var top = x509.DerReader.init(csr_der);
    const outer = try top.readExpected(x509.Tag.sequence);
    var body = try top.child(outer);
    const cri = try body.readExpected(x509.Tag.sequence);
    _ = try body.readExpected(x509.Tag.sequence);
    const sig_bits = try body.readExpected(x509.Tag.bit_string);

    var cri_body = try body.child(cri);
    _ = try cri_body.readExpected(x509.Tag.integer);
    _ = try cri_body.readExpected(x509.Tag.sequence);
    const spki = try cri_body.readExpected(x509.Tag.sequence);
    const spk = try x509.extractPublicKey(spki.raw);

    var public: [32]u8 = undefined;
    @memcpy(&public, spk.ed25519);
    var sig: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 65), sig_bits.value.len); // unused-bits byte + 64
    @memcpy(&sig, sig_bits.value[1..]);
    try testing.expect(try ed25519.verify(cri.raw, sig, public));
}

test "armorcli req fails closed on a non-key input and bad args" {
    var out_buf: [4096]u8 = undefined;
    try testing.expectError(error.UnsupportedKey, buildCsrPem("not a key", "cn.test", &.{}, &out_buf));

    try testing.expectError(error.Usage, parseArgs(&.{ "-cn", "x" })); // missing -key
    try testing.expectError(error.Usage, parseArgs(&.{ "-key", "k.pem" })); // missing -cn
    try testing.expectError(error.NotImplemented, parseArgs(&.{ "-key", "k", "-cn", "c", "-passin", "stdin" }));
}

test "armorcli req handles max_dns = 16 max-length SAN entries without NoSpaceLeft" {
    const gpa = testing.allocator;
    const io = testing.io;
    var key_buf: [512]u8 = undefined;
    const key_pem = try pkey_cmd.generatePem(io, .ec, &key_buf);
    defer std.crypto.secureZero(u8, &key_buf);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "ec.key", .data = key_pem });
    const key_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/ec.key", .{tmp.sub_path});
    defer gpa.free(key_path);

    // 16 distinct 253-byte DNS names + 255-byte CN (worst-case valid CSR size).
    const cn_buf: [255]u8 = @splat('c');
    var name_storage: [Options.max_dns][253]u8 = undefined;
    var opts: Options = .{
        .key_path = key_path,
        .common_name = &cn_buf,
        .dns_count = Options.max_dns,
    };
    for (0..Options.max_dns) |i| {
        @memset(&name_storage[i], 'a');
        name_storage[i][0] = 'a' + @as(u8, @intCast(i));
        name_storage[i][63] = '.';
        name_storage[i][127] = '.';
        name_storage[i][191] = '.';
        opts.dns_names[i] = &name_storage[i];
    }

    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try run(gpa, io, opts, &aw.writer);
    try testing.expect(std.mem.startsWith(u8, aw.written(), "-----BEGIN CERTIFICATE REQUEST-----\n"));
    try testing.expect(std.mem.endsWith(u8, aw.written(), "-----END CERTIFICATE REQUEST-----\n"));
}

test "Wave 40: armorcli req builds verifiable ML-DSA-44/65/87 CSRs" {
    const algs = [_]struct { alg: pkey_cmd.Algorithm, scheme: onyx_server.proto.tls_signature_scheme.SignatureScheme }{
        .{ .alg = .mldsa44, .scheme = .mldsa44 },
        .{ .alg = .mldsa65, .scheme = .mldsa65 },
        .{ .alg = .mldsa87, .scheme = .mldsa87 },
    };
    for (algs) |case| {
        var key_buf: [512]u8 = undefined;
        defer std.crypto.secureZero(u8, &key_buf);
        const key_pem = try pkey_cmd.generatePem(std.testing.io, case.alg, &key_buf);

        var csr_pem_buf: [18432]u8 = undefined;
        const csr_pem = try buildCsrPem(key_pem, "pq.armorcli.test", &.{ "pq.armorcli.test", "alt.pq.test" }, &csr_pem_buf);
        try testing.expect(std.mem.startsWith(u8, csr_pem, "-----BEGIN CERTIFICATE REQUEST-----"));

        var der_buf: [13312]u8 = undefined;
        const csr_der = try pem.decode(csr_pem, "CERTIFICATE REQUEST", &der_buf);
        var top = x509.DerReader.init(csr_der);
        const outer = try top.readExpected(x509.Tag.sequence);
        try top.expectEmpty();
        var body = try top.child(outer);
        const cri = try body.readExpected(x509.Tag.sequence);
        const sig_alg = try body.readExpected(x509.Tag.sequence);
        const sig_bits = try body.readExpected(x509.Tag.bit_string);
        try body.expectEmpty();

        const expected_alg = try tls_mldsa_sign.algorithmIdentifierDer(case.scheme);
        try testing.expectEqualSlices(u8, &expected_alg, sig_alg.raw);

        var cri_body = try body.child(cri);
        _ = try cri_body.readExpected(x509.Tag.integer);
        _ = try cri_body.readExpected(x509.Tag.sequence);
        const spki = try cri_body.readExpected(x509.Tag.sequence);
        const parsed_spki = try tls_mldsa.parseSpki(spki.raw);
        try testing.expectEqual(case.scheme, parsed_spki.scheme);
        try testing.expect(sig_bits.value.len > 1 and sig_bits.value[0] == 0x00);
        try parsed_spki.verify(case.scheme, cri.raw, sig_bits.value[1..]);
    }
}

test "Wave 43: armorcli req -x509 builds verifiable self-signed certs for P-256, Ed25519, and ML-DSA-44/65/87" {
    const verify_cmd = @import("verify_cmd.zig");
    const x509_cmd = @import("x509_cmd.zig");
    const x509_verify = onyx_server.crypto.x509_verify;
    const gpa = testing.allocator;
    const io = std.testing.io;
    const now: i64 = 1_800_000_000;

    try testing.expectError(error.Usage, parseArgs(&.{ "-key", "k.pem", "-cn", "c", "-ca" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-key", "k.pem", "-cn", "c", "-days", "30" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-key", "k.pem", "-cn", "c", "-x509", "-days", "0" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-key", "k.pem", "-cn", "c", "-x509", "-days", "3651" }));
    const parsed = try parseArgs(&.{ "-key", "k.pem", "-cn", "c", "-x509", "-days", "90", "-ca" });
    try testing.expect(parsed.self_signed and parsed.is_ca and parsed.days == 90);

    const algs = [_]pkey_cmd.Algorithm{ .ec, .ed25519, .mldsa44, .mldsa65, .mldsa87 };
    for (algs) |alg| {
        var key_buf: [512]u8 = undefined;
        defer std.crypto.secureZero(u8, &key_buf);
        const key_pem = try pkey_cmd.generatePem(io, alg, &key_buf);

        var cert_pem_buf: [18432]u8 = undefined;
        const leaf_pem = try buildSelfSignedCertPem(io, key_pem, "srv.onyx.test", &.{ "srv.onyx.test", "alt.onyx.test" }, now - 60, 30, false, &cert_pem_buf);
        try testing.expect(std.mem.startsWith(u8, leaf_pem, "-----BEGIN CERTIFICATE-----"));

        var der_buf: [13312]u8 = undefined;
        const leaf_der = try pem.decode(leaf_pem, "CERTIFICATE", &der_buf);
        const leaf_cert = try x509.parse(leaf_der);
        try testing.expect(!leaf_cert.basic_constraints_ca);
        try testing.expect(leaf_cert.key_usage_present and leaf_cert.key_usage_digital_signature and !leaf_cert.key_usage_cert_sign);
        try testing.expect(leaf_cert.eku_present and leaf_cert.eku_server_auth);

        try x509_verify.verifySimpleChainAt(&.{leaf_der}, now);
        try verify_cmd.verifyChain(gpa, &.{leaf_der}, &.{leaf_der}, now, "srv.onyx.test");
        try testing.expectError(error.NameMismatch, verify_cmd.verifyChain(gpa, &.{leaf_der}, &.{leaf_der}, now, "wrong.onyx.test"));
        try testing.expectError(error.Expired, verify_cmd.verifyChain(gpa, &.{leaf_der}, &.{leaf_der}, now + 31 * 86_400, "srv.onyx.test"));

        var dump = Writer.Allocating.init(gpa);
        defer dump.deinit();
        try x509_cmd.runOnDer(gpa, io, .{ .text = true, .fingerprint = true, .noout = true }, leaf_der, &dump.writer);
        try testing.expect(std.mem.indexOf(u8, dump.written(), "DNS:srv.onyx.test") != null);
        try testing.expect(std.mem.indexOf(u8, dump.written(), "sha256 Fingerprint=") != null);

        // Self-signed CA cert for the same key.
        var ca_pem_buf: [18432]u8 = undefined;
        const ca_pem = try buildSelfSignedCertPem(io, key_pem, "Onyx Test CA", &.{}, now - 60, 365, true, &ca_pem_buf);
        var ca_der_buf: [13312]u8 = undefined;
        const ca_der = try pem.decode(ca_pem, "CERTIFICATE", &ca_der_buf);
        const ca_cert = try x509.parse(ca_der);
        try testing.expect(ca_cert.basic_constraints_ca);
        try testing.expect(ca_cert.key_usage_present and ca_cert.key_usage_cert_sign and ca_cert.key_usage_digital_signature);
        try testing.expect(!ca_cert.eku_present);
        try x509_verify.verifySimpleChainAt(&.{ca_der}, now);
    }
}
