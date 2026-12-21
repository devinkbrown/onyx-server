// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Strict TLS 1.3 server-certificate parsing and trust policy for QUIC.
//!
//! Trust anchors and the server name are borrowed for the lifetime of this
//! value. Verification retains neither CertificateEntry buffers nor a
//! validated path: it returns a short-lived leaf-key view and the
//! certificate-signature scheme IDs from the chosen path.

const std = @import("std");
const x509 = @import("../crypto/x509.zig");
const x509_verify = @import("../crypto/x509_verify.zig");
const ocsp = @import("../crypto/ocsp.zig");
const tls_client = @import("../crypto/tls_client.zig");
const tls_mldsa = @import("../crypto/tls_mldsa.zig");
const tls_extension = @import("tls_extension.zig");
const tls_signature_scheme = @import("tls_signature_scheme.zig");
const cert_sig_scheme = @import("cert_sig_scheme.zig");
const ech_config = @import("ech_config.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const SignatureScheme = tls_signature_scheme.SignatureScheme;

pub const max_proof_schemes = 6;
const supported_issuer_scheme_ids = [_]u16{
    cert_sig_scheme.rsa_pkcs1_sha256,
    cert_sig_scheme.rsa_pkcs1_sha384,
    cert_sig_scheme.rsa_pkcs1_sha512,
    cert_sig_scheme.ecdsa_secp256r1_sha256,
    cert_sig_scheme.ecdsa_secp384r1_sha384,
    cert_sig_scheme.ed25519,
    cert_sig_scheme.rsa_pss_rsae_sha256,
    cert_sig_scheme.rsa_pss_rsae_sha384,
    cert_sig_scheme.rsa_pss_rsae_sha512,
    cert_sig_scheme.mldsa44,
    cert_sig_scheme.mldsa65,
    cert_sig_scheme.mldsa87,
};
/// The bounded list of certificate-signature schemes understood by the X.509
/// path validator and exposed through `signature_algorithms_cert`.
pub const max_issuer_schemes = supported_issuer_scheme_ids.len;

const ed25519_issuer_schemes = [_]SignatureScheme{.ed25519};
const mldsa_issuer_schemes = [_]SignatureScheme{
    .mldsa44,
    .mldsa65,
    .mldsa87,
};

pub const Verified = struct {
    /// Borrowed leaf-key view into the Certificate message body. The caller
    /// must verify CertificateVerify before consuming or clearing that body.
    proof_key: ProofKey,
    /// Whether an authenticated, current OCSP staple was present in the leaf
    /// CertificateEntry and matched its validated issuer and serial.
    ocsp_stapled: bool,
    issuer_ids: [x509_verify.max_path_certs]u16,
    issuer_count: usize,
};

/// Authenticated leaf-key view used only while one complete QUIC server flight
/// is processed. ML-DSA and classical SPKIs borrow the Certificate CRYPTO bytes;
/// the value-type Ed25519 key is copied after strict RFC 8410 parsing.
pub const ProofKey = struct {
    scheme: SignatureScheme,
    key: union(enum) {
        ed25519: Ed25519.PublicKey,
        mldsa: tls_mldsa.KeyView,
        classical: x509.SubjectPublicKey,
    },

    pub fn verify(self: ProofKey, scheme: SignatureScheme, input: []const u8, sig: []const u8) error{BadHandshake}!void {
        if (scheme != self.scheme) return error.BadHandshake;
        switch (self.key) {
            .ed25519 => |public_key| {
                if (sig.len != Ed25519.Signature.encoded_length) return error.BadHandshake;
                var signature_bytes: [Ed25519.Signature.encoded_length]u8 = undefined;
                @memcpy(&signature_bytes, sig);
                Ed25519.Signature.fromBytes(signature_bytes).verify(input, public_key) catch return error.BadHandshake;
            },
            .mldsa => |view| view.verify(scheme, input, sig) catch return error.BadHandshake,
            .classical => |public_key| tls_client.verifyServerCertificateVerifyWithPublicKey(public_key, scheme, input, sig) catch return error.BadHandshake,
        }
    }
};

pub const IssuerPolicy = union(enum) {
    ed25519_only,
    mldsa_only,
    /// Ordered, borrowed TLS SignatureScheme values accepted for certificate
    /// signatures. This policy is independent of CertificateVerify schemes.
    custom: []const SignatureScheme,
};
pub const OcspPolicy = enum { disabled, request, require };

pub const ServerTrust = struct {
    trust_anchors: []const []const u8,
    server_name: []const u8,
    now_unix_seconds: i64,
    issuer_policy: IssuerPolicy,
    /// Ordered TLS CertificateVerify schemes the caller can authenticate.
    /// Borrowed immutably for the policy's lifetime. Issuer signatures remain
    /// controlled independently by `issuer_policy` / extension 50.
    proof_schemes: []const SignatureScheme = &.{.ed25519},
    /// status_request is omitted by default. `request` accepts an optional
    /// verified staple but still enforces certificate Must-Staple; `require`
    /// requires a current authenticated staple for every leaf.
    ocsp_policy: OcspPolicy = .disabled,

    /// Reject invalid DNS reference names and unusable trust-anchor sets before
    /// any handshake bytes are built or peer certificate data is processed.
    pub fn validate(self: ServerTrust) error{BadState}!void {
        if (!ech_config.isValidPublicName(self.server_name) or
            std.mem.indexOfScalar(u8, self.server_name, '_') != null or
            x509.IpAddress.parseLiteral(self.server_name) != null or
            self.trust_anchors.len == 0 or
            self.proof_schemes.len == 0 or self.proof_schemes.len > max_proof_schemes)
        {
            return error.BadState;
        }

        for (self.proof_schemes, 0..) |scheme, i| {
            if (!isSupportedProofScheme(scheme)) return error.BadState;
            for (self.proof_schemes[0..i]) |previous| {
                if (previous == scheme) return error.BadState;
            }
        }

        const issuer_schemes = issuerSchemes(self.issuer_policy);
        if (issuer_schemes.len == 0 or issuer_schemes.len > max_issuer_schemes) return error.BadState;
        for (issuer_schemes, 0..) |scheme, i| {
            if (!isSupportedIssuerScheme(scheme)) return error.BadState;
            for (issuer_schemes[0..i]) |previous| {
                if (previous == scheme) return error.BadState;
            }
        }

        for (self.trust_anchors) |der| {
            const anchor = x509.parse(der) catch return error.BadState;
            if (!anchor.basic_constraints_ca or
                (anchor.key_usage_present and !anchor.key_usage_cert_sign))
            {
                return error.BadState;
            }
        }
    }

    /// Add SNI, optional OCSP status_request, and the configured certificate
    /// issuer policy. The proof `signature_algorithms` extension (type 13) is
    /// emitted separately by the enclosing QUIC handshake builder.
    pub fn addExtensions(self: ServerTrust, builder: *tls_extension.Builder) error{BadState}!void {
        self.validate() catch return error.BadState;

        var sni_buf: [260]u8 = undefined;
        const sni_body = tls_client.buildSniBody(&sni_buf, self.server_name) catch return error.BadState;
        builder.addTyped(.server_name, sni_body) catch return error.BadState;

        if (self.ocsp_policy != .disabled) {
            const status_request_body = [_]u8{ 1, 0, 0, 0, 0 };
            builder.addTyped(.status_request, &status_request_body) catch return error.BadState;
        }

        const allowed_issuer_schemes = issuerSchemes(self.issuer_policy);
        var schemes_body: [2 + 2 * max_issuer_schemes]u8 = undefined;
        const scheme_body = tls_signature_scheme.build(&schemes_body, allowed_issuer_schemes) catch return error.BadState;
        builder.addTyped(.signature_algorithms_cert, scheme_body) catch return error.BadState;
    }

    /// Parse and verify one TLS 1.3 Certificate message body. QUIC receives the
    /// handshake message without its four-byte header; only a solicited OCSP
    /// status_request extension on the leaf is accepted.
    pub fn verify(self: ServerTrust, body: []const u8) error{BadHandshake}!Verified {
        self.validate() catch return error.BadHandshake;

        var chain_storage: [x509_verify.max_presented_certs][]const u8 = undefined;
        const certificate = parseCertificateBody(body, &chain_storage, self.ocsp_policy != .disabled) catch return error.BadHandshake;
        const chain = certificate.chain;
        if (chain.len == 0) return error.BadHandshake;

        const leaf = x509.parse(chain[0]) catch return error.BadHandshake;
        if (leaf.basic_constraints_ca) return error.BadHandshake;
        const proof_key = parseProofKeyFromSpki(leaf.spki_der) catch return error.BadHandshake;

        const allowed_issuer_schemes = issuerSchemes(self.issuer_policy);
        var allowed_storage: [max_issuer_schemes]u16 = undefined;
        const allowed = issuerSchemeIds(allowed_issuer_schemes, &allowed_storage);
        const validated = tls_client.verifyServerChainWithIssuerPolicy(
            chain,
            self.trust_anchors,
            self.server_name,
            self.now_unix_seconds,
            allowed,
        ) catch return error.BadHandshake;

        if ((leaf.must_staple or self.ocsp_policy == .require) and certificate.ocsp_staple == null) {
            return error.BadHandshake;
        }
        if (certificate.ocsp_staple) |staple| {
            const issuer = x509.parse(validated.path.leafIssuer()) catch return error.BadHandshake;
            if (!ocsp.isStapleServableForLeaf(staple, leaf, issuer, self.now_unix_seconds, 60)) {
                return error.BadHandshake;
            }
        }

        var proof_offered = false;
        for (self.proof_schemes) |scheme| if (scheme == proof_key.scheme) {
            proof_offered = true;
        };
        if (!proof_offered) return error.BadHandshake;
        if (validated.signature_count == 0 or validated.signature_count > x509_verify.max_path_certs) {
            return error.BadHandshake;
        }

        var issuer_ids: [x509_verify.max_path_certs]u16 = undefined;
        for (validated.signatureSlice(), 0..) |signature, i| {
            issuer_ids[i] = signature.scheme orelse return error.BadHandshake;
        }
        return .{
            .proof_key = proof_key,
            .ocsp_stapled = certificate.ocsp_staple != null,
            .issuer_ids = issuer_ids,
            .issuer_count = validated.signature_count,
        };
    }
};

fn isSupportedProofScheme(scheme: SignatureScheme) bool {
    return switch (scheme) {
        .ed25519,
        .mldsa44,
        .mldsa65,
        .mldsa87,
        .ecdsa_secp256r1_sha256,
        .rsa_pss_rsae_sha256,
        => true,
        else => false,
    };
}

fn isSupportedIssuerScheme(scheme: SignatureScheme) bool {
    for (supported_issuer_scheme_ids) |allowed| {
        if (scheme.toInt() == allowed) return true;
    }
    return false;
}

fn parseProofKeyFromSpki(spki_der: []const u8) error{BadHandshake}!ProofKey {
    if (tls_mldsa.parseSpki(spki_der)) |view| {
        return .{ .scheme = view.scheme, .key = .{ .mldsa = view } };
    } else |err| {
        if (err != error.UnsupportedKey) return error.BadHandshake;
    }

    const ed25519_oid = [_]u8{ 0x2b, 0x65, 0x70 };
    const ec_public_key_oid = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
    const prime256v1_oid = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
    const rsa_encryption_oid = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };

    var top = x509.DerReader.init(spki_der);
    const spki_seq = top.readExpected(x509.Tag.sequence) catch return error.BadHandshake;
    top.expectEmpty() catch return error.BadHandshake;
    var spki = top.child(spki_seq) catch return error.BadHandshake;
    const algorithm = spki.readExpected(x509.Tag.sequence) catch return error.BadHandshake;
    const bits = spki.readExpected(x509.Tag.bit_string) catch return error.BadHandshake;
    spki.expectEmpty() catch return error.BadHandshake;

    var alg = spki.child(algorithm) catch return error.BadHandshake;
    const oid = (alg.readExpected(x509.Tag.oid) catch return error.BadHandshake).value;
    const parameters: ?x509.Tlv = if (alg.hasRemaining())
        (alg.readTlv() catch return error.BadHandshake)
    else
        null;
    alg.expectEmpty() catch return error.BadHandshake;
    if (bits.value.len == 0 or bits.value[0] != 0) return error.BadHandshake;
    const key_bytes = bits.value[1..];

    if (std.mem.eql(u8, oid, &ed25519_oid)) {
        // RFC 8410 requires absent parameters for id-Ed25519.
        if (parameters != null or key_bytes.len != Ed25519.PublicKey.encoded_length) return error.BadHandshake;
        var encoded: [Ed25519.PublicKey.encoded_length]u8 = undefined;
        @memcpy(&encoded, key_bytes);
        const public_key = Ed25519.PublicKey.fromBytes(encoded) catch return error.BadHandshake;
        return .{ .scheme = .ed25519, .key = .{ .ed25519 = public_key } };
    }

    var expected_scheme: SignatureScheme = undefined;
    if (std.mem.eql(u8, oid, &ec_public_key_oid)) {
        const params = parameters orelse return error.BadHandshake;
        if (params.tag != x509.Tag.oid or !std.mem.eql(u8, params.value, &prime256v1_oid)) return error.BadHandshake;
        expected_scheme = .ecdsa_secp256r1_sha256;
    } else if (std.mem.eql(u8, oid, &rsa_encryption_oid)) {
        const params = parameters orelse return error.BadHandshake;
        if (params.tag != 0x05 or params.value.len != 0) return error.BadHandshake;
        expected_scheme = .rsa_pss_rsae_sha256;
    } else {
        return error.BadHandshake;
    }

    // Validate the encoded point or RSA integers now, and bind the result to
    // exactly the classical key family represented by this AlgorithmIdentifier.
    const parsed = x509.extractPublicKey(spki_der) catch return error.BadHandshake;
    switch (expected_scheme) {
        .ecdsa_secp256r1_sha256 => if (parsed != .ecdsa_p256) return error.BadHandshake,
        .rsa_pss_rsae_sha256 => if (parsed != .rsa) return error.BadHandshake,
        else => return error.BadHandshake,
    }
    return .{ .scheme = expected_scheme, .key = .{ .classical = parsed } };
}

fn issuerSchemes(policy: IssuerPolicy) []const SignatureScheme {
    return switch (policy) {
        .ed25519_only => &ed25519_issuer_schemes,
        .mldsa_only => &mldsa_issuer_schemes,
        .custom => |schemes| schemes,
    };
}

fn issuerSchemeIds(schemes: []const SignatureScheme, out: *[max_issuer_schemes]u16) []const u16 {
    for (schemes, 0..) |scheme, i| out[i] = scheme.toInt();
    return out[0..schemes.len];
}

/// Parse the RFC 8446 Certificate message body with no requested
/// CertificateEntry extensions. All entries are consumed and length checked,
/// including entries that do not end up on the selected certification path.
const ParsedCertificateBody = struct {
    chain: []const []const u8,
    ocsp_staple: ?[]const u8,
};

/// Parse every CertificateEntry and reject unsolicited, unknown, duplicated,
/// non-leaf, or malformed per-entry extensions. The returned OCSP DER aliases
/// the input Certificate message, just like each certificate slice.
fn parseCertificateBody(
    body: []const u8,
    out: *[x509_verify.max_presented_certs][]const u8,
    solicited_ocsp: bool,
) error{BadHandshake}!ParsedCertificateBody {
    if (body.len < 4 or body[0] != 0) return error.BadHandshake;
    const list_len = readU24(body[1..4]);
    if (list_len != body.len - 4) return error.BadHandshake;

    var pos: usize = 4;
    var count: usize = 0;
    var ocsp_staple: ?[]const u8 = null;
    while (pos < body.len) {
        if (body.len - pos < 3) return error.BadHandshake;
        const cert_len = readU24(body[pos..][0..3]);
        pos += 3;
        if (cert_len == 0 or cert_len > body.len - pos) return error.BadHandshake;
        const cert_der = body[pos .. pos + cert_len];
        pos += cert_len;

        if (body.len - pos < 2) return error.BadHandshake;
        const extensions_len = std.mem.readInt(u16, body[pos..][0..2], .big);
        pos += 2;
        if (extensions_len > body.len - pos) return error.BadHandshake;
        const extensions = body[pos .. pos + extensions_len];
        if (extensions.len != 0) {
            var saw_status_request = false;
            var it = tls_extension.Iterator.init(extensions);
            while (it.next() catch return error.BadHandshake) |extension| {
                if (extension.typed() != .status_request or count != 0 or !solicited_ocsp or saw_status_request) {
                    return error.BadHandshake;
                }
                saw_status_request = true;
                ocsp_staple = tls_client.parseCertificateStatusOcsp(extension.data) catch return error.BadHandshake;
            }
        }
        pos += extensions_len;

        if (count == out.len) return error.BadHandshake;
        out[count] = cert_der;
        count += 1;
    }
    if (pos != body.len or count == 0) return error.BadHandshake;
    return .{ .chain = out[0..count], .ocsp_staple = ocsp_staple };
}

fn readU24(bytes: []const u8) usize {
    return (@as(usize, bytes[0]) << 16) | (@as(usize, bytes[1]) << 8) | bytes[2];
}

fn writeU24(bytes: []u8, value: usize) void {
    bytes[0] = @truncate(value >> 16);
    bytes[1] = @truncate(value >> 8);
    bytes[2] = @truncate(value);
}

fn encodeSingleCertificateBody(out: []u8, der: []const u8, entry_extensions: []const u8) error{BadHandshake}![]const u8 {
    if (der.len == 0 or der.len > 0x00ff_ffff or entry_extensions.len > std.math.maxInt(u16)) return error.BadHandshake;
    const entry_len = 3 + der.len + 2 + entry_extensions.len;
    const body_len = 4 + entry_len;
    if (entry_len > 0x00ff_ffff or out.len < body_len) return error.BadHandshake;

    out[0] = 0; // empty certificate_request_context
    writeU24(out[1..4], entry_len);
    writeU24(out[4..7], der.len);
    @memcpy(out[7 .. 7 + der.len], der);
    const ext_len_off = 7 + der.len;
    std.mem.writeInt(u16, out[ext_len_off..][0..2], @intCast(entry_extensions.len), .big);
    @memcpy(out[ext_len_off + 2 ..][0..entry_extensions.len], entry_extensions);
    return out[0..body_len];
}

fn encodeSingleCertificateBodyWithOcsp(out: []u8, der: []const u8, response: []const u8) error{BadHandshake}![]const u8 {
    if (response.len == 0 or response.len > 4096 - 4) return error.BadHandshake;
    var status_data: [4096]u8 = undefined;
    status_data[0] = 1;
    writeU24(status_data[1..4], response.len);
    @memcpy(status_data[4 .. 4 + response.len], response);

    var ext_storage: [4096]u8 = undefined;
    var ext_builder = tls_extension.Builder.begin(&ext_storage) catch return error.BadHandshake;
    ext_builder.addTyped(.status_request, status_data[0 .. 4 + response.len]) catch return error.BadHandshake;
    const extension_block = ext_builder.finish() catch return error.BadHandshake;
    if (extension_block.len < 2) return error.BadHandshake;
    return encodeSingleCertificateBody(out, der, extension_block[2..]);
}

fn appendCertificateEntry(allocator: std.mem.Allocator, out: *std.ArrayList(u8), der: []const u8, extensions: []const u8) !void {
    if (der.len == 0 or der.len > 0x00ff_ffff or extensions.len > std.math.maxInt(u16)) return error.BadHandshake;
    var cert_len: [3]u8 = undefined;
    writeU24(&cert_len, der.len);
    try out.appendSlice(allocator, &cert_len);
    try out.appendSlice(allocator, der);
    try appendU16(out, allocator, @intCast(extensions.len));
    try out.appendSlice(allocator, extensions);
}

fn appendU16(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u16) !void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try out.appendSlice(allocator, &bytes);
}

fn encodeTwoCertificateBody(
    allocator: std.mem.Allocator,
    out: []u8,
    first_der: []const u8,
    first_extensions: []const u8,
    second_der: []const u8,
    second_extensions: []const u8,
) error{BadHandshake}![]const u8 {
    var entries: std.ArrayList(u8) = .empty;
    defer entries.deinit(allocator);
    appendCertificateEntry(allocator, &entries, first_der, first_extensions) catch return error.BadHandshake;
    appendCertificateEntry(allocator, &entries, second_der, second_extensions) catch return error.BadHandshake;
    const body_len = 4 + entries.items.len;
    if (entries.items.len > 0x00ff_ffff or out.len < body_len) return error.BadHandshake;
    out[0] = 0;
    writeU24(out[1..4], entries.items.len);
    @memcpy(out[4..body_len], entries.items);
    return out[0..body_len];
}

fn expectOcspRejected(trust: ServerTrust, leaf_der: []const u8, response: []const u8) !void {
    var body_buf: [8192]u8 = undefined;
    const body = try encodeSingleCertificateBodyWithOcsp(&body_buf, leaf_der, response);
    try std.testing.expectError(error.BadHandshake, trust.verify(body));
}

const TestFixture = struct {
    root: []const u8,
    leaf: []const u8,
    root_key: Ed25519.KeyPair,
    leaf_key: Ed25519.KeyPair,
};

fn makeTestFixture(root_buf: *[768]u8, leaf_buf: *[768]u8) !TestFixture {
    const root_key = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x61)));
    const leaf_key = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x62)));
    const not_before: i64 = 1_704_067_200;
    const not_after: i64 = 1_924_991_999;
    const root = try x509_verify.mintEd25519CertExt(
        root_buf,
        "QUIC Test Root",
        "QUIC Test Root",
        root_key.public_key.toBytes(),
        root_key,
        not_before,
        not_after,
        .{ .is_ca = true },
    );
    const leaf = try x509_verify.mintEd25519CertExt(
        leaf_buf,
        "QUIC Test Root",
        "quic.example.test",
        leaf_key.public_key.toBytes(),
        root_key,
        not_before,
        not_after,
        .{ .dns_names = &.{"quic.example.test"}, .key_usage_digital_signature = true },
    );
    return .{ .root = root, .leaf = leaf, .root_key = root_key, .leaf_key = leaf_key };
}

test "QUIC server trust verifies a strict Certificate body and returns short-lived leaf proof metadata" {
    var root_buf: [768]u8 = undefined;
    var leaf_buf: [768]u8 = undefined;
    const fixture = try makeTestFixture(&root_buf, &leaf_buf);
    const trust = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
    };
    try trust.validate();

    var body_buf: [2048]u8 = undefined;
    const body = try encodeSingleCertificateBody(&body_buf, fixture.leaf, &.{});
    const verified = try trust.verify(body);
    const expected_key = fixture.leaf_key.public_key.toBytes();
    try std.testing.expectEqual(SignatureScheme.ed25519, verified.proof_key.scheme);
    const actual_key = switch (verified.proof_key.key) {
        .ed25519 => |key| key.toBytes(),
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualSlices(u8, &expected_key, &actual_key);
    try std.testing.expectEqual(@as(usize, 1), verified.issuer_count);
    try std.testing.expectEqual(tls_signature_scheme.SignatureScheme.ed25519.toInt(), verified.issuer_ids[0]);
}

test "QUIC server trust rejects malformed Certificate framing and unsolicited entry extensions" {
    var root_buf: [768]u8 = undefined;
    var leaf_buf: [768]u8 = undefined;
    const fixture = try makeTestFixture(&root_buf, &leaf_buf);
    const trust = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
    };

    var body_buf: [2048]u8 = undefined;
    const with_extension = try encodeSingleCertificateBody(&body_buf, fixture.leaf, &.{ 0, 0, 0, 0 });
    try std.testing.expectError(error.BadHandshake, trust.verify(with_extension));

    const valid = try encodeSingleCertificateBody(&body_buf, fixture.leaf, &.{});
    body_buf[0] = 1; // non-empty request context is invalid in the main handshake
    try std.testing.expectError(error.BadHandshake, trust.verify(valid));

    const valid_again = try encodeSingleCertificateBody(&body_buf, fixture.leaf, &.{});
    body_buf[1] ^= 1; // mismatch the exact certificate_list length
    try std.testing.expectError(error.BadHandshake, trust.verify(valid_again));

    const empty_cert = [_]u8{ 0, 0, 0, 5, 0, 0, 0, 0, 0 };
    try std.testing.expectError(error.BadHandshake, trust.verify(&empty_cert));

    const empty_list = [_]u8{ 0, 0, 0, 0 };
    try std.testing.expectError(error.BadHandshake, trust.verify(&empty_list));

    var ca_leaf_buf: [768]u8 = undefined;
    const ca_leaf = try x509_verify.mintEd25519CertExt(
        &ca_leaf_buf,
        "QUIC Test Root",
        "quic.example.test",
        fixture.leaf_key.public_key.toBytes(),
        fixture.root_key,
        1_704_067_200,
        1_924_991_999,
        .{ .is_ca = true, .dns_names = &.{"quic.example.test"}, .key_usage_digital_signature = true },
    );
    const ca_body = try encodeSingleCertificateBody(&body_buf, ca_leaf, &.{});
    try std.testing.expectError(error.BadHandshake, trust.verify(ca_body));
}

test "QUIC strict server trust rejects a Must-Staple leaf without OCSP validation" {
    var root_buf: [768]u8 = undefined;
    var leaf_buf: [768]u8 = undefined;
    var must_staple_buf: [768]u8 = undefined;
    const fixture = try makeTestFixture(&root_buf, &leaf_buf);
    const trust = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
    };

    const tls_feature_oid = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18 };
    const must_staple_value = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x05 };
    const must_staple_leaf = try x509_verify.mintEd25519CertExt(
        &must_staple_buf,
        "QUIC Test Root",
        "quic.example.test",
        fixture.leaf_key.public_key.toBytes(),
        fixture.root_key,
        1_704_067_200,
        1_924_991_999,
        .{
            .dns_names = &.{"quic.example.test"},
            .key_usage_digital_signature = true,
            .extra_oid = &tls_feature_oid,
            .extra_value = &must_staple_value,
        },
    );
    try std.testing.expect((try x509.parse(must_staple_leaf)).must_staple);

    var body_buf: [2048]u8 = undefined;
    const body = try encodeSingleCertificateBody(&body_buf, must_staple_leaf, &.{});
    try std.testing.expectError(error.BadHandshake, trust.verify(body));

    var requested = trust;
    requested.ocsp_policy = .request;
    try std.testing.expectError(error.BadHandshake, requested.verify(body));
    var required = trust;
    required.ocsp_policy = .require;
    try std.testing.expectError(error.BadHandshake, required.verify(body));

    var ordinary_body_buf: [2048]u8 = undefined;
    const ordinary_body = try encodeSingleCertificateBody(&ordinary_body_buf, fixture.leaf, &.{});
    const optional = try requested.verify(ordinary_body);
    try std.testing.expect(!optional.ocsp_stapled);
    try std.testing.expectError(error.BadHandshake, required.verify(ordinary_body));
}

test "QUIC strict OCSP policy authenticates fresh CertID staples and rejects stale, future, malformed, and wrong status" {
    const alloc = std.testing.allocator;
    var root_buf: [768]u8 = undefined;
    var leaf_buf: [768]u8 = undefined;
    var must_staple_buf: [768]u8 = undefined;
    const fixture = try makeTestFixture(&root_buf, &leaf_buf);
    const issuer = try x509.parse(fixture.root);
    const leaf = try x509.parse(fixture.leaf);
    const identity = ocsp.CertIdInput{
        .issuer_name_der = leaf.issuer_der,
        .issuer_key_bytes = issuer.subject_public_key,
        .serial_der = leaf.serial_der,
    };
    const trust = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
        .proof_schemes = &.{.ed25519},
        .ocsp_policy = .request,
    };

    const current = try ocsp.testSignedOcspResponseForCertIdAt(
        alloc,
        fixture.root_key,
        identity,
        .good,
        "20270115070000Z",
        "20270115070000Z",
        "20270115090000Z",
    );
    defer alloc.free(current);
    var current_body_buf: [8192]u8 = undefined;
    const current_body = try encodeSingleCertificateBodyWithOcsp(&current_body_buf, fixture.leaf, current);
    const verified = try trust.verify(current_body);
    try std.testing.expect(verified.ocsp_stapled);

    const must_staple = try x509_verify.mintEd25519CertExt(
        &must_staple_buf,
        "QUIC Test Root",
        "quic.example.test",
        fixture.leaf_key.public_key.toBytes(),
        fixture.root_key,
        1_704_067_200,
        1_924_991_999,
        .{
            .dns_names = &.{"quic.example.test"},
            .key_usage_digital_signature = true,
            .extra_oid = &.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18 },
            .extra_value = &.{ 0x30, 0x03, 0x02, 0x01, 0x05 },
        },
    );
    const must_leaf = try x509.parse(must_staple);
    const must_identity = ocsp.CertIdInput{
        .issuer_name_der = must_leaf.issuer_der,
        .issuer_key_bytes = issuer.subject_public_key,
        .serial_der = must_leaf.serial_der,
    };
    const must_response = try ocsp.testSignedOcspResponseForCertIdAt(
        alloc,
        fixture.root_key,
        must_identity,
        .good,
        "20270115070000Z",
        "20270115070000Z",
        "20270115090000Z",
    );
    defer alloc.free(must_response);
    var must_body_buf: [8192]u8 = undefined;
    const must_body = try encodeSingleCertificateBodyWithOcsp(&must_body_buf, must_staple, must_response);
    try std.testing.expect((try trust.verify(must_body)).ocsp_stapled);

    // RFC 6960 hashes the issuer Name encoded in the leaf's TBSCertificate.
    // This issuer DN differs in case from the CA subject but is equivalent for
    // path building, so hashing issuer.subject_der would reject a valid staple.
    var case_leaf_buf: [768]u8 = undefined;
    const case_leaf_der = try x509_verify.mintEd25519CertExt(
        &case_leaf_buf,
        "quic test root",
        "quic.example.test",
        fixture.leaf_key.public_key.toBytes(),
        fixture.root_key,
        1_704_067_200,
        1_924_991_999,
        .{ .dns_names = &.{"quic.example.test"}, .key_usage_digital_signature = true },
    );
    const case_leaf = try x509.parse(case_leaf_der);
    try std.testing.expect(!std.mem.eql(u8, case_leaf.issuer_der, issuer.subject_der));
    var case_identity = ocsp.CertIdInput{
        .issuer_name_der = case_leaf.issuer_der,
        .issuer_key_bytes = issuer.subject_public_key,
        .serial_der = case_leaf.serial_der,
    };
    const case_response = try ocsp.testSignedOcspResponseForCertIdAt(
        alloc,
        fixture.root_key,
        case_identity,
        .good,
        "20270115070000Z",
        "20270115070000Z",
        "20270115090000Z",
    );
    defer alloc.free(case_response);
    var case_body_buf: [8192]u8 = undefined;
    const case_body = try encodeSingleCertificateBodyWithOcsp(&case_body_buf, case_leaf_der, case_response);
    try std.testing.expect((try trust.verify(case_body)).ocsp_stapled);

    case_identity.issuer_name_der = issuer.subject_der;
    const issuer_subject_response = try ocsp.testSignedOcspResponseForCertIdAt(
        alloc,
        fixture.root_key,
        case_identity,
        .good,
        "20270115070000Z",
        "20270115070000Z",
        "20270115090000Z",
    );
    defer alloc.free(issuer_subject_response);
    try expectOcspRejected(trust, case_leaf_der, issuer_subject_response);

    const stale = try ocsp.testSignedOcspResponseForCertIdAt(
        alloc,
        fixture.root_key,
        identity,
        .good,
        "20270115070000Z",
        "20270115070000Z",
        "20270115075900Z",
    );
    defer alloc.free(stale);
    try expectOcspRejected(trust, fixture.leaf, stale);
    const future = try ocsp.testSignedOcspResponseForCertIdAt(
        alloc,
        fixture.root_key,
        identity,
        .good,
        "20270115080200Z",
        "20270115080200Z",
        "20270115090000Z",
    );
    defer alloc.free(future);
    try expectOcspRejected(trust, fixture.leaf, future);
    const no_next = try ocsp.testSignedOcspResponseForCertIdAt(
        alloc,
        fixture.root_key,
        identity,
        .good,
        "20270115070000Z",
        "20270115070000Z",
        null,
    );
    defer alloc.free(no_next);
    try expectOcspRejected(trust, fixture.leaf, no_next);

    var wrong_name = identity;
    wrong_name.issuer_name_der = leaf.subject_der;
    const wrong_name_response = try ocsp.testSignedOcspResponseForCertIdAt(
        alloc,
        fixture.root_key,
        wrong_name,
        .good,
        "20270115070000Z",
        "20270115070000Z",
        "20270115090000Z",
    );
    defer alloc.free(wrong_name_response);
    try expectOcspRejected(trust, fixture.leaf, wrong_name_response);
    var wrong_key = identity;
    const wrong_key_bytes = fixture.leaf_key.public_key.toBytes();
    wrong_key.issuer_key_bytes = &wrong_key_bytes;
    const wrong_key_response = try ocsp.testSignedOcspResponseForCertIdAt(
        alloc,
        fixture.root_key,
        wrong_key,
        .good,
        "20270115070000Z",
        "20270115070000Z",
        "20270115090000Z",
    );
    defer alloc.free(wrong_key_response);
    try expectOcspRejected(trust, fixture.leaf, wrong_key_response);

    inline for (.{ ocsp.CertStatus.revoked, .unknown }) |status| {
        const bad_status = try ocsp.testSignedOcspResponseForCertIdAt(
            alloc,
            fixture.root_key,
            identity,
            status,
            "20270115070000Z",
            "20270115070000Z",
            "20270115090000Z",
        );
        defer alloc.free(bad_status);
        try expectOcspRejected(trust, fixture.leaf, bad_status);
    }
}

test "QUIC CertificateEntry OCSP parsing rejects unsolicited, unknown, duplicate, non-leaf, and malformed extensions" {
    const alloc = std.testing.allocator;
    var root_buf: [768]u8 = undefined;
    var leaf_buf: [768]u8 = undefined;
    const fixture = try makeTestFixture(&root_buf, &leaf_buf);
    const disabled = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
    };
    var requested = disabled;
    requested.ocsp_policy = .request;

    const fake_status_data = [_]u8{ 1, 0, 0, 1, 0xff };
    var status_ext_storage: [64]u8 = undefined;
    var status_ext_builder = try tls_extension.Builder.begin(&status_ext_storage);
    try status_ext_builder.addTyped(.status_request, &fake_status_data);
    const status_ext_block = try status_ext_builder.finish();
    const status_extensions = status_ext_block[2..];

    var body_buf: [2048]u8 = undefined;
    const unsolicited = try encodeSingleCertificateBody(&body_buf, fixture.leaf, status_extensions);
    try std.testing.expectError(error.BadHandshake, disabled.verify(unsolicited));
    // Framing is accepted only far enough to parse the status body; the fake
    // OCSP DER then fails the required authenticated freshness check.
    try std.testing.expectError(error.BadHandshake, requested.verify(unsolicited));

    var duplicate_storage: [128]u8 = undefined;
    var duplicate_builder = try tls_extension.Builder.begin(&duplicate_storage);
    try duplicate_builder.addTyped(.status_request, &fake_status_data);
    try duplicate_builder.addTyped(.status_request, &fake_status_data);
    const duplicate_block = try duplicate_builder.finish();
    const duplicate = try encodeSingleCertificateBody(&body_buf, fixture.leaf, duplicate_block[2..]);
    try std.testing.expectError(error.BadHandshake, requested.verify(duplicate));

    var unknown_storage: [64]u8 = undefined;
    var unknown_builder = try tls_extension.Builder.begin(&unknown_storage);
    try unknown_builder.addTyped(@fromBackingInt(@intCast(18)), "");
    const unknown_block = try unknown_builder.finish();
    const unknown = try encodeSingleCertificateBody(&body_buf, fixture.leaf, unknown_block[2..]);
    try std.testing.expectError(error.BadHandshake, requested.verify(unknown));

    const nonleaf = try encodeTwoCertificateBody(alloc, &body_buf, fixture.leaf, &.{}, fixture.root, status_extensions);
    try std.testing.expectError(error.BadHandshake, requested.verify(nonleaf));

    const truncated_extensions = [_]u8{ 0x00, 5, 0, 4, 1 };
    const truncated = try encodeSingleCertificateBody(&body_buf, fixture.leaf, &truncated_extensions);
    try std.testing.expectError(error.BadHandshake, requested.verify(truncated));

    try std.testing.expectError(error.BadCertificate, tls_client.parseCertificateStatusOcsp(&.{ 1, 0, 0, 1, 0xaa, 0xbb }));
    try std.testing.expectError(error.BadCertificate, tls_client.parseCertificateStatusOcsp(&.{ 2, 0, 0, 1, 0xaa }));
}

test "QUIC server trust validates anchors and emits matching signature_algorithms_cert IDs" {
    var root_buf: [768]u8 = undefined;
    var leaf_buf: [768]u8 = undefined;
    const fixture = try makeTestFixture(&root_buf, &leaf_buf);
    var ext_buf: [128]u8 = undefined;
    var builder = try tls_extension.Builder.begin(&ext_buf);
    try (ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .mldsa_only,
    }).addExtensions(&builder);
    const block = try builder.finish();
    var ext_it = try tls_extension.Iterator.fromBlock(block);
    const sni_ext = (try ext_it.next()).?;
    const cert_sigs = (try ext_it.next()).?;
    try std.testing.expectEqual(tls_extension.ExtensionType.server_name, sni_ext.typed());
    try std.testing.expectEqual(tls_extension.ExtensionType.signature_algorithms_cert, cert_sigs.typed());
    try std.testing.expectEqual(@as(u16, 6), std.mem.readInt(u16, cert_sigs.data[0..2], .big));
    for (0..mldsa_issuer_schemes.len) |i| {
        try std.testing.expectEqual(mldsa_issuer_schemes[i].toInt(), std.mem.readInt(u16, cert_sigs.data[2 + i * 2 ..][0..2], .big));
    }
    try std.testing.expect((try ext_it.next()) == null);

    var ed_ext_buf: [64]u8 = undefined;
    var ed_builder = try tls_extension.Builder.begin(&ed_ext_buf);
    try (ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
    }).addExtensions(&ed_builder);
    const ed_block = try ed_builder.finish();
    var ed_it = try tls_extension.Iterator.fromBlock(ed_block);
    _ = (try ed_it.next()).?;
    const ed_cert_sigs = (try ed_it.next()).?;
    var ed_parsed = try tls_signature_scheme.parse(ed_cert_sigs.data);
    try std.testing.expectEqual(SignatureScheme.ed25519, ed_parsed.next().?);
    try std.testing.expect(ed_parsed.next() == null);
    try std.testing.expect((try ed_it.next()) == null);

    const custom_issuer_schemes = [_]SignatureScheme{ .mldsa65, .ed25519, .rsa_pss_rsae_sha256 };
    var custom_ext_buf: [128]u8 = undefined;
    var custom_builder = try tls_extension.Builder.begin(&custom_ext_buf);
    try (ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .{ .custom = &custom_issuer_schemes },
    }).addExtensions(&custom_builder);
    const custom_block = try custom_builder.finish();
    var custom_it = try tls_extension.Iterator.fromBlock(custom_block);
    _ = (try custom_it.next()).?;
    const custom_cert_sigs = (try custom_it.next()).?;
    var custom_parsed = try tls_signature_scheme.parse(custom_cert_sigs.data);
    for (custom_issuer_schemes) |scheme| try std.testing.expectEqual(scheme, custom_parsed.next().?);
    try std.testing.expect(custom_parsed.next() == null);
    try std.testing.expect((try custom_it.next()) == null);

    const invalid = ServerTrust{
        .trust_anchors = &.{fixture.leaf},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
    };
    try std.testing.expectError(error.BadState, invalid.validate());
    const ip_name = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "192.0.2.1",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
    };
    try std.testing.expectError(error.BadState, ip_name.validate());

    const empty_proofs = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
        .proof_schemes = &.{},
    };
    try std.testing.expectError(error.BadState, empty_proofs.validate());
    const duplicate_proofs = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
        .proof_schemes = &.{ .ed25519, .ed25519 },
    };
    try std.testing.expectError(error.BadState, duplicate_proofs.validate());
    const unsupported_proof = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
        .proof_schemes = &.{.ecdsa_secp384r1_sha384},
    };
    try std.testing.expectError(error.BadState, unsupported_proof.validate());

    const empty_issuers = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .{ .custom = &.{} },
    };
    try std.testing.expectError(error.BadState, empty_issuers.validate());
    const duplicate_issuer_schemes = [_]SignatureScheme{ .ed25519, .mldsa65, .ed25519 };
    const duplicate_issuers = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .{ .custom = &duplicate_issuer_schemes },
    };
    try std.testing.expectError(error.BadState, duplicate_issuers.validate());
    const unsupported_issuer_schemes = [_]SignatureScheme{SignatureScheme.fromInt(0x0809)};
    const unsupported_issuers = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .{ .custom = &unsupported_issuer_schemes },
    };
    try std.testing.expectError(error.BadState, unsupported_issuers.validate());
    const over_capacity_issuer_schemes: [max_issuer_schemes + 1]SignatureScheme = @splat(.ed25519);
    const over_capacity_issuers = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .{ .custom = &over_capacity_issuer_schemes },
    };
    try std.testing.expectError(error.BadState, over_capacity_issuers.validate());

    const all_proofs = [_]SignatureScheme{
        .ed25519,
        .mldsa44,
        .mldsa65,
        .mldsa87,
        .ecdsa_secp256r1_sha256,
        .rsa_pss_rsae_sha256,
    };
    const all_issuer_schemes = [_]SignatureScheme{
        SignatureScheme.fromInt(cert_sig_scheme.rsa_pkcs1_sha256),
        SignatureScheme.fromInt(cert_sig_scheme.rsa_pkcs1_sha384),
        SignatureScheme.fromInt(cert_sig_scheme.rsa_pkcs1_sha512),
        .ecdsa_secp256r1_sha256,
        .ecdsa_secp384r1_sha384,
        .ed25519,
        .rsa_pss_rsae_sha256,
        SignatureScheme.fromInt(cert_sig_scheme.rsa_pss_rsae_sha384),
        SignatureScheme.fromInt(cert_sig_scheme.rsa_pss_rsae_sha512),
        .mldsa44,
        .mldsa65,
        .mldsa87,
    };
    try (ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
        .proof_schemes = &all_proofs,
    }).validate();
    try (ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .{ .custom = &all_issuer_schemes },
    }).validate();

    var cert_body_buf: [2048]u8 = undefined;
    const valid_leaf_body = try encodeSingleCertificateBody(&cert_body_buf, fixture.leaf, &.{});
    const not_offered = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .ed25519_only,
        .proof_schemes = &.{.mldsa65},
    };
    // This leaf has a genuinely valid Ed25519 issuer path, but its Ed25519
    // endpoint proof cannot be produced under the advertised ML-DSA-only list.
    try std.testing.expectError(error.BadHandshake, not_offered.verify(valid_leaf_body));

    const custom_allowed = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .{ .custom = &custom_issuer_schemes },
    };
    const custom_verified = try custom_allowed.verify(valid_leaf_body);
    try std.testing.expectEqual(@as(usize, 1), custom_verified.issuer_count);
    try std.testing.expectEqual(SignatureScheme.ed25519.toInt(), custom_verified.issuer_ids[0]);

    const custom_refused = ServerTrust{
        .trust_anchors = &.{fixture.root},
        .server_name = "quic.example.test",
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = .{ .custom = &.{.mldsa65} },
    };
    try std.testing.expectError(error.BadHandshake, custom_refused.verify(valid_leaf_body));
}

test "QUIC proof SPKI parsing enforces exact parameters and key-to-scheme binding" {
    const public_key = @as([32]u8, @splat(0x42));
    var ed_spki: [44]u8 = .{
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    } ++ public_key;
    const ed = try parseProofKeyFromSpki(&ed_spki);
    try std.testing.expectEqual(SignatureScheme.ed25519, ed.scheme);

    const ed_with_parameters = [_]u8{
        0x30, 0x2c, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00,
        0x03, 0x21, 0x00,
    } ++ public_key;
    try std.testing.expectError(error.BadHandshake, parseProofKeyFromSpki(&ed_with_parameters));

    const rsa_with_null_parameters = [_]u8{
        0x30, 0x1c, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        0x05, 0x00, 0x03, 0x0b, 0x00, 0x30, 0x08, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x01, 0x03,
    };
    const rsa_key = try parseProofKeyFromSpki(&rsa_with_null_parameters);
    try std.testing.expectEqual(SignatureScheme.rsa_pss_rsae_sha256, rsa_key.scheme);
    const rsa_absent_parameters = [_]u8{
        0x30, 0x1a, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        0x03, 0x0b, 0x00, 0x30, 0x08, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x01, 0x03,
    };
    try std.testing.expectError(error.BadHandshake, parseProofKeyFromSpki(&rsa_absent_parameters));
    const rsa_malformed_parameters = [_]u8{
        0x30, 0x1d, 0x30, 0x0e, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        0x05, 0x01, 0x00, 0x03, 0x0b, 0x00, 0x30, 0x08, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x01,
        0x03,
    };
    try std.testing.expectError(error.BadHandshake, parseProofKeyFromSpki(&rsa_malformed_parameters));
}
