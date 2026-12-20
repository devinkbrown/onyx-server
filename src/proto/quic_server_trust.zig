// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Strict TLS 1.3 server-certificate parsing and trust policy for QUIC.
//!
//! Trust anchors and the server name are borrowed for the lifetime of this
//! value. Verification retains neither CertificateEntry buffers nor a
//! validated path: it returns only the authenticated Ed25519 leaf key and the
//! certificate-signature scheme IDs from the chosen path.

const std = @import("std");
const x509 = @import("../crypto/x509.zig");
const x509_verify = @import("../crypto/x509_verify.zig");
const tls_client = @import("../crypto/tls_client.zig");
const tls_extension = @import("tls_extension.zig");
const tls_signature_scheme = @import("tls_signature_scheme.zig");
const ech_config = @import("ech_config.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const SignatureScheme = tls_signature_scheme.SignatureScheme;

const ed25519_issuer_schemes = [_]SignatureScheme{.ed25519};
const mldsa_issuer_schemes = [_]SignatureScheme{
    .mldsa44,
    .mldsa65,
    .mldsa87,
};

pub const Verified = struct {
    key: Ed25519.PublicKey,
    issuer_ids: [x509_verify.max_path_certs]u16,
    issuer_count: usize,
};

pub const IssuerPolicy = enum { ed25519_only, mldsa_only };

pub const ServerTrust = struct {
    trust_anchors: []const []const u8,
    server_name: []const u8,
    now_unix_seconds: i64,
    issuer_policy: IssuerPolicy,

    /// Reject invalid DNS reference names and unusable trust-anchor sets before
    /// any handshake bytes are built or peer certificate data is processed.
    pub fn validate(self: ServerTrust) error{BadState}!void {
        if (!ech_config.isValidPublicName(self.server_name) or
            std.mem.indexOfScalar(u8, self.server_name, '_') != null or
            x509.IpAddress.parseLiteral(self.server_name) != null or
            self.trust_anchors.len == 0)
        {
            return error.BadState;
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

    /// Add SNI and the configured certificate-signature issuer policy. The
    /// `signature_algorithms` extension (type 13) is emitted by the enclosing
    /// QUIC handshake builder.
    pub fn addExtensions(self: ServerTrust, builder: *tls_extension.Builder) error{BadState}!void {
        self.validate() catch return error.BadState;

        var sni_buf: [260]u8 = undefined;
        const sni_body = tls_client.buildSniBody(&sni_buf, self.server_name) catch return error.BadState;
        builder.addTyped(.server_name, sni_body) catch return error.BadState;

        const allowed = issuerSchemes(self.issuer_policy);
        var schemes_body: [2 + 2 * mldsa_issuer_schemes.len]u8 = undefined;
        const scheme_body = tls_signature_scheme.build(&schemes_body, allowed) catch return error.BadState;
        builder.addTyped(.signature_algorithms_cert, scheme_body) catch return error.BadState;
    }

    /// Parse and verify one TLS 1.3 Certificate message body. QUIC receives the
    /// handshake message without its four-byte TLS handshake header.
    pub fn verify(self: ServerTrust, body: []const u8) error{BadHandshake}!Verified {
        self.validate() catch return error.BadHandshake;

        var chain_storage: [x509_verify.max_presented_certs][]const u8 = undefined;
        const chain = parseCertificateBody(body, &chain_storage) catch return error.BadHandshake;
        if (chain.len == 0) return error.BadHandshake;

        const leaf = x509.parse(chain[0]) catch return error.BadHandshake;
        if (leaf.basic_constraints_ca) return error.BadHandshake;
        // This verifier has no OCSP validation path, so it cannot satisfy an
        // end-entity TLS Feature status_request (Must-Staple) requirement.
        if (leaf.must_staple) return error.BadHandshake;
        const key = parseEd25519Spki(leaf.spki_der) catch return error.BadHandshake;

        var allowed_storage: [mldsa_issuer_schemes.len]u16 = undefined;
        const allowed = issuerSchemeIds(self.issuer_policy, &allowed_storage);
        const validated = tls_client.verifyServerChainWithIssuerPolicy(
            chain,
            self.trust_anchors,
            self.server_name,
            self.now_unix_seconds,
            allowed,
        ) catch return error.BadHandshake;
        if (validated.signature_count == 0 or validated.signature_count > x509_verify.max_path_certs) {
            return error.BadHandshake;
        }

        var issuer_ids: [x509_verify.max_path_certs]u16 = undefined;
        for (validated.signatureSlice(), 0..) |signature, i| {
            issuer_ids[i] = signature.scheme orelse return error.BadHandshake;
        }
        return .{
            .key = key,
            .issuer_ids = issuer_ids,
            .issuer_count = validated.signature_count,
        };
    }
};

fn issuerSchemes(policy: IssuerPolicy) []const SignatureScheme {
    return switch (policy) {
        .ed25519_only => &ed25519_issuer_schemes,
        .mldsa_only => &mldsa_issuer_schemes,
    };
}

fn issuerSchemeIds(policy: IssuerPolicy, out: *[mldsa_issuer_schemes.len]u16) []const u16 {
    const schemes = issuerSchemes(policy);
    for (schemes, 0..) |scheme, i| out[i] = scheme.toInt();
    return out[0..schemes.len];
}

/// Parse the RFC 8446 Certificate message body with no requested
/// CertificateEntry extensions. All entries are consumed and length checked,
/// including entries that do not end up on the selected certification path.
fn parseCertificateBody(body: []const u8, out: *[x509_verify.max_presented_certs][]const u8) error{BadHandshake}![]const []const u8 {
    if (body.len < 4 or body[0] != 0) return error.BadHandshake;
    const list_len = readU24(body[1..4]);
    if (list_len != body.len - 4) return error.BadHandshake;

    var pos: usize = 4;
    var count: usize = 0;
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
        if (extensions_len != 0) return error.BadHandshake;
        pos += extensions_len;

        if (count == out.len) return error.BadHandshake;
        out[count] = cert_der;
        count += 1;
    }
    if (pos != body.len or count == 0) return error.BadHandshake;
    return out[0..count];
}

fn parseEd25519Spki(spki_der: []const u8) error{BadHandshake}!Ed25519.PublicKey {
    const ed25519_oid = [_]u8{ 0x2b, 0x65, 0x70 };
    var top = x509.DerReader.init(spki_der);
    const spki_seq = top.readExpected(x509.Tag.sequence) catch return error.BadHandshake;
    top.expectEmpty() catch return error.BadHandshake;
    var spki = top.child(spki_seq) catch return error.BadHandshake;
    const algorithm = spki.readExpected(x509.Tag.sequence) catch return error.BadHandshake;
    const bits = spki.readExpected(x509.Tag.bit_string) catch return error.BadHandshake;
    spki.expectEmpty() catch return error.BadHandshake;

    var alg = spki.child(algorithm) catch return error.BadHandshake;
    const oid = alg.readExpected(x509.Tag.oid) catch return error.BadHandshake;
    if (!std.mem.eql(u8, oid.value, &ed25519_oid)) return error.BadHandshake;
    // RFC 8410 requires absent parameters for id-Ed25519.
    alg.expectEmpty() catch return error.BadHandshake;

    if (bits.value.len != Ed25519.PublicKey.encoded_length + 1 or bits.value[0] != 0) {
        return error.BadHandshake;
    }
    return Ed25519.PublicKey.fromBytes(bits.value[1..][0..Ed25519.PublicKey.encoded_length].*) catch error.BadHandshake;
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

test "QUIC server trust verifies a strict Certificate body and returns only copied identity metadata" {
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
    const actual_key = verified.key.toBytes();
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
        &leaf_buf,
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
}
