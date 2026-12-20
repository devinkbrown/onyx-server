// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Isolated fixture signer for Armor's post-quantum roadmap proof.
//!
//! This executable accepts only seed-only RFC 9881 PrivateKeyInfo from stdin,
//! checks that the seed matches a narrowly scoped synthetic certificate chain,
//! signs the embedded TLS 1.3 CertificateVerify fixture and verifies the result
//! through Armor's native adapter before writing the raw signature to stdout.

const std = @import("std");
const onyx_server = @import("onyx_server");

const x509 = onyx_server.crypto.x509;
const x509_verify = onyx_server.crypto.x509_verify;
const tls_mldsa = onyx_server.crypto.tls_mldsa;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;

const transcript = @embedFile("fixtures/armor_mldsa_cv/transcript.bin");
const private_key_info_len = 54;
const private_key_info_prefix_len = 22;
const max_certificate_bytes = x509.MaxDerLen;
const max_cv_input_len = 64 + "TLS 1.3, server CertificateVerify".len + 1 + 48;

const Role = enum {
    server,
    client,

    fn dnsName(self: Role) []const u8 {
        return switch (self) {
            .server => "server.armor.test",
            .client => "client.armor.test",
        };
    }

    fn context(self: Role) []const u8 {
        return switch (self) {
            .server => "TLS 1.3, server CertificateVerify",
            .client => "TLS 1.3, client CertificateVerify",
        };
    }

    fn ekuOid(self: Role) []const u8 {
        return switch (self) {
            .server => &eku_server_auth_oid,
            .client => &eku_client_auth_oid,
        };
    }
};

const Hash = enum { sha256, sha384 };

const eku_extension_oid = [_]u8{ 0x55, 0x1D, 0x25 };
const san_extension_oid = [_]u8{ 0x55, 0x1D, 0x11 };
const eku_server_auth_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
const eku_client_auth_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        std.debug.print("armor_mldsa_sign: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, gpa);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;

    var positional: [5][]const u8 = undefined;
    for (&positional) |*arg| arg.* = args.next() orelse return error.InvalidArguments;
    if (args.next() != null) return error.InvalidArguments;

    const role = parseRole(positional[0]) orelse return error.InvalidRole;
    const scheme = parseScheme(positional[1]) orelse return error.UnsupportedScheme;
    const hash = parseHash(positional[2]) orelse return error.UnsupportedHash;
    const expected_dns = role.dnsName();

    const root_der = try readBoundedDer(gpa, io, positional[3]);
    defer gpa.free(root_der);
    const leaf_der = try readBoundedDer(gpa, io, positional[4]);
    defer gpa.free(leaf_der);

    const leaf = try x509.parse(leaf_der);
    const root = try x509.parse(root_der);
    try validateRoot(root);
    try validateLeaf(leaf, role);

    const root_key = try x509.extractPublicKey(root.spki_der);
    switch (root_key) {
        .ed25519, .ecdsa_p256 => {},
        .rsa => return error.UnsupportedRootKey,
    }

    const now = std.Io.Clock.real.now(io).toSeconds();
    try x509_verify.verifySimpleChainAt(&.{ leaf_der, root_der }, now);
    try x509_verify.enforceExternalAnchorFor(&.{leaf_der}, root_der, expected_dns);

    const leaf_key = try tls_mldsa.parseSpki(leaf.spki_der);
    if (leaf_key.scheme != scheme) return error.LeafKeySchemeMismatch;

    var private_key_info: [private_key_info_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &private_key_info);
    const private_key_info_len_read = try readSeedInput(io, &private_key_info);
    if (private_key_info_len_read != private_key_info_len) return error.InvalidPrivateKeyInfo;
    const expected_prefix = privateKeyInfoPrefix(scheme);
    if (!std.mem.eql(u8, private_key_info[0..private_key_info_prefix_len], &expected_prefix))
        return error.InvalidPrivateKeyInfo;

    var seed: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    @memcpy(&seed, private_key_info[private_key_info_prefix_len..private_key_info_len]);

    var digest: [48]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &digest);
    const transcript_hash = switch (hash) {
        .sha256 => blk: {
            std.crypto.hash.sha2.Sha256.hash(transcript, digest[0..32], .{});
            break :blk digest[0..32];
        },
        .sha384 => blk: {
            std.crypto.hash.sha2.Sha384.hash(transcript, &digest, .{});
            break :blk digest[0..48];
        },
    };

    var cv_input_buf: [max_cv_input_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &cv_input_buf);
    const cv_input = try certificateVerifyInput(&cv_input_buf, role, transcript_hash);

    switch (scheme) {
        .mldsa44 => try signAndWrite(std.crypto.sign.mldsa.MLDSA44, .mldsa44, &seed, leaf_key, cv_input, io),
        .mldsa65 => try signAndWrite(std.crypto.sign.mldsa.MLDSA65, .mldsa65, &seed, leaf_key, cv_input, io),
        .mldsa87 => try signAndWrite(std.crypto.sign.mldsa.MLDSA87, .mldsa87, &seed, leaf_key, cv_input, io),
        else => return error.UnsupportedScheme,
    }
}

fn parseRole(text: []const u8) ?Role {
    if (std.mem.eql(u8, text, "server")) return .server;
    if (std.mem.eql(u8, text, "client")) return .client;
    return null;
}

fn parseScheme(text: []const u8) ?SignatureScheme {
    if (std.mem.eql(u8, text, "mldsa44")) return .mldsa44;
    if (std.mem.eql(u8, text, "mldsa65")) return .mldsa65;
    if (std.mem.eql(u8, text, "mldsa87")) return .mldsa87;
    return null;
}

fn parseHash(text: []const u8) ?Hash {
    if (std.mem.eql(u8, text, "sha256")) return .sha256;
    if (std.mem.eql(u8, text, "sha384")) return .sha384;
    return null;
}

fn readBoundedDer(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_certificate_bytes + 1)) catch |err| switch (err) {
        error.StreamTooLong => return error.CertificateTooLarge,
        else => return err,
    };
    if (bytes.len > max_certificate_bytes) {
        gpa.free(bytes);
        return error.CertificateTooLarge;
    }
    return bytes;
}

fn readSeedInput(io: std.Io, destination: *[private_key_info_len + 1]u8) !usize {
    var reader_buffer: [private_key_info_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &reader_buffer);
    var reader = std.Io.File.stdin().readerStreaming(io, &reader_buffer);
    // This asks for up to one byte beyond the accepted input. A 54-byte input
    // succeeds only after EOF; any 55th byte makes the private-key input invalid.
    return reader.interface.readSliceShort(destination);
}

fn privateKeyInfoPrefix(scheme: SignatureScheme) [private_key_info_prefix_len]u8 {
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

fn validateRoot(root: x509.Certificate) !void {
    if (!root.basic_constraints_ca) return error.InvalidTrustAnchor;
    if (!root.key_usage_present or !root.key_usage_cert_sign) return error.InvalidTrustAnchor;
    if (root.eku_present) return error.InvalidTrustAnchor;
}

fn validateLeaf(leaf: x509.Certificate, role: Role) !void {
    if (leaf.basic_constraints_ca) return error.InvalidLeafCertificate;
    if (!leaf.key_usage_present or !leaf.key_usage_digital_signature or leaf.key_usage_cert_sign)
        return error.InvalidLeafCertificate;
    if (leaf.san_dns_count != 1 or leaf.san_ip_count != 0) return error.InvalidLeafCertificate;
    if (!std.mem.eql(u8, leaf.san_dns[0], role.dnsName())) return error.InvalidLeafCertificate;
    try requireExactLeafSan(leaf.tbs_der, role.dnsName());
    try requireExactLeafEku(leaf.tbs_der, role.ekuOid());
}

fn requireExactLeafEku(tbs_der: []const u8, expected_oid: []const u8) !void {
    const encoded = (try findLeafExtensionValue(tbs_der, &eku_extension_oid)) orelse
        return error.InvalidExtendedKeyUsage;
    try requireSingleEkuPurpose(encoded, expected_oid);
}

fn requireExactLeafSan(tbs_der: []const u8, expected_dns: []const u8) !void {
    const encoded = (try findLeafExtensionValue(tbs_der, &san_extension_oid)) orelse
        return error.InvalidLeafCertificate;
    var top = x509.DerReader.init(encoded);
    const sequence = try top.readExpected(x509.Tag.sequence);
    try top.expectEmpty();
    var names = try top.child(sequence);
    const name = try names.readTlv();
    if (name.tag != x509.Tag.san_dns_name or !std.mem.eql(u8, name.value, expected_dns))
        return error.InvalidLeafCertificate;
    try names.expectEmpty();
}

fn findLeafExtensionValue(tbs_der: []const u8, wanted_oid: []const u8) !?[]const u8 {
    var top = x509.DerReader.init(tbs_der);
    const tbs_sequence = try top.readExpected(x509.Tag.sequence);
    try top.expectEmpty();
    var tbs = try top.child(tbs_sequence);

    var found_extensions = false;
    var found_value: ?[]const u8 = null;
    while (tbs.hasRemaining()) {
        const field = try tbs.readTlv();
        if (field.tag != x509.Tag.context_3_constructed) continue;
        if (found_extensions) return error.InvalidLeafCertificate;
        found_extensions = true;

        var explicit_extensions = try tbs.child(field);
        const extensions_sequence = try explicit_extensions.readExpected(x509.Tag.sequence);
        try explicit_extensions.expectEmpty();
        var extensions = try explicit_extensions.child(extensions_sequence);
        while (extensions.hasRemaining()) {
            const extension_tlv = try extensions.readExpected(x509.Tag.sequence);
            var extension = try extensions.child(extension_tlv);
            const oid = try extension.readExpected(x509.Tag.oid);
            if (extension.hasRemaining() and try extension.peekTag() == x509.Tag.boolean) {
                const critical = try extension.readExpected(x509.Tag.boolean);
                if (critical.value.len != 1 or (critical.value[0] != 0 and critical.value[0] != 0xFF))
                    return error.InvalidLeafCertificate;
            }
            const value = try extension.readExpected(x509.Tag.octet_string);
            try extension.expectEmpty();
            if (!std.mem.eql(u8, oid.value, wanted_oid)) continue;
            if (found_value != null) return error.InvalidLeafCertificate;
            found_value = value.value;
        }
    }
    return found_value;
}

fn requireSingleEkuPurpose(encoded: []const u8, expected_oid: []const u8) !void {
    var top = x509.DerReader.init(encoded);
    const sequence = try top.readExpected(x509.Tag.sequence);
    try top.expectEmpty();
    var purposes = try top.child(sequence);
    const purpose = try purposes.readExpected(x509.Tag.oid);
    if (!std.mem.eql(u8, purpose.value, expected_oid)) return error.InvalidExtendedKeyUsage;
    try purposes.expectEmpty();
}

fn certificateVerifyInput(out: []u8, role: Role, transcript_hash: []const u8) error{OutputTooSmall}![]const u8 {
    const context = role.context();
    const needed = 64 + context.len + 1 + transcript_hash.len;
    if (out.len < needed) return error.OutputTooSmall;
    @memset(out[0..64], 0x20);
    @memcpy(out[64..][0..context.len], context);
    out[64 + context.len] = 0;
    const hash_start = 64 + context.len + 1;
    @memcpy(out[hash_start..][0..transcript_hash.len], transcript_hash);
    return out[0..needed];
}

fn signAndWrite(
    comptime MLDSA: type,
    scheme: SignatureScheme,
    seed: *const [32]u8,
    leaf_key: tls_mldsa.KeyView,
    message: []const u8,
    io: std.Io,
) !void {
    var keys = MLDSA.newKeyFromSeed(seed);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));

    var derived_public = keys.pk.toBytes();
    defer std.crypto.secureZero(u8, &derived_public);
    if (!std.mem.eql(u8, &derived_public, leaf_key.bytes)) return error.PublicKeyMismatch;

    var noise: [MLDSA.noise_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &noise);
    try onyx_server.crypto.random.fillOsEntropy(&noise);

    var signer = try keys.sk.signerWithContext(noise, "");
    defer std.crypto.secureZero(u8, std.mem.asBytes(&signer));
    signer.update(message);
    var signature = signer.finalize();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&signature));
    var signature_bytes = signature.toBytes();
    defer std.crypto.secureZero(u8, &signature_bytes);

    try leaf_key.verify(scheme, message, &signature_bytes);
    try std.Io.File.stdout().writeStreamingAll(io, &signature_bytes);
}

test "ML-DSA PrivateKeyInfo prefixes bind all three RFC 9881 OIDs" {
    const schemes = [_]SignatureScheme{ .mldsa44, .mldsa65, .mldsa87 };
    const tails = [_]u8{ 0x11, 0x12, 0x13 };
    for (schemes, tails) |scheme, tail| {
        const prefix = privateKeyInfoPrefix(scheme);
        try std.testing.expectEqual(tail, prefix[17]);
        try std.testing.expectEqual(@as(usize, private_key_info_prefix_len), prefix.len);
        try std.testing.expectEqualSlices(u8, &.{ 0x04, 0x22, 0x80, 0x20 }, prefix[18..]);
    }
}

test "CertificateVerify construction binds role, digest and RFC 9846 padding" {
    var digest: [32]u8 = @splat(0xA5);
    var buffer: [max_cv_input_len]u8 = undefined;
    const server = try certificateVerifyInput(&buffer, .server, &digest);
    const server_context = Role.server.context();
    const server_hash_start = 64 + server_context.len + 1;
    try std.testing.expectEqual(@as(u8, 0x20), server[0]);
    try std.testing.expectEqualSlices(u8, server_context, server[64..][0..server_context.len]);
    try std.testing.expectEqual(@as(u8, 0), server[64 + server_context.len]);
    try std.testing.expectEqualSlices(u8, &digest, server[server_hash_start..]);

    const client = try certificateVerifyInput(&buffer, .client, &digest);
    const client_context = Role.client.context();
    try std.testing.expectEqualSlices(u8, client_context, client[64..][0..client_context.len]);
    try std.testing.expectEqual(@as(u8, 0), client[64 + client_context.len]);
    try std.testing.expectError(error.OutputTooSmall, certificateVerifyInput(buffer[0 .. client.len - 1], .client, &digest));
}

test "leaf EKU parser accepts one exact purpose and rejects wrong or multiple purposes" {
    const server_eku = [_]u8{ 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
    const client_eku = [_]u8{ 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
    const both_eku = [_]u8{ 0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
    try requireSingleEkuPurpose(&server_eku, &eku_server_auth_oid);
    try requireSingleEkuPurpose(&client_eku, &eku_client_auth_oid);
    try std.testing.expectError(error.InvalidExtendedKeyUsage, requireSingleEkuPurpose(&client_eku, &eku_server_auth_oid));
    try std.testing.expectError(error.TrailingData, requireSingleEkuPurpose(&both_eku, &eku_server_auth_oid));
}
