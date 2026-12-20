// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Verify fixed public ML-DSA TLS 1.3 CertificateVerify fixtures produced by
//! OpenSSL. These checks exercise the public proof adapter without a local
//! signer and without retaining private fixture keys.

const std = @import("std");
const onyx_server = @import("onyx_server");
const tls_mldsa = onyx_server.crypto.tls_mldsa;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;

const transcript = @embedFile("fixtures/armor_mldsa_cv/transcript.bin");
const client_context = "TLS 1.3, client CertificateVerify";
const server_context = "TLS 1.3, server CertificateVerify";

const Variant = struct {
    name: []const u8,
    scheme: SignatureScheme,
    spki_path: []const u8,
    public_key_len: usize,
    signature_len: usize,
};

const variants = [_]Variant{
    Variant{ .name = "mldsa44", .scheme = .mldsa44, .spki_path = "fixtures/armor_mldsa_cv/mldsa44.spki.der", .public_key_len = 1312, .signature_len = 2420 },
    Variant{ .name = "mldsa65", .scheme = .mldsa65, .spki_path = "fixtures/armor_mldsa_cv/mldsa65.spki.der", .public_key_len = 1952, .signature_len = 3309 },
    Variant{ .name = "mldsa87", .scheme = .mldsa87, .spki_path = "fixtures/armor_mldsa_cv/mldsa87.spki.der", .public_key_len = 2592, .signature_len = 4627 },
};

const Role = struct {
    name: []const u8,
    context: []const u8,
    other_context: []const u8,
    uses_leaf: bool,
};

const roles = [_]Role{
    .{ .name = "client", .context = client_context, .other_context = server_context, .uses_leaf = false },
    .{ .name = "server", .context = server_context, .other_context = client_context, .uses_leaf = true },
};

test "OpenSSL public ML-DSA TLS CertificateVerify fixtures cover three schemes, both roles and both transcript hashes" {
    var sha256: [32]u8 = undefined;
    var sha384: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(transcript, &sha256, .{});
    std.crypto.hash.sha2.Sha384.hash(transcript, &sha384, .{});
    inline for (variants) |variant| {
        const spki = @embedFile(variant.spki_path);
        inline for (roles) |role| {
            inline for (.{ "sha256", "sha384" }, 0..) |hash_name, hash_index| {
                const hash_bytes: []const u8 = if (hash_index == 0) sha256[0..] else sha384[0..];
                const signature_path = comptime std.fmt.comptimePrint(
                    "fixtures/armor_mldsa_cv/{s}.{s}.{s}.sig",
                    .{ variant.name, role.name, hash_name },
                );
                try verifyFixture(variant, spki, role, hash_bytes, @embedFile(signature_path));
            }
        }
    }
}

fn verifyFixture(
    comptime variant: Variant,
    spki: []const u8,
    comptime role: Role,
    transcript_hash: []const u8,
    signature: []const u8,
) !void {
    try std.testing.expectEqual(variant.signature_len, signature.len);
    var input_buf: [160]u8 = undefined;
    const input = buildCertVerifyInput(&input_buf, role.context, transcript_hash);

    if (role.uses_leaf) {
        var leaf = try tls_mldsa.Leaf.init(std.testing.allocator, spki);
        defer leaf.deinit(std.testing.allocator);
        try std.testing.expectEqual(variant.scheme, leaf.scheme);
        try std.testing.expectEqual(variant.public_key_len, leaf.bytes.len);
        try exerciseVerifier(leaf, variant.scheme, role, transcript_hash, input, signature);
    } else {
        const key = try tls_mldsa.parseSpki(spki);
        try std.testing.expectEqual(variant.scheme, key.scheme);
        try std.testing.expectEqual(variant.public_key_len, key.bytes.len);
        try exerciseVerifier(key, variant.scheme, role, transcript_hash, input, signature);
    }
}

fn exerciseVerifier(
    verifier: anytype,
    scheme: SignatureScheme,
    comptime role: Role,
    transcript_hash: []const u8,
    input: []const u8,
    signature: []const u8,
) !void {
    try verifier.verify(scheme, input, signature);

    var wrong_input_buf: [160]u8 = undefined;
    const wrong_role_input = buildCertVerifyInput(&wrong_input_buf, role.other_context, transcript_hash);
    try std.testing.expectError(error.BadSignature, verifier.verify(scheme, wrong_role_input, signature));

    var wrong_hash: [48]u8 = @splat(0);
    @memcpy(wrong_hash[0..transcript_hash.len], transcript_hash);
    wrong_hash[0] ^= 0x80;
    var wrong_hash_input_buf: [160]u8 = undefined;
    const wrong_hash_input = buildCertVerifyInput(&wrong_hash_input_buf, role.context, wrong_hash[0..transcript_hash.len]);
    try std.testing.expectError(error.BadSignature, verifier.verify(scheme, wrong_hash_input, signature));

    try std.testing.expect(signature.len > 1);
    try std.testing.expectError(error.BadSignature, verifier.verify(scheme, input, signature[0 .. signature.len - 1]));

    const wrong_scheme: SignatureScheme = if (scheme == .mldsa44) .mldsa65 else .mldsa44;
    try std.testing.expectError(error.UnsupportedSignatureScheme, verifier.verify(wrong_scheme, input, signature));
    try std.testing.expectError(error.UnsupportedSignatureScheme, verifier.verify(SignatureScheme.fromInt(0xffff), input, signature));
}

/// Fixture-only construction of the RFC 9846 §4.5.2 signed content.
/// Production builders are private to the TLS handshake adapters.
fn buildCertVerifyInput(out: []u8, context: []const u8, transcript_hash: []const u8) []const u8 {
    std.debug.assert(out.len >= 64 + context.len + 1 + transcript_hash.len);
    @memset(out[0..64], 0x20);
    @memcpy(out[64..][0..context.len], context);
    out[64 + context.len] = 0;
    const digest_start = 64 + context.len + 1;
    @memcpy(out[digest_start..][0..transcript_hash.len], transcript_hash);
    return out[0 .. digest_start + transcript_hash.len];
}
