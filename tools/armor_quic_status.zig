// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! OpenSSL-generated OCSP status vectors for QUIC server trust validation.
//! The companion Python harness creates disposable public DER and response
//! fixtures from four independent issuer key types, then runs these tests.

const std = @import("std");
const builtin = @import("builtin");
const onyx = @import("onyx_server");
const x509 = onyx.crypto.x509;
const ocsp = onyx.crypto.ocsp;
const tls = onyx.crypto.tls_client;
const windows = onyx.crypto.windows_chain_policy;
const ocsp_staple = onyx.daemon.ocsp_staple;

fn runCases(comptime folder: []const u8, comptime expected_id: u16) !void {
    const root = @embedFile(folder ++ "/ca.der");
    const leaf = @embedFile(folder ++ "/leaf.der");
    const issuer = try x509.parse(root);
    const cert = try x509.parse(leaf);
    try std.testing.expect(cert.must_staple);
    const request = try ocsp.buildRequestForCerts(std.testing.allocator, cert, issuer);
    defer std.testing.allocator.free(request);
    try std.testing.expectEqualSlices(u8, @embedFile(folder ++ "/request.der"), request);
    const unix = try std.fmt.parseInt(i64, @embedFile(folder ++ "/time"), 10);
    const ident: ocsp.CertIdInput = .{
        .issuer_name_der = cert.issuer_der,
        .issuer_key_bytes = issuer.subject_public_key,
        .serial_der = cert.serial_der,
    };

    const expected_until = ocsp_staple.stapleValidUntilForChain(
        @embedFile(folder ++ "/good.der"),
        &.{ leaf, root },
        unix + 10,
        60,
    ) orelse return error.TestUnexpectedResult;
    const good_parsed = try ocsp.parse(@embedFile(folder ++ "/good.der"));
    const good_single = ocsp.singleForCertId(good_parsed, ident) orelse return error.TestUnexpectedResult;
    const next_update = good_single.next_update orelse return error.TestUnexpectedResult;
    const next_epoch = try x509.generalizedTimeToEpoch(next_update);
    try std.testing.expectEqual(next_epoch +| 60, expected_until);
    try std.testing.expectEqual(
        @as(?i64, null),
        ocsp_staple.stapleValidUntilForChain(@embedFile(folder ++ "/good.der"), &.{ leaf, root }, expected_until, 60),
    );

    inline for (.{ "good", "by-key", "other-serial", "unknown", "revoked", "no-next" }, 0..) |label, i| {
        const status = @embedFile(folder ++ "/" ++ label ++ ".der");
        const parsed = try ocsp.parse(status);
        try std.testing.expect(ocsp.verifyResponseSignature(parsed, issuer.spki_der));
        try std.testing.expect(ocsp.verifyResponseSignatureWithChain(parsed, issuer.spki_der, unix));
        try std.testing.expect(ocsp.verifyResponseSignatureWithIssuer(parsed, issuer, unix));
        try std.testing.expect(ocsp.isStapleServableForCertId(status, issuer.spki_der, ident, unix, 60) == (i < 2));
        try std.testing.expect(!ocsp.isStapleServableForCertId(status, issuer.spki_der, ident, unix + 7200, 60));
        try std.testing.expect(!ocsp.isStapleServableForCertId(status, issuer.spki_der, ident, unix - 7200, 60));
        try std.testing.expect((ocsp_staple.stapleValidUntilForChain(status, &.{ leaf, root }, unix + 10, 60) != null) == (i < 2));

        var trust: onyx.proto.quic_handshake.ServerTrust = .{
            .trust_anchors = &.{root},
            .server_name = "localhost",
            .now_unix_seconds = unix,
            .issuer_policy = if (expected_id == 0x0807) .ed25519_only else .mldsa_only,
            .proof_schemes = &.{.mldsa65},
            .ocsp_policy = .require,
        };
        const body = @embedFile(folder ++ "/" ++ label ++ ".body");
        // An accepted staple does not authorize an unlisted issuer. Allowing
        // unrelated certificate schemes must not make a bad staple acceptable.
        var custom = trust;
        const Scheme = onyx.proto.tls_signature_scheme.SignatureScheme;
        const allowed = [_]Scheme{ .ecdsa_secp256r1_sha256, .rsa_pss_rsae_sha256, Scheme.fromInt(expected_id) };
        custom.issuer_policy = .{ .custom = &allowed };
        if (i < 2) {
            const verified = try trust.verify(body);
            try std.testing.expect(verified.ocsp_stapled and verified.issuer_count == 1 and verified.issuer_ids[0] == expected_id and verified.proof_key.scheme == .mldsa65);
            const selected = try custom.verify(body);
            try std.testing.expect(selected.ocsp_stapled and selected.proof_key.scheme == .mldsa65);
            try std.testing.expectEqualSlices(u16, &.{expected_id}, selected.issuer_ids[0..selected.issuer_count]);
            custom.issuer_policy = .{ .custom = allowed[0..2] };
            try std.testing.expectError(error.BadHandshake, custom.verify(body));
            trust.ocsp_policy = .request;
            try std.testing.expect((try trust.verify(body)).ocsp_stapled);
            trust.now_unix_seconds = unix + 7200;
            try std.testing.expectError(error.BadHandshake, trust.verify(body));
            trust.now_unix_seconds = unix;
            trust.ocsp_policy = .disabled;
            try std.testing.expectError(error.BadHandshake, trust.verify(body));
        } else {
            try std.testing.expectError(error.BadHandshake, custom.verify(body));
            try std.testing.expectError(error.BadHandshake, trust.verify(body));
            trust.ocsp_policy = .request;
            try std.testing.expectError(error.BadHandshake, trust.verify(body));
        }
    }

    const accepted = try tls.verifyServerChainWithIssuerPolicy(&.{leaf}, &.{root}, "localhost", unix, &.{expected_id});
    try std.testing.expect(accepted.signature_count == 1 and accepted.signatureSlice()[0].scheme == expected_id);
    try std.testing.expect(std.mem.eql(u8, accepted.path.leafIssuer(), root));
    try std.testing.expectError(error.CertificateNameMismatch, tls.verifyServerChainWithIssuerPolicy(&.{leaf}, &.{root}, "wrong.example", unix, &.{expected_id}));

    if (builtin.os.tag == .windows) {
        var output: [4][]const u8 = undefined;
        const chain = windows.policyCerts(&accepted.path, &output);
        try std.testing.expect(chain.len == 2 and std.mem.eql(u8, chain[0], leaf) and std.mem.eql(u8, chain[1], root));
        try std.testing.expectError(error.BadCertificate, windows.verify(&accepted.path, "localhost"));
    }
}

test "OpenSSL Ed25519 OCSP issuer" {
    try runCases("ED25519", 0x0807);
}

test "OpenSSL ML-DSA-44 OCSP issuer" {
    try runCases("ML-DSA-44", 0x0904);
}

test "OpenSSL ML-DSA-65 OCSP issuer" {
    try runCases("ML-DSA-65", 0x0905);
}

test "OpenSSL ML-DSA-87 OCSP issuer" {
    try runCases("ML-DSA-87", 0x0906);
}
