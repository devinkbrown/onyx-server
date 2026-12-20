// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signature and issuer selection for the isolated mixed Armor listener.

const std = @import("std");
const onyx_server = @import("onyx_server");
const credential = @import("armor_mldsa_credential.zig");

const tls_signature_scheme = onyx_server.proto.tls_signature_scheme;
const SignatureScheme = tls_signature_scheme.SignatureScheme;

pub const Policy = enum { prefer_pq, prefer_ed, require_pq, require_ed };
pub const Choice = enum { pq, ed };

/// Independent CRL histories require different issuing keys. Compare the
/// decoded verification keys, since two SPKI wrappers can describe one key.
pub fn requireDistinctIssuerKeys(first: []const u8, second: []const u8) !void {
    const a = credential.parseIssuerKey(first) catch |err| switch (err) {
        error.UnsupportedIssuerKey => return error.UnsupportedIssuerSignatureScheme,
        else => return err,
    };
    const b = credential.parseIssuerKey(second) catch |err| switch (err) {
        error.UnsupportedIssuerKey => return error.UnsupportedIssuerSignatureScheme,
        else => return err,
    };
    if (a.scheme == b.scheme and std.mem.eql(u8, a.bytes, b.bytes))
        return error.MixedIssuerConflict;
}

pub fn parsePolicy(text: []const u8) ?Policy {
    if (std.mem.eql(u8, text, "prefer-pq")) return .prefer_pq;
    if (std.mem.eql(u8, text, "prefer-ed")) return .prefer_ed;
    if (std.mem.eql(u8, text, "require-pq")) return .require_pq;
    if (std.mem.eql(u8, text, "require-ed")) return .require_ed;
    return null;
}

/// Pick the first policy-ordered proof whose own registry issuer scheme is
/// independently present in the effective signature_algorithms_cert body.
/// The TLS engine has already validated both extension encodings.
pub fn select(
    policy: Policy,
    pq_proof: SignatureScheme,
    pq_issuer: SignatureScheme,
    ed_issuer: SignatureScheme,
    proofs: []const u8,
    certs: []const u8,
) error{ NoCommonSignatureAlgorithms, NoCompatibleCertificate }!Choice {
    const pq_offered = tls_signature_scheme.offers(proofs, pq_proof);
    const ed_offered = tls_signature_scheme.offers(proofs, .ed25519);

    const candidates: []const Choice = switch (policy) {
        .prefer_pq => &.{ .pq, .ed },
        .prefer_ed => &.{ .ed, .pq },
        .require_pq => &.{.pq},
        .require_ed => &.{.ed},
    };

    var any_proof = false;
    for (candidates) |candidate| {
        const proof_offered = switch (candidate) {
            .pq => pq_offered,
            .ed => ed_offered,
        };
        if (!proof_offered) continue;
        any_proof = true;

        const issuer = switch (candidate) {
            .pq => pq_issuer,
            .ed => ed_issuer,
        };
        if (tls_signature_scheme.offers(certs, issuer)) return candidate;
    }
    if (!any_proof) return error.NoCommonSignatureAlgorithms;
    return error.NoCompatibleCertificate;
}

test "mixed selection treats proof and certificate scheme lists independently" {
    var proof_storage: [8]u8 = undefined;
    const proofs = try tls_signature_scheme.build(&proof_storage, &.{ .mldsa65, .ed25519 });
    var cert_storage: [4]u8 = undefined;
    const certs = try tls_signature_scheme.build(&cert_storage, &.{.ed25519});

    // Both proof schemes are shared. The preferred PQ certificate issuer is
    // absent from signature_algorithms_cert, so the compatible Ed identity wins.
    try std.testing.expectEqual(
        Choice.ed,
        try select(.prefer_pq, .mldsa65, .ecdsa_secp256r1_sha256, .ed25519, proofs, certs),
    );
    try std.testing.expectError(
        error.NoCompatibleCertificate,
        select(.require_pq, .mldsa65, .ecdsa_secp256r1_sha256, .ed25519, proofs, certs),
    );
}

test "independent CRL histories compare issuer keys across SPKI encodings" {
    const key: [32]u8 = @splat(0x42);
    const canonical = [_]u8{ 0x30, 42, 0x30, 5, 6, 3, 43, 101, 112, 3, 33, 0 } ++ key;
    // The general SPKI decoder also recognizes this wrapper. It cannot
    // establish a second issuer even though the DER differs.
    const with_params = [_]u8{ 0x30, 44, 0x30, 7, 6, 3, 43, 101, 112, 5, 0, 3, 33, 0 } ++ key;
    try std.testing.expectError(error.MixedIssuerConflict, requireDistinctIssuerKeys(&canonical, &canonical));
    try std.testing.expectError(error.MixedIssuerConflict, requireDistinctIssuerKeys(&canonical, &with_params));
    var other = canonical;
    other[other.len - 1] +%= 1;
    try requireDistinctIssuerKeys(&canonical, &other);
}

test "independent CRL histories compare decoded ML-DSA issuer keys" {
    const canonical = @embedFile("fixtures/armor_mldsa_cv/mldsa44.spki.der");
    try std.testing.expectError(error.MixedIssuerConflict, requireDistinctIssuerKeys(canonical, canonical));

    var other = canonical.*;
    other[other.len - 1] +%= 1;
    try requireDistinctIssuerKeys(canonical, &other);
}
