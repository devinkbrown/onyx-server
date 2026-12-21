// SPDX-License-Identifier: AGPL-3.0-or-later

//! Run with tools/armor_quic_pq_interop.py. The fixture module contains
//! disposable public DER certificates and their verification time.
const std = @import("std");
const fixture = @import("fixture");
const exchange = @import("armor_quic_chain.zig").checkExchange;
const ServerTrust = @import("onyx_server").proto.quic_handshake.ServerTrust;

test "QUIC authenticates both ML-DSA issuer signatures with an Ed25519 proof" {
    const key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x38));
    const chain = [_][]const u8{ fixture.leaf, fixture.intermediate };
    const schemes = [_]u16{ 0x0904, 0x0905 };
    const trust: ServerTrust = .{
        .server_name = "quic.test",
        .trust_anchors = &.{fixture.root},
        .now_unix_seconds = fixture.now,
        .issuer_policy = .mldsa_only,
    };
    try exchange(&chain, key, trust, &schemes);
    var wrong = trust;
    wrong.issuer_policy = .ed25519_only;
    try std.testing.expectError(error.HandshakeFailed, exchange(&chain, key, wrong, &schemes));
    try std.testing.expectError(error.HandshakeFailed, exchange(chain[0..1], key, trust, &schemes));

    // Issuer preference order differs from the actual path. Neither proof
    // selection nor the path report may inherit the issuer offer order.
    var custom = trust;
    custom.issuer_policy = .{ .custom = &.{ .mldsa65, .mldsa44 } };
    try exchange(&chain, key, custom, &schemes);
    custom.issuer_policy = .{ .custom = &.{.mldsa65} };
    try std.testing.expectError(error.HandshakeFailed, exchange(&chain, key, custom, &schemes));
    custom.issuer_policy = .{ .custom = &.{.mldsa44} };
    try std.testing.expectError(error.HandshakeFailed, exchange(&chain, key, custom, &schemes));
}
