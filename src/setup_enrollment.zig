// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Setup wizard mesh-enrollment ticket reviewer (W07).
//!
//! Pure, offline, zero-network review: validates wire syntax, realm/network
//! binding, expiry window, and role bits before displaying a secret-free
//! summary. Never prints raw ticket bytes or signatures, and never redeems
//! a ticket over the network.

const std = @import("std");
const onyx_server = @import("onyx_server");
const mesh_enrollment = onyx_server.proto.mesh_enrollment;

pub const ReviewError = error{
    MalformedTicket,
    BadSignature,
    WrongRealm,
    WrongNetwork,
    TicketExpired,
    NotYetValid,
    EmptyRoleGrant,
    OutputTooSmall,
};

pub const TicketReview = struct {
    realm_buf: [mesh_enrollment.max_realm_len]u8 = undefined,
    realm_len: usize = 0,
    allowed_roles: u64 = 0,
    allowed_frame_families: u32 = 0,
    issued_unix_s: u64 = 0,
    expires_unix_s: u64 = 0,
    issuer_fingerprint_hex: [16]u8 = undefined,
    revocation_epoch: u64 = 0,

    pub fn realm(self: *const TicketReview) []const u8 {
        return self.realm_buf[0..self.realm_len];
    }
};

/// Validate a decoded enrollment ticket offline against expected realm/network
/// and wall-clock `now_ms`. Fails closed on any mismatch or expiry.
pub fn reviewTicketBytes(
    bytes: []const u8,
    expected_realm: ?[]const u8,
    expected_network_id: ?mesh_enrollment.NetworkId,
    now_ms: u64,
) ReviewError!TicketReview {
    const signed = mesh_enrollment.decodeTicket(bytes) catch return error.MalformedTicket;
    const t = signed.ticket;
    const Ed25519 = std.crypto.sign.Ed25519;
    if (bytes.len <= mesh_enrollment.signature_len) return error.MalformedTicket;
    const pk = Ed25519.PublicKey.fromBytes(t.issuer_pubkey) catch return error.BadSignature;
    const sig = Ed25519.Signature.fromBytes(signed.signature);
    sig.verify(bytes[0 .. bytes.len - mesh_enrollment.signature_len], pk) catch return error.BadSignature;
    if (expected_realm) |want| {
        if (!std.mem.eql(u8, t.realm, want)) return error.WrongRealm;
    }
    if (expected_network_id) |want_net| {
        if (!std.crypto.timing_safe.eql(mesh_enrollment.NetworkId, t.network_id, want_net)) {
            return error.WrongNetwork;
        }
    }
    if (t.issued_ms > now_ms +| mesh_enrollment.default_skew_ms) return error.NotYetValid;
    if (t.expiry_ms <= now_ms) return error.TicketExpired;
    if (t.allowed_roles == 0) return error.EmptyRoleGrant;

    var out = TicketReview{
        .realm_len = t.realm.len,
        .allowed_roles = t.allowed_roles,
        .allowed_frame_families = t.allowed_frame_families,
        .issued_unix_s = t.issued_ms / 1000,
        .expires_unix_s = t.expiry_ms / 1000,
        .revocation_epoch = t.revocation_epoch,
    };
    @memcpy(out.realm_buf[0..t.realm.len], t.realm);
    var fp: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&t.issuer_pubkey, &fp, .{});
    const hex = std.fmt.bytesToHex(fp[0..8].*, .lower);
    @memcpy(&out.issuer_fingerprint_hex, &hex);
    return out;
}

pub fn formatReviewText(review: *const TicketReview, out: []u8) ReviewError![]const u8 {
    return std.fmt.bufPrint(
        out,
        "Enrollment ticket preview (offline, not redeemed):\n  realm={s}\n  roles=0x{x}\n  families=0x{x}\n  issuer_fp={s}\n  expires_unix={d}\n  revocation_epoch={d}\n",
        .{
            review.realm(),
            review.allowed_roles,
            review.allowed_frame_families,
            &review.issuer_fingerprint_hex,
            review.expires_unix_s,
            review.revocation_epoch,
        },
    ) catch return error.OutputTooSmall;
}

pub fn formatReviewJson(review: *const TicketReview, out: []u8) ReviewError![]const u8 {
    return std.fmt.bufPrint(
        out,
        "{{\"realm\":\"{s}\",\"allowed_roles\":{d},\"allowed_frame_families\":{d},\"issuer_fp\":\"{s}\",\"expires_unix\":{d},\"revocation_epoch\":{d},\"redeemed\":false}}",
        .{
            review.realm(),
            review.allowed_roles,
            review.allowed_frame_families,
            &review.issuer_fingerprint_hex,
            review.expires_unix_s,
            review.revocation_epoch,
        },
    ) catch return error.OutputTooSmall;
}

test "Wave 32: setup_enrollment reviews valid tickets offline and fails closed on expiry/realm/network" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const issuer = try Ed25519.KeyPair.generateDeterministic(@splat(0x32));
    const audience = try Ed25519.KeyPair.generateDeterministic(@splat(0x33));
    const realm = "onyx.test";
    const net_id = mesh_enrollment.networkId(realm, issuer.public_key.toBytes());
    const ticket = mesh_enrollment.EnrollmentTicket{
        .network_id = net_id,
        .realm = realm,
        .ticket_id = @splat(0x77),
        .issuer_pubkey = issuer.public_key.toBytes(),
        .audience_pubkey = audience.public_key.toBytes(),
        .allowed_roles = 0x05,
        .allowed_frame_families = 0x03,
        .issued_ms = 1_000_000,
        .expiry_ms = 2_000_000,
        .revocation_epoch = 4,
    };
    const signed = try mesh_enrollment.signTicket(issuer, ticket);
    var wire: [mesh_enrollment.max_ticket_len]u8 = undefined;
    const n = try mesh_enrollment.encodeTicket(&wire, signed);

    const rev = try reviewTicketBytes(wire[0..n], realm, net_id, 1_500_000);
    try std.testing.expectEqualStrings(realm, rev.realm());
    try std.testing.expectEqual(@as(u64, 0x05), rev.allowed_roles);
    try std.testing.expectEqual(@as(u64, 2000), rev.expires_unix_s);

    var buf: [512]u8 = undefined;
    const txt = try formatReviewText(&rev, &buf);
    try std.testing.expect(std.mem.indexOf(u8, txt, "offline, not redeemed") != null);
    try std.testing.expect(std.mem.indexOf(u8, txt, "realm=onyx.test") != null);

    var jbuf: [512]u8 = undefined;
    const jtxt = try formatReviewJson(&rev, &jbuf);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, jtxt, .{});
    defer parsed.deinit();
    try std.testing.expect(!parsed.value.object.get("redeemed").?.bool);

    // Negative controls: bad signature, expired, not yet valid, wrong realm, wrong network, malformed.
    var tampered = wire;
    tampered[n - 1] ^= 0xff;
    try std.testing.expectError(error.BadSignature, reviewTicketBytes(tampered[0..n], realm, net_id, 1_500_000));
    try std.testing.expectError(error.TicketExpired, reviewTicketBytes(wire[0..n], realm, net_id, 2_000_000));
    try std.testing.expectError(error.NotYetValid, reviewTicketBytes(wire[0..n], realm, net_id, 100_000));
    try std.testing.expectError(error.WrongRealm, reviewTicketBytes(wire[0..n], "other.test", net_id, 1_500_000));
    const wrong_net: mesh_enrollment.NetworkId = @splat(0xee);
    try std.testing.expectError(error.WrongNetwork, reviewTicketBytes(wire[0..n], realm, wrong_net, 1_500_000));
    try std.testing.expectError(error.MalformedTicket, reviewTicketBytes("not-a-ticket", realm, net_id, 1_500_000));
}
