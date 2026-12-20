// SPDX-License-Identifier: AGPL-3.0-or-later

//! Socketless TLS 1.3 ticket and certificate renewal lifecycle.
//!
//! Run with Zig 0.17:
//!   zig test -ODebug --dep onyx_server -Mroot=tools/armor_ticket_rotation.zig \
//!     -Monyx_server=src/root.zig

const std = @import("std");
const onyx_server = @import("onyx_server");

const tls_client = onyx_server.crypto.tls_client;
const tls_server = onyx_server.crypto.tls_server;
const tls_record = onyx_server.crypto.tls_record;
const tls_cert_message = onyx_server.proto.tls_cert_message;
const tls_extension = onyx_server.proto.tls_extension;
const tls_resumption = onyx_server.crypto.tls_resumption;
const Group = onyx_server.proto.supported_groups.NamedGroup;
const TicketKey = onyx_server.crypto.tls_resumption.TicketKey;
const Ed25519 = std.crypto.sign.Ed25519;

const FIXED_VERIFY_TIME: i64 = 1_704_067_200;
const SERVICE_NAME = "irc.test";
const ALPN = [_][]const u8{"irc"};
const HYBRID_ONLY = [_]Group{.x25519mlkem768};
const CLIENT_TO_SERVER = "rotation-client-to-server";
const SERVER_TO_CLIENT = "rotation-server-to-client";

fn wipeFree(allocator: std.mem.Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    allocator.free(bytes);
}

fn expectDistinctTicketIdentities(a: []const u8, b: []const u8, c: []const u8) !void {
    const ticket_a = (try tls_resumption.decodeStoredSession(a)).ticket;
    const ticket_b = (try tls_resumption.decodeStoredSession(b)).ticket;
    const ticket_c = (try tls_resumption.decodeStoredSession(c)).ticket;
    try std.testing.expect(!std.mem.eql(u8, ticket_a, ticket_b));
    try std.testing.expect(!std.mem.eql(u8, ticket_a, ticket_c));
    try std.testing.expect(!std.mem.eql(u8, ticket_b, ticket_c));
}

fn createIdentity(storage: []u8, seed_byte: u8) !struct { der: []const u8, key_pair: Ed25519.KeyPair } {
    var seed: [Ed25519.KeyPair.seed_length]u8 = @splat(seed_byte);
    defer std.crypto.secureZero(u8, &seed);
    const key_pair = try Ed25519.KeyPair.generateDeterministic(seed);
    const der = try onyx_server.proto.x509_selfsign.buildSelfSigned(storage, .{
        .common_name = SERVICE_NAME,
        .not_before = FIXED_VERIFY_TIME,
        .not_after = 4_102_444_800,
        .serial = &.{ seed_byte, 0x01 },
        .key_pair = key_pair,
        .dns_names = &.{SERVICE_NAME},
        .is_ca = true,
    });
    return .{ .der = der, .key_pair = key_pair };
}

fn readU24(bytes: []const u8) usize {
    return (@as(usize, bytes[0]) << 16) | (@as(usize, bytes[1]) << 8) | bytes[2];
}

fn certificateBody(client: *const tls_client.Client) ![]const u8 {
    const transcript = client.transcript.items;
    var offset: usize = 0;
    while (offset < transcript.len) {
        if (transcript.len - offset < 4) return error.TruncatedHandshakeTranscript;
        const message_type = transcript[offset];
        const body_len = readU24(transcript[offset + 1 ..][0..3]);
        offset += 4;
        if (body_len > transcript.len - offset) return error.TruncatedHandshakeTranscript;
        if (message_type == tls_cert_message.certificate_msg_type)
            return transcript[offset .. offset + body_len];
        offset += body_len;
    }
    return error.CertificateMessageMissingFromTranscript;
}

fn verifyExactLeaf(client: *const tls_client.Client, expected_der: []const u8) !void {
    var iterator = try tls_cert_message.parseCertificate(try certificateBody(client));
    const leaf = (try iterator.next()) orelse return error.CertificateTranscriptMissingLeaf;
    try std.testing.expectEqualSlices(u8, expected_der, leaf);
    try std.testing.expect((try iterator.next()) == null);
}

fn clientHelloOffersPsk(record: []const u8) bool {
    if (record.len < 9 or record[0] != 0x16) return false;
    const record_len = std.mem.readInt(u16, record[3..5], .big);
    const record_end = tls_record.record_header_len + @as(usize, record_len);
    if (record_end > record.len) return false;
    const handshake = record[tls_record.record_header_len..record_end];
    if (handshake.len < 4 or handshake[0] != 1) return false;
    const body_len = readU24(handshake[1..4]);
    if (body_len > handshake.len - 4) return false;
    const body = handshake[4 .. 4 + body_len];

    var offset: usize = 2 + 32;
    if (body.len -| offset < 1) return false;
    const session_id_len: usize = body[offset];
    offset += 1;
    if (session_id_len > body.len - offset) return false;
    offset += session_id_len;
    if (body.len -| offset < 2) return false;
    const cipher_suites_len = std.mem.readInt(u16, body[offset..][0..2], .big);
    offset += 2;
    if (cipher_suites_len > body.len - offset) return false;
    offset += @as(usize, cipher_suites_len);
    if (body.len -| offset < 1) return false;
    const compression_len: usize = body[offset];
    offset += 1;
    if (compression_len > body.len - offset) return false;
    offset += compression_len;
    if (body.len -| offset < 2) return false;
    const extensions_len = std.mem.readInt(u16, body[offset..][0..2], .big);
    const extension_end = offset + 2 + @as(usize, extensions_len);
    if (extension_end > body.len) return false;

    var iterator = tls_extension.Iterator.fromBlock(body[offset..extension_end]) catch return false;
    while (iterator.next() catch return false) |extension| {
        if (extension.typed() == .pre_shared_key) return true;
    }
    return false;
}

fn runLeg(
    allocator: std.mem.Allocator,
    identity: anytype,
    trust_anchors: []const []const u8,
    ticket_key: TicketKey,
    previous_ticket_key: ?TicketKey,
    offered_ticket: ?[]const u8,
    expect_resumed: bool,
) ![]u8 {
    var server = try tls_server.Server.init(allocator, .{
        .cert_chain = &.{identity.der},
        .signing_key = identity.key_pair,
        .groups = &HYBRID_ONLY,
        .alpn_protocols = &ALPN,
        .enable_session_tickets = true,
        .ticket_key = ticket_key,
        .previous_ticket_key = previous_ticket_key,
        .max_early_data_size = 0,
        .now_unix_seconds = FIXED_VERIFY_TIME,
    });
    defer server.deinit();

    var client = try tls_client.Client.init(allocator, .{
        .server_name = SERVICE_NAME,
        .trust_anchors = trust_anchors,
        .groups = &HYBRID_ONLY,
        .initial_share_count = HYBRID_ONLY.len,
        .alpn_protocols = &ALPN,
        .now_unix_seconds = FIXED_VERIFY_TIME,
    });
    defer client.deinit();
    if (offered_ticket) |ticket| try client.setSessionTicket(ticket, 0);

    const hello = try client.start();
    defer wipeFree(allocator, hello);
    try std.testing.expectEqual(offered_ticket != null, clientHelloOffersPsk(hello));
    const server_flight = switch (try server.feed(hello)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => return error.MissingServerFlight,
    };
    defer wipeFree(allocator, server_flight);
    if (server.hrr_sent) return error.UnexpectedHelloRetryRequest;

    const client_finished = switch (try client.feed(server_flight)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => return error.MissingClientFinished,
    };
    defer wipeFree(allocator, client_finished);
    switch (try server.feed(client_finished)) {
        .need_more => {},
        .bytes_to_send => |bytes| {
            wipeFree(allocator, bytes);
            return error.UnexpectedPostFinishedFlight;
        },
    }

    if (!client.handshakeDone() or !server.handshakeDone()) return error.IncompleteHandshake;
    try std.testing.expectEqual(expect_resumed, server.acceptedSessionTicket());
    const session = client.sessionInfo() orelse return error.MissingSessionInfo;
    try std.testing.expectEqual(Group.x25519mlkem768, session.group);
    try std.testing.expectEqual(Group.x25519mlkem768.toInt(), server.selected_group.toInt());
    try std.testing.expect(!session.hello_retry_request and !server.hrr_sent);
    try std.testing.expectEqualStrings("irc", session.alpn orelse return error.MissingClientAlpn);
    try std.testing.expectEqualStrings("irc", server.selectedAlpn() orelse return error.MissingServerAlpn);
    try std.testing.expect(session.early_data_accepted == null);
    try std.testing.expect(!server.earlyDataAccepted());
    if (try server.takeEarlyData()) |early| {
        wipeFree(allocator, early);
        return error.UnexpectedEarlyData;
    }

    if (expect_resumed) {
        try std.testing.expect(session.resumed);
        try std.testing.expect(session.proof_source == .resumed_psk);
        try std.testing.expect(session.certificate == null and session.peer_signature == null);
        try std.testing.expect(client.leaf_key == null);
    } else {
        try std.testing.expect(!session.resumed);
        try std.testing.expect(session.proof_source == .x509);
        try std.testing.expect(session.peer_signature == .ed25519);
        const certificate = session.certificate orelse return error.MissingVerifiedCertificate;
        try std.testing.expect(certificate.backend == .native);
        try std.testing.expectEqual(@as(usize, 1), certificate.presented_count);
        try verifyExactLeaf(&client, identity.der);
    }

    const ticket_record = (try server.takePendingSend()) orelse return error.MissingNewSessionTicket;
    defer wipeFree(allocator, ticket_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ticket_record));
    const issued_ticket = client.takeSessionTicket() orelse return error.MissingStoredSessionTicket;
    errdefer wipeFree(allocator, issued_ticket);

    const down = try server.encrypt(SERVER_TO_CLIENT);
    defer wipeFree(allocator, down);
    const down_plain = try client.decrypt(down);
    defer wipeFree(allocator, down_plain);
    try std.testing.expectEqualStrings(SERVER_TO_CLIENT, down_plain);

    const up = try client.encrypt(CLIENT_TO_SERVER);
    defer wipeFree(allocator, up);
    const up_plain = try server.decrypt(up);
    defer wipeFree(allocator, up_plain);
    try std.testing.expectEqualStrings(CLIENT_TO_SERVER, up_plain);

    return issued_ticket;
}

test "TLS 1.3 same-service ticket and certificate renewal lifecycle" {
    const allocator = std.testing.allocator;
    var cert_a_storage: [1024]u8 = undefined;
    var cert_b_storage: [1024]u8 = undefined;
    var identity_a = try createIdentity(&cert_a_storage, 0xA1);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&identity_a.key_pair.secret_key));
    var identity_b = try createIdentity(&cert_b_storage, 0xB2);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&identity_b.key_pair.secret_key));

    var k1: TicketKey = @splat(0x11);
    var k2: TicketKey = @splat(0x22);
    var k3: TicketKey = @splat(0x33);
    defer std.crypto.secureZero(u8, &k1);
    defer std.crypto.secureZero(u8, &k2);
    defer std.crypto.secureZero(u8, &k3);
    const trust_anchors = [_][]const u8{ identity_a.der, identity_b.der };

    // The first two fresh connections must mint separate client sessions.
    const t1 = try runLeg(allocator, identity_a, &trust_anchors, k1, null, null, false);
    defer wipeFree(allocator, t1);
    const t2 = try runLeg(allocator, identity_a, &trust_anchors, k1, null, null, false);
    defer wipeFree(allocator, t2);
    try std.testing.expect(!std.mem.eql(u8, t1, t2));

    // Keep a third K1 session for an isolated certificate-only renewal control.
    const certificate_control = try runLeg(allocator, identity_a, &trust_anchors, k1, null, null, false);
    defer wipeFree(allocator, certificate_control);
    try std.testing.expect(!std.mem.eql(u8, certificate_control, t1));
    try std.testing.expect(!std.mem.eql(u8, certificate_control, t2));
    try expectDistinctTicketIdentities(t1, t2, certificate_control);
    const certificate_control_renewed = try runLeg(allocator, identity_b, &trust_anchors, k1, null, certificate_control, true);
    defer wipeFree(allocator, certificate_control_renewed);

    // K2 accepts T1 only through the previous-key slot and issues T3 under K2.
    const t3 = try runLeg(allocator, identity_a, &trust_anchors, k2, k1, t1, true);
    defer wipeFree(allocator, t3);

    // B/K3 accepts K2's T3, while the still-unspent K1 ticket T2 falls back to
    // a full B handshake and therefore proves B's exact leaf and fresh proof.
    const post_rotation_ticket = try runLeg(allocator, identity_b, &trust_anchors, k3, k2, t3, true);
    defer wipeFree(allocator, post_rotation_ticket);
    const fresh_b_ticket = try runLeg(allocator, identity_b, &trust_anchors, k3, k2, null, false);
    defer wipeFree(allocator, fresh_b_ticket);
    const fallback_ticket = try runLeg(allocator, identity_b, &trust_anchors, k3, k2, t2, false);
    defer wipeFree(allocator, fallback_ticket);
}
