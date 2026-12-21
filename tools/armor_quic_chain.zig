// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! QUIC recovery and server authentication with large certificate chains.
//!
//! This drives the real socketless QUIC/TLS stack with X25519MLKEM768 only,
//! virtual time, packet loss, reordering, PTO recovery, and QUIC's
//! anti-amplification accounting. The client requires a fresh verified path.
//! An independent pass over the transcript checks the certificates delivered.

const std = @import("std");
const onyx_server = @import("onyx_server");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const quic_conn = onyx_server.proto.quic_conn;
const quic_handshake = onyx_server.proto.quic_handshake;
const quic_transport_params = onyx_server.proto.quic_transport_params;
const tls_cert_message = onyx_server.proto.tls_cert_message;
const kx = onyx_server.crypto.kx;
const x509 = onyx_server.crypto.x509;
const x509_verify = onyx_server.crypto.x509_verify;

const presented_count = 9;
const key_count = presented_count + 1; // presented leaf/intermediates + separate root
const cert_buf_len = 1024;
const not_before: i64 = 1_704_067_200;
const not_after: i64 = 1_924_991_999;
const verify_at: i64 = 1_800_000_000;

const names = [_][]const u8{
    "Armor-QUIC-Root-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
    "Armor-QUIC-CA01-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
    "Armor-QUIC-CA02-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
    "Armor-QUIC-CA03-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
    "Armor-QUIC-CA04-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
    "Armor-QUIC-CA05-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
    "Armor-QUIC-CA06-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
    "Armor-QUIC-CA07-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
    "Armor-QUIC-CA08-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
    "quic.test",
};

const client_cid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
const server_cid = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
const initial_dcid = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
const alpn = [_][]const u8{"h3"};

const BudgetLedger = struct {
    /// Every server UDP payload emitted before address validation, whether
    /// delivered or dropped. This must match bytesSentUnvalidated exactly.
    emitted_before_validation: u64 = 0,
    /// Every client UDP payload delivered while the server was unvalidated.
    delivered_before_validation: u64 = 0,
    dropped_server_bytes: u64 = 0,
    lost_client_initial_fragments: usize = 0,
};

fn require(condition: bool, comptime explanation: []const u8) !void {
    if (!condition) {
        std.debug.print("FAIL armor_quic_chain: {s}\n", .{explanation});
        return error.AssertionFailed;
    }
}

fn freeOut(allocator: Allocator, out: *std.ArrayList(quic_conn.OutDatagram)) void {
    for (out.items) |datagram| allocator.free(datagram.bytes);
    out.deinit(allocator);
}

fn sumBytes(out: []const quic_conn.OutDatagram) u64 {
    var total: u64 = 0;
    for (out) |datagram| total +|= datagram.bytes.len;
    return total;
}

fn ensureAmplificationBound(server: *const quic_conn.Conn, ledger: *const BudgetLedger) !void {
    try require(
        server.bytesSentUnvalidated() == ledger.emitted_before_validation,
        "dropped or delivered server datagrams were omitted from pre-validation sent-byte accounting",
    );
    try require(
        server.bytesReceived() == ledger.delivered_before_validation,
        "pre-validation received-byte ledger disagrees with QUIC accounting",
    );
    try require(
        server.bytesSentUnvalidated() <= server.bytesReceived() *| 3,
        "server exceeded the 3x anti-amplification budget before address validation",
    );
}

fn deliverToServer(
    server: *quic_conn.Conn,
    bytes: []const u8,
    now: u64,
    ledger: *BudgetLedger,
) !void {
    const was_unvalidated = !server.isAddressValidated();
    try server.recvDatagramAt(bytes, now);
    if (was_unvalidated) ledger.delivered_before_validation +|= bytes.len;
    try ensureAmplificationBound(server, ledger);
}

fn sendServerAt(
    server: *quic_conn.Conn,
    out: *std.ArrayList(quic_conn.OutDatagram),
    now: u64,
    ledger: *BudgetLedger,
) !usize {
    const was_unvalidated = !server.isAddressValidated();
    const before = out.items.len;
    _ = try server.sendDatagramsAt(out, now);
    if (was_unvalidated) ledger.emitted_before_validation +|= sumBytes(out.items[before..]);
    try ensureAmplificationBound(server, ledger);
    return out.items.len - before;
}

fn sendClientAt(client: *quic_conn.Conn, out: *std.ArrayList(quic_conn.OutDatagram), now: u64) !usize {
    const before = out.items.len;
    _ = try client.sendDatagramsAt(out, now);
    return out.items.len - before;
}

fn deliverBatchToServer(
    server: *quic_conn.Conn,
    out: []const quic_conn.OutDatagram,
    now: u64,
    ledger: *BudgetLedger,
    reverse_order: bool,
) !void {
    if (reverse_order) {
        var i = out.len;
        while (i > 0) {
            i -= 1;
            try deliverToServer(server, out[i].bytes, now, ledger);
        }
    } else {
        for (out) |datagram| try deliverToServer(server, datagram.bytes, now, ledger);
    }
}

fn deliverBatchToClient(client: *quic_conn.Conn, out: []const quic_conn.OutDatagram, now: u64, reverse_order: bool) !void {
    if (reverse_order) {
        var i = out.len;
        while (i > 0) {
            i -= 1;
            try client.recvDatagramAt(out[i].bytes, now);
        }
    } else {
        for (out) |datagram| try client.recvDatagramAt(datagram.bytes, now);
    }
}

fn pendingHandshakeBytes(conn: *const quic_conn.Conn) bool {
    return conn.send.crypto_initial.pending() != 0 or conn.send.crypto_handshake.pending() != 0;
}

fn driveInitialAndRecover(
    allocator: Allocator,
    client: *quic_conn.Conn,
    server: *quic_conn.Conn,
    ledger: *BudgetLedger,
    first_now: u64,
) !u64 {
    // The hybrid ClientHello is fragmented. Repeated sendDatagramsAt calls are
    // required to drain its pending Initial CRYPTO before any network delivery.
    var initial: std.ArrayList(quic_conn.OutDatagram) = .empty;
    defer freeOut(allocator, &initial);
    var now = first_now;
    for (0..8) |_| {
        const before = initial.items.len;
        _ = try sendClientAt(client, &initial, now);
        if (client.send.crypto_initial.pending() == 0) break;
        try require(initial.items.len > before, "pending client Initial CRYPTO stopped producing datagrams");
        now += 1;
    }
    try require(client.send.crypto_initial.pending() == 0, "client Initial flight did not drain after repeated sends");
    try require(initial.items.len >= 2, "strict hybrid ClientHello did not fragment across Initial datagrams");

    // Deliver the last fragment first and lose every earlier fragment. The
    // receiver must buffer/reorder CRYPTO without accepting a partial handshake.
    try deliverToServer(server, initial.items[initial.items.len - 1].bytes, now, ledger);
    ledger.lost_client_initial_fragments = initial.items.len - 1;
    try require(ledger.lost_client_initial_fragments > 0, "test did not lose a client Initial fragment");
    try require(!client.isEstablished() and !server.isEstablished(), "partial ClientHello caused premature acceptance");

    const client_deadline = client.timer_deadline_ns orelse return error.MissingClientPto;
    try require(try client.onTimeout(client_deadline), "client Initial PTO did not fire for the dropped fragment");

    var retry: std.ArrayList(quic_conn.OutDatagram) = .empty;
    defer freeOut(allocator, &retry);
    now = client_deadline;
    for (0..8) |_| {
        const before = retry.items.len;
        _ = try sendClientAt(client, &retry, now);
        if (client.send.crypto_initial.pending() == 0) break;
        try require(retry.items.len > before, "client PTO retry stopped with Initial CRYPTO still pending");
        now += 1;
    }
    try require(client.send.crypto_initial.pending() == 0, "client PTO did not retransmit the whole Initial flight");
    try require(retry.items.len > 0, "client PTO produced no Initial retransmission");
    try deliverBatchToServer(server, retry.items, now, ledger, true);
    try require(!client.isEstablished() and !server.isEstablished(), "ClientHello recovery completed before the server flight");

    // Drain the server flight into an owned batch, then deliberately drop its
    // first datagram and deliver the rest in reverse order. All server bytes are
    // charged at send time, including the datagram dropped below.
    var server_flight: std.ArrayList(quic_conn.OutDatagram) = .empty;
    defer freeOut(allocator, &server_flight);
    now += 1;
    for (0..16) |_| {
        if (!pendingHandshakeBytes(server)) break;
        const count = try sendServerAt(server, &server_flight, now, ledger);
        if (count == 0) break;
        now += 1;
    }
    try require(server_flight.items.len > 0, "server emitted no TLS handshake flight after ClientHello recovery");
    ledger.dropped_server_bytes = server_flight.items[0].bytes.len;
    try deliverBatchToClient(client, server_flight.items[1..], now, true);
    try require(!client.isEstablished(), "client accepted the server before the dropped flight was recovered");
    try require(ledger.emitted_before_validation >= ledger.dropped_server_bytes, "dropped server flight was absent from sent-byte accounting");

    const server_deadline = server.timer_deadline_ns orelse return error.MissingServerPto;
    try require(try server.onTimeout(server_deadline), "server PTO did not fire for the dropped TLS flight");

    var recovered_server: std.ArrayList(quic_conn.OutDatagram) = .empty;
    defer freeOut(allocator, &recovered_server);
    now = @max(now + 1, server_deadline);
    _ = try sendServerAt(server, &recovered_server, now, ledger);
    try require(recovered_server.items.len > 0, "server PTO did not retransmit the lost TLS flight");
    try deliverBatchToClient(client, recovered_server.items, now, true);
    try ensureAmplificationBound(server, ledger);
    return now + 1;
}

fn driveHandshake(
    allocator: Allocator,
    client: *quic_conn.Conn,
    server: *quic_conn.Conn,
    ledger: *BudgetLedger,
    start_now: u64,
) !u64 {
    var now = start_now;
    for (0..80) |_| {
        if (client.isEstablished() and server.isEstablished()) return now;

        if (client.timer_deadline_ns) |deadline| {
            if (deadline <= now) _ = try client.onTimeout(now);
        }
        if (server.timer_deadline_ns) |deadline| {
            if (deadline <= now) _ = try server.onTimeout(now);
        }

        var client_out: std.ArrayList(quic_conn.OutDatagram) = .empty;
        defer freeOut(allocator, &client_out);
        _ = try sendClientAt(client, &client_out, now);
        try deliverBatchToServer(server, client_out.items, now, ledger, true);

        var server_out: std.ArrayList(quic_conn.OutDatagram) = .empty;
        defer freeOut(allocator, &server_out);
        _ = try sendServerAt(server, &server_out, now, ledger);
        try deliverBatchToClient(client, server_out.items, now, true);
        try ensureAmplificationBound(server, ledger);

        if (client.isEstablished() and server.isEstablished()) return now;
        now += 100 * std.time.ns_per_ms;
    }
    return error.HandshakeDidNotComplete;
}

fn readU24(bytes: []const u8) usize {
    return (@as(usize, bytes[0]) << 16) | (@as(usize, bytes[1]) << 8) | bytes[2];
}

fn clientCertificateBody(client: *const quic_conn.Conn) ![]const u8 {
    const transcript = client.handshake.client.transcript.items;
    var offset: usize = 0;
    while (offset < transcript.len) {
        if (transcript.len - offset < 4) return error.TruncatedHandshakeTranscript;
        const message_type = transcript[offset];
        const body_len = readU24(transcript[offset + 1 ..][0..3]);
        offset += 4;
        if (transcript.len - offset < body_len) return error.TruncatedHandshakeTranscript;
        if (message_type == tls_cert_message.certificate_msg_type) return transcript[offset .. offset + body_len];
        offset += body_len;
    }
    return error.CertificateMessageMissingFromTranscript;
}

fn checkCertificateTranscript(client: *const quic_conn.Conn, expected_chain: []const []const u8) !void {
    var iterator = try tls_cert_message.parseCertificate(try clientCertificateBody(client));
    var count: usize = 0;
    var sent_der_bytes: usize = 0;
    while (try iterator.next()) |der| {
        try require(count < expected_chain.len, "TLS Certificate carried extra certificates");
        try require(std.mem.eql(u8, der, expected_chain[count]), "TLS Certificate DER order or bytes differ from server chain");
        sent_der_bytes += der.len;
        count += 1;
    }
    try require(count == expected_chain.len, "TLS Certificate did not carry the exact leaf-first chain");
    try require(sent_der_bytes > 2 * quic_conn.max_datagram, "presented DER bytes did not exceed two QUIC datagrams");
}

fn exchangeStream(
    allocator: Allocator,
    client: *quic_conn.Conn,
    server: *quic_conn.Conn,
    ledger: *BudgetLedger,
    start_now: u64,
) !void {
    const request = "GET /armor/pq-chain HTTP/3\r\n\r\n";
    const response = "HTTP/3 200 OK\r\n\r\narmor-quic-chain-ok\n";
    const stream_id = try client.openStream();
    try client.sendStream(stream_id, request, true);

    var now = start_now;
    for (0..8) |_| {
        var out: std.ArrayList(quic_conn.OutDatagram) = .empty;
        defer freeOut(allocator, &out);
        _ = try sendClientAt(client, &out, now);
        try deliverBatchToServer(server, out.items, now, ledger, false);
        if (server.streamFinished(stream_id)) break;
        now += 10 * std.time.ns_per_ms;
    }

    var request_buf: [128]u8 = undefined;
    const request_len = server.readStream(stream_id, &request_buf);
    try require(std.mem.eql(u8, request, request_buf[0..request_len]), "server did not receive exact request bytes");
    try require(server.streamFinished(stream_id), "server did not observe request FIN");

    try server.sendStream(stream_id, response, true);
    for (0..8) |_| {
        var out: std.ArrayList(quic_conn.OutDatagram) = .empty;
        defer freeOut(allocator, &out);
        _ = try sendServerAt(server, &out, now, ledger);
        try deliverBatchToClient(client, out.items, now, false);
        if (client.streamFinished(stream_id)) break;
        now += 10 * std.time.ns_per_ms;
    }

    var response_buf: [128]u8 = undefined;
    const response_len = client.readStream(stream_id, &response_buf);
    try require(std.mem.eql(u8, response, response_buf[0..response_len]), "client did not receive exact response bytes");
    try require(client.streamFinished(stream_id), "client did not observe response FIN");
}

test "Armor QUIC strict hybrid large Ed25519 chain recovers and exchanges stream data" {
    var keys: [key_count]Ed25519.KeyPair = undefined;
    var cert_buffers: [key_count][cert_buf_len]u8 = undefined;
    var certs: [key_count][]const u8 = undefined;
    for (&keys, 0..) |*key, i| {
        key.* = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(@intCast(0x30 + i))));
    }

    certs[0] = try x509_verify.mintEd25519CertExt(
        &cert_buffers[0],
        names[0],
        names[0],
        keys[0].public_key.toBytes(),
        keys[0],
        not_before,
        not_after,
        .{ .is_ca = true },
    );
    for (1..key_count) |i| {
        if (i == key_count - 1) {
            certs[i] = try x509_verify.mintEd25519CertExt(
                &cert_buffers[i],
                names[i - 1],
                names[i],
                keys[i].public_key.toBytes(),
                keys[i - 1],
                not_before,
                not_after,
                .{ .dns_names = &.{"quic.test"}, .key_usage_digital_signature = true },
            );
        } else {
            certs[i] = try x509_verify.mintEd25519CertExt(
                &cert_buffers[i],
                names[i - 1],
                names[i],
                keys[i].public_key.toBytes(),
                keys[i - 1],
                not_before,
                not_after,
                .{ .is_ca = true },
            );
        }
    }

    var presented: [presented_count][]const u8 = undefined;
    presented[0] = certs[key_count - 1];
    for (0..presented_count - 1) |i| presented[i + 1] = certs[key_count - 2 - i];
    const trust: quic_handshake.ServerTrust = .{
        .server_name = "quic.test",
        .trust_anchors = &.{certs[0]},
        .now_unix_seconds = verify_at,
        .issuer_policy = .ed25519_only,
    };
    const schemes: [presented_count]u16 = @splat(0x0807);
    try checkExchange(&presented, keys[key_count - 1], trust, &schemes);
    var custom = trust;
    custom.issuer_policy = .{ .custom = &.{ .rsa_pkcs1_sha256, .mldsa65, .ecdsa_secp256r1_sha256, .ed25519 } };
    try checkExchange(&presented, keys[key_count - 1], custom, &schemes);
    var wrong = trust;
    wrong.server_name = "other.test";
    try std.testing.expectError(error.HandshakeFailed, checkExchange(&presented, keys[key_count - 1], wrong, &schemes));
    wrong = trust;
    wrong.now_unix_seconds = not_after + 1;
    try std.testing.expectError(error.HandshakeFailed, checkExchange(&presented, keys[key_count - 1], wrong, &schemes));
    wrong = trust;
    wrong.issuer_policy = .mldsa_only;
    try std.testing.expectError(error.HandshakeFailed, checkExchange(&presented, keys[key_count - 1], wrong, &schemes));
    // A separately trusted CA with the same subject cannot authenticate this path.
    var other_buf: [cert_buf_len]u8 = undefined;
    const other_key = try Ed25519.KeyPair.generateDeterministic(@splat(0x6a));
    const other_root = try x509_verify.mintEd25519CertExt(
        &other_buf,
        names[0],
        names[0],
        other_key.public_key.toBytes(),
        other_key,
        not_before,
        not_after,
        .{ .is_ca = true },
    );
    wrong = trust;
    wrong.trust_anchors = &.{other_root};
    try std.testing.expectError(error.HandshakeFailed, checkExchange(&presented, keys[key_count - 1], wrong, &schemes));
}

fn checkOffers(client: *const quic_conn.Conn, trust: quic_handshake.ServerTrust) !void {
    const transcript = client.handshake.client.transcript.items;
    try require(transcript.len >= 4 and transcript[0] == 1, "transcript does not start with a ClientHello");
    const end = 4 + readU24(transcript[1..4]);
    try require(end <= transcript.len, "truncated ClientHello in transcript");
    const hello = try onyx_server.proto.tls12_handshake.parseClientHello(transcript[4..end]);
    var it = onyx_server.proto.tls_extension.Iterator.init(hello.extensions);
    var found_sni = false;
    var found_proof = false;
    var found_issuers = false;
    while (try it.next()) |ext| switch (ext.ext_type) {
        0 => {
            try std.testing.expect(!found_sni);
            try std.testing.expectEqualSlices(u8, "\x00\x0c\x00\x00\x09quic.test", ext.data);
            found_sni = true;
        },
        13 => {
            try std.testing.expect(!found_proof);
            try std.testing.expectEqualSlices(u8, "\x00\x02\x08\x07", ext.data);
            found_proof = true;
        },
        50 => {
            try std.testing.expect(!found_issuers);
            switch (trust.issuer_policy) {
                .ed25519_only => try std.testing.expectEqualSlices(u8, "\x00\x02\x08\x07", ext.data),
                .mldsa_only => try std.testing.expectEqualSlices(u8, "\x00\x06\x09\x04\x09\x05\x09\x06", ext.data),
                .custom => |allowed| {
                    try std.testing.expectEqual(2 + 2 * allowed.len, ext.data.len);
                    try std.testing.expectEqual(2 * allowed.len, std.mem.readInt(u16, ext.data[0..2], .big));
                    for (allowed, 0..) |scheme, i| {
                        const id = std.mem.readInt(u16, ext.data[2 + 2 * i ..][0..2], .big);
                        try std.testing.expectEqual(scheme.toInt(), id);
                    }
                },
            }
            found_issuers = true;
        },
        else => {},
    };
    try require(found_sni and found_proof and found_issuers, "ClientHello omitted a required identity extension");
}

pub fn checkExchange(
    presented: []const []const u8,
    key: Ed25519.KeyPair,
    trust: quic_handshake.ServerTrust,
    schemes: []const u16,
) !void {
    const allocator = std.testing.allocator;
    try std.testing.expect(presented.len > 0 and presented.len <= x509_verify.max_path_certs);
    var total_der_bytes: usize = 0;
    for (presented) |der| total_der_bytes += der.len;
    try require(total_der_bytes > 2 * quic_conn.max_datagram, "minted chain is too small to exceed two QUIC datagrams");

    const server_params: quic_transport_params.TransportParameters = .{
        .original_destination_connection_id = &initial_dcid,
        .initial_source_connection_id = &server_cid,
        .max_idle_timeout = 30_000,
        .initial_max_data = 1 << 20,
        .initial_max_stream_data_bidi_local = 256 * 1024,
        .initial_max_stream_data_bidi_remote = 256 * 1024,
        .initial_max_streams_bidi = 100,
    };
    const client_params: quic_transport_params.TransportParameters = .{
        .initial_source_connection_id = &client_cid,
        .initial_max_data = 1 << 20,
        .initial_max_stream_data_bidi_local = 256 * 1024,
        .initial_max_stream_data_bidi_remote = 256 * 1024,
        .initial_max_streams_bidi = 100,
    };

    var server = try quic_conn.Conn.initServer(allocator, .{
        .cert_chain = presented,
        .signing_key = .{ .ed25519 = key },
        .alpn_protocols = &alpn,
        .transport_params = server_params,
        .local_cid = &server_cid,
        .group_order = &.{.x25519mlkem768},
        .x25519_seed = @as([32]u8, @splat(0x21)),
        .server_random = @as([32]u8, @splat(0x55)),
    });
    defer server.deinit();

    var client = try quic_conn.Conn.initClient(allocator, .{
        .alpn_protocols = &alpn,
        .transport_params = client_params,
        .server_trust = trust,
        .local_cid = &client_cid,
        .initial_dcid = &initial_dcid,
        .x25519_seed = @as([32]u8, @splat(0x42)),
        .hybrid_seed = @as([kx.HybridKx.seed_len]u8, @splat(0x62)),
        .offer_hybrid = true,
        .client_random = @as([32]u8, @splat(0x11)),
    });
    defer client.deinit();

    try std.testing.expect(client.verifiedIssuerIds() == null and server.verifiedIssuerIds() == null);
    var ledger: BudgetLedger = .{};
    const start_now: u64 = std.time.ns_per_s;
    const established_at = establish(allocator, &client, &server, &ledger, start_now) catch |err| {
        if (err != error.HandshakeFailed) return err;
        try std.testing.expect(client.handshake_failed and !server.handshake_failed);
        try std.testing.expect(!client.isEstablished() and !server.isEstablished());
        try std.testing.expect(client.isClosing() and client.verifiedIssuerIds() == null);
        try std.testing.expect(client.handshake.client.application_keys == null and client.app_keys == null);
        try std.testing.expectError(error.NotEstablished, client.openStream());
        try std.testing.expectError(error.HandshakeFailed, client.recvDatagram(&.{}));
        return err;
    };

    try require(client.isEstablished() and server.isEstablished(), "strict hybrid QUIC/TLS handshake failed to establish both endpoints");
    try require(server.isAddressValidated(), "client Handshake packet did not validate the server address");
    try require(server.handshake.server.keyExchangeGroup() == .x25519mlkem768, "server did not select strict X25519MLKEM768");
    try require(client.handshake.client.keyExchangeGroup() == .x25519mlkem768, "client did not observe X25519MLKEM768 selection");
    try require(ledger.dropped_server_bytes > 0, "server loss campaign did not drop a datagram");
    try ensureAmplificationBound(&server, &ledger);

    try checkOffers(&client, trust);
    try std.testing.expectEqualSlices(u16, schemes, client.verifiedIssuerIds() orelse return error.NoIssuerEvidence);
    try std.testing.expect(server.verifiedIssuerIds() == null);
    try checkCertificateTranscript(&client, presented);
    var cert_it = try tls_cert_message.parseCertificate(try clientCertificateBody(&client));
    var storage: [x509_verify.max_path_certs][]const u8 = undefined;
    const received = storage[0..presented.len];
    for (received) |*slot| slot.* = (try cert_it.next()) orelse return error.ShortReceivedChain;
    try require((try cert_it.next()) == null, "received TLS Certificate contains an unexpected trailing certificate");

    const path = try x509_verify.buildServerPath(received, trust.trust_anchors, trust.server_name, trust.now_unix_seconds);
    try require(path.len == presented.len, "Onyx X.509 verifier built a shorter path than the transmitted chain");
    try require(std.mem.eql(u8, path.anchor, trust.trust_anchors[0]), "Onyx X.509 verifier ended at the wrong separate root anchor");
    for (path.slice(), 0..) |path_der, i| {
        try require(std.mem.eql(u8, path_der, received[i]), "Onyx path order differs from received leaf-first DER order");
    }
    try x509_verify.validateDerAt(received[0], trust.now_unix_seconds);
    const leaf = try x509.parse(received[0]);
    try require(leaf.san_dns_count == 1 and std.mem.eql(u8, leaf.san_dns[0], "quic.test"), "received leaf lacks the quic.test SAN");
    const expected_leaf_public_key = key.public_key.toBytes();
    try require(std.mem.eql(u8, leaf.subject_public_key, &expected_leaf_public_key), "received leaf public key does not match QUIC CertificateVerify signing key");

    try exchangeStream(allocator, &client, &server, &ledger, established_at + 1);
    std.debug.print("verified QUIC certificates={d} DER={d} bytes, before validation tx={d} rx={d}, dropped={d} bytes, request and response FIN policy={s}\n", .{
        presented.len,                 total_der_bytes, ledger.emitted_before_validation, ledger.delivered_before_validation, ledger.dropped_server_bytes,
        @tagName(trust.issuer_policy),
    });
}

fn establish(
    allocator: Allocator,
    client: *quic_conn.Conn,
    server: *quic_conn.Conn,
    ledger: *BudgetLedger,
    now: u64,
) !u64 {
    const recovered = try driveInitialAndRecover(allocator, client, server, ledger, now);
    return driveHandshake(allocator, client, server, ledger, recovered);
}
