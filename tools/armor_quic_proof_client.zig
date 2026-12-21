// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Real Linux UDP loopback client for QUIC server proof and issuer policy.
//!
//! Usage: armor_quic_proof_client <port> <trusted-root.der> <unix-seconds>
//!        <proof-scheme-id> <issuer-profile> <accept|wrong-name|wrong-issuer|wrong-issuer-leaf> [retry]
//!
//! The tool connects only to 127.0.0.1, starts a fresh hybrid QUIC handshake,
//! authenticates a localhost leaf directly or through one intermediate, and
//! checks an actual bidirectional stream exchange. Negative controls prove the
//! requested certificate policy rejected the server flight before application
//! keys, proof evidence, issuer evidence, or a stream became available.

const builtin = @import("builtin");
const std = @import("std");
const onyx_server = @import("onyx_server");

const Allocator = std.mem.Allocator;
const IpAddress = std.Io.net.IpAddress;
const Socket = std.Io.net.Socket;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const quic_conn = onyx_server.proto.quic_conn;
const quic_handshake = onyx_server.proto.quic_handshake;
const tls_cert_message = onyx_server.proto.tls_cert_message;
const x509 = onyx_server.crypto.x509;

const alpn = [_][]const u8{"armor-test"};
const request = "armor-request";
const response = "armor-response";
const handshake_timeout_seconds: i64 = 20;
const datagram_buffer_len = 65_535;
const max_handshake_send_burst = 32;

const Mode = enum { accept, wrong_name, wrong_issuer, wrong_issuer_leaf };
const KeyFamily = enum { ed25519, mldsa65, ecdsa_p256, rsa_pss, mixed_ecdsa_mldsa65 };
const OcspCase = enum {
    none,
    valid,
    request_missing,
    require_missing,
    must_staple_missing,
    revoked,
    wrong_serial,
    stale,
    wrong_delegate,

    fn isRefusal(self: OcspCase) bool {
        return switch (self) {
            .require_missing, .must_staple_missing, .revoked, .wrong_serial, .stale, .wrong_delegate => true,
            else => false,
        };
    }
};
const IssuerPolicy = quic_handshake.IssuerPolicy;

fn parseOcspCase(text: []const u8) ?OcspCase {
    if (std.mem.eql(u8, text, "valid")) return .valid;
    if (std.mem.eql(u8, text, "request-missing")) return .request_missing;
    if (std.mem.eql(u8, text, "require-missing")) return .require_missing;
    if (std.mem.eql(u8, text, "must-staple-missing")) return .must_staple_missing;
    if (std.mem.eql(u8, text, "revoked")) return .revoked;
    if (std.mem.eql(u8, text, "wrong-serial")) return .wrong_serial;
    if (std.mem.eql(u8, text, "stale")) return .stale;
    if (std.mem.eql(u8, text, "wrong-delegate")) return .wrong_delegate;
    return null;
}

fn ocspLabel(case: OcspCase) []const u8 {
    return switch (case) {
        .none => "none",
        .valid => "valid",
        .request_missing => "request-missing",
        .require_missing => "require-missing",
        .must_staple_missing => "must-staple-missing",
        .revoked => "revoked",
        .wrong_serial => "wrong-serial",
        .stale => "stale",
        .wrong_delegate => "wrong-delegate",
    };
}

fn require(condition: bool) error{AssertionFailed}!void {
    if (!condition) return error.AssertionFailed;
}

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        writeStderr(init.io, "armor_quic_proof_client: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    if (comptime builtin.os.tag != .linux) return error.LinuxRequired;

    const allocator = init.gpa;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;

    var positional: [6][]const u8 = undefined;
    for (&positional) |*arg| arg.* = args.next() orelse return error.InvalidArguments;
    var retry = false;
    var ocsp_case: OcspCase = .none;
    var control_path: ?[]const u8 = null;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "retry")) {
            if (retry) return error.InvalidArguments;
            retry = true;
        } else if (std.mem.startsWith(u8, arg, "ocsp=")) {
            if (ocsp_case != .none) return error.InvalidArguments;
            ocsp_case = parseOcspCase(arg[5..]) orelse return error.InvalidArguments;
            if (ocsp_case == .none) return error.InvalidArguments;
        } else if (std.mem.startsWith(u8, arg, "control=")) {
            if (control_path != null or arg.len == "control=".len) return error.InvalidArguments;
            control_path = arg["control=".len..];
        } else return error.InvalidArguments;
    }

    const port = parseDecimal(u16, positional[0]) catch return error.InvalidPort;
    if (port == 0) return error.InvalidPort;
    const unix_seconds = parseDecimal(i64, positional[2]) catch return error.InvalidTime;
    const proof_id = parseDecimal(u16, positional[3]) catch return error.InvalidProofScheme;
    if (!isAcceptedProof(proof_id)) return error.InvalidProofScheme;
    const family = parseKeyFamily(positional[4]) orelse return error.InvalidKeyFamily;
    const mode = parseMode(positional[5]) orelse return error.InvalidMode;
    if (retry and mode != .accept) return error.InvalidArguments;
    if (ocsp_case != .none and mode != .accept) return error.InvalidArguments;
    if (ocsp_case.isRefusal() != (control_path != null)) return error.InvalidArguments;
    if (retry and ocsp_case.isRefusal()) return error.InvalidArguments;

    const root_der = try readBoundedDer(allocator, init.io, positional[1]);
    defer allocator.free(root_der);

    try runScenario(allocator, init.io, port, root_der, unix_seconds, proof_id, family, mode, retry, ocsp_case, control_path);
}

fn runScenario(
    allocator: Allocator,
    io: std.Io,
    port: u16,
    root_der: []const u8,
    unix_seconds: i64,
    proof_id: u16,
    family: KeyFamily,
    mode: Mode,
    retry: bool,
    ocsp_case: OcspCase,
    control_path: ?[]const u8,
) !void {
    const target: IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    const bind_address: IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var socket = try bind_address.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer socket.close(io);

    var local_cid: [12]u8 = undefined;
    var initial_dcid: [12]u8 = undefined;
    try onyx_server.crypto.random.fillOsEntropy(&local_cid);
    try onyx_server.crypto.random.fillOsEntropy(&initial_dcid);
    defer std.crypto.secureZero(u8, &local_cid);
    defer std.crypto.secureZero(u8, &initial_dcid);

    const anchors = [_][]const u8{root_der};
    const trust: quic_handshake.ServerTrust = .{
        .trust_anchors = &anchors,
        .server_name = if (mode == .wrong_name) "wrong.example" else "localhost",
        .now_unix_seconds = unix_seconds,
        .issuer_policy = issuerPolicy(family, mode),
        .proof_schemes = &.{SignatureScheme.fromInt(proof_id)},
        .ocsp_policy = switch (ocsp_case) {
            .none => .disabled,
            .require_missing => .require,
            else => .request,
        },
    };
    const client_params: onyx_server.proto.quic_transport_params.TransportParameters = .{
        .initial_source_connection_id = &local_cid,
        .initial_max_data = 1 << 20,
        .initial_max_stream_data_bidi_local = 256 * 1024,
        .initial_max_stream_data_bidi_remote = 256 * 1024,
        .initial_max_streams_bidi = 16,
    };

    var client = try quic_conn.Conn.initClient(allocator, .{
        .alpn_protocols = &alpn,
        .transport_params = client_params,
        .server_trust = trust,
        .local_cid = &local_cid,
        .initial_dcid = &initial_dcid,
        .require_hybrid_kex = true,
    });
    defer client.deinit();
    try require(client.verifiedOcspStaple() == null);

    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{
        .raw = .{ .nanoseconds = handshake_timeout_seconds * std.time.ns_per_s },
        .clock = .awake,
    });

    driveHandshake(allocator, io, &socket, &target, &client, deadline) catch |err| {
        if (err != error.HandshakeFailed or (!ocsp_case.isRefusal() and mode == .accept) or !client.handshake_failed)
            return err;
        try checkRefusedHandshake(allocator, io, &client, trust, family, proof_id, mode, ocsp_case, control_path);
        try reportIssuerOffer(io, &client);
        if (ocsp_case.isRefusal()) {
            try writeStdout(io, "PASS refused=ocsp-{s} evidence=none certificate=checked ocsp=reject control=verified\n", .{ocspLabel(ocsp_case)});
        } else {
            try writeStdout(io, "PASS refused={s} evidence=none certificate=checked\n", .{modeLabel(mode)});
        }
        return;
    };
    if (mode != .accept or ocsp_case.isRefusal()) return error.ExpectedHandshakeRefusal;

    try require(client.isEstablished());
    try require(client.handshake.client.isResumed() == false);
    try require(!client.handshake.client.earlyDataAccepted());
    try require(client.handshake.client.keyExchangeGroup() == .x25519mlkem768);
    try require(client.selectedAlpn() != null and std.mem.eql(u8, client.selectedAlpn().?, "armor-test"));
    const retry_scid = client.handshake.client.retry_scid;
    try require((retry_scid != null) == retry);
    const peer_params = client.peerTransportParams() orelse return error.MissingPeerParameters;
    if (retry_scid) |observed| {
        const advertised = peer_params.retry_source_connection_id orelse return error.MissingRetrySourceConnectionId;
        try require(std.mem.eql(u8, observed.bytes[0..observed.len], advertised));
    } else {
        try require(peer_params.retry_source_connection_id == null);
    }

    const verified_proof = client.verifiedProofId() orelse return error.MissingProofEvidence;
    try require(verified_proof == proof_id);
    const issuer_ids = client.verifiedIssuerIds() orelse return error.MissingIssuerEvidence;
    const expected_issuers = expectedIssuerIds(family);
    try require(std.mem.eql(u16, issuer_ids, expected_issuers));
    if (ocsp_case == .valid) {
        const observed_staple = client.verifiedOcspStaple() orelse return error.MissingOCSPEvidence;
        try require(observed_staple);
    }
    if (ocsp_case == .request_missing) {
        const observed_staple = client.verifiedOcspStaple() orelse return error.MissingOCSPEvidence;
        try require(!observed_staple);
    }
    try requirePresentedCertificateCount(clientCertificateBody(&client) catch return error.MissingCertificate, expected_issuers.len);

    try exchangeStream(allocator, io, &socket, &target, &client, deadline);
    try reportIssuerOffer(io, &client);
    const status: []const u8 = switch (ocsp_case) {
        .valid => " ocsp=true",
        .request_missing => " ocsp=false",
        else => "",
    };
    var issuer_buf: [32]u8 = undefined;
    const issuers = switch (issuer_ids.len) {
        1 => try std.fmt.bufPrint(&issuer_buf, "issuer={d}", .{issuer_ids[0]}),
        2 => try std.fmt.bufPrint(&issuer_buf, "issuers={d},{d}", .{ issuer_ids[0], issuer_ids[1] }),
        else => return error.UnexpectedIssuerCount,
    };
    try writeStdout(io, "PASS proof={d} {s} group=4588 alpn=armor-test stream=0 fin=1{s}\n", .{
        verified_proof, issuers, status,
    });
}

fn driveHandshake(
    allocator: Allocator,
    io: std.Io,
    socket: *const Socket,
    target: *const IpAddress,
    client: *quic_conn.Conn,
    deadline: std.Io.Clock.Timestamp,
) !void {
    var received_buffer: [datagram_buffer_len]u8 = undefined;
    while (!client.isEstablished()) {
        const now = monotonicNs(io);
        if (deadline.raw.nanoseconds <= now) return error.HandshakeTimeout;
        if (client.timer_deadline_ns) |timer| {
            if (timer <= now) _ = try client.onTimeout(now);
        }

        try sendAvailable(allocator, io, socket, target, client, deadline, true);
        if (client.isEstablished()) break;

        const wait_until = earliestDeadline(deadline, client.timer_deadline_ns);
        const incoming = socket.receiveTimeout(io, &received_buffer, .{ .deadline = wait_until }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        if (incoming.flags.trunc) return error.DatagramTruncated;
        if (!incoming.from.eql(target)) continue;
        try client.recvDatagramAt(incoming.data, monotonicNs(io));
    }
}

fn exchangeStream(
    allocator: Allocator,
    io: std.Io,
    socket: *const Socket,
    target: *const IpAddress,
    client: *quic_conn.Conn,
    deadline: std.Io.Clock.Timestamp,
) !void {
    const stream_id = try client.openStream();
    try require(stream_id == 0);
    try client.sendStream(stream_id, request, true);

    var response_buffer: [response.len + 1]u8 = undefined;
    var response_len: usize = 0;
    var incoming_buffer: [datagram_buffer_len]u8 = undefined;
    while (true) {
        const before_send = monotonicNs(io);
        if (deadline.raw.nanoseconds <= before_send) return error.ApplicationTimeout;
        if (client.timer_deadline_ns) |timer| {
            if (timer <= before_send) _ = try client.onTimeout(before_send);
        }

        if (response_len < response_buffer.len) {
            response_len += client.readStream(stream_id, response_buffer[response_len..]);
            if (response_len > response.len) return error.ResponseTooLarge;
        }
        if (client.streamFinished(stream_id)) {
            try require(response_len == response.len);
            try require(std.mem.eql(u8, response, response_buffer[0..response_len]));
            return;
        }

        try sendAvailable(allocator, io, socket, target, client, deadline, false);

        const now = monotonicNs(io);
        if (deadline.raw.nanoseconds <= now) return error.ApplicationTimeout;
        const wait_until = earliestDeadline(deadline, client.timer_deadline_ns);
        const incoming = socket.receiveTimeout(io, &incoming_buffer, .{ .deadline = wait_until }) catch |err| switch (err) {
            error.Timeout => {
                const after_timeout = monotonicNs(io);
                if (client.timer_deadline_ns) |timer| {
                    if (timer <= after_timeout) _ = try client.onTimeout(after_timeout);
                }
                continue;
            },
            else => return err,
        };
        if (incoming.flags.trunc) return error.DatagramTruncated;
        if (!incoming.from.eql(target)) continue;
        try client.recvDatagramAt(incoming.data, monotonicNs(io));
    }
}

fn sendAvailable(
    allocator: Allocator,
    io: std.Io,
    socket: *const Socket,
    target: *const IpAddress,
    client: *quic_conn.Conn,
    deadline: std.Io.Clock.Timestamp,
    drain_handshake_crypto: bool,
) !void {
    for (0..max_handshake_send_burst) |_| {
        if (deadline.raw.nanoseconds <= monotonicNs(io)) return error.HandshakeTimeout;

        var outgoing: std.ArrayList(quic_conn.OutDatagram) = .empty;
        defer freeOut(allocator, &outgoing);
        const count = try client.sendDatagramsAt(&outgoing, monotonicNs(io));
        for (outgoing.items) |datagram| {
            try socket.sendTimeout(io, target, datagram.bytes, .{ .deadline = deadline });
        }
        if (!drain_handshake_crypto or
            (client.send.crypto_initial.pending() == 0 and client.send.crypto_handshake.pending() == 0) or
            count == 0)
        {
            return;
        }
    }
    if (drain_handshake_crypto and
        (client.send.crypto_initial.pending() != 0 or client.send.crypto_handshake.pending() != 0))
    {
        return error.HandshakeSendBurstExceeded;
    }
}

fn checkRefusedHandshake(
    allocator: Allocator,
    io: std.Io,
    client: *quic_conn.Conn,
    rejecting_trust: quic_handshake.ServerTrust,
    family: KeyFamily,
    proof_id: u16,
    mode: Mode,
    ocsp_case: OcspCase,
    control_path: ?[]const u8,
) !void {
    try require(mode != .accept or ocsp_case.isRefusal());
    try require(client.handshake_failed and !client.isEstablished());
    try require(client.handshake.client.retry_scid == null);
    if (client.peerTransportParams()) |params| try require(params.retry_source_connection_id == null);
    try require(client.app_keys == null);
    try require(client.handshake.client.application_keys == null);
    try require(client.verifiedProofId() == null);
    try require(client.verifiedIssuerIds() == null);
    try require(client.verifiedOcspStaple() == null);
    try require(client.next_bidi_stream == 0);
    if (client.openStream()) |_| return error.StreamOpenedBeforeEstablished else |err| {
        if (err != error.NotEstablished) return err;
    }
    try require(client.next_bidi_stream == 0);
    try require(client.handshake.client.keyExchangeGroup() == .x25519mlkem768);
    try require(client.handshake.client.isResumed() == false);
    try require(!client.handshake.client.earlyDataAccepted());
    try require(client.selectedAlpn() != null and std.mem.eql(u8, client.selectedAlpn().?, "armor-test"));

    const flight = client.handshake.client.recv_handshake.items;
    var pos: usize = 0;
    var certificate_body: ?[]const u8 = null;
    var certificate_verify_body: ?[]const u8 = null;
    const expected_types = [_]u8{ 8, tls_cert_message.certificate_msg_type, tls_cert_message.certificate_verify_msg_type, 20 };
    for (expected_types) |expected_type| {
        if (flight.len - pos < 4) return error.TruncatedHandshakeFlight;
        const typ = flight[pos];
        const body_len = readU24(flight[pos + 1 ..][0..3]);
        pos += 4;
        if (typ != expected_type or body_len > flight.len - pos) return error.InvalidHandshakeFlight;
        const body = flight[pos .. pos + body_len];
        if (typ == tls_cert_message.certificate_msg_type) certificate_body = body;
        if (typ == tls_cert_message.certificate_verify_msg_type) certificate_verify_body = body;
        pos += body_len;
    }
    try require(pos == flight.len);

    const cert_body = certificate_body orelse return error.MissingCertificate;
    const cv_body = certificate_verify_body orelse return error.MissingCertificateVerify;
    const cv = try tls_cert_message.parseCertificateVerify(cv_body);
    try require(cv.scheme == proof_id and cv.signature.len != 0);

    try requirePresentedCertificateCount(cert_body, expectedIssuerIds(family).len);
    if (ocsp_case.isRefusal()) {
        var cert_it = try tls_cert_message.parseCertificate(cert_body);
        const leaf_der = (try cert_it.next()) orelse return error.MissingCertificate;
        // Keep the exact intermediate entries in the good-staple control.
        // CertificateIterator has checked the leaf DER and extension lengths.
        const intermediates = cert_it.body[cert_it.pos..];
        const extensions = cert_it.body[3 + leaf_der.len + 2 .. cert_it.pos];
        const presented_staple = try certificateOcspStaple(extensions);
        const should_have_staple = switch (ocsp_case) {
            .revoked, .wrong_serial, .stale, .wrong_delegate => true,
            .require_missing, .must_staple_missing => false,
            else => return error.InvalidOCSPRefusalCase,
        };
        try require((presented_staple != null) == should_have_staple);
        if (rejecting_trust.verify(cert_body)) |_| {
            return error.CertificateAcceptedByRejectingPolicy;
        } else |_| {}

        const path = control_path orelse return error.MissingOCSPControlResponse;
        const good_staple = try readBoundedDer(allocator, io, path);
        defer allocator.free(good_staple);
        const control_body = try encodeCertificateWithOcsp(allocator, leaf_der, intermediates, good_staple);
        defer allocator.free(control_body);
        const control_verified = try rejecting_trust.verify(control_body);
        try require(control_verified.ocsp_stapled);
        try require(std.mem.eql(u16, control_verified.issuer_ids[0..control_verified.issuer_count], expectedIssuerIds(family)));
        return;
    }

    if (rejecting_trust.verify(cert_body)) |_| {
        return error.CertificateAcceptedByRejectingPolicy;
    } else |_| {
        var accepted_trust = rejecting_trust;
        accepted_trust.server_name = "localhost";
        accepted_trust.issuer_policy = issuerPolicy(family, .accept);
        const verified = try accepted_trust.verify(cert_body);
        try require(std.mem.eql(u16, verified.issuer_ids[0..verified.issuer_count], expectedIssuerIds(family)));
        return;
    }
}

fn certificateOcspStaple(extensions: []const u8) !?[]const u8 {
    var it = onyx_server.proto.tls_extension.Iterator.init(extensions);
    var result: ?[]const u8 = null;
    while (try it.next()) |extension| {
        if (extension.typed() != .status_request) continue;
        if (result != null) return error.DuplicateOCSPStatusExtension;
        result = try parseOcspStatusExtension(extension.data);
    }
    return result;
}

fn parseOcspStatusExtension(data: []const u8) ![]const u8 {
    if (data.len < 4 or data[0] != 1) return error.InvalidOCSPStatusExtension;
    const response_len = readU24(data[1..4]);
    if (response_len == 0 or response_len != data.len - 4) return error.InvalidOCSPStatusExtension;
    return data[4..];
}

fn encodeCertificateWithOcsp(allocator: Allocator, leaf_der: []const u8, intermediates: []const u8, staple: []const u8) ![]u8 {
    if (leaf_der.len > tls_cert_message.max_u24 or staple.len > tls_cert_message.max_u24)
        return error.CertificateTooLarge;
    const status_data_len = 4 + staple.len;
    const extensions_len = 4 + status_data_len;
    if (extensions_len > tls_cert_message.max_u16) return error.CertificateTooLarge;
    const list_len = 3 + leaf_der.len + 2 + extensions_len + intermediates.len;
    if (list_len > tls_cert_message.max_u24) return error.CertificateTooLarge;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, 0); // empty request context
    try appendU24(allocator, &out, list_len);
    try appendU24(allocator, &out, leaf_der.len);
    try out.appendSlice(allocator, leaf_der);
    var len_bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_bytes, @intCast(extensions_len), .big);
    try out.appendSlice(allocator, &len_bytes);
    std.mem.writeInt(u16, &len_bytes, 5, .big); // status_request CertificateEntry extension
    try out.appendSlice(allocator, &len_bytes);
    std.mem.writeInt(u16, &len_bytes, @intCast(status_data_len), .big);
    try out.appendSlice(allocator, &len_bytes);
    try out.append(allocator, 1); // OCSP status_type
    try appendU24(allocator, &out, staple.len);
    try out.appendSlice(allocator, staple);
    try out.appendSlice(allocator, intermediates);
    return out.toOwnedSlice(allocator);
}

fn appendU24(allocator: Allocator, out: *std.ArrayList(u8), value: usize) !void {
    if (value > tls_cert_message.max_u24) return error.CertificateTooLarge;
    try out.append(allocator, @intCast((value >> 16) & 0xff));
    try out.append(allocator, @intCast((value >> 8) & 0xff));
    try out.append(allocator, @intCast(value & 0xff));
}

fn earliestDeadline(deadline: std.Io.Clock.Timestamp, timer_deadline_ns: ?u64) std.Io.Clock.Timestamp {
    const overall_ns: u64 = @intCast(deadline.raw.nanoseconds);
    const wake_ns = if (timer_deadline_ns) |timer| @min(timer, overall_ns) else overall_ns;
    return .{ .clock = .awake, .raw = .{ .nanoseconds = @intCast(wake_ns) } };
}

fn monotonicNs(io: std.Io) u64 {
    return @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
}

fn freeOut(allocator: Allocator, outgoing: *std.ArrayList(quic_conn.OutDatagram)) void {
    for (outgoing.items) |datagram| allocator.free(datagram.bytes);
    outgoing.deinit(allocator);
}

fn readU24(bytes: []const u8) usize {
    return (@as(usize, bytes[0]) << 16) | (@as(usize, bytes[1]) << 8) | bytes[2];
}

fn clientCertificateBody(client: *const quic_conn.Conn) ![]const u8 {
    const transcript = client.handshake.client.transcript.items;
    var pos: usize = 0;
    while (pos < transcript.len) {
        if (transcript.len - pos < 4) return error.TruncatedTranscript;
        const typ = transcript[pos];
        const body_len = readU24(transcript[pos + 1 ..][0..3]);
        pos += 4;
        if (body_len > transcript.len - pos) return error.TruncatedTranscript;
        const body = transcript[pos .. pos + body_len];
        if (typ == tls_cert_message.certificate_msg_type) return body;
        pos += body_len;
    }
    return error.MissingCertificate;
}

// Go reports the presence of extension 50 but does not expose its contents
// in ClientHelloInfo. Give the harness only this public vector from the
// actual ClientHello so it can compare the bytes with its own expectations.
fn reportIssuerOffer(io: std.Io, client: *const quic_conn.Conn) !void {
    const transcript = client.handshake.client.transcript.items;
    if (transcript.len < 4 or transcript[0] != 1) return error.MissingClientHello;
    const end = 4 + readU24(transcript[1..4]);
    if (end > transcript.len) return error.TruncatedClientHello;
    const hello = try onyx_server.proto.tls12_handshake.parseClientHello(transcript[4..end]);
    var it = onyx_server.proto.tls_extension.Iterator.init(hello.extensions);
    var offered: ?[]const u8 = null;
    while (try it.next()) |ext| {
        if (ext.ext_type != 50) continue;
        if (offered != null or ext.data.len > 26) return error.InvalidIssuerOffer;
        offered = ext.data;
    }
    try writeStdout(io, "issuer_offer={x}\n", .{offered orelse return error.MissingIssuerOffer});
}

fn requirePresentedCertificateCount(body: []const u8, expected: usize) !void {
    var cert_it = try tls_cert_message.parseCertificate(body);
    var count: usize = 0;
    while (try cert_it.next()) |_| count += 1;
    try require(count == expected);
}

fn isAcceptedProof(proof_id: u16) bool {
    return switch (proof_id) {
        0x0807, 0x0403, 0x0804, 0x0904, 0x0905, 0x0906 => true,
        else => false,
    };
}

fn parseMode(text: []const u8) ?Mode {
    if (std.mem.eql(u8, text, "accept")) return .accept;
    if (std.mem.eql(u8, text, "wrong-name")) return .wrong_name;
    if (std.mem.eql(u8, text, "wrong-issuer")) return .wrong_issuer;
    if (std.mem.eql(u8, text, "wrong-issuer-leaf")) return .wrong_issuer_leaf;
    return null;
}

fn parseKeyFamily(text: []const u8) ?KeyFamily {
    if (std.mem.eql(u8, text, "ed25519")) return .ed25519;
    if (std.mem.eql(u8, text, "mldsa65")) return .mldsa65;
    if (std.mem.eql(u8, text, "ecdsa-p256")) return .ecdsa_p256;
    if (std.mem.eql(u8, text, "rsa-pss")) return .rsa_pss;
    if (std.mem.eql(u8, text, "mixed-ecdsa-mldsa65")) return .mixed_ecdsa_mldsa65;
    return null;
}

fn issuerPolicy(family: KeyFamily, mode: Mode) IssuerPolicy {
    if (family == .mixed_ecdsa_mldsa65) {
        return switch (mode) {
            .wrong_issuer => .{ .custom = &.{.mldsa65} },
            .wrong_issuer_leaf => .{ .custom = &.{.ecdsa_secp256r1_sha256} },
            // Deliberately differ from the leaf-to-root path order.
            else => .{ .custom = &.{ .ecdsa_secp256r1_sha256, .mldsa65 } },
        };
    }
    if (mode == .wrong_issuer or mode == .wrong_issuer_leaf) {
        return switch (family) {
            .ed25519 => .mldsa_only,
            .mldsa65 => .ed25519_only,
            else => .{ .custom = &.{.ed25519} },
        };
    }
    return switch (family) {
        .ed25519 => .ed25519_only,
        .mldsa65 => .mldsa_only,
        .ecdsa_p256 => .{ .custom = &.{.ecdsa_secp256r1_sha256} },
        .rsa_pss => .{ .custom = &.{.rsa_pss_rsae_sha256} },
        .mixed_ecdsa_mldsa65 => unreachable,
    };
}

fn expectedIssuerIds(family: KeyFamily) []const u16 {
    return switch (family) {
        .ed25519 => &.{0x0807},
        .mldsa65 => &.{0x0905},
        .ecdsa_p256 => &.{0x0403},
        .rsa_pss => &.{0x0804},
        // Certificate signatures are reported from the leaf toward its root.
        .mixed_ecdsa_mldsa65 => &.{ 0x0905, 0x0403 },
    };
}

fn modeLabel(mode: Mode) []const u8 {
    return switch (mode) {
        .accept => "accept",
        .wrong_name => "wrong-name",
        .wrong_issuer => "wrong-issuer",
        .wrong_issuer_leaf => "wrong-issuer-leaf",
    };
}

fn parseDecimal(comptime T: type, text: []const u8) std.fmt.ParseIntError!T {
    if (text.len == 0) return error.InvalidCharacter;
    for (text) |byte| if (byte < '0' or byte > '9') {
        if (T == i64 and byte == '-' and text[0] == '-') continue;
        return error.InvalidCharacter;
    };
    return std.fmt.parseInt(T, text, 10);
}

fn readBoundedDer(allocator: Allocator, io: std.Io, path: []const u8) ![]u8 {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(x509.MaxDerLen + 1));
    if (bytes.len > x509.MaxDerLen) {
        allocator.free(bytes);
        return error.CertificateTooLarge;
    }
    return bytes;
}

fn writeStdout(io: std.Io, comptime format: []const u8, values: anytype) !void {
    var buffer: [256]u8 = undefined;
    var output = std.Io.File.stdout().writerStreaming(io, &buffer);
    try output.interface.print(format, values);
    try output.interface.flush();
}

fn writeStderr(io: std.Io, comptime format: []const u8, values: anytype) void {
    var buffer: [256]u8 = undefined;
    var output = std.Io.File.stderr().writerStreaming(io, &buffer);
    output.interface.print(format, values) catch return;
    output.interface.flush() catch {};
}
