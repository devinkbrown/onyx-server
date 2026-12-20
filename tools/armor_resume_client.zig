// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Test-only outbound TLS 1.3 ticket acceptance client for armor_resume_interop.py.
//! It keeps the serialized ticket in memory, verifies the initial X.509 peer,
//! then proves a fresh hybrid PSK-DHE resumption against the same endpoint.

const std = @import("std");
const onyx_server = @import("onyx_server");
const Client = onyx_server.crypto.tls_client.Client;
const platform = onyx_server.substrate.platform;
const supported_groups = onyx_server.proto.supported_groups;
const posix = std.posix;
const sys = posix.system;
const Socket = sys.fd_t;

const server_name = "localhost";
const alpn_protocol = "http/1.1";
const max_tls_record = 18_432;
const max_response_bytes = 1024 * 1024;
const io_timeout_ms: u31 = 5000;

const HttpExchange = struct {
    response: []u8,
    ticket: ?[]u8 = null,
    ticket_received_ms: i64 = 0,
    http_200_body_ns: u64 = 0,
};

const HandshakeMetrics = struct {
    first_flight_bytes: u64 = 0,
    handshake_tls_written_bytes: u64 = 0,
    handshake_tls_read_bytes: u64 = 0,
    post_handshake_read_ahead_bytes: u64 = 0,
    done_ns: u64 = 0,
};

pub fn main(init: std.process.Init) void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    run(gpa.allocator(), init) catch |err| {
        std.debug.print("armor_resume_client: {s}\n", .{@errorName(err)});
        _ = gpa.deinit();
        std.process.exit(1);
    };
    if (gpa.deinit() != .ok) {
        std.debug.print("armor_resume_client: allocator leak\n", .{});
        std.process.exit(1);
    }
}

fn run(allocator: std.mem.Allocator, init: std.process.Init) !void {
    var args = try std.process.Args.iterateAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next();
    const port = try std.fmt.parseInt(u16, args.next() orelse return error.InvalidArguments, 10);
    const ca_path = args.next() orelse return error.InvalidArguments;
    const metrics_enabled = if (args.next()) |arg| blk: {
        if (!std.mem.eql(u8, arg, "--metrics")) return error.InvalidArguments;
        break :blk true;
    } else false;
    if (args.next() != null) return error.InvalidArguments;

    const ca_der = try std.Io.Dir.cwd().readFileAlloc(init.io, ca_path, allocator, .limited(1024 * 1024));
    defer allocator.free(ca_der);
    const trust_anchors = [_][]const u8{ca_der};
    const now_unix_seconds = checkedNowUnixSeconds() orelse return error.BadCertificate;
    const groups = [_]supported_groups.NamedGroup{.x25519mlkem768};
    const alpn = [_][]const u8{alpn_protocol};

    var ticket: ?[]u8 = null;
    defer if (ticket) |owned| wipeAndFree(allocator, owned);
    var ticket_received_ms: i64 = 0;

    {
        var first = try Client.init(allocator, .{
            .server_name = server_name,
            .trust_anchors = &trust_anchors,
            .groups = &groups,
            .alpn_protocols = &alpn,
            .now_unix_seconds = now_unix_seconds,
        });
        defer first.deinit();
        const measurement_start_ns = if (metrics_enabled) try monotonicNanoseconds() else 0;
        const fd = try connect(port);
        defer closeFd(fd);
        const handshake_metrics = try handshake(allocator, &first, fd, metrics_enabled);
        var exchange = try httpRequestAndTicket(allocator, &first, fd, true, metrics_enabled);
        defer allocator.free(exchange.response);
        ticket = exchange.ticket;
        exchange.ticket = null;
        ticket_received_ms = exchange.ticket_received_ms;
        try checkInitialSession(&first);
        try requireHttp200WithBody(exchange.response);
        std.debug.print("PASS initial x509 group=x25519mlkem768 alpn=http/1.1 HTTP=200 ticket=memory\n", .{});
        if (metrics_enabled) try printBenchmarkMetric("full", measurement_start_ns, handshake_metrics, exchange.http_200_body_ns);
    }

    const serialized_ticket = ticket orelse return error.SessionTicketMissing;
    const ticket_age_ms = elapsedMillis(ticket_received_ms, platform.monotonicMillis());
    try requirePolicyRejectsTicket(allocator, serialized_ticket, ticket_age_ms, &trust_anchors, &groups, &alpn, now_unix_seconds, .require_mldsa);
    try requirePolicyRejectsTicket(allocator, serialized_ticket, ticket_age_ms, &trust_anchors, &groups, &alpn, now_unix_seconds, .strict_issuers);
    std.debug.print("PASS real ticket rejected before connect by require_mldsa and strict issuer policy\n", .{});

    var resumed = try Client.init(allocator, .{
        .server_name = server_name,
        .trust_anchors = &trust_anchors,
        .groups = &groups,
        .alpn_protocols = &alpn,
        .now_unix_seconds = now_unix_seconds,
    });
    defer resumed.deinit();
    // This second Client owns a fresh randomized X25519MLKEM768 key share;
    // the successful ServerHello group below proves the resumed PSK is DHE-bound.
    try resumed.setSessionTicket(serialized_ticket, ticket_age_ms);
    const measurement_start_ns = if (metrics_enabled) try monotonicNanoseconds() else 0;
    const fd = try connect(port);
    defer closeFd(fd);
    const handshake_metrics = try handshake(allocator, &resumed, fd, metrics_enabled);
    var exchange = try httpRequestAndTicket(allocator, &resumed, fd, false, metrics_enabled);
    defer allocator.free(exchange.response);
    if (exchange.ticket) |new_ticket| {
        wipeAndFree(allocator, new_ticket);
        exchange.ticket = null;
    }
    try checkResumedSession(&resumed);
    try requireHttp200WithBody(exchange.response);
    std.debug.print("PASS resumed proof=resumed_psk fresh_hybrid=x25519mlkem768 alpn=http/1.1 cert=none peer_signature=none HTTP=200\n", .{});
    if (metrics_enabled) try printBenchmarkMetric("resumed", measurement_start_ns, handshake_metrics, exchange.http_200_body_ns);
}

const TicketPolicy = enum { require_mldsa, strict_issuers };

fn requirePolicyRejectsTicket(
    allocator: std.mem.Allocator,
    ticket: []const u8,
    age_ms: u64,
    trust_anchors: []const []const u8,
    groups: []const supported_groups.NamedGroup,
    alpn: []const []const u8,
    now_unix_seconds: i64,
    policy: TicketPolicy,
) !void {
    var options: onyx_server.crypto.tls_client.Options = .{
        .server_name = server_name,
        .trust_anchors = trust_anchors,
        .groups = groups,
        .alpn_protocols = alpn,
        .now_unix_seconds = now_unix_seconds,
    };
    switch (policy) {
        .require_mldsa => options.require_mldsa = true,
        .strict_issuers => {
            options.cert_signature_schemes = &onyx_server.crypto.tls.mldsa_schemes;
            options.enforce_cert_signature_schemes = true;
        },
    }
    var candidate = try Client.init(allocator, options);
    defer candidate.deinit();
    candidate.setSessionTicket(ticket, age_ms) catch |err| {
        if (err == error.BadState) return;
        return err;
    };
    return error.StrictPolicyAcceptedTicket;
}

fn connect(port: u16) !Socket {
    const raw = sys.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, posix.IPPROTO.TCP);
    if (posix.errno(raw) != .SUCCESS) return error.SocketOpenFailed;
    const fd: Socket = @intCast(raw);
    errdefer closeFd(fd);
    var addr = posix.sockaddr.in{
        .port = std.mem.nativeToBig(u16, port),
        .addr = @bitCast([_]u8{ 127, 0, 0, 1 }),
    };
    if (posix.errno(sys.connect(fd, @ptrCast(&addr), @sizeOf(@TypeOf(addr)))) != .SUCCESS)
        return error.ConnectFailed;
    try setTimeout(fd);
    return fd;
}

fn handshake(allocator: std.mem.Allocator, client: *Client, fd: Socket, measure: bool) !HandshakeMetrics {
    var metrics: HandshakeMetrics = .{};
    const first_flight = try client.start();
    defer allocator.free(first_flight);
    const first_flight_written = try writeAllCount(fd, first_flight);
    if (measure) {
        metrics.first_flight_bytes = @intCast(first_flight_written);
        metrics.handshake_tls_written_bytes = metrics.first_flight_bytes;
    }
    var read_buf: [max_tls_record]u8 = undefined;
    while (!client.handshakeDone()) {
        const n = try readSome(fd, &read_buf);
        if (measure) metrics.handshake_tls_read_bytes = try addMetricBytes(metrics.handshake_tls_read_bytes, n);
        switch (try client.feed(read_buf[0..n])) {
            .need_more => {},
            .bytes_to_send => |reply| {
                defer allocator.free(reply);
                const written = try writeAllCount(fd, reply);
                if (measure) metrics.handshake_tls_written_bytes = try addMetricBytes(metrics.handshake_tls_written_bytes, written);
            },
        }
    }
    if (measure) {
        metrics.post_handshake_read_ahead_bytes = @intCast(client.pendingBytes().len);
        if (metrics.post_handshake_read_ahead_bytes > metrics.handshake_tls_read_bytes) return error.HandshakeByteAccountingFailed;
        metrics.handshake_tls_read_bytes -= metrics.post_handshake_read_ahead_bytes;
        metrics.done_ns = try monotonicNanoseconds();
    }
    return metrics;
}

fn httpRequestAndTicket(allocator: std.mem.Allocator, client: *Client, fd: Socket, require_ticket: bool, measure: bool) !HttpExchange {
    const request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    const request_record = try client.encrypt(request);
    defer allocator.free(request_record);
    try writeAll(fd, request_record);

    var response: std.ArrayList(u8) = .empty;
    defer response.deinit(allocator);
    var pending: std.ArrayList(u8) = .empty;
    defer pending.deinit(allocator);
    try pending.appendSlice(allocator, client.pendingBytes());
    var received_ticket: ?[]u8 = null;
    var ticket_received_ms: i64 = 0;
    var http_200_body_ns: u64 = 0;
    errdefer if (received_ticket) |owned| wipeAndFree(allocator, owned);
    var read_buf: [max_tls_record]u8 = undefined;

    while (!httpHasBody(response.items) or (require_ticket and received_ticket == null)) {
        while (recordLen(pending.items)) |length| {
            const result = client.decryptApp(pending.items[0..length]) catch |err| {
                if (err == error.EndOfStream) return error.ResponseClosedEarly;
                return err;
            };
            switch (result) {
                .application_data => |plain| {
                    defer allocator.free(plain);
                    if (response.items.len + plain.len > max_response_bytes) return error.ResponseTooLarge;
                    try response.appendSlice(allocator, plain);
                    if (measure and http_200_body_ns == 0 and httpHasBody(response.items))
                        http_200_body_ns = try monotonicNanoseconds();
                },
                .control => {},
            }
            if (client.takeSessionTicket()) |new_ticket| {
                if (received_ticket) |old| wipeAndFree(allocator, old);
                received_ticket = new_ticket;
                ticket_received_ms = platform.monotonicMillis();
            }
            if (try client.takePendingSend()) |reply| {
                defer allocator.free(reply);
                try writeAll(fd, reply);
            }
            consumePrefix(&pending, length);
        }
        if (httpHasBody(response.items) and (!require_ticket or received_ticket != null)) break;
        const n = try readSome(fd, &read_buf);
        if (n == 0) return error.ResponseClosedEarly;
        try pending.appendSlice(allocator, read_buf[0..n]);
    }

    const owned_response = try response.toOwnedSlice(allocator);
    const owned_ticket = received_ticket;
    received_ticket = null;
    return .{
        .response = owned_response,
        .ticket = owned_ticket,
        .ticket_received_ms = ticket_received_ms,
        .http_200_body_ns = http_200_body_ns,
    };
}

fn setTimeout(fd: Socket) !void {
    const timeout = sys.timeval{ .sec = @divTrunc(io_timeout_ms, 1000), .usec = @rem(io_timeout_ms, 1000) * 1000 };
    const recv_rc = sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, @ptrCast(&timeout), @sizeOf(@TypeOf(timeout)));
    const send_rc = sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, @ptrCast(&timeout), @sizeOf(@TypeOf(timeout)));
    if (posix.errno(recv_rc) != .SUCCESS or posix.errno(send_rc) != .SUCCESS) return error.SocketTimeoutFailed;
}

fn closeFd(fd: Socket) void {
    _ = sys.close(fd);
}

fn writeAll(fd: Socket, bytes: []const u8) !void {
    _ = try writeAllCount(fd, bytes);
}

fn writeAllCount(fd: Socket, bytes: []const u8) !usize {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = sys.sendto(fd, bytes[offset..].ptr, bytes.len - offset, posix.MSG.NOSIGNAL, null, 0);
        switch (posix.errno(rc)) {
            .SUCCESS => {
                const amount: usize = @intCast(rc);
                if (amount == 0) return error.ConnectionClosed;
                offset += amount;
            },
            .INTR => {},
            .AGAIN => return error.SocketTimeout,
            else => return error.SocketWriteFailed,
        }
    }
    return offset;
}

fn readSome(fd: Socket, bytes: []u8) !usize {
    while (true) {
        const rc = sys.read(fd, bytes.ptr, bytes.len);
        switch (posix.errno(rc)) {
            .SUCCESS => {
                const amount: usize = @intCast(rc);
                if (amount == 0) return error.ConnectionClosed;
                return amount;
            },
            .INTR => {},
            .AGAIN => return error.SocketTimeout,
            else => return error.SocketReadFailed,
        }
    }
}

fn checkInitialSession(client: *const Client) !void {
    const info = client.sessionInfo() orelse return error.IncompleteHandshake;
    if (info.version != .tls13 or info.group != .x25519mlkem768 or info.proof_source != .x509 or
        info.resumed or info.certificate == null or info.peer_signature == null or
        info.alpn == null or !std.mem.eql(u8, info.alpn.?, alpn_protocol)) return error.InitialSessionMismatch;
}

fn checkResumedSession(client: *const Client) !void {
    const info = client.sessionInfo() orelse return error.IncompleteHandshake;
    if (info.version != .tls13 or info.group != .x25519mlkem768 or info.proof_source != .resumed_psk or
        !info.resumed or info.certificate != null or info.peer_signature != null or
        info.alpn == null or !std.mem.eql(u8, info.alpn.?, alpn_protocol)) return error.ResumedSessionMismatch;
}

fn requireHttp200WithBody(response: []const u8) !void {
    if (!httpHasBody(response)) return error.HttpResponseMissing;
}

fn httpHasBody(response: []const u8) bool {
    const ok = std.mem.startsWith(u8, response, "HTTP/1.0 200 ") or std.mem.startsWith(u8, response, "HTTP/1.1 200 ");
    if (!ok) return false;
    const head_end = std.mem.indexOf(u8, response, "\r\n\r\n") orelse return false;
    return response.len > head_end + 4;
}

fn recordLen(bytes: []const u8) ?usize {
    if (bytes.len < 5) return null;
    const length = 5 + @as(usize, std.mem.readInt(u16, bytes[3..5], .big));
    if (length > max_tls_record) return null;
    return if (bytes.len >= length) length else null;
}

fn consumePrefix(bytes: *std.ArrayList(u8), length: usize) void {
    const remaining = bytes.items.len - length;
    std.mem.copyForwards(u8, bytes.items[0..remaining], bytes.items[length..]);
    bytes.items.len = remaining;
}

fn checkedNowUnixSeconds() ?i64 {
    const millis = platform.realtimeMillisChecked() orelse return null;
    if (millis < 1000) return null;
    return @divTrunc(millis, 1000);
}

fn monotonicNanoseconds() !u64 {
    var ts: sys.timespec = undefined;
    if (posix.errno(sys.clock_gettime(posix.CLOCK.MONOTONIC, &ts)) != .SUCCESS) return error.ClockUnavailable;
    const seconds = std.math.cast(u64, ts.sec) orelse return error.ClockUnavailable;
    const nanoseconds = std.math.cast(u64, ts.nsec) orelse return error.ClockUnavailable;
    if (nanoseconds >= std.time.ns_per_s) return error.ClockUnavailable;
    const whole = std.math.mul(u64, seconds, std.time.ns_per_s) catch return error.ClockUnavailable;
    return std.math.add(u64, whole, nanoseconds) catch return error.ClockUnavailable;
}

fn addMetricBytes(total: u64, amount: usize) !u64 {
    return std.math.add(u64, total, @intCast(amount)) catch return error.HandshakeByteAccountingFailed;
}

fn printBenchmarkMetric(role: []const u8, start_ns: u64, handshake_metrics: HandshakeMetrics, http_200_body_ns: u64) !void {
    if (handshake_metrics.first_flight_bytes == 0 or handshake_metrics.handshake_tls_written_bytes == 0 or
        handshake_metrics.handshake_tls_read_bytes == 0 or http_200_body_ns == 0)
        return error.BenchmarkEvidenceMissing;
    const connect_to_handshake_done_ns = try elapsedNanoseconds(start_ns, handshake_metrics.done_ns);
    const connect_to_http_200_body_ns = try elapsedNanoseconds(start_ns, http_200_body_ns);
    if (connect_to_handshake_done_ns == 0 or connect_to_http_200_body_ns == 0) return error.BenchmarkEvidenceMissing;
    std.debug.print(
        "METRIC {{\"role\":\"{s}\",\"first_flight_bytes\":{d},\"handshake_tls_written_bytes\":{d},\"handshake_tls_read_bytes\":{d},\"post_handshake_read_ahead_bytes\":{d},\"connect_to_handshake_done_ns\":{d},\"connect_to_http_200_body_ns\":{d}}}\n",
        .{
            role,
            handshake_metrics.first_flight_bytes,
            handshake_metrics.handshake_tls_written_bytes,
            handshake_metrics.handshake_tls_read_bytes,
            handshake_metrics.post_handshake_read_ahead_bytes,
            connect_to_handshake_done_ns,
            connect_to_http_200_body_ns,
        },
    );
}

fn elapsedNanoseconds(start: u64, end: u64) !u64 {
    if (end < start) return error.ClockWentBackwards;
    return end - start;
}

fn elapsedMillis(start: i64, now: i64) u64 {
    if (now <= start) return 0;
    return @intCast(now - start);
}

fn wipeAndFree(allocator: std.mem.Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    allocator.free(bytes);
}
