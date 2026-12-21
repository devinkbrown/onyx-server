// SPDX-License-Identifier: AGPL-3.0-or-later
// Armor TLS status interop client: one disposable loopback handshake against openssl s_server.
const std = @import("std");
const onyx = @import("onyx_server");
const cli = @import("cli");

const transport = cli.tls_transport;
const tls_client = onyx.crypto.tls_client;
const tls12_client = onyx.crypto.tls12_client;
const http_fetch = onyx.daemon.http_fetch;
const Group = onyx.proto.supported_groups.NamedGroup;

const groups = [_]Group{.x25519mlkem768};
const deadline_ms: i64 = 10_000;
const want_prefix = "HTTP/1.0 200";
const max_input_file_len: usize = 1024 * 1024;

const Done = struct { is13: bool, issuer: u16, http_fetch: bool = false };

pub fn main(init: std.process.Init) void {
    var refused: ?[]const u8 = null;
    const done = run(init, &refused) catch |err| {
        if (refused) |name| {
            std.debug.print("REFUSED {s}\n", .{name});
            std.process.exit(2);
        }
        std.debug.print("ERROR {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    if (done.http_fetch) {
        std.debug.print("HTTP OK 200\n", .{});
    } else {
        std.debug.print("OK {s} {d}\n", .{ if (done.is13) "13" else "12", done.issuer });
    }
}

/// Only certificate policy failures during the handshake count as refusals.
fn mark(err: anyerror, refused: *?[]const u8) anyerror {
    if (err == error.BadCertificate or err == error.CertificateRevoked or
        err == error.BadSct or err == error.InsufficientScts) refused.* = @errorName(err);
    return err;
}

fn readFile(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_input_file_len));
}

fn eqOpt(a: ?[]u8, b: []const u8) bool {
    return if (a) |x| std.mem.eql(u8, x, b) else false;
}

fn run(init: std.process.Init, refused: *?[]const u8) !Done {
    const gpa = init.gpa;
    const io = init.io;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, gpa);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;
    const version = args.next() orelse return error.InvalidArguments;
    const port_s = args.next() orelse return error.InvalidArguments;
    const ca_path = args.next() orelse return error.InvalidArguments;
    const leaf_path = args.next() orelse return error.InvalidArguments;
    const status_path = args.next() orelse return error.InvalidArguments;
    const now_s = args.next() orelse return error.InvalidArguments;
    const issuer_s = args.next() orelse return error.InvalidArguments;
    const suffix = args.next();
    const ct = if (suffix) |value| std.mem.eql(u8, value, "--ct-v2") else false;
    const ct_http = if (suffix) |value| std.mem.eql(u8, value, "--ct-v2-http") else false;
    const v2 = onyx.crypto.sct_v2;
    var logs: [3]v2.Log = undefined;
    var loaded: usize = 0;
    defer for (logs[0..loaded]) |log| gpa.free(log.key_spki_der);
    const ct_policy: ?v2.Policy = if (ct or ct_http) blk: {
        if (!std.mem.eql(u8, version, "13")) return error.InvalidArguments;
        const threshold = try std.fmt.parseInt(u8, args.next() orelse return error.InvalidArguments, 10);
        const oids = [_][]const u8{
            "\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x03",
            "\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x04",
            "\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x05",
        };
        for (&logs, oids, 0..) |*log, oid, i| {
            const path = args.next() orelse return error.InvalidArguments;
            log.* = .{
                .log_id = oid,
                .scheme = if (i == 0) .ecdsa_secp256r1_sha256 else .ed25519,
                .key_spki_der = try readFile(gpa, io, path),
            };
            loaded += 1;
        }
        break :blk .{ .logs = &logs, .min_distinct_logs = threshold };
    } else null;
    const crl_path = if (ct or ct_http) null else suffix;
    const crl_policy = if (crl_path != null) args.next() orelse return error.InvalidArguments else null;
    if (args.next() != null) return error.InvalidArguments;
    const require_crl = if (crl_policy) |policy| blk: {
        if (std.mem.eql(u8, policy, "strict")) break :blk true;
        if (std.mem.eql(u8, policy, "optional")) break :blk false;
        return error.InvalidArguments;
    } else false;

    const is13 = std.mem.eql(u8, version, "13");
    if (!is13 and !std.mem.eql(u8, version, "12")) return error.InvalidArguments;
    if (ct_http and !is13) return error.InvalidArguments;
    const port = std.fmt.parseInt(u16, port_s, 10) catch return error.InvalidArguments;
    if (port == 0) return error.InvalidArguments;
    const now = std.fmt.parseInt(i64, now_s, 10) catch return error.InvalidArguments;
    if (now <= 0) return error.InvalidArguments;
    const issuer = std.fmt.parseInt(u16, issuer_s, 10) catch return error.InvalidArguments;
    if (issuer == 0) return error.InvalidArguments;

    const ca_der = try readFile(gpa, io, ca_path);
    defer gpa.free(ca_der);
    const leaf_der = try readFile(gpa, io, leaf_path);
    defer gpa.free(leaf_der);
    const status: ?[]u8 = if (std.mem.eql(u8, status_path, "-")) null else try readFile(gpa, io, status_path);
    defer if (status) |s| gpa.free(s);
    const crl: ?[]u8 = if (crl_path) |path|
        if (std.mem.eql(u8, path, "-")) null else try readFile(gpa, io, path)
    else
        null;
    defer if (crl) |bytes| gpa.free(bytes);
    const trust = [_][]const u8{ca_der};

    if (ct_http) {
        var request: [128]u8 = undefined;
        const request_bytes = try std.fmt.bufPrint(&request, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", .{});
        const addr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
        const response = http_fetch.getAtAddress(gpa, "localhost", port, true, request_bytes, addr, .{
            .trust_anchors = &trust,
            .require_tls13 = true,
            .require_hybrid_kex = true,
            .require_mldsa = true,
            .ct_v2_policy = ct_policy orelse return error.InvalidArguments,
        }) catch |err| return mark(err, refused);
        defer gpa.free(response);
        if (!std.mem.startsWith(u8, response, want_prefix)) return error.BadResponse;
        return .{ .is13 = true, .issuer = issuer, .http_fetch = true };
    }

    var stream = try transport.connect(io, "127.0.0.1", port);
    defer stream.close(io);
    var rr: transport.RecordReader = .{};
    defer rr.deinit(gpa);
    const deadline = std.Io.Clock.awake.now(io).toMilliseconds() + deadline_ms;

    if (is13) {
        var client = try tls_client.Client.init(gpa, .{
            .server_name = "localhost",
            .require_mldsa = true,
            .ct_v2_policy = ct_policy,
            .grease = false,
            .trust_anchors = &trust,
            .groups = &groups,
            .now_unix_seconds = now,
            .crl = crl,
            .require_crl = require_crl,
        });
        defer client.deinit();
        cli.s_client_cmd.handshake(gpa, io, stream, &client, &rr, .{}) catch |err| {
            if (client.sessionInfo() != null) return error.UnexpectedSession;
            return mark(err, refused);
        };
        const s = client.sessionInfo() orelse return error.NoSession;
        const cert = s.certificate orelse return error.NoCertificate;
        if (s.version != .tls13) return error.WrongVersion;
        if (s.cipher != .tls_aes_128_gcm_sha256) return error.WrongCipher;
        if (s.group != .x25519mlkem768) return error.WrongGroup;
        const sig = s.peer_signature orelse return error.WrongProof;
        if (sig != .mldsa65 or s.proof_source != .x509) return error.WrongProof;
        if (s.resumed or s.hello_retry_request or s.alpn != null) return error.WrongSession;
        if (s.ech_accepted orelse false) return error.WrongSession;
        if (s.early_data_accepted orelse false) return error.WrongSession;
        if (cert.ocsp_stapled != (status != null)) return error.WrongStatus;
        if (cert.presented_count != 1 or cert.issuer_signature_count != 1) return error.WrongIssuer;
        const id = cert.issuer_signature_ids[0] orelse return error.WrongIssuer;
        if (id != issuer) return error.WrongIssuer;
        try exchange(gpa, io, stream, &rr, &client, deadline);
    } else {
        var client = try tls12_client.Client.init(gpa, .{
            .server_name = "localhost",
            .trust_anchors = &trust,
            .now_unix_seconds = now,
            .crl = crl,
            .require_crl = require_crl,
        });
        defer client.deinit();
        {
            const hello = try client.start();
            defer gpa.free(hello);
            try transport.sendAll(io, stream, hello);
        }
        while (!client.handshakeDone()) {
            const rec = try transport.readRecordBy(gpa, io, stream, &rr, deadline) orelse return error.ConnectionClosed;
            const result = client.feed(rec) catch |err| {
                if (client.takeAlert(err)) |alert| {
                    defer gpa.free(alert);
                    transport.sendAll(io, stream, alert) catch {};
                }
                if (client.handshakeDone()) return error.UnexpectedSession;
                return mark(err, refused);
            };
            switch (result) {
                .need_more => {},
                .bytes_to_send => |b| {
                    defer gpa.free(b);
                    try transport.sendAll(io, stream, b);
                },
            }
        }
        if (!client.ems_negotiated or client.resuming) return error.WrongSession;
        if (client.selected_suite != .tls_ecdhe_ecdsa_with_aes_128_gcm_sha256) return error.WrongCipher;
        if (!client.leaf_must_staple) return error.WrongStatus;
        if (status) |st| {
            if (!client.server_signaled_ocsp) return error.WrongStatus;
            if (!eqOpt(client.ocsp_leaf_der, leaf_der)) return error.WrongStatus;
            if (!eqOpt(client.ocsp_issuer_der, ca_der)) return error.WrongStatus;
            if (!eqOpt(client.ocsp_staple, st)) return error.WrongStatus;
            const signature = try onyx.crypto.x509_verify.classifyCertificateSignature(leaf_der, ca_der);
            if (signature.scheme != issuer) return error.WrongIssuer;
        } else if (client.ocsp_staple != null) return error.WrongStatus;
        try exchange(gpa, io, stream, &rr, &client, deadline);
    }
    return .{ .is13 = is13, .issuer = issuer };
}

/// Send a request over the protected channel and require the HTTP/1.0 200 prefix.
fn exchange(gpa: std.mem.Allocator, io: std.Io, stream: anytype, rr: *transport.RecordReader, client: anytype, deadline: i64) !void {
    {
        const req = try client.encrypt("GET / HTTP/1.0\r\n\r\n");
        defer gpa.free(req);
        try transport.sendAll(io, stream, req);
    }
    var got: [want_prefix.len]u8 = undefined;
    var n: usize = 0;
    while (n < got.len) {
        const rec = try transport.readRecordBy(gpa, io, stream, rr, deadline) orelse return error.ConnectionClosed;
        const plain = try client.decrypt(rec);
        defer gpa.free(plain);
        const take = @min(plain.len, got.len - n);
        @memcpy(got[n..][0..take], plain[0..take]);
        n += take;
    }
    if (!std.mem.eql(u8, &got, want_prefix)) return error.BadResponse;
    if (client.closeNotify()) |bye| {
        defer gpa.free(bye);
        transport.sendAll(io, stream, bye) catch {};
    } else |_| {}
}
