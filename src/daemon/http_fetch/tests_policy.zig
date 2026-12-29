// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Regression tests retained from the outbound HTTP implementation.

const std = @import("std");
const posix = std.posix;
const tls_client = @import("../../crypto/tls_client.zig");
const sct_v2 = @import("../../crypto/sct_v2.zig");
const net = std.Io.net;
const Options = @import("contracts.zig").Options;
const parseUrl = @import("url.zig").parseUrl;
const endpointHost = @import("url.zig").endpointHost;
const getAtAddress = @import("client.zig").getAtAddress;
const getTls12 = @import("tls_exchange.zig").getTls12;

test "parseUrl splits scheme/host/port/path with defaults" {
    const u = try parseUrl("https://feeds.bbci.co.uk/news/rss.xml");
    try std.testing.expect(u.tls);
    try std.testing.expectEqualStrings("feeds.bbci.co.uk", u.host);
    try std.testing.expectEqual(@as(u16, 443), u.port);
    try std.testing.expectEqualStrings("/news/rss.xml", u.path);

    const p = try parseUrl("http://wttr.in");
    try std.testing.expect(!p.tls);
    try std.testing.expectEqual(@as(u16, 80), p.port);
    try std.testing.expectEqualStrings("/", p.path);

    const q = try parseUrl("http://example.com:8080/a/b?c=d");
    try std.testing.expectEqual(@as(u16, 8080), q.port);
    try std.testing.expectEqualStrings("/a/b?c=d", q.path);

    const v6 = try parseUrl("https://[2001:db8::1]:8443/health");
    try std.testing.expectEqualStrings("[2001:db8::1]", v6.host);
    try std.testing.expectEqualStrings("2001:db8::1", endpointHost(v6.host));
    try std.testing.expectEqual(@as(u16, 8443), v6.port);
    try std.testing.expectEqualStrings("/health", v6.path);
    try std.testing.expectError(error.BadUrl, parseUrl("https://[not-ipv6]:8443/"));
    try std.testing.expectError(error.BadUrl, parseUrl("https://[::1]extra/"));
    try std.testing.expectError(error.BadUrl, parseUrl("https://[::1]:0/"));

    try std.testing.expectError(error.BadUrl, parseUrl("ftp://nope"));
}

test "http_fetch Options default CT and CRL policy is fail-open" {
    const opts = Options{};
    try std.testing.expectEqual(@as(usize, 0), opts.ct_logs.len);
    try std.testing.expect(!opts.enforce_sct);
    try std.testing.expectEqual(@as(u8, 0), opts.require_sct);
    try std.testing.expect(opts.crl == null);
    try std.testing.expect(!opts.require_crl);
    try std.testing.expect(!opts.windows_chain_policy);
}

test "http_fetch required Windows chain policy rejects insecure transport options" {
    const addr = try net.IpAddress.parse("127.0.0.1", 443);
    const options: Options = .{ .windows_chain_policy = true, .insecure_skip_verify = true };
    try std.testing.expectError(error.BadCertificate, getAtAddress(
        std.testing.allocator,
        "example.com",
        443,
        true,
        "GET / HTTP/1.1\r\n\r\n",
        addr,
        options,
    ));
    try std.testing.expectError(error.BadCertificate, getAtAddress(
        std.testing.allocator,
        "example.com",
        443,
        false,
        "GET / HTTP/1.1\r\n\r\n",
        addr,
        .{ .windows_chain_policy = true },
    ));
}

test "GAP-K6 CRL and CT callers pass DER and the fetch defaults stay fail-open" {
    const opts = Options{};
    try std.testing.expect(opts.crl == null);
    try std.testing.expect(!opts.require_crl);
    try std.testing.expectEqual(@as(u8, 0), opts.require_sct);
    try std.testing.expectEqual(@as(usize, 0), opts.ct_logs.len);
    const url = try parseUrl("http://crl.example/leaf.crl");
    try std.testing.expectEqualStrings("crl.example", url.host);
    try std.testing.expectEqualStrings("/leaf.crl", url.path);
}

test "http_fetch TLS minimums exclude plaintext, insecure verification and compatibility retries" {
    const addr = try net.IpAddress.parse("127.0.0.1", 443);
    const a = std.testing.allocator;
    try std.testing.expect(!(Options{}).requiresTls13());
    try std.testing.expectEqual(@as(@TypeOf((Options{}).proof_service), .http), (Options{}).proof_service);
    const acme = Options{ .require_tls13 = true, .proof_service = .acme };
    try std.testing.expectEqual(@as(@TypeOf(acme.proof_service), .acme), acme.proof_service);
    try std.testing.expectError(error.ProtocolVersion, getTls12(a, undefined, "acme.example", "", acme));
    for ([_]Options{
        .{ .require_tls13 = true },
        .{ .require_hybrid_kex = true },
        .{ .require_mldsa = true },
        .{ .require_mldsa_issuers = true },
        .{ .require_hybrid_kex = true, .require_mldsa = true, .require_mldsa_issuers = true },
    }) |options| {
        var connected = true;
        var opts = options;
        opts.connect_established = &connected;
        try std.testing.expect(opts.requiresTls13());
        try opts.validateTransport(true);
        try std.testing.expectError(error.ProtocolVersion, getTls12(a, undefined, "localhost", "", opts));
        try std.testing.expectError(error.BadCertificate, getAtAddress(a, "localhost", 443, false, "", addr, opts));
        try std.testing.expect(!connected);
        opts.insecure_skip_verify = true;
        try std.testing.expectError(error.BadCertificate, getAtAddress(a, "localhost", 443, true, "", addr, opts));
        try std.testing.expect(!connected);
    }
    try std.testing.expectError(error.InsufficientScts, (Options{ .require_sct = 1 }).validateTransport(true));
    try std.testing.expectError(error.InsufficientScts, (Options{ .enforce_sct = true }).validateTransport(true));
}

// SubjectPublicKeyInfo for the RFC 8032 section 7.1 test 1 Ed25519 public key.
const test_ct_v2_spki = [_]u8{
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3,
    0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};
const test_ct_v2_logs = [_]sct_v2.Log{.{
    .log_id = &.{ 0x2b, 6, 1, 4, 1, 97 },
    .key_spki_der = &test_ct_v2_spki,
    .scheme = .ed25519,
}};
const test_ct_v2_policy = sct_v2.Policy{ .logs = &test_ct_v2_logs };

test "http_fetch CT v2 policy is off by default and malformed pins fail before connection" {
    const addr = try net.IpAddress.parse("127.0.0.1", 443);
    const a = std.testing.allocator;
    try std.testing.expect((Options{}).ct_v2_policy == null);
    try std.testing.expect(!(Options{}).requiresTls13());
    try (Options{}).validateTransport(false);

    var connected = true;
    const bad: Options = .{ .ct_v2_policy = .{ .logs = &.{} }, .connect_established = &connected };
    try std.testing.expectError(error.BadSct, bad.validateTransport(true));
    try std.testing.expectError(error.BadSct, getTls12(a, undefined, "localhost", "", bad));
    try std.testing.expectError(error.BadSct, getAtAddress(a, "localhost", 443, true, "", addr, bad));
    try std.testing.expect(!connected);
}

test "http_fetch valid CT v2 policy excludes plaintext, insecure verification and TLS 1.2" {
    const addr = try net.IpAddress.parse("127.0.0.1", 443);
    const a = std.testing.allocator;
    var connected = true;
    var opts: Options = .{ .ct_v2_policy = test_ct_v2_policy, .connect_established = &connected };
    try std.testing.expect(opts.requiresTls13());
    try opts.validateTransport(true);
    try std.testing.expectError(error.ProtocolVersion, getTls12(a, undefined, "localhost", "", opts));
    try std.testing.expectError(error.BadCertificate, opts.validateTransport(false));
    try std.testing.expectError(error.BadCertificate, getAtAddress(a, "localhost", 443, false, "", addr, opts));
    try std.testing.expect(!connected);
    opts.insecure_skip_verify = true;
    try std.testing.expectError(error.BadCertificate, opts.validateTransport(true));
    try std.testing.expectError(error.BadCertificate, getAtAddress(a, "localhost", 443, true, "", addr, opts));
    try std.testing.expect(!connected);
}

test "http_fetch CT v1 and v2 policies are checked independently" {
    const v2 = test_ct_v2_policy;
    try (Options{ .ct_v2_policy = v2 }).validateTransport(true);
    try std.testing.expectError(error.InsufficientScts, (Options{ .ct_v2_policy = v2, .require_sct = 1 }).validateTransport(true));
    try std.testing.expectError(error.InsufficientScts, (Options{ .ct_v2_policy = v2, .enforce_sct = true }).validateTransport(true));
    try std.testing.expectError(error.BadSct, (Options{ .ct_v2_policy = .{ .logs = &.{} } }).validateTransport(true));
    // v1 is evaluated first; v1 settings do not satisfy or disable v2.
    try std.testing.expectError(error.InsufficientScts, (Options{ .ct_v2_policy = .{ .logs = &.{} }, .require_sct = 1 }).validateTransport(true));
    try std.testing.expect((Options{ .require_sct = 1 }).ct_v2_policy == null);
}

test "http_fetch managed CT v2 requires a current policy before resolution and connect" {
    const managed = @import("../../crypto/ct_log_store.zig");
    const Checkpoint = @import("../../crypto/ct_log_list.zig").Checkpoint;
    const Never = struct {
        fn persist(_: *anyopaque, _: ?Checkpoint, _: Checkpoint) error{CheckpointUnavailable}!void {
            unreachable;
        }
    };
    var connected = true;
    var store = managed.Store.init(std.testing.allocator, .{
        .authority_spki_der = "",
        .audience = "localhost",
    }, null, .{ .context = &connected, .compareAndCommit = Never.persist });
    defer store.deinit();
    const addr = try net.IpAddress.parse("127.0.0.1", 443);
    var opts: Options = .{ .ct_v2_store = &store, .connect_established = &connected };
    try std.testing.expect(opts.requiresTls13());
    try std.testing.expectError(error.BadCertificate, opts.validateTransport(false));
    try std.testing.expectError(error.ProtocolVersion, getTls12(std.testing.allocator, undefined, "localhost", "", opts));
    try std.testing.expectError(error.BadSct, @import("client.zig").get(std.testing.allocator, "localhost", 443, true, "", opts));
    try std.testing.expect(!connected);
    connected = true;
    try std.testing.expectError(error.BadSct, getAtAddress(std.testing.allocator, "localhost", 443, true, "", addr, opts));
    try std.testing.expect(!connected);
    opts.insecure_skip_verify = true;
    try std.testing.expectError(error.BadCertificate, opts.validateTransport(true));
    opts.insecure_skip_verify = false;
    opts.ct_v2_policy = test_ct_v2_policy;
    try std.testing.expectError(error.BadSct, opts.validateTransport(true));
    try std.testing.expectError(error.BadSct, opts.ctV2Policy("localhost", 10));
}

test "http_fetch egress SSRF policy blocks loopback/private/reserved and getAtAddress fails before connect" {
    const egress_policy = @import("egress_policy.zig");
    try std.testing.expect(egress_policy.isDisallowedEgressAddr(try net.IpAddress.parse("127.0.0.1", 443)));
    try std.testing.expect(egress_policy.isDisallowedEgressAddr(try net.IpAddress.parse("10.0.0.5", 443)));
    try std.testing.expect(egress_policy.isDisallowedEgressAddr(try net.IpAddress.parse("169.254.169.254", 80)));
    try std.testing.expect(egress_policy.isDisallowedEgressAddr(try net.IpAddress.parse("192.168.1.1", 443)));
    try std.testing.expect(egress_policy.isDisallowedEgressAddr(try net.IpAddress.parse("::1", 443)));
    try std.testing.expect(egress_policy.isDisallowedEgressAddr(try net.IpAddress.parse("fd00::1", 443)));
    try std.testing.expect(!egress_policy.isDisallowedEgressAddr(try net.IpAddress.parse("93.184.216.34", 443)));
    try std.testing.expect(!egress_policy.isDisallowedEgressAddr(try net.IpAddress.parse("2001:4860::1", 443)));

    var connected = true;
    const opts: Options = .{ .reject_private_ips = true, .connect_established = &connected };
    try std.testing.expectError(error.DisallowedEgressAddress, getAtAddress(
        std.testing.allocator,
        "internal.example",
        80,
        false,
        "GET / HTTP/1.1\r\n\r\n",
        try net.IpAddress.parse("127.0.0.1", 80),
        opts,
    ));
    try std.testing.expect(!connected);
}
