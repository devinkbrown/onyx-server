// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Hybrid-required history HTTPS listener handoff, same process.
// Run with:
//   zig test --dep onyx_server -Mroot=tools/armor_history_transfer.zig -Monyx_server=src/root.zig

const std = @import("std");
const builtin = @import("builtin");
const onyx = @import("onyx_server");

const history_http = onyx.daemon.history_http;
const http_fetch = onyx.daemon.http_fetch;
const tls_server = onyx.crypto.tls_server;
const tls_resumption = onyx.crypto.tls_resumption;
const x509_selfsign = onyx.proto.x509_selfsign;
const native_history = onyx.daemon.helix.native_windows_history;
const history_material = native_history.material;

const HttpsListener = history_http.HttpsListener;
const IpAddress = std.Io.net.IpAddress;
const Group = onyx.proto.supported_groups.NamedGroup;

const history_line = "visible history line\n";

/// The HTTP client requires X25519MLKEM768 with either listener profile.
const hybrid_group: Group = .x25519mlkem768;
const hybrid_only_groups = [_]Group{hybrid_group};
const hybrid_fallback_groups = [_]Group{ hybrid_group, .x25519 };
const hybrid_fallback_reversed = [_]Group{ .x25519, hybrid_group };

fn deadline() std.Io.Clock.Timestamp {
    return std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
}

const Fixture = struct {
    certificate: [2048]u8 = undefined,
    chain: [1][]const u8 = undefined,
    key: std.crypto.sign.Ed25519.KeyPair = undefined,
    calls: std.atomic.Value(usize) = .init(0),

    fn init(self: *Fixture) !void {
        try self.initSeed(0x12, 0x12);
    }

    fn initSeed(self: *Fixture, seed: u8, serial: u8) !void {
        self.key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(seed)));
        self.chain[0] = try x509_selfsign.buildSelfSigned(&self.certificate, .{
            .common_name = "history.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{serial},
            .key_pair = self.key,
            .dns_names = &.{"history.test"},
            .is_ca = true,
        });
    }

    fn config(self: *Fixture, groups: []const Group) tls_server.Config {
        return .{
            .cert_chain = &self.chain,
            .signing_key = self.key,
            .groups = groups,
            .alpn_protocols = &.{"http/1.1"},
            .alpn_mismatch_fatal = true,
            .max_early_data_size = 0,
        };
    }

    fn open(self: *Fixture, host: []const u8, groups: []const Group) !HttpsListener {
        return HttpsListener.open(std.testing.allocator, host, 0, self.config(groups), .{ .ptr = self, .readFn = read });
    }

    fn validate(self: *Fixture, groups: []const Group) !void {
        var server = try tls_server.Server.init(std.testing.allocator, self.config(groups));
        defer server.deinit();
    }

    fn read(ptr: *anyopaque, account: []const u8, target: []const u8, out: []u8) error{Denied}!usize {
        const self: *Fixture = @ptrCast(@alignCast(ptr));
        _ = self.calls.fetchAdd(1, .release);
        if (!std.mem.eql(u8, account, "member") or !std.mem.eql(u8, target, "#room")) return error.Denied;
        @memcpy(out[0..history_line.len], history_line);
        return history_line.len;
    }
};

/// Drives the original (stable) address with a hybrid-required, TLS 1.3-only
/// client that trusts nothing except the deterministic fixture leaf.
const Harness = struct {
    fixture: *Fixture,
    addr: IpAddress,
    port: u16,
    expected: usize = 0,

    fn init(fixture: *Fixture, host: []const u8, port: u16) !Harness {
        return .{ .fixture = fixture, .addr = try IpAddress.parse(host, port), .port = port };
    }

    fn fetch(self: *Harness, account: []const u8) ![]u8 {
        var request: [256]u8 = undefined;
        const text = try std.fmt.bufPrint(&request, "GET /history?target=%23room HTTP/1.1\r\nHost: history.test\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n", .{account});
        return http_fetch.getAtAddress(std.testing.allocator, "history.test", self.port, true, text, self.addr, .{
            .require_tls13 = true,
            .require_hybrid_kex = true,
            .trust_anchors = &self.fixture.chain,
            .connect_timeout_ms = 5000,
            .recv_timeout_ms = 5000,
        });
    }

    fn checkBoth(self: *Harness) !void {
        {
            const response = try self.fetch("member");
            defer std.testing.allocator.free(response);
            self.expected += 1;
            try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
            const split = std.mem.indexOf(u8, response, "\r\n\r\n") orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings(history_line, response[split + 4 ..]);
            try std.testing.expectEqual(self.expected, self.fixture.calls.load(.acquire));
        }
        {
            const response = try self.fetch("outsider");
            defer std.testing.allocator.free(response);
            self.expected += 1;
            try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 403 Forbidden\r\n"));
            const split = std.mem.indexOf(u8, response, "\r\n\r\n") orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings("denied\n", response[split + 4 ..]);
            try std.testing.expectEqual(self.expected, self.fixture.calls.load(.acquire));
        }
    }
};

fn dupListener(source: *const HttpsListener) !i32 {
    const rc = std.os.linux.fcntl(@intCast(source.listen_fd), std.os.linux.F.DUPFD_CLOEXEC, 0);
    if (std.posix.errno(rc) != .SUCCESS) return error.TestUnexpectedResult;
    return @intCast(rc);
}

fn refuseLinux(
    host: []const u8,
    source: *HttpsListener,
    carry: *const history_http.Snapshot,
    token: history_http.runtime_pause.Token,
    changed: tls_server.Config,
) !void {
    const fd = try dupListener(source);
    try std.testing.expectError(
        error.ConfigMismatch,
        HttpsListener.initInherited(std.testing.allocator, host, fd, carry, changed, source.reader),
    );
    // The refused duplicate was consumed (closed) by initInherited.
    const probe = std.os.linux.fcntl(fd, std.os.linux.F.GETFD, 0);
    try std.testing.expect(std.posix.errno(probe) == .BADF);
    // The paused source is untouched.
    try std.testing.expect(source.listen_open);
    try std.testing.expectEqualDeep(carry.*, try source.capturePaused(token));
}

fn materialBase(config: tls_server.Config) tls_server.Config {
    var base = config;
    base.cert_chain = &.{};
    base.signing_key = null;
    base.ecdsa_p256_signing_key = null;
    base.rsa_signing_key = null;
    base.ocsp_staple = &.{};
    base.ticket_key = null;
    base.previous_ticket_key = null;
    return base;
}

fn ownedMaterial(config: tls_server.Config) !history_material.Owned {
    const allocator = std.testing.allocator;
    const encoded = try history_material.encodeSnapshot(allocator, config);
    defer history_material.freeEncoded(allocator, encoded);
    return history_material.decodeOwned(allocator, encoded);
}

fn refuseWindows(
    host: []const u8,
    source: *HttpsListener,
    carry: *const history_http.Snapshot,
    token: history_http.runtime_pause.Token,
    candidate_config: tls_server.Config,
) !void {
    const process: usize = @intFromPtr(std.os.windows.GetCurrentProcess());
    const pid = std.os.windows.GetCurrentProcessId();

    var prepared = try native_history.prepareSource(.{ .owner = source, .carry = carry, .pause_token = token }, process, pid);
    defer prepared.deinit();
    var received = (try native_history.receive(&prepared.body, pid)) orelse return error.TestUnexpectedResult;
    defer received.deinit();

    var restored = try received.tlsConfig(candidate_config, null);
    if (candidate_config.replay_guard != null) restored.replay_guard = candidate_config.replay_guard;

    try std.testing.expectError(
        error.ConfigMismatch,
        HttpsListener.initTransferred(std.testing.allocator, host, &received.transfer, &received.carry, restored, source.reader),
    );
    try std.testing.expect(received.transfer.consumed);
    try std.testing.expect(source.listen_open);
    try std.testing.expectEqualDeep(carry.*, try source.capturePaused(token));
}

fn refuseCandidate(
    host: []const u8,
    source: *HttpsListener,
    carry: *const history_http.Snapshot,
    token: history_http.runtime_pause.Token,
    config: tls_server.Config,
) !void {
    if (comptime builtin.os.tag == .windows) {
        var owned = try ownedMaterial(config);
        defer owned.deinit();
        try refuseWindows(host, source, carry, token, owned.tlsConfig(materialBase(config)));
    } else {
        try refuseLinux(host, source, carry, token, config);
    }
}

fn serveAdopted(
    source: *HttpsListener,
    source_open: *bool,
    adopted: *HttpsListener,
    harness: *Harness,
) !void {
    try std.testing.expect(adopted.thread == null);
    try std.testing.expect(adopted.runtime_worker.view == null);
    try std.testing.expectEqual(source.port, adopted.port);
    try adopted.prepareColdResources(std.testing.io);

    // Close the parked source before the adopted owner starts accepting.
    source.shutdown();
    source_open.* = false;

    try adopted.spawn();
    try harness.checkBoth();
}

fn runProfile(host: []const u8, groups: []const Group) !void {
    var fixture: Fixture = .{};
    try fixture.init();
    var replacement = Fixture{};
    try replacement.initSeed(0x34, 0x34);
    try replacement.validate(groups);
    try std.testing.expect(!std.mem.eql(u8, fixture.chain[0], replacement.chain[0]));
    try std.testing.expect(!std.mem.eql(u8, &fixture.key.public_key.toBytes(), &replacement.key.public_key.toBytes()));

    var source = try fixture.open(host, groups);
    var source_open = true;
    defer if (source_open) source.shutdown();
    try source.prepareColdResources(std.testing.io);
    try source.spawn();

    var harness = try Harness.init(&fixture, host, source.port);
    try harness.checkBoth();

    const token = try source.requestPause(1);
    try source.awaitPaused(token, deadline());
    const carry = try source.capturePaused(token);

    var changed = source.tls_config;
    changed.groups = &.{.x25519};
    try refuseCandidate(host, &source, &carry, token, changed);
    changed = source.tls_config;
    changed.alpn_mismatch_fatal = false;
    try refuseCandidate(host, &source, &carry, token, changed);
    try refuseCandidate(host, &source, &carry, token, replacement.config(groups));
    var refused_guard: tls_resumption.ReplayGuard = .{};
    changed = source.tls_config;
    changed.replay_guard = &refused_guard;
    try refuseCandidate(host, &source, &carry, token, changed);
    if (groups.len == 2) {
        changed = source.tls_config;
        changed.groups = &hybrid_fallback_reversed;
        try refuseCandidate(host, &source, &carry, token, changed);
    }
    try std.testing.expectEqualDeep(carry, try source.capturePaused(token));

    try source.resumePaused(token);
    try harness.checkBoth();

    const next = try source.requestPause(2);
    try source.awaitPaused(next, deadline());
    const carry2 = try source.capturePaused(next);

    if (comptime builtin.os.tag == .linux) {
        const fd = try dupListener(&source);
        var adopted = try HttpsListener.initInherited(std.testing.allocator, host, fd, &carry2, source.tls_config, source.reader);
        defer adopted.shutdown();
        return serveAdopted(&source, &source_open, &adopted, &harness);
    }

    const process: usize = @intFromPtr(std.os.windows.GetCurrentProcess());
    const pid = std.os.windows.GetCurrentProcessId();
    var adopted_owned = try ownedMaterial(source.tls_config);
    defer adopted_owned.deinit();

    // The decoded HXHL material and transfer frame stay live through shutdown.
    var prepared = try native_history.prepareSource(.{ .owner = &source, .carry = &carry2, .pause_token = next }, process, pid);
    defer prepared.deinit();
    const immutable = prepared.body;
    var received = (try native_history.receive(&prepared.body, pid)) orelse return error.TestUnexpectedResult;
    defer received.deinit();
    const material_config = adopted_owned.tlsConfig(materialBase(source.tls_config));
    const restored = try received.tlsConfig(material_config, null);

    var adopted = try HttpsListener.initTransferred(std.testing.allocator, host, &received.transfer, &received.carry, restored, source.reader);
    defer adopted.shutdown();
    try std.testing.expect(received.transfer.consumed);
    try std.testing.expectEqual(immutable, prepared.body);
    try serveAdopted(&source, &source_open, &adopted, &harness);
}

test "hybrid and hybrid-first history HTTPS listener handoff over IPv4 and IPv6 loopback" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .windows) return error.SkipZigTest;
    for ([_][]const u8{ "127.0.0.1", "::1" }) |host| {
        try runProfile(host, &hybrid_only_groups);
        try runProfile(host, &hybrid_fallback_groups);
    }
}
