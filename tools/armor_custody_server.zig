// SPDX-License-Identifier: AGPL-3.0-or-later

//! One loopback TLS 1.3 connection with the next-major provider. This
//! executable accepts public certificates and a private socketpair endpoint.
//! The signer verifies the credential and retains exclusive ownership of
//! the private key and CRL state. The TLS engine verifies the returned proof.

const std = @import("std");
const onyx = @import("onyx_server");
const transport = @import("tls_transport");
const wire = @import("armor_custody_protocol.zig");
const mixed_listener = @import("armor_mixed_listener.zig");
const Scheme = onyx.proto.tls_signature_scheme.SignatureScheme;
const Server = onyx.crypto.tls_server;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const net = Io.net;

pub const ArmorTlsV2ServerIdentity = struct {
    const Phase = enum { ready, pinned, retried, signing, signed, closed };

    channel: *const wire.Channel,
    configured: Scheme,
    certs: [1][]const u8,
    issuer: []const u8,
    deadline: u64,
    hash_len: usize = 0,
    phase: Phase = .ready,

    pub fn scheme(self: *const ArmorTlsV2ServerIdentity) Scheme {
        return self.configured;
    }

    pub fn select(self: *ArmorTlsV2ServerIdentity, name: []const u8, len: usize, retry: bool) !void {
        errdefer self.cancel();
        if (wire.nowMs() >= self.deadline) return error.DeadlineExpired;
        if (!std.mem.eql(u8, name, "localhost")) return error.ServerNameMismatch;
        if (retry) {
            if (self.phase != .pinned or self.hash_len != len) return error.RetrySelectionChanged;
            self.phase = .retried;
            return;
        }
        if (self.phase != .ready) return error.AlreadySelected;
        try wire.requestPin(self.channel, self.configured, self.certs[0], self.issuer, len, self.deadline);
        self.hash_len = len;
        self.phase = .pinned;
    }

    fn available(self: *const ArmorTlsV2ServerIdentity) bool {
        return (self.phase == .pinned or self.phase == .retried) and wire.nowMs() < self.deadline;
    }

    pub fn chain(self: *const ArmorTlsV2ServerIdentity) []const []const u8 {
        return if (self.available()) &self.certs else &.{};
    }

    pub fn directIssuer(self: *const ArmorTlsV2ServerIdentity) []const u8 {
        return if (self.available()) self.issuer else &.{};
    }

    pub fn sign(self: *ArmorTlsV2ServerIdentity, digest: []const u8, out: []u8) !usize {
        errdefer self.cancel();
        if (!self.available() or digest.len != self.hash_len) return error.SigningUnavailable;
        // Once the digest might have reached the signer, no second request
        // is permitted, even after a transport or response error.
        self.phase = .signing;
        const n = try wire.requestProof(self.channel, self.configured, digest, out, self.deadline);
        self.phase = .signed;
        return n;
    }

    pub fn cancel(self: *ArmorTlsV2ServerIdentity) void {
        const previous = self.phase;
        self.phase = .closed;
        switch (previous) {
            .ready, .pinned, .retried => {
                const limit = @min(self.deadline, wire.nowMs() +| 20);
                wire.sendCancel(self.channel, limit) catch {};
            },
            .signing, .signed, .closed => {},
        }
    }
};

fn emit(io: Io, comptime format: []const u8, args: anytype) !void {
    var buf: [256]u8 = undefined;
    var writer = Io.File.stdout().writerStreaming(io, &buf);
    try writer.interface.print(format, args);
    try writer.interface.flush();
}

fn accept(listener: *net.Server, signer_fd: i32, limit: u64) !net.Stream {
    const posix = std.posix;
    const linux = std.os.linux;
    const fd = listener.socket.handle;
    const flags = linux.fcntl(fd, posix.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS or
        linux.errno(linux.fcntl(fd, posix.F.SETFL, flags | posix.SOCK.NONBLOCK)) != .SUCCESS)
        return error.ListenerFailed;
    return acceptNonblocking(listener, signer_fd, limit);
}

/// Accept from a listener that was already nonblocking. This entry never
/// writes shared open-file status flags, which is required for inherited fds.
fn acceptNonblocking(listener: *net.Server, signer_fd: i32, limit: u64) !net.Stream {
    const posix = std.posix;
    const linux = std.os.linux;
    const fd = listener.socket.handle;
    var fds = [_]posix.pollfd{
        .{ .fd = listener.socket.handle, .events = posix.POLL.IN, .revents = 0 },
        .{ .fd = signer_fd, .events = posix.POLL.IN, .revents = 0 },
    };
    while (true) {
        const left = limit -| wire.nowMs();
        if (left == 0) return error.AcceptTimeout;
        // Recompute the remaining budget on interruption or stale readiness.
        const ready = linux.poll(&fds, fds.len, @intCast(@min(left, std.math.maxInt(i32))));
        switch (linux.errno(ready)) {
            .INTR => continue,
            .SUCCESS => {},
            else => return error.ListenerFailed,
        }
        if (ready == 0 or wire.nowMs() >= limit) return error.AcceptTimeout;
        // The signer cannot send anything else before the first selection.
        if (fds[1].revents != 0) return error.SignerUnavailable;
        if (fds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL) != 0)
            return error.ListenerFailed;
        if (fds[0].revents & posix.POLL.IN == 0) continue;
        var address: linux.sockaddr.in = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        const rc = linux.accept4(fd, @ptrCast(&address), &len, posix.SOCK.CLOEXEC);
        switch (linux.errno(rc)) {
            .INTR, .AGAIN, .CONNABORTED => continue,
            .SUCCESS => {},
            else => return error.ListenerFailed,
        }
        const client_fd: i32 = @intCast(rc);
        errdefer _ = linux.close(client_fd);
        if (wire.nowMs() >= limit) return error.AcceptTimeout;
        if (len != @sizeOf(linux.sockaddr.in) or address.family != linux.AF.INET)
            return error.ListenerFailed;
        return .{ .socket = .{
            .handle = client_fd,
            .address = .{ .ip4 = .{
                .bytes = @bitCast(address.addr),
                .port = std.mem.bigToNative(u16, address.port),
            } },
        } };
    }
}

const WorkerOptions = struct {
    inherited_listener: ?mixed_listener.Options = null,
    echo_count: u8 = 1,
};

fn parseWorkerOptions(signer_fd: i32, trailing: []const []const u8) !WorkerOptions {
    if (trailing.len == 0) return .{};
    if ((trailing.len != 3 and trailing.len != 5) or !std.mem.eql(u8, trailing[0], "--listener"))
        return error.InvalidArguments;

    const listener = try mixed_listener.Options.parseCanonical(trailing[1], trailing[2]);
    if (listener.fd == signer_fd) return error.InvalidArguments;

    var result: WorkerOptions = .{ .inherited_listener = listener };
    if (trailing.len == 5) {
        if (!std.mem.eql(u8, trailing[3], "--echo-count")) return error.InvalidArguments;
        result.echo_count = try parseEchoCount(trailing[4]);
    }
    return result;
}

fn parseEchoCount(text: []const u8) error{InvalidArguments}!u8 {
    if (text.len == 0 or text[0] == '0') return error.InvalidArguments;
    for (text) |byte| if (byte < '0' or byte > '9') return error.InvalidArguments;
    const count = std.fmt.parseInt(u8, text, 10) catch return error.InvalidArguments;
    if (count == 0 or count > 8) return error.InvalidArguments;
    return count;
}

fn serve(gpa: Allocator, io: Io, stream: transport.PinnedStream, provider: *ArmorTlsV2ServerIdentity, echo_count: u8) !void {
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(10), .clock = .awake });
    provider.deadline = @min(provider.deadline, wire.nowMs() +| 10_000);
    var engine = try Server.Next.init(gpa, .{
        .cert_chain = &.{},
        .enforce_cert_signature_algorithms = true,
        .groups = &.{.x25519mlkem768},
        .alpn_protocols = &.{"irc"},
        .enable_session_tickets = false,
        .max_early_data_size = 0,
    }, provider);
    defer engine.deinit();
    var records: transport.RecordReader = .{};
    defer records.deinit(gpa);
    while (!engine.handshakeDone()) {
        const record = try transport.readRecordUntil(gpa, io, stream, &records, deadline) orelse
            return error.ConnectionClosed;
        const response = engine.feed(record) catch |err| {
            if (engine.takeAlert(err)) |alert| {
                defer gpa.free(alert);
                transport.sendAllUntil(io, stream, alert, deadline) catch {};
            }
            return err;
        };
        switch (response) {
            .need_more => {},
            .bytes_to_send => |flight| {
                defer gpa.free(flight);
                if (wire.nowMs() >= provider.deadline) return error.DeadlineExpired;
                try transport.sendAllUntil(io, stream, flight, deadline);
            },
        }
    }
    if (provider.phase != .signed or wire.nowMs() >= provider.deadline) return error.UnverifiedHandshake;
    if (!std.mem.eql(u8, engine.selected_alpn orelse "", "irc")) return error.AlpnNotNegotiated;
    const echoed = try echo(gpa, io, stream, &engine, &records, echo_count);
    try emit(io, "PASS scheme={s} hrr={s} generation=A echoed={d}\n", .{
        @tagName(provider.configured), if (engine.hrr_sent) "true" else "false", echoed,
    });
}

fn echo(gpa: Allocator, io: Io, stream: transport.PinnedStream, engine: *Server.Server, records: *transport.RecordReader, echo_count: u8) !usize {
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(10), .clock = .awake });
    var total: usize = 0;
    var completed: u8 = 0;
    while (completed < echo_count) {
        if (try engine.takePendingSend()) |pending| {
            defer gpa.free(pending);
            try transport.sendAllUntil(io, stream, pending, deadline);
        }
        const record = try transport.readRecordUntil(gpa, io, stream, records, deadline) orelse {
            if (echo_count > 1) return error.IncompleteEcho;
            return error.ConnectionClosed;
        };
        const plain = engine.decrypt(record) catch |err| {
            if (err == error.TlsAlert and engine.peer_alert != null and
                engine.peer_alert.?.description == .close_notify)
            {
                if (echo_count == 1) break;
                return error.IncompleteEcho;
            }
            return err;
        };
        defer gpa.free(plain);
        if (plain.len == 0) continue;
        const encrypted = try engine.encrypt(plain);
        defer gpa.free(encrypted);
        try transport.sendAllUntil(io, stream, encrypted, deadline);
        total = try std.math.add(usize, total, plain.len);
        completed += 1;
    }
    const close = try engine.closeNotify();
    defer gpa.free(close);
    try transport.sendAllUntil(io, stream, close, deadline);
    return total;
}

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        std.debug.print("armor_custody_server: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const limit = wire.nowMs() +| 30_000;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, gpa);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;
    const fd = try wire.parseFd(args.next() orelse return error.InvalidArguments);
    const scheme = try wire.parseScheme(args.next() orelse return error.InvalidArguments);
    const issuer_path = args.next() orelse return error.InvalidArguments;
    const leaf_path = args.next() orelse return error.InvalidArguments;
    var trailing: [5][]const u8 = undefined;
    var trailing_len: usize = 0;
    while (args.next()) |arg| {
        if (trailing_len == trailing.len) return error.InvalidArguments;
        trailing[trailing_len] = arg;
        trailing_len += 1;
    }
    const worker_options = try parseWorkerOptions(fd, trailing[0..trailing_len]);

    var channel = try wire.Channel.init(fd);
    defer channel.close();
    const issuer = try wire.readCertificate(gpa, io, issuer_path);
    defer gpa.free(issuer);
    const leaf = try wire.readCertificate(gpa, io, leaf_path);
    defer gpa.free(leaf);
    try wire.expectReady(&channel, scheme, leaf, issuer, limit);
    var provider: ArmorTlsV2ServerIdentity = .{
        .channel = &channel,
        .configured = scheme,
        .certs = .{leaf},
        .issuer = issuer,
        .deadline = limit,
    };
    defer provider.cancel();

    const stream = if (worker_options.inherited_listener) |options| inherited: {
        var listener = try mixed_listener.adoptNonblocking(options);
        var listener_open = true;
        defer if (listener_open) listener.deinit(io);
        const port = listener.socket.address.getPort();
        try emit(io, "LISTENING 127.0.0.1:{d}\n", .{port});
        const accepted = try acceptNonblocking(&listener, fd, @min(limit, wire.nowMs() +| 10_000));
        errdefer accepted.close(io);
        listener.deinit(io);
        listener_open = false;
        try emit(io, "ACCEPTED 127.0.0.1:{d}\n", .{port});
        break :inherited accepted;
    } else local: {
        const loopback: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
        var listener = try loopback.listen(io, .{});
        defer listener.deinit(io);
        try emit(io, "LISTENING 127.0.0.1:{d}\n", .{listener.socket.address.getPort()});
        break :local try accept(&listener, fd, @min(limit, wire.nowMs() +| 10_000));
    };
    defer stream.close(io);
    try serve(gpa, io, .{ .stream = stream }, &provider, worker_options.echo_count);
}

test "custody worker listener options reject aliases, malformed forms and trailing args" {
    const t = std.testing;
    try t.expectEqual(@as(u8, 1), (try parseWorkerOptions(5, &.{})).echo_count);
    const inherited = try parseWorkerOptions(5, &.{ "--listener", "6", "6690" });
    try t.expectEqual(@as(i32, 6), inherited.inherited_listener.?.fd);
    try t.expectEqual(@as(u8, 1), inherited.echo_count);

    const invalid_cases = [_][]const []const u8{
        &.{"--listener"},
        &.{ "--listener", "6" },
        &.{ "--listener", "06", "6690" },
        &.{ "--listener", "6", "06690" },
        &.{ "--listener", "5", "6690" },
        &.{ "--listener", "6", "6690", "--listener", "7", "6690" },
        &.{ "--listener", "6", "6690", "unexpected" },
        &.{ "--listener", "6", "6690", "--echo-count" },
        &.{ "--listener", "6", "6690", "--echo-count", "2", "tail" },
        &.{ "--listener", "6", "6690", "--unknown", "2" },
    };
    for (invalid_cases) |args|
        try t.expectError(error.InvalidArguments, parseWorkerOptions(5, args));
}

test "custody worker echo count accepts only canonical values one through eight" {
    const t = std.testing;
    for (1..9) |count| {
        var text: [1]u8 = .{@intCast('0' + count)};
        try t.expectEqual(@as(u8, @intCast(count)), try parseEchoCount(&text));
    }
    const invalid_counts = [_][]const u8{ "", "0", "01", "9", "10", "+1", "1x" };
    for (invalid_counts) |text|
        try t.expectError(error.InvalidArguments, parseEchoCount(text));
    const options = try parseWorkerOptions(5, &.{ "--listener", "6", "6690", "--echo-count", "8" });
    try t.expectEqual(@as(u8, 8), options.echo_count);
}

test "custody HRR retains one selection and cancels on any change" {
    const t = std.testing;
    // A retry must validate the pin locally, even with IPC unavailable.
    const pinned: ArmorTlsV2ServerIdentity = .{
        .channel = &.{},
        .configured = .mldsa65,
        .certs = .{"leaf"},
        .issuer = "issuer",
        .deadline = wire.nowMs() + 2000,
        .hash_len = 32,
        .phase = .pinned,
    };
    var identity = pinned;
    try identity.select("localhost", 32, true);
    try t.expectEqualSlices(u8, "leaf", identity.chain()[0]);
    try t.expectEqualSlices(u8, "issuer", identity.directIssuer());
    try t.expectError(error.RetrySelectionChanged, identity.select("localhost", 32, true));
    try t.expect(identity.chain().len == 0 and identity.directIssuer().len == 0);
    identity = pinned;
    try t.expectError(error.ServerNameMismatch, identity.select("other", 32, true));
    try t.expectEqual(.closed, identity.phase);
    identity = pinned;
    try t.expectError(error.RetrySelectionChanged, identity.select("localhost", 48, true));
    try t.expectEqual(.closed, identity.phase);
    identity = pinned;
    identity.deadline = wire.nowMs();
    try t.expectError(error.DeadlineExpired, identity.select("localhost", 32, true));
    try t.expectEqual(.closed, identity.phase);
    identity.cancel();
    try t.expectEqual(.closed, identity.phase);

    identity = pinned;
    const digest: [32]u8 = @splat(0);
    var proof: [std.crypto.sign.mldsa.MLDSA65.Signature.encoded_length]u8 = undefined;
    try t.expectError(error.InvalidDescriptor, identity.sign(&digest, &proof));
    try t.expectEqual(.closed, identity.phase);
    try t.expectError(error.SigningUnavailable, identity.sign(&digest, &proof));
    try t.expect(identity.chain().len == 0 and identity.directIssuer().len == 0);
}
