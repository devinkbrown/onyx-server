// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Socket plumbing shared by `armor s_client` and `armor s_server`: TLS record
//! framing over a `std.Io.net.Stream`, send-all, `host:port` parsing, and the
//! fatal-alert send on a failed handshake. No TLS logic lives here — the record
//! layer and handshake belong to `crypto/tls_client.zig` / `tls_server.zig`;
//! this only hands them whole records (RFC 8446 §5.1 framing), the way the
//! daemon's `tls_conn.zig` does.

const std = @import("std");
const onyx_server = @import("onyx_server");
const policy = onyx_server.crypto.tls;
const NamedGroup = onyx_server.proto.supported_groups.NamedGroup;

const Allocator = std.mem.Allocator;
const net = std.Io.net;

/// TLSPlaintext/TLSCiphertext header: type(1) || legacy_version(2) || length(2).
pub const record_header_len: usize = 5;
/// RFC 8446 §5.2: TLSCiphertext.length MUST NOT exceed 2^14 + 256.
pub const max_record_body: usize = (1 << 14) + 256;

pub const Error = error{
    /// A record header declared a body longer than RFC 8446 §5.2 permits.
    RecordOverflow,
    /// The peer closed the TCP stream in the middle of a record.
    TruncatedRecord,
    /// `host:port` could not be parsed.
    BadEndpoint,
};

/// Accumulates stream bytes and yields one complete TLS record at a time.
pub const RecordReader = struct {
    buf: std.ArrayList(u8) = .empty,
    /// Bytes at the front of `buf` already returned to the caller.
    consumed: usize = 0,

    pub fn deinit(self: *RecordReader, gpa: Allocator) void {
        self.buf.deinit(gpa);
        self.* = undefined;
    }

    /// Append freshly-read bytes.
    pub fn push(self: *RecordReader, gpa: Allocator, bytes: []const u8) !void {
        self.compact();
        try self.buf.appendSlice(gpa, bytes);
    }

    /// The next complete record (header included), or null if more bytes are
    /// needed. The slice is valid until the next `push`/`next`.
    pub fn next(self: *RecordReader) Error!?[]const u8 {
        const avail = self.buf.items[self.consumed..];
        if (avail.len < record_header_len) return null;
        const body_len: usize = std.mem.readInt(u16, avail[3..5], .big);
        if (body_len > max_record_body) return error.RecordOverflow;
        const total = record_header_len + body_len;
        if (avail.len < total) return null;
        self.consumed += total;
        return avail[0..total];
    }

    /// True when a partial record is buffered (EOF now would truncate it).
    pub fn hasPartial(self: *const RecordReader) bool {
        return self.buf.items.len > self.consumed;
    }

    fn compact(self: *RecordReader) void {
        if (self.consumed == 0) return;
        const rest = self.buf.items[self.consumed..];
        std.mem.copyForwards(u8, self.buf.items[0..rest.len], rest);
        self.buf.shrinkRetainingCapacity(rest.len);
        self.consumed = 0;
    }
};

/// Read once from `stream` into `scratch`; 0 means orderly EOF.
pub fn readSome(io: std.Io, stream: net.Stream, scratch: []u8) !usize {
    var bufs = [_][]u8{scratch};
    // `Stream.read` does not compile in this std (it destructures
    // ReadResult); the control-data variant with no control buffer is the
    // same recv. Do not mask ConnectionResetByPeer as clean EOF.
    const r = try stream.readWithControl(io, &bufs, &.{});
    return r.data_len;
}

/// Read until one full record is available. Returns null on a clean EOF at a
/// record boundary; EOF mid-record is `error.TruncatedRecord`.
pub fn readRecord(gpa: Allocator, io: std.Io, stream: net.Stream, rr: *RecordReader) !?[]const u8 {
    var scratch: [16 * 1024]u8 = undefined;
    while (true) {
        if (try rr.next()) |rec| return rec;
        const n = try readSome(io, stream, &scratch);
        if (n == 0) {
            if (rr.hasPartial()) return error.TruncatedRecord;
            return null;
        }
        try rr.push(gpa, scratch[0..n]);
    }
}

/// `readRecord` with a deadline: fails with `error.HandshakeTimeout` when no
/// full record has arrived by `deadline_ms` (`std.Io.Clock.awake`
/// milliseconds). Waits with poll(2) rather than SO_RCVTIMEO, which std.Io
/// treats as an impossible EAGAIN. Windows falls back to `readRecord`.
pub fn readRecordBy(gpa: Allocator, io: std.Io, stream: net.Stream, rr: *RecordReader, deadline_ms: i64) !?[]const u8 {
    if (comptime @import("builtin").os.tag == .windows) return readRecord(gpa, io, stream, rr);
    const posix = std.posix;
    var scratch: [16 * 1024]u8 = undefined;
    while (true) {
        if (try rr.next()) |rec| return rec;
        const left = deadline_ms - std.Io.Clock.awake.now(io).toMilliseconds();
        if (left <= 0) return error.HandshakeTimeout;
        var fds = [_]posix.pollfd{.{ .fd = stream.socket.handle, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&fds, @intCast(@min(left, std.math.maxInt(i32)))) == 0) return error.HandshakeTimeout;
        const n = try readSome(io, stream, &scratch);
        if (n == 0) {
            if (rr.hasPartial()) return error.TruncatedRecord;
            return null;
        }
        try rr.push(gpa, scratch[0..n]);
    }
}

pub const PinnedStream = onyx_server.daemon.http_fetch.PinnedStream;

/// Zig 0.17's threaded connect has no timeout implementation.
/// Route literal endpoints through the bounded native connector.
pub fn connectUntil(io: std.Io, address: net.IpAddress, deadline: std.Io.Clock.Timestamp) !PinnedStream {
    return PinnedStream.connect(address, try remainingMs(io, deadline));
}

fn remainingMs(io: std.Io, deadline: std.Io.Clock.Timestamp) error{Timeout}!u31 {
    const left = deadline.durationFromNow(io).raw.toMilliseconds();
    if (left <= 0) return error.Timeout;
    return @intCast(@min(left, std.math.maxInt(u31)));
}

pub fn sendAllUntil(io: std.Io, connection: PinnedStream, bytes: []const u8, deadline: std.Io.Clock.Timestamp) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const timeout_ms = try remainingMs(io, deadline);
        const count = if (comptime @import("builtin").os.tag == .windows)
            try connection.windowsTransfer(true, bytes[offset..], timeout_ms)
        else blk: {
            const slices = [_][]const u8{bytes[offset..]};
            const result = try io.operateTimeout(.{ .net_write = .{
                .socket_handle = connection.stream.socket.handle,
                .data = &slices,
            } }, .{ .deadline = deadline });
            break :blk try result.net_write;
        };
        if (count == 0) return error.ConnectionClosed;
        offset += count;
    }
}

pub fn readRecordUntil(
    allocator: Allocator,
    io: std.Io,
    connection: PinnedStream,
    records: *RecordReader,
    deadline: std.Io.Clock.Timestamp,
) !?[]const u8 {
    var scratch: [16 * 1024]u8 = undefined;
    while (true) {
        const timeout_ms = try remainingMs(io, deadline);
        if (try records.next()) |record| return record;
        const n = if (comptime @import("builtin").os.tag == .windows)
            try connection.windowsTransfer(false, &scratch, timeout_ms)
        else blk: {
            var buffers = [_][]u8{&scratch};
            const result = try io.operateTimeout(.{ .net_read = .{
                .socket_handle = connection.stream.socket.handle,
                .data = &buffers,
            } }, .{ .deadline = deadline });
            break :blk (try result.net_read).data_len;
        };
        if (n == 0) {
            if (records.hasPartial()) return error.TruncatedRecord;
            return null;
        }
        try records.push(allocator, scratch[0..n]);
    }
}

/// Write every byte of `bytes` to `stream`.
pub fn sendAll(io: std.Io, stream: net.Stream, bytes: []const u8) !void {
    var w = stream.writer(io, &.{});
    try w.interface.writeAll(bytes);
    try w.interface.flush();
}

/// Split `host:port` (or `[v6]:port`). The host slice aliases `spec`. Port 0
/// is accepted (an ephemeral listen); `connect` callers reject it.
pub fn splitHostPort(spec: []const u8) Error!struct { host: []const u8, port: u16 } {
    const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return error.BadEndpoint;
    if (colon == 0 or colon + 1 >= spec.len) return error.BadEndpoint;
    var host = spec[0..colon];
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') host = host[1 .. host.len - 1];
    if (host.len == 0) return error.BadEndpoint;
    const port = std.fmt.parseInt(u16, spec[colon + 1 ..], 10) catch return error.BadEndpoint;
    return .{ .host = host, .port = port };
}

/// TCP-connect to `host:port`: IP literals directly, names through the std
/// resolver (which tries every A/AAAA answer).
pub fn connect(io: std.Io, host: []const u8, port: u16) !net.Stream {
    if (net.IpAddress.parse(host, port)) |addr| {
        return addr.connect(io, .{ .mode = .stream });
    } else |_| {}
    const name = try net.HostName.init(host);
    return name.connect(io, port, .{ .mode = .stream });
}

/// Value storage keeps parsed Options movable. The server borrows its slice
/// for the lifetime of the listener, while the client copies at init.
pub const Groups = struct {
    values: [policy.max_groups]NamedGroup = policy.implemented_groups,
    count: usize = policy.default_groups.len,

    pub fn slice(self: *const Groups) []const NamedGroup {
        return self.values[0..self.count];
    }

    pub fn parse(text: []const u8) error{Usage}!Groups {
        var result = Groups{ .count = 0 };
        var it = std.mem.splitScalar(u8, text, ':');
        while (it.next()) |name| {
            if (result.count == result.values.len) return error.Usage;
            result.values[result.count] = groupFromName(name) orelse return error.Usage;
            result.count += 1;
        }
        policy.validateGroups(result.slice()) catch return error.Usage;
        return result;
    }
};

/// CLI-only case-insensitive NamedGroup vocabulary. The daemon's [tls].groups
/// parser continues to use `tls_server.groupFromName` and keeps its historical
/// accepted names unchanged.
pub fn groupFromName(name: []const u8) ?NamedGroup {
    return policy.groupFromName(name);
}

test "armorcli TLS groups preserve order and reject empty or duplicate options" {
    const defaults = Groups{};
    try std.testing.expectEqualSlices(NamedGroup, &policy.default_groups, defaults.slice());
    const list = try Groups.parse("P-256:X25519MLKEM768:X25519");
    try std.testing.expectEqualSlices(NamedGroup, &.{ .secp256r1, .x25519mlkem768, .x25519 }, list.slice());
    for ([_][]const u8{ "", ":", "X25519:", ":P256", "P-256:secp256r1", "x25519::P256", "X448", "P256:X25519:X25519MLKEM768:P256" }) |bad|
        try std.testing.expectError(error.Usage, Groups.parse(bad));
}

test "armorcli group name accepts PQ and hybrid groups case-insensitively" {
    const list = try Groups.parse("x25519mlkem768:x25519:secp256r1:secp256r1mlkem768:secp384r1mlkem1024:mlkem512:mlkem768:mlkem1024");
    try std.testing.expectEqual(@as(usize, 8), list.count);
    try std.testing.expectEqual(NamedGroup.secp256r1mlkem768, list.slice()[3]);
    try std.testing.expectEqual(NamedGroup.secp384r1mlkem1024, list.slice()[4]);
    try std.testing.expectEqual(NamedGroup.mlkem512, list.slice()[5]);
    try std.testing.expectEqual(NamedGroup.mlkem768, list.slice()[6]);
    try std.testing.expectEqual(NamedGroup.mlkem1024, list.slice()[7]);
    try std.testing.expectEqualStrings("SecP256r1MLKEM768", groupName(list.slice()[3].toInt()));
    try std.testing.expectEqualStrings("SecP384r1MLKEM1024", groupName(list.slice()[4].toInt()));
    try std.testing.expectEqualStrings("MLKEM512", groupName(list.slice()[5].toInt()));
    try std.testing.expectEqualStrings("MLKEM768", groupName(list.slice()[6].toInt()));
    try std.testing.expectEqualStrings("MLKEM1024", groupName(list.slice()[7].toInt()));
    try std.testing.expectEqual(NamedGroup.secp256r1mlkem768, groupFromName("SECP256R1MLKEM768").?);
    try std.testing.expectError(error.Usage, Groups.parse("X25519:X25519MLKEM768:P256:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM512:MLKEM768:MLKEM1024:X25519"));
}

pub const max_alpn = 8;

/// Split a comma-separated ALPN list into `storage`. RFC 7301 §3.1: each
/// ProtocolName is 1..255 bytes; empty names are a usage error.
pub fn splitAlpn(text: []const u8, storage: *[max_alpn][]const u8) error{Usage}![]const []const u8 {
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, text, ',');
    while (it.next()) |p| {
        if (p.len == 0 or p.len > 255 or n == storage.len) return error.Usage;
        storage[n] = p;
        n += 1;
    }
    return storage[0..n];
}

/// Display name for a TLS NamedGroup code point (RFC 8446 §4.2.7, RFC 8422,
/// RFC 10024 for the hybrid groups).
pub fn groupName(code: u16) []const u8 {
    return switch (code) {
        0x001d => "X25519",
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x11eb => "SecP256r1MLKEM768",
        0x11ec => "X25519MLKEM768",
        0x11ed => "SecP384r1MLKEM1024",
        else => "unknown",
    };
}

const testing = std.testing;

test "armorcli tls_transport RecordReader frames records and caps length" {
    const gpa = testing.allocator;
    var rr: RecordReader = .{};
    defer rr.deinit(gpa);
    try testing.expect((try rr.next()) == null);
    try rr.push(gpa, &.{ 0x17, 0x03, 0x03, 0x00, 0x02, 0xaa });
    try testing.expect((try rr.next()) == null);
    try testing.expect(rr.hasPartial());
    try rr.push(gpa, &.{ 0xbb, 0x16, 0x03, 0x03, 0x00, 0x00 });
    try testing.expectEqualSlices(u8, &.{ 0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb }, (try rr.next()).?);
    try testing.expectEqualSlices(u8, &.{ 0x16, 0x03, 0x03, 0x00, 0x00 }, (try rr.next()).?);
    try testing.expect(!rr.hasPartial());

    var big: RecordReader = .{};
    defer big.deinit(gpa);
    try big.push(gpa, &.{ 0x17, 0x03, 0x03, 0x41, 0x01 }); // 2^14 + 257
    try testing.expectError(error.RecordOverflow, big.next());
}

test "armorcli tls_transport splitHostPort accepts names, v4, and bracketed v6" {
    const a = try splitHostPort("irc.example:6697");
    try testing.expectEqualStrings("irc.example", a.host);
    try testing.expectEqual(@as(u16, 6697), a.port);
    const b = try splitHostPort("[::1]:443");
    try testing.expectEqualStrings("::1", b.host);
    try testing.expectError(error.BadEndpoint, splitHostPort("noport"));
    try testing.expectEqual(@as(u16, 0), (try splitHostPort("h:0")).port);
    try testing.expectError(error.BadEndpoint, splitHostPort("h:99999"));
    try testing.expectError(error.BadEndpoint, splitHostPort(":1"));
}

test "armorcli tls_transport readSome surfaces ConnectionResetByPeer instead of clean EOF" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    const linux = std.os.linux;

    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    const client = try connect(io, "127.0.0.1", listener.socket.address.getPort());
    defer client.close(io);

    const peer = try listener.accept(io);
    const linger: linux.linger = .{ .onoff = 1, .linger = 0 };
    const rc = linux.setsockopt(
        peer.socket.handle,
        linux.SOL.SOCKET,
        linux.SO.LINGER,
        std.mem.asBytes(&linger),
        @sizeOf(linux.linger),
    );
    try testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(rc));
    peer.close(io);

    var buf: [16]u8 = undefined;
    try testing.expectError(error.ConnectionResetByPeer, readSome(io, client, &buf));
}

test "armorcli pinned stream enforces the read deadline after a fragmented TLS header" {
    const io = testing.io;
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(5), .clock = .awake });
    const connection = try connectUntil(io, listener.socket.address, deadline);
    defer connection.close();
    const peer = try listener.accept(io);
    defer peer.close(io);
    try sendAllUntil(io, connection, "query", deadline);
    var bytes: [5]u8 = undefined;
    var used: usize = 0;
    while (used < bytes.len) {
        const n = try readSome(io, peer, bytes[used..]);
        if (n == 0) return error.ConnectionClosed;
        used += n;
    }
    try testing.expectEqualStrings("query", &bytes);
    try sendAll(io, peer, &.{ 0x16, 0x03 });

    var records: RecordReader = .{};
    defer records.deinit(testing.allocator);
    const short = std.Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromMilliseconds(80), .clock = .awake });
    try testing.expectError(error.Timeout, readRecordUntil(testing.allocator, io, connection, &records, short));
    try testing.expect(records.hasPartial());
}
