// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Strict DNS-over-TLS transport for resolver lookups.
//!
//! The caller supplies a pinned IP address, the resolver's verified TLS name,
//! and its dedicated DER trust anchors. This module never resolves a hostname
//! or falls back to another transport. It sends one DNS message at a time using
//! RFC 7858's two-byte length prefix on a TLS 1.3 connection negotiated with
//! ALPN `dot` and X25519MLKEM768.

const std = @import("std");
const onyx_server = @import("onyx_server");
const transport = @import("tls_transport.zig");

const Allocator = std.mem.Allocator;
const IpAddress = std.Io.net.IpAddress;
const Stream = transport.PinnedStream;
const tls_client = onyx_server.crypto.tls_client;
const NamedGroup = onyx_server.proto.supported_groups.NamedGroup;

pub const max_dns_message_len: usize = std.math.maxInt(u16);
pub const lookup_timeout_ms: i64 = 10_000;

pub const Client = struct {
    allocator: Allocator,
    io: std.Io,
    connection: transport.PinnedStream,
    tls: tls_client.Client,
    deadline: std.Io.Clock.Timestamp,
    records: transport.RecordReader = .{},
    stream_open: bool = true,
    usable: bool = true,
    busy: bool = false,

    /// Connect directly to `address` and complete a fresh TLS 1.3 handshake.
    /// `hostname` is used for both SNI and certificate hostname verification.
    /// The caller keeps the anchors alive until this client is deinitialized.
    /// Keep this object at its initialized address. Negotiation can create
    /// slices that refer to storage inside the TLS client.
    pub fn init(
        self: *Client,
        allocator: Allocator,
        io: std.Io,
        address: IpAddress,
        hostname: []const u8,
        anchors: []const []const u8,
    ) !void {
        if (hostname.len == 0 or anchors.len == 0 or addressPort(address) == 0 or isUnspecified(address))
            return error.InvalidResolverConfiguration;
        for (anchors) |anchor| if (anchor.len == 0) return error.InvalidResolverConfiguration;

        const deadline = deadlineAfter(io);
        const connection = try transport.connectUntil(io, address, deadline);
        errdefer connection.close();

        const groups = [_]NamedGroup{.x25519mlkem768};
        const alpn = [_][]const u8{"dot"};
        self.* = .{
            .allocator = allocator,
            .io = io,
            .connection = connection,
            .tls = try tls_client.Client.init(allocator, .{
                .server_name = hostname,
                .trust_anchors = anchors,
                .groups = &groups,
                .initial_share_count = groups.len,
                .alpn_protocols = &alpn,
                .now_unix_seconds = wallNow(io),
            }),
            .deadline = deadline,
        };
        errdefer self.tls.deinit();
        errdefer self.records.deinit(allocator);
        try completeHandshake(allocator, io, connection, &self.tls, &self.records, deadline);
    }

    pub fn deinit(self: *Client) void {
        if (self.stream_open) self.finish();
        self.tls.deinit();
        self.records.deinit(self.allocator);
        self.* = undefined;
    }

    fn finish(self: *Client) void {
        defer self.closeStream();
        const alert = self.tls.closeNotify() catch return;
        defer self.allocator.free(alert);
        transport.sendAllUntil(self.io, self.connection, alert, self.deadline) catch {};
    }

    /// Exchange one raw DNS message. The DNS messages do not include the DoT
    /// length prefix. The response is copied into `response` and its byte count
    /// is returned. Calls are serialized; any transport/protocol error closes
    /// this client so an uncertain stream cannot be reused.
    pub fn exchange(self: *Client, query: []const u8, response: []u8) anyerror!usize {
        if (query.len == 0 or query.len > max_dns_message_len) return error.InvalidDnsQueryLength;
        if (!self.usable or !self.stream_open) return error.ConnectionClosed;
        if (self.busy) return error.ConcurrentExchange;

        self.busy = true;
        defer self.busy = false;
        return self.exchangeInner(query, response) catch |err| {
            self.closeStream();
            return err;
        };
    }

    fn exchangeInner(self: *Client, query: []const u8, response: []u8) anyerror!usize {
        const deadline = self.deadline;
        try self.inspectBufferedRecords(deadline, null);

        var frame_header: [2]u8 = undefined;
        try encodeDnsLength(&frame_header, query.len);
        const frame = try self.allocator.alloc(u8, frame_header.len + query.len);
        defer self.allocator.free(frame);
        @memcpy(frame[0..frame_header.len], &frame_header);
        @memcpy(frame[frame_header.len..], query);

        const encrypted = try self.tls.encrypt(frame);
        defer self.allocator.free(encrypted);
        try transport.sendAllUntil(self.io, self.connection, encrypted, deadline);

        var response_frame = ResponseFrame.init(response);
        while (!response_frame.complete) {
            const record = try transport.readRecordUntil(self.allocator, self.io, self.connection, &self.records, deadline) orelse
                return error.ConnectionClosed;
            if (try self.openRecord(record, deadline)) |plain| {
                defer self.allocator.free(plain);
                _ = try response_frame.feed(plain);
            }
        }

        // A response must occupy exactly one DNS frame. Reject extra app data
        // already read from the socket, while still consuming benign TLS
        // post-handshake control records and replying to requested KeyUpdates.
        try self.inspectBufferedRecords(deadline, &response_frame);
        return response_frame.result();
    }

    fn inspectBufferedRecords(self: *Client, deadline: std.Io.Clock.Timestamp, frame: ?*ResponseFrame) anyerror!void {
        while (true) {
            const record = if (try self.records.next()) |ready| ready else blk: {
                if (!self.records.hasPartial()) return;
                break :blk (try transport.readRecordUntil(self.allocator, self.io, self.connection, &self.records, deadline)) orelse
                    return error.ConnectionClosed;
            };
            const data = self.openRecord(record, deadline) catch |err| {
                // A clean shutdown coalesced with the last complete answer
                // must not change its meaning. Never reuse the closed stream.
                if (err == error.EndOfStream and frame != null and frame.?.complete) {
                    self.finish();
                    return;
                }
                return err;
            };
            if (data) |plain| {
                defer self.allocator.free(plain);
                if (frame) |response_frame| {
                    _ = try response_frame.feed(plain);
                } else if (plain.len != 0) {
                    return error.UnexpectedDnsData;
                }
            }
        }
    }

    /// Decrypt one post-handshake TLS record, returning owned application data
    /// or null for a consumed control record.
    fn openRecord(self: *Client, record: []const u8, deadline: std.Io.Clock.Timestamp) anyerror!?[]u8 {
        var plain: ?[]u8 = null;
        const opened = try self.tls.decryptApp(record);
        switch (opened) {
            .application_data => |data| plain = data,
            .control => {},
        }
        errdefer if (plain) |data| self.allocator.free(data);

        if (try self.tls.takePendingSend()) |pending| {
            defer self.allocator.free(pending);
            try transport.sendAllUntil(self.io, self.connection, pending, deadline);
        }
        return plain;
    }

    fn closeStream(self: *Client) void {
        self.usable = false;
        if (self.stream_open) {
            self.connection.close();
            self.stream_open = false;
        }
    }
};

const ResponseFrame = struct {
    output: []u8,
    header: [2]u8 = undefined,
    header_len: usize = 0,
    message_len: ?usize = null,
    payload_len: usize = 0,
    too_small: bool = false,
    complete: bool = false,

    fn init(output: []u8) ResponseFrame {
        return .{ .output = output };
    }

    fn feed(self: *ResponseFrame, bytes: []const u8) error{ EmptyDnsResponse, UnexpectedDnsData }!bool {
        if (self.complete) {
            if (bytes.len != 0) return error.UnexpectedDnsData;
            return true;
        }
        var cursor: usize = 0;
        while (cursor < bytes.len) {
            if (self.header_len < self.header.len) {
                const count = @min(self.header.len - self.header_len, bytes.len - cursor);
                @memcpy(self.header[self.header_len..][0..count], bytes[cursor..][0..count]);
                self.header_len += count;
                cursor += count;
                if (self.header_len != self.header.len) continue;

                const length = std.mem.readInt(u16, &self.header, .big);
                if (length == 0) return error.EmptyDnsResponse;
                self.message_len = length;
                self.too_small = length > self.output.len;
            }

            const length = self.message_len.?;
            const count = @min(length - self.payload_len, bytes.len - cursor);
            if (!self.too_small) @memcpy(self.output[self.payload_len..][0..count], bytes[cursor..][0..count]);
            self.payload_len += count;
            cursor += count;
            if (self.payload_len == length) {
                self.complete = true;
                if (cursor != bytes.len) return error.UnexpectedDnsData;
                return true;
            }
        }
        return false;
    }

    fn result(self: *const ResponseFrame) error{ IncompleteDnsResponse, ResponseBufferTooSmall }!usize {
        if (!self.complete) return error.IncompleteDnsResponse;
        if (self.too_small) return error.ResponseBufferTooSmall;
        return self.message_len.?;
    }
};

fn completeHandshake(
    allocator: Allocator,
    io: std.Io,
    stream: Stream,
    tls: *tls_client.Client,
    records: *transport.RecordReader,
    deadline: std.Io.Clock.Timestamp,
) anyerror!void {
    const hello = try tls.start();
    defer allocator.free(hello);
    try transport.sendAllUntil(io, stream, hello, deadline);

    while (!tls.transportHandshakeDone()) {
        const record = try transport.readRecordUntil(allocator, io, stream, records, deadline) orelse return error.ConnectionClosed;
        const result = tls.feed(record) catch |err| {
            if (tls.takeAlert(err)) |alert| {
                defer allocator.free(alert);
                transport.sendAllUntil(io, stream, alert, deadline) catch {};
            }
            return err;
        };
        switch (result) {
            .need_more => {},
            .bytes_to_send => |bytes| {
                defer allocator.free(bytes);
                try transport.sendAllUntil(io, stream, bytes, deadline);
            },
        }
    }

    if (tls.echRejectionReady()) {
        if (tls.takeAlert(error.EchRejected)) |alert| {
            defer allocator.free(alert);
            transport.sendAllUntil(io, stream, alert, deadline) catch {};
        }
        return error.EchRejected;
    }
    if (tls.pendingBytes().len != 0 or !tls.handshakeDone()) return error.UnexpectedRecord;
    const session = tls.sessionInfo() orelse return error.MissingVerifiedSession;
    if (session.version != .tls13) return error.WrongTlsVersion;
    if (session.group != .x25519mlkem768) return error.WrongKeyExchangeGroup;
    if (session.resumed) return error.ResumptionProhibited;
    if (session.alpn == null or !std.mem.eql(u8, session.alpn.?, "dot")) return error.AlpnNotNegotiated;

    // Handshake records can share a TCP read with post-handshake records.
    // Consume control records, but do not send any DNS until the buffer is
    // clear of unsolicited application data.
    while (true) {
        const record = if (try records.next()) |ready| ready else blk: {
            if (!records.hasPartial()) break :blk null;
            break :blk try transport.readRecordUntil(allocator, io, stream, records, deadline);
        } orelse break;
        const opened = tls.decryptApp(record) catch |err| switch (err) {
            error.EndOfStream => return error.ConnectionClosed,
            else => return err,
        };
        switch (opened) {
            .application_data => |data| {
                defer allocator.free(data);
                if (data.len != 0) return error.UnexpectedDnsData;
            },
            .control => {},
        }
        if (try tls.takePendingSend()) |pending| {
            defer allocator.free(pending);
            try transport.sendAllUntil(io, stream, pending, deadline);
        }
    }
}

fn encodeDnsLength(out: *[2]u8, length: usize) error{InvalidDnsQueryLength}!void {
    if (length == 0 or length > max_dns_message_len) return error.InvalidDnsQueryLength;
    std.mem.writeInt(u16, out, @intCast(length), .big);
}

fn deadlineAfter(io: std.Io) std.Io.Clock.Timestamp {
    return .fromNow(io, .{
        .raw = .fromMilliseconds(lookup_timeout_ms),
        .clock = .awake,
    });
}

fn wallNow(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .real).toSeconds();
}

fn addressPort(address: IpAddress) u16 {
    return switch (address) {
        .ip4 => |ip| ip.port,
        .ip6 => |ip| ip.port,
    };
}

fn isUnspecified(address: IpAddress) bool {
    return switch (address) {
        .ip4 => |ip| std.mem.allEqual(u8, &ip.bytes, 0),
        .ip6 => |ip| std.mem.allEqual(u8, &ip.bytes, 0),
    };
}

test "DoT DNS length prefix uses network order and rejects empty/oversize queries" {
    const testing = std.testing;
    var header: [2]u8 = undefined;
    try encodeDnsLength(&header, 0x1234);
    try testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, &header);
    try testing.expectError(error.InvalidDnsQueryLength, encodeDnsLength(&header, 0));
    try testing.expectError(error.InvalidDnsQueryLength, encodeDnsLength(&header, max_dns_message_len + 1));
}

test "DoT response framing accepts fragments and rejects empty or trailing payload" {
    const testing = std.testing;
    var response: [8]u8 = undefined;
    var frame = ResponseFrame.init(&response);
    try testing.expect(!(try frame.feed(&.{0x00})));
    try testing.expect(try frame.feed(&.{ 0x03, 'a', 'b', 'c' }));
    try testing.expectEqual(@as(usize, 3), try frame.result());
    try testing.expectEqualSlices(u8, "abc", response[0..3]);

    var empty = ResponseFrame.init(&response);
    try testing.expectError(error.EmptyDnsResponse, empty.feed(&.{ 0x00, 0x00 }));
    var trailing = ResponseFrame.init(&response);
    try testing.expectError(error.UnexpectedDnsData, trailing.feed(&.{ 0x00, 0x01, 'x', 'y' }));
}

test "DoT response framing drains oversized responses and reports small output" {
    const testing = std.testing;
    var response: [2]u8 = undefined;
    var frame = ResponseFrame.init(&response);
    try testing.expect(try frame.feed(&.{ 0x00, 0x03, 'a', 'b' }) == false);
    try testing.expect(try frame.feed("c"));
    try testing.expectError(error.ResponseBufferTooSmall, frame.result());

    const expired = std.Io.Clock.Timestamp{ .raw = .zero, .clock = .awake };
    try testing.expectError(error.Timeout, transport.connectUntil(testing.io, .{ .ip4 = .loopback(853) }, expired));
}
