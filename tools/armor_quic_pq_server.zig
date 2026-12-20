// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Short-lived real WebTransport QUIC server for the armor QUIC PQ wire lane.
//! The Python harness performs one direct or Retry handshake, then writes one
//! byte to stdin so this process can join the listener and check final state.

const std = @import("std");
const onyx_server = @import("onyx_server");
const fixture = @import("fixture");

const Ed25519 = std.crypto.sign.Ed25519;
const webtransport = onyx_server.daemon.webtransport_listener;

const Mode = enum { direct, retry };

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const mode = try parseMode(init.minimal.args, allocator);

    const key_pair = try Ed25519.KeyPair.generateDeterministic(@splat(0x38));
    const cert_chain = [_][]const u8{ fixture.leaf, fixture.intermediate };
    var listener = webtransport.WebTransportListener.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = .{ .ed25519 = key_pair },
    }, 0);
    defer listener.deinit();

    try listener.applyQuicPolicy(.{ .group_order = &.{.x25519mlkem768} });
    listener.retry_policy = if (mode == .retry) .always else .never;
    try listener.start(webtransport.loopback_be, 0);
    try writeStdout(init.io, "PORT={d}\n", .{listener.port});

    try waitForPeerSignal(init.io);
    listener.shutdown();

    const stats = &webtransport.quic_stats;
    if (stats.groups[0].load(.acquire) != 1 or
        stats.groups[1].load(.acquire) != 0 or
        stats.resumed_groups[0].load(.acquire) != 0 or
        stats.resumed_groups[1].load(.acquire) != 0 or
        stats.resumptions.load(.acquire) != 0 or
        stats.early_data_accepted.load(.acquire) != 0 or
        stats.early_data_rejected.load(.acquire) != 0)
    {
        return error.UnexpectedHandshakeStats;
    }

    var token_count: usize = 0;
    for (listener.token_replay.valid) |valid| {
        if (valid) token_count += 1;
    }
    const expected_tokens: usize = if (mode == .retry) 1 else 0;
    if (token_count != expected_tokens) return error.UnexpectedRetryTokenCount;

    try writeStdout(init.io, "PASS mode={s} group=4588 full=1 resumed=0 early=0 tokens={d}\n", .{
        @tagName(mode),
        token_count,
    });
}

fn parseMode(args: std.process.Args, allocator: std.mem.Allocator) !Mode {
    var iterator = try std.process.Args.iterateAllocator(args, allocator);
    defer iterator.deinit();
    _ = iterator.next() orelse return error.InvalidArguments;
    const mode = iterator.next() orelse return error.InvalidArguments;
    if (iterator.next() != null) return error.InvalidArguments;
    if (std.mem.eql(u8, mode, "direct")) return .direct;
    if (std.mem.eql(u8, mode, "retry")) return .retry;
    return error.InvalidArguments;
}

fn waitForPeerSignal(io: std.Io) !void {
    var reader_buffer: [1]u8 = undefined;
    var reader = std.Io.File.stdin().readerStreaming(io, &reader_buffer);
    var signal: [1]u8 = undefined;
    const count = try reader.interface.readSliceShort(&signal);
    if (count != signal.len) return error.PeerSignalClosed;
}

fn writeStdout(io: std.Io, comptime format: []const u8, args: anytype) !void {
    var writer_buffer: [128]u8 = undefined;
    var writer = std.Io.File.stdout().writerStreaming(io, &writer_buffer);
    try writer.interface.print(format, args);
    try writer.interface.flush();
}
