// SPDX-License-Identifier: AGPL-3.0-or-later

//! Offline receipt check for one log. Supply the exact leaf and issuer SPKI
//! from a verified path. The caller also retains the latest trusted policy
//! checkpoint and tree head. This command never fetches or publishes data.
const std = @import("std");
const onyx = @import("onyx_server");
const monitor = @import("armor_ct_monitor.zig");
const list = onyx.crypto.ct_log_list;

fn positive(text: []const u8) !u64 {
    if (text.len == 0) return error.InvalidArguments;
    for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidArguments;
    const n = std.fmt.parseInt(u64, text, 10) catch return error.InvalidArguments;
    if (n == 0) return error.InvalidArguments;
    return n;
}

fn checkpoint(text: []const u8) !list.Checkpoint {
    const i = std.mem.indexOfScalar(u8, text, ':') orelse return error.InvalidArguments;
    if (text.len - i - 1 != 64) return error.InvalidArguments;
    var digest: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&digest, text[i + 1 ..]) catch return error.InvalidArguments;
    return .{ .version = try positive(text[0..i]), .payload_sha256 = digest };
}

fn read(init: std.process.Init, path: []const u8, limit: usize) ![]const u8 {
    return std.Io.Dir.cwd().readFileAlloc(init.io, path, init.arena.allocator(), .limited(limit));
}

fn run(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 11 and args.len != 13) return error.InvalidArguments;
    const authority = try read(init, args[1], 4096);
    const compact = try read(init, args[2], list.max_compact_len);
    const retained = try checkpoint(args[3]);
    const host = args[4];
    const max_age = std.math.mul(u64, try positive(args[5]), 1000) catch return error.InvalidArguments;
    const max_der = onyx.crypto.x509.MaxDerLen;
    const leaf = try read(init, args[6], max_der);
    const issuer = try read(init, args[7], max_der);
    const sct_list = try read(init, args[8], max_der);
    const head = try read(init, args[9], 4096);
    const inclusion = try read(init, args[10], 4096);
    const prior = if (args.len == 13) try read(init, args[11], 4096) else null;
    const consistency = if (args.len == 13) try read(init, args[12], 4096) else null;

    const ms = onyx.substrate.platform.realtimeMillisChecked() orelse return error.NoClock;
    if (ms < 1000) return error.NoClock;
    const now = @divTrunc(ms, 1000);
    var verified = try list.verify(init.gpa, compact, .{
        .audience = host,
        .authority_spki_der = authority,
    }, now, retained);
    defer verified.deinit();
    // The operator must install and commit an update before using it here.
    if (!std.meta.eql(verified.checkpoint, retained)) return error.CheckpointRequired;
    const policy = try verified.policy(host, now);
    const result = try monitor.verify(init.gpa, policy, @intCast(ms), max_age, leaf, issuer, sct_list, head, inclusion, prior, consistency);
    const hex = std.fmt.bytesToHex(result.root, .lower);
    var buf: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(&buf, "OK {d} {d} {s}\n", .{ result.tree_size, result.timestamp_ms, &hex });
    try std.Io.File.stdout().writeStreamingAll(init.io, line);
}

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        std.debug.print("REFUSED {s}\n", .{@errorName(err)});
        return 2;
    };
    return 0;
}
