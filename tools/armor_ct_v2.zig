// SPDX-License-Identifier: AGPL-3.0-or-later

//! Standalone verifier for the independent RFC 9162 CT v2 interop fixture.

const std = @import("std");
const onyx_server = @import("onyx_server");

const sct_v2 = onyx_server.crypto.sct_v2;
const max_input_file_len: usize = 4 * 1024 * 1024;

const Result = union(enum) {
    accepted: u8,
    refused: []const u8,
};

const Scheme = enum { ecdsa, ed25519 };

pub fn main(init: std.process.Init) void {
    const result = run(init) catch |err| {
        std.debug.print("ERROR {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    switch (result) {
        .accepted => |count| std.debug.print("OK {d}\n", .{count}),
        .refused => |name| {
            std.debug.print("REFUSED {s}\n", .{name});
            std.process.exit(2);
        },
    }
}

fn readFile(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_input_file_len));
}

fn hexDigit(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

fn decodeHex(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    if (text.len == 0 or text.len % 2 != 0 or text.len / 2 > 127) return error.InvalidArguments;
    const out = try allocator.alloc(u8, text.len / 2);
    errdefer allocator.free(out);
    for (0..out.len) |i| {
        const high = hexDigit(text[i * 2]) orelse return error.InvalidArguments;
        const low = hexDigit(text[i * 2 + 1]) orelse return error.InvalidArguments;
        out[i] = (high << 4) | low;
    }
    return out;
}

fn parseScheme(text: []const u8) !sct_v2.Scheme {
    if (std.mem.eql(u8, text, "ecdsa")) return .ecdsa_secp256r1_sha256;
    if (std.mem.eql(u8, text, "ed25519")) return .ed25519;
    return error.InvalidArguments;
}

fn run(init: std.process.Init) !Result {
    const allocator = init.gpa;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;
    const leaf_path = args.next() orelse return error.InvalidArguments;
    const issuer_spki_path = args.next() orelse return error.InvalidArguments;
    const list_path = args.next() orelse return error.InvalidArguments;
    const now_text = args.next() orelse return error.InvalidArguments;
    const quorum_text = args.next() orelse return error.InvalidArguments;
    const carrier = args.next() orelse return error.InvalidArguments;

    const now_ms = std.fmt.parseInt(u64, now_text, 10) catch return error.InvalidArguments;
    if (now_ms == 0) return error.InvalidArguments;
    const quorum = std.fmt.parseInt(u8, quorum_text, 10) catch return error.InvalidArguments;
    if (quorum == 0) return error.InvalidArguments;
    if (!std.mem.eql(u8, carrier, "tls") and !std.mem.eql(u8, carrier, "ocsp") and
        !std.mem.eql(u8, carrier, "both")) return error.InvalidArguments;

    const leaf_der = try readFile(allocator, init.io, leaf_path);
    defer allocator.free(leaf_der);
    const issuer_spki_der = try readFile(allocator, init.io, issuer_spki_path);
    defer allocator.free(issuer_spki_der);
    const list_bytes = try readFile(allocator, init.io, list_path);
    defer allocator.free(list_bytes);

    var logs: std.ArrayList(sct_v2.Log) = .empty;
    defer logs.deinit(allocator);
    var owned_log_ids: std.ArrayList([]u8) = .empty;
    defer {
        for (owned_log_ids.items) |log_id| allocator.free(log_id);
        owned_log_ids.deinit(allocator);
    }
    var owned_spkis: std.ArrayList([]u8) = .empty;
    defer {
        for (owned_spkis.items) |spki| allocator.free(spki);
        owned_spkis.deinit(allocator);
    }

    while (args.next()) |log_id_text| {
        if (logs.items.len >= sct_v2.max_logs) return error.InvalidArguments;
        const scheme_text = args.next() orelse return error.InvalidArguments;
        const spki_path = args.next() orelse return error.InvalidArguments;
        const log_id = try decodeHex(allocator, log_id_text);
        owned_log_ids.append(allocator, log_id) catch |err| {
            allocator.free(log_id);
            return err;
        };
        const key_spki_der = try readFile(allocator, init.io, spki_path);
        owned_spkis.append(allocator, key_spki_der) catch |err| {
            allocator.free(key_spki_der);
            return err;
        };
        try logs.append(allocator, .{
            .log_id = log_id,
            .key_spki_der = key_spki_der,
            .scheme = try parseScheme(scheme_text),
        });
    }

    const sources: sct_v2.Sources = if (std.mem.eql(u8, carrier, "tls")) .{
        .tls = list_bytes,
    } else if (std.mem.eql(u8, carrier, "ocsp")) .{
        .ocsp = list_bytes,
    } else .{
        .tls = list_bytes,
        .ocsp = list_bytes,
    };
    const policy: sct_v2.Policy = .{
        .logs = logs.items,
        .min_distinct_logs = quorum,
    };
    const count = sct_v2.verify(allocator, policy, leaf_der, issuer_spki_der, sources, now_ms) catch |err| {
        return .{ .refused = @errorName(err) };
    };
    return .{ .accepted = count };
}
