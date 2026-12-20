// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `armor ciphers` — enumerate what the Armor TLS stack actually negotiates.
//! Print group and signature offers from the same policy as the engines.
//! Distinguish default client offers from opt-in ML-DSA verification.

const std = @import("std");
const onyx_server = @import("onyx_server");
const common = @import("common.zig");
const report = @import("tls_report.zig");

const tls = onyx_server.crypto.tls;

const Writer = common.Writer;

pub fn usage(w: *Writer) Writer.Error!void {
    try w.writeAll(
        \\usage: armor ciphers [-json]
        \\  List allowed TLS 1.3 and 1.2 suites, TLS 1.3 groups and signature
        \\  offers. ML-DSA verification is opt-in. Use -json for numeric IDs.
        \\
    );
}

pub const Format = enum { text, json };

pub fn parseArgs(args: []const []const u8) common.Error!Format {
    if (args.len == 0) return .text;
    if (args.len == 1 and std.mem.eql(u8, args[0], "-json")) return .json;
    return error.Usage;
}

pub fn run(format: Format, out: *Writer) !void {
    if (format == .json) return report.writeCatalog(out);
    inline for (.{ tls.ProtocolVersion.tls13, tls.ProtocolVersion.tls12 }) |version| {
        try out.print("{s} cipher suites:\n", .{@tagName(version)});
        const info = @typeInfo(tls.CipherSuite).@"enum";
        inline for (info.field_names, info.field_values) |name, value| {
            const suite: tls.CipherSuite = @fromBackingInt(@intCast(value));
            if (tls.isAllowed(version, suite)) {
                try out.print("  0x{x:0>4} {s}\n", .{ @as(u16, @intCast(value)), name });
            }
        }
    }

    try out.writeAll("TLS 1.3 key exchange groups (default offer order):\n");
    for (tls.default_groups) |g| {
        try out.print("  0x{x:0>4} {s}\n", .{ g.toInt(), @tagName(g) });
    }

    try out.writeAll("signature schemes (default TLS 1.3 client offer, including certificates):\n");
    for (tls.default_signature_schemes) |scheme|
        try out.print("  0x{x:0>4} {s}\n", .{ scheme.toInt(), @tagName(scheme) });
    try out.writeAll("signature verification only (s_client -require-mldsa, s_server -allow-mldsa-client-cert):\n");
    for (tls.mldsa_schemes) |scheme|
        try out.print("  0x{x:0>4} {s}\n", .{ scheme.toInt(), @tagName(scheme) });
}

// ===========================================================================
// Tests
// ===========================================================================

const testing = std.testing;

test "armorcli ciphers JSON preserves policy ordering and keeps ML-DSA verification separate" {
    try testing.expectError(error.Usage, parseArgs(&.{"-unknown"}));
    try testing.expectError(error.Usage, parseArgs(&.{ "-json", "-json" }));
    var aw = Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    try run(try parseArgs(&.{"-json"}), &aw.writer);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, aw.written(), .{});
    defer parsed.deinit();
    const catalog = parsed.value.object;
    try testing.expectEqual(@as(i64, 1), catalog.get("schema_version").?.integer);
    try testing.expectEqual(@as(usize, 3), catalog.get("tls13_suites").?.array.items.len);
    try testing.expectEqual(@as(usize, 6), catalog.get("tls12_suites").?.array.items.len);
    inline for (.{
        .{ "tls13_groups", tls.default_groups },
        .{ "default_signature_schemes", tls.default_signature_schemes },
        .{ "mldsa_verification_schemes", tls.mldsa_schemes },
    }) |list| {
        const items = catalog.get(list[0]).?.array.items;
        try testing.expectEqual(list[1].len, items.len);
        for (items, list[1]) |entry, expected| {
            try testing.expectEqual(@as(i64, expected.toInt()), entry.object.get("id").?.integer);
            try testing.expect(entry.object.get("name").?.string.len > 0);
        }
    }
}

test "armorcli ciphers reflects the hardened allow-list, no legacy suites" {
    var aw = Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    try run(.text, &aw.writer);
    const got = aw.written();

    // The three TLS 1.3 suites and the 1.2 ECDHE-GCM set are present.
    try testing.expect(std.mem.indexOf(u8, got, "tls_aes_128_gcm_sha256") != null);
    try testing.expect(std.mem.indexOf(u8, got, "tls_chacha20_poly1305_sha256") != null);
    try testing.expect(std.mem.indexOf(u8, got, "tls_ecdhe_ecdsa_with_aes_256_gcm_sha384") != null);

    // Deliberately-cut legacy never leaks into the listing.
    try testing.expect(std.mem.indexOf(u8, got, "cbc") == null);
    try testing.expect(std.mem.indexOf(u8, got, "rc4") == null);
    try testing.expect(std.mem.indexOf(u8, got, "ccm") == null);
    try testing.expect(std.mem.indexOf(u8, got, "tls_rsa_with") == null);

    const opt_in = std.mem.indexOf(u8, got, "s_client -require-mldsa") orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, got[0..opt_in], "mldsa") == null);
    try testing.expect(std.mem.indexOf(u8, got[opt_in..], "0x0905 mldsa65") != null);
    // PQ hybrid group and the signature schemes are listed.
    try testing.expect(std.mem.indexOf(u8, got, "x25519mlkem768") != null);
    try testing.expect(std.mem.indexOf(u8, got, "ed25519") != null);
    try testing.expect(std.mem.indexOf(u8, got, "ecdsa_secp256r1_sha256") != null);
}
