// SPDX-License-Identifier: AGPL-3.0-or-later

//! `armor ct-list`: verify a signed CT log list offline and print a one-line
//! JSON decision. No file writes, signing, network or persistence; the
//! operator compare-and-commits the returned checkpoint. Errors propagate to
//! the parent handler, which owns stderr and exit codes.

const std = @import("std");
const common = @import("common.zig");
const onyx_server = @import("onyx_server");
const ct_log_list = onyx_server.crypto.ct_log_list;

pub const max_ct_authority_file_bytes: usize = 4096;

pub const Options = struct {
    list_path: []const u8,
    authority_path: []const u8,
    name: []const u8,
    /// Exactly one of bootstrap (previous == null) or checkpoint is set.
    previous: ?ct_log_list.Checkpoint,
    min_logs: u8 = 1,
};

pub fn usage(out: *common.Writer) common.Writer.Error!void {
    try out.writeAll(
        "usage: armor ct-list -ct-list FILE -ct-authority DER -name NAME " ++
            "(-bootstrap | -ct-checkpoint VERSION:SHA256) [-ct-min-logs N]\n",
    );
}

pub fn parseArgs(args: []const []const u8) common.Error!Options {
    var cur = common.ArgCursor{ .args = args };
    var list_path: ?[]const u8 = null;
    var authority_path: ?[]const u8 = null;
    var name: ?[]const u8 = null;
    var bootstrap = false;
    var checkpoint: ?ct_log_list.Checkpoint = null;
    var min_logs: ?u8 = null;

    while (cur.next()) |flag| {
        if (flag.len == 0) return error.Usage;
        if (std.mem.eql(u8, flag, "-bootstrap")) {
            if (bootstrap) return error.Usage;
            bootstrap = true;
        } else if (std.mem.eql(u8, flag, "-ct-list")) {
            if (list_path != null) return error.Usage;
            list_path = try nonEmpty(try cur.value());
        } else if (std.mem.eql(u8, flag, "-ct-authority")) {
            if (authority_path != null) return error.Usage;
            authority_path = try nonEmpty(try cur.value());
        } else if (std.mem.eql(u8, flag, "-name")) {
            if (name != null) return error.Usage;
            name = try nonEmpty(try cur.value());
        } else if (std.mem.eql(u8, flag, "-ct-checkpoint")) {
            if (checkpoint != null) return error.Usage;
            checkpoint = try parseCtCheckpoint(try cur.value());
        } else if (std.mem.eql(u8, flag, "-ct-min-logs")) {
            if (min_logs != null) return error.Usage;
            min_logs = try parseCtMinLogs(try cur.value());
        } else {
            return error.Usage;
        }
    }

    if (bootstrap == (checkpoint != null)) return error.Usage;
    return .{
        .list_path = list_path orelse return error.Usage,
        .authority_path = authority_path orelse return error.Usage,
        .name = name orelse return error.Usage,
        .previous = checkpoint,
        .min_logs = min_logs orelse 1,
    };
}

pub fn run(gpa: std.mem.Allocator, io: std.Io, opts: Options, out: *common.Writer) !void {
    const compact = try readCtCompactList(gpa, io, opts.list_path);
    defer gpa.free(compact);
    const authority = try readCtAuthority(gpa, io, opts.authority_path);
    defer gpa.free(authority);

    // Sample the clock only after the file reads so validity is judged late.
    const now = common.wallClockSeconds();
    if (now <= 0) return error.ClockRollback;

    var verified = try ct_log_list.verify(gpa, compact, .{
        .authority_spki_der = authority,
        .audience = opts.name,
        .min_distinct_logs = opts.min_logs,
    }, now, opts.previous);
    defer verified.deinit();

    // policy() re-checks audience and validity strictly. Only a verified,
    // genuinely empty list may be reported as a withdrawal.
    const decision: []const u8 = if (verified.policy(opts.name, now)) |_|
        "accept"
    else |err| switch (err) {
        error.PolicyWithdrawn => if (verified.logs.len == 0) "withdraw" else return err,
        else => return err,
    };

    const digest = std.fmt.bytesToHex(verified.checkpoint.payload_sha256, .lower);
    try out.print(
        "{{\"decision\":\"{s}\",\"checkpoint\":\"{d}:{s}\",\"logs\":{d},\"min_distinct_logs\":{d},\"expires\":{d}}}\n",
        .{ decision, verified.checkpoint.version, digest[0..], verified.logs.len, verified.min_distinct_logs, verified.expires },
    );
}

fn nonEmpty(text: []const u8) common.Error![]const u8 {
    if (text.len == 0) return error.Usage;
    return text;
}

pub fn parseCtMinLogs(text: []const u8) common.Error!u8 {
    const n = try parsePositiveDecimalU64(text);
    if (n > onyx_server.crypto.sct_v2.max_logs) return error.Usage;
    return @intCast(n);
}

pub fn parseCtCheckpoint(text: []const u8) common.Error!ct_log_list.Checkpoint {
    const separator = std.mem.indexOfScalar(u8, text, ':') orelse return error.Usage;
    if (std.mem.indexOfScalarPos(u8, text, separator + 1, ':') != null) return error.Usage;
    const version = try parsePositiveDecimalU64(text[0..separator]);
    const digest_text = text[separator + 1 ..];
    if (digest_text.len != 64) return error.Usage;
    var payload_sha256: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&payload_sha256, digest_text) catch return error.Usage;
    return .{ .version = version, .payload_sha256 = payload_sha256 };
}

fn parsePositiveDecimalU64(text: []const u8) common.Error!u64 {
    if (text.len == 0) return error.Usage;
    for (text) |byte| if (byte < '0' or byte > '9') return error.Usage;
    const n = std.fmt.parseInt(u64, text, 10) catch return error.Usage;
    if (n == 0) return error.Usage;
    return n;
}

pub fn readCtCompactList(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const compact = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(ct_log_list.max_compact_len));
    errdefer gpa.free(compact);
    if (compact.len == 0) return error.BadCtListInput;
    for (compact) |byte| if (std.ascii.isWhitespace(byte)) return error.BadCtListInput;
    return compact;
}

pub fn readCtAuthority(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const authority = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_ct_authority_file_bytes));
    errdefer gpa.free(authority);
    if (authority.len == 0) return error.BadCtAuthority;
    return authority;
}

const test_digest = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

test "parseArgs accepts bootstrap form with default min logs" {
    const o = try parseArgs(&.{ "-ct-list", "l.jws", "-ct-authority", "a.der", "-name", "example.test", "-bootstrap" });
    try std.testing.expectEqualStrings("l.jws", o.list_path);
    try std.testing.expectEqualStrings("a.der", o.authority_path);
    try std.testing.expectEqualStrings("example.test", o.name);
    try std.testing.expect(o.previous == null);
    try std.testing.expectEqual(@as(u8, 1), o.min_logs);
}

test "parseArgs accepts checkpoint form and min logs" {
    const o = try parseArgs(&.{
        "-name",          "example.test",      "-ct-authority", "a.der",
        "-ct-checkpoint", "7:" ++ test_digest, "-ct-list",      "l.jws",
        "-ct-min-logs",   "3",
    });
    try std.testing.expectEqual(@as(u64, 7), o.previous.?.version);
    try std.testing.expectEqual(@as(u8, 0x00), o.previous.?.payload_sha256[0]);
    try std.testing.expectEqual(@as(u8, 0xff), o.previous.?.payload_sha256[31]);
    try std.testing.expectEqual(@as(u8, 3), o.min_logs);
}

test "parseArgs requires exactly one of bootstrap or checkpoint" {
    const base = [_][]const u8{ "-ct-list", "l", "-ct-authority", "a", "-name", "n.test" };
    try std.testing.expectError(error.Usage, parseArgs(&base));
    try std.testing.expectError(error.Usage, parseArgs(&(base ++ [_][]const u8{ "-bootstrap", "-ct-checkpoint", "1:" ++ test_digest })));
}

test "parseArgs rejects missing required flags" {
    try std.testing.expectError(error.Usage, parseArgs(&.{}));
    try std.testing.expectError(error.Usage, parseArgs(&.{ "-ct-list", "l", "-ct-authority", "a", "-bootstrap" }));
    try std.testing.expectError(error.Usage, parseArgs(&.{ "-ct-list", "l", "-name", "n.test", "-bootstrap" }));
    try std.testing.expectError(error.Usage, parseArgs(&.{ "-ct-authority", "a", "-name", "n.test", "-bootstrap" }));
}

test "parseArgs rejects duplicate, unknown and empty arguments" {
    const base = [_][]const u8{ "-ct-list", "l", "-ct-authority", "a", "-name", "n.test", "-bootstrap" };
    try std.testing.expectError(error.Usage, parseArgs(&(base ++ [_][]const u8{ "-name", "m.test" })));
    try std.testing.expectError(error.Usage, parseArgs(&(base ++ [_][]const u8{"-bootstrap"})));
    try std.testing.expectError(error.Usage, parseArgs(&(base ++ [_][]const u8{"-bogus"})));
    try std.testing.expectError(error.Usage, parseArgs(&(base ++ [_][]const u8{""})));
    try std.testing.expectError(error.Usage, parseArgs(&.{ "-ct-list", "", "-ct-authority", "a", "-name", "n.test", "-bootstrap" }));
    try std.testing.expectError(error.Usage, parseArgs(&.{ "-ct-list", "l", "-ct-authority", "a", "-name" }));
}

test "parseCtMinLogs bounds" {
    try std.testing.expectEqual(@as(u8, 1), try parseCtMinLogs("1"));
    try std.testing.expectEqual(@as(u8, 24), try parseCtMinLogs("24"));
    try std.testing.expectError(error.Usage, parseCtMinLogs("0"));
    try std.testing.expectError(error.Usage, parseCtMinLogs("25"));
    try std.testing.expectError(error.Usage, parseCtMinLogs("+1"));
    try std.testing.expectError(error.Usage, parseCtMinLogs(""));
}

test "parseCtCheckpoint rejects malformed input" {
    _ = try parseCtCheckpoint("1:" ++ test_digest);
    try std.testing.expectError(error.Usage, parseCtCheckpoint("0:" ++ test_digest));
    try std.testing.expectError(error.Usage, parseCtCheckpoint("1" ++ test_digest));
    try std.testing.expectError(error.Usage, parseCtCheckpoint("1:" ++ test_digest ++ ":2"));
    try std.testing.expectError(error.Usage, parseCtCheckpoint("1:abcd"));
    try std.testing.expectError(error.Usage, parseCtCheckpoint("1:zz" ++ test_digest[2..]));
    try std.testing.expectError(error.Usage, parseCtCheckpoint("x:" ++ test_digest));
}
