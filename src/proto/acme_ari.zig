// SPDX-License-Identifier: AGPL-3.0-or-later
//! RFC 9773 ACME Renewal Information helpers: certificate identifiers,
//! suggestedWindow parsing, RFC 3339 timestamps and Retry-After handling.
//! Pure functions only: no network, no filesystem, no scheduling.

const std = @import("std");
const x509 = @import("../crypto/x509.zig");

pub const max_body_bytes: usize = 16 * 1024;
pub const min_retry_seconds: u32 = 60;
pub const max_retry_seconds: u32 = 86400;

pub const Window = struct { start: i64, end: i64 };

/// Builds base64url(AKI keyIdentifier) ++ "." ++ base64url(serial INTEGER content octets).
pub fn certId(out: []u8, aki: []const u8, serial_der_content: []const u8) ![]const u8 {
    if (aki.len < 1 or aki.len > 64) return error.InvalidAki;
    try validateSerial(serial_der_content);
    const enc = std.base64.url_safe_no_pad.Encoder;
    const a = enc.calcSize(aki.len);
    const s = enc.calcSize(serial_der_content.len);
    const total = a + 1 + s;
    if (out.len < total) return error.NoSpaceLeft;
    _ = enc.encode(out[0..a], aki);
    out[a] = '.';
    _ = enc.encode(out[a + 1 .. total], serial_der_content);
    return out[0..total];
}

fn validateSerial(v: []const u8) !void {
    if (v.len < 1 or v.len > 20) return error.InvalidSerial;
    if (v[0] & 0x80 != 0) return error.InvalidSerial; // negative or missing 00 sign octet
    if (v[0] == 0) {
        if (v.len == 1) return error.InvalidSerial; // zero
        if (v[1] & 0x80 == 0) return error.InvalidSerial; // non-minimal (also rejects all zero)
    }
}

/// Zig can also decode a byte slice from an array of integers. ARI
/// timestamps and directory URLs specifically require JSON strings.
pub const JsonString = struct {
    bytes: []const u8,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !JsonString {
        if (try source.peekNextTokenType() != .string) return error.UnexpectedToken;
        return .{ .bytes = try std.json.innerParse([]const u8, allocator, source, options) };
    }
};

const Body = struct {
    suggestedWindow: struct {
        start: JsonString,
        end: JsonString,
    },
};

pub fn parseWindow(allocator: std.mem.Allocator, json: []const u8) !Window {
    if (json.len > max_body_bytes) return error.BodyTooLarge;
    const parsed = try std.json.parseFromSlice(Body, allocator, json, .{
        .ignore_unknown_fields = true,
        .duplicate_field_behavior = .@"error",
    });
    defer parsed.deinit();
    const start = try parseRfc3339(parsed.value.suggestedWindow.start.bytes);
    const end = try parseRfc3339(parsed.value.suggestedWindow.end.bytes);
    if (end <= start) return error.InvalidWindow;
    return .{ .start = start, .end = end };
}

fn gtime(buf: *const [15]u8) !i64 {
    return x509.generalizedTimeToEpoch(buf) catch error.InvalidTime;
}

/// Parses RFC 3339 into epoch seconds. A non-zero fraction rounds up to the next second.
pub fn parseRfc3339(s: []const u8) !i64 {
    if (s.len < 20) return error.InvalidTime;
    if (s[4] != '-' or s[7] != '-' or s[13] != ':' or s[16] != ':') return error.InvalidTime;
    if (s[10] != 'T' and s[10] != 't') return error.InvalidTime;

    var buf: [15]u8 = undefined;
    @memcpy(buf[0..4], s[0..4]);
    @memcpy(buf[4..6], s[5..7]);
    @memcpy(buf[6..8], s[8..10]);
    @memcpy(buf[8..10], s[11..13]);
    @memcpy(buf[10..12], s[14..16]);
    @memcpy(buf[12..14], s[17..19]);
    buf[14] = 'Z';
    for (buf[0..14]) |c| {
        if (!std.ascii.isDigit(c)) return error.InvalidTime;
    }

    var i: usize = 19;
    var round_up: i64 = 0;
    if (s[i] == '.') {
        i += 1;
        const begin = i;
        while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {
            if (s[i] != '0') round_up = 1;
        }
        const n = i - begin;
        if (n < 1 or n > 9) return error.InvalidTime;
        if (i >= s.len) return error.InvalidTime;
    }

    var offset: i64 = 0;
    switch (s[i]) {
        'Z', 'z' => if (i + 1 != s.len) return error.InvalidTime,
        '+', '-' => {
            if (s.len != i + 6 or s[i + 3] != ':') return error.InvalidTime;
            const hh = try twoDigitsIn(s[i + 1 .. i + 3], 23);
            const mm = try twoDigitsIn(s[i + 4 .. i + 6], 59);
            offset = @as(i64, hh) * 3600 + @as(i64, mm) * 60;
            if (s[i] == '-') offset = -offset;
        },
        else => return error.InvalidTime,
    }

    const base = try gtime(&buf);
    return base - offset + round_up;
}

fn twoDigitsIn(b: []const u8, max: u8) !u8 {
    if (b.len != 2 or !std.ascii.isDigit(b[0]) or !std.ascii.isDigit(b[1])) return error.InvalidTime;
    const v = (b[0] - '0') * 10 + (b[1] - '0');
    if (v > max) return error.InvalidTime;
    return v;
}

const weekdays = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

/// Parses a Retry-After header (delta-seconds or IMF-fixdate) into a clamped delay.
pub fn retryAfter(value: []const u8, now: i64) !u32 {
    const t = std.mem.trim(u8, value, " \t");
    if (t.len == 0) return error.InvalidRetryAfter;

    const all_digits = for (t) |c| {
        if (!std.ascii.isDigit(c)) break false;
    } else true;
    if (all_digits) {
        var n: u64 = 0;
        for (t) |c| n = @min(n * 10 + (c - '0'), @as(u64, 1) << 32);
        return clampDelay(@intCast(n));
    }

    if (t.len != 29) return error.InvalidRetryAfter;
    if (t[3] != ',' or t[4] != ' ' or t[7] != ' ' or t[11] != ' ' or t[16] != ' ' or
        t[19] != ':' or t[22] != ':' or t[25] != ' ' or !std.mem.eql(u8, t[26..29], "GMT"))
        return error.InvalidRetryAfter;

    const month = for (months, 0..) |m, idx| {
        if (std.mem.eql(u8, t[8..11], m)) break idx;
    } else return error.InvalidRetryAfter;
    const wday = for (weekdays, 0..) |w, idx| {
        if (std.mem.eql(u8, t[0..3], w)) break idx;
    } else return error.InvalidRetryAfter;

    var buf: [15]u8 = undefined;
    @memcpy(buf[0..4], t[12..16]);
    buf[4] = '0' + @as(u8, @intCast((month + 1) / 10));
    buf[5] = '0' + @as(u8, @intCast((month + 1) % 10));
    @memcpy(buf[6..8], t[5..7]);
    @memcpy(buf[8..10], t[17..19]);
    @memcpy(buf[10..12], t[20..22]);
    @memcpy(buf[12..14], t[23..25]);
    buf[14] = 'Z';
    const epoch = x509.generalizedTimeToEpoch(&buf) catch return error.InvalidRetryAfter;

    const days = @divFloor(epoch, 86400);
    const actual: usize = @intCast(@mod(days + 4, 7)); // 1970-01-01 was a Thursday
    if (actual != wday) return error.InvalidRetryAfter;

    return clampDelay(epoch -| now);
}

fn clampDelay(secs: i64) u32 {
    return @intCast(std.math.clamp(secs, @as(i64, min_retry_seconds), @as(i64, max_retry_seconds)));
}

fn isError(result: anytype) bool {
    _ = result catch return true;
    return false;
}

test "certId RFC 9773 example and exact capacity" {
    const aki = [_]u8{ 0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4 };
    const serial = [_]u8{ 0x00, 0x87, 0x65, 0x43, 0x21 };
    const expected = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE";
    var exact: [expected.len]u8 = undefined;
    try std.testing.expectEqualStrings(expected, try certId(&exact, &aki, &serial));
    var small: [expected.len - 1]u8 = undefined;
    try std.testing.expectError(error.NoSpaceLeft, certId(&small, &aki, &serial));
}

test "certId bounds" {
    var out: [256]u8 = undefined;
    const aki: [64]u8 = @splat(0x01);
    const aki65: [65]u8 = @splat(0x01);
    try std.testing.expectError(error.InvalidAki, certId(&out, &.{}, &.{0x01}));
    try std.testing.expectError(error.InvalidAki, certId(&out, &aki65, &.{0x01}));
    _ = try certId(&out, &aki, &.{0x01});
    _ = try certId(&out, &.{0x01}, &.{ 0x00, 0x80 });

    try std.testing.expectError(error.InvalidSerial, certId(&out, &.{0x01}, &.{}));
    try std.testing.expectError(error.InvalidSerial, certId(&out, &.{0x01}, &.{0x00}));
    try std.testing.expectError(error.InvalidSerial, certId(&out, &.{0x01}, &.{ 0x00, 0x00 }));
    try std.testing.expectError(error.InvalidSerial, certId(&out, &.{0x01}, &.{0x87}));
    try std.testing.expectError(error.InvalidSerial, certId(&out, &.{0x01}, &.{ 0x00, 0x01 }));

    var s20: [20]u8 = @splat(0x11);
    _ = try certId(&out, &.{0x01}, &s20);
    s20[0] = 0x00;
    s20[1] = 0x90;
    _ = try certId(&out, &.{0x01}, &s20);
    const s21: [21]u8 = @splat(0x11);
    try std.testing.expectError(error.InvalidSerial, certId(&out, &.{0x01}, &s21));
}

test "parseRfc3339 zones and fractions" {
    try std.testing.expectEqual(@as(i64, 0), try parseRfc3339("1970-01-01T00:00:00Z"));
    try std.testing.expectEqual(@as(i64, 1), try parseRfc3339("1970-01-01t00:00:01z"));
    try std.testing.expectEqual(@as(i64, 0), try parseRfc3339("1970-01-01T01:00:00+01:00"));
    try std.testing.expectEqual(@as(i64, 0), try parseRfc3339("1969-12-31T23:00:00-01:00"));
    try std.testing.expectEqual(@as(i64, -1800), try parseRfc3339("1970-01-01T00:00:00+00:30"));
    try std.testing.expectEqual(@as(i64, 0), try parseRfc3339("1970-01-01T00:00:00.000Z"));
    try std.testing.expectEqual(@as(i64, 1), try parseRfc3339("1970-01-01T00:00:00.1Z"));
    try std.testing.expectEqual(@as(i64, 1), try parseRfc3339("1970-01-01T00:00:00.000000001Z"));
    try std.testing.expectEqual(@as(i64, 1), try parseRfc3339("1970-01-01T00:00:00.123456789+00:00"));
    try std.testing.expectEqual(@as(i64, 0), try parseRfc3339("1970-01-01T00:00:00.000000000-00:00"));
}

test "parseRfc3339 rejects malformed" {
    const bad = [_][]const u8{
        "",
        "1970-01-01T00:00:00",
        "1970-01-01T00:00:00+0100",
        "1970-01-01T00:00:00+24:00",
        "1970-01-01T00:00:00+01:60",
        "1970-01-01T00:00:00+1:00",
        "1970-01-01T00:00:00.Z",
        "1970-01-01T00:00:00.1234567890Z",
        "1970-01-01T00:00:00.",
        "1970-01-01T00:00:00.5",
        "1970-13-01T00:00:00Z",
        "1970-02-30T00:00:00Z",
        "1970-01-01T24:00:00Z",
        "1970-01-01 00:00:00Z",
        "1970-01-01T00:00:00Zx",
        "19a0-01-01T00:00:00Z",
        "1970-01-01T00:00:0 Z",
        "1970/01/01T00:00:00Z",
    };
    for (bad) |s| {
        try std.testing.expect(isError(parseRfc3339(s)));
    }
}

test "parseWindow positive, unknown fields and rejects" {
    const a = std.testing.allocator;
    const ok =
        \\{"suggestedWindow":{"start":"2021-01-03T00:00:00Z","end":"2021-01-04T00:00:00+00:00"},
        \\ "explanationURL":"https://example.invalid/why","other":[1,2]}
    ;
    const w = try parseWindow(a, ok);
    try std.testing.expectEqual(@as(i64, 86400), w.end - w.start);

    const frac = try parseWindow(a,
        \\{"suggestedWindow":{"start":"2021-01-03T00:00:00.5Z","end":"2021-01-03T00:00:02Z"}}
    );
    try std.testing.expectEqual(@as(i64, 1), frac.end - frac.start);

    try std.testing.expectError(error.InvalidWindow, parseWindow(a,
        \\{"suggestedWindow":{"start":"2021-01-04T00:00:00Z","end":"2021-01-03T00:00:00Z"}}
    ));
    try std.testing.expectError(error.InvalidWindow, parseWindow(a,
        \\{"suggestedWindow":{"start":"2021-01-03T00:00:00Z","end":"2021-01-03T00:00:00Z"}}
    ));
    try std.testing.expectError(error.InvalidTime, parseWindow(a,
        \\{"suggestedWindow":{"start":"nope","end":"2021-01-03T00:00:00Z"}}
    ));
    try std.testing.expect(isError(parseWindow(a, "{}")));
    try std.testing.expect(isError(parseWindow(a, "not json")));
    try std.testing.expect(isError(parseWindow(a,
        \\{"suggestedWindow":{"start":"2021-01-03T00:00:00Z"}}
    )));
}

test "parseWindow duplicate fields and size limit" {
    const a = std.testing.allocator;
    try std.testing.expect(isError(parseWindow(a,
        \\{"suggestedWindow":{"start":"2021-01-03T00:00:00Z","start":"2021-01-03T00:00:00Z","end":"2021-01-04T00:00:00Z"}}
    )));
    try std.testing.expect(isError(parseWindow(a,
        \\{"suggestedWindow":{"start":"2021-01-03T00:00:00Z","end":"2021-01-04T00:00:00Z"},"suggestedWindow":{"start":"2021-01-03T00:00:00Z","end":"2021-01-04T00:00:00Z"}}
    )));
    try std.testing.expectError(error.UnexpectedToken, parseWindow(a,
        \\{"suggestedWindow":{"start":[49,57,55,48,45,48,49,45,48,49,84,48,48,58,48,48,58,48,48,90],"end":"2021-01-04T00:00:00Z"}}
    ));
    const big: [max_body_bytes + 1]u8 = @splat(' ');
    try std.testing.expectError(error.BodyTooLarge, parseWindow(a, &big));
}

test "retryAfter delta seconds" {
    try std.testing.expectEqual(@as(u32, 120), try retryAfter("120", 0));
    try std.testing.expectEqual(@as(u32, 120), try retryAfter(" \t120\t ", 0));
    try std.testing.expectEqual(@as(u32, 60), try retryAfter("0", 0));
    try std.testing.expectEqual(@as(u32, 60), try retryAfter("59", 0));
    try std.testing.expectEqual(@as(u32, 60), try retryAfter("60", 0));
    try std.testing.expectEqual(@as(u32, 86400), try retryAfter("86400", 0));
    try std.testing.expectEqual(@as(u32, 86400), try retryAfter("86401", 0));
    try std.testing.expectEqual(@as(u32, 86400), try retryAfter("99999999999999999999999999", 0));
}

test "retryAfter IMF-fixdate" {
    const date = "Sun, 06 Nov 1994 08:49:37 GMT";
    const epoch: i64 = 784111777;
    try std.testing.expectEqual(@as(u32, 120), try retryAfter(date, epoch - 120));
    try std.testing.expectEqual(@as(u32, 120), try retryAfter("  " ++ date ++ "\t", epoch - 120));
    try std.testing.expectEqual(@as(u32, 60), try retryAfter(date, epoch));
    try std.testing.expectEqual(@as(u32, 60), try retryAfter(date, epoch + 1000));
    try std.testing.expectEqual(@as(u32, 86400), try retryAfter(date, epoch - 200000));
}

test "retryAfter rejects malformed" {
    const bad = [_][]const u8{
        "",
        "   ",
        "-5",
        "+5",
        "1.5",
        "12s",
        "0x10",
        "Mon, 06 Nov 1994 08:49:37 GMT", // wrong weekday
        "Sun, 06 Nov 1994 08:49:37 UTC",
        "Sun, 06 Nov 1994 08:49:37GMT",
        "Sun, 06 Nov 94 08:49:37 GMT",
        "Sun, 06 Xyz 1994 08:49:37 GMT",
        "Sun, 31 Nov 1994 08:49:37 GMT", // invalid day
        "Sun, 06 Nov 1994 25:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
        "Sun, 06 Nov 1994 08:49:37 GMT x",
    };
    for (bad) |s| {
        try std.testing.expect(isError(retryAfter(s, 0)));
    }
}
