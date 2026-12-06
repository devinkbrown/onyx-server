// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One remote user's IRCv3 draft/metadata-2 key change (`USER_METADATA`).
//!
//! The handshake capability byte is full, so this record rides frame tag 0x35
//! only after a PING extension reply. A peer that does not know the tag skips
//! it without dropping the link. Only `public` (`*`) keys ever cross the mesh:
//! the visibility byte is carried so a future widening is explicit, but any
//! value other than public is rejected on both encode and decode.
//!
//! Wire layout (little-endian, exact length):
//!   u8  version (1)
//!   u8  flags (bit 0 = present; every other bit must be zero)
//!   u8  visibility (0 = public)
//!   u64 revision
//!   u64 origin_node
//!   u8  nick_len  ++ nick
//!   u8  key_len   ++ key
//!   u16 value_len ++ value   (empty when not present)

const std = @import("std");
const metadata_store = @import("metadata_store.zig");

pub const version: u8 = 1;

pub const max_nick_len: usize = 64;
pub const max_key_len: usize = metadata_store.default_max_key;
pub const max_value_len: usize = metadata_store.default_max_value;

pub const flag_present: u8 = 1 << 0;
const known_flags: u8 = flag_present;

pub const header_len: usize = 1 + 1 + 1 + 8 + 8;
pub const min_encoded_len: usize = header_len + (1 + 1) + (1 + 1) + 2;
pub const max_encoded_len: usize = header_len +
    (1 + max_nick_len) +
    (1 + max_key_len) +
    (2 + max_value_len);

pub const EncodeError = error{ Invalid, Overflow };

/// Only public metadata is replicated. Encoded as one byte.
pub const Visibility = enum(u8) {
    public = 0,

    pub fn fromByte(byte: u8) ?Visibility {
        return switch (byte) {
            @backingInt(Visibility.public) => .public,
            else => null,
        };
    }

    pub fn fromStore(vis: metadata_store.Visibility) ?Visibility {
        return switch (vis) {
            .public => .public,
            else => null,
        };
    }
};

/// Encode input and decode output. Decoded slices borrow the input bytes.
pub const Record = struct {
    present: bool = true,
    origin_node: u64 = 0,
    revision: u64 = 0,
    nick: []const u8 = "",
    key: []const u8 = "",
    visibility: Visibility = .public,
    value: []const u8 = "",
};

pub fn encode(rec: Record, out: []u8) EncodeError![]const u8 {
    if (!valid(rec)) return error.Invalid;
    const total = header_len + 1 + rec.nick.len + 1 + rec.key.len + 2 + rec.value.len;
    if (out.len < total) return error.Overflow;
    var n: usize = 0;
    out[n] = version;
    out[n + 1] = if (rec.present) flag_present else 0;
    out[n + 2] = @backingInt(rec.visibility);
    n += 3;
    std.mem.writeInt(u64, out[n..][0..8], rec.revision, .little);
    n += 8;
    std.mem.writeInt(u64, out[n..][0..8], rec.origin_node, .little);
    n += 8;
    out[n] = @intCast(rec.nick.len);
    n += 1;
    @memcpy(out[n..][0..rec.nick.len], rec.nick);
    n += rec.nick.len;
    out[n] = @intCast(rec.key.len);
    n += 1;
    @memcpy(out[n..][0..rec.key.len], rec.key);
    n += rec.key.len;
    std.mem.writeInt(u16, out[n..][0..2], @intCast(rec.value.len), .little);
    n += 2;
    @memcpy(out[n..][0..rec.value.len], rec.value);
    n += rec.value.len;
    std.debug.assert(n == total);
    return out[0..n];
}

/// Exact-length, fail-closed decode. Returns null on any malformed input.
pub fn decode(bytes: []const u8) ?Record {
    if (bytes.len < min_encoded_len or bytes.len > max_encoded_len) return null;
    if (bytes[0] != version) return null;
    const flags = bytes[1];
    if ((flags & ~known_flags) != 0) return null;
    const visibility = Visibility.fromByte(bytes[2]) orelse return null;
    var n: usize = 3;
    const revision = std.mem.readInt(u64, bytes[n..][0..8], .little);
    n += 8;
    const origin_node = std.mem.readInt(u64, bytes[n..][0..8], .little);
    n += 8;
    const nick = readCounted8(bytes, &n, max_nick_len) orelse return null;
    const key = readCounted8(bytes, &n, max_key_len) orelse return null;
    if (bytes.len - n < 2) return null;
    const value_len = std.mem.readInt(u16, bytes[n..][0..2], .little);
    n += 2;
    if (value_len > max_value_len or bytes.len - n != value_len) return null;
    const value = bytes[n..][0..value_len];
    const rec = Record{
        .present = (flags & flag_present) != 0,
        .origin_node = origin_node,
        .revision = revision,
        .nick = nick,
        .key = key,
        .visibility = visibility,
        .value = value,
    };
    if (!valid(rec)) return null;
    return rec;
}

/// Field rules shared by encode and decode.
pub fn valid(rec: Record) bool {
    if (!nickOk(rec.nick)) return false;
    if (!keyOk(rec.key)) return false;
    if (rec.visibility != .public) return false;
    if (rec.value.len > max_value_len) return false;
    if (!rec.present and rec.value.len != 0) return false;
    if (!std.unicode.utf8ValidateSlice(rec.value)) return false;
    return true;
}

/// Same grammar as `whois_profile.nickOk`.
pub fn nickOk(nick: []const u8) bool {
    if (nick.len == 0 or nick.len > max_nick_len) return false;
    if (nick[0] == ':' or nick[0] == '#') return false;
    for (nick) |ch| {
        if (ch <= 0x20 or ch == 0x7f or ch == ':') return false;
    }
    return true;
}

/// metadata-2 key grammar: 1..64 of `[a-z0-9_./-]` (metadata_store rules).
pub fn keyOk(key: []const u8) bool {
    metadata_store.validateKey(key) catch return false;
    return true;
}

fn readCounted8(bytes: []const u8, n: *usize, max_len: usize) ?[]const u8 {
    if (bytes.len - n.* < 1) return null;
    const len: usize = bytes[n.*];
    n.* += 1;
    if (len > max_len or bytes.len - n.* < len) return null;
    const slice = bytes[n.*..][0..len];
    n.* += len;
    return slice;
}

const testing = std.testing;

test "user metadata event round-trips a public key" {
    var buf: [max_encoded_len]u8 = undefined;
    const wire = try encode(.{
        .origin_node = 7,
        .revision = 1_700_000_000_123,
        .nick = "Klys",
        .key = "avatar",
        .value = "https://example.test/a.png",
    }, &buf);
    const rec = decode(wire) orelse return error.TestUnexpectedResult;
    try testing.expect(rec.present);
    try testing.expectEqual(@as(u64, 7), rec.origin_node);
    try testing.expectEqual(@as(u64, 1_700_000_000_123), rec.revision);
    try testing.expectEqualStrings("Klys", rec.nick);
    try testing.expectEqualStrings("avatar", rec.key);
    try testing.expectEqual(Visibility.public, rec.visibility);
    try testing.expectEqualStrings("https://example.test/a.png", rec.value);
}

test "user metadata event round-trips a clear and max-size fields" {
    var buf: [max_encoded_len]u8 = undefined;
    const gone = try encode(.{ .present = false, .origin_node = 1, .revision = 2, .nick = "n", .key = "k" }, &buf);
    try testing.expectEqual(min_encoded_len, gone.len);
    const rec = decode(gone) orelse return error.TestUnexpectedResult;
    try testing.expect(!rec.present);
    try testing.expectEqualStrings("", rec.value);

    const nick: [max_nick_len]u8 = @splat('N');
    const key: [max_key_len]u8 = @splat('k');
    // Multi-byte UTF-8 filling the value exactly.
    var value: [max_value_len]u8 = undefined;
    var i: usize = 0;
    while (i < value.len) : (i += 2) {
        value[i] = 0xC3;
        value[i + 1] = 0xA9;
    }
    const big = try encode(.{ .origin_node = 3, .revision = 4, .nick = &nick, .key = &key, .value = &value }, &buf);
    try testing.expectEqual(max_encoded_len, big.len);
    const big_rec = decode(big) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, &value, big_rec.value);
}

test "user metadata event encode rejects invalid fields" {
    var buf: [max_encoded_len]u8 = undefined;
    try testing.expectError(error.Invalid, encode(.{ .nick = "", .key = "k" }, &buf));
    try testing.expectError(error.Invalid, encode(.{ .nick = "#chan", .key = "k" }, &buf));
    try testing.expectError(error.Invalid, encode(.{ .nick = "a b", .key = "k" }, &buf));
    try testing.expectError(error.Invalid, encode(.{ .nick = "n", .key = "" }, &buf));
    try testing.expectError(error.Invalid, encode(.{ .nick = "n", .key = "Avatar" }, &buf));
    try testing.expectError(error.Invalid, encode(.{ .nick = "n", .key = "a:b" }, &buf));
    try testing.expectError(error.Invalid, encode(.{ .nick = "n", .key = "k", .value = "\xff" }, &buf));
    try testing.expectError(error.Invalid, encode(.{ .present = false, .nick = "n", .key = "k", .value = "x" }, &buf));
    const long_key: [max_key_len + 1]u8 = @splat('k');
    try testing.expectError(error.Invalid, encode(.{ .nick = "n", .key = &long_key }, &buf));
    const long_value: [max_value_len + 1]u8 = @splat('v');
    try testing.expectError(error.Invalid, encode(.{ .nick = "n", .key = "k", .value = &long_value }, &buf));
    var small: [min_encoded_len]u8 = undefined;
    try testing.expectError(error.Overflow, encode(.{ .nick = "nn", .key = "k" }, &small));
}

test "user metadata event decode fails closed on malformed input" {
    var buf: [max_encoded_len]u8 = undefined;
    const wire = try encode(.{ .origin_node = 9, .revision = 10, .nick = "klys", .key = "pronouns", .value = "they/them" }, &buf);
    try testing.expect(decode(wire) != null);
    try testing.expect(decode("") == null);

    // Every strict prefix is rejected.
    for (0..wire.len) |cut| try testing.expect(decode(wire[0..cut]) == null);

    var scratch: [max_encoded_len + 1]u8 = undefined;
    // Trailing byte.
    @memcpy(scratch[0..wire.len], wire);
    scratch[wire.len] = 0;
    try testing.expect(decode(scratch[0 .. wire.len + 1]) == null);

    // Unknown version.
    @memcpy(scratch[0..wire.len], wire);
    scratch[0] = 2;
    try testing.expect(decode(scratch[0..wire.len]) == null);

    // Unknown flag bit.
    @memcpy(scratch[0..wire.len], wire);
    scratch[1] |= 0x02;
    try testing.expect(decode(scratch[0..wire.len]) == null);

    // Non-public visibility.
    for ([_]u8{ 1, 2, 3, 4, 0xff }) |vis| {
        @memcpy(scratch[0..wire.len], wire);
        scratch[2] = vis;
        try testing.expect(decode(scratch[0..wire.len]) == null);
    }

    // Absent with a value.
    @memcpy(scratch[0..wire.len], wire);
    scratch[1] = 0;
    try testing.expect(decode(scratch[0..wire.len]) == null);

    // Bad key byte (uppercase).
    @memcpy(scratch[0..wire.len], wire);
    const key_at = header_len + 1 + "klys".len + 1;
    scratch[key_at] = 'P';
    try testing.expect(decode(scratch[0..wire.len]) == null);

    // Value length larger than the remainder.
    @memcpy(scratch[0..wire.len], wire);
    const vlen_at = key_at + "pronouns".len;
    std.mem.writeInt(u16, scratch[vlen_at..][0..2], 0xffff, .little);
    try testing.expect(decode(scratch[0..wire.len]) == null);

    // Invalid UTF-8 in the value.
    @memcpy(scratch[0..wire.len], wire);
    scratch[vlen_at + 2] = 0xff;
    try testing.expect(decode(scratch[0..wire.len]) == null);

    // Nick length overrunning into the key.
    @memcpy(scratch[0..wire.len], wire);
    scratch[header_len] = 200;
    try testing.expect(decode(scratch[0..wire.len]) == null);
}

test "user metadata event decode survives pseudo-random byte flips" {
    var buf: [max_encoded_len]u8 = undefined;
    const wire = try encode(.{ .origin_node = 5, .revision = 6, .nick = "fuzz", .key = "color", .value = "red" }, &buf);
    var prng = std.Random.DefaultPrng.init(0x55_4d_45_54);
    const random = prng.random();
    var scratch: [max_encoded_len]u8 = undefined;
    for (0..4096) |_| {
        @memcpy(scratch[0..wire.len], wire);
        const flips = random.intRangeAtMost(usize, 1, 4);
        for (0..flips) |_| scratch[random.uintLessThan(usize, wire.len)] ^= random.int(u8) | 1;
        const len = random.intRangeAtMost(usize, 0, wire.len);
        if (decode(scratch[0..len])) |rec| {
            // Anything accepted must re-encode to the identical bytes.
            var again: [max_encoded_len]u8 = undefined;
            const re = try encode(rec, &again);
            try testing.expectEqualSlices(u8, scratch[0..len], re);
        }
    }
    // Pure noise of every length.
    for (0..max_encoded_len + 2) |len| {
        var noise: [max_encoded_len + 2]u8 = undefined;
        random.bytes(noise[0..len]);
        if (decode(noise[0..len])) |rec| try testing.expect(valid(rec));
    }
}
