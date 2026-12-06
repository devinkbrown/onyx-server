// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Durable IRCX channel PROP row codec (cold-restart survival).
//!
//! One `.props` row per (channel, key) LWW fact, mirroring the in-memory
//! `ChannelClock` (owner, hlc, present, origin_node, origin_pubkey,
//! origin_sig) plus the display spellings and the value. Tombstones
//! (`present = false`) are persisted so a delete is never resurrected by a
//! cold boot.
//!
//! Row key:   `cprop\x00<lowercased channel>\x00<lowercased key>`
//! Row value: version(1)=1 | hlc u64le | present u8 (0/1) | origin_node u64le |
//!            chan_len u8 | channel | key_len u8 | key | owner_len u8 | owner |
//!            pubkey_len u8 | pubkey (0 or 32) | sig_len u8 | sig (0 or 64) |
//!            value_len u16le | value (empty when present = 0)
//!
//! The codec is pure and borrow-only: encode writes into a caller buffer,
//! decode returns slices into the input. Every field is bounded and decode is
//! exact-length; any malformation is rejected (fail closed).

const std = @import("std");
const model = @import("../proto/ircx_prop_store/model.zig");
const ircx = @import("../proto/ircx.zig");
const channel_prop_event = @import("../proto/channel_prop_event.zig");

pub const prefix = "cprop\x00";
pub const version: u8 = 1;

/// Channel identity bound: the IRCX entity-id limit, which equals the mesh
/// CHANNEL_PROP frame bound. `limits.channel_len` (default 64, max 255) can
/// only be admitted as a prop entity up to this length.
pub const max_channel_len: usize = @min(ircx.MAX_ENTITY_ID, channel_prop_event.max_channel_len);
pub const max_key_len: usize = ircx.MAX_PROP_NAME; // 64
pub const max_value_len: usize = ircx.MAX_PROP_VALUE; // 512
pub const max_owner_len: usize = channel_prop_event.max_owner_len; // 128
pub const pubkey_len: usize = channel_prop_event.pubkey_len; // 32
pub const sig_len: usize = channel_prop_event.sig_len; // 64

pub const max_row_key_len: usize = prefix.len + max_channel_len + 1 + max_key_len;
pub const max_channel_prefix_len: usize = prefix.len + max_channel_len + 1;
const fixed_header_len: usize = 1 + 8 + 1 + 8;
pub const max_row_value_len: usize = fixed_header_len +
    1 + max_channel_len + 1 + max_key_len + 1 + max_owner_len +
    1 + pubkey_len + 1 + sig_len + 2 + max_value_len;

const read_marker_prop_prefix = "read.marker/";

pub const Error = error{ InvalidRow, BufferTooSmall };

/// One durable channel PROP fact. All slices are borrowed.
/// `channel`/`key` are the DISPLAY spellings (original casing).
pub const Row = struct {
    channel: []const u8,
    key: []const u8,
    owner: []const u8,
    hlc: u64,
    present: bool,
    origin_node: u64,
    /// Empty (legacy unsigned) or exactly 32 bytes; paired with `origin_sig`.
    origin_pubkey: []const u8,
    /// Empty (legacy unsigned) or exactly 64 bytes; paired with `origin_pubkey`.
    origin_sig: []const u8,
    /// Must be empty when `present` is false.
    value: []const u8,
};

pub const ParsedKey = struct {
    /// Lowercased channel, borrowed from the row key.
    channel: []const u8,
    /// Lowercased prop key, borrowed from the row key.
    key: []const u8,
};

fn isReadMarkerKey(key: []const u8) bool {
    return key.len >= read_marker_prop_prefix.len and
        std.ascii.eqlIgnoreCase(key[0..read_marker_prop_prefix.len], read_marker_prop_prefix);
}

/// A channel entity name eligible for a durable row (never a `#chan:member`).
pub fn validChannel(channel: []const u8) bool {
    if (channel.len == 0 or channel.len > max_channel_len) return false;
    switch (channel[0]) {
        '#', '&', '%', '+' => {},
        else => return false,
    }
    for (channel) |c| {
        if (c < 0x20 or c == 0x7f or c == ' ' or c == ',' or c == ':') return false;
    }
    return true;
}

/// A syntactically valid IRCX prop key (same charset/bound as the prop store).
pub fn validKey(key: []const u8) bool {
    model.validateKeyWithLimit(key, max_key_len) catch return false;
    return true;
}

/// True when a channel prop with this key is durable state. False for
/// read-only/computed built-ins (OID, NAME, CREATION, MEMBERCOUNT), secret
/// keys (FOUNDERKEY/OWNERKEY/HOSTKEY/MEMBERKEY/VOICEKEY), MEMBERLIMIT (mirrors
/// +l), per-reader `read.marker/...` keys, and any malformed key.
pub fn persistable(key: []const u8) bool {
    if (isReadMarkerKey(key)) return false;
    if (!validKey(key)) return false;
    if (model.channelPropInfo(key)) |info| {
        if (info.read_only or info.secret) return false;
        if (info.key == .memberlimit) return false;
    }
    return true;
}

/// `validChannel(channel) and persistable(key)`.
pub fn persistableEntity(channel: []const u8, key: []const u8) bool {
    return validChannel(channel) and persistable(key);
}

fn writeLower(out: []u8, bytes: []const u8) void {
    for (bytes, 0..) |c, i| out[i] = std.ascii.toLower(c);
}

/// `cprop\x00<lc channel>\x00` — the scan prefix of all rows of one channel.
pub fn writeChannelPrefix(out: []u8, channel: []const u8) ?[]const u8 {
    if (!validChannel(channel)) return null;
    const need = prefix.len + channel.len + 1;
    if (out.len < need) return null;
    @memcpy(out[0..prefix.len], prefix);
    writeLower(out[prefix.len..][0..channel.len], channel);
    out[prefix.len + channel.len] = 0;
    return out[0..need];
}

/// `cprop\x00<lc channel>\x00<lc key>`; null for a non-persistable entity.
pub fn writeRowKey(out: []u8, channel: []const u8, key: []const u8) ?[]const u8 {
    if (!persistable(key)) return null;
    const head = writeChannelPrefix(out, channel) orelse return null;
    const need = head.len + key.len;
    if (out.len < need) return null;
    writeLower(out[head.len..][0..key.len], key);
    return out[0..need];
}

fn isLowerAscii(bytes: []const u8) bool {
    for (bytes) |c| if (std.ascii.isUpper(c)) return false;
    return true;
}

/// Parse a row key; null unless it is canonical (lowercase, persistable).
pub fn parseRowKey(row_key: []const u8) ?ParsedKey {
    if (!std.mem.startsWith(u8, row_key, prefix)) return null;
    const rest = row_key[prefix.len..];
    const sep = std.mem.indexOfScalar(u8, rest, 0) orelse return null;
    const channel = rest[0..sep];
    const key = rest[sep + 1 ..];
    if (!validChannel(channel) or !persistable(key)) return null;
    if (!isLowerAscii(channel) or !isLowerAscii(key)) return null;
    return .{ .channel = channel, .key = key };
}

fn validText(bytes: []const u8) bool {
    for (bytes) |c| if (c == 0 or c == '\r' or c == '\n') return false;
    return true;
}

fn validateRow(row: Row) Error!void {
    if (!persistableEntity(row.channel, row.key)) return error.InvalidRow;
    if (row.owner.len > max_owner_len or !validText(row.owner)) return error.InvalidRow;
    if (row.hlc == std.math.maxInt(u64)) return error.InvalidRow;
    const unsigned = row.origin_pubkey.len == 0 and row.origin_sig.len == 0;
    const signed = row.origin_pubkey.len == pubkey_len and row.origin_sig.len == sig_len;
    if (!unsigned and !signed) return error.InvalidRow;
    if (row.value.len > max_value_len or !validText(row.value)) return error.InvalidRow;
    if (!row.present and row.value.len != 0) return error.InvalidRow;
}

pub fn encodedLen(row: Row) Error!usize {
    try validateRow(row);
    return fixed_header_len + 1 + row.channel.len + 1 + row.key.len + 1 + row.owner.len +
        1 + row.origin_pubkey.len + 1 + row.origin_sig.len + 2 + row.value.len;
}

/// Encode `row` into `out`; returns the written slice.
pub fn encode(out: []u8, row: Row) Error![]const u8 {
    const len = try encodedLen(row);
    if (out.len < len) return error.BufferTooSmall;
    var pos: usize = 0;
    out[pos] = version;
    pos += 1;
    std.mem.writeInt(u64, out[pos..][0..8], row.hlc, .little);
    pos += 8;
    out[pos] = @intFromBool(row.present);
    pos += 1;
    std.mem.writeInt(u64, out[pos..][0..8], row.origin_node, .little);
    pos += 8;
    inline for (.{ row.channel, row.key, row.owner, row.origin_pubkey, row.origin_sig }) |field| {
        out[pos] = @intCast(field.len);
        pos += 1;
        @memcpy(out[pos..][0..field.len], field);
        pos += field.len;
    }
    std.mem.writeInt(u16, out[pos..][0..2], @intCast(row.value.len), .little);
    pos += 2;
    @memcpy(out[pos..][0..row.value.len], row.value);
    pos += row.value.len;
    std.debug.assert(pos == len);
    return out[0..len];
}

fn take(bytes: []const u8, pos: *usize, n: usize) Error![]const u8 {
    if (bytes.len - pos.* < n) return error.InvalidRow;
    const s = bytes[pos.*..][0..n];
    pos.* += n;
    return s;
}

fn takeLen8(bytes: []const u8, pos: *usize) Error![]const u8 {
    const n = (try take(bytes, pos, 1))[0];
    return take(bytes, pos, n);
}

/// Decode a row value (borrowing `bytes`). Exact-length; fail closed.
pub fn decode(bytes: []const u8) Error!Row {
    if (bytes.len < fixed_header_len or bytes.len > max_row_value_len) return error.InvalidRow;
    if (bytes[0] != version) return error.InvalidRow;
    var pos: usize = 1;
    const hlc = std.mem.readInt(u64, (try take(bytes, &pos, 8))[0..8], .little);
    const present_byte = (try take(bytes, &pos, 1))[0];
    if (present_byte > 1) return error.InvalidRow;
    const origin_node = std.mem.readInt(u64, (try take(bytes, &pos, 8))[0..8], .little);
    const channel = try takeLen8(bytes, &pos);
    const key = try takeLen8(bytes, &pos);
    const owner = try takeLen8(bytes, &pos);
    const origin_pubkey = try takeLen8(bytes, &pos);
    const origin_sig = try takeLen8(bytes, &pos);
    const value_len = std.mem.readInt(u16, (try take(bytes, &pos, 2))[0..2], .little);
    const value = try take(bytes, &pos, value_len);
    if (pos != bytes.len) return error.InvalidRow;
    const row: Row = .{
        .channel = channel,
        .key = key,
        .owner = owner,
        .hlc = hlc,
        .present = present_byte == 1,
        .origin_node = origin_node,
        .origin_pubkey = origin_pubkey,
        .origin_sig = origin_sig,
        .value = value,
    };
    try validateRow(row);
    return row;
}

/// Decode a stored (row_key, row_value) pair and require that the value's
/// display channel/key case-fold to the row key's identity.
pub fn decodeStored(row_key: []const u8, bytes: []const u8) Error!Row {
    const parsed = parseRowKey(row_key) orelse return error.InvalidRow;
    const row = try decode(bytes);
    if (!std.ascii.eqlIgnoreCase(row.channel, parsed.channel) or
        !std.ascii.eqlIgnoreCase(row.key, parsed.key)) return error.InvalidRow;
    return row;
}

// ── Tests ─────────────────────────────────────────────────────────────────────

const testing = std.testing;

fn sampleRow(present: bool) Row {
    const S = struct {
        const pk: [pubkey_len]u8 = @splat(0x41);
        const sig: [sig_len]u8 = @splat(0x52);
    };
    return .{
        .channel = "#Comic",
        .key = "bk",
        .owner = "Nick!user@host",
        .hlc = 0x0102_0304_0506_0708,
        .present = present,
        .origin_node = 0xdead_beef_cafe_f00d,
        .origin_pubkey = &S.pk,
        .origin_sig = &S.sig,
        .value = if (present) "stage01.bgb" else "",
    };
}

fn expectRowEqual(a: Row, b: Row) !void {
    try testing.expectEqualStrings(a.channel, b.channel);
    try testing.expectEqualStrings(a.key, b.key);
    try testing.expectEqualStrings(a.owner, b.owner);
    try testing.expectEqual(a.hlc, b.hlc);
    try testing.expectEqual(a.present, b.present);
    try testing.expectEqual(a.origin_node, b.origin_node);
    try testing.expectEqualSlices(u8, a.origin_pubkey, b.origin_pubkey);
    try testing.expectEqualSlices(u8, a.origin_sig, b.origin_sig);
    try testing.expectEqualStrings(a.value, b.value);
}

test "channel prop durable: present and tombstone rows round-trip exactly" {
    var buf: [max_row_value_len]u8 = undefined;
    for ([_]bool{ true, false }) |present| {
        const row = sampleRow(present);
        const bytes = try encode(&buf, row);
        try testing.expectEqual(try encodedLen(row), bytes.len);
        try expectRowEqual(row, try decode(bytes));
    }
    // Legacy unsigned row.
    var unsigned = sampleRow(true);
    unsigned.origin_pubkey = "";
    unsigned.origin_sig = "";
    try expectRowEqual(unsigned, try decode(try encode(&buf, unsigned)));
    // Maximal row fits the declared bound.
    const big_chan: [max_channel_len]u8 = [_]u8{'#'} ++ @as([max_channel_len - 1]u8, @splat('c'));
    const big_key: [max_key_len]u8 = @splat('k');
    const big_owner: [max_owner_len]u8 = @splat('o');
    const big_value: [max_value_len]u8 = @splat('v');
    var big = sampleRow(true);
    big.channel = &big_chan;
    big.key = &big_key;
    big.owner = &big_owner;
    big.value = &big_value;
    const big_bytes = try encode(&buf, big);
    try testing.expectEqual(max_row_value_len, big_bytes.len);
    try expectRowEqual(big, try decode(big_bytes));
}

test "channel prop durable: malformed rows are rejected" {
    var buf: [max_row_value_len]u8 = undefined;
    const good = try encode(&buf, sampleRow(true));
    var mut: [max_row_value_len]u8 = undefined;
    @memcpy(mut[0..good.len], good);

    // Every strict truncation fails.
    for (0..good.len) |n| try testing.expectError(error.InvalidRow, decode(good[0..n]));
    // Trailing byte fails.
    mut[good.len] = 0;
    try testing.expectError(error.InvalidRow, decode(mut[0 .. good.len + 1]));
    // Wrong version.
    mut[0] = 2;
    try testing.expectError(error.InvalidRow, decode(mut[0..good.len]));
    mut[0] = version;
    // present byte must be 0/1.
    mut[9] = 2;
    try testing.expectError(error.InvalidRow, decode(mut[0..good.len]));
    mut[9] = 1;
    try expectRowEqual(sampleRow(true), try decode(mut[0..good.len]));

    // Invalid rows refuse to encode.
    var bad = sampleRow(false);
    bad.value = "x"; // tombstone carrying a value
    try testing.expectError(error.InvalidRow, encode(&buf, bad));
    bad = sampleRow(true);
    bad.origin_sig = ""; // half-signed
    try testing.expectError(error.InvalidRow, encode(&buf, bad));
    bad = sampleRow(true);
    bad.hlc = std.math.maxInt(u64);
    try testing.expectError(error.InvalidRow, encode(&buf, bad));
    bad = sampleRow(true);
    bad.key = "OWNERKEY";
    try testing.expectError(error.InvalidRow, encode(&buf, bad));
    bad = sampleRow(true);
    bad.channel = "#chan:member";
    try testing.expectError(error.InvalidRow, encode(&buf, bad));
    bad = sampleRow(true);
    bad.value = "a\r\nb";
    try testing.expectError(error.InvalidRow, encode(&buf, bad));
    var small: [8]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, encode(&small, sampleRow(true)));
    // Over-long value field on the wire.
    const tomb = try encode(&buf, sampleRow(false));
    @memcpy(mut[0..tomb.len], tomb);
    mut[tomb.len] = 'z';
    std.mem.writeInt(u16, mut[tomb.len - 2 ..][0..2], 1, .little);
    try testing.expectError(error.InvalidRow, decode(mut[0 .. tomb.len + 1])); // tombstone with value
}

test "channel prop durable: persistable classification" {
    for ([_][]const u8{ "TOPIC", "subject", "ONJOIN", "onpart", "bk", "LANGUAGE", "PICS", "CLIENT", "lag", "no-ai", "x.custom_1" }) |k|
        try testing.expect(persistable(k));
    for ([_][]const u8{ "OID", "name", "CREATION", "MemberCount", "FOUNDERKEY", "ownerkey", "HOSTKEY", "MEMBERKEY", "VOICEKEY", "MEMBERLIMIT", "read.marker/alice", "READ.MARKER/x", "", "bad key", "a/b" }) |k|
        try testing.expect(!persistable(k));
    const long_key: [max_key_len + 1]u8 = @splat('k');
    try testing.expect(!persistable(&long_key));
    try testing.expect(persistableEntity("#chan", "TOPIC"));
    try testing.expect(persistableEntity("%#IrcX", "bk"));
    try testing.expect(!persistableEntity("#chan:nick", "TOPIC"));
    try testing.expect(!persistableEntity("nick", "TOPIC"));
    try testing.expect(!persistableEntity("", "TOPIC"));
}

test "channel prop durable: row key builder and parser" {
    var buf: [max_row_key_len]u8 = undefined;
    const key = writeRowKey(&buf, "#Comic", "BK").?;
    try testing.expectEqualStrings("cprop\x00#comic\x00bk", key);
    const parsed = parseRowKey(key).?;
    try testing.expectEqualStrings("#comic", parsed.channel);
    try testing.expectEqualStrings("bk", parsed.key);
    var pb: [max_channel_prefix_len]u8 = undefined;
    const chan_prefix = writeChannelPrefix(&pb, "#COMIC").?;
    try testing.expectEqualStrings("cprop\x00#comic\x00", chan_prefix);
    try testing.expect(std.mem.startsWith(u8, key, chan_prefix));
    try testing.expect(writeRowKey(&buf, "#c", "OWNERKEY") == null);
    try testing.expect(writeRowKey(&buf, "#c:m", "TOPIC") == null);
    var tiny: [4]u8 = undefined;
    try testing.expect(writeRowKey(&tiny, "#c", "TOPIC") == null);

    try testing.expect(parseRowKey("cprop\x00#Comic\x00bk") == null); // not canonical
    try testing.expect(parseRowKey("cprop\x00#comic\x00ownerkey") == null);
    try testing.expect(parseRowKey("cprop\x00#comic") == null);
    try testing.expect(parseRowKey("mda\x00#comic\x00bk") == null);
    try testing.expect(parseRowKey("cprop\x00#comic\x00b\x00k") == null);

    // decodeStored binds the value's display identity to the row key.
    var vb: [max_row_value_len]u8 = undefined;
    const value = try encode(&vb, sampleRow(true));
    _ = try decodeStored("cprop\x00#comic\x00bk", value);
    try testing.expectError(error.InvalidRow, decodeStored("cprop\x00#other\x00bk", value));
    try testing.expectError(error.InvalidRow, decodeStored("cprop\x00#comic\x00topic", value));
}
