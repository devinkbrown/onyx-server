// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded S2S wire codecs for channel REDACT (`MESSAGE_REDACT`, 0x36) and
//! channel EDIT (`MESSAGE_EDIT`, 0x37) relays. Both carry an origin identity
//! `(origin_node, hlc)` so receivers can loop-guard multi-hop forwarding via
//! `relay_seen`.

const std = @import("std");

pub const max_channel_len: usize = 200;
pub const max_msgid_len: usize = 128;
pub const max_prefix_len: usize = 385;
pub const max_reason_len: usize = 256;
pub const max_account_len: usize = 64;
pub const max_text_len: usize = 4096;

pub const max_redact_encoded_len: usize = 8 + 8 + 2 + 2 + 2 + 2 + max_channel_len + max_msgid_len + max_prefix_len + max_reason_len;
pub const max_edit_encoded_len: usize = 8 + 8 + 2 + 2 + 2 + 2 + 2 + max_channel_len + max_msgid_len + max_prefix_len + max_account_len + max_text_len;
pub const max_encoded_len: usize = @max(max_redact_encoded_len, max_edit_encoded_len);

pub const Error = error{ InvalidField, BufferTooSmall, Malformed };

pub const Redact = struct {
    origin_node: u64,
    hlc: u64,
    channel: []const u8,
    msgid: []const u8,
    sender_prefix: []const u8,
    reason: []const u8 = "",
};

pub const Edit = struct {
    origin_node: u64,
    hlc: u64,
    channel: []const u8,
    msgid: []const u8,
    sender_prefix: []const u8,
    sender_account: []const u8 = "",
    text: []const u8,
};

fn validText(bytes: []const u8, min_len: usize, max_len: usize) bool {
    if (bytes.len < min_len or bytes.len > max_len) return false;
    for (bytes) |c| {
        if (c == 0 or c == '\r' or c == '\n') return false;
    }
    return true;
}

fn writeU16Slice(out: []u8, pos: *usize, slice: []const u8) void {
    std.mem.writeInt(u16, out[pos.*..][0..2], @intCast(slice.len), .little);
    pos.* += 2;
    @memcpy(out[pos.*..][0..slice.len], slice);
    pos.* += slice.len;
}

fn readU16Slice(bytes: []const u8, pos: *usize, min_len: usize, max_len: usize) Error![]const u8 {
    if (bytes.len < pos.* + 2) return error.Malformed;
    const len: usize = std.mem.readInt(u16, bytes[pos.*..][0..2], .little);
    pos.* += 2;
    if (len < min_len or len > max_len) return error.Malformed;
    if (bytes.len < pos.* + len) return error.Malformed;
    const slice = bytes[pos.*..][0..len];
    pos.* += len;
    if (!validText(slice, min_len, max_len)) return error.Malformed;
    return slice;
}

pub fn encodeRedact(ev: Redact, out: []u8) Error![]const u8 {
    if (!validText(ev.channel, 1, max_channel_len) or
        !validText(ev.msgid, 1, max_msgid_len) or
        !validText(ev.sender_prefix, 1, max_prefix_len) or
        !validText(ev.reason, 0, max_reason_len))
    {
        return error.InvalidField;
    }
    const total = 16 + 8 + ev.channel.len + ev.msgid.len + ev.sender_prefix.len + ev.reason.len;
    if (out.len < total) return error.BufferTooSmall;
    std.mem.writeInt(u64, out[0..8], ev.origin_node, .little);
    std.mem.writeInt(u64, out[8..16], ev.hlc, .little);
    var pos: usize = 16;
    writeU16Slice(out, &pos, ev.channel);
    writeU16Slice(out, &pos, ev.msgid);
    writeU16Slice(out, &pos, ev.sender_prefix);
    writeU16Slice(out, &pos, ev.reason);
    std.debug.assert(pos == total);
    return out[0..total];
}

pub fn decodeRedact(bytes: []const u8) Error!Redact {
    if (bytes.len < 16) return error.Malformed;
    const origin_node = std.mem.readInt(u64, bytes[0..8], .little);
    const hlc = std.mem.readInt(u64, bytes[8..16], .little);
    var pos: usize = 16;
    const channel = try readU16Slice(bytes, &pos, 1, max_channel_len);
    const msgid = try readU16Slice(bytes, &pos, 1, max_msgid_len);
    const sender_prefix = try readU16Slice(bytes, &pos, 1, max_prefix_len);
    const reason = try readU16Slice(bytes, &pos, 0, max_reason_len);
    if (pos != bytes.len) return error.Malformed;
    return .{
        .origin_node = origin_node,
        .hlc = hlc,
        .channel = channel,
        .msgid = msgid,
        .sender_prefix = sender_prefix,
        .reason = reason,
    };
}

pub fn encodeEdit(ev: Edit, out: []u8) Error![]const u8 {
    if (!validText(ev.channel, 1, max_channel_len) or
        !validText(ev.msgid, 1, max_msgid_len) or
        !validText(ev.sender_prefix, 1, max_prefix_len) or
        !validText(ev.sender_account, 0, max_account_len) or
        !validText(ev.text, 1, max_text_len))
    {
        return error.InvalidField;
    }
    const total = 16 + 10 + ev.channel.len + ev.msgid.len + ev.sender_prefix.len + ev.sender_account.len + ev.text.len;
    if (out.len < total) return error.BufferTooSmall;
    std.mem.writeInt(u64, out[0..8], ev.origin_node, .little);
    std.mem.writeInt(u64, out[8..16], ev.hlc, .little);
    var pos: usize = 16;
    writeU16Slice(out, &pos, ev.channel);
    writeU16Slice(out, &pos, ev.msgid);
    writeU16Slice(out, &pos, ev.sender_prefix);
    writeU16Slice(out, &pos, ev.sender_account);
    writeU16Slice(out, &pos, ev.text);
    std.debug.assert(pos == total);
    return out[0..total];
}

pub fn decodeEdit(bytes: []const u8) Error!Edit {
    if (bytes.len < 16) return error.Malformed;
    const origin_node = std.mem.readInt(u64, bytes[0..8], .little);
    const hlc = std.mem.readInt(u64, bytes[8..16], .little);
    var pos: usize = 16;
    const channel = try readU16Slice(bytes, &pos, 1, max_channel_len);
    const msgid = try readU16Slice(bytes, &pos, 1, max_msgid_len);
    const sender_prefix = try readU16Slice(bytes, &pos, 1, max_prefix_len);
    const sender_account = try readU16Slice(bytes, &pos, 0, max_account_len);
    const text = try readU16Slice(bytes, &pos, 1, max_text_len);
    if (pos != bytes.len) return error.Malformed;
    return .{
        .origin_node = origin_node,
        .hlc = hlc,
        .channel = channel,
        .msgid = msgid,
        .sender_prefix = sender_prefix,
        .sender_account = sender_account,
        .text = text,
    };
}

test "message mutation relay redact round-trip and validation" {
    var buf: [max_redact_encoded_len]u8 = undefined;
    const wire = try encodeRedact(.{
        .origin_node = 42,
        .hlc = 999,
        .channel = "#room",
        .msgid = "abc123",
        .sender_prefix = "alice!a@h",
        .reason = "oops",
    }, &buf);
    const got = try decodeRedact(wire);
    try std.testing.expectEqual(@as(u64, 42), got.origin_node);
    try std.testing.expectEqual(@as(u64, 999), got.hlc);
    try std.testing.expectEqualStrings("#room", got.channel);
    try std.testing.expectEqualStrings("abc123", got.msgid);
    try std.testing.expectEqualStrings("alice!a@h", got.sender_prefix);
    try std.testing.expectEqualStrings("oops", got.reason);

    try std.testing.expectError(error.InvalidField, encodeRedact(.{
        .origin_node = 1,
        .hlc = 1,
        .channel = "#bad\r\n",
        .msgid = "id",
        .sender_prefix = "a!a@h",
    }, &buf));
    try std.testing.expectError(error.Malformed, decodeRedact(wire[0 .. wire.len - 1]));
}

test "message mutation relay edit round-trip and validation" {
    var buf: [max_edit_encoded_len]u8 = undefined;
    const wire = try encodeEdit(.{
        .origin_node = 7,
        .hlc = 1234,
        .channel = "#dev",
        .msgid = "m1",
        .sender_prefix = "bob!b@h",
        .sender_account = "bob",
        .text = "edited body",
    }, &buf);
    const got = try decodeEdit(wire);
    try std.testing.expectEqual(@as(u64, 7), got.origin_node);
    try std.testing.expectEqual(@as(u64, 1234), got.hlc);
    try std.testing.expectEqualStrings("#dev", got.channel);
    try std.testing.expectEqualStrings("m1", got.msgid);
    try std.testing.expectEqualStrings("bob!b@h", got.sender_prefix);
    try std.testing.expectEqualStrings("bob", got.sender_account);
    try std.testing.expectEqualStrings("edited body", got.text);

    try std.testing.expectError(error.InvalidField, encodeEdit(.{
        .origin_node = 1,
        .hlc = 1,
        .channel = "#dev",
        .msgid = "m1",
        .sender_prefix = "bob!b@h",
        .text = "",
    }, &buf));
    try std.testing.expectError(error.Malformed, decodeEdit(wire[0 .. wire.len - 1]));
}
