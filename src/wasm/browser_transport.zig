// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Browser transport shim core (#32).
//!
//! Ocean runs in the browser, where the only byte transport is a WebSocket — a
//! message/stream pipe, not a line protocol. This module turns that raw byte
//! stream into framed IRC lines and structured IRCv3 messages, and helps build
//! outbound lines, so the JS client never hand-rolls CRLF framing or tag
//! escaping (both easy to get subtly wrong).
//!
//! Pure `std` + the std-only `irc_line` parser, so it compiles to
//! `wasm32-freestanding` and is unit-tested natively. The WASM export surface in
//! `transport_shim.zig` is a thin wrapper over the functions here.
const std = @import("std");
const irc_line = @import("../proto/irc_line.zig");

/// Largest IRC line body the framer will surface (matches the parser bound).
pub const max_line: usize = irc_line.MAX_LINE_BODY;

/// Maximum concurrent browser transport connections managed by `ConnectionPool`.
pub const max_connections: usize = 8;

/// Cadence media wire constants matching `src/substrate/cadence_frame.zig`.
pub const cadence_media_band_floor: u8 = 64;
pub const cadence_header_bytes: usize = 19;
pub const cadence_min_frame_wire_bytes: usize = 4 + cadence_header_bytes;

pub const CadenceCodecTag = enum(u8) {
    raw = 0x00,
    cadencevox_audio = 0x01,
    cadencevis_video = 0x02,

    pub fn fromByte(b: u8) CadenceFrameError!CadenceCodecTag {
        return switch (b) {
            0x00 => .raw,
            0x01 => .cadencevox_audio,
            0x02 => .cadencevis_video,
            else => error.UnknownCodecTag,
        };
    }
};

pub const CadenceFrameError = error{
    BufferTooSmall,
    ControlBandId,
    Truncated,
    TrailingBytes,
    UnknownCodecTag,
    PayloadTooLarge,
};

pub const CadenceFrame = struct {
    band_id: u8,
    stream_id: u32,
    sequence: u32,
    timestamp: u64,
    keyframe: bool,
    codec: CadenceCodecTag,
    payload: []const u8,
};

/// Encode a Cadence media frame using the exact 23-byte little-endian header
/// layout shared with `src/substrate/cadence_frame.zig`.
pub fn encodeCadenceFrame(frame: CadenceFrame, out: []u8) CadenceFrameError!usize {
    if (frame.band_id < cadence_media_band_floor) return error.ControlBandId;
    if (frame.payload.len > std.math.maxInt(u32)) return error.PayloadTooLarge;
    const total = cadence_min_frame_wire_bytes + frame.payload.len;
    if (out.len < total) return error.BufferTooSmall;
    std.mem.writeInt(u32, out[0..4], @intCast(frame.payload.len), .little);
    out[4] = frame.band_id;
    std.mem.writeInt(u32, out[5..9], frame.stream_id, .little);
    std.mem.writeInt(u32, out[9..13], frame.sequence, .little);
    std.mem.writeInt(u64, out[13..21], frame.timestamp, .little);
    out[21] = if (frame.keyframe) 1 else 0;
    out[22] = @backingInt(frame.codec);
    if (frame.payload.len != 0) @memcpy(out[23..total], frame.payload);
    return total;
}

/// Decode a Cadence media frame borrowing `payload` from `wire`.
pub fn decodeCadenceFrame(wire: []const u8) CadenceFrameError!CadenceFrame {
    if (wire.len < cadence_min_frame_wire_bytes) return error.Truncated;
    const payload_len: usize = std.mem.readInt(u32, wire[0..4], .little);
    const band_id = wire[4];
    if (band_id < cadence_media_band_floor) return error.ControlBandId;
    if (wire.len < cadence_min_frame_wire_bytes + payload_len) return error.Truncated;
    if (wire.len > cadence_min_frame_wire_bytes + payload_len) return error.TrailingBytes;
    const codec = try CadenceCodecTag.fromByte(wire[22]);
    return .{
        .band_id = band_id,
        .stream_id = std.mem.readInt(u32, wire[5..9], .little),
        .sequence = std.mem.readInt(u32, wire[9..13], .little),
        .timestamp = std.mem.readInt(u64, wire[13..21], .little),
        .keyframe = (wire[21] & 1) != 0,
        .codec = codec,
        .payload = wire[23 .. 23 + payload_len],
    };
}

/// Fixed-capacity pool of independent streaming line framers.
pub fn ConnectionPool(comptime cap: usize) type {
    return struct {
        const Self = @This();

        active: [max_connections]bool = @splat(false),
        framers: [max_connections]Framer(cap) = @splat(.{}),

        pub fn open(self: *Self) ?u32 {
            for (&self.active, 0..) |*slot, i| {
                if (!slot.*) {
                    slot.* = true;
                    self.framers[i].reset();
                    return @intCast(i);
                }
            }
            return null;
        }

        pub fn close(self: *Self, id: u32) bool {
            if (id >= max_connections or !self.active[id]) return false;
            self.active[id] = false;
            self.framers[id].reset();
            return true;
        }

        pub fn reset(self: *Self, id: u32) bool {
            if (id >= max_connections or !self.active[id]) return false;
            self.framers[id].reset();
            return true;
        }

        pub fn feed(self: *Self, id: u32, bytes: []const u8) bool {
            if (id >= max_connections or !self.active[id]) return false;
            self.framers[id].feed(bytes);
            return true;
        }

        pub fn next(self: *Self, id: u32) ?[]const u8 {
            if (id >= max_connections or !self.active[id]) return null;
            return self.framers[id].next();
        }

        pub fn activeCount(self: *const Self) usize {
            var n: usize = 0;
            for (self.active) |a| {
                if (a) n += 1;
            }
            return n;
        }

        pub fn legacySlot0(self: *Self) *Framer(cap) {
            return &self.framers[0];
        }
    };
}

pub const EscapeError = error{BufTooSmall};

/// Streaming line framer over a fixed-capacity accumulator.
///
/// Splits on `\n`, stripping an optional preceding `\r`, so it accepts both CRLF
/// (IRC wire form) and bare LF. A line that would exceed `cap` without a newline
/// is dropped and framing resyncs at the next newline, rather than corrupting
/// every subsequent line. `next` copies each completed line into a stable slot,
/// so the returned slice survives the accumulator shift until the following call.
pub fn Framer(comptime cap: usize) type {
    return struct {
        const Self = @This();

        buf: [cap]u8 = undefined,
        len: usize = 0,
        /// True while discarding the tail of an over-long line (until its `\n`).
        skipping: bool = false,
        line: [cap]u8 = undefined,
        line_len: usize = 0,

        pub fn reset(self: *Self) void {
            self.len = 0;
            self.skipping = false;
            self.line_len = 0;
        }

        /// Append inbound bytes. Over-long lines (no `\n` within `cap`) are
        /// dropped; partial lines are retained until their newline arrives.
        pub fn feed(self: *Self, bytes: []const u8) void {
            for (bytes) |b| {
                if (self.skipping) {
                    if (b == '\n') self.skipping = false;
                    continue;
                }
                if (self.len == cap) {
                    // Filled without a newline: drop this line, resync.
                    self.len = 0;
                    self.skipping = (b != '\n');
                    continue;
                }
                self.buf[self.len] = b;
                self.len += 1;
            }
        }

        /// Pop the next complete line (CR/LF stripped), or null if none is
        /// buffered yet. Valid until the next `feed`/`next`/`reset`.
        pub fn next(self: *Self) ?[]const u8 {
            const nl = std.mem.indexOfScalar(u8, self.buf[0..self.len], '\n') orelse return null;
            var end = nl;
            if (end > 0 and self.buf[end - 1] == '\r') end -= 1;

            @memcpy(self.line[0..end], self.buf[0..end]);
            self.line_len = end;

            // Shift the consumed bytes (line + the newline) out of the buffer.
            const consumed = nl + 1;
            const rest = self.len - consumed;
            if (rest != 0) std.mem.copyForwards(u8, self.buf[0..rest], self.buf[consumed..self.len]);
            self.len = rest;

            return self.line[0..self.line_len];
        }
    };
}

/// Parse one framed line into an IRCv3 message view, or null when malformed.
/// The view's slices borrow `line`.
pub fn parse(line: []const u8) ?irc_line.LineView {
    return irc_line.parseLine(line) catch null;
}

/// Unescape an IRCv3 tag value (`\:` `\s` `\\` `\r` `\n`, trailing `\` dropped)
/// into `out`. Re-exported from the parser for the shim's symmetry.
pub fn unescapeTagValue(raw: []const u8, out: []u8) irc_line.UnescapeError![]const u8 {
    return irc_line.unescapeTagValue(raw, out);
}

/// Escape a raw tag value into `out` per IRCv3 message-tags rules — the inverse
/// of `unescapeTagValue`. Returns the written slice or `error.BufTooSmall`.
pub fn escapeTagValue(raw: []const u8, out: []u8) EscapeError![]const u8 {
    var n: usize = 0;
    for (raw) |c| {
        const pair: ?[2]u8 = switch (c) {
            ';' => .{ '\\', ':' },
            ' ' => .{ '\\', 's' },
            '\\' => .{ '\\', '\\' },
            '\r' => .{ '\\', 'r' },
            '\n' => .{ '\\', 'n' },
            else => null,
        };
        if (pair) |p| {
            if (n + 2 > out.len) return error.BufTooSmall;
            out[n] = p[0];
            out[n + 1] = p[1];
            n += 2;
        } else {
            if (n + 1 > out.len) return error.BufTooSmall;
            out[n] = c;
            n += 1;
        }
    }
    return out[0..n];
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "framer splits CRLF lines, including across feeds" {
    var f = Framer(64){};
    f.feed("PING :a\r\nPRIV");
    const first = f.next().?;
    try testing.expectEqualStrings("PING :a", first);
    try testing.expectEqual(@as(?[]const u8, null), f.next());
    f.feed("MSG #x :hi\r\n");
    try testing.expectEqualStrings("PRIVMSG #x :hi", f.next().?);
    try testing.expectEqual(@as(?[]const u8, null), f.next());
}

test "framer accepts bare LF and strips stray CR" {
    var f = Framer(64){};
    f.feed("A\nB\r\n");
    try testing.expectEqualStrings("A", f.next().?);
    try testing.expectEqualStrings("B", f.next().?);
    try testing.expectEqual(@as(?[]const u8, null), f.next());
}

test "framer drops an over-long line and resyncs at the next newline" {
    var f = Framer(8){};
    // 12 bytes with no newline overflows the 8-byte buffer; it is dropped.
    f.feed("XXXXXXXXXXXX\r\nGOOD\r\n");
    try testing.expectEqualStrings("GOOD", f.next().?);
    try testing.expectEqual(@as(?[]const u8, null), f.next());
}

test "parse surfaces tags, prefix, command, and params" {
    const view = parse("@id=42;k=v :nick!u@h PRIVMSG #chan :hello world").?;
    try testing.expectEqualStrings("PRIVMSG", view.command);
    try testing.expectEqualStrings("nick!u@h", view.prefix.?);
    try testing.expectEqual(@as(usize, 2), view.param_count);
    try testing.expectEqualStrings("#chan", view.paramSlice()[0]);
    try testing.expectEqualStrings("hello world", view.paramSlice()[1]);
    try testing.expectEqual(@as(usize, 2), view.tag_count);
}

test "parse returns null on a malformed line" {
    try testing.expectEqual(@as(?irc_line.LineView, null), parse("@bad"));
}

test "tag value escape/unescape round-trips the special characters" {
    const raw = "a b;c\\d\re\nf";
    var enc: [64]u8 = undefined;
    const escaped = try escapeTagValue(raw, &enc);
    try testing.expectEqualStrings("a\\sb\\:c\\\\d\\re\\nf", escaped);

    var dec: [64]u8 = undefined;
    const back = try unescapeTagValue(escaped, &dec);
    try testing.expectEqualStrings(raw, back);
}

test "escapeTagValue reports a too-small buffer" {
    var tiny: [1]u8 = undefined;
    try testing.expectError(error.BufTooSmall, escapeTagValue("  ", &tiny));
}

test "Wave 30: Cadence binary framing matches exact 23-byte LE wire layout and rejects bad frames" {
    const payload = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    var wire: [64]u8 = undefined;
    const n = try encodeCadenceFrame(.{
        .band_id = 65,
        .stream_id = 0x11223344,
        .sequence = 0x55667788,
        .timestamp = 0x0102030405060708,
        .keyframe = true,
        .codec = .cadencevox_audio,
        .payload = &payload,
    }, &wire);
    try testing.expectEqual(@as(usize, cadence_min_frame_wire_bytes + payload.len), n);

    const expected_hdr = [_]u8{
        0x04, 0x00, 0x00, 0x00, // payload_len LE
        0x41, // band_id = 65
        0x44, 0x33, 0x22, 0x11, // stream_id LE
        0x88, 0x77, 0x66, 0x55, // sequence LE
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // timestamp LE
        0x01, // flags (keyframe)
        0x01, // codec (cadencevox_audio)
    };
    try testing.expectEqualSlices(u8, &expected_hdr, wire[0..23]);
    const decoded = try decodeCadenceFrame(wire[0..n]);
    try testing.expectEqual(@as(u8, 65), decoded.band_id);
    try testing.expectEqual(@as(u32, 0x11223344), decoded.stream_id);
    try testing.expectEqual(@as(u32, 0x55667788), decoded.sequence);
    try testing.expectEqual(@as(u64, 0x0102030405060708), decoded.timestamp);
    try testing.expect(decoded.keyframe);
    try testing.expectEqual(CadenceCodecTag.cadencevox_audio, decoded.codec);
    try testing.expectEqualSlices(u8, &payload, decoded.payload);

    // Reject control band, truncated, trailing bytes, unknown codec, small buffer.
    try testing.expectError(error.ControlBandId, encodeCadenceFrame(.{
        .band_id = 63,
        .stream_id = 1,
        .sequence = 1,
        .timestamp = 1,
        .keyframe = false,
        .codec = .raw,
        .payload = &.{},
    }, &wire));
    try testing.expectError(error.Truncated, decodeCadenceFrame(wire[0 .. n - 1]));
    wire[n] = 0;
    try testing.expectError(error.TrailingBytes, decodeCadenceFrame(wire[0 .. n + 1]));
    wire[22] = 0x99;
    try testing.expectError(error.UnknownCodecTag, decodeCadenceFrame(wire[0..n]));
    try testing.expectError(error.BufferTooSmall, encodeCadenceFrame(.{
        .band_id = 64,
        .stream_id = 1,
        .sequence = 1,
        .timestamp = 1,
        .keyframe = false,
        .codec = .raw,
        .payload = &payload,
    }, wire[0..10]));
}

test "Wave 30: ConnectionPool isolates 8 slots, reports exhaustion, and reuses closed slots" {
    var pool: ConnectionPool(64) = .{};
    var ids: [max_connections]u32 = undefined;
    for (&ids) |*id| id.* = pool.open().?;
    try testing.expectEqual(max_connections, pool.activeCount());
    try testing.expectEqual(@as(?u32, null), pool.open());

    try testing.expect(pool.feed(ids[0], "PING :zero\r\n"));
    try testing.expect(pool.feed(ids[7], "PING :seven\r\n"));
    try testing.expectEqualStrings("PING :zero", pool.next(ids[0]).?);
    try testing.expectEqual(@as(?[]const u8, null), pool.next(ids[1]));
    try testing.expectEqualStrings("PING :seven", pool.next(ids[7]).?);

    try testing.expect(pool.close(ids[3]));
    try testing.expect(!pool.close(ids[3]));
    try testing.expect(!pool.feed(ids[3], "X\r\n"));
    try testing.expectEqual(max_connections - 1, pool.activeCount());
    const reused = pool.open().?;
    try testing.expectEqual(ids[3], reused);
    try testing.expect(pool.feed(reused, "PONG :reused\r\n"));
    try testing.expectEqualStrings("PONG :reused", pool.next(reused).?);
    try testing.expect(pool.reset(reused));
    try testing.expectEqual(@as(?[]const u8, null), pool.next(reused));
}
