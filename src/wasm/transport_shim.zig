// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! WASM browser transport shim export surface (#32).
//!
//! Compiled to `wasm32-freestanding` (`zig build wasm`), this exposes the
//! `browser_transport` core to Ocean's in-page client over a single module
//! instance with fixed linear-memory buffers — no allocator crosses the FFI.
//!
//! Inbound flow (server -> browser, over a WebSocket):
//!   1. JS copies received bytes into the buffer at `rx_buf_ptr()` (`rx_buf_cap`).
//!   2. JS calls `rx_push(len)` to hand them to the line framer.
//!   3. JS loops `rx_poll()`; each non-negative return is the byte length of one
//!      complete line, now at `line_ptr()`.
//!   4. JS calls `rx_parse()` to structure that line: it returns the parameter
//!      count (or -1 if malformed) and fills `fields_ptr()` with a flat u16
//!      descriptor of (offset,len) spans into `line_ptr()`:
//!        [tags_off, tags_len, prefix_off, prefix_len, cmd_off, cmd_len,
//!         nparam, p0_off, p0_len, p1_off, p1_len, ...]
//!      A span with len 0 and off 0 means absent (tags/prefix).
//!
//! Tag value codecs (offsets are caller-chosen scratch regions in linear memory):
//!   `escape_tag` / `unescape_tag` convert between raw and IRCv3 wire form,
//!   returning the written length or -1 on overflow/malformed input.
const irc_line = @import("../proto/irc_line.zig");
const bt = @import("browser_transport.zig");

const line_cap: usize = bt.max_line + 2;

var pool: bt.ConnectionPool(line_cap) = .{};
/// Inbound staging buffer: JS writes WebSocket bytes here before `rx_push`.
var rx_buf: [32 * 1024]u8 = undefined;
/// The most recently popped line (raw, CR/LF stripped).
var line_buf: [line_cap]u8 = undefined;
var line_len: usize = 0;
/// Flat parse descriptor: 3 fixed spans (tags/prefix/command) + nparam + params.
var fields: [7 + 2 * irc_line.MAXPARA]u16 = undefined;
/// Flat Cadence media frame metadata descriptor:
/// `[band_id, stream_id, seq, ts_lo, ts_hi, keyframe, codec, payload_off, payload_len]`.
var cadence_meta: [9]u32 = @splat(0);

export fn rx_buf_ptr() [*]u8 {
    return &rx_buf;
}

export fn rx_buf_cap() u32 {
    return rx_buf.len;
}

/// Feed `len` bytes (from the start of `rx_buf`) into the legacy slot-0 framer.
export fn rx_push(len: u32) void {
    const n = @min(@as(usize, len), rx_buf.len);
    pool.legacySlot0().feed(rx_buf[0..n]);
}

/// Pop the next complete line from slot 0 into `line_buf`; returns length or -1.
export fn rx_poll() i32 {
    const line = pool.legacySlot0().next() orelse return -1;
    @memcpy(line_buf[0..line.len], line);
    line_len = line.len;
    return @intCast(line.len);
}

export fn line_ptr() [*]const u8 {
    return &line_buf;
}

export fn fields_ptr() [*]const u16 {
    return &fields;
}

/// Parse the current `line_buf` into `fields`; returns the parameter count or -1.
export fn rx_parse() i32 {
    const view = bt.parse(line_buf[0..line_len]) orelse return -1;
    const base = @intFromPtr(&line_buf[0]);

    setSpan(0, view.tags_raw, base);
    setSpan(2, view.prefix, base);
    fields[4] = @intCast(@intFromPtr(view.command.ptr) - base);
    fields[5] = @intCast(view.command.len);

    const np = @min(view.param_count, irc_line.MAXPARA);
    fields[6] = @intCast(np);
    var i: usize = 0;
    while (i < np) : (i += 1) {
        const p = view.params[i];
        fields[7 + i * 2] = @intCast(@intFromPtr(p.ptr) - base);
        fields[8 + i * 2] = @intCast(p.len);
    }
    return @intCast(np);
}

// --- Multi-connection pool exports (8 slots) -------------------------------

export fn conn_open() i32 {
    const id = pool.open() orelse return -1;
    return @intCast(id);
}

export fn conn_close(conn_id: u32) i32 {
    return if (pool.close(conn_id)) 0 else -1;
}

export fn conn_reset(conn_id: u32) i32 {
    return if (pool.reset(conn_id)) 0 else -1;
}

export fn conn_rx_push(conn_id: u32, len: u32) i32 {
    const n = @min(@as(usize, len), rx_buf.len);
    return if (pool.feed(conn_id, rx_buf[0..n])) @intCast(n) else -1;
}

export fn conn_rx_poll(conn_id: u32) i32 {
    const line = pool.next(conn_id) orelse return -1;
    @memcpy(line_buf[0..line.len], line);
    line_len = line.len;
    return @intCast(line.len);
}

export fn conn_rx_parse(conn_id: u32) i32 {
    if (conn_id >= bt.max_connections or !pool.active[conn_id]) return -1;
    return rx_parse();
}

// --- Binary Cadence media framing exports ----------------------------------

export fn cadence_header_len() u32 {
    return bt.cadence_min_frame_wire_bytes;
}

export fn cadence_frame_meta_ptr() [*]u32 {
    return &cadence_meta;
}

export fn cadence_frame_encode(payload_ptr: [*]const u8, payload_len: u32, out_ptr: [*]u8, out_cap: u32) i32 {
    if (cadence_meta[0] > 255 or cadence_meta[6] > 255) return -1;
    const codec = bt.CadenceCodecTag.fromByte(@intCast(cadence_meta[6])) catch return -1;
    const ts: u64 = (@as(u64, cadence_meta[4]) << 32) | @as(u64, cadence_meta[3]);
    const written = bt.encodeCadenceFrame(.{
        .band_id = @intCast(cadence_meta[0]),
        .stream_id = cadence_meta[1],
        .sequence = cadence_meta[2],
        .timestamp = ts,
        .keyframe = cadence_meta[5] != 0,
        .codec = codec,
        .payload = payload_ptr[0..payload_len],
    }, out_ptr[0..out_cap]) catch return -1;
    return @intCast(written);
}

export fn cadence_frame_decode(wire_ptr: [*]const u8, wire_len: u32) i32 {
    const frame = bt.decodeCadenceFrame(wire_ptr[0..wire_len]) catch return -1;
    cadence_meta[0] = frame.band_id;
    cadence_meta[1] = frame.stream_id;
    cadence_meta[2] = frame.sequence;
    cadence_meta[3] = @truncate(frame.timestamp);
    cadence_meta[4] = @truncate(frame.timestamp >> 32);
    cadence_meta[5] = if (frame.keyframe) 1 else 0;
    cadence_meta[6] = @backingInt(frame.codec);
    cadence_meta[7] = bt.cadence_min_frame_wire_bytes;
    cadence_meta[8] = @intCast(frame.payload.len);
    return @intCast(frame.payload.len);
}

fn setSpan(idx: usize, span: ?[]const u8, base: usize) void {
    if (span) |s| {
        fields[idx] = @intCast(@intFromPtr(s.ptr) - base);
        fields[idx + 1] = @intCast(s.len);
    } else {
        fields[idx] = 0;
        fields[idx + 1] = 0;
    }
}

/// Escape a raw tag value (at `ptr[0..len]`) into `out[0..out_cap]`; returns the
/// written length or -1 if it would overflow.
export fn escape_tag(ptr: [*]const u8, len: u32, out: [*]u8, out_cap: u32) i32 {
    const r = bt.escapeTagValue(ptr[0..len], out[0..out_cap]) catch return -1;
    return @intCast(r.len);
}

/// Unescape an IRCv3 tag value into `out[0..out_cap]`; returns length or -1.
export fn unescape_tag(ptr: [*]const u8, len: u32, out: [*]u8, out_cap: u32) i32 {
    const r = bt.unescapeTagValue(ptr[0..len], out[0..out_cap]) catch return -1;
    return @intCast(r.len);
}
