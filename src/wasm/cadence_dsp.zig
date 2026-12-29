// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Allocation-free browser media DSP primitives for Cadence WASM (#32).
//!
//! Pure `std` so it compiles cleanly for `wasm32-freestanding` and is unit
//! tested natively via `src/root.zig`. Provides:
//!   - integer mean-absolute VAD (`vadMeanAbs`, `vadActive`)
//!   - damped repetition PLC (`plcConceal`)
//!   - fixed-capacity wrap-safe jitter ring (`JitterRing`)
//!   - domain-separated keyed BLAKE3 frame MAC (`frameMacTag`, `frameMacVerify`)

const std = @import("std");
const Blake3 = std.crypto.hash.Blake3;

pub const mac_tag_len: usize = 16;
pub const mac_key_len: usize = 32;
const mac_domain = "onyx-wasm-frame-mac-v1\x00";

/// Mean absolute PCM amplitude across `pcm`, safe for `std.math.minInt(i16)`.
pub fn vadMeanAbs(pcm: []const i16) u16 {
    if (pcm.len == 0) return 0;
    var sum: u64 = 0;
    for (pcm) |s| {
        sum += @as(u64, @abs(s));
    }
    const mean = sum / @as(u64, pcm.len);
    return @intCast(@min(mean, @as(u64, std.math.maxInt(u16))));
}

/// True when `vadMeanAbs(pcm)` meets or exceeds `threshold`.
pub fn vadActive(pcm: []const i16, threshold: u16) bool {
    return vadMeanAbs(pcm) >= threshold;
}

/// Conceal one missing audio frame by repeating `prev` attenuated by
/// `decay_num / decay_den` (clamped to `[0, 1]`). Zero-fills when `prev` is
/// empty or `decay_den == 0`. Returns the number of samples written.
pub fn plcConceal(prev: []const i16, out: []i16, decay_num: u16, decay_den: u16) usize {
    if (out.len == 0) return 0;
    if (prev.len == 0 or decay_den == 0) {
        @memset(out, 0);
        return out.len;
    }
    const clamped_num: i64 = @min(decay_num, decay_den);
    const den: i64 = decay_den;
    for (out, 0..) |*dst, i| {
        const src: i64 = prev[i % prev.len];
        const scaled = @divTrunc(src * clamped_num, den);
        dst.* = @intCast(std.math.clamp(scaled, std.math.minInt(i16), std.math.maxInt(i16)));
    }
    return out.len;
}

/// Wrap-safe signed comparison: true when `a` precedes `b` in 32-bit sequence space.
fn seqLess(a: u32, b: u32) bool {
    return @as(i32, @bitCast(a -% b)) < 0;
}

/// Fixed-capacity reorder buffer keyed by wrapping `u32` sequence numbers.
pub fn JitterRing(comptime capacity: usize, comptime max_payload: usize) type {
    comptime {
        if (capacity == 0) @compileError("JitterRing capacity must be > 0");
    }
    return struct {
        const Self = @This();

        const Slot = struct {
            occupied: bool = false,
            seq: u32 = 0,
            len: usize = 0,
            data: [max_payload]u8 = undefined,
        };

        slots: [capacity]Slot = @splat(.{}),
        next_seq: u32 = 0,
        count: usize = 0,

        pub fn reset(self: *Self, start_seq: u32) void {
            for (&self.slots) |*s| s.occupied = false;
            self.next_seq = start_seq;
            self.count = 0;
        }

        pub fn buffered(self: *const Self) usize {
            return self.count;
        }

        /// Insert `payload` for `seq`. Rejects oversized payloads, late frames
        /// strictly before `next_seq`, frames beyond `capacity`, and duplicates.
        pub fn push(self: *Self, seq: u32, payload: []const u8) bool {
            if (payload.len > max_payload) return false;
            if (seqLess(seq, self.next_seq)) return false;
            const offset = seq -% self.next_seq;
            if (offset >= capacity) return false;
            const idx: usize = @intCast(seq % capacity);
            const slot = &self.slots[idx];
            if (slot.occupied) {
                return false;
            }
            slot.occupied = true;
            slot.seq = seq;
            slot.len = payload.len;
            if (payload.len != 0) @memcpy(slot.data[0..payload.len], payload);
            self.count += 1;
            return true;
        }

        /// Pop the frame at `next_seq` into `out`, returning its length, or null
        /// when `next_seq` has not arrived (or `out` is too small).
        pub fn popNext(self: *Self, out: []u8) ?usize {
            const idx: usize = @intCast(self.next_seq % capacity);
            const slot = &self.slots[idx];
            if (!slot.occupied or slot.seq != self.next_seq) return null;
            if (out.len < slot.len) return null;
            const n = slot.len;
            if (n != 0) @memcpy(out[0..n], slot.data[0..n]);
            slot.occupied = false;
            self.count -= 1;
            self.next_seq +%= 1;
            return n;
        }

        /// Advance past a missing `next_seq` (for PLC) and drop any stale slot.
        pub fn skipGap(self: *Self) void {
            const idx: usize = @intCast(self.next_seq % capacity);
            const slot = &self.slots[idx];
            if (slot.occupied and slot.seq == self.next_seq) {
                slot.occupied = false;
                self.count -= 1;
            }
            self.next_seq +%= 1;
        }
    };
}

/// Compute a 16-byte domain-separated keyed BLAKE3 authentication tag over
/// `header` and `payload` (length-prefixed so header/payload boundaries cannot alias).
pub fn frameMacTag(key: *const [mac_key_len]u8, header: []const u8, payload: []const u8) [mac_tag_len]u8 {
    var hasher = Blake3.init(.{ .key = key.* });
    hasher.update(mac_domain);
    var hdr_len_le: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr_len_le, @intCast(header.len), .little);
    hasher.update(&hdr_len_le);
    hasher.update(header);
    hasher.update(payload);
    var full: [Blake3.digest_length]u8 = undefined;
    hasher.final(&full);
    defer std.crypto.secureZero(u8, &full);
    var tag: [mac_tag_len]u8 = undefined;
    @memcpy(&tag, full[0..mac_tag_len]);
    return tag;
}

/// Constant-time verification of `expected_tag` against `frameMacTag`.
pub fn frameMacVerify(
    key: *const [mac_key_len]u8,
    header: []const u8,
    payload: []const u8,
    expected_tag: *const [mac_tag_len]u8,
) bool {
    var computed = frameMacTag(key, header, payload);
    defer std.crypto.secureZero(u8, &computed);
    return std.crypto.timing_safe.eql([mac_tag_len]u8, computed, expected_tag.*);
}

const testing = std.testing;

test "Wave 30: cadence_dsp VAD handles silence, speech, and i16 minimum safely" {
    try testing.expectEqual(@as(u16, 0), vadMeanAbs(&.{}));
    try testing.expectEqual(@as(u16, 0), vadMeanAbs(&.{ 0, 0, 0 }));
    try testing.expectEqual(@as(u16, 32768), vadMeanAbs(&.{ std.math.minInt(i16), std.math.minInt(i16) }));
    try testing.expect(!vadActive(&.{ 10, -10, 5, -5 }, 20));
    try testing.expect(vadActive(&.{ 100, -100, 50, -50 }, 50));
}

test "Wave 30: cadence_dsp PLC attenuates, clamps, and zero-fills safely" {
    var out: [4]i16 = undefined;
    try testing.expectEqual(@as(usize, 4), plcConceal(&.{ 1000, -1000 }, &out, 1, 2));
    try testing.expectEqualSlices(i16, &.{ 500, -500, 500, -500 }, &out);

    try testing.expectEqual(@as(usize, 4), plcConceal(&.{ 1000, -1000 }, &out, 5, 2));
    try testing.expectEqualSlices(i16, &.{ 1000, -1000, 1000, -1000 }, &out);

    try testing.expectEqual(@as(usize, 4), plcConceal(&.{}, &out, 1, 2));
    try testing.expectEqualSlices(i16, &.{ 0, 0, 0, 0 }, &out);

    try testing.expectEqual(@as(usize, 4), plcConceal(&.{ 100, 200 }, &out, 1, 0));
    try testing.expectEqualSlices(i16, &.{ 0, 0, 0, 0 }, &out);
}

test "Wave 30: cadence_dsp JitterRing handles out-of-order, wrap-around, dupes, and gaps" {
    var ring: JitterRing(4, 16) = .{};
    const start: u32 = std.math.maxInt(u32) - 1;
    ring.reset(start);
    try testing.expectEqual(@as(usize, 0), ring.buffered());

    try testing.expect(ring.push(start +% 2, "two"));
    try testing.expect(ring.push(start, "zero"));
    try testing.expect(!ring.push(start, "dup"));
    try testing.expect(!ring.push(start -% 1, "late"));
    try testing.expect(!ring.push(start +% 4, "too-far"));
    try testing.expectEqual(@as(usize, 2), ring.buffered());

    var buf: [16]u8 = undefined;
    const n0 = ring.popNext(&buf).?;
    try testing.expectEqualStrings("zero", buf[0..n0]);
    try testing.expectEqual(@as(?usize, null), ring.popNext(&buf)); // gap at start+1
    ring.skipGap();
    const n2 = ring.popNext(&buf).?;
    try testing.expectEqualStrings("two", buf[0..n2]);
    try testing.expectEqual(@as(usize, 0), ring.buffered());
}

test "Wave 30: cadence_dsp keyed BLAKE3 frame MAC rejects tampering and boundary aliasing" {
    const key: [mac_key_len]u8 = @splat(0x5a);
    const other_key: [mac_key_len]u8 = @splat(0xa5);
    const tag = frameMacTag(&key, "ab", "cd");
    try testing.expect(frameMacVerify(&key, "ab", "cd", &tag));
    try testing.expect(!frameMacVerify(&other_key, "ab", "cd", &tag));
    try testing.expect(!frameMacVerify(&key, "a", "bcd", &tag));
    try testing.expect(!frameMacVerify(&key, "ab", "ce", &tag));

    var bad = tag;
    bad[0] ^= 1;
    try testing.expect(!frameMacVerify(&key, "ab", "cd", &bad));
}
