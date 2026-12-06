// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Allocation-free wire codec for a single client's IRCv3 MONITOR watch list
//! and its draft/metadata-2 key subscriptions.
//!
//! Companion to `conn_capsule.zig`. Used by the Helix in-process upgrade
//! (UPGRADE command) to serialize each client's monitored-nick set (and, from
//! v2, its METADATA SUB key set) before `execve` and restore it in the
//! successor process, so contact-notification and metadata-subscription state
//! survive an in-place upgrade. The codec is pure and std-only: it never
//! allocates. Decoded target/key slices borrow the input buffer, so the caller
//! must keep that buffer alive for as long as the returned `MonitorCapsule` is
//! used.
//!
//! Wire layout (all integers big-endian):
//!   v1: magic(4) version(1)=1 client_id(u64) target_count(u16)
//!       each target: u16 len + bytes
//!   v2: the exact v1 layout with version(1)=2, followed by the subs tail
//!       nsubs(u8) each key: klen(u8) + bytes
//!       (nsubs <= metadata_subs.max_subs; each key satisfies
//!       metadata_subs.validKey; no duplicates; nothing may follow).
//!
//! The prefix (magic, version, client_id) is identical across versions so the
//! fd join key can be read without a full decode. The encoder always writes
//! the current `version`; the decoder accepts v1 (deployed predecessor, empty
//! subs) and v2, and fails closed on anything else or on a malformed tail.
//!
//! `client_id` ties the watch list back to a connection (the same id space as
//! `MonitorStore.ClientId`); `targets` are the monitored nicks; `subs` are the
//! subscribed metadata keys.

const std = @import("std");
const metadata_subs = @import("../metadata_subs.zig");

/// File magic identifying a monitor capsule record.
pub const magic = [_]u8{ 'H', 'M', 'O', 'N' };

/// Wire format version written by `encode`. Bump on any layout change.
pub const version: u8 = 2;
/// Oldest wire version `decode` still accepts (the deployed predecessor's).
pub const min_version: u8 = 1;

/// Most subscription keys one capsule may carry.
pub const max_subs: usize = metadata_subs.max_subs;

/// Maximum encodable string length and target count.
const max_str_len: usize = 0xFFFF;
const max_count: usize = 0xFFFF;

/// Errors produced by the codec.
pub const Error = error{
    /// The input buffer ended before a complete record could be read,
    /// or the output buffer was too small to hold the record.
    Truncated,
    /// The magic bytes did not match.
    BadMagic,
    /// The version byte is not a supported version (or, for
    /// `decodeVersioned`, not the expected one).
    BadVersion,
    /// More targets/keys than the caller-provided output slice (decode) or
    /// than the wire format can represent (encode) could hold.
    TooMany,
    /// A complete record was followed by unauthenticated/unknown bytes.
    TrailingBytes,
    /// A subscription key is empty, too long, or outside the key grammar.
    InvalidKey,
    /// The same subscription key appears twice.
    DuplicateKey,
};

/// A single client's resumable MONITOR watch list and METADATA subscriptions.
pub const MonitorCapsule = struct {
    client_id: u64,
    targets: []const []const u8,
    /// Subscribed metadata keys (empty when decoded from a v1 record).
    subs: []const []const u8 = &.{},

    /// Exact byte length `encode` will produce for `self` (assuming the
    /// record is encodable). Lets callers size an exact output buffer.
    pub fn encodedLen(self: MonitorCapsule) usize {
        var n: usize = magic.len + 1 + 8 + 2 + 1;
        for (self.targets) |t| n += 2 + t.len;
        for (self.subs) |k| n += 1 + k.len;
        return n;
    }

    /// Serialize `self` into `out` at the current `version`. Returns the
    /// written prefix of `out`.
    ///
    /// Returns `error.TooMany` if the target list, any single target, or the
    /// subscription list exceeds what the wire format can represent,
    /// `error.InvalidKey`/`error.DuplicateKey` for a subscription set the
    /// decoder would reject, or `error.Truncated` if `out` is too small.
    pub fn encode(self: MonitorCapsule, out: []u8) Error![]const u8 {
        if (self.targets.len > max_count) return error.TooMany;
        try validateSubs(self.subs);

        var pos: usize = 0;

        // magic(4)
        try writeBytes(out, &pos, &magic);
        // version(1)
        try writeByte(out, &pos, version);
        // client_id(u64 BE)
        try writeU64(out, &pos, self.client_id);
        // target_count(u16 BE)
        try writeU16(out, &pos, @intCast(self.targets.len));

        // Each target: u16 len + bytes.
        for (self.targets) |target| {
            try writeStr(out, &pos, target);
        }

        // v2 subs tail: u8 count, each key u8 len + bytes.
        try writeByte(out, &pos, @intCast(self.subs.len));
        for (self.subs) |key| {
            try writeByte(out, &pos, @intCast(key.len));
            try writeBytes(out, &pos, key);
        }

        return out[0..pos];
    }

    /// Parse a v1 or v2 `MonitorCapsule` from `bytes`, filling `targets_out`
    /// with borrowing slices into `bytes`. `bytes` must outlive the result.
    ///
    /// The v2 subscription tail is fully validated but NOT returned (`subs` is
    /// always empty). Helix adoption must use `decodeVersioned`, which binds
    /// the body to the header version and returns the subscriptions.
    ///
    /// Returns `error.TooMany` if the encoded target count exceeds
    /// `targets_out.len`.
    pub fn decode(bytes: []const u8, targets_out: [][]const u8) Error!MonitorCapsule {
        var scratch: [max_subs][]const u8 = undefined;
        var decoded = try decodeImpl(bytes, null, targets_out, &scratch);
        decoded.subs = &.{};
        return decoded;
    }

    /// Parse a v1 or v2 record like `decode`, additionally filling `subs_out`
    /// with borrowing key slices (empty for v1) and requiring the wire version
    /// byte to equal `expected_version` (the Helix capsule header's version),
    /// returning `error.BadVersion` otherwise. `error.TooMany` if the key
    /// count exceeds `subs_out.len`. This binds the container header to the
    /// body layout so a v2 header cannot smuggle a v1 body or vice versa.
    pub fn decodeVersioned(bytes: []const u8, expected_version: u16, targets_out: [][]const u8, subs_out: [][]const u8) Error!MonitorCapsule {
        return decodeImpl(bytes, expected_version, targets_out, subs_out);
    }

    /// The wire version byte of an encoded record, without decoding the body.
    pub fn wireVersion(bytes: []const u8) Error!u8 {
        if (bytes.len < magic.len + 1) return error.Truncated;
        if (!std.mem.eql(u8, bytes[0..magic.len], &magic)) return error.BadMagic;
        return bytes[magic.len];
    }

    fn decodeImpl(bytes: []const u8, expected_version: ?u16, targets_out: [][]const u8, subs_out: [][]const u8) Error!MonitorCapsule {
        var pos: usize = 0;

        const got_magic = try readBytes(bytes, &pos, magic.len);
        if (!std.mem.eql(u8, got_magic, &magic)) return error.BadMagic;

        const got_version = try readByte(bytes, &pos);
        if (got_version < min_version or got_version > version) return error.BadVersion;
        if (expected_version) |want| {
            if (want != got_version) return error.BadVersion;
        }

        const client_id = try readU64(bytes, &pos);
        const count = try readU16(bytes, &pos);
        if (count > targets_out.len) return error.TooMany;

        var i: usize = 0;
        while (i < count) : (i += 1) {
            targets_out[i] = try readStr(bytes, &pos);
        }

        var nsubs: usize = 0;
        if (got_version >= 2) {
            nsubs = try readByte(bytes, &pos);
            if (nsubs > max_subs or nsubs > subs_out.len) return error.TooMany;
            var k: usize = 0;
            while (k < nsubs) : (k += 1) {
                const klen = try readByte(bytes, &pos);
                const key = try readBytes(bytes, &pos, klen);
                if (!metadata_subs.validKey(key)) return error.InvalidKey;
                for (subs_out[0..k]) |prior| {
                    if (std.mem.eql(u8, prior, key)) return error.DuplicateKey;
                }
                subs_out[k] = key;
            }
        }
        if (pos != bytes.len) return error.TrailingBytes;

        return .{
            .client_id = client_id,
            .targets = targets_out[0..count],
            .subs = subs_out[0..nsubs],
        };
    }
};

/// Collect borrowing slices of every key in `subs` into `out` (for `encode`).
/// The result borrows `subs`, which must outlive it.
pub fn subsSlices(subs: *const metadata_subs.Subs, out: *[max_subs][]const u8) []const []const u8 {
    const n = subs.len();
    for (0..n) |i| out[i] = subs.get(i);
    return out[0..n];
}

fn validateSubs(subs: []const []const u8) Error!void {
    if (subs.len > max_subs) return error.TooMany;
    for (subs, 0..) |key, i| {
        if (!metadata_subs.validKey(key)) return error.InvalidKey;
        for (subs[0..i]) |prior| {
            if (std.mem.eql(u8, prior, key)) return error.DuplicateKey;
        }
    }
}

// --- encode helpers ---------------------------------------------------------

fn writeBytes(out: []u8, pos: *usize, src: []const u8) Error!void {
    if (pos.* + src.len > out.len) return error.Truncated;
    @memcpy(out[pos.* .. pos.* + src.len], src);
    pos.* += src.len;
}

fn writeByte(out: []u8, pos: *usize, val: u8) Error!void {
    if (pos.* + 1 > out.len) return error.Truncated;
    out[pos.*] = val;
    pos.* += 1;
}

fn writeU16(out: []u8, pos: *usize, val: u16) Error!void {
    if (pos.* + 2 > out.len) return error.Truncated;
    std.mem.writeInt(u16, out[pos.*..][0..2], val, .big);
    pos.* += 2;
}

fn writeU64(out: []u8, pos: *usize, val: u64) Error!void {
    if (pos.* + 8 > out.len) return error.Truncated;
    std.mem.writeInt(u64, out[pos.*..][0..8], val, .big);
    pos.* += 8;
}

fn writeStr(out: []u8, pos: *usize, str: []const u8) Error!void {
    if (str.len > max_str_len) return error.TooMany;
    try writeU16(out, pos, @intCast(str.len));
    try writeBytes(out, pos, str);
}

// --- decode helpers ---------------------------------------------------------

fn readBytes(bytes: []const u8, pos: *usize, n: usize) Error![]const u8 {
    if (pos.* + n > bytes.len) return error.Truncated;
    const slice = bytes[pos.* .. pos.* + n];
    pos.* += n;
    return slice;
}

fn readByte(bytes: []const u8, pos: *usize) Error!u8 {
    if (pos.* + 1 > bytes.len) return error.Truncated;
    const val = bytes[pos.*];
    pos.* += 1;
    return val;
}

fn readU16(bytes: []const u8, pos: *usize) Error!u16 {
    if (pos.* + 2 > bytes.len) return error.Truncated;
    const val = std.mem.readInt(u16, bytes[pos.*..][0..2], .big);
    pos.* += 2;
    return val;
}

fn readU64(bytes: []const u8, pos: *usize) Error!u64 {
    if (pos.* + 8 > bytes.len) return error.Truncated;
    const val = std.mem.readInt(u64, bytes[pos.*..][0..8], .big);
    pos.* += 8;
    return val;
}

fn readStr(bytes: []const u8, pos: *usize) Error![]const u8 {
    const len = try readU16(bytes, pos);
    return readBytes(bytes, pos, len);
}

// --- tests ------------------------------------------------------------------

/// Frozen copy of the deployed v1 encoder (pre-subscription layout), so the
/// compatibility tests decode exactly what the predecessor emits.
fn encodeV1Frozen(client_id: u64, targets: []const []const u8, out: []u8) Error![]const u8 {
    var pos: usize = 0;
    try writeBytes(out, &pos, &magic);
    try writeByte(out, &pos, 1);
    try writeU64(out, &pos, client_id);
    try writeU16(out, &pos, @intCast(targets.len));
    for (targets) |t| try writeStr(out, &pos, t);
    return out[0..pos];
}

test "round-trip a client_id with three monitored nicks" {
    const targets = [_][]const u8{ "Alice", "Bob", "Charlie" };
    const original = MonitorCapsule{
        .client_id = 0xDEAD_BEEF_CAFE_F00D,
        .targets = &targets,
    };

    var buf: [512]u8 = undefined;
    const wire = try original.encode(&buf);

    var out: [8][]const u8 = undefined;
    const decoded = try MonitorCapsule.decode(wire, &out);

    try std.testing.expectEqual(original.client_id, decoded.client_id);
    try std.testing.expectEqual(@as(usize, 3), decoded.targets.len);
    try std.testing.expectEqualStrings("Alice", decoded.targets[0]);
    try std.testing.expectEqualStrings("Bob", decoded.targets[1]);
    try std.testing.expectEqualStrings("Charlie", decoded.targets[2]);
}

test "round-trip with zero targets" {
    const original = MonitorCapsule{
        .client_id = 7,
        .targets = &[_][]const u8{},
    };

    var buf: [64]u8 = undefined;
    const wire = try original.encode(&buf);

    var out: [4][]const u8 = undefined;
    const decoded = try MonitorCapsule.decode(wire, &out);

    try std.testing.expectEqual(@as(u64, 7), decoded.client_id);
    try std.testing.expectEqual(@as(usize, 0), decoded.targets.len);
}

test "decode returns Truncated on a cut buffer" {
    const targets = [_][]const u8{ "abc", "def" };
    const original = MonitorCapsule{ .client_id = 1, .targets = &targets };

    var buf: [256]u8 = undefined;
    const wire = try original.encode(&buf);

    var out: [8][]const u8 = undefined;

    // Cut just before the end so a target read runs past the buffer.
    const cut = wire[0 .. wire.len - 2];
    try std.testing.expectError(error.Truncated, MonitorCapsule.decode(cut, &out));

    // An empty buffer cannot even hold the magic.
    try std.testing.expectError(error.Truncated, MonitorCapsule.decode(wire[0..0], &out));
}

test "decode returns BadMagic on corrupted magic" {
    const targets = [_][]const u8{"a"};
    const original = MonitorCapsule{ .client_id = 1, .targets = &targets };

    var buf: [256]u8 = undefined;
    const wire = try original.encode(&buf);

    var corrupted: [256]u8 = undefined;
    @memcpy(corrupted[0..wire.len], wire);
    corrupted[0] ^= 0xFF; // flip a magic byte

    var out: [8][]const u8 = undefined;
    try std.testing.expectError(error.BadMagic, MonitorCapsule.decode(corrupted[0..wire.len], &out));
}

test "decode returns BadVersion on a future version" {
    const targets = [_][]const u8{"a"};
    const original = MonitorCapsule{ .client_id = 1, .targets = &targets };

    var buf: [256]u8 = undefined;
    const wire = try original.encode(&buf);

    var bumped: [256]u8 = undefined;
    @memcpy(bumped[0..wire.len], wire);
    bumped[magic.len] = version +% 1; // version byte follows the magic

    var out: [8][]const u8 = undefined;
    try std.testing.expectError(error.BadVersion, MonitorCapsule.decode(bumped[0..wire.len], &out));
}

test "decode rejects trailing bytes" {
    const original = MonitorCapsule{ .client_id = 9, .targets = &.{} };
    var buf: [64]u8 = undefined;
    const wire = try original.encode(&buf);
    buf[wire.len] = 0;
    var out: [1][]const u8 = undefined;
    try std.testing.expectError(error.TrailingBytes, MonitorCapsule.decode(buf[0 .. wire.len + 1], &out));
}

test "decode returns TooMany when targets_out is too small" {
    const targets = [_][]const u8{ "one", "two", "three" };
    const original = MonitorCapsule{ .client_id = 99, .targets = &targets };

    var buf: [256]u8 = undefined;
    const wire = try original.encode(&buf);

    var out: [2][]const u8 = undefined; // smaller than the 3 encoded targets
    try std.testing.expectError(error.TooMany, MonitorCapsule.decode(wire, &out));
}

test "v2 round-trips targets and metadata subscriptions" {
    const targets = [_][]const u8{ "Alice", "Bob" };
    const keys = [_][]const u8{ "avatar", "comicchat/character", "display-name.v2_x" };
    const original = MonitorCapsule{ .client_id = 42, .targets = &targets, .subs = &keys };

    var buf: [256]u8 = undefined;
    const wire = try original.encode(&buf);
    try std.testing.expectEqual(original.encodedLen(), wire.len);
    try std.testing.expectEqual(@as(u8, 2), try MonitorCapsule.wireVersion(wire));

    var out: [4][]const u8 = undefined;
    var subs_out: [max_subs][]const u8 = undefined;
    const decoded = try MonitorCapsule.decodeVersioned(wire, 2, &out, &subs_out);
    try std.testing.expectEqual(@as(u64, 42), decoded.client_id);
    try std.testing.expectEqual(@as(usize, 2), decoded.targets.len);
    try std.testing.expectEqualStrings("Bob", decoded.targets[1]);
    try std.testing.expectEqual(@as(usize, 3), decoded.subs.len);
    for (keys, decoded.subs) |want, got| try std.testing.expectEqualStrings(want, got);
    // A v2 body under a v1 header is a version mismatch.
    try std.testing.expectError(error.BadVersion, MonitorCapsule.decodeVersioned(wire, 1, &out, &subs_out));
}

test "v2 round-trips a full metadata_subs.Subs set" {
    var set: metadata_subs.Subs = .{};
    var kbuf: [8]u8 = undefined;
    for (0..max_subs) |i| {
        try std.testing.expectEqual(metadata_subs.AddResult.added, set.add(try std.fmt.bufPrint(&kbuf, "k{d}", .{i})));
    }
    var slices: [max_subs][]const u8 = undefined;
    const original = MonitorCapsule{ .client_id = 3, .targets = &.{}, .subs = subsSlices(&set, &slices) };
    var buf: [256]u8 = undefined;
    const wire = try original.encode(&buf);
    var no_targets: [0][]const u8 = undefined;
    var subs_out: [max_subs][]const u8 = undefined;
    const decoded = try MonitorCapsule.decodeVersioned(wire, 2, &no_targets, &subs_out);
    var restored: metadata_subs.Subs = .{};
    for (decoded.subs) |k| try std.testing.expectEqual(metadata_subs.AddResult.added, restored.add(k));
    try std.testing.expectEqual(set.len(), restored.len());
    for (0..set.len()) |i| try std.testing.expect(restored.contains(set.get(i)));
}

test "v1 predecessor bytes decode with empty subscriptions" {
    const targets = [_][]const u8{ "Alice", "Bob" };
    var buf: [128]u8 = undefined;
    const wire = try encodeV1Frozen(0x0102_0304, &targets, &buf);
    // Hand-checked header: HMON, version 1, client_id BE, count 2.
    try std.testing.expectEqualSlices(u8, "HMON\x01\x00\x00\x00\x00\x01\x02\x03\x04\x00\x02", wire[0..15]);

    var out: [4][]const u8 = undefined;
    var subs_out: [max_subs][]const u8 = undefined;
    const decoded = try MonitorCapsule.decodeVersioned(wire, 1, &out, &subs_out);
    try std.testing.expectEqual(@as(u64, 0x0102_0304), decoded.client_id);
    try std.testing.expectEqual(@as(usize, 2), decoded.targets.len);
    try std.testing.expectEqualStrings("Alice", decoded.targets[0]);
    try std.testing.expectEqual(@as(usize, 0), decoded.subs.len);
    try std.testing.expectEqual(@as(u8, 1), try MonitorCapsule.wireVersion(wire));
    try std.testing.expectError(error.BadVersion, MonitorCapsule.decodeVersioned(wire, 2, &out, &subs_out));

    // A v1 record must not carry a tail.
    buf[wire.len] = 0;
    try std.testing.expectError(error.TrailingBytes, MonitorCapsule.decode(buf[0 .. wire.len + 1], &out));
    // A v2 version byte on v1 bytes is missing its required tail.
    buf[magic.len] = 2;
    try std.testing.expectError(error.Truncated, MonitorCapsule.decode(wire, &out));
}

test "decode rejects unknown versions" {
    var buf: [64]u8 = undefined;
    const wire = try (MonitorCapsule{ .client_id = 1, .targets = &.{} }).encode(&buf);
    var out: [1][]const u8 = undefined;
    for ([_]u8{ 0, 3, 0xFF }) |v| {
        buf[magic.len] = v;
        try std.testing.expectError(error.BadVersion, MonitorCapsule.decode(wire, &out));
    }
}

test "decode fails closed on malformed v2 subscription tails" {
    const prefix = "HMON\x02\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00";
    var out: [1][]const u8 = undefined;
    var subs_out: [max_subs][]const u8 = undefined;
    const Case = struct { tail: []const u8, err: Error };
    const cases = [_]Case{
        .{ .tail = "", .err = error.Truncated }, // missing tail
        .{ .tail = "\x01", .err = error.Truncated }, // count without key
        .{ .tail = "\x01\x05abc", .err = error.Truncated }, // short key
        .{ .tail = "\x01\x00", .err = error.InvalidKey }, // empty key
        .{ .tail = "\x01\x03aBc", .err = error.InvalidKey }, // grammar
        .{ .tail = "\x01\x03a c", .err = error.InvalidKey },
        .{ .tail = "\x02\x01a\x01a", .err = error.DuplicateKey },
        .{ .tail = "\x11", .err = error.TooMany }, // 17 > max_subs
        .{ .tail = "\x01\x01a\x00", .err = error.TrailingBytes },
    };
    var buf: [128]u8 = undefined;
    for (cases) |case| {
        @memcpy(buf[0..prefix.len], prefix);
        @memcpy(buf[prefix.len..][0..case.tail.len], case.tail);
        try std.testing.expectError(case.err, MonitorCapsule.decodeVersioned(buf[0 .. prefix.len + case.tail.len], 2, &out, &subs_out));
    }
    // Over-long key (max_key + 1 valid bytes).
    @memcpy(buf[0..prefix.len], prefix);
    buf[prefix.len] = 1;
    buf[prefix.len + 1] = metadata_subs.max_key + 1;
    @memset(buf[prefix.len + 2 ..][0 .. metadata_subs.max_key + 1], 'a');
    try std.testing.expectError(error.InvalidKey, MonitorCapsule.decodeVersioned(buf[0 .. prefix.len + 2 + metadata_subs.max_key + 1], 2, &out, &subs_out));
    // Caller output smaller than the encoded count.
    var tiny: [1][]const u8 = undefined;
    try std.testing.expectError(error.TooMany, MonitorCapsule.decodeVersioned(prefix ++ "\x02\x01a\x01b", 2, &out, &tiny));
    // Valid baseline.
    const ok = try MonitorCapsule.decodeVersioned(prefix ++ "\x02\x01a\x01b", 2, &out, &subs_out);
    try std.testing.expectEqual(@as(usize, 2), ok.subs.len);
    // The targets-only decoder validates the tail but never returns keys.
    try std.testing.expectEqual(@as(usize, 0), (try MonitorCapsule.decode(prefix ++ "\x02\x01a\x01b", &out)).subs.len);
    try std.testing.expectError(error.DuplicateKey, MonitorCapsule.decode(prefix ++ "\x02\x01a\x01a", &out));
}

test "encode rejects subscription sets the decoder would refuse" {
    var buf: [2048]u8 = undefined;
    try std.testing.expectError(error.InvalidKey, (MonitorCapsule{ .client_id = 1, .targets = &.{}, .subs = &.{"Bad"} }).encode(&buf));
    try std.testing.expectError(error.InvalidKey, (MonitorCapsule{ .client_id = 1, .targets = &.{}, .subs = &.{""} }).encode(&buf));
    try std.testing.expectError(error.DuplicateKey, (MonitorCapsule{ .client_id = 1, .targets = &.{}, .subs = &.{ "a", "a" } }).encode(&buf));
    const many: [max_subs + 1][]const u8 = @splat("a");
    try std.testing.expectError(error.TooMany, (MonitorCapsule{ .client_id = 1, .targets = &.{}, .subs = &many }).encode(&buf));
    // Exact-size buffer succeeds; one byte short is Truncated.
    const c = MonitorCapsule{ .client_id = 1, .targets = &.{"n"}, .subs = &.{"avatar"} };
    _ = try c.encode(buf[0..c.encodedLen()]);
    try std.testing.expectError(error.Truncated, c.encode(buf[0 .. c.encodedLen() - 1]));
}
