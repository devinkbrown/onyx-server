// SPDX-License-Identifier: AGPL-3.0-or-later
//! RFC 9162 sections 4.7, 4.8 and 6.3. Bounded SCT framing and signed input.
const std = @import("std");
const mem = std.mem;

pub const Error = error{ OutputTooSmall, Malformed, LimitExceeded, MissingSct };

pub const max_items = 32;
pub const max_scts = 8;

pub const Kind = enum(u16) { x509_sct = 0x0102, precert_sct = 0x0103 };

/// All slices alias the parsed input; the caller must keep it alive.
/// `log_id` is well-formed only; it is not authenticated and not unique to a log.
pub const Sct = struct {
    kind: Kind,
    log_id: []const u8,
    timestamp_ms: u64,
    extensions: []const u8,
    signature: []const u8,
};

pub const List = struct {
    items: [max_scts]Sct = undefined,
    len: usize = 0,

    pub fn slice(self: *const List) []const Sct {
        return self.items[0..self.len];
    }
};

const Cursor = struct {
    b: []const u8,
    pos: usize = 0,

    fn remaining(c: *const Cursor) usize {
        return c.b.len - c.pos;
    }

    fn take(c: *Cursor, n: usize) Error![]const u8 {
        if (n > c.remaining()) return error.Malformed;
        const s = c.b[c.pos .. c.pos + n];
        c.pos += n;
        return s;
    }

    fn int(c: *Cursor, comptime T: type) Error!T {
        const s = try c.take(@sizeOf(T));
        return mem.readInt(T, s[0..@sizeOf(T)], .big);
    }
};

/// Canonical BER/DER OID content octets (2..127 bytes): no leading 0x80 in any
/// subidentifier and no truncated final arc. The first combined subidentifier
/// always decodes to a valid arc pair, so no integer decoding is needed.
pub fn validLogId(oid: []const u8) bool {
    if (oid.len < 2 or oid.len > 127) return false;
    var start = true;
    for (oid) |b| {
        if (start and b == 0x80) return false;
        start = (b & 0x80) == 0;
    }
    return start;
}

/// Extensions must fill the vector exactly, have strictly increasing types,
/// and must not use the reserved type 65535. Unknown types are kept raw.
fn validExtensions(raw: []const u8) bool {
    var c = Cursor{ .b = raw };
    var prev: ?u16 = null;
    while (c.remaining() > 0) {
        const t = c.int(u16) catch return false;
        const n = c.int(u16) catch return false;
        _ = c.take(n) catch return false;
        if (t == 0xffff) return false;
        if (prev) |p| if (t <= p) return false;
        prev = t;
    }
    return true;
}

fn parseSct(kind: Kind, body: []const u8) Error!Sct {
    var c = Cursor{ .b = body };
    const id_len = try c.int(u8);
    const log_id = try c.take(id_len);
    if (!validLogId(log_id)) return error.Malformed;
    const ts = try c.int(u64);
    const ext_len = try c.int(u16);
    const ext = try c.take(ext_len);
    if (!validExtensions(ext)) return error.Malformed;
    const sig_len = try c.int(u16);
    if (sig_len == 0) return error.Malformed;
    const sig = try c.take(sig_len);
    if (c.remaining() != 0) return error.Malformed;
    return .{ .kind = kind, .log_id = log_id, .timestamp_ms = ts, .extensions = ext, .signature = sig };
}

/// Parses a TransItemList. Requires at least one recognized v2 SCT; other
/// well-framed items (length >= 2) are skipped. Never truncates silently.
pub fn parseList(bytes: []const u8) Error!List {
    var c = Cursor{ .b = bytes };
    const total = try c.int(u16);
    if (total == 0 or total != c.remaining()) return error.Malformed;
    var list = List{};
    var seen: usize = 0;
    while (c.remaining() > 0) {
        const n = try c.int(u16);
        if (n < 2) return error.Malformed;
        const item = try c.take(n);
        seen += 1;
        if (seen > max_items) return error.LimitExceeded;
        const t = mem.readInt(u16, item[0..2], .big);
        const kind: Kind = switch (t) {
            0x0102 => .x509_sct,
            0x0103 => .precert_sct,
            else => continue,
        };
        if (list.len == max_scts) return error.LimitExceeded;
        list.items[list.len] = try parseSct(kind, item[2..]);
        list.len += 1;
    }
    if (list.len == 0) return error.MissingSct;
    return list;
}

/// Writes the log signature input. For precerts the caller must supply the
/// TBS reconstructed per RFC 9162 section 8.1.2, without v1 or v2 SCT lists.
/// Nothing is written unless every bound passes.
pub fn buildSignedData(out: []u8, sct: Sct, issuer_key_hash: [32]u8, tbs_der: []const u8) Error![]const u8 {
    if (tbs_der.len == 0) return error.Malformed;
    if (tbs_der.len > 0xffffff or sct.extensions.len > 0xffff) return error.LimitExceeded;
    if (!validExtensions(sct.extensions)) return error.Malformed;
    const total = 2 + 8 + 1 + 32 + 3 + tbs_der.len + 2 + sct.extensions.len;
    if (out.len < total) return error.OutputTooSmall;
    const entry: u16 = switch (sct.kind) {
        .x509_sct => 0x0100,
        .precert_sct => 0x0101,
    };
    mem.writeInt(u16, out[0..2], entry, .big);
    mem.writeInt(u64, out[2..10], sct.timestamp_ms, .big);
    out[10] = 32;
    @memcpy(out[11..43], &issuer_key_hash);
    mem.writeInt(u24, out[43..46], @intCast(tbs_der.len), .big);
    @memcpy(out[46 .. 46 + tbs_der.len], tbs_der);
    var p: usize = 46 + tbs_der.len;
    mem.writeInt(u16, out[p..][0..2], @intCast(sct.extensions.len), .big);
    p += 2;
    @memcpy(out[p .. p + sct.extensions.len], sct.extensions);
    return out[0..total];
}

// ---------------------------------------------------------------- tests

const oid_a = [_]u8{ 0x2b, 0x06, 0x01, 0x04 };

fn putItem(buf: []u8, t: u16, oid: []const u8, ts: u64, ext: []const u8, sig: []const u8) []u8 {
    mem.writeInt(u16, buf[0..2], t, .big);
    buf[2] = @intCast(oid.len);
    var p: usize = 3;
    @memcpy(buf[p .. p + oid.len], oid);
    p += oid.len;
    mem.writeInt(u64, buf[p..][0..8], ts, .big);
    p += 8;
    mem.writeInt(u16, buf[p..][0..2], @intCast(ext.len), .big);
    p += 2;
    @memcpy(buf[p .. p + ext.len], ext);
    p += ext.len;
    mem.writeInt(u16, buf[p..][0..2], @intCast(sig.len), .big);
    p += 2;
    @memcpy(buf[p .. p + sig.len], sig);
    p += sig.len;
    return buf[0..p];
}

fn putList(buf: []u8, items: []const []const u8) []u8 {
    var p: usize = 2;
    for (items) |it| {
        mem.writeInt(u16, buf[p..][0..2], @intCast(it.len), .big);
        p += 2;
        @memcpy(buf[p .. p + it.len], it);
        p += it.len;
    }
    mem.writeInt(u16, buf[0..2], @intCast(p - 2), .big);
    return buf[0..p];
}

test "validLogId canonical OIDs" {
    try std.testing.expect(validLogId(&oid_a));
    try std.testing.expect(validLogId(&.{ 0x2b, 0x81, 0x00 }));
    try std.testing.expect(!validLogId(&.{}));
    try std.testing.expect(!validLogId(&.{0x2b}));
    try std.testing.expect(!validLogId(&.{ 0x2b, 0x80, 0x01 }));
    try std.testing.expect(!validLogId(&.{ 0x2b, 0x81 }));
    try std.testing.expect(validLogId(&(@as([127]u8, @splat(1)))));
    try std.testing.expect(!validLogId(&(@as([128]u8, @splat(1)))));
}

test "exact framing and field extraction" {
    var ib: [64]u8 = undefined;
    var lb: [80]u8 = undefined;
    const item = putItem(&ib, 0x0102, &oid_a, 0x0102, &.{}, &.{ 0xde, 0xad });
    const bytes = putList(&lb, &.{item});
    const l = try parseList(bytes);
    try std.testing.expectEqual(@as(usize, 1), l.slice().len);
    const s = l.slice()[0];
    try std.testing.expectEqual(Kind.x509_sct, s.kind);
    try std.testing.expectEqualSlices(u8, &oid_a, s.log_id);
    try std.testing.expectEqual(@as(u64, 0x0102), s.timestamp_ms);
    try std.testing.expectEqual(@as(usize, 0), s.extensions.len);
    try std.testing.expectEqualSlices(u8, &.{ 0xde, 0xad }, s.signature);

    lb[bytes.len] = 0;
    try std.testing.expectError(error.Malformed, parseList(lb[0 .. bytes.len + 1]));
    try std.testing.expectError(error.Malformed, parseList(bytes[0 .. bytes.len - 1]));
    try std.testing.expectError(error.Malformed, parseList(&.{ 0, 0 }));
    try std.testing.expectError(error.Malformed, parseList(&.{0}));

    // Trailing byte inside a recognized item.
    var tb: [64]u8 = undefined;
    const padded = putItem(&tb, 0x0102, &oid_a, 1, &.{}, &.{0x01});
    tb[padded.len] = 0xff;
    var lb2: [80]u8 = undefined;
    try std.testing.expectError(error.Malformed, parseList(putList(&lb2, &.{tb[0 .. padded.len + 1]})));
    // Empty signature and bad OID.
    var eb: [64]u8 = undefined;
    try std.testing.expectError(error.Malformed, parseList(putList(&lb2, &.{putItem(&eb, 0x0102, &oid_a, 1, &.{}, &.{})})));
    try std.testing.expectError(error.Malformed, parseList(putList(&lb2, &.{putItem(&eb, 0x0102, &.{0x2b}, 1, &.{}, &.{1})})));
}

test "recognized types with unsupported items skipped" {
    var b: [64]u8 = undefined;
    var lb: [160]u8 = undefined;
    const unknown = [_]u8{ 0x01, 0x06, 0xaa, 0xbb };
    const pre = putItem(&b, 0x0103, &oid_a, 7, &.{}, &.{0x09});
    const l = try parseList(putList(&lb, &.{ &unknown, pre }));
    try std.testing.expectEqual(@as(usize, 1), l.slice().len);
    try std.testing.expectEqual(Kind.precert_sct, l.slice()[0].kind);
    try std.testing.expectError(error.MissingSct, parseList(putList(&lb, &.{&unknown})));
    try std.testing.expectError(error.Malformed, parseList(putList(&lb, &.{&[_]u8{0x01}})));
}

test "caps return errors instead of truncating" {
    var bufs: [33][32]u8 = undefined;
    var items: [33][]const u8 = undefined;
    var lb: [1024]u8 = undefined;
    for (&items, 0..) |*it, i| it.* = putItem(&bufs[i], 0x0102, &oid_a, i, &.{}, &.{1});
    const l = try parseList(putList(&lb, items[0..8]));
    try std.testing.expectEqual(@as(usize, 8), l.slice().len);
    try std.testing.expectEqual(@as(u64, 7), l.slice()[7].timestamp_ms);
    try std.testing.expectError(error.LimitExceeded, parseList(putList(&lb, items[0..9])));
    const unk = [_]u8{ 0x01, 0x06 };
    for (&items) |*it| it.* = &unk;
    try std.testing.expectError(error.LimitExceeded, parseList(putList(&lb, items[0..33])));
}

test "extension ordering" {
    const good = [_]u8{ 0, 1, 0, 1, 0xaa, 0, 2, 0, 0 };
    var ib: [64]u8 = undefined;
    var lb: [80]u8 = undefined;
    const l = try parseList(putList(&lb, &.{putItem(&ib, 0x0102, &oid_a, 1, &good, &.{1})}));
    try std.testing.expectEqualSlices(u8, &good, l.slice()[0].extensions);
    const bad = [_][]const u8{
        &.{ 0, 2, 0, 0, 0, 1, 0, 0 }, // descending
        &.{ 0, 1, 0, 0, 0, 1, 0, 0 }, // duplicate
        &.{ 0xff, 0xff, 0, 0 }, // reserved
        &.{ 0, 1, 0, 2, 0xaa }, // truncated data
        &.{ 0, 1, 0 }, // truncated header
    };
    for (bad) |e| {
        try std.testing.expectError(error.Malformed, parseList(putList(&lb, &.{putItem(&ib, 0x0102, &oid_a, 1, e, &.{1})})));
    }
}

test "exact signature input and small buffer" {
    const tbs = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x05 };
    const ext = [_]u8{ 0, 2, 0, 0 };
    const hash: [32]u8 = @splat(0xab);
    const sct = Sct{ .kind = .precert_sct, .log_id = &oid_a, .timestamp_ms = 0x0102, .extensions = &ext, .signature = &.{1} };
    const expected = [_]u8{ 0x01, 0x01, 0, 0, 0, 0, 0, 0, 1, 2, 32 } ++ hash ++ [_]u8{ 0, 0, 5 } ++ tbs ++ [_]u8{ 0, 4 } ++ ext;
    var out: [128]u8 = undefined;
    const got = try buildSignedData(&out, sct, hash, &tbs);
    try std.testing.expectEqualSlices(u8, &expected, got);

    var x = sct;
    x.kind = .x509_sct;
    const got2 = try buildSignedData(&out, x, hash, &tbs);
    try std.testing.expectEqual(@as(u16, 0x0100), mem.readInt(u16, got2[0..2], .big));

    var small: [expected.len]u8 = @splat(0x55);
    try std.testing.expectError(error.OutputTooSmall, buildSignedData(small[0 .. expected.len - 1], sct, hash, &tbs));
    for (small) |b| try std.testing.expectEqual(@as(u8, 0x55), b);
    try std.testing.expectError(error.Malformed, buildSignedData(&out, sct, hash, &.{}));
}
