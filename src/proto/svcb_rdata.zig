// SPDX-License-Identifier: AGPL-3.0-or-later
//! SVCB/HTTPS (RFC 9460) ServiceMode RDATA decoder for ECH (RFC 9848).
//! One RDATA per call. All slices borrow from the input. No heap, no selection logic.
const std = @import("std");
const ech_config = @import("ech_config.zig");

const max_params = 64;
const max_rdata = 65535;

pub const Record = struct {
    priority: u16,
    /// Raw uncompressed length-prefixed wire name, zero terminated.
    target: []const u8,
    /// False if mandatory lists an unsupported or absent key, or no-default-alpn lacks alpn.
    mandatory_supported: bool = true,
    alpn: ?[]const u8 = null,
    no_default_alpn: bool = false,
    port: ?u16 = null,
    ech: ?[]const u8 = null,

    pub fn offersAlpn(self: Record, id: []const u8) bool {
        const list = self.alpn orelse return false;
        if (id.len == 0) return false;
        var pos: usize = 0;
        while (pos < list.len) {
            const l = list[pos];
            pos += 1;
            if (pos + l > list.len) return false;
            if (std.mem.eql(u8, list[pos..][0..l], id)) return true;
            pos += l;
        }
        return false;
    }

    pub fn targetMatches(self: Record, owner: []const u8, expected: []const u8) bool {
        if (!textOk(expected)) return false;
        if (self.target.len == 1 and self.target[0] == 0) {
            return textOk(owner) and std.ascii.eqlIgnoreCase(owner, expected);
        }
        return wireEqText(self.target, expected);
    }
};

fn textOk(s: []const u8) bool {
    if (s.len == 0 or s.len > 253) return false;
    if (s[0] == '.' or s[s.len - 1] == '.') return false;
    var labels = std.mem.splitScalar(u8, s, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        for (label) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    }
    return true;
}

/// Compare wire name to dotted text label by label; a '.' octet inside a wire label never matches.
fn wireEqText(wire: []const u8, text: []const u8) bool {
    var wi: usize = 0;
    var ti: usize = 0;
    while (true) {
        if (wi >= wire.len) return false;
        const l: usize = wire[wi];
        if (l == 0) return wi + 1 == wire.len and ti == text.len;
        if (wi + 1 + l >= wire.len or ti + l > text.len) return false;
        const lab = wire[wi + 1 ..][0..l];
        if (std.mem.indexOfScalar(u8, lab, '.') != null) return false;
        if (!std.ascii.eqlIgnoreCase(lab, text[ti..][0..l])) return false;
        ti += l;
        wi += 1 + l;
        if (wire[wi] == 0) continue;
        if (ti >= text.len or text[ti] != '.') return false;
        ti += 1;
    }
}

fn validAlpn(v: []const u8) bool {
    var pos: usize = 0;
    while (pos < v.len) {
        const l = v[pos];
        if (l == 0) return false;
        pos += 1 + @as(usize, l);
        if (pos > v.len) return false;
    }
    return v.len > 0;
}

pub fn parse(rdata: []const u8) error{ Malformed, LimitExceeded }!Record {
    if (rdata.len > max_rdata) return error.LimitExceeded;
    if (rdata.len < 3) return error.Malformed;
    var rec: Record = .{ .priority = std.mem.readInt(u16, rdata[0..2], .big), .target = &.{} };

    var pos: usize = 2;
    while (true) {
        if (pos >= rdata.len) return error.Malformed;
        const l = rdata[pos];
        if (l & 0xC0 != 0) return error.Malformed; // compression pointer or reserved
        pos += 1 + @as(usize, l);
        if (pos > rdata.len or pos - 2 > 255) return error.Malformed;
        if (l == 0) break;
    }
    rec.target = rdata[2..pos];

    var prev: ?u16 = null;
    var count: usize = 0;
    var present: u8 = 0;
    var mandatory: ?[]const u8 = null;
    while (pos < rdata.len) {
        if (rdata.len - pos < 4) return error.Malformed;
        const key = std.mem.readInt(u16, rdata[pos..][0..2], .big);
        const vlen: usize = std.mem.readInt(u16, rdata[pos + 2 ..][0..2], .big);
        pos += 4;
        if (rdata.len - pos < vlen) return error.Malformed;
        const v = rdata[pos..][0..vlen];
        pos += vlen;
        count += 1;
        if (count > max_params) return error.LimitExceeded;
        if (prev) |p| if (key <= p) return error.Malformed;
        if (key == 65535) return error.Malformed;
        prev = key;
        // AliasMode SvcParams have framing but no defined semantics (RFC 9460 §2.4.2).
        if (rec.priority == 0) continue;
        if (key < 7) present |= @as(u8, 1) << @intCast(key);
        switch (key) {
            0 => {
                if (v.len == 0 or v.len % 2 != 0) return error.Malformed;
                var last: ?u16 = null;
                var i: usize = 0;
                while (i < v.len) : (i += 2) {
                    const k = std.mem.readInt(u16, v[i..][0..2], .big);
                    if (k == 0 or k == 65535) return error.Malformed;
                    if (last) |p| if (k <= p) return error.Malformed;
                    last = k;
                }
                mandatory = v;
            },
            1 => {
                if (!validAlpn(v)) return error.Malformed;
                rec.alpn = v;
            },
            2 => {
                if (v.len != 0) return error.Malformed;
                rec.no_default_alpn = true;
            },
            3 => {
                if (v.len != 2) return error.Malformed;
                rec.port = std.mem.readInt(u16, v[0..2], .big);
            },
            4 => if (v.len == 0 or v.len % 4 != 0) return error.Malformed,
            5 => {
                ech_config.validateList(v) catch return error.Malformed;
                rec.ech = v;
            },
            6 => if (v.len == 0 or v.len % 16 != 0) return error.Malformed,
            else => {},
        }
    }

    if (mandatory) |m| {
        var i: usize = 0;
        while (i < m.len) : (i += 2) {
            const k = std.mem.readInt(u16, m[i..][0..2], .big);
            const known = k == 1 or k == 2 or k == 3 or k == 5;
            if (!known or present & (@as(u8, 1) << @intCast(k)) == 0) rec.mandatory_supported = false;
        }
    }
    if (rec.no_default_alpn and rec.alpn == null) rec.mandatory_supported = false;
    return rec;
}

const TestBuilder = struct {
    buf: [2048]u8 = undefined,
    n: usize = 0,
    fn put(self: *TestBuilder, s: []const u8) void {
        @memcpy(self.buf[self.n..][0..s.len], s);
        self.n += s.len;
    }
    fn w16(self: *TestBuilder, v: u16) void {
        var t: [2]u8 = undefined;
        std.mem.writeInt(u16, &t, v, .big);
        self.put(&t);
    }
    fn param(self: *TestBuilder, key: u16, val: []const u8) void {
        self.w16(key);
        self.w16(@intCast(val.len));
        self.put(val);
    }
    fn out(self: *const TestBuilder) []const u8 {
        return self.buf[0..self.n];
    }
};

const svc = "\x03svc\x07example\x03net\x00";

fn head(b: *TestBuilder, prio: u16, name: []const u8) void {
    b.w16(prio);
    b.put(name);
}

fn echList(b: *TestBuilder, version: u16) void {
    const pk: [32]u8 = @splat(0x11);
    b.w16(54);
    b.w16(version);
    b.w16(50);
    b.put("\x01\x00\x20\x00\x20");
    b.put(&pk);
    b.put("\x00\x04\x00\x01\x00\x01\x00\x03a.b\x00\x00");
}

test "valid ServiceMode record with ech, alpn, port, mandatory" {
    var e: TestBuilder = .{};
    echList(&e, 0xfe0d);
    var b: TestBuilder = .{};
    head(&b, 1, svc);
    b.param(0, "\x00\x01");
    b.param(1, "\x02h2\x02h3");
    b.param(3, "\x20\xfb");
    b.param(4, "\x01\x02\x03\x04");
    b.param(5, e.out());
    b.param(6, &@as([16]u8, @splat(0)));
    const r = try parse(b.out());
    try std.testing.expectEqual(@as(u16, 1), r.priority);
    try std.testing.expect(r.mandatory_supported);
    try std.testing.expectEqual(@as(?u16, 8443), r.port);
    try std.testing.expectEqualSlices(u8, e.out(), r.ech.?);
    try std.testing.expect(r.offersAlpn("h3"));
    try std.testing.expect(!r.offersAlpn("h"));
    try std.testing.expect(!r.offersAlpn(""));
    try std.testing.expect(r.targetMatches("x.test", "SVC.example.NET"));
}

test "alias priority and root target are returned for caller to judge" {
    var b: TestBuilder = .{};
    head(&b, 0, "\x00");
    b.param(1, "ignored");
    b.param(5, "ignored");
    const r = try parse(b.out());
    try std.testing.expectEqual(@as(u16, 0), r.priority);
    try std.testing.expect(r.targetMatches("Www.Example.com", "www.example.com"));
    try std.testing.expect(!r.targetMatches("www.example.com", "other.example.com"));
    try std.testing.expect(r.ech == null and r.alpn == null);
}

test "name structure errors" {
    var b: TestBuilder = .{};
    head(&b, 1, "\xc0\x0c");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, "\x40");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, "\x03abc"); // unterminated
    try std.testing.expectError(error.Malformed, parse(b.out()));
    try std.testing.expectError(error.Malformed, parse("\x00\x01"));
    // 255-byte name is allowed, 256 is not.
    const lab: [63]u8 = @splat('a');
    var name: TestBuilder = .{};
    for (0..3) |_| {
        name.put("\x3f");
        name.put(&lab);
    }
    name.put("\x3d");
    name.put(lab[0..61]);
    name.put("\x00");
    try std.testing.expectEqual(@as(usize, 255), name.n);
    b = .{};
    head(&b, 1, name.out());
    _ = try parse(b.out());
    name.n -= 1;
    name.put("\x01a\x00");
    b = .{};
    head(&b, 1, name.out());
    try std.testing.expectError(error.Malformed, parse(b.out()));
}

test "param ordering, bounds and limits" {
    var b: TestBuilder = .{};
    head(&b, 1, svc);
    b.param(3, "\x00\x50");
    b.param(3, "\x00\x50");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(3, "\x00\x50");
    b.param(1, "\x02h2");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.put("\x00\x03\x00\x02\x00"); // value runs past end
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.put("\x00\x03\x00"); // trailing partial header
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    for (0..64) |i| b.param(@intCast(100 + i), "");
    _ = try parse(b.out());
    b.param(200, "");
    try std.testing.expectError(error.LimitExceeded, parse(b.out()));
    const big: [65536]u8 = @splat(0);
    try std.testing.expectError(error.LimitExceeded, parse(&big));
}

test "per-key value rules" {
    var b: TestBuilder = .{};
    head(&b, 1, svc);
    b.param(1, "\x02h2\x00");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(1, "");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(1, "\x05h2");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(2, "x");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(3, "\x01");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(4, "\x01\x02\x03");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(6, &@as([15]u8, @splat(0)));
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(4, "");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(77, "anything"); // unknown optional keys are length-checked then ignored
    _ = try parse(b.out());
}

test "mandatory and self-consistency handling" {
    var b: TestBuilder = .{};
    head(&b, 1, svc);
    b.param(0, "\x00\x00");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(0, "\x00\x03\x00\x01");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(0, "\x00");
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(0, "\x00\x03"); // port absent
    try std.testing.expect(!(try parse(b.out())).mandatory_supported);
    b = .{};
    head(&b, 1, svc);
    b.param(0, "\x00\x09");
    b.param(9, "");
    try std.testing.expect(!(try parse(b.out())).mandatory_supported);
    b = .{};
    head(&b, 1, svc);
    b.param(0, "\x00\x04"); // hints are length-checked but not usable
    b.param(4, "\x01\x02\x03\x04");
    try std.testing.expect(!(try parse(b.out())).mandatory_supported);
    b = .{};
    head(&b, 1, svc);
    b.param(2, "");
    const r = try parse(b.out());
    try std.testing.expect(r.no_default_alpn and !r.mandatory_supported);
    b = .{};
    head(&b, 1, svc);
    b.param(0, "\x00\x01\x00\x02");
    b.param(1, "\x02h2");
    b.param(2, "");
    try std.testing.expect((try parse(b.out())).mandatory_supported);
}

test "ech versions and validation" {
    var e: TestBuilder = .{};
    echList(&e, 0xfe0d);
    var b: TestBuilder = .{};
    head(&b, 1, svc);
    b.param(5, e.out());
    _ = try parse(b.out());
    e = .{};
    echList(&e, 0xabcd); // unknown version
    b = .{};
    head(&b, 1, svc);
    b.param(5, e.out());
    _ = try parse(b.out());
    b = .{};
    head(&b, 1, svc);
    b.param(5, e.out()[0 .. e.n - 1]); // truncated list
    try std.testing.expectError(error.Malformed, parse(b.out()));
    b = .{};
    head(&b, 1, svc);
    b.param(5, "");
    try std.testing.expectError(error.Malformed, parse(b.out()));
}

test "targetMatches uses exact label boundaries" {
    var b: TestBuilder = .{};
    head(&b, 1, svc);
    const r = try parse(b.out());
    try std.testing.expect(r.targetMatches("", "svc.example.net"));
    try std.testing.expect(!r.targetMatches("", "svc.example.net."));
    try std.testing.expect(!r.targetMatches("", "xsvc.example.net"));
    try std.testing.expect(!r.targetMatches("", "svc.example.ne"));
    try std.testing.expect(!r.targetMatches("", "svc.example.net.x"));
    try std.testing.expect(!r.targetMatches("", "svc.example"));
    try std.testing.expect(!r.targetMatches("", " svc.example.net"));
    try std.testing.expect(!r.targetMatches("", ""));
    b = .{};
    head(&b, 1, "\x03a.b\x03com\x00"); // one label containing a dot octet
    const d = try parse(b.out());
    try std.testing.expect(!d.targetMatches("", "a.b.com"));
}

test "RFC 9460 Appendix D ServiceMode examples and reserved key" {
    const owner = try parse("\x00\x01\x00");
    try std.testing.expect(owner.targetMatches("example.com", "EXAMPLE.com"));
    try std.testing.expect(!owner.targetMatches("", ""));
    const by_port = try parse("\x00\x10\x03foo\x07example\x03com\x00\x00\x03\x00\x02\x00\x35");
    try std.testing.expectEqual(@as(u16, 16), by_port.priority);
    try std.testing.expectEqual(@as(?u16, 53), by_port.port);
    try std.testing.expect(by_port.targetMatches("example.com", "foo.example.com"));
    try std.testing.expectError(error.Malformed, parse("\x00\x01\x00\xff\xff\x00\x00"));
    try std.testing.expectError(error.Malformed, parse("\x00\x01\x00\x00\x00\x00\x02\xff\xff"));
}
