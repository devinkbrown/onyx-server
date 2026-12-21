// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Constant-time NIST P-384 arithmetic for ephemeral ECDH (SecP384r1MLKEM1024).
//!
//! Mirrors `p256_ct.zig` using 6x64-limb Montgomery arithmetic and the complete
//! Renes-Costello-Batina projective formulas for `a = -3` (ePrint 2015/1060,
//! Algorithms 4 and 6). Every secret-dependent select passes its condition bit
//! through `valueBarrier` so LLVM cannot rewrite masked arithmetic back into a
//! conditional branch or lookup table.

const std = @import("std");
const builtin = @import("builtin");

// -- Constant-time primitives -----------------------------------------------

inline fn valueBarrier(x: u64) u64 {
    if (@inComptime()) return x;
    if (builtin.zig_backend != .stage2_llvm) return x;
    switch (builtin.cpu.arch) {
        .x86_64, .x86, .aarch64, .aarch64_be, .arm, .armeb, .thumb, .thumbeb, .riscv64, .riscv32 => {
            return asm (""
                : [ret] "=r" (-> u64),
                : [x] "0" (x),
            );
        },
        else => return x,
    }
}

inline fn ctMask(bit: u64) u64 {
    return 0 -% valueBarrier(bit);
}

inline fn ctEqBit(a: u64, b: u64) u64 {
    const x = a ^ b;
    return ((x | (0 -% x)) >> 63) ^ 1;
}

inline fn ctSelect(mask: u64, if_set: u64, if_clear: u64) u64 {
    return (if_set & mask) | (if_clear & ~mask);
}

inline fn addc(a: u64, b: u64, carry: u64) struct { u64, u64 } {
    const s: u128 = @as(u128, a) + b + carry;
    return .{ @truncate(s), @intCast(s >> 64) };
}

inline fn subb(a: u64, b: u64, borrow: u64) struct { u64, u64 } {
    const d: u128 = @as(u128, a) -% b -% borrow;
    return .{ @truncate(d), @intCast(d >> 127) };
}

inline fn mac(acc: u64, a: u64, b: u64, carry: u64) struct { u64, u64 } {
    const w: u128 = @as(u128, a) * b + acc + carry;
    return .{ @truncate(w), @intCast(w >> 64) };
}

// -- Montgomery field over a 384-bit odd modulus ----------------------------

pub fn MontField384(comptime modulus: u384) type {
    return struct {
        const Self = @This();

        limbs: [6]u64,

        pub const m: [6]u64 = toLimbs(modulus);
        const m0inv: u64 = blk: {
            var inv: u64 = 1;
            for (0..6) |_| inv = inv *% (2 -% m[0] *% inv);
            break :blk 0 -% inv;
        };
        const r2: [6]u64 = toLimbs(@intCast((@as(u1024, 1) << 768) % modulus));
        pub const zero: Self = .{ .limbs = .{ 0, 0, 0, 0, 0, 0 } };
        pub const one: Self = .{ .limbs = toLimbs(@intCast((@as(u512, 1) << 384) % modulus)) };

        fn toLimbs(v: u384) [6]u64 {
            return .{
                @truncate(v),
                @truncate(v >> 64),
                @truncate(v >> 128),
                @truncate(v >> 192),
                @truncate(v >> 256),
                @truncate(v >> 320),
            };
        }

        pub fn fromInt(comptime v: u384) Self {
            @setEvalBranchQuota(200_000);
            comptime std.debug.assert(v < modulus);
            return comptime (Self{ .limbs = toLimbs(v) }).mulRaw(.{ .limbs = r2 });
        }

        fn mulRaw(a: Self, b: Self) Self {
            var t: [8]u64 = .{ 0, 0, 0, 0, 0, 0, 0, 0 };
            for (0..6) |i| {
                var c: u64 = 0;
                for (0..6) |j| {
                    t[j], c = mac(t[j], a.limbs[j], b.limbs[i], c);
                }
                t[6], t[7] = addc(t[6], c, 0);

                const q = t[0] *% m0inv;
                _, c = mac(t[0], q, m[0], 0);
                for (1..6) |j| {
                    t[j - 1], c = mac(t[j], q, m[j], c);
                }
                t[5], c = addc(t[6], c, 0);
                t[6] = t[7] + c;
                t[7] = 0;
            }
            return reduceOnce(t[0..6].*, t[6]);
        }

        inline fn reduceOnce(lo: [6]u64, hi: u64) Self {
            var d: [6]u64 = undefined;
            var b: u64 = 0;
            for (0..6) |j| d[j], b = subb(lo[j], m[j], b);
            const keep = ctMask(b & ~hi & 1);
            var out: Self = undefined;
            for (0..6) |j| out.limbs[j] = ctSelect(keep, lo[j], d[j]);
            return out;
        }

        pub fn mul(a: Self, b: Self) Self {
            return a.mulRaw(b);
        }

        pub fn sq(a: Self) Self {
            return a.mulRaw(a);
        }

        pub fn add(a: Self, b: Self) Self {
            var s: [6]u64 = undefined;
            var c: u64 = 0;
            for (0..6) |j| s[j], c = addc(a.limbs[j], b.limbs[j], c);
            return reduceOnce(s, c);
        }

        pub fn dbl(a: Self) Self {
            return a.add(a);
        }

        pub fn sub(a: Self, b: Self) Self {
            var d: [6]u64 = undefined;
            var bw: u64 = 0;
            for (0..6) |j| d[j], bw = subb(a.limbs[j], b.limbs[j], bw);
            const mask = ctMask(bw);
            var out: Self = undefined;
            var c: u64 = 0;
            for (0..6) |j| out.limbs[j], c = addc(d[j], m[j] & mask, c);
            return out;
        }

        pub fn isZeroBit(a: Self) u64 {
            return ctEqBit(
                a.limbs[0] | a.limbs[1] | a.limbs[2] | a.limbs[3] | a.limbs[4] | a.limbs[5],
                0,
            );
        }

        pub fn cmov(a: *Self, b: Self, bit: u64) void {
            const mask = ctMask(bit);
            for (0..6) |j| a.limbs[j] = ctSelect(mask, b.limbs[j], a.limbs[j]);
        }

        fn powPublic(a: Self, comptime e: u384) Self {
            var table: [16]Self = undefined;
            table[0] = one;
            table[1] = a;
            for (2..16) |i| table[i] = table[i - 1].mul(a);
            const nibbles = comptime blk: {
                var n: [96]u4 = undefined;
                for (0..96) |i| n[i] = @truncate(e >> @intCast(4 * (95 - i)));
                break :blk n;
            };
            var acc = one;
            for (nibbles, 0..) |nib, i| {
                if (i != 0) acc = acc.sq().sq().sq().sq();
                if (nib != 0) acc = acc.mul(table[nib]);
            }
            for (&table) |*entry| entry.wipe();
            return acc;
        }

        pub fn invert(a: Self) Self {
            return a.powPublic(modulus - 2);
        }

        pub fn fromBytes(bytes: [48]u8) ?Self {
            var raw: [6]u64 = undefined;
            for (0..6) |j| raw[j] = std.mem.readInt(u64, bytes[48 - 8 * (j + 1) ..][0..8], .big);
            var b: u64 = 0;
            for (0..6) |j| _, b = subb(raw[j], m[j], b);
            if (b == 0) return null;
            return (Self{ .limbs = raw }).mulRaw(.{ .limbs = r2 });
        }

        pub fn fromBytesReduce(bytes: [48]u8) Self {
            comptime std.debug.assert(modulus > (@as(u384, 1) << 383));
            var raw: [6]u64 = undefined;
            for (0..6) |j| raw[j] = std.mem.readInt(u64, bytes[48 - 8 * (j + 1) ..][0..8], .big);
            const reduced = reduceOnce(raw, 0);
            return reduced.mulRaw(.{ .limbs = r2 });
        }

        pub fn toBytes(a: Self) [48]u8 {
            const plain = a.mulRaw(.{ .limbs = .{ 1, 0, 0, 0, 0, 0 } });
            var out: [48]u8 = undefined;
            for (0..6) |j| std.mem.writeInt(u64, out[48 - 8 * (j + 1) ..][0..8], plain.limbs[j], .big);
            return out;
        }

        pub fn wipe(a: *Self) void {
            std.crypto.secureZero(u64, &a.limbs);
        }
    };
}

/// P-384 base field prime p (SEC 2 v2 sec. 2.5.1).
pub const p_int: u384 = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff;
/// P-384 group order n (SEC 2 v2 sec. 2.5.1).
pub const n_int: u384 = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973;

pub const Fe = MontField384(p_int);
pub const Scalar = MontField384(n_int);

/// Curve coefficient b (SEC 2 v2 sec. 2.5.1); a = -3.
const curve_b = Fe.fromInt(0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef);
const gx = Fe.fromInt(0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7);
const gy = Fe.fromInt(0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f);

pub const Point = struct {
    x: Fe,
    y: Fe,
    z: Fe,

    pub const identity: Point = .{ .x = Fe.zero, .y = Fe.one, .z = Fe.zero };
    pub const base: Point = .{ .x = gx, .y = gy, .z = Fe.one };

    /// Complete doubling, a = -3 (ePrint 2015/1060 Algorithm 6).
    pub fn dbl(p: Point) Point {
        var t0 = p.x.sq();
        var t1 = p.y.sq();
        var t2 = p.z.sq();
        var t3 = p.x.mul(p.y);
        t3 = t3.dbl();
        var z3 = p.x.mul(p.z);
        z3 = z3.dbl();
        var y3 = curve_b.mul(t2);
        y3 = y3.sub(z3);
        var x3 = y3.dbl();
        y3 = x3.add(y3);
        x3 = t1.sub(y3);
        y3 = t1.add(y3);
        y3 = x3.mul(y3);
        x3 = x3.mul(t3);
        t3 = t2.dbl();
        t2 = t2.add(t3);
        z3 = curve_b.mul(z3);
        z3 = z3.sub(t2);
        z3 = z3.sub(t0);
        t3 = z3.dbl();
        z3 = z3.add(t3);
        t3 = t0.dbl();
        t0 = t3.add(t0);
        t0 = t0.sub(t2);
        t0 = t0.mul(z3);
        y3 = y3.add(t0);
        t0 = p.y.mul(p.z);
        t0 = t0.dbl();
        z3 = t0.mul(z3);
        x3 = x3.sub(z3);
        z3 = t0.mul(t1);
        z3 = z3.dbl().dbl();
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Complete addition, a = -3 (ePrint 2015/1060 Algorithm 4).
    pub fn add(p: Point, q: Point) Point {
        var t0 = p.x.mul(q.x);
        var t1 = p.y.mul(q.y);
        var t2 = p.z.mul(q.z);
        var t3 = p.x.add(p.y);
        var t4 = q.x.add(q.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);
        t4 = p.y.add(p.z);
        var x3 = q.y.add(q.z);
        t4 = t4.mul(x3);
        x3 = t1.add(t2);
        t4 = t4.sub(x3);
        x3 = p.x.add(p.z);
        var y3 = q.x.add(q.z);
        x3 = x3.mul(y3);
        y3 = t0.add(t2);
        y3 = x3.sub(y3);
        var z3 = curve_b.mul(t2);
        x3 = y3.sub(z3);
        z3 = x3.dbl();
        x3 = x3.add(z3);
        z3 = t1.sub(x3);
        x3 = t1.add(x3);
        y3 = curve_b.mul(y3);
        t1 = t2.dbl();
        t2 = t1.add(t2);
        y3 = y3.sub(t2);
        y3 = y3.sub(t0);
        t1 = y3.dbl();
        y3 = t1.add(y3);
        t1 = t0.dbl();
        t0 = t1.add(t0);
        t0 = t0.sub(t2);
        t1 = t4.mul(y3);
        t2 = t0.mul(y3);
        y3 = x3.mul(z3);
        y3 = y3.add(t2);
        x3 = t3.mul(x3);
        x3 = x3.sub(t1);
        z3 = t4.mul(z3);
        t1 = t3.mul(t0);
        z3 = z3.add(t1);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    pub fn fromAffine(x_bytes: [48]u8, y_bytes: [48]u8) ?Point {
        const x = Fe.fromBytes(x_bytes) orelse return null;
        const y = Fe.fromBytes(y_bytes) orelse return null;
        const lhs = y.sq();
        const rhs = x.sq().mul(x).sub(x.dbl().add(x)).add(curve_b);
        if (lhs.sub(rhs).isZeroBit() != 1) return null;
        return .{ .x = x, .y = y, .z = Fe.one };
    }

    fn cmov(p: *Point, q: Point, bit: u64) void {
        p.x.cmov(q.x, bit);
        p.y.cmov(q.y, bit);
        p.z.cmov(q.z, bit);
    }

    pub fn affine(p: Point) ?struct { x: [48]u8, y: [48]u8 } {
        if (p.z.isZeroBit() == 1) return null;
        var zinv = p.z.invert();
        defer zinv.wipe();
        return .{ .x = p.x.mul(zinv).toBytes(), .y = p.y.mul(zinv).toBytes() };
    }

    pub fn wipe(p: *Point) void {
        p.x.wipe();
        p.y.wipe();
        p.z.wipe();
    }
};

pub fn mulCt(p: Point, k: [48]u8) Point {
    var table: [16]Point = undefined;
    table[0] = Point.identity;
    table[1] = p;
    for (2..16) |i| table[i] = if (i % 2 == 0) table[i / 2].dbl() else table[i - 1].add(p);

    var q = Point.identity;
    for (0..96) |w| {
        if (w != 0) q = q.dbl().dbl().dbl().dbl();
        const byte = k[w / 2];
        const nib: u64 = if (w % 2 == 0) byte >> 4 else byte & 0x0f;
        var sel = Point.identity;
        for (1..16) |i| sel.cmov(table[i], ctEqBit(nib, i));
        q = q.add(sel);
        sel.wipe();
    }
    for (&table) |*e| e.wipe();
    return q;
}

pub fn mulBaseCt(k: [48]u8) Point {
    return mulCt(Point.base, k);
}

pub fn ecdhX(peer: Point, k: [48]u8) ?[48]u8 {
    var product = mulCt(peer, k);
    defer product.wipe();
    var aff = product.affine() orelse return null;
    defer std.crypto.secureZero(u8, &aff.y);
    return aff.x;
}

// -- Tests -------------------------------------------------------------------

const testing = std.testing;
const StdP384 = std.crypto.ecc.P384;

test "MontField384 constants: m0inv, R mod m, and arithmetic identities" {
    try testing.expectEqual(@as(u64, 0xffffffffffffffff), Fe.m[0] *% Fe.m0inv);
    try testing.expectEqual(@as(u64, 0xffffffffffffffff), Scalar.m[0] *% Scalar.m0inv);
    const a = Fe.fromInt(9876543210987654321);
    try testing.expectEqualSlices(u8, &a.toBytes(), &a.mul(Fe.one).toBytes());
    const pm1 = Fe.fromInt(p_int - 1);
    try testing.expectEqual(@as(u64, 1), pm1.add(Fe.one).isZeroBit());
    try testing.expectEqualSlices(u8, &pm1.toBytes(), &Fe.zero.sub(Fe.one).toBytes());
}

test "P-384 Fe and Scalar arithmetic agree with std over random inputs" {
    var prng = std.Random.DefaultPrng.init(0x7033383463);
    const rnd = prng.random();
    for (0..200) |_| {
        var ab: [48]u8 = undefined;
        var bb: [48]u8 = undefined;
        rnd.bytes(&ab);
        rnd.bytes(&bb);
        ab[0] &= 0x7f;
        bb[0] &= 0x7f;
        const a = Fe.fromBytes(ab).?;
        const b = Fe.fromBytes(bb).?;
        const sa = try StdP384.Fe.fromBytes(ab, .big);
        const sb = try StdP384.Fe.fromBytes(bb, .big);
        try testing.expectEqualSlices(u8, &sa.mul(sb).toBytes(.big), &a.mul(b).toBytes());
        try testing.expectEqualSlices(u8, &sa.add(sb).toBytes(.big), &a.add(b).toBytes());
        try testing.expectEqualSlices(u8, &sa.sub(sb).toBytes(.big), &a.sub(b).toBytes());
        try testing.expectEqualSlices(u8, &sb.sub(sa).toBytes(.big), &b.sub(a).toBytes());
        try testing.expectEqualSlices(u8, &sa.invert().toBytes(.big), &a.invert().toBytes());

        const x = Scalar.fromBytes(ab).?;
        const y = Scalar.fromBytes(bb).?;
        const sx = try StdP384.scalar.Scalar.fromBytes(ab, .big);
        const sy = try StdP384.scalar.Scalar.fromBytes(bb, .big);
        try testing.expectEqualSlices(u8, &sx.mul(sy).toBytes(.big), &x.mul(y).toBytes());
        try testing.expectEqualSlices(u8, &sx.add(sy).toBytes(.big), &x.add(y).toBytes());
        try testing.expectEqualSlices(u8, &sx.sub(sy).toBytes(.big), &x.sub(y).toBytes());
        try testing.expectEqualSlices(u8, &sx.invert().toBytes(.big), &x.invert().toBytes());
    }
}

test "P-384 mulBaseCt and ecdhX agree with std P384.mul" {
    var prng = std.Random.DefaultPrng.init(0x7033383464);
    const rnd = prng.random();
    const g = Point.base.affine().?;
    const sg = StdP384.basePoint.affineCoordinates();
    try testing.expectEqualSlices(u8, &sg.x.toBytes(.big), &g.x);
    try testing.expectEqualSlices(u8, &sg.y.toBytes(.big), &g.y);
    for (0..24) |_| {
        var a: [48]u8 = undefined;
        var b: [48]u8 = undefined;
        rnd.bytes(&a);
        rnd.bytes(&b);
        a[0] &= 0x7f;
        b[0] &= 0x7f;
        const peer_std = try StdP384.basePoint.mul(a, .big);
        const peer_aff = peer_std.affineCoordinates();
        const got_base = mulBaseCt(a).affine().?;
        try testing.expectEqualSlices(u8, &peer_aff.x.toBytes(.big), &got_base.x);
        try testing.expectEqualSlices(u8, &peer_aff.y.toBytes(.big), &got_base.y);
        const peer = Point.fromAffine(peer_aff.x.toBytes(.big), peer_aff.y.toBytes(.big)).?;
        const want = (try peer_std.mul(b, .big)).affineCoordinates().x.toBytes(.big);
        try testing.expectEqualSlices(u8, &want, &ecdhX(peer, b).?);
    }
    var nb: [48]u8 = undefined;
    std.mem.writeInt(u384, &nb, n_int, .big);
    try testing.expect(ecdhX(Point.base, nb) == null);
    try testing.expect(mulBaseCt(@splat(0)).affine() == null);
}

test "P-384 fromAffine fails closed on off-curve and non-canonical coordinates" {
    const g = Point.base.affine().?;
    try testing.expect(Point.fromAffine(g.x, g.y) != null);
    var bad_y = g.y;
    bad_y[47] ^= 1;
    try testing.expect(Point.fromAffine(g.x, bad_y) == null);
    var p_bytes: [48]u8 = undefined;
    std.mem.writeInt(u384, &p_bytes, p_int, .big);
    try testing.expect(Point.fromAffine(p_bytes, g.y) == null);
    try testing.expect(Point.fromAffine(@splat(0), @splat(0)) == null);
}
