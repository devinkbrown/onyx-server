// SPDX-License-Identifier: AGPL-3.0-or-later

//! RFC 9162 offline monitor for a single log event: one embedded or TLS-carried
//! v2 SCT, its signed tree head (STH), an inclusion proof and, optionally, a
//! consistency proof from a previously trusted STH. There is no I/O. This does
//! not evaluate handshake quorum.

const std = @import("std");
const onyx = @import("onyx_server");
const sct_v2 = onyx.crypto.sct_v2;
const sct_v1 = onyx.crypto.sct;
const x509 = onyx.crypto.x509;
const x509_verify = onyx.crypto.x509_verify;
const wire = onyx.proto.ct_v2;
const tree = @import("armor_ct_tree.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Error = sct_v2.Error || error{
    InvalidHead,
    InvalidProof,
    InvalidSignature,
    InvalidTime,
    InvalidSct,
    UnknownLog,
    InvalidInput,
};

pub const Head = struct {
    tree_size: u64,
    timestamp_ms: u64,
    root: [32]u8,
};

const item_sth: u16 = 0x0104;
const item_consistency: u16 = 0x0105;
const item_inclusion: u16 = 0x0106;

const max_inclusion_nodes: usize = 64;
const max_consistency_nodes: usize = 65;
const hash_len: usize = 32;
const node_wire_len: usize = 1 + hash_len;

const sha256_hash_alg: u8 = 4;
const ed25519_hash_alg: u8 = 8;
const ecdsa_signature_alg: u8 = 3;
const ed25519_signature_alg: u8 = 7;

const Cursor = struct {
    b: []const u8,
    pos: usize = 0,

    fn remaining(c: *const Cursor) usize {
        return c.b.len - c.pos;
    }

    fn take(c: *Cursor, n: usize) error{Malformed}![]const u8 {
        if (n > c.remaining()) return error.Malformed;
        const s = c.b[c.pos .. c.pos + n];
        c.pos += n;
        return s;
    }

    fn int(c: *Cursor, comptime T: type) error{Malformed}!T {
        const s = try c.take(@sizeOf(T));
        return std.mem.readInt(T, s[0..@sizeOf(T)], .big);
    }

    fn finish(c: *const Cursor) error{Malformed}!void {
        if (c.remaining() != 0) return error.Malformed;
    }
};

const Sth = struct {
    log_id: []const u8,
    timestamp_ms: u64,
    tree_size: u64,
    root: tree.Hash,
    /// Exactly the serialized TreeHeadDataV2 (the signed bytes).
    signed: []const u8,
    signature: []const u8,
};

fn parseSthRaw(bytes: []const u8) error{Malformed}!Sth {
    var c = Cursor{ .b = bytes };
    if (try c.int(u16) != item_sth) return error.Malformed;
    const id_len = try c.int(u8);
    const log_id = try c.take(id_len);
    if (!wire.validLogId(log_id)) return error.Malformed;
    const data_start = c.pos;
    const ts = try c.int(u64);
    const size = try c.int(u64);
    if (try c.int(u8) != hash_len) return error.Malformed;
    const root = try c.take(hash_len);
    if (try c.int(u16) != 0) return error.Malformed; // local profile: no extensions
    const signed = bytes[data_start..c.pos];
    const sig_len = try c.int(u16);
    if (sig_len == 0) return error.Malformed;
    const sig = try c.take(sig_len);
    try c.finish();
    if (ts == 0 or size == 0) return error.Malformed;
    return .{
        .log_id = log_id,
        .timestamp_ms = ts,
        .tree_size = size,
        .root = root[0..hash_len].*,
        .signed = signed,
        .signature = sig,
    };
}

fn parseSth(bytes: []const u8) Error!Sth {
    return parseSthRaw(bytes) catch error.InvalidHead;
}

/// Reads a vector16 of vector8 32-byte hashes consuming the whole vector.
fn readPath(c: *Cursor, out: []tree.Hash) error{Malformed}![]const tree.Hash {
    const len = try c.int(u16);
    if (len % node_wire_len != 0) return error.Malformed;
    const count = len / node_wire_len;
    if (count > out.len) return error.Malformed;
    const body = try c.take(len);
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const node = body[i * node_wire_len ..][0..node_wire_len];
        if (node[0] != hash_len) return error.Malformed;
        out[i] = node[1..][0..hash_len].*;
    }
    return out[0..count];
}

const Inclusion = struct {
    log_id: []const u8,
    tree_size: u64,
    index: u64,
    path: []const tree.Hash,
};

fn parseInclusionRaw(bytes: []const u8, out: *[max_inclusion_nodes]tree.Hash) error{Malformed}!Inclusion {
    var c = Cursor{ .b = bytes };
    if (try c.int(u16) != item_inclusion) return error.Malformed;
    const id_len = try c.int(u8);
    const log_id = try c.take(id_len);
    if (!wire.validLogId(log_id)) return error.Malformed;
    const size = try c.int(u64);
    const index = try c.int(u64);
    const path = try readPath(&c, out);
    try c.finish();
    return .{ .log_id = log_id, .tree_size = size, .index = index, .path = path };
}

const Consistency = struct {
    log_id: []const u8,
    old_size: u64,
    new_size: u64,
    path: []const tree.Hash,
};

fn parseConsistencyRaw(bytes: []const u8, out: *[max_consistency_nodes]tree.Hash) error{Malformed}!Consistency {
    var c = Cursor{ .b = bytes };
    if (try c.int(u16) != item_consistency) return error.Malformed;
    const id_len = try c.int(u8);
    const log_id = try c.take(id_len);
    if (!wire.validLogId(log_id)) return error.Malformed;
    const old_size = try c.int(u64);
    const new_size = try c.int(u64);
    const path = try readPath(&c, out);
    try c.finish();
    return .{ .log_id = log_id, .old_size = old_size, .new_size = new_size, .path = path };
}

fn findLog(policy: sct_v2.Policy, log_id: []const u8) ?sct_v2.Log {
    for (policy.logs) |log| {
        if (std.mem.eql(u8, log.log_id, log_id)) return log;
    }
    return null;
}

fn inWindow(log: sct_v2.Log, ts: u64) bool {
    return ts >= log.valid_from_ms and ts < log.valid_until_ms;
}

/// Signature check through the same algorithm dispatch as sct_v2.processSct.
fn verifyLogSignature(log: sct_v2.Log, timestamp_ms: u64, extensions: []const u8, signature: []const u8, signed: []const u8) bool {
    const legacy = sct_v1.Sct{
        .version = .v1,
        .log_id = @splat(0),
        .timestamp = timestamp_ms,
        .extensions = extensions,
        .sig_hash_alg = switch (log.scheme) {
            .ecdsa_secp256r1_sha256 => sha256_hash_alg,
            .ed25519 => ed25519_hash_alg,
        },
        .sig_signature_alg = switch (log.scheme) {
            .ecdsa_secp256r1_sha256 => ecdsa_signature_alg,
            .ed25519 => ed25519_signature_alg,
        },
        .signature = signature,
    };
    return sct_v1.verifySct(legacy, log.key_spki_der, signed);
}

/// Parses and authenticates an STH against the selected log.
fn verifySth(log: sct_v2.Log, bytes: []const u8, now_ms: u64) Error!Sth {
    const sth = try parseSth(bytes);
    if (!std.mem.eql(u8, sth.log_id, log.log_id)) return error.UnknownLog;
    if (sth.timestamp_ms == 0 or sth.timestamp_ms > now_ms) return error.InvalidTime;
    if (!inWindow(log, sth.timestamp_ms)) return error.InvalidTime;
    if (!verifyLogSignature(log, sth.timestamp_ms, &.{}, sth.signature, sth.signed))
        return error.InvalidSignature;
    return sth;
}

/// Verifies one log event: the SCT, the authenticated STH, inclusion of the
/// SCT's entry and, when `previous` is supplied, consistency from it.
pub fn verify(
    allocator: std.mem.Allocator,
    policy: sct_v2.Policy,
    now_ms: u64,
    max_age_ms: u64,
    leaf_der: []const u8,
    issuer_spki_der: []const u8,
    sct_list: []const u8,
    sth: []const u8,
    inclusion: []const u8,
    previous: ?[]const u8,
    consistency: ?[]const u8,
) Error!Head {
    try sct_v2.validatePolicy(policy);
    if (now_ms == 0 or max_age_ms == 0) return error.InvalidTime;
    if (leaf_der.len == 0 or leaf_der.len > x509.MaxDerLen or
        issuer_spki_der.len == 0 or issuer_spki_der.len > x509.MaxDerLen or
        sct_list.len == 0 or sct_list.len > x509.MaxDerLen or
        sth.len == 0 or sth.len > x509.MaxDerLen or
        inclusion.len == 0 or inclusion.len > x509.MaxDerLen)
        return error.InvalidInput;
    if ((previous == null) != (consistency == null)) return error.InvalidInput;
    if (previous) |p| if (p.len == 0 or p.len > x509.MaxDerLen) return error.InvalidInput;
    if (consistency) |p| if (p.len == 0 or p.len > x509.MaxDerLen) return error.InvalidInput;

    // Exactly one v2 SCT and no other TransItems, with exact outer and item lengths.
    if (sct_list.len < 4) return error.InvalidSct;
    if (std.mem.readInt(u16, sct_list[0..2], .big) != sct_list.len - 2) return error.InvalidSct;
    if (std.mem.readInt(u16, sct_list[2..4], .big) != sct_list.len - 4) return error.InvalidSct;
    const list = wire.parseList(sct_list) catch return error.InvalidSct;
    if (list.len != 1) return error.InvalidSct;
    const item = list.slice()[0];

    const log = findLog(policy, item.log_id) orelse return error.UnknownLog;
    if (item.timestamp_ms == 0 or item.timestamp_ms > now_ms) return error.InvalidTime;
    if (!inWindow(log, item.timestamp_ms)) return error.InvalidTime;

    // Reconstruct the signed entry exactly as sct_v2 does.
    var issuer_key_hash: [32]u8 = undefined;
    Sha256.hash(issuer_spki_der, &issuer_key_hash, .{});
    var precert_buf: ?[]u8 = null;
    defer if (precert_buf) |b| allocator.free(b);
    const tbs: []const u8 = switch (item.kind) {
        .x509_sct => (try x509_verify.linkInfo(leaf_der)).tbs_der,
        .precert_sct => blk: {
            const buf = try allocator.alloc(u8, leaf_der.len);
            precert_buf = buf;
            break :blk try x509.buildPrecertTbsV2(buf, leaf_der);
        },
    };
    if (tbs.len == 0 or tbs.len > 0xffffff or item.extensions.len > 0xffff) return error.InvalidSct;
    const signed_buf = try allocator.alloc(u8, 48 + tbs.len + item.extensions.len);
    defer allocator.free(signed_buf);
    const signed = wire.buildSignedData(signed_buf, item, issuer_key_hash, tbs) catch return error.InvalidSct;
    if (!verifyLogSignature(log, item.timestamp_ms, item.extensions, item.signature, signed))
        return error.InvalidSignature;

    // Current STH: authenticated, fresh, not older than the SCT.
    const cur = try verifySth(log, sth, now_ms);
    if (cur.timestamp_ms < item.timestamp_ms) return error.InvalidTime;
    if (now_ms - cur.timestamp_ms > max_age_ms) return error.InvalidTime;

    // Inclusion of the SCT's entry in the current tree.
    var inc_nodes: [max_inclusion_nodes]tree.Hash = undefined;
    const inc = parseInclusionRaw(inclusion, &inc_nodes) catch return error.InvalidProof;
    if (!std.mem.eql(u8, inc.log_id, log.log_id)) return error.UnknownLog;
    if (inc.tree_size != cur.tree_size or inc.index >= inc.tree_size) return error.InvalidProof;
    if (!tree.verifyInclusion(tree.leafHash(signed), inc.index, inc.tree_size, cur.root, inc.path))
        return error.InvalidProof;

    if (previous) |prev_bytes| {
        const prev = try verifySth(log, prev_bytes, now_ms);
        if (prev.timestamp_ms >= cur.timestamp_ms) return error.InvalidTime;
        if (prev.tree_size > cur.tree_size) return error.InvalidProof;

        var con_nodes: [max_consistency_nodes]tree.Hash = undefined;
        const con = parseConsistencyRaw(consistency.?, &con_nodes) catch return error.InvalidProof;
        if (!std.mem.eql(u8, con.log_id, log.log_id)) return error.UnknownLog;
        if (con.old_size != prev.tree_size or con.new_size != cur.tree_size) return error.InvalidProof;

        if (!tree.verifyConsistency(prev.tree_size, cur.tree_size, prev.root, cur.root, con.path))
            return error.InvalidProof;
        // The earlier root commits to the same entry if its index was
        // already in that prefix. RFC 9162 §4.10 then binds its clock too.
        if (inc.index < prev.tree_size and prev.timestamp_ms < item.timestamp_ms) return error.InvalidTime;
    }

    return .{ .tree_size = cur.tree_size, .timestamp_ms = cur.timestamp_ms, .root = cur.root };
}

// ---------------------------------------------------------------- tests

const test_oid = [_]u8{ 0x2b, 0x06, 0x01, 0x04 };

fn buildTestSth(out: []u8, ts: u64, size: u64, root_len: u8, ext_len: u16) []const u8 {
    var p: usize = 0;
    std.mem.writeInt(u16, out[p..][0..2], item_sth, .big);
    p += 2;
    out[p] = test_oid.len;
    p += 1;
    @memcpy(out[p..][0..test_oid.len], &test_oid);
    p += test_oid.len;
    std.mem.writeInt(u64, out[p..][0..8], ts, .big);
    p += 8;
    std.mem.writeInt(u64, out[p..][0..8], size, .big);
    p += 8;
    out[p] = root_len;
    p += 1;
    @memset(out[p..][0..root_len], 0xaa);
    p += root_len;
    std.mem.writeInt(u16, out[p..][0..2], ext_len, .big);
    p += 2;
    std.mem.writeInt(u16, out[p..][0..2], 4, .big);
    p += 2;
    @memset(out[p..][0..4], 0x55);
    p += 4;
    return out[0..p];
}

test "sth framing accepts exact encoding" {
    var buf: [128]u8 = undefined;
    const b = buildTestSth(&buf, 1000, 7, 32, 0);
    const sth = try parseSth(b);
    try std.testing.expectEqual(@as(u64, 1000), sth.timestamp_ms);
    try std.testing.expectEqual(@as(u64, 7), sth.tree_size);
    try std.testing.expectEqual(@as(usize, 8 + 8 + 1 + 32 + 2), sth.signed.len);
    try std.testing.expectEqualSlices(u8, &test_oid, sth.log_id);
}

test "sth framing rejects bad shapes" {
    var buf: [160]u8 = undefined;
    try std.testing.expectError(error.InvalidHead, parseSth(buildTestSth(&buf, 1000, 7, 48, 0)));
    try std.testing.expectError(error.InvalidHead, parseSth(buildTestSth(&buf, 1000, 7, 32, 2)));
    try std.testing.expectError(error.InvalidHead, parseSth(buildTestSth(&buf, 0, 7, 32, 0)));
    try std.testing.expectError(error.InvalidHead, parseSth(buildTestSth(&buf, 1000, 0, 32, 0)));
    const good = buildTestSth(&buf, 1000, 7, 32, 0);
    try std.testing.expectError(error.InvalidHead, parseSth(good[0 .. good.len - 1]));
    var extended: [160]u8 = undefined;
    @memcpy(extended[0..good.len], good);
    extended[good.len] = 0;
    try std.testing.expectError(error.InvalidHead, parseSth(extended[0 .. good.len + 1]));
}

test "inclusion framing" {
    var buf: [256]u8 = undefined;
    var p: usize = 0;
    std.mem.writeInt(u16, buf[p..][0..2], item_inclusion, .big);
    p += 2;
    buf[p] = test_oid.len;
    p += 1;
    @memcpy(buf[p..][0..test_oid.len], &test_oid);
    p += test_oid.len;
    std.mem.writeInt(u64, buf[p..][0..8], 5, .big);
    p += 8;
    std.mem.writeInt(u64, buf[p..][0..8], 2, .big);
    p += 8;
    std.mem.writeInt(u16, buf[p..][0..2], 2 * node_wire_len, .big);
    p += 2;
    for (0..2) |_| {
        buf[p] = 32;
        p += 1;
        @memset(buf[p..][0..32], 0x11);
        p += 32;
    }
    var nodes: [max_inclusion_nodes]tree.Hash = undefined;
    const inc = try parseInclusionRaw(buf[0..p], &nodes);
    try std.testing.expectEqual(@as(usize, 2), inc.path.len);
    try std.testing.expectEqual(@as(u64, 2), inc.index);
    try std.testing.expectError(error.Malformed, parseInclusionRaw(buf[0 .. p - 1], &nodes));
    buf[p] = 0;
    try std.testing.expectError(error.Malformed, parseInclusionRaw(buf[0 .. p + 1], &nodes));
}

test "path vector rejects bad node length and oversize" {
    var nodes: [max_inclusion_nodes]tree.Hash = undefined;
    const invalid = [_]u8{ 0x00, 0x21, 31 } ++ @as([32]u8, @splat(0));
    var c = Cursor{ .b = &invalid };
    try std.testing.expectError(error.Malformed, readPath(&c, &nodes));
    var big: [2 + 65 * node_wire_len]u8 = undefined;
    std.mem.writeInt(u16, big[0..2], 65 * node_wire_len, .big);
    var i: usize = 0;
    while (i < 65) : (i += 1) {
        big[2 + i * node_wire_len] = 32;
        @memset(big[3 + i * node_wire_len ..][0..32], 0);
    }
    var c2 = Cursor{ .b = &big };
    try std.testing.expectError(error.Malformed, readPath(&c2, &nodes));
}
