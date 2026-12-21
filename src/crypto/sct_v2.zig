// SPDX-License-Identifier: AGPL-3.0-or-later

//! RFC 9162 Signed Certificate Timestamp verification against caller pins.
//!
//! This module is deliberately independent of certificate-path and OCSP
//! validation. Callers provide a verified leaf/issuer pair and only pass OCSP
//! SCT bytes after authenticating the stapled response.

const std = @import("std");
const wire = @import("../proto/ct_v2.zig");
const sct_v1 = @import("sct.zig");
const x509 = @import("x509.zig");
const x509_verify = @import("x509_verify.zig");
const hash = @import("hash.zig");
const ecdsa_p256 = @import("ecdsa_p256.zig");

const Ed25519 = std.crypto.sign.Ed25519;

pub const Error = wire.Error || x509.Error || x509_verify.Error || std.mem.Allocator.Error || error{
    InvalidInput,
    InvalidPolicy,
    InvalidSct,
    InvalidTime,
    InsufficientLogs,
};

pub const Scheme = enum(u16) {
    ecdsa_secp256r1_sha256 = 0x0403,
    ed25519 = 0x0807,
};

pub const Log = struct {
    /// RFC 9162 log identifier, encoded as canonical OID content octets.
    log_id: []const u8,
    /// Exact DER SubjectPublicKeyInfo bytes pinned by the caller.
    key_spki_der: []const u8,
    scheme: Scheme,
    valid_from_ms: u64 = 0,
    valid_until_ms: u64 = std.math.maxInt(u64),
};

pub const Policy = struct {
    logs: []const Log,
    min_distinct_logs: u8 = 1,
};

pub const Sources = struct {
    tls: ?[]const u8 = null,
    ocsp: ?[]const u8 = null,
};

pub const max_logs: usize = 24;
const max_source_bytes: usize = x509.MaxDerLen;
const ed25519_hash_alg: u8 = 8;
const sha256_hash_alg: u8 = 4;
const ecdsa_signature_alg: u8 = 3;
const ed25519_signature_alg: u8 = 7;

/// Validates and decodes the caller's bounded, immutable log pins.
///
/// Log IDs and decoded public keys must each be unique. Key families are
/// limited to uncompressed P-256 and raw Ed25519, with the configured scheme
/// required to match the canonical DER SubjectPublicKeyInfo.
pub fn validatePolicy(policy: Policy) Error!void {
    if (policy.logs.len == 0 or policy.logs.len > max_logs or
        policy.min_distinct_logs == 0 or policy.min_distinct_logs > policy.logs.len)
        return error.InvalidPolicy;

    var decoded_keys: [max_logs]x509.SubjectPublicKey = undefined;
    for (policy.logs, 0..) |log, i| {
        if (!wire.validLogId(log.log_id) or log.key_spki_der.len == 0 or
            log.key_spki_der.len > x509.MaxDerLen or log.valid_until_ms <= log.valid_from_ms)
            return error.InvalidPolicy;

        const decoded = x509.extractPublicKey(log.key_spki_der) catch return error.InvalidPolicy;
        switch (log.scheme) {
            .ecdsa_secp256r1_sha256 => switch (decoded) {
                .ecdsa_p256 => |sec1| {
                    if (sec1.len != x509.ec_p256_sec1_len or sec1[0] != 0x04) return error.InvalidPolicy;
                    var canonical: [91]u8 = undefined;
                    if (!std.mem.eql(u8, p256Spki(&canonical, sec1[0..ecdsa_p256.sec1_uncompressed_length].*), log.key_spki_der))
                        return error.InvalidPolicy;
                    _ = ecdsa_p256.parsePublicKeySec1(sec1) catch return error.InvalidPolicy;
                },
                else => return error.InvalidPolicy,
            },
            .ed25519 => switch (decoded) {
                .ed25519 => |raw| {
                    if (raw.len != Ed25519.PublicKey.encoded_length) return error.InvalidPolicy;
                    var canonical: [44]u8 = undefined;
                    if (!std.mem.eql(u8, ed25519Spki(&canonical, raw[0..Ed25519.PublicKey.encoded_length].*), log.key_spki_der))
                        return error.InvalidPolicy;
                    _ = Ed25519.PublicKey.fromBytes(raw[0..Ed25519.PublicKey.encoded_length].*) catch
                        return error.InvalidPolicy;
                },
                else => return error.InvalidPolicy,
            },
        }

        for (policy.logs[0..i], decoded_keys[0..i]) |prior_log, prior_key| {
            if (std.mem.eql(u8, log.log_id, prior_log.log_id) or sameDecodedKey(decoded, prior_key))
                return error.InvalidPolicy;
        }
        decoded_keys[i] = decoded;
    }
}

/// Verifies authenticated SCT lists and returns the number of distinct pinned
/// logs that supplied a valid SCT. Any bad SCT from a pinned log is a hard
/// error, even when another source already met the quorum.
pub fn verify(
    allocator: std.mem.Allocator,
    policy: Policy,
    leaf_der: []const u8,
    issuer_spki_der: []const u8,
    sources: Sources,
    now_ms: u64,
) Error!u8 {
    try validatePolicy(policy);
    if (now_ms == 0) return error.InvalidTime;
    if (leaf_der.len == 0 or leaf_der.len > x509.MaxDerLen or
        issuer_spki_der.len == 0 or issuer_spki_der.len > x509.MaxDerLen)
        return error.InvalidInput;

    var verifier = Verifier.init(allocator, policy, leaf_der, issuer_spki_der, now_ms);
    defer verifier.deinit();

    if (try x509.findTransparencyInfo(leaf_der)) |embedded| try verifier.processSource(embedded, true);
    // RFC 9162 §6.5 permits an empty TLS extension when the other two
    // carriers already supply the SCTs. DER carriers always need a list.
    if (sources.tls) |tls| {
        if (tls.len != 0) try verifier.processSource(tls, false);
    }
    if (sources.ocsp) |ocsp| try verifier.processSource(ocsp, false);

    if (verifier.valid_count < policy.min_distinct_logs) return error.InsufficientLogs;
    return verifier.valid_count;
}

const Verifier = struct {
    allocator: std.mem.Allocator,
    policy: Policy,
    leaf_der: []const u8,
    issuer_key_hash: [32]u8,
    now_ms: u64,
    x509_tbs: ?[]const u8 = null,
    precert_tbs_buffer: ?[]u8 = null,
    precert_tbs_len: usize = 0,
    signed_data_buffer: ?[]u8 = null,
    accepted: [max_logs]bool = @splat(false),
    valid_count: u8 = 0,

    fn init(
        allocator: std.mem.Allocator,
        policy: Policy,
        leaf_der: []const u8,
        issuer_spki_der: []const u8,
        now_ms: u64,
    ) Verifier {
        return .{
            .allocator = allocator,
            .policy = policy,
            .leaf_der = leaf_der,
            .issuer_key_hash = hash.Sha256.hash(issuer_spki_der),
            .now_ms = now_ms,
        };
    }

    fn deinit(self: *Verifier) void {
        if (self.signed_data_buffer) |buffer| self.allocator.free(buffer);
        if (self.precert_tbs_buffer) |buffer| self.allocator.free(buffer);
    }

    fn processSource(self: *Verifier, bytes: []const u8, embedded: bool) Error!void {
        if (bytes.len > max_source_bytes) return error.LimitExceeded;
        const list = try wire.parseList(bytes);
        for (list.slice()) |item| {
            if (embedded and item.kind != .precert_sct) return error.InvalidSct;
            try self.processSct(item);
        }
    }

    fn processSct(self: *Verifier, item: wire.Sct) Error!void {
        const log_index = self.findPinnedLog(item.log_id) orelse return;
        const log = self.policy.logs[log_index];
        if (item.timestamp_ms < log.valid_from_ms or item.timestamp_ms >= log.valid_until_ms)
            return error.InvalidSct;
        if (item.timestamp_ms > self.now_ms and item.timestamp_ms - self.now_ms > sct_v1.future_skew_ms)
            return error.InvalidSct;

        const tbs = switch (item.kind) {
            .x509_sct => try self.x509Tbs(),
            .precert_sct => try self.precertTbs(),
        };
        const signed_data = try self.signedDataBuffer();
        const signed = try wire.buildSignedData(signed_data, item, self.issuer_key_hash, tbs);
        const legacy_sct = sct_v1.Sct{
            .version = .v1,
            .log_id = @splat(0),
            .timestamp = item.timestamp_ms,
            .extensions = item.extensions,
            .sig_hash_alg = switch (log.scheme) {
                .ecdsa_secp256r1_sha256 => sha256_hash_alg,
                .ed25519 => ed25519_hash_alg,
            },
            .sig_signature_alg = switch (log.scheme) {
                .ecdsa_secp256r1_sha256 => ecdsa_signature_alg,
                .ed25519 => ed25519_signature_alg,
            },
            .signature = item.signature,
        };
        if (!sct_v1.verifySct(legacy_sct, log.key_spki_der, signed)) return error.InvalidSct;

        if (!self.accepted[log_index]) {
            self.accepted[log_index] = true;
            self.valid_count += 1;
        }
    }

    fn x509Tbs(self: *Verifier) Error![]const u8 {
        if (self.x509_tbs) |tbs| return tbs;
        const info = try x509_verify.linkInfo(self.leaf_der);
        self.x509_tbs = info.tbs_der;
        return info.tbs_der;
    }

    fn precertTbs(self: *Verifier) Error![]const u8 {
        if (self.precert_tbs_buffer) |buffer| return buffer[0..self.precert_tbs_len];
        const buffer = try self.allocator.alloc(u8, self.leaf_der.len);
        errdefer self.allocator.free(buffer);
        const tbs = try x509.buildPrecertTbsV2(buffer, self.leaf_der);
        self.precert_tbs_buffer = buffer;
        self.precert_tbs_len = tbs.len;
        return tbs;
    }

    fn signedDataBuffer(self: *Verifier) Error![]u8 {
        if (self.signed_data_buffer) |buffer| return buffer;
        // The largest accepted item has a leaf-sized TBS plus a u16 extension
        // vector and fixed RFC 9162 framing. The certificate cap bounds this.
        const capacity = self.leaf_der.len + 65_535 + 64;
        const buffer = try self.allocator.alloc(u8, capacity);
        self.signed_data_buffer = buffer;
        return buffer;
    }

    fn findPinnedLog(self: *const Verifier, log_id: []const u8) ?usize {
        for (self.policy.logs, 0..) |log, i| {
            if (std.mem.eql(u8, log.log_id, log_id)) return i;
        }
        return null;
    }
};

fn sameDecodedKey(a: x509.SubjectPublicKey, b: x509.SubjectPublicKey) bool {
    return switch (a) {
        .ecdsa_p256 => |a_sec1| switch (b) {
            .ecdsa_p256 => |b_sec1| std.mem.eql(u8, a_sec1, b_sec1),
            else => false,
        },
        .ed25519 => |a_raw| switch (b) {
            .ed25519 => |b_raw| std.mem.eql(u8, a_raw, b_raw),
            else => false,
        },
        .rsa => false,
    };
}

// Encode each supported SPKI in its single accepted DER form.
fn ed25519Spki(out: *[44]u8, public_key: [32]u8) []const u8 {
    const prefix = [_]u8{ 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };
    @memcpy(out[0..prefix.len], &prefix);
    @memcpy(out[prefix.len..], &public_key);
    return out;
}

fn p256Spki(out: *[91]u8, sec1: [ecdsa_p256.sec1_uncompressed_length]u8) []const u8 {
    const prefix = [_]u8{
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    };
    @memcpy(out[0..prefix.len], &prefix);
    @memcpy(out[prefix.len..], &sec1);
    return out;
}

const TestKeyIdA = [_]u8{ 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x7b, 0x01 };
const TestKeyIdB = [_]u8{ 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x7b, 0x02 };
const TestKeyIdUnknown = [_]u8{ 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x7b, 0x03 };

fn testLeaf(out: []u8, key_pair: Ed25519.KeyPair) ![]const u8 {
    const selfsign = @import("../proto/x509_selfsign.zig");
    return selfsign.buildSelfSigned(out, .{
        .common_name = "ct-v2.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x2a, 0x01 },
        .key_pair = key_pair,
        .dns_names = &.{"ct-v2.test"},
    });
}

fn encodeSctList(
    out: []u8,
    kind: wire.Kind,
    log_id: []const u8,
    timestamp_ms: u64,
    extensions: []const u8,
    signature: []const u8,
) ![]const u8 {
    const item_len = 2 + 1 + log_id.len + 8 + 2 + extensions.len + 2 + signature.len;
    const list_len = 2 + item_len;
    const total_len = 2 + list_len;
    if (log_id.len > 0xff or extensions.len > 0xffff or signature.len > 0xffff or
        item_len > 0xffff or list_len > 0xffff or out.len < total_len)
        return error.NoSpaceLeft;

    std.mem.writeInt(u16, out[0..2], @intCast(list_len), .big);
    std.mem.writeInt(u16, out[2..4], @intCast(item_len), .big);
    std.mem.writeInt(u16, out[4..6], @backingInt(kind), .big);
    out[6] = @intCast(log_id.len);
    var pos: usize = 7;
    @memcpy(out[pos .. pos + log_id.len], log_id);
    pos += log_id.len;
    std.mem.writeInt(u64, out[pos..][0..8], timestamp_ms, .big);
    pos += 8;
    std.mem.writeInt(u16, out[pos..][0..2], @intCast(extensions.len), .big);
    pos += 2;
    @memcpy(out[pos .. pos + extensions.len], extensions);
    pos += extensions.len;
    std.mem.writeInt(u16, out[pos..][0..2], @intCast(signature.len), .big);
    pos += 2;
    @memcpy(out[pos .. pos + signature.len], signature);
    return out[0..total_len];
}

fn signedTestListEd(
    out: []u8,
    kind: wire.Kind,
    log_id: []const u8,
    timestamp_ms: u64,
    extensions: []const u8,
    key_pair: Ed25519.KeyPair,
    issuer_spki_der: []const u8,
    tbs_der: []const u8,
    corrupt_signature: bool,
) ![]const u8 {
    const unsigned_sct = wire.Sct{
        .kind = kind,
        .log_id = log_id,
        .timestamp_ms = timestamp_ms,
        .extensions = extensions,
        .signature = &.{1},
    };
    var signed_buffer: [4096]u8 = undefined;
    const signed = try wire.buildSignedData(
        &signed_buffer,
        unsigned_sct,
        hash.Sha256.hash(issuer_spki_der),
        tbs_der,
    );
    const signature = try key_pair.sign(signed, null);
    var signature_bytes = signature.toBytes();
    if (corrupt_signature) signature_bytes[0] ^= 0x01;
    return encodeSctList(out, kind, log_id, timestamp_ms, extensions, &signature_bytes);
}

fn signedTestListP256(
    out: []u8,
    kind: wire.Kind,
    log_id: []const u8,
    timestamp_ms: u64,
    extensions: []const u8,
    key_pair: ecdsa_p256.KeyPair,
    issuer_spki_der: []const u8,
    tbs_der: []const u8,
) ![]const u8 {
    const unsigned_sct = wire.Sct{
        .kind = kind,
        .log_id = log_id,
        .timestamp_ms = timestamp_ms,
        .extensions = extensions,
        .signature = &.{1},
    };
    var signed_buffer: [4096]u8 = undefined;
    const signed = try wire.buildSignedData(
        &signed_buffer,
        unsigned_sct,
        hash.Sha256.hash(issuer_spki_der),
        tbs_der,
    );
    const signature = try ecdsa_p256.sign(signed, key_pair);
    var signature_buffer: [ecdsa_p256.Signature.der_encoded_length_max]u8 = undefined;
    const signature_der = try ecdsa_p256.signatureToDer(signature, &signature_buffer);
    return encodeSctList(out, kind, log_id, timestamp_ms, extensions, signature_der);
}

test "policy accepts supported canonical key pins and rejects invalid, duplicate, and aliased pins" {
    const testing = std.testing;
    const ed_key = try Ed25519.KeyPair.generateDeterministic(@splat(0x41));
    var ed_spki_storage: [44]u8 = undefined;
    const ed_spki = ed25519Spki(&ed_spki_storage, ed_key.public_key.toBytes());
    const p256_key = try ecdsa_p256.generateDeterministic(@splat(0x42));
    var p256_spki_storage: [91]u8 = undefined;
    const p256_spki = p256Spki(&p256_spki_storage, p256_key.public_key.toUncompressedSec1());

    const logs = [_]Log{
        .{ .log_id = &TestKeyIdA, .key_spki_der = ed_spki, .scheme = .ed25519, .valid_from_ms = 10, .valid_until_ms = 100 },
        .{ .log_id = &TestKeyIdB, .key_spki_der = p256_spki, .scheme = .ecdsa_secp256r1_sha256, .valid_from_ms = 20, .valid_until_ms = 200 },
    };
    try validatePolicy(.{ .logs = &logs, .min_distinct_logs = 2 });

    const duplicate_id = [_]Log{
        logs[0],
        .{ .log_id = &TestKeyIdA, .key_spki_der = p256_spki, .scheme = .ecdsa_secp256r1_sha256 },
    };
    try testing.expectError(error.InvalidPolicy, validatePolicy(.{ .logs = &duplicate_id }));

    const aliased_key = [_]Log{
        logs[0],
        .{ .log_id = &TestKeyIdB, .key_spki_der = ed_spki, .scheme = .ed25519 },
    };
    try testing.expectError(error.InvalidPolicy, validatePolicy(.{ .logs = &aliased_key }));

    var mismatch = logs[0];
    mismatch.scheme = .ecdsa_secp256r1_sha256;
    try testing.expectError(error.InvalidPolicy, validatePolicy(.{ .logs = &.{mismatch} }));
    mismatch = logs[0];
    mismatch.valid_until_ms = mismatch.valid_from_ms;
    try testing.expectError(error.InvalidPolicy, validatePolicy(.{ .logs = &.{mismatch} }));
    try testing.expectError(error.InvalidPolicy, validatePolicy(.{ .logs = &logs, .min_distinct_logs = 3 }));
    try testing.expectError(error.InvalidPolicy, validatePolicy(.{ .logs = &.{} }));
}

test "policy rejects non-canonical Ed25519 and P-256 SPKI pins" {
    const testing = std.testing;
    const ed_key = try Ed25519.KeyPair.generateDeterministic(@splat(0x43));
    var ed_storage: [44]u8 = undefined;
    const ed_spki = ed25519Spki(&ed_storage, ed_key.public_key.toBytes());
    const p_key = try ecdsa_p256.generateDeterministic(@splat(0x44));
    var p_storage: [91]u8 = undefined;
    const p_spki = p256Spki(&p_storage, p_key.public_key.toUncompressedSec1());

    try validatePolicy(.{ .logs = &.{Log{ .log_id = &TestKeyIdA, .key_spki_der = ed_spki, .scheme = .ed25519 }} });
    try validatePolicy(.{ .logs = &.{Log{ .log_id = &TestKeyIdA, .key_spki_der = p_spki, .scheme = .ecdsa_secp256r1_sha256 }} });

    var ed_bits = ed_storage;
    ed_bits[11] = 0x01;
    var ed_null: [46]u8 = undefined;
    const ed_null_prefix = [_]u8{ 0x30, 0x2c, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00, 0x03, 0x21, 0x00 };
    @memcpy(ed_null[0..ed_null_prefix.len], &ed_null_prefix);
    @memcpy(ed_null[ed_null_prefix.len..], ed_spki[12..]);
    var ed_trailing: [45]u8 = undefined;
    @memcpy(ed_trailing[0..44], ed_spki);
    ed_trailing[44] = 0;
    var ed_trailing_fixed = ed_trailing;
    ed_trailing_fixed[1] = 0x2b;

    var p_bits = p_storage;
    p_bits[25] = 0x01;
    var p_trailing: [92]u8 = undefined;
    @memcpy(p_trailing[0..91], p_spki);
    p_trailing[91] = 0;
    var p_trailing_fixed = p_trailing;
    p_trailing_fixed[1] = 0x5a;

    const ed_bad = [_][]const u8{ &ed_bits, &ed_null, &ed_trailing, &ed_trailing_fixed };
    for (ed_bad) |der| {
        try testing.expectError(error.InvalidPolicy, validatePolicy(.{ .logs = &.{Log{ .log_id = &TestKeyIdA, .key_spki_der = der, .scheme = .ed25519 }} }));
    }
    const p_bad = [_][]const u8{ &p_bits, &p_trailing, &p_trailing_fixed };
    for (p_bad) |der| {
        try testing.expectError(error.InvalidPolicy, validatePolicy(.{ .logs = &.{Log{ .log_id = &TestKeyIdB, .key_spki_der = der, .scheme = .ecdsa_secp256r1_sha256 }} }));
    }
}

test "TLS and OCSP sources combine only distinct authenticated logs" {
    const testing = std.testing;
    const kp_a = try Ed25519.KeyPair.generateDeterministic(@splat(0x51));
    const kp_b = try Ed25519.KeyPair.generateDeterministic(@splat(0x52));
    var spki_a_storage: [44]u8 = undefined;
    var spki_b_storage: [44]u8 = undefined;
    const spki_a = ed25519Spki(&spki_a_storage, kp_a.public_key.toBytes());
    const spki_b = ed25519Spki(&spki_b_storage, kp_b.public_key.toBytes());
    var leaf_storage: [2048]u8 = undefined;
    const leaf = try testLeaf(&leaf_storage, kp_a);
    const leaf_info = try x509_verify.linkInfo(leaf);

    var tls_list: [256]u8 = undefined;
    var ocsp_list: [256]u8 = undefined;
    const tls_bytes = try signedTestListEd(
        &tls_list,
        .x509_sct,
        &TestKeyIdA,
        900,
        &.{},
        kp_a,
        spki_a,
        leaf_info.tbs_der,
        false,
    );
    const ocsp_bytes = try signedTestListEd(
        &ocsp_list,
        .x509_sct,
        &TestKeyIdB,
        900,
        &.{},
        kp_b,
        spki_a,
        leaf_info.tbs_der,
        false,
    );
    const logs = [_]Log{
        .{ .log_id = &TestKeyIdA, .key_spki_der = spki_a, .scheme = .ed25519, .valid_from_ms = 100, .valid_until_ms = 1000 },
        .{ .log_id = &TestKeyIdB, .key_spki_der = spki_b, .scheme = .ed25519, .valid_from_ms = 100, .valid_until_ms = 1000 },
    };
    const count = try verify(testing.allocator, .{ .logs = &logs, .min_distinct_logs = 2 }, leaf, spki_a, .{
        .tls = tls_bytes,
        .ocsp = ocsp_bytes,
    }, 900);
    try testing.expectEqual(@as(u8, 2), count);

    try testing.expectError(error.InsufficientLogs, verify(testing.allocator, .{ .logs = &logs, .min_distinct_logs = 2 }, leaf, spki_a, .{
        .tls = tls_bytes,
        .ocsp = tls_bytes,
    }, 900));
}

test "P-256 uncompressed log key verifies through the existing SCT provider" {
    const testing = std.testing;
    const leaf_key = try Ed25519.KeyPair.generateDeterministic(@splat(0x55));
    const log_key = try ecdsa_p256.generateDeterministic(@splat(0x56));
    var issuer_spki_storage: [44]u8 = undefined;
    var log_spki_storage: [91]u8 = undefined;
    const issuer_spki = ed25519Spki(&issuer_spki_storage, leaf_key.public_key.toBytes());
    const log_spki = p256Spki(&log_spki_storage, log_key.public_key.toUncompressedSec1());
    var leaf_storage: [2048]u8 = undefined;
    const leaf = try testLeaf(&leaf_storage, leaf_key);
    const leaf_info = try x509_verify.linkInfo(leaf);
    var list_storage: [256]u8 = undefined;
    const bytes = try signedTestListP256(
        &list_storage,
        .x509_sct,
        &TestKeyIdB,
        900,
        &.{},
        log_key,
        issuer_spki,
        leaf_info.tbs_der,
    );
    const log = Log{ .log_id = &TestKeyIdB, .key_spki_der = log_spki, .scheme = .ecdsa_secp256r1_sha256, .valid_from_ms = 100, .valid_until_ms = 1000 };
    try testing.expectEqual(@as(u8, 1), try verify(testing.allocator, .{ .logs = &.{log} }, leaf, issuer_spki, .{ .tls = bytes }, 900));
}

test "matching SCT signature, timestamp, clock, and quorum failures are hard errors" {
    const testing = std.testing;
    const key_pair = try Ed25519.KeyPair.generateDeterministic(@splat(0x61));
    var spki_storage: [44]u8 = undefined;
    const spki = ed25519Spki(&spki_storage, key_pair.public_key.toBytes());
    var leaf_storage: [2048]u8 = undefined;
    const leaf = try testLeaf(&leaf_storage, key_pair);
    const leaf_info = try x509_verify.linkInfo(leaf);
    const log = Log{ .log_id = &TestKeyIdA, .key_spki_der = spki, .scheme = .ed25519, .valid_from_ms = 100, .valid_until_ms = 1000 };
    const policy = Policy{ .logs = &.{log} };
    var list_storage: [256]u8 = undefined;

    const valid = try signedTestListEd(&list_storage, .x509_sct, &TestKeyIdA, 900, &.{}, key_pair, spki, leaf_info.tbs_der, false);
    try testing.expectError(error.InvalidTime, verify(testing.allocator, policy, leaf, spki, .{ .tls = valid }, 0));
    const second_key = try Ed25519.KeyPair.generateDeterministic(@splat(0x62));
    var second_spki_storage: [44]u8 = undefined;
    const second_spki = ed25519Spki(&second_spki_storage, second_key.public_key.toBytes());
    const quorum_logs = [_]Log{
        log,
        .{ .log_id = &TestKeyIdB, .key_spki_der = second_spki, .scheme = .ed25519, .valid_from_ms = 100, .valid_until_ms = 1000 },
    };
    try testing.expectError(error.InsufficientLogs, verify(testing.allocator, .{ .logs = &quorum_logs, .min_distinct_logs = 2 }, leaf, spki, .{ .tls = valid }, 900));

    const bad_signature = try signedTestListEd(&list_storage, .x509_sct, &TestKeyIdA, 900, &.{}, key_pair, spki, leaf_info.tbs_der, true);
    try testing.expectError(error.InvalidSct, verify(testing.allocator, policy, leaf, spki, .{ .tls = bad_signature }, 900));

    const expired_window = try signedTestListEd(&list_storage, .x509_sct, &TestKeyIdA, 1000, &.{}, key_pair, spki, leaf_info.tbs_der, false);
    try testing.expectError(error.InvalidSct, verify(testing.allocator, policy, leaf, spki, .{ .tls = expired_window }, 1000));

    const future = 900 + sct_v1.future_skew_ms + 1;
    const future_sct = try signedTestListEd(&list_storage, .x509_sct, &TestKeyIdA, future, &.{}, key_pair, spki, leaf_info.tbs_der, false);
    var future_log = log;
    future_log.valid_until_ms = std.math.maxInt(u64);
    try testing.expectError(error.InvalidSct, verify(testing.allocator, .{ .logs = &.{future_log} }, leaf, spki, .{ .tls = future_sct }, 900));

    const unknown = try signedTestListEd(&list_storage, .x509_sct, &TestKeyIdUnknown, 900, &.{}, key_pair, spki, leaf_info.tbs_der, false);
    try testing.expectError(error.InsufficientLogs, verify(testing.allocator, policy, leaf, spki, .{ .tls = unknown }, 900));
}

test "embedded source rejects x509 SCT entry and scratch allocation failure cleans up" {
    const testing = std.testing;
    const key_pair = try Ed25519.KeyPair.generateDeterministic(@splat(0x71));
    var spki_storage: [44]u8 = undefined;
    const spki = ed25519Spki(&spki_storage, key_pair.public_key.toBytes());
    var leaf_storage: [2048]u8 = undefined;
    const leaf = try testLeaf(&leaf_storage, key_pair);
    var pre_tbs_buffer: [2048]u8 = undefined;
    const pre_tbs = try x509.buildPrecertTbsV2(&pre_tbs_buffer, leaf);
    var list_storage: [256]u8 = undefined;
    const precert_list = try signedTestListEd(&list_storage, .precert_sct, &TestKeyIdA, 900, &.{}, key_pair, spki, pre_tbs, false);
    const log = Log{ .log_id = &TestKeyIdA, .key_spki_der = spki, .scheme = .ed25519, .valid_from_ms = 100, .valid_until_ms = 1000 };
    const policy = Policy{ .logs = &.{log} };

    try testing.expectEqual(@as(u8, 1), try verify(testing.allocator, policy, leaf, spki, .{ .tls = precert_list }, 900));
    try testing.expectEqual(@as(u8, 1), try verify(testing.allocator, policy, leaf, spki, .{ .tls = "", .ocsp = precert_list }, 900));
    try testing.expectError(error.InsufficientLogs, verify(testing.allocator, policy, leaf, spki, .{ .tls = "" }, 900));
    try testing.expectError(error.Malformed, verify(testing.allocator, policy, leaf, spki, .{ .tls = precert_list, .ocsp = "" }, 900));

    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    try testing.expectError(error.OutOfMemory, verify(failing.allocator(), policy, leaf, spki, .{ .tls = precert_list }, 900));

    const leaf_info = try x509_verify.linkInfo(leaf);
    const x509_list = try signedTestListEd(&list_storage, .x509_sct, &TestKeyIdA, 900, &.{}, key_pair, spki, leaf_info.tbs_der, false);
    var verifier = Verifier.init(testing.allocator, policy, leaf, spki, 900);
    defer verifier.deinit();
    try testing.expectError(error.InvalidSct, verifier.processSource(x509_list, true));
}
