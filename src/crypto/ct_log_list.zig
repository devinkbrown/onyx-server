// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signed, versioned certificate-transparency log-list policy snapshots.
//!
//! The caller supplies the authority pin and audience. A verified snapshot
//! owns all decoded policy data and may be queried again at the point where a
//! certificate policy is needed.

const std = @import("std");
const ct_list_jws = @import("ct_list_jws.zig");
const sct_v2 = @import("sct_v2.zig");

pub const max_compact_len = ct_list_jws.max_compact_len;

pub const Error = ct_list_jws.Error || sct_v2.Error || error{
    InvalidPayload,
    InvalidTrust,
    InvalidCheckpoint,
    InvalidAudience,
    AudienceMismatch,
    InvalidTime,
    NotYetValid,
    Expired,
    VersionRollback,
    CheckpointConflict,
    PolicyWithdrawn,
};

pub const Trust = struct {
    authority_spki_der: []const u8,
    audience: []const u8,
    min_distinct_logs: u8 = 1,
    min_version: u64 = 1,
};

pub const Checkpoint = struct {
    version: u64,
    payload_sha256: [32]u8,
};

/// A validated snapshot. All slices in its policy refer to storage owned by
/// the internal arena and remain live until deinit.
pub const Verified = struct {
    arena: std.heap.ArenaAllocator,
    checkpoint: Checkpoint,
    audience: []const u8,
    not_before: i64,
    expires: i64,
    logs: []const sct_v2.Log,
    min_distinct_logs: u8,

    pub fn deinit(self: *Verified) void {
        self.arena.deinit();
        self.* = undefined;
    }

    /// Rechecks the snapshot's audience and half-open validity interval before
    /// returning its SCT policy. A signed empty list is a withdrawal marker.
    pub fn policy(self: *const Verified, expected_name: []const u8, now: i64) Error!sct_v2.Policy {
        if (!isCanonicalDnsName(expected_name)) return error.InvalidAudience;
        if (!std.mem.eql(u8, expected_name, self.audience)) return error.AudienceMismatch;
        if (now <= 0) return error.InvalidTime;
        if (now < self.not_before) return error.NotYetValid;
        if (now >= self.expires) return error.Expired;
        if (self.logs.len == 0) return error.PolicyWithdrawn;
        return .{ .logs = self.logs, .min_distinct_logs = self.min_distinct_logs };
    }
};

/// Verifies the compact JWS, strictly decodes its signed JSON payload, checks
/// the caller's rollback checkpoint and returns an owned policy snapshot.
pub fn verify(
    allocator: std.mem.Allocator,
    compact: []const u8,
    trust: Trust,
    now: i64,
    previous: ?Checkpoint,
) Error!Verified {
    if (now <= 0) return error.InvalidTime;
    if (trust.min_version == 0 or trust.min_distinct_logs == 0 or
        trust.min_distinct_logs > sct_v2.max_logs or
        !isCanonicalDnsName(trust.audience))
        return error.InvalidTrust;

    const payload = try ct_list_jws.verify(allocator, compact, trust.authority_spki_der);
    defer allocator.free(payload);

    var payload_sha256: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(payload, &payload_sha256, .{});

    if (!jsonDepthWithin(payload, 4)) return error.InvalidPayload;
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, payload, .{
        .duplicate_field_behavior = .@"error",
        .parse_numbers = false,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPayload,
    };
    defer parsed.deinit();

    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();

    if (parsed.value != .object) return error.InvalidPayload;
    const root = parsed.value.object;
    try expectExactKeys(root, &.{ "aud", "version", "not_before", "expires", "min_distinct_logs", "logs" });

    const aud = try stringField(root, "aud");
    if (!isCanonicalDnsName(aud)) return error.InvalidAudience;
    if (!std.mem.eql(u8, aud, trust.audience)) return error.AudienceMismatch;

    const version = try unsignedField(u64, root, "version");
    if (version == 0 or version < trust.min_version) return error.InvalidPayload;
    if (previous) |checkpoint| {
        if (checkpoint.version == 0) return error.InvalidCheckpoint;
        if (version < checkpoint.version) return error.VersionRollback;
        if (version == checkpoint.version and
            !std.mem.eql(u8, &payload_sha256, &checkpoint.payload_sha256))
            return error.CheckpointConflict;
    }

    const not_before = try signedField(root, "not_before");
    const expires = try signedField(root, "expires");
    if (not_before < 0 or expires <= not_before) return error.InvalidPayload;
    if (now < not_before) return error.NotYetValid;
    if (now >= expires) return error.Expired;

    const min_distinct_logs = try unsignedField(u8, root, "min_distinct_logs");
    const logs_value = try field(root, "logs");
    if (logs_value != .array or logs_value.array.items.len > sct_v2.max_logs)
        return error.InvalidPayload;

    const raw_logs = logs_value.array.items;
    if (raw_logs.len == 0) {
        if (min_distinct_logs != 0) return error.InvalidPayload;
    } else if (min_distinct_logs == 0 or min_distinct_logs > raw_logs.len or
        min_distinct_logs < trust.min_distinct_logs)
    {
        return error.InvalidPayload;
    }

    const owned_allocator = arena.allocator();
    const audience = try owned_allocator.dupe(u8, aud);
    const logs = try owned_allocator.alloc(sct_v2.Log, raw_logs.len);
    for (raw_logs, 0..) |raw_log, i| {
        if (raw_log != .object) return error.InvalidPayload;
        const obj = raw_log.object;
        try expectExactKeys(obj, &.{ "id", "spki", "scheme", "valid_from_ms", "valid_until_ms" });

        const id_text = try stringField(obj, "id");
        const spki_text = try stringField(obj, "spki");
        const scheme_text = try stringField(obj, "scheme");
        const scheme: sct_v2.Scheme = if (std.mem.eql(u8, scheme_text, "ed25519"))
            .ed25519
        else if (std.mem.eql(u8, scheme_text, "ecdsa_secp256r1_sha256"))
            .ecdsa_secp256r1_sha256
        else
            return error.InvalidPayload;

        const log_id = try decodeBounded(owned_allocator, id_text, 127);
        const key_spki_der = try decodeBounded(owned_allocator, spki_text, 91);
        const valid_from_ms = try unsignedField(u64, obj, "valid_from_ms");
        const valid_until_ms = try unsignedField(u64, obj, "valid_until_ms");
        if (valid_until_ms <= valid_from_ms) return error.InvalidPayload;

        logs[i] = .{
            .log_id = log_id,
            .key_spki_der = key_spki_der,
            .scheme = scheme,
            .valid_from_ms = valid_from_ms,
            .valid_until_ms = valid_until_ms,
        };
    }

    if (logs.len != 0) {
        sct_v2.validatePolicy(.{ .logs = logs, .min_distinct_logs = min_distinct_logs }) catch |err| switch (err) {
            error.InvalidPolicy => return error.InvalidPayload,
            else => return err,
        };
    }

    return .{
        .arena = arena,
        .checkpoint = .{ .version = version, .payload_sha256 = payload_sha256 },
        .audience = audience,
        .not_before = not_before,
        .expires = expires,
        .logs = logs,
        .min_distinct_logs = min_distinct_logs,
    };
}

fn field(obj: std.json.ObjectMap, name: []const u8) Error!std.json.Value {
    return obj.get(name) orelse error.InvalidPayload;
}

fn stringField(obj: std.json.ObjectMap, name: []const u8) Error![]const u8 {
    return switch (try field(obj, name)) {
        .string => |value| value,
        else => error.InvalidPayload,
    };
}

fn unsignedField(comptime T: type, obj: std.json.ObjectMap, name: []const u8) Error!T {
    return switch (try field(obj, name)) {
        .number_string => |value| std.fmt.parseInt(T, value, 10) catch error.InvalidPayload,
        else => error.InvalidPayload,
    };
}

fn signedField(obj: std.json.ObjectMap, name: []const u8) Error!i64 {
    return switch (try field(obj, name)) {
        .number_string => |value| std.fmt.parseInt(i64, value, 10) catch error.InvalidPayload,
        else => error.InvalidPayload,
    };
}

fn expectExactKeys(obj: std.json.ObjectMap, keys: []const []const u8) Error!void {
    if (obj.count() != keys.len) return error.InvalidPayload;
    for (keys) |key| if (!obj.contains(key)) return error.InvalidPayload;
}

fn decodeBounded(allocator: std.mem.Allocator, encoded: []const u8, max_decoded_len: usize) Error![]const u8 {
    // Base64url without padding encodes n bytes in ceil(4n/3) characters.
    const max_encoded_len = (max_decoded_len * 4 + 2) / 3;
    if (encoded.len == 0 or encoded.len > max_encoded_len) return error.InvalidPayload;

    const capacity = (encoded.len * 3) / 4;
    const buffer = try allocator.alloc(u8, capacity);
    const decoded = ct_list_jws.decode(buffer, encoded) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPayload,
    };
    if (decoded.len == 0 or decoded.len > max_decoded_len) return error.InvalidPayload;
    return decoded;
}

/// DNS audience names are canonical lowercase ASCII, with ordinary DNS label
/// syntax, no trailing dot, and no wildcard label.
fn isCanonicalDnsName(name: []const u8) bool {
    if (name.len == 0 or name.len > 253) return false;
    var label_start: usize = 0;
    for (name, 0..) |c, i| {
        if (c == '.') {
            if (!validDnsLabel(name[label_start..i])) return false;
            label_start = i + 1;
            continue;
        }
        if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-')) return false;
    }
    return validDnsLabel(name[label_start..]);
}

/// Keeps parser recursion bounded even for malformed payloads with deeply
/// nested unknown values. The accepted schema needs at most three levels.
fn jsonDepthWithin(json: []const u8, comptime max_depth: usize) bool {
    var depth: usize = 0;
    var delimiters: [max_depth]u8 = undefined;
    var in_string = false;
    var escaped = false;
    for (json) |c| {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }

        switch (c) {
            '"' => in_string = true,
            '{', '[' => {
                if (depth == max_depth) return false;
                delimiters[depth] = c;
                depth += 1;
            },
            '}', ']' => {
                if (depth == 0) return false;
                const open = delimiters[depth - 1];
                if ((c == '}' and open != '{') or (c == ']' and open != '[')) return false;
                depth -= 1;
            },
            else => {},
        }
    }
    return depth == 0 and !in_string and !escaped;
}

fn validDnsLabel(label: []const u8) bool {
    if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-') return false;
    return true;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const pq = @import("pq_sign.zig");
const testAuthoritySpki = ct_list_jws.Fixture.authoritySpki;
const encodeAlloc = ct_list_jws.Fixture.encode;
const makeCompact = ct_list_jws.Fixture.sign;
const test_log_id = [_]u8{ 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x7b, 0x01 };

fn testLogSpki(public_key: [32]u8) [44]u8 {
    const header = [_]u8{ 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };
    return header ++ public_key;
}

fn makeTestPayload(
    allocator: std.mem.Allocator,
    version: u64,
    min_distinct_logs: u8,
    logs_content: []const u8,
) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "{{\"aud\":\"localhost\",\"version\":{d},\"not_before\":10,\"expires\":100,\"min_distinct_logs\":{d},\"logs\":[{s}]}}",
        .{ version, min_distinct_logs, logs_content },
    );
}

fn makeTestLogJson(allocator: std.mem.Allocator) ![]u8 {
    const log_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x52));
    const spki = testLogSpki(log_key.public_key.toBytes());
    const id = try encodeAlloc(allocator, &test_log_id);
    defer allocator.free(id);
    const encoded_spki = try encodeAlloc(allocator, &spki);
    defer allocator.free(encoded_spki);
    return std.fmt.allocPrint(
        allocator,
        "{{\"id\":\"{s}\",\"spki\":\"{s}\",\"scheme\":\"ed25519\",\"valid_from_ms\":0,\"valid_until_ms\":9000000000000}}",
        .{ id, encoded_spki },
    );
}

fn testTrust(authority_spki_der: []const u8) Trust {
    return .{ .authority_spki_der = authority_spki_der, .audience = "localhost" };
}

test "verify owns a strict policy snapshot and rechecks audience and half-open time" {
    const allocator = testing.allocator;
    var authority = try pq.KeyPair.fromSeed(@splat(0x31));
    defer authority.deinit();
    const authority_spki = testAuthoritySpki(authority.public_key);
    const log_json = try makeTestLogJson(allocator);
    defer allocator.free(log_json);
    const payload = try makeTestPayload(allocator, 7, 1, log_json);
    defer allocator.free(payload);
    const compact = try makeCompact(allocator, &authority, payload);
    defer allocator.free(compact);

    var verified = try verify(allocator, compact, testTrust(&authority_spki), 50, null);
    defer verified.deinit();
    try testing.expectEqual(@as(u64, 7), verified.checkpoint.version);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(payload, &digest, .{});
    try testing.expectEqualSlices(u8, &digest, &verified.checkpoint.payload_sha256);

    const policy = try verified.policy("localhost", 50);
    try testing.expectEqual(@as(usize, 1), policy.logs.len);
    try testing.expectEqual(@as(u8, 1), policy.min_distinct_logs);
    try testing.expectError(error.AudienceMismatch, verified.policy("other.example", 50));
    try testing.expectError(error.InvalidAudience, verified.policy("LOCALHOST", 50));
    try testing.expectError(error.NotYetValid, verified.policy("localhost", 9));
    try testing.expectError(error.Expired, verified.policy("localhost", 100));
    try testing.expectError(error.InvalidTime, verified.policy("localhost", 0));
}

test "checkpoint replay is idempotent and rollback, equivocation, and zero checkpoints fail" {
    const allocator = testing.allocator;
    var authority = try pq.KeyPair.fromSeed(@splat(0x32));
    defer authority.deinit();
    const authority_spki = testAuthoritySpki(authority.public_key);
    const log_json = try makeTestLogJson(allocator);
    defer allocator.free(log_json);
    const payload = try makeTestPayload(allocator, 7, 1, log_json);
    defer allocator.free(payload);
    const compact = try makeCompact(allocator, &authority, payload);
    defer allocator.free(compact);
    const trust = testTrust(&authority_spki);

    var first = try verify(allocator, compact, trust, 50, null);
    defer first.deinit();
    var replay = try verify(allocator, compact, trust, 50, first.checkpoint);
    defer replay.deinit();
    try testing.expectEqual(first.checkpoint, replay.checkpoint);

    try testing.expectError(error.VersionRollback, verify(allocator, compact, trust, 50, .{
        .version = 8,
        .payload_sha256 = @splat(0),
    }));
    try testing.expectError(error.CheckpointConflict, verify(allocator, compact, trust, 50, .{
        .version = 7,
        .payload_sha256 = @splat(0),
    }));
    try testing.expectError(error.InvalidCheckpoint, verify(allocator, compact, trust, 50, .{
        .version = 0,
        .payload_sha256 = @splat(0),
    }));
}

test "signed empty log list records a withdrawal and cannot produce policy" {
    const allocator = testing.allocator;
    var authority = try pq.KeyPair.fromSeed(@splat(0x33));
    defer authority.deinit();
    const authority_spki = testAuthoritySpki(authority.public_key);
    const payload = try makeTestPayload(allocator, 8, 0, "");
    defer allocator.free(payload);
    const compact = try makeCompact(allocator, &authority, payload);
    defer allocator.free(compact);

    var withdrawn = try verify(allocator, compact, testTrust(&authority_spki), 50, null);
    defer withdrawn.deinit();
    try testing.expectEqual(@as(u64, 8), withdrawn.checkpoint.version);
    try testing.expectEqual(@as(usize, 0), withdrawn.logs.len);
    try testing.expectError(error.PolicyWithdrawn, withdrawn.policy("localhost", 50));
}

test "strict dynamic JSON parsing rejects duplicate keys and nested unknown values" {
    const parsed = std.json.parseFromSlice(std.json.Value, testing.allocator, "{\"version\":1,\"version\":2}", .{
        .duplicate_field_behavior = .@"error",
        .parse_numbers = false,
    });
    if (parsed) |value| {
        value.deinit();
        return error.ExpectedDuplicateFieldFailure;
    } else |err| {
        try testing.expectEqual(error.DuplicateField, err);
    }

    try testing.expect(!jsonDepthWithin("{\"x\":[[[[[0]]]]]}", 4));
    try testing.expect(!jsonDepthWithin("[[[[}[[[[0]]]]]]", 4));
    try testing.expect(jsonDepthWithin("{\"x\":\"[ignored]\"}", 4));

    var quoted = try std.json.parseFromSlice(std.json.Value, testing.allocator, "{\"n\":\"1\"}", .{
        .duplicate_field_behavior = .@"error",
        .parse_numbers = false,
    });
    defer quoted.deinit();
    try testing.expectError(error.InvalidPayload, unsignedField(u64, quoted.value.object, "n"));
    try testing.expectError(error.InvalidPayload, expectExactKeys(quoted.value.object, &.{"other"}));
}

test "verify rejects duplicate keys, unknown fields, quoted integers and trusted quorum shortfall" {
    const allocator = testing.allocator;
    var authority = try pq.KeyPair.fromSeed(@splat(0x35));
    defer authority.deinit();
    const authority_spki = testAuthoritySpki(authority.public_key);
    const log_json = try makeTestLogJson(allocator);
    defer allocator.free(log_json);
    const valid = try makeTestPayload(allocator, 10, 1, log_json);
    defer allocator.free(valid);
    const duplicate = "{\"aud\":\"localhost\",\"version\":1,\"version\":1,\"not_before\":10,\"expires\":100,\"min_distinct_logs\":1,\"logs\":[]}";
    const unknown = "{\"aud\":\"localhost\",\"version\":1,\"not_before\":10,\"expires\":100,\"min_distinct_logs\":0,\"logs\":[],\"extra\":true}";
    const quoted = "{\"aud\":\"localhost\",\"version\":\"1\",\"not_before\":10,\"expires\":100,\"min_distinct_logs\":0,\"logs\":[]}";
    const inputs = [_][]const u8{ duplicate, unknown, quoted };
    const trust = testTrust(&authority_spki);
    for (inputs) |bad_payload| {
        const compact = try makeCompact(allocator, &authority, bad_payload);
        defer allocator.free(compact);
        try testing.expectError(error.InvalidPayload, verify(allocator, compact, trust, 50, null));
    }

    const compact = try makeCompact(allocator, &authority, valid);
    defer allocator.free(compact);
    var high_floor = trust;
    high_floor.min_distinct_logs = 2;
    try testing.expectError(error.InvalidPayload, verify(allocator, compact, high_floor, 50, null));
    high_floor.min_distinct_logs = 0;
    try testing.expectError(error.InvalidTrust, verify(allocator, compact, high_floor, 50, null));
}

test "verification allocation failures clean up and eventually succeed" {
    const allocator = testing.allocator;
    var authority = try pq.KeyPair.fromSeed(@splat(0x34));
    defer authority.deinit();
    const authority_spki = testAuthoritySpki(authority.public_key);
    const log_json = try makeTestLogJson(allocator);
    defer allocator.free(log_json);
    const payload = try makeTestPayload(allocator, 9, 1, log_json);
    defer allocator.free(payload);
    const compact = try makeCompact(allocator, &authority, payload);
    defer allocator.free(compact);
    const trust = testTrust(&authority_spki);

    var reached_success = false;
    for (0..64) |fail_index| {
        var failing = testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index });
        const result = verify(failing.allocator(), compact, trust, 50, null);
        if (result) |value| {
            var verified = value;
            verified.deinit();
            reached_success = true;
            try testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        }
    }
    try testing.expect(reached_success);
}
