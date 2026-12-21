// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fixed-size Helix custody for the ACME renewal scheduler only (HXAC).
//! Native Windows carries it with its parked Gate worker; Linux/OpenBSD carry
//! it to targets advertising `acme-scheduler-v1` and restore it before the
//! successor starts its worker. The frame domain keeps its original name so
//! existing Windows images still interoperate.
//! When the optional renewal advisory (`renewal_info`) is enabled, the
//! checkpoint instead uses a 123-byte payload (the original 58 bytes followed
//! by a 65-byte advice extension) under the distinct domain
//! "onyx-windows-acme-scheduler-checkpoint-ari-v1". The two variants are told
//! apart by exact length, and an owner never accepts the other variant.
//! TLS reload intent and certificate generations belong to the server graph.

const std = @import("std");
const acme = @import("../acme_renewal.zig");
const runtime_pause = @import("../runtime_pause.zig");
const frame = @import("native_windows_companion_wire.zig");

pub const checkpoint_magic = [_]u8{ 'H', 'X', 'A', 'C' };
pub const max_checkpoint_bytes: usize = ari_checkpoint_len;
pub const Error = frame.Error;
const domain = "onyx-windows-acme-scheduler-checkpoint-v1";
const ari_domain = "onyx-windows-acme-scheduler-checkpoint-ari-v1";
const payload_len: usize = 58;
const advice_len: usize = 65;
const ari_payload_len: usize = payload_len + advice_len;
const base_checkpoint_len: usize = frame.header_len + payload_len + frame.checksum_len;
const ari_checkpoint_len: usize = frame.header_len + ari_payload_len + frame.checksum_len;

pub fn isCheckpoint(bytes: []const u8) bool {
    return frame.isCheckpoint(bytes, checkpoint_magic);
}

/// Returns true for the advice-carrying variant, false for the original one,
/// and rejects every other length.
fn variantForLen(len: usize) error{InvalidSnapshot}!bool {
    if (len == base_checkpoint_len) return false;
    if (len == ari_checkpoint_len) return true;
    return error.InvalidSnapshot;
}

fn readAdvice(payload: []const u8) acme.Advice {
    return .{
        .leaf_hash = payload[58..90].*,
        .window_start = std.mem.readInt(i64, payload[90..98], .little),
        .window_end = std.mem.readInt(i64, payload[98..106], .little),
        .due_unix = std.mem.readInt(i64, payload[106..114], .little),
        .next_poll_ms = std.mem.readInt(i64, payload[114..122], .little),
        .failures = payload[122],
    };
}

fn writeAdvice(payload: []u8, advice: acme.Advice) void {
    @memcpy(payload[58..90], &advice.leaf_hash);
    std.mem.writeInt(i64, payload[90..98], advice.window_start, .little);
    std.mem.writeInt(i64, payload[98..106], advice.window_end, .little);
    std.mem.writeInt(i64, payload[106..114], advice.due_unix, .little);
    std.mem.writeInt(i64, payload[114..122], advice.next_poll_ms, .little);
    payload[122] = advice.failures;
}

pub fn validateCheckpoint(bytes: []const u8) error{InvalidSnapshot}!void {
    const ari = try variantForLen(bytes.len);
    const payload = try frame.validateFrame(
        bytes,
        checkpoint_magic,
        if (ari) ari_domain else domain,
        if (ari) ari_payload_len else payload_len,
    );
    const next_check_ms = std.mem.readInt(i64, payload[32..40], .little);
    const completed_checks = std.mem.readInt(u64, payload[40..48], .little);
    const outcome = std.enums.fromInt(acme.Outcome, payload[48]) orelse return error.InvalidSnapshot;
    const captured_monotonic_ms = std.mem.readInt(i64, payload[49..57], .little);
    _ = std.enums.fromInt(acme.Execution, payload[57]) orelse return error.InvalidSnapshot;
    if (next_check_ms < 0 or captured_monotonic_ms < 0 or
        (completed_checks == 0 and outcome != .none)) return error.InvalidSnapshot;
    if (ari) {
        const advice = readAdvice(payload);
        try advice.validateAt(captured_monotonic_ms, completed_checks);
    }
}

pub fn encodeSnapshot(allocator: std.mem.Allocator, snapshot: *const acme.Snapshot, owner: *const acme.Service) Error![]u8 {
    snapshot.validate(owner.acme, owner.tls) catch |err| return convertValidation(err);
    const ari = owner.acme.renewal_info;
    const advice: acme.Advice = if (ari) (snapshot.advice orelse return error.InvalidSnapshot) else blk: {
        if (snapshot.advice != null) return error.InvalidSnapshot;
        break :blk .{};
    };
    const bytes = try frame.create(allocator, checkpoint_magic, if (ari) ari_payload_len else payload_len);
    errdefer allocator.free(bytes);
    const payload = bytes[frame.header_len .. bytes.len - frame.checksum_len];
    @memcpy(payload[0..32], &snapshot.config_digest);
    std.mem.writeInt(i64, payload[32..40], snapshot.next_check_ms, .little);
    std.mem.writeInt(u64, payload[40..48], snapshot.completed_checks, .little);
    payload[48] = @backingInt(snapshot.last_outcome);
    std.mem.writeInt(i64, payload[49..57], snapshot.captured_monotonic_ms, .little);
    payload[57] = @backingInt(snapshot.execution);
    if (ari) writeAdvice(payload, advice);
    frame.finish(bytes, if (ari) ari_domain else domain);
    try validateCheckpoint(bytes);
    return bytes;
}

pub fn decodeSnapshot(bytes: []const u8, owner: *const acme.Service) Error!acme.Snapshot {
    try validateCheckpoint(bytes);
    const ari = try variantForLen(bytes.len);
    if (ari != owner.acme.renewal_info) return error.ConfigMismatch;
    const payload = bytes[frame.header_len .. bytes.len - frame.checksum_len];
    const result = acme.Snapshot{
        .config_digest = payload[0..32].*,
        .next_check_ms = std.mem.readInt(i64, payload[32..40], .little),
        .completed_checks = std.mem.readInt(u64, payload[40..48], .little),
        .last_outcome = std.enums.fromInt(acme.Outcome, payload[48]).?,
        .captured_monotonic_ms = std.mem.readInt(i64, payload[49..57], .little),
        .execution = std.enums.fromInt(acme.Execution, payload[57]).?,
        .advice = if (ari) readAdvice(payload) else null,
    };
    result.validate(owner.acme, owner.tls) catch |err| return convertValidation(err);
    return result;
}

pub fn capturePausedEncoded(allocator: std.mem.Allocator, owner: *acme.Service, token: runtime_pause.Token) ![]u8 {
    const snapshot = try owner.capturePaused(token);
    return encodeSnapshot(allocator, &snapshot, owner);
}

pub fn captureUnstartedEncoded(allocator: std.mem.Allocator, owner: *acme.Service) ![]u8 {
    const snapshot = try owner.captureUnstarted();
    return encodeSnapshot(allocator, &snapshot, owner);
}

pub fn restoreEncodedParked(owner: *acme.Service, bytes: []const u8) !void {
    const snapshot = try decodeSnapshot(bytes, owner);
    try owner.restoreSnapshotParked(&snapshot);
}

fn convertValidation(err: anyerror) Error {
    return if (err == error.ConfigMismatch) error.ConfigMismatch else error.InvalidSnapshot;
}

test "HXAC checkpoint preserves deadline outcome count and clock" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    const owner = acme.Service.init(alloc, std.testing.io, &server, .{ .enabled = true }, &tls);
    const snapshot = acme.Snapshot{
        .config_digest = try acme.configDigest(owner.acme, owner.tls),
        .next_check_ms = 123456,
        .completed_checks = 8,
        .last_outcome = .reload_requested,
        .captured_monotonic_ms = 123000,
        .execution = .paused,
    };
    const bytes = try encodeSnapshot(alloc, &snapshot, &owner);
    defer alloc.free(bytes);
    const decoded = try decodeSnapshot(bytes, &owner);
    try std.testing.expectEqualDeep(snapshot, decoded);
    var candidate = acme.Service.init(alloc, std.testing.io, &server, owner.acme, &tls);
    try candidate.restoreSnapshot(&decoded);
    try std.testing.expectEqual(snapshot.next_check_ms, candidate.next_check_ms);
    try std.testing.expectEqual(snapshot.last_outcome, candidate.last_outcome);
}

test "HXAC checkpoint rejects malformed enum, checksum, and config mismatch" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    var owner = acme.Service.init(alloc, std.testing.io, &server, .{ .enabled = true }, &tls);
    const bytes = try captureUnstartedEncoded(alloc, &owner);
    defer alloc.free(bytes);
    var bad = try alloc.dupe(u8, bytes);
    defer alloc.free(bad);
    bad[frame.header_len + 48] = 255;
    frame.finish(bad, domain);
    try std.testing.expectError(error.InvalidSnapshot, validateCheckpoint(bad));
    bad[frame.header_len + 48] = 0;
    bad[frame.header_len + 32] ^= 1;
    try std.testing.expectError(error.InvalidSnapshot, validateCheckpoint(bad));
    const changed = acme.Service.init(alloc, std.testing.io, &server, .{ .enabled = true, .renew_before_days = 1 }, &tls);
    try std.testing.expectError(error.ConfigMismatch, decodeSnapshot(bytes, &changed));
}

test "HXAC checkpoint encode sweeps allocation failures" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    var owner = acme.Service.init(alloc, std.testing.io, &server, .{ .enabled = true }, &tls);
    const snapshot = try owner.captureUnstarted();
    const Sweep = struct {
        fn run(a: std.mem.Allocator, s: *const acme.Snapshot, o: *const acme.Service) !void {
            const encoded = try encodeSnapshot(a, s, o);
            defer a.free(encoded);
        }
    };
    try std.testing.checkAllAllocationFailures(alloc, Sweep.run, .{ &snapshot, &owner });
}

test "HXAC checkpoint restores only into an actual parked Gate worker" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    var source = acme.Service.init(alloc, std.testing.io, &server, .{ .enabled = true }, &tls);
    source.next_check_ms = 777;
    source.completed_checks = 2;
    source.last_outcome = .not_due;
    const bytes = try captureUnstartedEncoded(alloc, &source);
    defer alloc.free(bytes);
    var candidate = acme.Service.init(alloc, std.testing.io, &server, source.acme, &tls);
    try std.testing.expectError(error.NotPrepared, restoreEncodedParked(&candidate, bytes));
    try candidate.prepareColdResources(std.testing.io);
    const specs = [_]runtime_pause.start_gate.ParticipantSpec{.{ .kind = .acme, .instance = 0, .owner_identity = &candidate }};
    const gate = try runtime_pause.start_gate.create(alloc, std.testing.io, &specs);
    defer {
        candidate.requestStopAndWake();
        if (gate.view.inspect().phase == .preparing) gate.control.cancelAllAndJoin() else gate.control.joinAll();
        candidate.detachAfterJoined() catch unreachable;
        candidate.stop();
        gate.control.destroyJoined();
    }
    try candidate.prepareDormantWorker(gate.control, gate.view, try gate.view.slot(.acme, 0, &candidate));
    try gate.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try restoreEncodedParked(&candidate, bytes);
    try candidate.requireParked();
    try std.testing.expectEqual(@as(i64, 777), candidate.next_check_ms);
    try std.testing.expectEqual(@as(u64, 2), candidate.completed_checks);
    try std.testing.expectEqual(acme.Outcome.not_due, candidate.last_outcome);
}

const test_advice: acme.Advice = .{
    .leaf_hash = @splat(0xAB),
    .window_start = 1000,
    .window_end = 2000,
    .due_unix = 1500,
    .next_poll_ms = 60_000,
    .failures = 0,
};

fn testOwner(
    alloc: std.mem.Allocator,
    server: *@import("../server.zig").Server,
    tls: *const @import("../config_format.zig").Config.Tls,
    ari: bool,
) acme.Service {
    var owner = acme.Service.init(alloc, std.testing.io, server, .{ .enabled = true, .renewal_info = ari }, tls);
    if (ari) {
        owner.advice = test_advice;
        owner.completed_checks = 8;
        owner.last_outcome = .not_due;
    }
    return owner;
}

fn testSnapshot(owner: *const acme.Service) !acme.Snapshot {
    return .{
        .config_digest = try acme.configDigest(owner.acme, owner.tls),
        .next_check_ms = 123456,
        .completed_checks = 8,
        .last_outcome = .reload_requested,
        .captured_monotonic_ms = 123000,
        .execution = .paused,
        .advice = if (owner.acme.renewal_info) owner.advice else null,
    };
}

fn setPayloadI64(bytes: []u8, off: usize, value: i64) void {
    std.mem.writeInt(i64, bytes[frame.header_len + off ..][0..8], value, .little);
}

test "HXAC checkpoint byte lengths for both variants" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    var base_owner = testOwner(alloc, &server, &tls, false);
    var ari_owner = testOwner(alloc, &server, &tls, true);
    const base_bytes = try captureUnstartedEncoded(alloc, &base_owner);
    defer alloc.free(base_bytes);
    const ari_bytes = try captureUnstartedEncoded(alloc, &ari_owner);
    defer alloc.free(ari_bytes);
    try std.testing.expectEqual(@as(usize, 58), payload_len);
    try std.testing.expectEqual(@as(usize, 123), ari_payload_len);
    try std.testing.expectEqual(frame.header_len + 58 + frame.checksum_len, base_bytes.len);
    try std.testing.expectEqual(frame.header_len + 123 + frame.checksum_len, ari_bytes.len);
    try std.testing.expectEqual(ari_bytes.len, max_checkpoint_bytes);
    try std.testing.expect(base_bytes.len < max_checkpoint_bytes);
    try std.testing.expect(isCheckpoint(base_bytes));
    try std.testing.expect(isCheckpoint(ari_bytes));
    try validateCheckpoint(base_bytes);
    try validateCheckpoint(ari_bytes);
    try std.testing.expect(!std.mem.eql(u8, domain, ari_domain));
}

test "HXAC checkpoint advice variant roundtrips" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    const owner = testOwner(alloc, &server, &tls, true);
    const snapshot = try testSnapshot(&owner);
    const bytes = try encodeSnapshot(alloc, &snapshot, &owner);
    defer alloc.free(bytes);
    try std.testing.expectEqual(ari_checkpoint_len, bytes.len);
    const decoded = try decodeSnapshot(bytes, &owner);
    try std.testing.expectEqualDeep(snapshot, decoded);
    try std.testing.expect(decoded.advice != null);
    try std.testing.expectEqualDeep(test_advice, decoded.advice.?);
    const payload = bytes[frame.header_len .. bytes.len - frame.checksum_len];
    try std.testing.expectEqualSlices(u8, &test_advice.leaf_hash, payload[58..90]);
    try std.testing.expectEqual(@as(u8, test_advice.failures), payload[122]);
}

test "HXAC checkpoint rejects variant mismatch in both directions" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    var base_owner = testOwner(alloc, &server, &tls, false);
    var ari_owner = testOwner(alloc, &server, &tls, true);
    const base_bytes = try captureUnstartedEncoded(alloc, &base_owner);
    defer alloc.free(base_bytes);
    const ari_bytes = try captureUnstartedEncoded(alloc, &ari_owner);
    defer alloc.free(ari_bytes);
    try std.testing.expectError(error.ConfigMismatch, decodeSnapshot(base_bytes, &ari_owner));
    try std.testing.expectError(error.ConfigMismatch, decodeSnapshot(ari_bytes, &base_owner));
    _ = try decodeSnapshot(base_bytes, &base_owner);
    _ = try decodeSnapshot(ari_bytes, &ari_owner);
    try std.testing.expectError(error.ConfigMismatch, restoreEncodedParked(&ari_owner, base_bytes));
    try std.testing.expectError(error.ConfigMismatch, restoreEncodedParked(&base_owner, ari_bytes));
}

test "HXAC checkpoint rejects malformed advice state with recomputed checksum" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    const owner = testOwner(alloc, &server, &tls, true);
    const snapshot = try testSnapshot(&owner);
    const good = try encodeSnapshot(alloc, &snapshot, &owner);
    defer alloc.free(good);
    const bad = try alloc.dupe(u8, good);
    defer alloc.free(bad);

    const Case = enum { negative_poll, impossible_poll, zero_leaf, failures_nine, due_at_end, start_after_due, poll_zero_nonempty, zero_checks_nonempty };
    inline for (comptime std.enums.values(Case)) |case| {
        @memcpy(bad, good);
        switch (case) {
            .negative_poll => setPayloadI64(bad, 114, -1),
            .impossible_poll => setPayloadI64(bad, 114, std.math.maxInt(i64)),
            .zero_leaf => @memset(bad[frame.header_len + 58 ..][0..32], 0),
            .failures_nine => bad[frame.header_len + 122] = 9,
            .due_at_end => setPayloadI64(bad, 106, 2000),
            .start_after_due => setPayloadI64(bad, 90, 1600),
            .poll_zero_nonempty => setPayloadI64(bad, 114, 0),
            .zero_checks_nonempty => {
                std.mem.writeInt(u64, bad[frame.header_len + 40 ..][0..8], 0, .little);
                bad[frame.header_len + 48] = 0;
            },
        }
        frame.finish(bad, ari_domain);
        try std.testing.expectError(error.InvalidSnapshot, validateCheckpoint(bad));
        try std.testing.expectError(error.InvalidSnapshot, decodeSnapshot(bad, &owner));
    }

    // Nonempty but individually valid advice is still refused before any check completed.
    @memcpy(bad, good);
    std.mem.writeInt(u64, bad[frame.header_len + 40 ..][0..8], 0, .little);
    bad[frame.header_len + 48] = 0;
    frame.finish(bad, ari_domain);
    try std.testing.expectError(error.InvalidSnapshot, validateCheckpoint(bad));

    // A frame finished under the other variant's domain never validates.
    @memcpy(bad, good);
    frame.finish(bad, domain);
    try std.testing.expectError(error.InvalidSnapshot, validateCheckpoint(bad));

    var base_owner = testOwner(alloc, &server, &tls, false);
    const base_good = try captureUnstartedEncoded(alloc, &base_owner);
    defer alloc.free(base_good);
    const base_bad = try alloc.dupe(u8, base_good);
    defer alloc.free(base_bad);
    frame.finish(base_bad, ari_domain);
    try std.testing.expectError(error.InvalidSnapshot, validateCheckpoint(base_bad));
}

test "HXAC checkpoint rejects truncated, extended, and corrupted frames in both variants" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    for ([_]bool{ false, true }) |ari| {
        const owner = testOwner(alloc, &server, &tls, ari);
        const snapshot = try testSnapshot(&owner);
        const bytes = try encodeSnapshot(alloc, &snapshot, &owner);
        defer alloc.free(bytes);
        try validateCheckpoint(bytes);

        var n: usize = 0;
        while (n < bytes.len) : (n += 1) {
            try std.testing.expectError(error.InvalidSnapshot, validateCheckpoint(bytes[0..n]));
        }

        const longer = try alloc.alloc(u8, bytes.len + 1);
        defer alloc.free(longer);
        @memcpy(longer[0..bytes.len], bytes);
        longer[bytes.len] = 0;
        try std.testing.expectError(error.InvalidSnapshot, validateCheckpoint(longer));

        const flipped = try alloc.dupe(u8, bytes);
        defer alloc.free(flipped);
        var i: usize = frame.header_len;
        while (i < bytes.len) : (i += 1) {
            @memcpy(flipped, bytes);
            flipped[i] ^= 1;
            try std.testing.expectError(error.InvalidSnapshot, validateCheckpoint(flipped));
        }
    }
}

test "HXAC checkpoint encode sweeps allocation failures for both variants" {
    const alloc = std.testing.allocator;
    var server: @import("../server.zig").Server = undefined;
    const tls: @import("../config_format.zig").Config.Tls = .{};
    const Sweep = struct {
        fn run(a: std.mem.Allocator, s: *const acme.Snapshot, o: *const acme.Service) !void {
            const encoded = try encodeSnapshot(a, s, o);
            defer a.free(encoded);
        }
    };
    for ([_]bool{ false, true }) |ari| {
        const owner = testOwner(alloc, &server, &tls, ari);
        const snapshot = try testSnapshot(&owner);
        try std.testing.checkAllAllocationFailures(alloc, Sweep.run, .{ &snapshot, &owner });
    }
}
