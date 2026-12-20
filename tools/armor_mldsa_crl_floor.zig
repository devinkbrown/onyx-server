// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Opt-in local issuer CRL floor and refresh state.
//!
//! This module only remembers already-verified CRL metadata. Callers must
//! verify issuer signatures and CRL time validity before passing a snapshot
//! to `accept`.

const std = @import("std");

pub const max_number: u160 = (@as(u160, 1) << 159) - 1;

const magic = "AMCF";
const version: u8 = 1;
const flag_has_snapshot: u8 = 0x01;
const flag_refresh_pending: u8 = 0x02;
const known_flags = flag_has_snapshot | flag_refresh_pending;

const magic_offset = 0;
const version_offset = magic_offset + magic.len;
const flags_offset = version_offset + 1;
const minimum_offset = flags_offset + 1;
const number_len = 20;
const issuer_offset = minimum_offset + number_len;
const hash_len = 32;
const snapshot_offset = issuer_offset + hash_len;
const this_update_offset = snapshot_offset + number_len;
const timestamp_len = 8;
const next_update_offset = this_update_offset + timestamp_len;
const tbs_hash_offset = next_update_offset + timestamp_len;
const checksum_offset = tbs_hash_offset + hash_len;

pub const encoded_len = checksum_offset + hash_len;

pub const Error = error{
    CrlIssuerMismatch,
    CrlNumberConflict,
    CrlNumberTooHigh,
    CrlNumberTooLow,
    CrlRefreshWithoutPrior,
    CrlUpdateRollback,
    InvalidEncoding,
    InvalidState,
};

pub const Snapshot = struct {
    number: u160,
    this_update: i64,
    next_update: i64,
    tbs_sha256: [32]u8,
};

pub const State = struct {
    issuer_sha256: [32]u8,
    minimum: u160,
    last_verified: ?Snapshot,
    refresh_pending: bool,

    pub fn init(issuer_sha256: [32]u8) State {
        return .{
            .issuer_sha256 = issuer_sha256,
            .minimum = 0,
            .last_verified = null,
            .refresh_pending = false,
        };
    }

    /// Remember a caller-trusted number floor before acquiring a CRL.
    /// Persist the returned state before acquisition so the raised floor and
    /// pending refresh survive an interrupted or failed read.
    pub fn begin(self: State, min_number: u160, refresh: bool) Error!State {
        try self.validate();
        if (min_number > max_number) return error.CrlNumberTooHigh;
        if (refresh and self.last_verified == null) return error.CrlRefreshWithoutPrior;

        var result = self;
        result.minimum = @max(result.minimum, min_number);
        if (refresh) result.refresh_pending = true;
        return result;
    }

    /// Commit a snapshot after the caller has verified its signature and time.
    pub fn accept(self: State, candidate: Snapshot) Error!State {
        try self.validate();
        if (candidate.number > max_number) return error.CrlNumberTooHigh;
        if (candidate.this_update >= candidate.next_update) return error.CrlUpdateRollback;
        if (candidate.number < self.minimum) return error.CrlNumberTooLow;

        if (self.last_verified) |previous| {
            if (candidate.number < previous.number) return error.CrlNumberTooLow;
            if (candidate.number == previous.number) {
                if (!sameSnapshotContent(previous, candidate)) return error.CrlNumberConflict;
                if (self.refresh_pending) return error.CrlNumberTooLow;
                return self;
            }
            if (candidate.this_update < previous.this_update or
                candidate.next_update < previous.next_update)
                return error.CrlUpdateRollback;
        } else if (self.refresh_pending) {
            // `validate` rejects this state; retain this branch as a defensive
            // guard if the state representation changes later.
            return error.InvalidState;
        }

        var result = self;
        result.minimum = @max(result.minimum, candidate.number);
        result.last_verified = candidate;
        result.refresh_pending = false;
        return result;
    }

    /// Reconcile a locally restored state with an independently retained,
    /// trusted checkpoint. The checkpoint contains only metadata that was
    /// already verified by its caller; this method performs no CRL or
    /// signature verification.
    pub fn reconcile(self: State, checkpoint: State) Error!State {
        try self.validate();
        try checkpoint.validate();
        if (!std.mem.eql(u8, &self.issuer_sha256, &checkpoint.issuer_sha256))
            return error.CrlIssuerMismatch;

        const newest = if (self.last_verified) |local_snapshot| blk: {
            if (checkpoint.last_verified) |checkpoint_snapshot| {
                if (local_snapshot.number == checkpoint_snapshot.number) {
                    if (!sameSnapshotContent(local_snapshot, checkpoint_snapshot))
                        return error.CrlNumberConflict;
                    break :blk local_snapshot;
                }

                const older, const newer = if (local_snapshot.number < checkpoint_snapshot.number)
                    .{ local_snapshot, checkpoint_snapshot }
                else
                    .{ checkpoint_snapshot, local_snapshot };
                if (newer.this_update < older.this_update or
                    newer.next_update < older.next_update)
                    return error.CrlUpdateRollback;
                break :blk newer;
            }
            break :blk local_snapshot;
        } else checkpoint.last_verified;

        const refresh_pending = pendingRefreshUnresolved(self, newest) or
            pendingRefreshUnresolved(checkpoint, newest);

        return .{
            .issuer_sha256 = self.issuer_sha256,
            .minimum = @max(self.minimum, checkpoint.minimum),
            .last_verified = newest,
            .refresh_pending = refresh_pending,
        };
    }

    /// Encode a canonical, fixed-size record. An invalid manually-mutated
    /// State value is still encoded, but `decode` will reject it.
    pub fn encode(self: State) [encoded_len]u8 {
        var bytes: [encoded_len]u8 = @splat(0);
        @memcpy(bytes[magic_offset .. magic_offset + magic.len], magic);
        bytes[version_offset] = version;
        if (self.last_verified != null) bytes[flags_offset] |= flag_has_snapshot;
        if (self.refresh_pending) bytes[flags_offset] |= flag_refresh_pending;
        writeNumber(bytes[minimum_offset .. minimum_offset + number_len], self.minimum);
        @memcpy(bytes[issuer_offset .. issuer_offset + hash_len], &self.issuer_sha256);
        if (self.last_verified) |snapshot| {
            writeNumber(bytes[snapshot_offset .. snapshot_offset + number_len], snapshot.number);
            writeTimestamp(bytes[this_update_offset .. this_update_offset + timestamp_len], snapshot.this_update);
            writeTimestamp(bytes[next_update_offset .. next_update_offset + timestamp_len], snapshot.next_update);
            @memcpy(bytes[tbs_hash_offset .. tbs_hash_offset + hash_len], &snapshot.tbs_sha256);
        }
        std.crypto.hash.sha2.Sha256.hash(bytes[0..checksum_offset], bytes[checksum_offset..][0..hash_len], .{});
        return bytes;
    }

    pub fn decode(bytes: []const u8, expected_issuer: [32]u8) Error!State {
        if (bytes.len != encoded_len) return error.InvalidEncoding;
        if (!std.mem.eql(u8, bytes[magic_offset .. magic_offset + magic.len], magic) or
            bytes[version_offset] != version)
            return error.InvalidEncoding;

        var checksum: [hash_len]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes[0..checksum_offset], &checksum, .{});
        if (!std.mem.eql(u8, &checksum, bytes[checksum_offset..])) return error.InvalidEncoding;

        const flags = bytes[flags_offset];
        if ((flags & ~known_flags) != 0) return error.InvalidEncoding;

        const minimum = readNumber(bytes[minimum_offset .. minimum_offset + number_len]) catch
            return error.InvalidEncoding;
        if (!std.mem.eql(u8, bytes[issuer_offset .. issuer_offset + hash_len], &expected_issuer))
            return error.CrlIssuerMismatch;

        const has_snapshot = (flags & flag_has_snapshot) != 0;
        const refresh_pending = (flags & flag_refresh_pending) != 0;
        var state = State.init(expected_issuer);
        state.minimum = minimum;
        state.refresh_pending = refresh_pending;

        if (has_snapshot) {
            const number = readNumber(bytes[snapshot_offset .. snapshot_offset + number_len]) catch
                return error.InvalidEncoding;
            const this_update = readTimestamp(bytes[this_update_offset .. this_update_offset + timestamp_len]);
            const next_update = readTimestamp(bytes[next_update_offset .. next_update_offset + timestamp_len]);
            var tbs_sha256: [hash_len]u8 = undefined;
            @memcpy(&tbs_sha256, bytes[tbs_hash_offset .. tbs_hash_offset + hash_len]);
            state.last_verified = .{
                .number = number,
                .this_update = this_update,
                .next_update = next_update,
                .tbs_sha256 = tbs_sha256,
            };
        } else if (!allZero(bytes[snapshot_offset..checksum_offset])) {
            return error.InvalidEncoding;
        }

        state.validate() catch return error.InvalidEncoding;
        return state;
    }

    fn validate(self: State) Error!void {
        if (self.minimum > max_number) return error.InvalidState;
        if (self.last_verified) |snapshot| {
            if (snapshot.number > max_number or snapshot.number > self.minimum or
                snapshot.this_update >= snapshot.next_update)
                return error.InvalidState;
        } else if (self.refresh_pending) {
            return error.InvalidState;
        }
    }
};

fn sameSnapshotContent(left: Snapshot, right: Snapshot) bool {
    return left.number == right.number and
        left.this_update == right.this_update and
        left.next_update == right.next_update and
        std.mem.eql(u8, &left.tbs_sha256, &right.tbs_sha256);
}

fn pendingRefreshUnresolved(state: State, newest: ?Snapshot) bool {
    if (!state.refresh_pending) return false;
    const baseline = state.last_verified orelse return true;
    const newest_snapshot = newest orelse return true;
    return newest_snapshot.number <= baseline.number;
}

fn writeNumber(out: []u8, value: u160) void {
    var remaining = value;
    var index = out.len;
    while (index > 0) {
        index -= 1;
        out[index] = @truncate(remaining);
        remaining >>= 8;
    }
}

fn readNumber(bytes: []const u8) Error!u160 {
    if (bytes.len != number_len or (bytes[0] & 0x80) != 0) return error.InvalidEncoding;
    var result: u160 = 0;
    for (bytes) |byte| result = (result << 8) | byte;
    return result;
}

fn writeTimestamp(out: []u8, value: i64) void {
    const bits: u64 = @bitCast(value);
    std.mem.writeInt(u64, out[0..timestamp_len], bits, .big);
}

fn readTimestamp(bytes: []const u8) i64 {
    const bits = std.mem.readInt(u64, bytes[0..timestamp_len], .big);
    return @bitCast(bits);
}

fn allZero(bytes: []const u8) bool {
    for (bytes) |byte| if (byte != 0) return false;
    return true;
}

fn makeSnapshot(number: u160, this_update: i64, next_update: i64, tag: u8) Snapshot {
    var tbs_sha256: [hash_len]u8 = @splat(0);
    tbs_sha256[0] = tag;
    return .{
        .number = number,
        .this_update = this_update,
        .next_update = next_update,
        .tbs_sha256 = tbs_sha256,
    };
}

fn expectSameState(left: State, right: State) !void {
    const left_bytes = left.encode();
    const right_bytes = right.encode();
    try std.testing.expectEqualSlices(u8, &left_bytes, &right_bytes);
}

test "floor is raised before acquisition and refresh pending survives restart" {
    const issuer: [hash_len]u8 = @splat(0x42);
    var state = State.init(issuer);
    state = try state.accept(makeSnapshot(10, 100, 200, 1));

    state = try state.begin(15, true);
    try std.testing.expectEqual(@as(u160, 15), state.minimum);
    try std.testing.expect(state.refresh_pending);

    // This round trip stands for a failed acquisition followed by restart.
    state = try State.decode(&state.encode(), issuer);
    state = try state.begin(2, false);
    try std.testing.expectEqual(@as(u160, 15), state.minimum);
    try std.testing.expect(state.refresh_pending);
    try std.testing.expectError(error.CrlNumberTooLow, state.accept(makeSnapshot(10, 100, 200, 1)));
    try std.testing.expectError(error.CrlNumberTooLow, state.accept(makeSnapshot(14, 101, 201, 2)));

    state = try state.accept(makeSnapshot(16, 101, 201, 2));
    try std.testing.expectEqual(@as(u160, 16), state.minimum);
    try std.testing.expect(!state.refresh_pending);
}

test "refresh requires a verified prior snapshot" {
    const state = State.init(@as([hash_len]u8, @splat(0x11)));
    try std.testing.expectError(error.CrlRefreshWithoutPrior, state.begin(7, true));
    try std.testing.expectEqual(@as(u160, 0), state.minimum);
}

test "ordinary equal-number restart requires identical TBS and times" {
    const issuer: [hash_len]u8 = @splat(0x23);
    var state = try State.init(issuer).accept(makeSnapshot(4, 20, 30, 0xa1));

    // A signature is deliberately absent from Snapshot: distinct valid
    // signatures over the same TBS have the same remembered identity.
    state = try state.accept(makeSnapshot(4, 20, 30, 0xa1));
    try std.testing.expectEqual(@as(u160, 4), state.minimum);
    try std.testing.expectError(error.CrlNumberConflict, state.accept(makeSnapshot(4, 20, 31, 0xa1)));
    try std.testing.expectError(error.CrlNumberConflict, state.accept(makeSnapshot(4, 20, 30, 0xa2)));
}

test "higher CRL numbers require nondecreasing update times" {
    const issuer: [hash_len]u8 = @splat(0x35);
    const state = try State.init(issuer).accept(makeSnapshot(4, 20, 30, 1));
    try std.testing.expectError(error.CrlUpdateRollback, state.accept(makeSnapshot(5, 19, 31, 2)));
    try std.testing.expectError(error.CrlUpdateRollback, state.accept(makeSnapshot(5, 21, 29, 2)));

    const advanced = try state.accept(makeSnapshot(5, 20, 30, 2));
    try std.testing.expectEqual(@as(u160, 5), advanced.minimum);
    try std.testing.expectEqual(@as(u160, 5), advanced.last_verified.?.number);
}

test "pending refresh requires a strictly newer CRL even for identical TBS" {
    const issuer: [hash_len]u8 = @splat(0x46);
    var state = try State.init(issuer).accept(makeSnapshot(8, 100, 110, 3));
    state = try state.begin(8, true);
    try std.testing.expectError(error.CrlNumberTooLow, state.accept(makeSnapshot(8, 100, 110, 3)));
}

test "expired snapshot remains decodable and can start refresh" {
    const issuer: [hash_len]u8 = @splat(0x57);
    const expired = try State.init(issuer).accept(makeSnapshot(12, 100, 110, 4));
    const now: i64 = 1_000;
    try std.testing.expect(expired.last_verified.?.next_update < now);
    var restored = try State.decode(&expired.encode(), issuer);
    restored = try restored.begin(12, true);
    try std.testing.expect(restored.refresh_pending);
    try std.testing.expectEqual(@as(u160, 12), restored.minimum);
}

test "number and timestamp boundaries round trip canonically" {
    const issuer: [hash_len]u8 = @splat(0x68);
    const state = try State.init(issuer).accept(makeSnapshot(max_number, std.math.minInt(i64), std.math.minInt(i64) + 1, 5));
    const decoded = try State.decode(&state.encode(), issuer);
    try std.testing.expectEqual(max_number, decoded.minimum);
    try std.testing.expectEqual(std.math.minInt(i64), decoded.last_verified.?.this_update);
    try std.testing.expectError(error.CrlNumberTooHigh, state.accept(makeSnapshot(max_number + 1, 0, 1, 6)));
    try std.testing.expectError(error.CrlNumberTooHigh, state.begin(max_number + 1, false));

    const maximum_time = try State.init(issuer).accept(makeSnapshot(0, std.math.maxInt(i64) - 1, std.math.maxInt(i64), 7));
    const maximum_time_decoded = try State.decode(&maximum_time.encode(), issuer);
    try std.testing.expectEqual(std.math.maxInt(i64), maximum_time_decoded.last_verified.?.next_update);
}

test "codec rejects damaged bytes, lengths, flags, impossible metadata, and issuers" {
    const issuer: [hash_len]u8 = @splat(0x79);
    const state = try State.init(issuer).accept(makeSnapshot(2, 10, 11, 8));
    const encoded = state.encode();

    for (encoded, 0..) |_, index| {
        var damaged = encoded;
        damaged[index] ^= 1;
        try std.testing.expectError(error.InvalidEncoding, State.decode(&damaged, issuer));
    }
    try std.testing.expectError(error.InvalidEncoding, State.decode(encoded[0 .. encoded_len - 1], issuer));
    try std.testing.expectError(error.CrlIssuerMismatch, State.decode(&encoded, @as([hash_len]u8, @splat(0x7a))));

    var bad_flags_state = state;
    bad_flags_state.refresh_pending = false;
    var bad_flags = bad_flags_state.encode();
    bad_flags[flags_offset] |= 0x80;
    std.crypto.hash.sha2.Sha256.hash(bad_flags[0..checksum_offset], bad_flags[checksum_offset..], .{});
    try std.testing.expectError(error.InvalidEncoding, State.decode(&bad_flags, issuer));

    var impossible_state = State.init(issuer);
    impossible_state.refresh_pending = true;
    const impossible = impossible_state.encode();
    try std.testing.expectError(error.InvalidEncoding, State.decode(&impossible, issuer));

    var hidden_snapshot = State.init(issuer).encode();
    hidden_snapshot[snapshot_offset] = 1;
    std.crypto.hash.sha2.Sha256.hash(hidden_snapshot[0..checksum_offset], hidden_snapshot[checksum_offset..], .{});
    try std.testing.expectError(error.InvalidEncoding, State.decode(&hidden_snapshot, issuer));

    var empty_window_state = State.init(issuer);
    empty_window_state.minimum = 2;
    empty_window_state.last_verified = makeSnapshot(2, 10, 10, 9);
    const empty_window = empty_window_state.encode();
    try std.testing.expectError(error.InvalidEncoding, State.decode(&empty_window, issuer));
    try std.testing.expectError(error.CrlUpdateRollback, State.init(issuer).accept(makeSnapshot(0, 10, 10, 9)));

    var too_large_state = State.init(issuer);
    too_large_state.minimum = max_number + 1;
    const too_large = too_large_state.encode();
    try std.testing.expectError(error.InvalidEncoding, State.decode(&too_large, issuer));
}

test "reconciliation is commutative and idempotent for empty and minimum-only history" {
    const issuer: [hash_len]u8 = @splat(0x8a);
    const empty = State.init(issuer);
    const low_floor = try empty.begin(4, false);
    const high_floor = try empty.begin(9, false);

    const empty_merged = try empty.reconcile(empty);
    try expectSameState(empty, empty_merged);
    try expectSameState(try empty.reconcile(low_floor), try low_floor.reconcile(empty));

    const forward = try low_floor.reconcile(high_floor);
    const reverse = try high_floor.reconcile(low_floor);
    try expectSameState(forward, reverse);
    try expectSameState(forward, try forward.reconcile(forward));
    try std.testing.expectEqual(@as(u160, 9), forward.minimum);
    try std.testing.expect(forward.last_verified == null);
    try std.testing.expect(!forward.refresh_pending);
}

test "reconciliation retains maximum floor and newest nonregressing snapshot" {
    const issuer: [hash_len]u8 = @splat(0x9b);
    const old_state = try State.init(issuer).accept(makeSnapshot(4, 20, 30, 1));
    const newer_snapshot_state = try State.init(issuer).accept(makeSnapshot(7, 21, 31, 2));
    const checkpoint = try newer_snapshot_state.begin(12, false);

    const forward = try old_state.reconcile(checkpoint);
    const reverse = try checkpoint.reconcile(old_state);
    try expectSameState(forward, reverse);
    try expectSameState(forward, try forward.reconcile(forward));
    try std.testing.expectEqual(@as(u160, 12), forward.minimum);
    try std.testing.expectEqual(@as(u160, 7), forward.last_verified.?.number);
    try std.testing.expectEqual(@as(i64, 21), forward.last_verified.?.this_update);

    const max_state = try State.init(issuer).accept(makeSnapshot(max_number, 40, 50, 3));
    const max_floor = try State.init(issuer).begin(max_number, false);
    const max_forward = try max_state.reconcile(max_floor);
    const max_reverse = try max_floor.reconcile(max_state);
    try expectSameState(max_forward, max_reverse);
    try std.testing.expectEqual(max_number, max_forward.minimum);
    try std.testing.expectEqual(max_number, max_forward.last_verified.?.number);
}

test "reconciliation keeps equal-number refresh pending and clears it only with newer verification" {
    const issuer: [hash_len]u8 = @splat(0xac);
    const baseline = try State.init(issuer).accept(makeSnapshot(8, 100, 110, 4));
    const pending = try baseline.begin(8, true);
    const equal_checkpoint = try State.init(issuer).accept(makeSnapshot(8, 100, 110, 4));

    const equal_forward = try pending.reconcile(equal_checkpoint);
    const equal_reverse = try equal_checkpoint.reconcile(pending);
    try expectSameState(equal_forward, equal_reverse);
    try std.testing.expect(equal_forward.refresh_pending);
    try expectSameState(equal_forward, try equal_forward.reconcile(equal_forward));

    const newer_checkpoint = try State.init(issuer).accept(makeSnapshot(9, 101, 111, 5));
    const newer_forward = try pending.reconcile(newer_checkpoint);
    const newer_reverse = try newer_checkpoint.reconcile(pending);
    try expectSameState(newer_forward, newer_reverse);
    try std.testing.expect(!newer_forward.refresh_pending);
    try std.testing.expectEqual(@as(u160, 9), newer_forward.last_verified.?.number);
}

test "reconciliation rejects issuer mismatch, same-number conflict, and time rollback" {
    const issuer: [hash_len]u8 = @splat(0xbd);
    const state = try State.init(issuer).accept(makeSnapshot(4, 20, 30, 6));
    const other_issuer = try State.init(@as([hash_len]u8, @splat(0xbe))).accept(makeSnapshot(4, 20, 30, 6));
    try std.testing.expectError(error.CrlIssuerMismatch, state.reconcile(other_issuer));

    const conflicting_tbs = try State.init(issuer).accept(makeSnapshot(4, 20, 30, 7));
    try std.testing.expectError(error.CrlNumberConflict, state.reconcile(conflicting_tbs));
    const conflicting_window = try State.init(issuer).accept(makeSnapshot(4, 20, 31, 6));
    try std.testing.expectError(error.CrlNumberConflict, state.reconcile(conflicting_window));

    const rolled_back = try State.init(issuer).accept(makeSnapshot(5, 19, 31, 8));
    try std.testing.expectError(error.CrlUpdateRollback, state.reconcile(rolled_back));

    var invalid = State.init(issuer);
    invalid.minimum = max_number + 1;
    try std.testing.expectError(error.InvalidState, state.reconcile(invalid));
}
