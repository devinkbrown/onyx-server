// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Non-destructive read-only WAL/snapshot salvage into a clean OroStore.
//!
//! Normal `OroStore.open` fails closed on interior corruption. Operators can
//! run `salvageToStore` to recover every checksum-verified snapshot and WAL
//! record (including records following an interior damaged region) into a
//! separate destination store without modifying the source files.

const std = @import("std");
const contracts = @import("contracts.zig");
const engine = @import("engine.zig");
const native_files = @import("native_files.zig");
const wal = @import("wal.zig");

const OroStore = engine.OroStore;
const Config = contracts.Config;
const Family = contracts.Family;
const MutationKind = contracts.MutationKind;
const StoreError = contracts.StoreError;

pub const SalvageReport = struct {
    snapshot_records: usize = 0,
    wal_records_recovered: usize = 0,
    wal_bytes_scanned: u64 = 0,
    wal_bytes_skipped: u64 = 0,
    first_corrupt_offset: ?u64 = null,
    corrupt_regions: usize = 0,
    decrypt_failures: usize = 0,
};

pub const SalvageError = error{
    SameSourceAndDestination,
    DestinationAlreadyExists,
};

const aead_magic = "\x00OAE2";
const max_resync_bytes: u64 = 64 * 1024 * 1024;

/// Recover all intact checksum-verified records from `<src_wal_path>.snap` and
/// `<src_wal_path>` into a brand-new `<dst_wal_path>` without modifying the
/// source files. Compacts the destination store before closing so it boots cleanly.
pub fn salvageToStore(
    allocator: std.mem.Allocator,
    io: std.Io,
    src_dir: std.Io.Dir,
    src_wal_path: []const u8,
    dst_dir: std.Io.Dir,
    dst_wal_path: []const u8,
    cfg: Config,
) !SalvageReport {
    if (src_dir.handle == dst_dir.handle and std.mem.eql(u8, src_wal_path, dst_wal_path)) {
        return SalvageError.SameSourceAndDestination;
    }
    if (native_files.openExistingPersistenceFile(io, dst_dir, dst_wal_path, .read_only)) |existing| {
        existing.close(io);
        return SalvageError.DestinationAlreadyExists;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    var dst = try OroStore.openWithConfig(allocator, io, dst_dir, dst_wal_path, cfg);
    defer dst.deinit();

    var report = SalvageReport{};
    const snap_path = try std.mem.concat(allocator, u8, &.{ src_wal_path, ".snap" });
    defer allocator.free(snap_path);

    if (native_files.openExistingPersistenceFile(io, src_dir, snap_path, .read_only)) |snap| {
        defer snap.close(io);
        try salvageFile(allocator, io, snap, &dst, cfg, true, &report);
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    if (native_files.openExistingPersistenceFile(io, src_dir, src_wal_path, .read_only)) |log| {
        defer log.close(io);
        try salvageFile(allocator, io, log, &dst, cfg, false, &report);
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    if (dst.wal_offset > 0) try dst.snapshotAndTruncate();
    return report;
}

fn noteCorrupt(report: *SalvageReport, in_corrupt: *bool, offset: u64, skipped: u64) void {
    if (!in_corrupt.*) {
        if (report.first_corrupt_offset == null) report.first_corrupt_offset = offset;
        report.corrupt_regions += 1;
        in_corrupt.* = true;
    }
    report.wal_bytes_skipped += skipped;
}

fn decryptIfNeeded(
    allocator: std.mem.Allocator,
    cfg: Config,
    family: Family,
    key: []const u8,
    raw_value: []const u8,
) ![]u8 {
    if (cfg.encryption_key) |enc_key| {
        return engine.Internal.decryptValue(allocator, enc_key, family, key, raw_value) catch |err| switch (err) {
            StoreError.DecryptionFailed => blk: {
                const prev_key = cfg.previous_encryption_key orelse return StoreError.DecryptionFailed;
                break :blk try engine.Internal.decryptValue(allocator, prev_key, family, key, raw_value);
            },
            else => return err,
        };
    }
    if (raw_value.len >= aead_magic.len and std.mem.eql(u8, raw_value[0..aead_magic.len], aead_magic)) {
        return StoreError.DecryptionFailed;
    }
    return allocator.dupe(u8, raw_value);
}

fn applySalvagedMutation(
    allocator: std.mem.Allocator,
    dst: *OroStore,
    cfg: Config,
    family: Family,
    kind: MutationKind,
    key: []const u8,
    raw_value: ?[]const u8,
    report: *SalvageReport,
) !bool {
    switch (kind) {
        .delete => {
            try dst.delete(family, key);
            return true;
        },
        .put => {
            const plain = decryptIfNeeded(allocator, cfg, family, key, raw_value.?) catch |err| switch (err) {
                StoreError.DecryptionFailed => {
                    report.decrypt_failures += 1;
                    return false;
                },
                else => return err,
            };
            defer {
                std.crypto.secureZero(u8, plain);
                allocator.free(plain);
            }
            try dst.put(family, key, plain);
            return true;
        },
    }
}

fn tryParseSingleRecord(
    payload: []const u8,
) ?struct { family: Family, kind: MutationKind, key: []const u8, value: ?[]const u8 } {
    if (payload.len < contracts.payload_header_len) return null;
    const kind: MutationKind = switch (payload[0]) {
        @backingInt(MutationKind.put) => .put,
        @backingInt(MutationKind.delete) => .delete,
        else => return null,
    };
    const family = contracts.decodeFamily(payload[1]) orelse return null;
    const key_len: usize = wal.readU32(payload[2..][0..4]);
    const val_len = wal.readU32(payload[6..][0..4]);
    const need = contracts.payload_header_len + key_len + if (val_len == contracts.tombstone_len) @as(usize, 0) else @as(usize, val_len);
    if (payload.len != need) return null;
    const key = payload[contracts.payload_header_len..][0..key_len];
    if (kind == .delete) {
        if (val_len != contracts.tombstone_len) return null;
        return .{ .family = family, .kind = .delete, .key = key, .value = null };
    }
    if (val_len == contracts.tombstone_len) return null;
    return .{ .family = family, .kind = .put, .key = key, .value = payload[contracts.payload_header_len + key_len ..][0..val_len] };
}

fn salvageFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    file: std.Io.File,
    dst: *OroStore,
    cfg: Config,
    is_snapshot: bool,
    report: *SalvageReport,
) !void {
    const stat = try file.stat(io);
    if (stat.size == 0) return;
    if (!is_snapshot) report.wal_bytes_scanned += stat.size;

    var offset: u64 = 0;
    var in_corrupt = false;
    var corrupt_run_bytes: u64 = 0;
    var header: [contracts.record_header_len]u8 = undefined;

    while (offset < stat.size) {
        const remaining = stat.size - offset;
        if (remaining < contracts.record_header_len) {
            if (!is_snapshot) noteCorrupt(report, &in_corrupt, offset, remaining);
            break;
        }
        const hread = try file.readPositionalAll(io, &header, offset);
        if (hread != header.len) {
            if (!is_snapshot) noteCorrupt(report, &in_corrupt, offset, remaining);
            break;
        }
        const payload_len: usize = wal.readU32(header[0..4]);
        const expected_sum = wal.readU32(header[4..8]);
        const body_start = offset + contracts.record_header_len;
        const max_allowed: usize = @max(cfg.max_record_bytes, contracts.snapshot_coverage_payload_len);
        if (payload_len == 0 or payload_len > max_allowed or payload_len > stat.size - body_start) {
            if (!is_snapshot) noteCorrupt(report, &in_corrupt, offset, 1);
            corrupt_run_bytes += 1;
            if (corrupt_run_bytes > max_resync_bytes) break;
            offset += 1;
            continue;
        }
        const payload = try allocator.alloc(u8, payload_len);
        defer allocator.free(payload);
        const pread = try file.readPositionalAll(io, payload, body_start);
        if (pread != payload.len or wal.checksum(payload) != expected_sum) {
            if (!is_snapshot) noteCorrupt(report, &in_corrupt, offset, 1);
            corrupt_run_bytes += 1;
            if (corrupt_run_bytes > max_resync_bytes) break;
            offset += 1;
            continue;
        }

        const kind_byte = payload[0];
        var consumed = false;
        if (kind_byte == contracts.meta_kind_next_seq and payload.len == contracts.meta_next_seq_payload_len) {
            consumed = true;
        } else if (kind_byte == contracts.meta_kind_wal_epoch and payload.len == contracts.wal_epoch_payload_len) {
            consumed = true;
        } else if (kind_byte == contracts.meta_kind_snapshot_coverage and
            (payload.len == contracts.snapshot_coverage_payload_len or payload.len == contracts.snapshot_coverage_v1_payload_len))
        {
            consumed = true;
        } else if (kind_byte == contracts.meta_kind_batch_format and payload.len == 2 and payload[1] == contracts.batch_format_version) {
            consumed = true;
        } else if (kind_byte == contracts.meta_kind_batch) {
            var decoded: [contracts.max_batch_mutations]contracts.BatchMutation = undefined;
            if (wal.decodeBatch(payload, &decoded)) |count| {
                consumed = true;
                for (decoded[0..count]) |m| {
                    if (try applySalvagedMutation(allocator, dst, cfg, m.family, m.kind, m.key, m.value, report)) {
                        if (is_snapshot) report.snapshot_records += 1 else report.wal_records_recovered += 1;
                    }
                }
            } else |_| {}
        } else if (tryParseSingleRecord(payload)) |rec| {
            consumed = true;
            if (try applySalvagedMutation(allocator, dst, cfg, rec.family, rec.kind, rec.key, rec.value, report)) {
                if (is_snapshot) report.snapshot_records += 1 else report.wal_records_recovered += 1;
            }
        }

        if (!consumed) {
            if (!is_snapshot) noteCorrupt(report, &in_corrupt, offset, 1);
            corrupt_run_bytes += 1;
            if (corrupt_run_bytes > max_resync_bytes) break;
            offset += 1;
            continue;
        }

        in_corrupt = false;
        corrupt_run_bytes = 0;
        offset = body_start + payload_len;
    }
}

test "Wave 22: salvageToStore recovers pre- and post-corruption records without modifying source" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var good_end: u64 = 0;
    {
        var src = try OroStore.open(alloc, std.testing.io, tmp.dir, "corrupt.wal");
        defer src.deinit();
        try src.put(.accounts, "alice", "before-corruption");
        good_end = src.wal_offset;
        try src.put(.accounts, "victim", "corrupted-middle-row");
        try src.put(.accounts, "bob", "after-corruption");
    }

    // Corrupt a payload byte inside the middle ("victim") record.
    {
        const f = try tmp.dir.openFile(std.testing.io, "corrupt.wal", .{ .mode = .read_write });
        defer f.close(std.testing.io);
        var b: [1]u8 = undefined;
        _ = try f.readPositionalAll(std.testing.io, &b, good_end + 10);
        b[0] ^= 0xff;
        try f.writePositionalAll(std.testing.io, &b, good_end + 10);
        try f.sync(std.testing.io);
    }
    const orig_bytes = try tmp.dir.readFileAlloc(std.testing.io, "corrupt.wal", alloc, .limited(1 << 20));
    defer alloc.free(orig_bytes);

    // Normal open must fail closed on interior corruption.
    try std.testing.expectError(StoreError.ChecksumMismatch, OroStore.open(alloc, std.testing.io, tmp.dir, "corrupt.wal"));

    // Refuse identical source and destination.
    try std.testing.expectError(SalvageError.SameSourceAndDestination, salvageToStore(alloc, std.testing.io, tmp.dir, "corrupt.wal", tmp.dir, "corrupt.wal", .{}));

    const report = try salvageToStore(alloc, std.testing.io, tmp.dir, "corrupt.wal", tmp.dir, "salvaged.wal", .{});
    try std.testing.expectEqual(@as(usize, 2), report.wal_records_recovered);
    try std.testing.expectEqual(@as(?u64, good_end), report.first_corrupt_offset);
    try std.testing.expectEqual(@as(usize, 1), report.corrupt_regions);
    try std.testing.expect(report.wal_bytes_skipped > 0);
    try std.testing.expectEqual(@as(usize, 0), report.decrypt_failures);

    // Source file is untouched.
    const after_bytes = try tmp.dir.readFileAlloc(std.testing.io, "corrupt.wal", alloc, .limited(1 << 20));
    defer alloc.free(after_bytes);
    try std.testing.expectEqualSlices(u8, orig_bytes, after_bytes);

    // Destination reopens cleanly with intact pre- and post-corruption records.
    var clean = try OroStore.open(alloc, std.testing.io, tmp.dir, "salvaged.wal");
    defer clean.deinit();
    try std.testing.expectEqualStrings("before-corruption", clean.get(.accounts, "alice").?);
    try std.testing.expect(clean.get(.accounts, "victim") == null);
    try std.testing.expectEqualStrings("after-corruption", clean.get(.accounts, "bob").?);
}

test "Wave 22: salvageToStore recovers encrypted WAL records and counts decrypt failures on wrong key" {
    const alloc = std.testing.allocator;
    const key: [32]u8 = @splat(0x42);
    const wrong_key: [32]u8 = @splat(0x99);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var src = try OroStore.openWithConfig(alloc, std.testing.io, tmp.dir, "enc-src.wal", .{ .encryption_key = key });
        defer src.deinit();
        try src.put(.props, "secret", "protected-value");
    }

    const ok = try salvageToStore(alloc, std.testing.io, tmp.dir, "enc-src.wal", tmp.dir, "enc-ok.wal", .{ .encryption_key = key });
    try std.testing.expectEqual(@as(usize, 1), ok.wal_records_recovered);
    try std.testing.expectEqual(@as(usize, 0), ok.decrypt_failures);
    var reopened = try OroStore.openWithConfig(alloc, std.testing.io, tmp.dir, "enc-ok.wal", .{ .encryption_key = key });
    defer reopened.deinit();
    try std.testing.expectEqualStrings("protected-value", reopened.get(.props, "secret").?);

    const bad = try salvageToStore(alloc, std.testing.io, tmp.dir, "enc-src.wal", tmp.dir, "enc-bad.wal", .{ .encryption_key = wrong_key });
    try std.testing.expectEqual(@as(usize, 0), bad.wal_records_recovered);
    try std.testing.expectEqual(@as(usize, 1), bad.decrypt_failures);
}
