// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Linux supervisor helper for retaining an issuer CRL state record outside a
//! worker's local state directory. The record contains public CRL metadata.
//!
//! Usage:
//!   armor_custody_checkpoint [--bootstrap] ISSUER_DER SOURCE_DIR RETAINED_DIR
//!   armor_custody_checkpoint --read ISSUER_DER RETAINED_DIR
//!
//! Bootstrap is create-only. A successful command writes exactly one encoded
//! issuer state record to stdout. Errors always produce one fixed stderr line.

const std = @import("std");
const builtin = @import("builtin");
const floor = @import("armor_mldsa_crl_floor.zig");
const disk = @import("armor_mldsa_crl_store_linux.zig");

const max_issuer_der_len = 1024 * 1024;
const failure_line = "armor_custody_checkpoint: failed\n";
const State = floor.State;
const Sha256 = std.crypto.hash.sha2.Sha256;

const Args = union(enum) {
    checkpoint: struct {
        issuer_path: []const u8,
        source_path: []const u8,
        retained_path: []const u8,
        bootstrap: bool,
    },
    read: struct {
        issuer_path: []const u8,
        retained_path: []const u8,
    },
};

const CheckpointSession = struct {
    source: disk.Store,
    retained: disk.Store,
    state: State,

    fn close(self: *CheckpointSession, io: std.Io) void {
        self.source.close(io);
        self.retained.close(io);
        self.* = undefined;
    }
};

pub fn main(init: std.process.Init) void {
    run(init) catch {
        std.Io.File.stderr().writeStreamingAll(init.io, failure_line) catch {};
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    var iter = try std.process.Args.iterateAllocator(init.minimal.args, allocator);
    defer iter.deinit();
    _ = iter.next() orelse return error.InvalidArguments;
    const args = try parseArgs(&iter);

    switch (args) {
        .checkpoint => |checkpoint_args| {
            const issuer_der = try readBoundedIssuer(allocator, io, checkpoint_args.issuer_path);
            defer allocator.free(issuer_der);
            const expected_issuer = sha256(issuer_der);

            var session = try openCheckpoint(
                io,
                expected_issuer,
                checkpoint_args.source_path,
                checkpoint_args.retained_path,
                checkpoint_args.bootstrap,
            );
            defer session.close(io);

            const encoded = session.state.encode();
            try std.Io.File.stdout().writeStreamingAll(io, &encoded);
        },
        .read => |read_args| {
            const issuer_der = try readBoundedIssuer(allocator, io, read_args.issuer_path);
            defer allocator.free(issuer_der);
            try emitRetained(io, sha256(issuer_der), read_args.retained_path);
        },
    }
}

fn parseArgs(iter: anytype) !Args {
    const first = iter.next() orelse return error.InvalidArguments;
    if (std.mem.eql(u8, first, "--read")) {
        const issuer_path = iter.next() orelse return error.InvalidArguments;
        const retained_path = iter.next() orelse return error.InvalidArguments;
        if (iter.next() != null) return error.InvalidArguments;
        return .{ .read = .{ .issuer_path = issuer_path, .retained_path = retained_path } };
    }

    const bootstrap = std.mem.eql(u8, first, "--bootstrap");
    const issuer_path = if (bootstrap) iter.next() orelse return error.InvalidArguments else first;
    if (!bootstrap and std.mem.startsWith(u8, issuer_path, "--")) return error.InvalidArguments;
    const source_path = iter.next() orelse return error.InvalidArguments;
    const retained_path = iter.next() orelse return error.InvalidArguments;
    if (iter.next() != null) return error.InvalidArguments;
    return .{ .checkpoint = .{
        .issuer_path = issuer_path,
        .source_path = source_path,
        .retained_path = retained_path,
        .bootstrap = bootstrap,
    } };
}

fn readBoundedIssuer(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_issuer_der_len + 1)) catch |err| switch (err) {
        error.StreamTooLong, error.FileTooBig => return error.InvalidIssuerDer,
        else => return err,
    };
    if (bytes.len == 0 or bytes.len > max_issuer_der_len) {
        allocator.free(bytes);
        return error.InvalidIssuerDer;
    }
    return bytes;
}

fn sha256(bytes: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    return digest;
}

fn readState(store: *disk.Store, io: std.Io, expected_issuer: [32]u8) !State {
    var encoded: [floor.encoded_len]u8 = undefined;
    try store.read(io, &encoded);
    return State.decode(&encoded, expected_issuer);
}

fn openCheckpoint(
    io: std.Io,
    expected_issuer: [32]u8,
    source_path: []const u8,
    retained_path: []const u8,
    bootstrap: bool,
) !CheckpointSession {
    var source = try disk.Store.open(io, source_path, false);
    errdefer source.close(io);
    var retained = try disk.Store.open(io, retained_path, bootstrap);
    errdefer retained.close(io);

    const local = try readState(&source, io, expected_issuer);
    const reconciled = if (bootstrap)
        local
    else
        try local.reconcile(try readState(&retained, io, expected_issuer));

    const encoded = reconciled.encode();
    try retained.persist(io, &encoded);
    return .{ .source = source, .retained = retained, .state = reconciled };
}

fn emitRetained(io: std.Io, expected_issuer: [32]u8, retained_path: []const u8) !void {
    var retained = try disk.Store.open(io, retained_path, false);
    defer retained.close(io);
    const state = try readState(&retained, io, expected_issuer);
    const encoded = state.encode();
    try std.Io.File.stdout().writeStreamingAll(io, &encoded);
}

test "bootstrap saves the source record and holds both locks through the session" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var workspace = TestWorkspace.init(std.testing.allocator);
    defer workspace.deinit();
    const source_path = try workspace.makeStorePath("source");
    defer std.testing.allocator.free(source_path);
    const retained_path = try workspace.makeStorePath("retained");
    defer std.testing.allocator.free(retained_path);

    const issuer_der = "deterministic issuer DER";
    const issuer = sha256(issuer_der);
    const source_state = try State.init(issuer).accept(testSnapshot(7, 10, 20, 1));
    const source_bytes = source_state.encode();
    try writeRecord(source_path, &source_bytes);

    {
        var session = try openCheckpoint(std.testing.io, issuer, source_path, retained_path, true);
        defer session.close(std.testing.io);
        try expectSameState(source_state, session.state);
        try std.testing.expectError(error.DirectoryBusy, disk.Store.open(std.testing.io, source_path, false));
        try std.testing.expectError(error.DirectoryBusy, disk.Store.open(std.testing.io, retained_path, false));
    }
    try std.testing.expectError(error.RecordExists, openCheckpoint(std.testing.io, issuer, source_path, retained_path, true));

    var retained_check = try disk.Store.open(std.testing.io, retained_path, false);
    defer retained_check.close(std.testing.io);
    var retained_bytes: [floor.encoded_len]u8 = undefined;
    try retained_check.read(std.testing.io, &retained_bytes);
    try std.testing.expectEqualSlices(u8, &source_bytes, &retained_bytes);
}

test "merge keeps higher floor and pending refresh until a newer snapshot" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var workspace = TestWorkspace.init(std.testing.allocator);
    defer workspace.deinit();
    const source_path = try workspace.makeStorePath("source");
    defer std.testing.allocator.free(source_path);
    const retained_path = try workspace.makeStorePath("retained");
    defer std.testing.allocator.free(retained_path);

    const issuer = sha256("pending merge issuer");
    const baseline = try State.init(issuer).accept(testSnapshot(9, 100, 110, 2));
    const local = try baseline.begin(15, true);
    const retained_old = try baseline.begin(12, false);
    const local_bytes = local.encode();
    const retained_bytes = retained_old.encode();
    try writeRecord(source_path, &local_bytes);
    try writeRecord(retained_path, &retained_bytes);

    {
        var pending = try openCheckpoint(std.testing.io, issuer, source_path, retained_path, false);
        defer pending.close(std.testing.io);
        try std.testing.expectEqual(@as(u160, 15), pending.state.minimum);
        try std.testing.expect(pending.state.refresh_pending);
        try std.testing.expectEqual(@as(u160, 9), pending.state.last_verified.?.number);
    }

    const advanced = try State.init(issuer).accept(testSnapshot(10, 101, 111, 3));
    const advanced_bytes = advanced.encode();
    try replaceRecord(source_path, &advanced_bytes);

    var complete = try openCheckpoint(std.testing.io, issuer, source_path, retained_path, false);
    defer complete.close(std.testing.io);
    try std.testing.expectEqual(@as(u160, 15), complete.state.minimum);
    try std.testing.expectEqual(@as(u160, 10), complete.state.last_verified.?.number);
    try std.testing.expect(!complete.state.refresh_pending);
}

test "foreign issuer and equal-number conflict do not replace retained bytes" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var workspace = TestWorkspace.init(std.testing.allocator);
    defer workspace.deinit();
    const source_path = try workspace.makeStorePath("source");
    defer std.testing.allocator.free(source_path);
    const retained_path = try workspace.makeStorePath("retained");
    defer std.testing.allocator.free(retained_path);

    const issuer = sha256("primary issuer");
    const foreign_issuer = sha256("other issuer");
    const primary_state = try State.init(issuer).accept(testSnapshot(4, 20, 30, 4));
    const foreign_state = try State.init(foreign_issuer).accept(testSnapshot(4, 20, 30, 4));
    const primary_bytes = primary_state.encode();
    const foreign_bytes = foreign_state.encode();
    try writeRecord(source_path, &primary_bytes);
    try writeRecord(retained_path, &foreign_bytes);

    try std.testing.expectError(error.CrlIssuerMismatch, openCheckpoint(std.testing.io, issuer, source_path, retained_path, false));
    try expectStoredBytes(retained_path, &foreign_bytes);

    const conflicting_state = try State.init(issuer).accept(testSnapshot(4, 20, 30, 5));
    const conflicting_bytes = conflicting_state.encode();
    try replaceRecord(retained_path, &conflicting_bytes);
    try std.testing.expectError(error.CrlNumberConflict, openCheckpoint(std.testing.io, issuer, source_path, retained_path, false));
    try expectStoredBytes(retained_path, &conflicting_bytes);
}

test "invalid, missing, busy, and aliased stores fail closed" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var workspace = TestWorkspace.init(std.testing.allocator);
    defer workspace.deinit();
    const source_path = try workspace.makeStorePath("source");
    defer std.testing.allocator.free(source_path);
    const retained_path = try workspace.makeStorePath("retained");
    defer std.testing.allocator.free(retained_path);
    const missing_path = try workspace.makeStorePath("missing");
    defer std.testing.allocator.free(missing_path);

    const issuer = sha256("strict issuer");
    try std.testing.expectError(error.RecordMissing, openCheckpoint(std.testing.io, issuer, source_path, retained_path, false));
    const valid = try State.init(issuer).accept(testSnapshot(3, 4, 5, 6));
    const valid_bytes = valid.encode();
    try writeRecord(source_path, &valid_bytes);
    try std.testing.expectError(error.RecordMissing, openCheckpoint(std.testing.io, issuer, source_path, missing_path, false));
    try std.testing.expectError(error.DirectoryBusy, openCheckpoint(std.testing.io, issuer, source_path, source_path, false));

    {
        var held = try disk.Store.open(std.testing.io, source_path, false);
        defer held.close(std.testing.io);
        try std.testing.expectError(error.DirectoryBusy, openCheckpoint(std.testing.io, issuer, source_path, retained_path, true));
    }

    var invalid_bytes = valid_bytes;
    invalid_bytes[invalid_bytes.len - 1] ^= 1;
    try replaceRecord(source_path, &invalid_bytes);
    try std.testing.expectError(error.InvalidEncoding, openCheckpoint(std.testing.io, issuer, source_path, retained_path, true));
    try std.testing.expectError(error.RecordMissing, disk.Store.open(std.testing.io, retained_path, false));
}

fn testSnapshot(number: u160, this_update: i64, next_update: i64, tag: u8) floor.Snapshot {
    var tbs_sha256: [32]u8 = @splat(0);
    tbs_sha256[0] = tag;
    return .{
        .number = number,
        .this_update = this_update,
        .next_update = next_update,
        .tbs_sha256 = tbs_sha256,
    };
}

fn writeRecord(path: []const u8, bytes: []const u8) !void {
    var store = try disk.Store.open(std.testing.io, path, true);
    defer store.close(std.testing.io);
    try store.persist(std.testing.io, bytes);
}

fn replaceRecord(path: []const u8, bytes: []const u8) !void {
    var store = try disk.Store.open(std.testing.io, path, false);
    defer store.close(std.testing.io);
    try store.persist(std.testing.io, bytes);
}

fn expectStoredBytes(path: []const u8, expected: []const u8) !void {
    var store = try disk.Store.open(std.testing.io, path, false);
    defer store.close(std.testing.io);
    var actual: [floor.encoded_len]u8 = undefined;
    try store.read(std.testing.io, &actual);
    try std.testing.expectEqualSlices(u8, expected, &actual);
}

fn expectSameState(expected: State, actual: State) !void {
    const expected_encoded = expected.encode();
    const actual_encoded = actual.encode();
    try std.testing.expectEqualSlices(u8, &expected_encoded, &actual_encoded);
}

const TestWorkspace = struct {
    allocator: std.mem.Allocator,
    temporary: std.testing.TmpDir,

    fn init(allocator: std.mem.Allocator) TestWorkspace {
        return .{ .allocator = allocator, .temporary = std.testing.tmpDir(.{}) };
    }

    fn makeStorePath(self: *TestWorkspace, name: []const u8) ![:0]u8 {
        const io = std.testing.io;
        try self.temporary.dir.createDir(io, name, .fromMode(0o700));
        var store_dir = try self.temporary.dir.openDir(io, name, .{ .iterate = true });
        defer store_dir.close(io);
        return store_dir.realPathFileAlloc(io, ".", self.allocator);
    }

    fn deinit(self: *TestWorkspace) void {
        self.temporary.cleanup();
        self.* = undefined;
    }
};
