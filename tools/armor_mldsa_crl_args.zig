// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Strict trailing CRL options shared by the isolated Armor ML-DSA peers.

const std = @import("std");
const builtin = @import("builtin");
const onyx_server = @import("onyx_server");
const floor_mod = @import("armor_mldsa_crl_floor.zig");
const revocation = @import("armor_mldsa_revocation.zig");

const store_mod = if (builtin.os.tag == .linux)
    @import("armor_mldsa_crl_store_linux.zig")
else
    struct {};
const Store = if (builtin.os.tag == .linux) store_mod.Store else void;

const x509 = onyx_server.crypto.x509;

pub const Source = struct {
    path: []const u8,
    min_number: u160,
    /// Set on a per-acquisition copy by the supervised Linux signer only.
    read_deadline_ms: ?u64 = null,

    fn read(self: Source, allocator: std.mem.Allocator, io: std.Io) ![]u8 {
        if (self.read_deadline_ms) |deadline| {
            if (comptime builtin.os.tag != .linux) return error.UnsupportedPlatform;
            return @import("armor_custody_source.zig").readUntil(allocator, self.path, x509.MaxDerLen, deadline);
        }
        return readBounded(allocator, io, self.path);
    }

    pub fn install(self: Source, registry: anytype, allocator: std.mem.Allocator, io: std.Io, now: i64) !void {
        const der = self.read(allocator, io) catch |err| {
            registry.rejectCrl(self.min_number);
            return err;
        };
        defer allocator.free(der);
        try registry.installCrl(der, self.min_number, now);
    }

    /// Install through the persistent floor when configured. The legacy path
    /// remains available to callers that do not opt in to state storage.
    pub fn installWithState(
        self: Source,
        registry: anytype,
        allocator: std.mem.Allocator,
        io: std.Io,
        now: i64,
        durable: ?*DurableState,
        refresh: bool,
    ) !void {
        if (durable) |state| return state.install(self, registry, allocator, io, refresh);
        return self.install(registry, allocator, io, now);
    }
};

pub const StateOptions = struct {
    path: []const u8,
    bootstrap: bool,
    checkpoint: ?[floor_mod.encoded_len]u8 = null,
};

/// Optional supervisor-owned durable retention for issuer state. The callback
/// commits each transition before the local private store publishes it.
pub const Retention = struct {
    initial: [floor_mod.encoded_len]u8,
    context: *anyopaque,
    commit: *const fn (*anyopaque, *const [floor_mod.encoded_len]u8, ?u64) anyerror!void,
};

fn reconcileHistories(
    local: floor_mod.State,
    checkpoint: ?floor_mod.State,
    retained: ?floor_mod.State,
) !floor_mod.State {
    // Check the original histories pairwise first. Reducing through a newer
    // third snapshot could otherwise hide an older conflict.
    if (checkpoint) |checkpoint_state| _ = try local.reconcile(checkpoint_state);
    if (retained) |retained_state| _ = try local.reconcile(retained_state);
    if (checkpoint) |checkpoint_state| {
        if (retained) |retained_state| _ = try checkpoint_state.reconcile(retained_state);
    }

    var merged = local;
    if (checkpoint) |checkpoint_state| merged = try merged.reconcile(checkpoint_state);
    if (retained) |retained_state| merged = try merged.reconcile(retained_state);
    return merged;
}

fn openDurableState(
    io: std.Io,
    path: []const u8,
    bootstrap: bool,
    issuer_der: []const u8,
    checkpoint_bytes: ?[floor_mod.encoded_len]u8,
    retention: ?Retention,
) !DurableState {
    if (comptime builtin.os.tag == .linux) {
        const issuer_sha256 = sha256(issuer_der);
        var store = try store_mod.Store.open(io, path, bootstrap);
        errdefer store.close(io);

        const local = if (bootstrap) floor_mod.State.init(issuer_sha256) else blk: {
            var bytes: [floor_mod.encoded_len]u8 = undefined;
            try store.read(io, &bytes);
            break :blk try floor_mod.State.decode(&bytes, issuer_sha256);
        };
        const checkpoint = if (checkpoint_bytes) |bytes|
            try floor_mod.State.decode(&bytes, issuer_sha256)
        else
            null;
        const retained = if (retention) |value|
            try floor_mod.State.decode(&value.initial, issuer_sha256)
        else
            null;
        const reconciled = try reconcileHistories(local, checkpoint, retained);
        return .{ ._store = store, ._floor = reconciled, ._retention = retention };
    } else return error.UnsupportedCrlState;
}

/// One stable store handle and its decoded state for the full peer lifetime.
/// Initial and retry installs mutate this same object and persist each state
/// transition before touching the candidate CRL.
pub const DurableState = struct {
    _store: Store,
    _floor: floor_mod.State,
    _initial_persisted: bool = false,
    _retention: ?Retention = null,
    _poisoned: bool = false,

    pub fn open(
        io: std.Io,
        path: []const u8,
        bootstrap: bool,
        issuer_der: []const u8,
        checkpoint_bytes: ?[floor_mod.encoded_len]u8,
    ) !DurableState {
        return openDurableState(io, path, bootstrap, issuer_der, checkpoint_bytes, null);
    }

    pub fn close(self: *DurableState, io: std.Io) void {
        if (comptime builtin.os.tag == .linux) self._store.close(io);
        self.* = undefined;
    }

    pub fn install(
        self: *DurableState,
        source: Source,
        registry: anytype,
        allocator: std.mem.Allocator,
        io: std.Io,
        refresh: bool,
    ) !void {
        if (self._poisoned) {
            registry.rejectCrl(source.min_number);
            return error.CrlStatePoisoned;
        }
        var max_floor = @max(self._floor.minimum, source.min_number);
        errdefer registry.rejectCrl(max_floor);

        const issuer_sha256 = sha256(registry.issuerDer());
        if (!std.mem.eql(u8, &self._floor.issuer_sha256, &issuer_sha256))
            return error.CrlIssuerMismatch;

        const begun = try self._floor.begin(source.min_number, refresh);
        max_floor = begun.minimum;
        // A mixed recovery has already committed both initial floors. Consume
        // that fact once. A refresh or a higher minimum always needs a write.
        const reuse = self._initial_persisted and !refresh and begun.minimum == self._floor.minimum;
        self._initial_persisted = false;
        if (!reuse) try self.persist(io, begun, source.read_deadline_ms);
        self._floor = begun;

        const der = try source.read(allocator, io);
        defer allocator.free(der);
        const candidate_now = std.Io.Timestamp.now(io, .real).toSeconds();

        var status = try revocation.Status.init(
            allocator,
            registry.issuerDer(),
            der,
            self._floor.minimum,
            candidate_now,
        );
        defer status.deinit();

        const candidate = floor_mod.Snapshot{
            .number = status.number,
            .this_update = status.this_update,
            .next_update = status.next_update,
            .tbs_sha256 = sha256(status.parsed.tbs_der),
        };
        const accepted = try self._floor.accept(candidate);
        max_floor = accepted.minimum;
        try self.persist(io, accepted, null);
        self._floor = accepted;

        const install_now = std.Io.Timestamp.now(io, .real).toSeconds();
        try registry.installCrl(der, self._floor.minimum, install_now);
    }

    fn persist(self: *DurableState, io: std.Io, next: floor_mod.State, deadline_ms: ?u64) !void {
        if (self._poisoned) return error.CrlStatePoisoned;
        if (comptime builtin.os.tag == .linux) {
            const encoded = next.encode();
            if (self._retention) |retention| {
                retention.commit(retention.context, &encoded, deadline_ms) catch |err| {
                    self._poisoned = true;
                    return err;
                };
            }
            self._store.persist(io, &encoded) catch |err| {
                if (self._retention != null) self._poisoned = true;
                return err;
            };
        } else return error.UnsupportedCrlState;
    }

    /// Both histories and caller minima must validate before either write.
    /// The files are independent. If the second write fails, startup must
    /// stop and the supervisor must supply both checkpoints on the retry.
    pub fn preparePair(
        io: std.Io,
        pq: *DurableState,
        pq_minimum: u160,
        ed: *DurableState,
        ed_minimum: u160,
    ) !void {
        const pq_floor = try pq._floor.begin(pq_minimum, false);
        const ed_floor = try ed._floor.begin(ed_minimum, false);
        try pq.persist(io, pq_floor, null);
        pq._floor = pq_floor;
        try ed.persist(io, ed_floor, null);
        ed._floor = ed_floor;
        pq._initial_persisted = true;
        ed._initial_persisted = true;
    }
};

pub const Options = struct {
    initial: ?Source = null,
    refresh: ?Source = null,
    state: ?StateOptions = null,

    /// Parse only the supported trailing flag pairs. Unknown flags, duplicate
    /// flags, missing values, and refresh-before-initial all fail closed.
    pub fn parse(args: anytype) !Options {
        var options: Options = .{};
        var checkpoint: ?[floor_mod.encoded_len]u8 = null;
        while (args.next()) |option| {
            if (std.mem.eql(u8, option, "--crl")) {
                if (options.initial != null) return error.InvalidArguments;
                options.initial = .{
                    .path = try nextValue(args),
                    .min_number = try parseNumber(try nextValue(args)),
                };
            } else if (std.mem.eql(u8, option, "--refresh-crl")) {
                if (options.refresh != null or options.initial == null) return error.InvalidArguments;
                options.refresh = .{
                    .path = try nextValue(args),
                    .min_number = try parseNumber(try nextValue(args)),
                };
            } else if (std.mem.eql(u8, option, "--crl-state")) {
                if (options.state != null) return error.InvalidArguments;
                options.state = .{ .path = try nextValue(args), .bootstrap = false };
            } else if (std.mem.eql(u8, option, "--bootstrap-crl-state")) {
                if (options.state != null) return error.InvalidArguments;
                options.state = .{ .path = try nextValue(args), .bootstrap = true };
            } else if (std.mem.eql(u8, option, "--crl-checkpoint")) {
                if (checkpoint != null) return error.InvalidArguments;
                checkpoint = try parseCheckpoint(try nextValue(args));
            } else return error.InvalidArguments;
        }
        if (options.state != null and options.initial == null) return error.InvalidArguments;
        if (checkpoint != null and (options.state == null or options.initial == null))
            return error.InvalidArguments;
        if (options.state) |*state| state.checkpoint = checkpoint;
        if (options.state != null and builtin.os.tag != .linux) return error.UnsupportedCrlState;
        return options;
    }

    pub fn openState(self: Options, registry: anytype, io: std.Io) !?DurableState {
        return self.openRetainedState(registry, io, null);
    }

    pub fn openRetainedState(self: Options, registry: anytype, io: std.Io, retention: ?Retention) !?DurableState {
        const state_options = self.state orelse {
            if (retention != null) {
                if (self.initial) |source| registry.rejectCrl(source.min_number);
                return error.CrlStateRequired;
            }
            return null;
        };
        const source = self.initial orelse return error.InvalidArguments;
        return openDurableState(
            io,
            state_options.path,
            state_options.bootstrap,
            registry.issuerDer(),
            state_options.checkpoint,
            retention,
        ) catch |err| {
            registry.rejectCrl(source.min_number);
            return err;
        };
    }

    pub fn installInitialWithState(
        self: Options,
        registry: anytype,
        allocator: std.mem.Allocator,
        io: std.Io,
        now: i64,
        durable: ?*DurableState,
    ) !void {
        if (self.initial) |source| {
            if (self.state != null and durable == null) {
                registry.rejectCrl(source.min_number);
                return error.CrlStateRequired;
            }
            try source.installWithState(registry, allocator, io, now, durable, false);
        }
    }

    pub fn installRefreshWithState(
        self: Options,
        registry: anytype,
        allocator: std.mem.Allocator,
        io: std.Io,
        now: i64,
        durable: ?*DurableState,
    ) !void {
        const source = self.refresh orelse return error.MissingCrlRefresh;
        if (self.state != null and durable == null) {
            registry.rejectCrl(source.min_number);
            return error.CrlStateRequired;
        }
        try source.installWithState(registry, allocator, io, now, durable, true);
    }
};

pub fn readBounded(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const der = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(x509.MaxDerLen + 1)) catch |err| switch (err) {
        error.StreamTooLong, error.FileTooBig => return error.CrlTooLarge,
        else => return err,
    };
    if (der.len > x509.MaxDerLen) {
        allocator.free(der);
        return error.CrlTooLarge;
    }
    return der;
}

fn parseNumber(text: []const u8) !u160 {
    if (text.len == 0) return error.InvalidCrlNumber;
    for (text) |byte| if (byte < '0' or byte > '9') return error.InvalidCrlNumber;
    return std.fmt.parseInt(u160, text, 10) catch return error.InvalidCrlNumber;
}

fn parseCheckpoint(text: []const u8) ![floor_mod.encoded_len]u8 {
    if (text.len != 2 * floor_mod.encoded_len) return error.InvalidArguments;
    for (text) |byte| {
        if (!((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f')))
            return error.InvalidArguments;
    }
    var decoded: [floor_mod.encoded_len]u8 = undefined;
    _ = std.fmt.hexToBytes(&decoded, text) catch return error.InvalidArguments;
    return decoded;
}

fn nextValue(args: anytype) ![]const u8 {
    const value = args.next() orelse return error.InvalidArguments;
    if (std.mem.startsWith(u8, value, "--")) return error.InvalidArguments;
    return value;
}

fn sha256(bytes: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return digest;
}

const TestArgs = struct {
    values: []const []const u8,
    index: usize = 0,

    fn next(self: *TestArgs) ?[]const u8 {
        if (self.index == self.values.len) return null;
        defer self.index += 1;
        return self.values[self.index];
    }
};

const TestRegistry = struct {
    issuer: []const u8,
    rejected: usize = 0,

    fn issuerDer(self: *const TestRegistry) []const u8 {
        return self.issuer;
    }

    fn rejectCrl(self: *TestRegistry, _: u160) void {
        self.rejected += 1;
    }
};

const RetentionProbe = struct {
    io: std.Io,
    record_path: []const u8,
    calls: usize = 0,
    fail: bool = false,
    present_before: [4]bool = @splat(false),
    deadlines: [4]?u64 = @splat(null),
    encoded: [4][floor_mod.encoded_len]u8 = undefined,

    fn commit(context: *anyopaque, bytes: *const [floor_mod.encoded_len]u8, deadline_ms: ?u64) anyerror!void {
        const self: *RetentionProbe = @ptrCast(@alignCast(context));
        if (self.calls == self.present_before.len) return error.TooManyRetentionCalls;
        const index = self.calls;
        const present = blk: {
            var file = std.Io.Dir.cwd().openFile(self.io, self.record_path, .{}) catch |err| {
                if (err == error.FileNotFound) break :blk false;
                return err;
            };
            file.close(self.io);
            break :blk true;
        };
        self.present_before[index] = present;
        self.deadlines[index] = deadline_ms;
        self.encoded[index] = bytes.*;
        self.calls += 1;
        if (self.fail) return error.RetentionFailed;
    }

    fn retention(self: *RetentionProbe, initial: [floor_mod.encoded_len]u8) Retention {
        return .{ .initial = initial, .context = @ptrCast(self), .commit = commit };
    }
};

fn makeTestStorePath(temporary: anytype, allocator: std.mem.Allocator) ![:0]u8 {
    try temporary.dir.createDir(std.testing.io, "store", .fromMode(0o700));
    return temporary.dir.realPathFileAlloc(std.testing.io, "store", allocator);
}

fn makeTestRecordPath(root: []const u8, allocator: std.mem.Allocator) ![]u8 {
    return std.fs.path.join(allocator, &.{ root, "issuer-crl-state" });
}

fn expectNoTestRecord(io: std.Io, path: []const u8) !void {
    var file = std.Io.Dir.cwd().openFile(io, path, .{}) catch |err| {
        if (err == error.FileNotFound) return;
        return err;
    };
    file.close(io);
    return error.RecordUnexpectedlyCreated;
}

test "retention cannot silently degrade to memory-only verification" {
    const issuer = "retention-requires-storage";
    var registry = TestRegistry{ .issuer = issuer };
    var probe = RetentionProbe{ .io = std.testing.io, .record_path = "unused" };
    const options = Options{ .initial = .{ .path = "unused.der", .min_number = 1 } };
    try std.testing.expect((try options.openState(&registry, std.testing.io)) == null);
    try std.testing.expectError(error.CrlStateRequired, options.openRetainedState(
        &registry,
        std.testing.io,
        probe.retention(floor_mod.State.init(sha256(issuer)).encode()),
    ));
    try std.testing.expectEqual(@as(usize, 1), registry.rejected);
    try std.testing.expectEqual(@as(usize, 0), probe.calls);
}

test "retained state checks all original histories before reducing three snapshots" {
    const issuer: [32]u8 = @splat(0x31);
    const same_number_a = try floor_mod.State.init(issuer).accept(.{
        .number = 4,
        .this_update = 20,
        .next_update = 30,
        .tbs_sha256 = @as([32]u8, @splat(0xa1)),
    });
    const same_number_b = try floor_mod.State.init(issuer).accept(.{
        .number = 4,
        .this_update = 20,
        .next_update = 30,
        .tbs_sha256 = @as([32]u8, @splat(0xa2)),
    });
    const same_number_newer = try floor_mod.State.init(issuer).accept(.{
        .number = 5,
        .this_update = 21,
        .next_update = 31,
        .tbs_sha256 = @as([32]u8, @splat(0xa3)),
    });
    const same_number_permutations = [_][3]floor_mod.State{
        .{ same_number_a, same_number_b, same_number_newer },
        .{ same_number_a, same_number_newer, same_number_b },
        .{ same_number_b, same_number_a, same_number_newer },
        .{ same_number_b, same_number_newer, same_number_a },
        .{ same_number_newer, same_number_a, same_number_b },
        .{ same_number_newer, same_number_b, same_number_a },
    };
    for (same_number_permutations) |states| {
        try std.testing.expectError(error.CrlNumberConflict, reconcileHistories(states[0], states[1], states[2]));
    }

    const time_a = try floor_mod.State.init(issuer).accept(.{
        .number = 4,
        .this_update = 20,
        .next_update = 30,
        .tbs_sha256 = @as([32]u8, @splat(0xb1)),
    });
    const time_b = try floor_mod.State.init(issuer).accept(.{
        .number = 5,
        .this_update = 19,
        .next_update = 31,
        .tbs_sha256 = @as([32]u8, @splat(0xb2)),
    });
    const time_newer = try floor_mod.State.init(issuer).accept(.{
        .number = 6,
        .this_update = 21,
        .next_update = 32,
        .tbs_sha256 = @as([32]u8, @splat(0xb3)),
    });
    const time_permutations = [_][3]floor_mod.State{
        .{ time_a, time_b, time_newer },
        .{ time_a, time_newer, time_b },
        .{ time_b, time_a, time_newer },
        .{ time_b, time_newer, time_a },
        .{ time_newer, time_a, time_b },
        .{ time_newer, time_b, time_a },
    };
    for (time_permutations) |states| {
        try std.testing.expectError(error.CrlUpdateRollback, reconcileHistories(states[0], states[1], states[2]));
    }
}

test "retained state preserves compatible pending refresh and greatest floor" {
    const issuer: [32]u8 = @splat(0x42);
    const base = try floor_mod.State.init(issuer).accept(.{
        .number = 5,
        .this_update = 50,
        .next_update = 60,
        .tbs_sha256 = @as([32]u8, @splat(0xc1)),
    });
    const pending = try base.begin(12, true);
    const higher_floor = try base.begin(15, false);
    const lower_floor = try base.begin(9, false);
    const merged_pending = try reconcileHistories(pending, higher_floor, lower_floor);
    try std.testing.expectEqual(@as(u160, 15), merged_pending.minimum);
    try std.testing.expect(merged_pending.refresh_pending);
    try std.testing.expectEqual(@as(u160, 5), merged_pending.last_verified.?.number);

    const newer = try floor_mod.State.init(issuer).accept(.{
        .number = 6,
        .this_update = 51,
        .next_update = 61,
        .tbs_sha256 = @as([32]u8, @splat(0xc2)),
    });
    const merged_resolved = try reconcileHistories(pending, higher_floor, newer);
    try std.testing.expectEqual(@as(u160, 15), merged_resolved.minimum);
    try std.testing.expect(!merged_resolved.refresh_pending);
    try std.testing.expectEqual(@as(u160, 6), merged_resolved.last_verified.?.number);
}

test "retention callback runs before each local publication and receives transition deadlines" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const allocator = std.testing.allocator;
    const root = try makeTestStorePath(&temporary, allocator);
    defer allocator.free(root);
    const record_path = try makeTestRecordPath(root, allocator);
    defer allocator.free(record_path);

    const issuer_der = "retention-order-issuer";
    const issuer_sha256 = sha256(issuer_der);
    var registry = TestRegistry{ .issuer = issuer_der };
    var probe = RetentionProbe{ .io = std.testing.io, .record_path = record_path };
    const options = Options{
        .initial = .{ .path = "unused.der", .min_number = 5 },
        .state = .{ .path = root, .bootstrap = true },
    };
    var durable = (try options.openRetainedState(&registry, std.testing.io, probe.retention(floor_mod.State.init(issuer_sha256).encode()))).?;
    defer durable.close(std.testing.io);

    const begun = try durable._floor.begin(5, false);
    try durable.persist(std.testing.io, begun, 77);
    const accepted = try begun.accept(.{
        .number = 5,
        .this_update = 50,
        .next_update = 60,
        .tbs_sha256 = @as([32]u8, @splat(0xd1)),
    });
    try durable.persist(std.testing.io, accepted, null);

    try std.testing.expectEqual(@as(usize, 2), probe.calls);
    try std.testing.expect(!probe.present_before[0]);
    try std.testing.expect(probe.present_before[1]);
    try std.testing.expectEqual(@as(?u64, 77), probe.deadlines[0]);
    try std.testing.expectEqual(@as(?u64, null), probe.deadlines[1]);
    try std.testing.expectEqualSlices(u8, &begun.encode(), &probe.encoded[0]);
    try std.testing.expectEqualSlices(u8, &accepted.encode(), &probe.encoded[1]);
}

test "retention failures poison the session and prevent callback retry" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const allocator = std.testing.allocator;
    const root = try makeTestStorePath(&temporary, allocator);
    defer allocator.free(root);
    const record_path = try makeTestRecordPath(root, allocator);
    defer allocator.free(record_path);

    const issuer_der = "retention-failure-issuer";
    var registry = TestRegistry{ .issuer = issuer_der };
    var probe = RetentionProbe{ .io = std.testing.io, .record_path = record_path, .fail = true };
    const options = Options{
        .initial = .{ .path = "unused.der", .min_number = 3 },
        .state = .{ .path = root, .bootstrap = true },
    };
    var durable = (try options.openRetainedState(
        &registry,
        std.testing.io,
        probe.retention(floor_mod.State.init(sha256(issuer_der)).encode()),
    )).?;
    defer durable.close(std.testing.io);

    const next = try durable._floor.begin(3, false);
    try std.testing.expectError(error.RetentionFailed, durable.persist(std.testing.io, next, 91));
    try std.testing.expectError(error.CrlStatePoisoned, durable.persist(std.testing.io, next, 91));
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try expectNoTestRecord(std.testing.io, record_path);
}

test "local publication failure poisons retained state after one callback" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const allocator = std.testing.allocator;
    const root = try makeTestStorePath(&temporary, allocator);
    defer allocator.free(root);
    const record_path = try makeTestRecordPath(root, allocator);
    defer allocator.free(record_path);

    const issuer_der = "retention-local-failure-issuer";
    var registry = TestRegistry{ .issuer = issuer_der };
    var probe = RetentionProbe{ .io = std.testing.io, .record_path = record_path };
    const options = Options{
        .initial = .{ .path = "unused.der", .min_number = 2 },
        .state = .{ .path = root, .bootstrap = true },
    };
    var durable = (try options.openRetainedState(
        &registry,
        std.testing.io,
        probe.retention(floor_mod.State.init(sha256(issuer_der)).encode()),
    )).?;
    defer durable.close(std.testing.io);

    var external = try std.Io.Dir.cwd().createFile(std.testing.io, record_path, .{
        .exclusive = true,
        .permissions = .fromMode(0o600),
    });
    defer external.close(std.testing.io);
    try external.writeStreamingAll(std.testing.io, "occupied");
    const next = try durable._floor.begin(2, false);
    try std.testing.expectError(error.PublishFailed, durable.persist(std.testing.io, next, 88));
    try std.testing.expectError(error.CrlStatePoisoned, durable.persist(std.testing.io, next, 88));
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try std.testing.expect(probe.present_before[0]);
}

test "retained conflict during bootstrap does not publish a fresh local record" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const allocator = std.testing.allocator;
    const root = try makeTestStorePath(&temporary, allocator);
    defer allocator.free(root);
    const record_path = try makeTestRecordPath(root, allocator);
    defer allocator.free(record_path);

    const issuer_der = "retention-conflict-issuer";
    const issuer_sha256 = sha256(issuer_der);
    const checkpoint_state = try floor_mod.State.init(issuer_sha256).accept(.{
        .number = 4,
        .this_update = 20,
        .next_update = 30,
        .tbs_sha256 = @as([32]u8, @splat(0xe1)),
    });
    const retained_state = try floor_mod.State.init(issuer_sha256).accept(.{
        .number = 4,
        .this_update = 20,
        .next_update = 30,
        .tbs_sha256 = @as([32]u8, @splat(0xe2)),
    });
    var registry = TestRegistry{ .issuer = issuer_der };
    var probe = RetentionProbe{ .io = std.testing.io, .record_path = record_path };
    const options = Options{
        .initial = .{ .path = "unused.der", .min_number = 4 },
        .state = .{ .path = root, .bootstrap = true, .checkpoint = checkpoint_state.encode() },
    };
    try std.testing.expectError(
        error.CrlNumberConflict,
        options.openRetainedState(&registry, std.testing.io, probe.retention(retained_state.encode())),
    );
    try std.testing.expectEqual(@as(usize, 1), registry.rejected);
    try std.testing.expectEqual(@as(usize, 0), probe.calls);
    try expectNoTestRecord(std.testing.io, record_path);
}

test "CRL trailing options accept exactly one persistent state mode" {
    if (builtin.os.tag != .linux) {
        var existing_args = TestArgs{ .values = &.{ "--crl", "base.der", "4", "--crl-state", "state" } };
        try std.testing.expectError(error.UnsupportedCrlState, Options.parse(&existing_args));
        var bootstrap_args = TestArgs{ .values = &.{ "--bootstrap-crl-state", "fresh", "--crl", "base.der", "0" } };
        try std.testing.expectError(error.UnsupportedCrlState, Options.parse(&bootstrap_args));
        return;
    }

    var existing_args = TestArgs{ .values = &.{ "--crl", "base.der", "4", "--crl-state", "state" } };
    const existing = try Options.parse(&existing_args);
    try std.testing.expectEqualStrings("base.der", existing.initial.?.path);
    try std.testing.expectEqual(@as(u160, 4), existing.initial.?.min_number);
    try std.testing.expectEqualStrings("state", existing.state.?.path);
    try std.testing.expect(!existing.state.?.bootstrap);

    var bootstrap_args = TestArgs{ .values = &.{ "--bootstrap-crl-state", "fresh", "--crl", "base.der", "0" } };
    const bootstrap = try Options.parse(&bootstrap_args);
    try std.testing.expect(bootstrap.state.?.bootstrap);
    try std.testing.expectEqualStrings("fresh", bootstrap.state.?.path);
}

test "CRL trailing options reject duplicate, mixed, unknown, misplaced, and unpaired state flags" {
    const invalid = .{
        &.{ "--crl", "base.der", "4", "--crl-state", "state", "--crl-state", "other" },
        &.{ "--crl", "base.der", "4", "--crl-state", "state", "--bootstrap-crl-state", "other" },
        &.{ "--crl-state", "state" },
        &.{ "--crl", "base.der", "4", "--unknown", "value" },
        &.{ "--crl", "--refresh-crl", "refresh.der", "5" },
        &.{ "--crl", "base.der", "4", "--bootstrap-crl-state", "--refresh-crl", "refresh.der", "5" },
    };
    inline for (invalid) |values| {
        var args = TestArgs{ .values = values };
        try std.testing.expectError(error.InvalidArguments, Options.parse(&args));
    }
}

test "CRL trailing options retain refresh ordering and duplicate checks" {
    const invalid = .{
        &.{ "--refresh-crl", "refresh.der", "5" },
        &.{ "--crl", "base.der", "4", "--crl", "other.der", "5" },
        &.{ "--crl", "base.der", "4", "--refresh-crl", "refresh.der", "5", "--refresh-crl", "later.der", "6" },
    };
    inline for (invalid) |values| {
        var args = TestArgs{ .values = values };
        try std.testing.expectError(error.InvalidArguments, Options.parse(&args));
    }
}

test "CRL checkpoint accepts exact lowercase encoded state with explicit storage" {
    const checkpoint_text: [2 * floor_mod.encoded_len]u8 = @splat('0');
    var args = TestArgs{ .values = &.{
        "--crl-checkpoint",
        &checkpoint_text,
        "--bootstrap-crl-state",
        "fresh",
        "--crl",
        "base.der",
        "0",
    } };
    if (builtin.os.tag != .linux) {
        try std.testing.expectError(error.UnsupportedCrlState, Options.parse(&args));
        return;
    }
    const parsed = try Options.parse(&args);
    try std.testing.expect(parsed.state.?.bootstrap);
    try std.testing.expect(parsed.state.?.checkpoint != null);
    for (parsed.state.?.checkpoint.?) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
}

test "CRL checkpoint rejects malformed, duplicate, or missing state options" {
    const checkpoint_text: [2 * floor_mod.encoded_len]u8 = @splat('0');
    var uppercase_text = checkpoint_text;
    uppercase_text[0] = 'A';
    var invalid_hex_text = checkpoint_text;
    invalid_hex_text[0] = 'g';
    const invalid = .{
        &.{ "--crl-checkpoint", "00" },
        &.{ "--crl", "base.der", "0", "--crl-checkpoint", &uppercase_text, "--crl-state", "state" },
        &.{ "--crl", "base.der", "0", "--crl-checkpoint", &invalid_hex_text, "--crl-state", "state" },
        &.{ "--crl-checkpoint", &checkpoint_text },
        &.{ "--crl-state", "state", "--crl-checkpoint", &checkpoint_text },
        &.{ "--crl", "base.der", "0", "--crl-state", "state", "--crl-checkpoint", &checkpoint_text, "--crl-checkpoint", &checkpoint_text },
    };
    inline for (invalid) |values| {
        var args = TestArgs{ .values = values };
        try std.testing.expectError(error.InvalidArguments, Options.parse(&args));
    }
}
