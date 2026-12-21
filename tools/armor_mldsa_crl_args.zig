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

/// One stable store handle and its decoded state for the full peer lifetime.
/// Initial and retry installs mutate this same object and persist each state
/// transition before touching the candidate CRL.
pub const DurableState = struct {
    _store: Store,
    _floor: floor_mod.State,
    _initial_persisted: bool = false,

    pub fn open(
        io: std.Io,
        path: []const u8,
        bootstrap: bool,
        issuer_der: []const u8,
        checkpoint_bytes: ?[floor_mod.encoded_len]u8,
    ) !DurableState {
        if (comptime builtin.os.tag == .linux) {
            const issuer_sha256 = sha256(issuer_der);
            var store = try store_mod.Store.open(io, path, bootstrap);
            errdefer store.close(io);

            const state = if (bootstrap) floor_mod.State.init(issuer_sha256) else blk: {
                var bytes: [floor_mod.encoded_len]u8 = undefined;
                try store.read(io, &bytes);
                break :blk try floor_mod.State.decode(&bytes, issuer_sha256);
            };
            const reconciled = if (checkpoint_bytes) |bytes| blk: {
                const checkpoint = try floor_mod.State.decode(&bytes, issuer_sha256);
                break :blk try state.reconcile(checkpoint);
            } else state;
            return .{ ._store = store, ._floor = reconciled };
        } else return error.UnsupportedCrlState;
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
        if (!reuse) try self.persist(io, begun);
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
        try self.persist(io, accepted);
        self._floor = accepted;

        const install_now = std.Io.Timestamp.now(io, .real).toSeconds();
        try registry.installCrl(der, self._floor.minimum, install_now);
    }

    fn persist(self: *DurableState, io: std.Io, next: floor_mod.State) !void {
        if (comptime builtin.os.tag == .linux) {
            const encoded = next.encode();
            try self._store.persist(io, &encoded);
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
        try pq.persist(io, pq_floor);
        pq._floor = pq_floor;
        try ed.persist(io, ed_floor);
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
        const state_options = self.state orelse return null;
        const source = self.initial orelse return error.InvalidArguments;
        return DurableState.open(
            io,
            state_options.path,
            state_options.bootstrap,
            registry.issuerDer(),
            state_options.checkpoint,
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
