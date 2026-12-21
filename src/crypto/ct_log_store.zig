// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-authority, per-reference-name CT v2 policy updates. The application
//! owns its trust configuration, reliable clock and checkpoint persistence.
//! Serialize all calls, including uses of the borrowed policy. A TLS client
//! owns its own copy of the pins after Client.init returns.

const std = @import("std");
const list = @import("ct_log_list.zig");
const sct_v2 = @import("sct_v2.zig");
const Checkpoint = list.Checkpoint;

pub const Error = list.Error || error{
    CheckpointUnavailable,
    ClockRollback,
    NoActivePolicy,
};

/// Compare the expected durable checkpoint and persist the replacement
/// atomically. A null expected value means first provisioning only. Even
/// idempotent loads must confirm the current checkpoint. A stale writer,
/// failed sync or uncertain outcome must return CheckpointUnavailable.
/// The callback must not reenter the store.
pub const Persistence = struct {
    context: *anyopaque,
    compareAndCommit: *const fn (*anyopaque, ?Checkpoint, Checkpoint) error{CheckpointUnavailable}!void,
};

pub const Store = struct {
    allocator: std.mem.Allocator,
    trust: list.Trust,
    persistence: Persistence,
    durable: ?Checkpoint,
    seen: ?Checkpoint,
    active: ?list.Verified = null,
    last_time: i64 = 0,

    /// The trust configuration and persistence context are borrowed and must
    /// remain stable until deinit. Use null only for an intentionally empty
    /// store. Never convert a checkpoint read failure into first provisioning.
    pub fn init(allocator: std.mem.Allocator, trust: list.Trust, previous: ?Checkpoint, persistence: Persistence) Store {
        return .{
            .allocator = allocator,
            .trust = trust,
            .persistence = persistence,
            .durable = previous,
            .seen = previous,
        };
    }

    pub fn deinit(self: *Store) void {
        self.clear();
        self.* = undefined;
    }

    fn clear(self: *Store) void {
        if (self.active) |*current| current.deinit();
        self.active = null;
    }

    fn observeTime(self: *Store, now: i64) Error!void {
        if (now <= 0 or now < self.last_time) return error.ClockRollback;
        self.last_time = now;
    }

    /// Invalid input leaves an existing generation alone. If the new list
    /// authenticates but the commit fails, suspend use and retain the new
    /// floor in memory. A known withdrawal must never leave old pins usable.
    /// Recovery requires committing that same list or a later one. Reload the
    /// durable state first if the commit outcome was uncertain.
    pub fn reload(self: *Store, compact: []const u8, now: i64) Error!Checkpoint {
        try self.observeTime(now);
        var candidate = try list.verify(self.allocator, compact, self.trust, now, self.seen);
        errdefer candidate.deinit();

        const next = candidate.checkpoint;
        self.seen = next;
        self.persistence.compareAndCommit(self.persistence.context, self.durable, next) catch |err| {
            self.clear();
            return err;
        };
        self.durable = next;
        self.clear();
        self.active = candidate;
        return next;
    }

    /// Returned slices are borrowed until reload or deinit. Check freshness
    /// on every new connection, including connections after a failed reload.
    pub fn policy(self: *Store, host: []const u8, now: i64) Error!sct_v2.Policy {
        try self.observeTime(now);
        const current = if (self.active) |*value| value else return error.NoActivePolicy;
        return current.policy(host, now);
    }
};

fn unexpectedCommit(_: *anyopaque, _: ?Checkpoint, _: Checkpoint) error{CheckpointUnavailable}!void {
    unreachable;
}

test "CT v2 store never publishes an unverified list and rejects clock rollback" {
    var marker: u8 = 0;
    var store = Store.init(std.testing.allocator, .{ .authority_spki_der = "", .audience = "localhost" }, null, .{
        .context = &marker,
        .compareAndCommit = unexpectedCommit,
    });
    defer store.deinit();
    try std.testing.expectError(error.ClockRollback, store.policy("localhost", 0));
    try std.testing.expectError(error.InvalidJws, store.reload("", 10));
    try std.testing.expectError(error.NoActivePolicy, store.policy("localhost", 10));
    try std.testing.expectError(error.ClockRollback, store.policy("localhost", 9));
    try std.testing.expectError(error.ClockRollback, store.reload("", 9));
    try std.testing.expect(store.seen == null and store.durable == null);
}
