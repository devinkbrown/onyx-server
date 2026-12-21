// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Periodic CRL refresh coordination for the isolated Armor custody worker.
//! This module coordinates state only; the caller owns all refresh work.

const std = @import("std");
const channel = @import("armor_custody_channel.zig");

pub const Stage = enum {
    initial,
    updating,
    ready,
    failed,
};

/// Caller serializes every method with its own mutex. `awaitWork` and
/// `waitForUpdate` use the conditions below to release and reacquire that same
/// mutex while blocked.
pub const Refresh = struct {
    interval_ms: ?u32,
    stage: Stage = .initial,
    next_due_ms: ?u64,
    stopping: bool = false,
    requested: std.Io.Condition = .init,
    completed: std.Io.Condition = .init,

    /// A periodic deadline is anchored to `now_ms` at construction. The
    /// one-shot configuration deliberately has no periodic timer.
    pub fn init(interval_ms: ?u32, now_ms: u64) !Refresh {
        if (interval_ms) |interval| {
            if (interval == 0) return error.InvalidInterval;
            if (now_ms == std.math.maxInt(u64)) return error.ClockFailed;
            const due = std.math.add(u64, now_ms, interval) catch return error.DeadlineOverflow;
            return .{ .interval_ms = interval, .next_due_ms = due };
        }
        if (now_ms == std.math.maxInt(u64)) return error.ClockFailed;
        return .{ .interval_ms = null, .next_due_ms = null };
    }

    /// Wait for a requested or periodic update. Returns true exactly when this
    /// caller owns one update cycle. An update already requested by a proof
    /// remains outstanding through stop; the caller must finish it.
    pub fn awaitWork(self: *Refresh, io: std.Io, mutex: *std.Io.Mutex) !bool {
        while (true) {
            if (self.stage == .updating) return true;
            if (self.stage == .failed or self.stopping) return false;
            if (self.stage == .ready and self.interval_ms == null) return false;

            const due = self.next_due_ms orelse {
                try self.requested.wait(io, mutex);
                continue;
            };
            const now = channel.nowMs();
            if (now == std.math.maxInt(u64)) {
                self.fail(io);
                return false;
            }
            if (deadlineReached(now, due)) {
                self.stage = .updating;
                return true;
            }
            self.requested.waitTimeout(io, mutex, timeoutAfter(due - now)) catch |err| switch (err) {
                error.Timeout => {}, // recheck the original absolute timer
                error.Canceled => return err,
            };
        }
    }

    /// Request an update for the first proof, or when a periodic list is due
    /// or expired. A pin with a still-current list may proceed while refresh
    /// is running in the background.
    pub fn needsWait(self: *Refresh, io: std.Io, now_ms: u64, proof: bool, expired: bool) !bool {
        if (self.stage == .failed) return error.CrlRefreshFailed;
        if (self.stopping) return error.CrlRefreshFailed;
        if (now_ms == std.math.maxInt(u64)) {
            self.fail(io);
            return error.CrlRefreshFailed;
        }

        const first_proof = proof and self.stage == .initial;

        if (self.stage == .updating) return proof or expired;

        const periodic_due = if (self.interval_ms != null)
            expired or (self.next_due_ms != null and deadlineReached(now_ms, self.next_due_ms.?))
        else
            false;
        if (first_proof or periodic_due) {
            self.stage = .updating;
            self.requested.broadcast(io);
            return proof or expired;
        }
        return false;
    }

    /// Signal graceful shutdown. A previously requested `.updating` cycle is
    /// not canceled; the worker finishes it before `awaitWork` exits.
    pub fn stop(self: *Refresh, io: std.Io) void {
        self.stopping = true;
        self.requested.broadcast(io);
    }

    /// Complete the current update. Any refresh failure, invalid clock, or
    /// deadline overflow is terminal and wakes both worker and proof waiters.
    pub fn finish(self: *Refresh, io: std.Io, success: bool, now_ms: u64) void {
        if (self.stage == .failed) {
            self.completed.broadcast(io);
            self.requested.broadcast(io);
            return;
        }
        if (!success) {
            self.fail(io);
            return;
        }
        if (now_ms == std.math.maxInt(u64)) {
            self.fail(io);
            return;
        }
        if (self.stage != .updating) return;

        if (self.interval_ms) |interval| {
            self.next_due_ms = std.math.add(u64, now_ms, interval) catch {
                self.fail(io);
                return;
            };
        } else {
            self.next_due_ms = null;
        }
        self.stage = .ready;
        self.completed.broadcast(io);
    }

    pub fn failed(self: *const Refresh) bool {
        return self.stage == .failed;
    }

    /// Wait for the current refresh without extending the caller's original
    /// lease deadline. Caller holds `mutex`; condition waits release it while
    /// sleeping and reacquire it before returning.
    pub fn waitForUpdate(self: *Refresh, io: std.Io, mutex: *std.Io.Mutex, deadline_ms: u64) !void {
        if (self.stage == .failed) return error.CrlRefreshFailed;
        var waited = false;
        while (self.stage == .updating) {
            waited = true;
            const now = channel.nowMs();
            if (deadlineReached(now, deadline_ms)) return error.DeadlineExpired;
            self.completed.waitTimeout(io, mutex, timeoutAfter(deadline_ms - now)) catch |err| switch (err) {
                error.Timeout => {
                    if (deadlineReached(channel.nowMs(), deadline_ms)) return error.DeadlineExpired;
                    continue;
                },
                error.Canceled => return err,
            };
        }
        if (self.stage == .failed) return error.CrlRefreshFailed;
        if (waited and deadlineReached(channel.nowMs(), deadline_ms)) return error.DeadlineExpired;
    }

    fn fail(self: *Refresh, io: std.Io) void {
        self.stage = .failed;
        self.completed.broadcast(io);
        self.requested.broadcast(io);
    }
};

fn deadlineReached(now_ms: u64, deadline_ms: u64) bool {
    return now_ms >= deadline_ms;
}

fn timeoutAfter(milliseconds: u64) std.Io.Timeout {
    const bounded = @min(milliseconds, @as(u64, @intCast(std.math.maxInt(i64))));
    return .{ .duration = .{
        .raw = .fromMilliseconds(@intCast(bounded)),
        .clock = .awake,
    } };
}

test "refresh rejects zero interval and anchors its first periodic deadline" {
    const t = std.testing;
    try t.expectError(error.InvalidInterval, Refresh.init(@as(?u32, 0), 100));
    try t.expectError(error.DeadlineOverflow, Refresh.init(10, std.math.maxInt(u64) - 5));

    const periodic = try Refresh.init(250, 1000);
    try t.expectEqual(Stage.initial, periodic.stage);
    try t.expectEqual(@as(?u64, 1250), periodic.next_due_ms);
    try t.expect(deadlineReached(1250, periodic.next_due_ms.?));
    try t.expect(!deadlineReached(1249, periodic.next_due_ms.?));

    const one_shot = try Refresh.init(null, 1000);
    try t.expectEqual(@as(?u64, null), one_shot.next_due_ms);
}

test "first proof requests one update while current pins can proceed" {
    const t = std.testing;
    var mutex: std.Io.Mutex = .init;
    var refresh = try Refresh.init(null, channel.nowMs());
    mutex.lockUncancelable(t.io);
    defer mutex.unlock(t.io);

    try t.expect(!(try refresh.needsWait(t.io, channel.nowMs(), false, false)));
    try t.expect(try refresh.needsWait(t.io, channel.nowMs(), true, false));
    try t.expectEqual(Stage.updating, refresh.stage);
    try t.expect(!(try refresh.needsWait(t.io, channel.nowMs(), false, false)));

    refresh.finish(t.io, true, 9000);
    try t.expectEqual(Stage.ready, refresh.stage);
    try t.expectEqual(@as(?u64, null), refresh.next_due_ms);
    try t.expect(!(try refresh.needsWait(t.io, channel.nowMs(), true, false)));
}

test "periodic refresh updates after completion and waits only for expired proof" {
    const t = std.testing;
    var mutex: std.Io.Mutex = .init;
    var refresh = try Refresh.init(50, 1000);
    mutex.lockUncancelable(t.io);
    defer mutex.unlock(t.io);

    try t.expect(!(try refresh.needsWait(t.io, 1049, false, false)));
    try t.expect(!(try refresh.needsWait(t.io, 1050, false, false)));
    try t.expectEqual(Stage.updating, refresh.stage);
    try t.expect(!(try refresh.needsWait(t.io, 1051, false, false)));
    try t.expect(try refresh.needsWait(t.io, 1052, false, true));
    refresh.finish(t.io, true, 1100);
    try t.expectEqual(@as(?u64, 1150), refresh.next_due_ms);

    // The first proof after an earlier timer-driven initial update reuses the
    // current list and does not trigger a redundant refresh before its due time.
    try t.expect(!(try refresh.needsWait(t.io, 1101, true, false)));
    try t.expectEqual(Stage.ready, refresh.stage);

    try t.expect(!(try refresh.needsWait(t.io, 1149, false, false)));
    try t.expect(!(try refresh.needsWait(t.io, 1150, false, false)));
    try t.expectEqual(Stage.updating, refresh.stage);
    refresh.finish(t.io, true, 1200);
    try t.expectEqual(@as(?u64, 1250), refresh.next_due_ms);
}

test "wall expiry of an accepted list starts an early update at pin or proof" {
    const t = std.testing;
    for ([_]bool{ false, true }) |proof| {
        var refresh = try Refresh.init(60_000, 100);
        try t.expect(try refresh.needsWait(t.io, 101, true, false));
        refresh.finish(t.io, true, 102);
        try t.expect(!try refresh.needsWait(t.io, 103, proof, false));
        try t.expect(try refresh.needsWait(t.io, 104, proof, true));
        try t.expectEqual(Stage.updating, refresh.stage);
        refresh.finish(t.io, true, 105);
        try t.expectEqual(@as(?u64, 60_105), refresh.next_due_ms);
        try t.expect(!try refresh.needsWait(t.io, 106, true, false));
    }
}

test "equal lease deadline expires and refresh failure is terminal" {
    const t = std.testing;
    var mutex: std.Io.Mutex = .init;
    var refresh = try Refresh.init(null, channel.nowMs());
    mutex.lockUncancelable(t.io);
    defer mutex.unlock(t.io);
    try t.expect(try refresh.needsWait(t.io, channel.nowMs(), true, false));
    try t.expectError(error.DeadlineExpired, refresh.waitForUpdate(t.io, &mutex, channel.nowMs()));

    refresh.finish(t.io, false, channel.nowMs());
    try t.expect(refresh.failed());
    try t.expectError(error.CrlRefreshFailed, refresh.needsWait(t.io, channel.nowMs(), true, false));
    try t.expectError(error.CrlRefreshFailed, refresh.waitForUpdate(t.io, &mutex, channel.nowMs() + 100));

    var never_started = try Refresh.init(null, channel.nowMs());
    never_started.finish(t.io, false, channel.nowMs());
    try t.expect(never_started.failed());

    var overflow = try Refresh.init(10, 1);
    try t.expect(try overflow.needsWait(t.io, 1, true, false));
    overflow.finish(t.io, true, std.math.maxInt(u64) - 5);
    try t.expect(overflow.failed());
}

test "stop wakes an idle periodic worker and leaves an outstanding update to finish" {
    const t = std.testing;
    const Context = struct {
        io: std.Io,
        mutex: *std.Io.Mutex,
        refresh: *Refresh,
        entered: std.Io.Event = .unset,
        worked: bool = true,

        fn await(self: *@This()) void {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            self.entered.set(self.io);
            self.worked = self.refresh.awaitWork(self.io, self.mutex) catch false;
        }
    };

    var mutex: std.Io.Mutex = .init;
    var idle = try Refresh.init(60_000, channel.nowMs());
    var idle_context: Context = .{ .io = t.io, .mutex = &mutex, .refresh = &idle };
    const idle_thread = try std.Thread.spawn(.{}, Context.await, .{&idle_context});
    idle_context.entered.waitUncancelable(t.io);
    mutex.lockUncancelable(t.io);
    idle.stop(t.io);
    mutex.unlock(t.io);
    idle_thread.join();
    try t.expect(!idle_context.worked);

    var pending = try Refresh.init(null, channel.nowMs());
    var pending_context: Context = .{ .io = t.io, .mutex = &mutex, .refresh = &pending };
    const pending_thread = try std.Thread.spawn(.{}, Context.await, .{&pending_context});
    pending_context.entered.waitUncancelable(t.io);
    mutex.lockUncancelable(t.io);
    const initial = pending.needsWait(t.io, channel.nowMs(), true, false);
    pending.stop(t.io);
    const stopped = pending.needsWait(t.io, channel.nowMs(), false, false);
    mutex.unlock(t.io);
    pending_thread.join();
    try t.expect(try initial);
    try t.expectError(error.CrlRefreshFailed, stopped);
    try t.expect(pending_context.worked);
    mutex.lockUncancelable(t.io);
    pending.finish(t.io, true, channel.nowMs());
    mutex.unlock(t.io);
}

test "refresh failure wakes a concurrent proof waiter" {
    const t = std.testing;
    const Context = struct {
        io: std.Io,
        mutex: *std.Io.Mutex,
        refresh: *Refresh,
        entered: std.Io.Event = .unset,
        failed: bool = false,

        fn wait(self: *@This()) void {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            self.entered.set(self.io);
            self.refresh.waitForUpdate(self.io, self.mutex, channel.nowMs() + 2000) catch |err| {
                self.failed = err == error.CrlRefreshFailed;
                return;
            };
        }
    };

    var mutex: std.Io.Mutex = .init;
    var refresh = try Refresh.init(null, channel.nowMs());
    {
        mutex.lockUncancelable(t.io);
        defer mutex.unlock(t.io);
        _ = try refresh.needsWait(t.io, channel.nowMs(), true, false);
    }

    var context: Context = .{ .io = t.io, .mutex = &mutex, .refresh = &refresh };
    const thread = try std.Thread.spawn(.{}, Context.wait, .{&context});
    context.entered.waitUncancelable(t.io);
    // Wait until the condition waiter has released this mutex before finishing.
    mutex.lockUncancelable(t.io);
    refresh.finish(t.io, false, channel.nowMs());
    mutex.unlock(t.io);
    thread.join();
    try t.expect(context.failed);
}
