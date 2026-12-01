// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Five-tier token bucket rate governor and SendQ shedding watermark classifier
//! (Q03/Q04/Q10).
//!
//! Pure, zero-heap-allocation, fixed-capacity slot table with per-slot atomic
//! spinlocks and lock-free monotonic metric counters. Safe under concurrent
//! reactor access and deterministic under explicit `now_ms` unit tests.

const std = @import("std");

pub const tier_count: usize = 5;
pub const default_slot_count: usize = 256;
pub const default_hysteresis_permille: u16 = 50;

/// Caller privilege tier governing token burst capacity and refill rate.
pub const Tier = enum(u8) {
    unregistered = 0,
    registered = 1,
    verified = 2,
    channel_op = 3,
    oper = 4,

    pub fn token(self: Tier) []const u8 {
        return switch (self) {
            .unregistered => "unregistered",
            .registered => "registered",
            .verified => "verified",
            .channel_op => "channel_op",
            .oper => "oper",
        };
    }
};

/// Resolve the highest applicable tier from connection privilege flags.
pub fn tierFor(registered: bool, verified: bool, chan_op: bool, oper: bool) Tier {
    if (oper) return .oper;
    if (chan_op) return .channel_op;
    if (verified) return .verified;
    if (registered) return .registered;
    return .unregistered;
}

/// SendQ backpressure shedding watermarks, ordered from healthy to critical.
pub const ShedLevel = enum(u8) {
    none = 0,
    advisory = 1,
    defer_bulk = 2,
    drop_optional = 3,
    critical = 4,

    pub fn token(self: ShedLevel) []const u8 {
        return switch (self) {
            .none => "none",
            .advisory => "advisory",
            .defer_bulk => "defer_bulk",
            .drop_optional => "drop_optional",
            .critical => "critical",
        };
    }

    /// Entry fill ratio threshold in permille (parts per 1000).
    pub fn entryPermille(self: ShedLevel) u16 {
        return switch (self) {
            .none => 0,
            .advisory => 500,
            .defer_bulk => 700,
            .drop_optional => 850,
            .critical => 950,
        };
    }
};

fn fillPermille(queued_bytes: usize, max_bytes: usize) u16 {
    if (max_bytes == 0) {
        return if (queued_bytes == 0) 0 else 1000;
    }
    const scaled: u128 = (@as(u128, queued_bytes) * 1000) / @as(u128, max_bytes);
    return @intCast(@min(scaled, 1000));
}

/// Classify instantaneous SendQ pressure without hysteresis.
pub fn classifyConnectionShed(queued_bytes: usize, max_bytes: usize) ShedLevel {
    if (max_bytes == 0) {
        return if (queued_bytes == 0) .none else .critical;
    }
    const permille = fillPermille(queued_bytes, max_bytes);
    if (permille >= ShedLevel.critical.entryPermille()) return .critical;
    if (permille >= ShedLevel.drop_optional.entryPermille()) return .drop_optional;
    if (permille >= ShedLevel.defer_bulk.entryPermille()) return .defer_bulk;
    if (permille >= ShedLevel.advisory.entryPermille()) return .advisory;
    return .none;
}

/// Classify SendQ pressure with deadband hysteresis on de-escalation so a
/// queue oscillating near a watermark does not flap between shed levels.
pub fn classifyConnectionShedHysteresis(
    current: ShedLevel,
    queued_bytes: usize,
    max_bytes: usize,
    hysteresis_permille: u16,
) ShedLevel {
    const raw = classifyConnectionShed(queued_bytes, max_bytes);
    if (@backingInt(raw) >= @backingInt(current)) return raw;

    const permille = fillPermille(queued_bytes, max_bytes);
    var level = current;
    while (level != .none) {
        const exit_floor = level.entryPermille() -| hysteresis_permille;
        if (permille >= exit_floor) break;
        level = @fromBackingInt(@intCast(@backingInt(level) - 1));
    }
    return level;
}

pub const TierBudget = struct {
    burst_tokens: u32,
    refill_per_sec: u32,
};

pub const Config = struct {
    budgets: [tier_count]TierBudget = .{
        .{ .burst_tokens = 8, .refill_per_sec = 2 }, // unregistered
        .{ .burst_tokens = 20, .refill_per_sec = 5 }, // registered
        .{ .burst_tokens = 40, .refill_per_sec = 10 }, // verified
        .{ .burst_tokens = 80, .refill_per_sec = 25 }, // channel_op
        .{ .burst_tokens = 200, .refill_per_sec = 100 }, // oper
    },
    hysteresis_permille: u16 = default_hysteresis_permille,

    pub fn budgetFor(self: Config, tier: Tier) TierBudget {
        return self.budgets[@backingInt(tier)];
    }
};

pub const AdmitResult = struct {
    allowed: bool,
    remaining_tokens: u32,
    tier: Tier,
};

pub const Snapshot = struct {
    admitted_total: u64,
    throttled_total: u64,
    shed_transitions: u64,
    tier_admitted: [tier_count]u64,
    tier_throttled: [tier_count]u64,
    active_slots: usize,
};

fn lockSpin(mutex: *std.atomic.Mutex) void {
    while (!mutex.tryLock()) std.Thread.yield() catch {};
}

fn slotIndex(key: u64) usize {
    var h = key ^ 0x9e3779b97f4a7c15;
    h ^= h >> 30;
    h *%= 0xbf58476d1ce4e5b9;
    h ^= h >> 27;
    h *%= 0x94d049bb133111eb;
    h ^= h >> 31;
    return @intCast(h & (default_slot_count - 1));
}

const Slot = struct {
    mutex: std.atomic.Mutex = .unlocked,
    occupied: bool = false,
    key: u64 = 0,
    tier: Tier = .unregistered,
    tokens_milli: u64 = 0,
    last_refill_ms: i64 = 0,
    shed_level: ShedLevel = .none,
    throttled_count: u64 = 0,

    fn reset(self: *Slot) void {
        self.occupied = false;
        self.key = 0;
        self.tier = .unregistered;
        self.tokens_milli = 0;
        self.last_refill_ms = 0;
        self.shed_level = .none;
        self.throttled_count = 0;
    }

    fn ensureKey(self: *Slot, key: u64, tier: Tier, budget: TierBudget, now_ms: i64) bool {
        const cap_milli: u64 = @as(u64, budget.burst_tokens) * 1000;
        if (!self.occupied or self.key != key) {
            const was_occupied = self.occupied;
            self.occupied = true;
            self.key = key;
            self.tier = tier;
            self.tokens_milli = cap_milli;
            self.last_refill_ms = now_ms;
            self.shed_level = .none;
            self.throttled_count = 0;
            return !was_occupied;
        }
        if (self.tier != tier) {
            self.tier = tier;
            if (self.tokens_milli > cap_milli) self.tokens_milli = cap_milli;
        }
        return false;
    }

    fn refill(self: *Slot, budget: TierBudget, now_ms: i64) void {
        if (now_ms <= self.last_refill_ms) return;
        const elapsed_ms: u64 = @intCast(now_ms - self.last_refill_ms);
        const cap_milli: u64 = @as(u64, budget.burst_tokens) * 1000;
        const added_milli = elapsed_ms *| @as(u64, budget.refill_per_sec);
        self.tokens_milli = @min(cap_milli, self.tokens_milli +| added_milli);
        self.last_refill_ms = now_ms;
    }
};

/// Bounded, allocation-free, thread-safe 5-tier rate governor and SendQ
/// shedding classifier.
pub const Governor = struct {
    config: Config = .{},
    slots: [default_slot_count]Slot = @splat(.{}),
    admitted_total: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    throttled_total: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    shed_transitions: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    active_slots_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    tier_admitted: [tier_count]std.atomic.Value(u64) = @splat(std.atomic.Value(u64).init(0)),
    tier_throttled: [tier_count]std.atomic.Value(u64) = @splat(std.atomic.Value(u64).init(0)),

    pub fn init(config: Config) Governor {
        return .{ .config = config };
    }

    pub fn tierBudget(self: *const Governor, tier: Tier) TierBudget {
        return self.config.budgetFor(tier);
    }

    /// Consume `cost` tokens for `key` at `tier` and `now_ms`. Returns true if admitted.
    pub fn admit(self: *Governor, key: u64, tier: Tier, cost: u32, now_ms: i64) bool {
        return self.admitDetailed(key, tier, cost, now_ms).allowed;
    }

    /// Consume `cost` tokens and return detailed admission outcome and remaining tokens.
    pub fn admitDetailed(self: *Governor, key: u64, tier: Tier, cost: u32, now_ms: i64) AdmitResult {
        const budget = self.config.budgetFor(tier);
        const idx = slotIndex(key);
        const slot = &self.slots[idx];

        lockSpin(&slot.mutex);
        defer slot.mutex.unlock();

        if (slot.ensureKey(key, tier, budget, now_ms)) {
            _ = self.active_slots_count.fetchAdd(1, .acq_rel);
        }
        slot.refill(budget, now_ms);

        const cost_milli: u64 = @as(u64, cost) * 1000;
        if (cost == 0 or slot.tokens_milli >= cost_milli) {
            slot.tokens_milli -= cost_milli;
            _ = self.admitted_total.fetchAdd(1, .acq_rel);
            _ = self.tier_admitted[@backingInt(tier)].fetchAdd(1, .acq_rel);
            return .{
                .allowed = true,
                .remaining_tokens = @intCast(slot.tokens_milli / 1000),
                .tier = tier,
            };
        }

        slot.throttled_count +|= 1;
        _ = self.throttled_total.fetchAdd(1, .acq_rel);
        _ = self.tier_throttled[@backingInt(tier)].fetchAdd(1, .acq_rel);
        return .{
            .allowed = false,
            .remaining_tokens = @intCast(slot.tokens_milli / 1000),
            .tier = tier,
        };
    }

    /// Update and return the SendQ shedding level for `key` using configured hysteresis.
    pub fn shedLevel(self: *Governor, key: u64, queued_bytes: usize, max_bytes: usize) ShedLevel {
        const idx = slotIndex(key);
        const slot = &self.slots[idx];

        lockSpin(&slot.mutex);
        defer slot.mutex.unlock();

        if (!slot.occupied or slot.key != key) {
            const was_occupied = slot.occupied;
            slot.reset();
            slot.occupied = true;
            slot.key = key;
            if (!was_occupied) _ = self.active_slots_count.fetchAdd(1, .acq_rel);
        }

        const next = classifyConnectionShedHysteresis(
            slot.shed_level,
            queued_bytes,
            max_bytes,
            self.config.hysteresis_permille,
        );
        if (next != slot.shed_level) {
            slot.shed_level = next;
            _ = self.shed_transitions.fetchAdd(1, .acq_rel);
        }
        return next;
    }

    /// Total throttled admissions across all slots.
    pub fn throttledCount(self: *const Governor) u64 {
        return self.throttled_total.load(.acquire);
    }

    /// Per-slot throttled admissions for `key` (0 if evicted or unseen).
    pub fn slotThrottledCount(self: *Governor, key: u64) u64 {
        const idx = slotIndex(key);
        const slot = &self.slots[idx];
        lockSpin(&slot.mutex);
        defer slot.mutex.unlock();
        if (!slot.occupied or slot.key != key) return 0;
        return slot.throttled_count;
    }

    /// Capture a lock-free atomic snapshot of governor counters.
    pub fn snapshot(self: *const Governor) Snapshot {
        var tier_adm: [tier_count]u64 = undefined;
        var tier_thr: [tier_count]u64 = undefined;
        for (0..tier_count) |i| {
            tier_adm[i] = self.tier_admitted[i].load(.acquire);
            tier_thr[i] = self.tier_throttled[i].load(.acquire);
        }
        return .{
            .admitted_total = self.admitted_total.load(.acquire),
            .throttled_total = self.throttled_total.load(.acquire),
            .shed_transitions = self.shed_transitions.load(.acquire),
            .tier_admitted = tier_adm,
            .tier_throttled = tier_thr,
            .active_slots = self.active_slots_count.load(.acquire),
        };
    }

    /// Clear all slots and reset every counter back to zero.
    pub fn reset(self: *Governor) void {
        for (&self.slots) |*slot| {
            lockSpin(&slot.mutex);
            slot.reset();
            slot.mutex.unlock();
        }
        self.admitted_total.store(0, .release);
        self.throttled_total.store(0, .release);
        self.shed_transitions.store(0, .release);
        self.active_slots_count.store(0, .release);
        for (0..tier_count) |i| {
            self.tier_admitted[i].store(0, .release);
            self.tier_throttled[i].store(0, .release);
        }
    }
};

// ============================================================================
// Unit Tests
// ============================================================================

test "rate_budget_governor: tierFor resolves strict privilege precedence" {
    const testing = std.testing;
    try testing.expectEqual(Tier.unregistered, tierFor(false, false, false, false));
    try testing.expectEqual(Tier.registered, tierFor(true, false, false, false));
    try testing.expectEqual(Tier.verified, tierFor(true, true, false, false));
    try testing.expectEqual(Tier.verified, tierFor(false, true, false, false));
    try testing.expectEqual(Tier.channel_op, tierFor(true, true, true, false));
    try testing.expectEqual(Tier.oper, tierFor(false, false, false, true));
    try testing.expectEqual(Tier.oper, tierFor(true, true, true, true));
}

test "rate_budget_governor: token refill vs burst capacity across tiers" {
    const testing = std.testing;
    var gov = Governor.init(.{});

    // Unregistered default burst=8, refill=2/sec
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        try testing.expect(gov.admit(101, .unregistered, 1, 1_000));
    }
    try testing.expect(!gov.admit(101, .unregistered, 1, 1_000));
    try testing.expectEqual(@as(u64, 1), gov.throttledCount());
    try testing.expectEqual(@as(u64, 1), gov.slotThrottledCount(101));

    // After 500ms at 2/sec -> 1 token refilled
    try testing.expect(gov.admit(101, .unregistered, 1, 1_500));
    try testing.expect(!gov.admit(101, .unregistered, 1, 1_500));

    // Long idle clamps at burst capacity (8), never exceeds it
    const res = gov.admitDetailed(101, .unregistered, 1, 100_000);
    try testing.expect(res.allowed);
    try testing.expectEqual(@as(u32, 7), res.remaining_tokens);

    // Oper tier has much higher burst (200)
    try testing.expect(gov.admit(202, .oper, 150, 1_000));
    const oper_left = gov.admitDetailed(202, .oper, 50, 1_000);
    try testing.expect(oper_left.allowed);
    try testing.expectEqual(@as(u32, 0), oper_left.remaining_tokens);
    try testing.expect(!gov.admit(202, .oper, 1, 1_000));

    const snap = gov.snapshot();
    try testing.expectEqual(@as(u64, 12), snap.admitted_total);
    try testing.expectEqual(@as(u64, 3), snap.throttled_total);
    try testing.expectEqual(@as(usize, 2), snap.active_slots);

    gov.reset();
    const after_reset = gov.snapshot();
    try testing.expectEqual(@as(u64, 0), after_reset.admitted_total);
    try testing.expectEqual(@as(u64, 0), after_reset.throttled_total);
    try testing.expectEqual(@as(usize, 0), after_reset.active_slots);
}

test "rate_budget_governor: classifyConnectionShed and SendQ hysteresis" {
    const testing = std.testing;
    try testing.expectEqual(ShedLevel.none, classifyConnectionShed(0, 1000));
    try testing.expectEqual(ShedLevel.none, classifyConnectionShed(499, 1000));
    try testing.expectEqual(ShedLevel.advisory, classifyConnectionShed(500, 1000));
    try testing.expectEqual(ShedLevel.defer_bulk, classifyConnectionShed(700, 1000));
    try testing.expectEqual(ShedLevel.drop_optional, classifyConnectionShed(850, 1000));
    try testing.expectEqual(ShedLevel.critical, classifyConnectionShed(950, 1000));
    try testing.expectEqual(ShedLevel.critical, classifyConnectionShed(10, 0));
    try testing.expectEqual(ShedLevel.none, classifyConnectionShed(0, 0));

    var gov = Governor.init(.{ .hysteresis_permille = 50 });
    // Escalate to drop_optional at 860/1000 (86%)
    try testing.expectEqual(ShedLevel.drop_optional, gov.shedLevel(77, 860, 1000));
    // Drop slightly to 810/1000 (81%): still above 85% - 5% = 80%, stays drop_optional!
    try testing.expectEqual(ShedLevel.drop_optional, gov.shedLevel(77, 810, 1000));
    // Drop to 790/1000 (79%): below 80% exit floor, de-escalates to defer_bulk
    try testing.expectEqual(ShedLevel.defer_bulk, gov.shedLevel(77, 790, 1000));
    // Escalate straight to critical at 960/1000
    try testing.expectEqual(ShedLevel.critical, gov.shedLevel(77, 960, 1000));
    // Drop to 400/1000 (40%): below 45%, returns to none
    try testing.expectEqual(ShedLevel.none, gov.shedLevel(77, 400, 1000));
    try testing.expectEqual(@as(u64, 4), gov.snapshot().shed_transitions);
}

test "rate_budget_governor: concurrent access remains consistent and leak-free" {
    const testing = std.testing;
    var gov = Governor.init(.{});

    const Worker = struct {
        fn run(g: *Governor, worker_id: u64) void {
            var step: usize = 0;
            while (step < 64) : (step += 1) {
                const key = worker_id * 100 + (step % 4);
                _ = g.admit(key, .registered, 1, @intCast(1_000 + step * 50));
                _ = g.shedLevel(key, (step * 17) % 1000, 1000);
            }
        }
    };

    var threads: [4]std.Thread = undefined;
    for (&threads, 0..) |*t, idx| {
        t.* = try std.Thread.spawn(.{}, Worker.run, .{ &gov, @as(u64, idx + 1) });
    }
    for (&threads) |*t| t.join();

    const snap = gov.snapshot();
    try testing.expectEqual(@as(u64, 4 * 64), snap.admitted_total + snap.throttled_total);
}
