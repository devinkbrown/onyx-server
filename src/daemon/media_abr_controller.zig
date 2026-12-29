// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stateful per-receiver simulcast ABR controller and feedback abuse governor.
//!
//! Roadmap items C03 & C07:
//!   * C03: Stable per-receiver simulcast layer selection with bandwidth
//!     hysteresis (`simulcast_select.selectStable`) plus post-downgrade upgrade
//!     dwell time so bandwidth oscillation cannot trigger layer-switch storms.
//!   * C07: Per-receiver keyframe cooldown and ABR report rate-limiting so
//!     malicious or buggy receivers cannot force unbounded encoder keyframes or
//!     SFU control work.
//!
//! Kept deliberately outside `media_room.Quality` so Helix snapshot wire
//! formats remain unchanged.

const std = @import("std");
const simulcast_select = @import("../substrate/simulcast_select.zig");
const undertow_media = @import("../substrate/undertow/media.zig");

pub const Policy = struct {
    hysteresis_bps: u32 = 50_000,
    upgrade_dwell_ms: i64 = 2_000,
    keyframe_cooldown_ms: i64 = 1_500,
    min_report_interval_ms: i64 = 250,
    max_receivers: usize = 4_096,
};

pub const ReceiverState = struct {
    current: ?simulcast_select.Selection = null,
    last_report_ms: i64 = 0,
    last_downgrade_ms: i64 = 0,
    last_keyframe_ms: i64 = 0,
    suppressed_keyframes: u32 = 0,
    suppressed_upgrades: u32 = 0,
    rate_limited_reports: u32 = 0,
};

pub const Evaluation = struct {
    selection: simulcast_select.Selection,
    request_keyframe: bool,
    keyframe_suppressed: bool,
    upgrade_held_by_dwell: bool,
    rate_limited: bool,
};

pub const Controller = struct {
    allocator: std.mem.Allocator,
    policy: Policy,
    receivers: std.StringHashMapUnmanaged(ReceiverState) = .empty,
    total_keyframes_suppressed: u64 = 0,
    total_upgrades_held: u64 = 0,
    total_rate_limited: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, policy: Policy) Controller {
        return .{
            .allocator = allocator,
            .policy = policy,
        };
    }

    pub fn deinit(self: *Controller) void {
        var it = self.receivers.keyIterator();
        while (it.next()) |key| self.allocator.free(key.*);
        self.receivers.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn count(self: *const Controller) usize {
        return self.receivers.count();
    }

    pub fn stateOf(self: *const Controller, channel: []const u8, nick: []const u8) ?ReceiverState {
        var stack_buf: [512]u8 = undefined;
        const lookup = formatKeyBuf(&stack_buf, channel, nick) orelse return null;
        return self.receivers.get(lookup);
    }

    pub fn removeParticipant(self: *Controller, channel: []const u8, nick: []const u8) void {
        var stack_buf: [512]u8 = undefined;
        const lookup = formatKeyBuf(&stack_buf, channel, nick) orelse return;
        if (self.receivers.fetchRemove(lookup)) |kv| {
            self.allocator.free(kv.key);
        }
    }

    pub fn removeChannel(self: *Controller, channel: []const u8) void {
        if (self.receivers.count() == 0) return;
        var prefix_buf: [256]u8 = undefined;
        if (channel.len + 1 > prefix_buf.len) return;
        for (channel, 0..) |c, i| prefix_buf[i] = std.ascii.toLower(c);
        prefix_buf[channel.len] = 0;
        const prefix = prefix_buf[0 .. channel.len + 1];

        // Stack-batched removal: strictly allocation-free and infallible even
        // under complete OOM so departing channels never leak receiver entries.
        while (true) {
            var batch: [32][]const u8 = undefined;
            var count_found: usize = 0;
            var it = self.receivers.keyIterator();
            while (it.next()) |key| {
                if (std.mem.startsWith(u8, key.*, prefix)) {
                    batch[count_found] = key.*;
                    count_found += 1;
                    if (count_found == batch.len) break;
                }
            }
            if (count_found == 0) break;
            for (batch[0..count_found]) |key| {
                if (self.receivers.fetchRemove(key)) |kv| self.allocator.free(kv.key);
            }
        }
    }

    pub fn evaluate(
        self: *Controller,
        layers: []const simulcast_select.Layer,
        channel: []const u8,
        nick: []const u8,
        hint: undertow_media.AbrHint,
        now_ms: i64,
    ) (std.mem.Allocator.Error || simulcast_select.Error)!Evaluation {
        const target_bps = if (hint.action == .pause)
            (try simulcast_select.select(layers, 0)).bitrate_bps
        else
            targetBps(hint.target_bitrate_kbps);

        const state = try self.ensureReceiver(channel, nick, now_ms);

        // Clamp stale timestamps on backward clock jumps so a step-back never
        // permanently locks out rate limits, upgrades, or keyframe requests.
        if (now_ms < state.last_report_ms) state.last_report_ms = now_ms;
        if (now_ms < state.last_downgrade_ms) state.last_downgrade_ms = now_ms;
        if (now_ms < state.last_keyframe_ms) state.last_keyframe_ms = now_ms;

        // Rate-limit non-emergency report spam before doing upgrade transitions
        // or admitting keyframes. Downgrades and pauses bypass the rate limit
        // so congestion safety reacts immediately.
        const is_emergency_drop = hint.action == .pause or hint.action == .decrease;
        if (state.current) |curr| {
            if (!is_emergency_drop and
                self.policy.min_report_interval_ms > 0 and
                now_ms >= state.last_report_ms and
                now_ms - state.last_report_ms < self.policy.min_report_interval_ms)
            {
                state.rate_limited_reports +|= 1;
                self.total_rate_limited +|= 1;
                const kf_suppressed = hint.request_keyframe;
                if (kf_suppressed) {
                    state.suppressed_keyframes +|= 1;
                    self.total_keyframes_suppressed +|= 1;
                }
                return .{
                    .selection = curr,
                    .request_keyframe = false,
                    .keyframe_suppressed = kf_suppressed,
                    .upgrade_held_by_dwell = false,
                    .rate_limited = true,
                };
            }
        }

        const candidate = try simulcast_select.selectStable(
            layers,
            target_bps,
            state.current,
            self.policy.hysteresis_bps,
        );

        var final_sel = candidate;
        var upgrade_held = false;
        if (state.current) |curr| {
            if (candidate.bitrate_bps > curr.bitrate_bps and
                state.last_downgrade_ms != 0 and
                now_ms >= state.last_downgrade_ms and
                now_ms - state.last_downgrade_ms < self.policy.upgrade_dwell_ms)
            {
                final_sel = curr;
                upgrade_held = true;
                state.suppressed_upgrades +|= 1;
                self.total_upgrades_held +|= 1;
            } else if (final_sel.bitrate_bps < curr.bitrate_bps) {
                state.last_downgrade_ms = now_ms;
            }
        }

        var allow_keyframe = false;
        var kf_suppressed = false;
        if (hint.request_keyframe) {
            if (state.last_keyframe_ms == 0 or
                (now_ms >= state.last_keyframe_ms and now_ms - state.last_keyframe_ms >= self.policy.keyframe_cooldown_ms))
            {
                allow_keyframe = true;
                state.last_keyframe_ms = now_ms;
            } else {
                kf_suppressed = true;
                state.suppressed_keyframes +|= 1;
                self.total_keyframes_suppressed +|= 1;
            }
        }

        state.current = final_sel;
        state.last_report_ms = now_ms;

        return .{
            .selection = final_sel,
            .request_keyframe = allow_keyframe,
            .keyframe_suppressed = kf_suppressed,
            .upgrade_held_by_dwell = upgrade_held,
            .rate_limited = false,
        };
    }

    fn ensureReceiver(self: *Controller, channel: []const u8, nick: []const u8, now_ms: i64) !*ReceiverState {
        var stack_buf: [512]u8 = undefined;
        if (formatKeyBuf(&stack_buf, channel, nick)) |lookup| {
            if (self.receivers.getPtr(lookup)) |existing| return existing;
        }
        const key = try allocKey(self.allocator, channel, nick);
        errdefer self.allocator.free(key);
        if (self.receivers.getPtr(key)) |existing| {
            self.allocator.free(key);
            return existing;
        }
        if (self.policy.max_receivers > 0 and self.receivers.count() >= self.policy.max_receivers) {
            self.evictOldest();
        }
        if (self.policy.max_receivers == 0) return error.OutOfMemory;
        try self.receivers.put(self.allocator, key, .{ .last_report_ms = now_ms });
        return self.receivers.getPtr(key).?;
    }

    fn evictOldest(self: *Controller) void {
        var oldest_key: ?[]const u8 = null;
        var oldest_ts: i64 = std.math.maxInt(i64);
        var it = self.receivers.iterator();
        while (it.next()) |entry| {
            if (oldest_key == null or entry.value_ptr.last_report_ms < oldest_ts) {
                oldest_key = entry.key_ptr.*;
                oldest_ts = entry.value_ptr.last_report_ms;
            }
        }
        if (oldest_key) |k| {
            if (self.receivers.fetchRemove(k)) |kv| self.allocator.free(kv.key);
        }
    }
};

fn targetBps(target_kbps: u32) u32 {
    const bps = @as(u64, target_kbps) * 1000;
    return if (bps > std.math.maxInt(u32)) std.math.maxInt(u32) else @intCast(bps);
}

fn formatKeyBuf(buf: []u8, channel: []const u8, nick: []const u8) ?[]const u8 {
    const needed = channel.len + 1 + nick.len;
    if (needed > buf.len) return null;
    for (channel, 0..) |c, i| buf[i] = std.ascii.toLower(c);
    buf[channel.len] = 0;
    for (nick, 0..) |c, i| buf[channel.len + 1 + i] = std.ascii.toLower(c);
    return buf[0..needed];
}

fn allocKey(allocator: std.mem.Allocator, channel: []const u8, nick: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, channel.len + 1 + nick.len);
    for (channel, 0..) |c, i| out[i] = std.ascii.toLower(c);
    out[channel.len] = 0;
    for (nick, 0..) |c, i| out[channel.len + 1 + i] = std.ascii.toLower(c);
    return out;
}

// ============================================================================
// Unit tests (sandbox-safe)
// ============================================================================

const test_layers = [_]simulcast_select.Layer{
    .{ .spatial = 0, .temporal = 0, .bitrate_bps = 150_000 },
    .{ .spatial = 1, .temporal = 0, .bitrate_bps = 500_000 },
    .{ .spatial = 2, .temporal = 0, .bitrate_bps = 1_200_000 },
};

test "media_abr: hysteresis prevents oscillation and enforces upgrade dwell after downgrade" {
    var ctrl = Controller.init(std.testing.allocator, .{});
    defer ctrl.deinit();

    // Initial good bandwidth -> spatial 1 (500 kbps).
    const e1 = try ctrl.evaluate(&test_layers, "#call", "Alice", .{
        .action = .hold,
        .target_bitrate_kbps = 700,
        .fec_level = 0,
        .request_keyframe = false,
    }, 1_000);
    try std.testing.expectEqual(@as(u8, 1), e1.selection.spatial);

    // Slight bump to 1220 kbps (< 1200 + 50 hysteresis) stays on spatial 1.
    const e2 = try ctrl.evaluate(&test_layers, "#call", "Alice", .{
        .action = .increase,
        .target_bitrate_kbps = 1_220,
        .fec_level = 0,
        .request_keyframe = false,
    }, 1_500);
    try std.testing.expectEqual(@as(u8, 1), e2.selection.spatial);

    // Congestion drops to 200 kbps -> immediate downgrade to spatial 0.
    const e3 = try ctrl.evaluate(&test_layers, "#call", "Alice", .{
        .action = .decrease,
        .target_bitrate_kbps = 200,
        .fec_level = 1,
        .request_keyframe = false,
    }, 2_000);
    try std.testing.expectEqual(@as(u8, 0), e3.selection.spatial);

    // Recovery 500 ms later (< 2000 ms dwell) -> held at spatial 0 despite 800 kbps.
    const e4 = try ctrl.evaluate(&test_layers, "#call", "Alice", .{
        .action = .increase,
        .target_bitrate_kbps = 800,
        .fec_level = 0,
        .request_keyframe = false,
    }, 2_500);
    try std.testing.expectEqual(@as(u8, 0), e4.selection.spatial);
    try std.testing.expect(e4.upgrade_held_by_dwell);

    // After dwell window (t = 4000 ms) -> upgrade to spatial 1 succeeds.
    const e5 = try ctrl.evaluate(&test_layers, "#call", "Alice", .{
        .action = .increase,
        .target_bitrate_kbps = 800,
        .fec_level = 0,
        .request_keyframe = false,
    }, 4_000);
    try std.testing.expectEqual(@as(u8, 1), e5.selection.spatial);
    try std.testing.expect(!e5.upgrade_held_by_dwell);
}

test "media_abr: keyframe cooldown and report rate-limiting bound abuse" {
    var ctrl = Controller.init(std.testing.allocator, .{});
    defer ctrl.deinit();

    // First keyframe request is admitted.
    const e1 = try ctrl.evaluate(&test_layers, "#call", "bob", .{
        .action = .decrease,
        .target_bitrate_kbps = 400,
        .fec_level = 1,
        .request_keyframe = true,
    }, 10_000);
    try std.testing.expect(e1.request_keyframe);
    try std.testing.expect(!e1.keyframe_suppressed);

    // Spam report 50 ms later is rate-limited and keyframe is suppressed.
    const e2 = try ctrl.evaluate(&test_layers, "#call", "bob", .{
        .action = .hold,
        .target_bitrate_kbps = 400,
        .fec_level = 1,
        .request_keyframe = true,
    }, 10_050);
    try std.testing.expect(e2.rate_limited);
    try std.testing.expect(!e2.request_keyframe);
    try std.testing.expect(e2.keyframe_suppressed);

    // Report 500 ms later passes report rate limit, but keyframe still inside 1500 ms cooldown.
    const e3 = try ctrl.evaluate(&test_layers, "#call", "bob", .{
        .action = .decrease,
        .target_bitrate_kbps = 300,
        .fec_level = 1,
        .request_keyframe = true,
    }, 10_500);
    try std.testing.expect(!e3.rate_limited);
    try std.testing.expect(!e3.request_keyframe);
    try std.testing.expect(e3.keyframe_suppressed);

    // After 1500 ms cooldown -> keyframe admitted again.
    const e4 = try ctrl.evaluate(&test_layers, "#call", "bob", .{
        .action = .decrease,
        .target_bitrate_kbps = 300,
        .fec_level = 1,
        .request_keyframe = true,
    }, 11_500);
    try std.testing.expect(e4.request_keyframe);
    try std.testing.expect(!e4.keyframe_suppressed);
    try std.testing.expectEqual(@as(u64, 2), ctrl.total_keyframes_suppressed);
    try std.testing.expectEqual(@as(u64, 1), ctrl.total_rate_limited);
}

test "media_abr: bounded receiver capacity and case-insensitive participant/channel removal" {
    var ctrl = Controller.init(std.testing.allocator, .{ .max_receivers = 2 });
    defer ctrl.deinit();

    const hint = undertow_media.AbrHint{
        .action = .hold,
        .target_bitrate_kbps = 600,
        .fec_level = 0,
        .request_keyframe = false,
    };
    _ = try ctrl.evaluate(&test_layers, "#RoomA", "Alice", hint, 100);
    _ = try ctrl.evaluate(&test_layers, "#RoomA", "Bob", hint, 200);
    _ = try ctrl.evaluate(&test_layers, "#RoomB", "Carol", hint, 300);

    // Oldest (Alice @ 100) evicted to preserve cap=2.
    try std.testing.expectEqual(@as(usize, 2), ctrl.count());
    try std.testing.expect(ctrl.stateOf("#rooma", "alice") == null);
    try std.testing.expect(ctrl.stateOf("#ROOMA", "BOB") != null);

    ctrl.removeParticipant("#rooma", "BOB");
    try std.testing.expectEqual(@as(usize, 1), ctrl.count());
    ctrl.removeChannel("#roomb");
    try std.testing.expectEqual(@as(usize, 0), ctrl.count());
}

test "media_abr: removeChannel is infallible under OOM and handles clock step-back" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const alloc = failing.allocator();
    var ctrl = Controller.init(alloc, .{ .max_receivers = 64 });
    defer ctrl.deinit();

    const hint = undertow_media.AbrHint{
        .action = .hold,
        .target_bitrate_kbps = 700,
        .fec_level = 0,
        .request_keyframe = false,
    };
    var nick_buf: [16]u8 = undefined;
    for (0..45) |i| {
        const nick = try std.fmt.bufPrint(&nick_buf, "u{d}", .{i});
        _ = try ctrl.evaluate(&test_layers, "#BigRoom", nick, hint, 5_000 + @as(i64, @intCast(i)));
    }
    _ = try ctrl.evaluate(&test_layers, "#Other", "stay", hint, 6_000);
    try std.testing.expectEqual(@as(usize, 46), ctrl.count());

    // Refuse every allocation while removing >32 participants (multiple stack batches).
    failing.fail_index = failing.alloc_index;
    ctrl.removeChannel("#bigroom");
    try std.testing.expectEqual(@as(usize, 1), ctrl.count());
    try std.testing.expect(ctrl.stateOf("#other", "stay") != null);
    failing.fail_index = std.math.maxInt(usize);

    // Clock step-back must not freeze upgrade dwell or keyframe cooldown.
    _ = try ctrl.evaluate(&test_layers, "#clock", "alice", .{
        .action = .hold,
        .target_bitrate_kbps = 1_500,
        .fec_level = 0,
        .request_keyframe = false,
    }, 49_000);
    _ = try ctrl.evaluate(&test_layers, "#clock", "alice", .{
        .action = .decrease,
        .target_bitrate_kbps = 200,
        .fec_level = 0,
        .request_keyframe = true,
    }, 50_000);
    const after_jump = try ctrl.evaluate(&test_layers, "#clock", "alice", .{
        .action = .increase,
        .target_bitrate_kbps = 1_500,
        .fec_level = 0,
        .request_keyframe = true,
    }, 10_000);
    try std.testing.expect(after_jump.rate_limited);
    try std.testing.expectEqual(@as(u8, 0), after_jump.selection.spatial);
    try std.testing.expect(after_jump.keyframe_suppressed);
    const after_rl = try ctrl.evaluate(&test_layers, "#clock", "alice", .{
        .action = .increase,
        .target_bitrate_kbps = 1_500,
        .fec_level = 0,
        .request_keyframe = true,
    }, 10_300);
    try std.testing.expect(!after_rl.rate_limited);
    try std.testing.expect(after_rl.upgrade_held_by_dwell);
    try std.testing.expect(after_rl.keyframe_suppressed);
    const after_dwell = try ctrl.evaluate(&test_layers, "#clock", "alice", .{
        .action = .increase,
        .target_bitrate_kbps = 1_500,
        .fec_level = 0,
        .request_keyframe = true,
    }, 12_500);
    try std.testing.expectEqual(@as(u8, 2), after_dwell.selection.spatial);
    try std.testing.expect(!after_dwell.upgrade_held_by_dwell);
    try std.testing.expect(after_dwell.request_keyframe);
}

test "media_abr: evaluate is leak-free under checkAllAllocationFailures" {
    const Run = struct {
        fn f(alloc: std.mem.Allocator) !void {
            var ctrl = Controller.init(alloc, .{ .max_receivers = 4 });
            defer ctrl.deinit();
            const hint = undertow_media.AbrHint{
                .action = .hold,
                .target_bitrate_kbps = 800,
                .fec_level = 0,
                .request_keyframe = true,
            };
            _ = try ctrl.evaluate(&test_layers, "#oom", "a", hint, 1_000);
            _ = try ctrl.evaluate(&test_layers, "#oom", "b", hint, 1_500);
            ctrl.removeChannel("#oom");
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Run.f, .{});
}

test "media_abr: 2000-cycle churn endurance bounds receivers, keyframes, and upgrades" {
    var ctrl = Controller.init(std.testing.allocator, .{
        .hysteresis_bps = 50_000,
        .upgrade_dwell_ms = 2_000,
        .keyframe_cooldown_ms = 1_500,
        .min_report_interval_ms = 250,
        .max_receivers = 16,
    });
    defer ctrl.deinit();

    var now_ms: i64 = 1_000;
    var keyframes_admitted: u64 = 0;
    var nick_buf: [16]u8 = undefined;
    for (0..2_000) |step| {
        const idx: usize = if (step % 29 == 0) 16 + (step % 8) else step % 12;
        const nick = try std.fmt.bufPrint(&nick_buf, "p{d}", .{idx});
        const osc_kbps: u32 = if ((step / 12) % 2 == 0) 200 else 1_400;
        const ev = try ctrl.evaluate(&test_layers, "#endurance", nick, .{
            .action = if ((step / 12) % 2 == 0) .decrease else .increase,
            .target_bitrate_kbps = osc_kbps,
            .fec_level = 0,
            .request_keyframe = true,
        }, now_ms);
        if (ev.request_keyframe) keyframes_admitted += 1;
        if (step % 97 == 0) ctrl.removeParticipant("#endurance", nick);
        try std.testing.expect(ctrl.count() <= 16);
        now_ms += 40;
    }
    try std.testing.expect(ctrl.total_keyframes_suppressed > 0);
    try std.testing.expect(ctrl.total_upgrades_held > 0);
    try std.testing.expect(keyframes_admitted < 2_000);
    ctrl.removeChannel("#endurance");
    try std.testing.expectEqual(@as(usize, 0), ctrl.count());
}
