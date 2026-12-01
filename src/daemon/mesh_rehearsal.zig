// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Non-mutating mesh topology audit, partition/loss simulation, drain
//! readiness planner, and capacity budget audit (`MESH REHEARSE`) (M01, M05,
//! M10, M12).
//!
//! Pure deterministic simulation and grading logic runs allocation-free so it
//! can be unit-tested in Debug and ReleaseSafe modes and invoked safely from
//! the live operator command path without touching active peer links, sockets,
//! or Helix state.

const std = @import("std");
const relay_v2_outbox = @import("relay_v2_outbox.zig");

pub const RedundancyGrade = enum {
    redundant,
    minimal,
    degraded,
    isolated,

    pub fn label(self: RedundancyGrade) []const u8 {
        return @tagName(self);
    }
};

pub const TopologyInput = struct {
    peers_up: usize = 0,
    peers_total: usize = 0,
    secured_links: usize = 0,
    plaintext_links: usize = 0,
    quorum: bool = true,
    partitioned: bool = false,
};

pub const TopologyAudit = struct {
    grade: RedundancyGrade,
    quorum_margin: i64,
    spof_risk: bool,
    unsecured_links_present: bool,
};

fn requiredRemoteForQuorum(peers_total: usize) usize {
    if (peers_total == 0) return 0;
    // Cluster size includes this local node (+1): majority requires
    // ((peers_total + 1) / 2) + 1 total nodes, so subtract self (1).
    return (peers_total + 1) / 2;
}

/// Evaluate live mesh connectivity redundancy, quorum margin, and security posture (M01).
pub fn auditTopology(input: TopologyInput) TopologyAudit {
    const required_up = requiredRemoteForQuorum(input.peers_total);
    const margin: i64 = @as(i64, @intCast(input.peers_up)) - @as(i64, @intCast(required_up));
    const spof = input.peers_total >= 2 and input.peers_up <= 1;
    const grade: RedundancyGrade = if (input.peers_total == 0 or input.peers_up == 0 and input.peers_total > 0)
        .isolated
    else if (input.partitioned or !input.quorum)
        .degraded
    else if (input.peers_up >= 2 and margin >= 1)
        .redundant
    else
        .minimal;
    return .{
        .grade = grade,
        .quorum_margin = margin,
        .spof_risk = spof,
        .unsecured_links_present = input.plaintext_links > 0,
    };
}

pub const LossRisk = enum {
    safe,
    degraded,
    quorum_lost,

    pub fn label(self: LossRisk) []const u8 {
        return @tagName(self);
    }
};

pub const LossSimulationInput = struct {
    peers_up: usize = 0,
    peers_total: usize = 0,
    pending_outbox: usize = 0,
    drop_pct: u8 = 0,
    peers_lost: usize = 0,
};

pub const LossSimulationReport = struct {
    surviving_peers: usize,
    quorum_survives: bool,
    retry_multiplier_x10: u32,
    estimated_requeued: usize,
    risk: LossRisk,
};

/// Simulate link drop / packet loss without altering live sockets or outbox state (M05).
pub fn simulateLoss(input: LossSimulationInput) LossSimulationReport {
    const clamped_drop: u32 = @min(input.drop_pct, 99);
    const surviving = input.peers_up -| input.peers_lost;
    const required_peers = requiredRemoteForQuorum(input.peers_total);
    const quorum_ok = if (input.peers_total == 0) true else surviving >= required_peers;
    // Expected delivery attempts = 1 / (1 - p), scaled by 10x for integer arithmetic.
    const denom: u32 = 100 - clamped_drop;
    const mult_x10: u32 = @min(@as(u32, 100), (@as(u32, 1000) + denom - 1) / denom);
    const requeued = (input.pending_outbox * @as(usize, clamped_drop)) / 100;
    const risk: LossRisk = if (!quorum_ok)
        .quorum_lost
    else if (clamped_drop >= 10 or input.peers_lost > 0)
        .degraded
    else
        .safe;
    return .{
        .surviving_peers = surviving,
        .quorum_survives = quorum_ok,
        .retry_multiplier_x10 = mult_x10,
        .estimated_requeued = requeued,
        .risk = risk,
    };
}

pub const DrainReadiness = enum {
    ready,
    caution,
    blocked,

    pub fn label(self: DrainReadiness) []const u8 {
        return @tagName(self);
    }
};

pub const DrainReadinessInput = struct {
    active_clients: usize = 0,
    active_media_rooms: usize = 0,
    pending_outbox: usize = 0,
    partitioned: bool = false,
    quorum: bool = true,
    drain_rate_per_sec: u32 = 250,
};

pub const DrainPlan = struct {
    readiness: DrainReadiness,
    estimated_secs: u64,
    blocker: []const u8,
};

/// Compute pre-Helix / maintenance drain readiness and estimated drain duration (M10).
pub fn planDrain(input: DrainReadinessInput) DrainPlan {
    const rate: u64 = @max(@as(u64, 1), input.drain_rate_per_sec);
    const est: u64 = if (input.active_clients == 0) 0 else (@as(u64, input.active_clients) + rate - 1) / rate;
    if (input.partitioned or !input.quorum) {
        return .{ .readiness = .blocked, .estimated_secs = est, .blocker = "no_quorum" };
    }
    if (input.active_media_rooms > 0 or input.pending_outbox > 256) {
        return .{
            .readiness = .caution,
            .estimated_secs = est,
            .blocker = if (input.active_media_rooms > 0) "active_media_calls" else "pending_outbox",
        };
    }
    return .{ .readiness = .ready, .estimated_secs = est, .blocker = "none" };
}

pub const BudgetHealth = enum {
    ok,
    warn,
    critical,

    pub fn label(self: BudgetHealth) []const u8 {
        return @tagName(self);
    }
};

pub const BudgetInput = struct {
    active_clients: usize = 0,
    max_clients: usize = 1024,
    pending_outbox: usize = 0,
    outbox_cap: usize = relay_v2_outbox.default_max_entries,
    active_media_rooms: usize = 0,
    sendq_cap_bytes: usize = 1 << 20,
};

pub const BudgetAudit = struct {
    status: BudgetHealth,
    client_pct: u8,
    outbox_pct: u8,
};

/// Audit local server & mesh capacity headroom against configured bounds (M12).
pub fn auditBudgets(input: BudgetInput) BudgetAudit {
    const cli_cap: usize = @max(@as(usize, 1), input.max_clients);
    const ob_cap: usize = @max(@as(usize, 1), input.outbox_cap);
    const c_pct: u8 = @intCast(@min(@as(usize, 100), (input.active_clients * 100) / cli_cap));
    const o_pct: u8 = @intCast(@min(@as(usize, 100), (input.pending_outbox * 100) / ob_cap));
    const status: BudgetHealth = if (c_pct >= 90 or o_pct >= 85)
        .critical
    else if (c_pct >= 70 or o_pct >= 50)
        .warn
    else
        .ok;
    return .{
        .status = status,
        .client_pct = c_pct,
        .outbox_pct = o_pct,
    };
}

fn parseOptUint(comptime T: type, params: []const []const u8, prefix: []const u8) ?T {
    for (params) |p| {
        if (std.mem.startsWith(u8, p, prefix)) {
            return std.fmt.parseInt(T, p[prefix.len..], 10) catch return null;
        }
    }
    return null;
}

/// Dispatch `MESH REHEARSE <TOPOLOGY|LOSS|DRAIN|BUDGETS>` (oper-gated by `MESH`).
pub fn handleCommand(self: anytype, conn: anytype, parsed: anytype) !void {
    const params = parsed.paramSlice();
    const sub = if (params.len >= 2) params[1] else "TOPOLOGY";
    const trailing = if (params.len >= 3) params[2..] else &.{};
    const health = self.currentNodeHealth();
    const snap = self.mesh_operational_snapshot;
    var buf: [384]u8 = undefined;

    if (std.ascii.eqlIgnoreCase(sub, "TOPOLOGY")) {
        const res = auditTopology(.{
            .peers_up = health.mesh_peers_up,
            .peers_total = health.mesh_peers_total,
            .secured_links = if (snap.valid) @intCast(snap.status.secured orelse 0) else 0,
            .plaintext_links = if (snap.valid) @intCast(snap.status.plaintext orelse 0) else 0,
            .quorum = health.mesh_quorum,
            .partitioned = health.mesh_partitioned,
        });
        const line = std.fmt.bufPrint(&buf, "MESH REHEARSE TOPOLOGY grade={s} up={d} total={d} margin={d} spof={s} unsecured={s}", .{
            res.grade.label(),
            health.mesh_peers_up,
            health.mesh_peers_total,
            res.quorum_margin,
            if (res.spof_risk) "true" else "false",
            if (res.unsecured_links_present) "true" else "false",
        }) catch return;
        try self.noticeTo(conn, line);
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "LOSS")) {
        const res = simulateLoss(.{
            .peers_up = health.mesh_peers_up,
            .peers_total = health.mesh_peers_total,
            .pending_outbox = self.relay_v2_outbox.len(),
            .drop_pct = parseOptUint(u8, trailing, "drop=") orelse 15,
            .peers_lost = parseOptUint(usize, trailing, "peers_lost=") orelse 0,
        });
        const line = std.fmt.bufPrint(&buf, "MESH REHEARSE LOSS risk={s} surviving={d} quorum={s} retry_x10={d} requeued={d}", .{
            res.risk.label(),
            res.surviving_peers,
            if (res.quorum_survives) "true" else "false",
            res.retry_multiplier_x10,
            res.estimated_requeued,
        }) catch return;
        try self.noticeTo(conn, line);
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "DRAIN")) {
        const active_clients: usize = @intCast(@max(@as(i64, 0), self.stats.connections_active.load(.acquire)));
        const res = planDrain(.{
            .active_clients = active_clients,
            .active_media_rooms = self.media_rooms.rooms.count(),
            .pending_outbox = self.relay_v2_outbox.len(),
            .partitioned = health.mesh_partitioned,
            .quorum = health.mesh_quorum,
            .drain_rate_per_sec = parseOptUint(u32, trailing, "rate=") orelse 250,
        });
        const line = std.fmt.bufPrint(&buf, "MESH REHEARSE DRAIN readiness={s} est_secs={d} blocker={s} clients={d} media_rooms={d} outbox={d}", .{
            res.readiness.label(),
            res.estimated_secs,
            res.blocker,
            active_clients,
            self.media_rooms.rooms.count(),
            self.relay_v2_outbox.len(),
        }) catch return;
        try self.noticeTo(conn, line);
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "BUDGETS")) {
        const active_clients: usize = @intCast(@max(@as(i64, 0), self.stats.connections_active.load(.acquire)));
        const res = auditBudgets(.{
            .active_clients = active_clients,
            .max_clients = self.config.max_clients,
            .pending_outbox = self.relay_v2_outbox.len(),
            .outbox_cap = relay_v2_outbox.default_max_entries,
            .active_media_rooms = self.media_rooms.rooms.count(),
            .sendq_cap_bytes = conn.sendq_cap,
        });
        const line = std.fmt.bufPrint(&buf, "MESH REHEARSE BUDGETS status={s} client_pct={d} outbox_pct={d} media_rooms={d} sendq_cap={d}", .{
            res.status.label(),
            res.client_pct,
            res.outbox_pct,
            self.media_rooms.rooms.count(),
            conn.sendq_cap,
        }) catch return;
        try self.noticeTo(conn, line);
        return;
    }

    try self.noticeTo(conn, "Usage: MESH REHEARSE <TOPOLOGY|LOSS [drop=pct] [peers_lost=n]|DRAIN [rate=n]|BUDGETS>");
}

test "mesh_rehearsal topology and loss simulation detect quorum edge cases" {
    const testing = std.testing;
    const iso = auditTopology(.{ .peers_up = 0, .peers_total = 0 });
    try testing.expectEqual(RedundancyGrade.isolated, iso.grade);

    const healthy3 = auditTopology(.{ .peers_up = 2, .peers_total = 2, .secured_links = 2, .quorum = true });
    try testing.expectEqual(RedundancyGrade.redundant, healthy3.grade);
    try testing.expect(!healthy3.spof_risk);
    try testing.expect(!healthy3.unsecured_links_present);

    const spof = auditTopology(.{ .peers_up = 1, .peers_total = 2, .plaintext_links = 1, .quorum = true });
    try testing.expect(spof.spof_risk);
    try testing.expect(spof.unsecured_links_present);

    const loss_ok = simulateLoss(.{ .peers_up = 3, .peers_total = 3, .pending_outbox = 100, .drop_pct = 20, .peers_lost = 1 });
    try testing.expectEqual(@as(usize, 2), loss_ok.surviving_peers);
    try testing.expect(loss_ok.quorum_survives);
    try testing.expectEqual(LossRisk.degraded, loss_ok.risk);
    try testing.expectEqual(@as(usize, 20), loss_ok.estimated_requeued);

    const loss_q = simulateLoss(.{ .peers_up = 2, .peers_total = 3, .peers_lost = 1 });
    try testing.expect(!loss_q.quorum_survives);
    try testing.expectEqual(LossRisk.quorum_lost, loss_q.risk);
}

test "mesh_rehearsal drain readiness and capacity budgets grade headroom" {
    const testing = std.testing;
    const dr_ready = planDrain(.{ .active_clients = 500, .drain_rate_per_sec = 250 });
    try testing.expectEqual(DrainReadiness.ready, dr_ready.readiness);
    try testing.expectEqual(@as(u64, 2), dr_ready.estimated_secs);
    try testing.expectEqualStrings("none", dr_ready.blocker);

    const dr_media = planDrain(.{ .active_clients = 10, .active_media_rooms = 2 });
    try testing.expectEqual(DrainReadiness.caution, dr_media.readiness);
    try testing.expectEqualStrings("active_media_calls", dr_media.blocker);

    const dr_blocked = planDrain(.{ .partitioned = true, .quorum = false });
    try testing.expectEqual(DrainReadiness.blocked, dr_blocked.readiness);

    const ok = auditBudgets(.{ .active_clients = 100, .max_clients = 1000, .pending_outbox = 10 });
    try testing.expectEqual(BudgetHealth.ok, ok.status);
    try testing.expectEqual(@as(u8, 10), ok.client_pct);

    const crit = auditBudgets(.{ .active_clients = 950, .max_clients = 1000 });
    try testing.expectEqual(BudgetHealth.critical, crit.status);
}
