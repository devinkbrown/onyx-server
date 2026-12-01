// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Non-mutating mesh autopilot advisor, per-peer reactor link matrix, and
//! deterministic recovery planner (`MESH AUTOPILOT|MATRIX|REPAIR-PLAN`)
//! (M02, M03, M06, M07, M08).
//!
//! Pure, deterministic, allocation-free analyzer and recovery-step planning
//! logic safe to invoke on the live oper-gated `MESH` command path without
//! touching peer sockets, circuit breakers, or Helix state.

const std = @import("std");

pub const default_outbox_cap: usize = 8192;
pub const max_repair_steps: usize = 8;

pub const AutopilotAction = enum {
    hold_steady,
    reconcile_links,
    drain_first,
    isolate_heal,

    pub fn label(self: AutopilotAction) []const u8 {
        return @tagName(self);
    }
};

pub const AutopilotInput = struct {
    peers_up: usize = 0,
    peers_total: usize = 0,
    secured_links: usize = 0,
    plaintext_links: usize = 0,
    pending_outbox: usize = 0,
    outbox_cap: usize = default_outbox_cap,
    quorum: bool = true,
    partitioned: bool = false,
    require_secured: bool = false,
    breakers_open: usize = 0,
};

pub const AutopilotReport = struct {
    action: AutopilotAction,
    quorum_margin: i64,
    secured_coverage_pct: u8,
    outbox_pct: u8,
    reason: []const u8,
};

fn requiredRemoteForQuorum(peers_total: usize) usize {
    if (peers_total == 0) return 0;
    return (peers_total + 1) / 2;
}

/// Evaluate live mesh quorum margin, outbox backlog, secured coverage, and
/// circuit breakers to recommend a safe operational posture (M02/M07).
pub fn evaluateAutopilot(input: AutopilotInput) AutopilotReport {
    const req_up = requiredRemoteForQuorum(input.peers_total);
    const margin: i64 = @as(i64, @intCast(input.peers_up)) - @as(i64, @intCast(req_up));

    const total_links = input.secured_links + input.plaintext_links;
    const secured_pct: u8 = if (total_links == 0)
        (if (input.peers_total == 0) 100 else 0)
    else
        @intCast(@min(@as(usize, 100), (input.secured_links * 100) / total_links));

    const ob_cap: usize = @max(@as(usize, 1), input.outbox_cap);
    const outbox_pct: u8 = @intCast(@min(@as(usize, 100), (input.pending_outbox * 100) / ob_cap));

    const action: AutopilotAction = if (!input.quorum or input.partitioned or (input.peers_total > 0 and input.peers_up == 0))
        .isolate_heal
    else if (outbox_pct >= 75 or (outbox_pct >= 40 and input.peers_up < input.peers_total))
        .drain_first
    else if (input.peers_up < input.peers_total or input.breakers_open > 0 or input.plaintext_links > 0)
        .reconcile_links
    else
        .hold_steady;

    const reason: []const u8 = switch (action) {
        .isolate_heal => if (!input.quorum) "no_quorum" else if (input.partitioned) "partitioned" else "all_peers_down",
        .drain_first => "outbox_backlogged",
        .reconcile_links => if (input.breakers_open > 0) "open_breakers" else if (input.require_secured and input.plaintext_links > 0) "plaintext_policy_gap" else if (input.plaintext_links > 0) "plaintext_links" else "degraded_links",
        .hold_steady => "healthy",
    };

    return .{
        .action = action,
        .quorum_margin = margin,
        .secured_coverage_pct = secured_pct,
        .outbox_pct = outbox_pct,
        .reason = reason,
    };
}

pub const RepairStep = struct {
    priority: u8,
    action: []const u8,
    detail: []const u8,
};

pub const RepairInput = struct {
    peers_up: usize = 0,
    peers_total: usize = 0,
    degraded_links: usize = 0,
    plaintext_links: usize = 0,
    require_secured: bool = false,
    breakers_open: usize = 0,
    quarantined_items: usize = 0,
    pending_outbox: usize = 0,
    outbox_cap: usize = default_outbox_cap,
    partitioned: bool = false,
    quorum: bool = true,
};

pub const RepairPlan = struct {
    steps: [max_repair_steps]RepairStep = undefined,
    len: usize = 0,

    pub fn slice(self: *const RepairPlan) []const RepairStep {
        return self.steps[0..self.len];
    }

    fn append(self: *RepairPlan, action: []const u8, detail: []const u8) void {
        if (self.len >= max_repair_steps) return;
        const prio: u8 = @intCast(self.len + 1);
        self.steps[self.len] = .{
            .priority = prio,
            .action = action,
            .detail = detail,
        };
        self.len += 1;
    }
};

/// Produce an ordered deterministic sequence of non-destructive recovery steps
/// for degraded links, quarantined facts, or outbox backlogs (M06/M08).
pub fn buildRepairPlan(input: RepairInput) RepairPlan {
    var plan = RepairPlan{};

    if (!input.quorum or input.partitioned) {
        plan.append(
            "verify_quorum_partition",
            "Hold destructive writes; verify majority component via NETHEALTH and peer reachability",
        );
    }
    if (input.breakers_open > 0) {
        plan.append(
            "inspect_open_breakers",
            "Wait for Mooring circuit-breaker cooldown and verify peer S2S port and trust roots",
        );
    }
    if (input.degraded_links > 0 or input.peers_up < input.peers_total) {
        plan.append(
            "reconcile_degraded_links",
            "Inspect MESH MATRIX for handshaking or stalled links; allow automatic redial sweep to converge",
        );
    }
    if (input.require_secured and input.plaintext_links > 0) {
        plan.append(
            "enforce_secured_s2s",
            "Audit plaintext peer links against [mesh].require_secured and Ed25519 admission roots",
        );
    }
    if (input.quarantined_items > 0) {
        plan.append(
            "audit_quarantined_state",
            "Review quarantined replica/entity facts via MESH/DIAG SECURITY; allow TTL expiry or peer resync",
        );
    }
    const ob_cap: usize = @max(@as(usize, 1), input.outbox_cap);
    const outbox_pct = (input.pending_outbox * 100) / ob_cap;
    if (input.pending_outbox > 0 and outbox_pct >= 25) {
        plan.append(
            "drain_outbox_backlog",
            "Observe MESSAGE_V2 outbox retry pacing until peer ACKs clear backlog before maintenance",
        );
    }
    if (plan.len == 0) {
        plan.append(
            "steady_state",
            "No recovery action required; mesh links, quarantine counts, and outbox depth are nominal",
        );
    }
    return plan;
}

/// True when `sub` is handled by `mesh_autopilot`.
pub fn handlesSubcommand(sub: []const u8) bool {
    return std.ascii.eqlIgnoreCase(sub, "AUTOPILOT") or
        std.ascii.eqlIgnoreCase(sub, "MATRIX") or
        std.ascii.eqlIgnoreCase(sub, "REPAIR-PLAN");
}

fn linkRoutesCount(link: anytype) usize {
    const T = @TypeOf(link.*);
    if (@hasField(T, "inner")) {
        if (link.inner) |inner| {
            return inner.peer.routes.nick_count + inner.peer.routes.channel_count;
        }
        return 0;
    }
    if (@hasField(T, "peer")) {
        return link.peer.routes.nick_count + link.peer.routes.channel_count;
    }
    return 0;
}

/// Dispatch `MESH <AUTOPILOT|MATRIX|REPAIR-PLAN>` (oper-gated by `MESH`).
pub fn handleCommand(self: anytype, conn: anytype, parsed: anytype) !void {
    const params = parsed.paramSlice();
    const sub = if (params.len >= 1) params[0] else "AUTOPILOT";
    var buf: [384]u8 = undefined;

    if (std.ascii.eqlIgnoreCase(sub, "AUTOPILOT")) {
        self.stats.onMeshRehearsal();
        const health = self.currentNodeHealth();
        const snap = self.mesh_operational_snapshot;
        const secured_links: usize = if (snap.valid) @intCast(snap.status.secured orelse 0) else 0;
        const plaintext_links: usize = if (snap.valid) @intCast(snap.status.plaintext orelse 0) else 0;
        const breakers_open: usize = @intCast(@max(@as(i64, 0), self.stats.mooring_breakers_open.load(.acquire)));
        const pending_outbox = self.relay_v2_outbox.len();
        const outbox_cap = self.relay_v2_outbox.max_entries;

        const rep = evaluateAutopilot(.{
            .peers_up = health.mesh_peers_up,
            .peers_total = health.mesh_peers_total,
            .secured_links = secured_links,
            .plaintext_links = plaintext_links,
            .pending_outbox = pending_outbox,
            .outbox_cap = outbox_cap,
            .quorum = health.mesh_quorum,
            .partitioned = health.mesh_partitioned,
            .require_secured = self.config.require_secured,
            .breakers_open = breakers_open,
        });
        const line = std.fmt.bufPrint(&buf, "MESH AUTOPILOT action={s} reason={s} up={d} total={d} margin={d} secured_pct={d} outbox={d} outbox_pct={d} breakers_open={d}", .{
            rep.action.label(),
            rep.reason,
            health.mesh_peers_up,
            health.mesh_peers_total,
            rep.quorum_margin,
            rep.secured_coverage_pct,
            pending_outbox,
            rep.outbox_pct,
            breakers_open,
        }) catch return;
        try self.noticeTo(conn, line);
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "MATRIX")) {
        self.stats.onMeshRehearsal();
        var count: usize = 0;
        var established_count: usize = 0;
        var secured_count: usize = 0;
        for (self.reactors) |*reactor| {
            for (reactor.clients.slots.items) |*slot| {
                if (!slot.occupied) continue;
                const c = &slot.value;
                if (c.s2s == null and c.s2s_secured == null and !c.s2s_initiator and !c.stats_s2s_tcp_counted) continue;

                var name: []const u8 = "pending";
                var secured = false;
                var established = false;
                var rtt_ms: u32 = 0;
                var routes: usize = 0;

                if (c.s2s_secured) |link| {
                    secured = true;
                    established = link.established();
                    if (link.remoteName().len != 0) name = link.remoteName();
                    rtt_ms = link.lastRttMs() orelse (if (self.peer_health.get(name)) |h| h.snapshotRtt() else 0);
                    routes = linkRoutesCount(link);
                } else if (c.s2s) |link| {
                    secured = false;
                    established = link.established();
                    if (link.remoteName().len != 0) name = link.remoteName();
                    rtt_ms = link.lastRttMs() orelse (if (self.peer_health.get(name)) |h| h.snapshotRtt() else 0);
                    routes = linkRoutesCount(link);
                }

                if (established) established_count += 1;
                if (secured) secured_count += 1;
                count += 1;

                const line = std.fmt.bufPrint(&buf, "MESH MATRIX name={s} secured={s} established={s} rtt_ms={d} routes={d}", .{
                    name,
                    if (secured) "true" else "false",
                    if (established) "true" else "false",
                    rtt_ms,
                    routes,
                }) catch continue;
                try self.noticeTo(conn, line);
            }
        }
        const end_line = std.fmt.bufPrint(&buf, "MESH MATRIX count={d} established={d} secured={d}", .{
            count,
            established_count,
            secured_count,
        }) catch return;
        try self.noticeTo(conn, end_line);
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "REPAIR-PLAN")) {
        self.stats.onMeshRehearsal();
        const health = self.currentNodeHealth();
        const snap = self.mesh_operational_snapshot;
        const plaintext_links: usize = if (snap.valid) @intCast(snap.status.plaintext orelse 0) else 0;
        const breakers_open: usize = @intCast(@max(@as(i64, 0), self.stats.mooring_breakers_open.load(.acquire)));
        var degraded_links: usize = health.mesh_peers_total -| health.mesh_peers_up;
        for (self.peer_health.entries.items) |entry| {
            if (entry.health.state != .established or entry.health.partitioned or entry.health.ripple != .none) {
                degraded_links += 1;
            }
        }
        const quarantined: usize = self.session_replica_store.quarantineCount() +
            self.remote_identity_props_quarantined +
            self.remote_device_props_quarantined;

        const plan = buildRepairPlan(.{
            .peers_up = health.mesh_peers_up,
            .peers_total = health.mesh_peers_total,
            .degraded_links = degraded_links,
            .plaintext_links = plaintext_links,
            .require_secured = self.config.require_secured,
            .breakers_open = breakers_open,
            .quarantined_items = quarantined,
            .pending_outbox = self.relay_v2_outbox.len(),
            .outbox_cap = self.relay_v2_outbox.max_entries,
            .partitioned = health.mesh_partitioned,
            .quorum = health.mesh_quorum,
        });
        const steps = plan.slice();
        for (steps) |step| {
            const line = std.fmt.bufPrint(&buf, "MESH REPAIR-PLAN step={d}/{d} action={s} :{s}", .{
                step.priority,
                steps.len,
                step.action,
                step.detail,
            }) catch continue;
            try self.noticeTo(conn, line);
        }
        return;
    }

    try self.noticeTo(conn, "Usage: MESH <AUTOPILOT|MATRIX|REPAIR-PLAN>");
}

test "mesh_autopilot evaluates hold_steady, reconcile_links, drain_first, and isolate_heal" {
    const testing = std.testing;

    const steady = evaluateAutopilot(.{
        .peers_up = 2,
        .peers_total = 2,
        .secured_links = 2,
        .plaintext_links = 0,
        .pending_outbox = 10,
        .outbox_cap = 1000,
        .quorum = true,
        .partitioned = false,
    });
    try testing.expectEqual(AutopilotAction.hold_steady, steady.action);
    try testing.expectEqual(@as(u8, 100), steady.secured_coverage_pct);
    try testing.expectEqual(@as(i64, 1), steady.quorum_margin);

    const reconcile = evaluateAutopilot(.{
        .peers_up = 1,
        .peers_total = 2,
        .secured_links = 1,
        .breakers_open = 1,
        .quorum = true,
    });
    try testing.expectEqual(AutopilotAction.reconcile_links, reconcile.action);
    try testing.expectEqualStrings("open_breakers", reconcile.reason);

    const drain = evaluateAutopilot(.{
        .peers_up = 2,
        .peers_total = 2,
        .secured_links = 2,
        .pending_outbox = 800,
        .outbox_cap = 1000,
        .quorum = true,
    });
    try testing.expectEqual(AutopilotAction.drain_first, drain.action);
    try testing.expectEqual(@as(u8, 80), drain.outbox_pct);

    const iso = evaluateAutopilot(.{
        .peers_up = 1,
        .peers_total = 3,
        .quorum = false,
        .partitioned = true,
    });
    try testing.expectEqual(AutopilotAction.isolate_heal, iso.action);
    try testing.expectEqualStrings("no_quorum", iso.reason);
}

test "mesh_autopilot buildRepairPlan orders deterministic non-destructive steps" {
    const testing = std.testing;

    const clean = buildRepairPlan(.{ .peers_up = 2, .peers_total = 2 });
    try testing.expectEqual(@as(usize, 1), clean.len);
    try testing.expectEqualStrings("steady_state", clean.slice()[0].action);

    const multi = buildRepairPlan(.{
        .peers_up = 1,
        .peers_total = 3,
        .degraded_links = 2,
        .plaintext_links = 1,
        .require_secured = true,
        .breakers_open = 1,
        .quarantined_items = 4,
        .pending_outbox = 500,
        .outbox_cap = 1000,
        .partitioned = true,
        .quorum = false,
    });
    const steps = multi.slice();
    try testing.expectEqual(@as(usize, 6), steps.len);
    try testing.expectEqualStrings("verify_quorum_partition", steps[0].action);
    try testing.expectEqualStrings("inspect_open_breakers", steps[1].action);
    try testing.expectEqualStrings("reconcile_degraded_links", steps[2].action);
    try testing.expectEqualStrings("enforce_secured_s2s", steps[3].action);
    try testing.expectEqualStrings("audit_quarantined_state", steps[4].action);
    try testing.expectEqualStrings("drain_outbox_backlog", steps[5].action);
    for (steps, 0..) |st, idx| {
        try testing.expectEqual(@as(u8, @intCast(idx + 1)), st.priority);
    }
}

test "mesh_autopilot handleCommand executes AUTOPILOT, MATRIX, and REPAIR-PLAN across reactors" {
    const testing = std.testing;

    const FakeRoutes = struct {
        nick_count: usize = 0,
        channel_count: usize = 0,
    };
    const FakePeer = struct {
        routes: FakeRoutes = .{},
    };
    const FakeInner = struct {
        peer: FakePeer = .{},
    };
    const FakeSecuredLink = struct {
        name_val: []const u8,
        est: bool = true,
        rtt: ?u32 = 14,
        inner: ?*const FakeInner = null,
        pub fn established(s: *const @This()) bool {
            return s.est;
        }
        pub fn remoteName(s: *const @This()) []const u8 {
            return s.name_val;
        }
        pub fn lastRttMs(s: *const @This()) ?u32 {
            return s.rtt;
        }
    };
    const FakePlainLink = struct {
        name_val: []const u8,
        est: bool = false,
        rtt: ?u32 = null,
        peer: FakePeer = .{},
        pub fn established(s: *const @This()) bool {
            return s.est;
        }
        pub fn remoteName(s: *const @This()) []const u8 {
            return s.name_val;
        }
        pub fn lastRttMs(s: *const @This()) ?u32 {
            return s.rtt;
        }
    };
    const FakeConn = struct {
        s2s_secured: ?*const FakeSecuredLink = null,
        s2s: ?*const FakePlainLink = null,
        s2s_initiator: bool = false,
        stats_s2s_tcp_counted: bool = false,
    };
    const FakeSlot = struct {
        occupied: bool = true,
        value: FakeConn = .{},
    };
    const FakeReactor = struct {
        clients: struct { slots: struct { items: []const FakeSlot } },
    };
    const FakeParsed = struct {
        args: []const []const u8,
        pub fn paramSlice(p: @This()) []const []const u8 {
            return p.args;
        }
    };

    const inner_holder = FakeInner{
        .peer = .{ .routes = .{ .nick_count = 7, .channel_count = 3 } },
    };
    var sec_link = FakeSecuredLink{ .name_val = "ircx.us", .est = true, .rtt = 18, .inner = &inner_holder };
    var plain_link = FakePlainLink{ .name_val = "edge.local", .est = false, .peer = .{ .routes = .{ .nick_count = 2, .channel_count = 1 } } };
    const slots = [_]FakeSlot{
        .{ .occupied = true, .value = .{ .s2s_secured = &sec_link, .stats_s2s_tcp_counted = true } },
        .{ .occupied = true, .value = .{ .s2s = &plain_link, .stats_s2s_tcp_counted = true } },
        .{ .occupied = true, .value = .{} }, // ordinary local client -> ignored by MATRIX
    };
    var reactors = [_]FakeReactor{
        .{ .clients = .{ .slots = .{ .items = &slots } } },
    };

    const FakeServer = struct {
        allocator: std.mem.Allocator,
        reactors: []FakeReactor,
        config: struct { require_secured: bool = true } = .{},
        stats: struct {
            rehearsals: u64 = 0,
            mooring_breakers_open: std.atomic.Value(i64) = .init(1),
            pub fn onMeshRehearsal(s: *@This()) void {
                s.rehearsals += 1;
            }
        } = .{},
        mesh_operational_snapshot: struct {
            valid: bool = true,
            status: struct {
                secured: ?u64 = 1,
                plaintext: ?u64 = 1,
            } = .{},
        } = .{},
        relay_v2_outbox: struct {
            max_entries: usize = 8192,
            pub fn len(_: *const @This()) usize {
                return 2500;
            }
        } = .{},
        peer_health: struct {
            entries: struct {
                items: []const struct {
                    health: struct {
                        state: enum { connecting, established, down } = .connecting,
                        partitioned: bool = false,
                        ripple: enum { none, suspect } = .none,
                    },
                } = &.{.{ .health = .{ .state = .connecting, .ripple = .suspect } }},
            } = .{},
            pub fn get(_: *const @This(), _: []const u8) ?struct {
                pub fn snapshotRtt(_: @This()) u32 {
                    return 42;
                }
            } {
                return .{};
            }
        } = .{},
        session_replica_store: struct {
            pub fn quarantineCount(_: *const @This()) usize {
                return 2;
            }
        } = .{},
        remote_identity_props_quarantined: u64 = 1,
        remote_device_props_quarantined: u64 = 0,
        notices: std.ArrayList([]u8) = .empty,

        pub fn deinit(s: *@This()) void {
            for (s.notices.items) |n| s.allocator.free(n);
            s.notices.deinit(s.allocator);
        }
        pub fn currentNodeHealth(_: *const @This()) struct {
            mesh_peers_up: u32 = 1,
            mesh_peers_total: u32 = 2,
            mesh_quorum: bool = true,
            mesh_partitioned: bool = false,
        } {
            return .{};
        }
        pub fn noticeTo(s: *@This(), _: anytype, text: []const u8) !void {
            try s.notices.append(s.allocator, try s.allocator.dupe(u8, text));
        }
    };

    var srv = FakeServer{
        .allocator = testing.allocator,
        .reactors = &reactors,
    };
    defer srv.deinit();

    try testing.expect(handlesSubcommand("AUTOPILOT"));
    try testing.expect(handlesSubcommand("matrix"));
    try testing.expect(handlesSubcommand("REPAIR-PLAN"));
    try testing.expect(!handlesSubcommand("REHEARSE"));

    try handleCommand(&srv, @as(u8, 0), FakeParsed{ .args = &.{"AUTOPILOT"} });
    try handleCommand(&srv, @as(u8, 0), FakeParsed{ .args = &.{"MATRIX"} });
    try handleCommand(&srv, @as(u8, 0), FakeParsed{ .args = &.{"REPAIR-PLAN"} });

    try testing.expectEqual(@as(u64, 3), srv.stats.rehearsals);
    try testing.expect(srv.notices.items.len >= 5);
    try testing.expect(std.mem.indexOf(u8, srv.notices.items[0], "MESH AUTOPILOT action=reconcile_links") != null);
    try testing.expect(std.mem.indexOf(u8, srv.notices.items[1], "MESH MATRIX name=ircx.us secured=true established=true rtt_ms=18 routes=10") != null);
    try testing.expect(std.mem.indexOf(u8, srv.notices.items[2], "MESH MATRIX name=edge.local secured=false established=false rtt_ms=42 routes=3") != null);
    try testing.expect(std.mem.indexOf(u8, srv.notices.items[3], "MESH MATRIX count=2 established=1 secured=1") != null);
    try testing.expect(std.mem.indexOf(u8, srv.notices.items[4], "MESH REPAIR-PLAN step=1/") != null);
}
