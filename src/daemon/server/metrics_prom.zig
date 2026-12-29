// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Prometheus exposition helpers extracted from `src/daemon/server.zig`.
//!
//! All methods take `self: anytype` (`*LinuxServer`) so `LinuxServer` keeps
//! thin forwarding methods with zero external caller or test changes.

const std = @import("std");
const crypto_x509 = @import("../../crypto/x509.zig");
const ocsp = @import("../../crypto/ocsp.zig");
const server_mod = @import("../server.zig");
const server_stats = @import("../server_stats.zig");
const outbound_tls_stats = @import("../outbound_tls_stats.zig");
const managed_wt = @import("../webtransport_listener.zig");
const route_cost = @import("../route_cost.zig");
const output_class_budget = @import("../output_class_budget.zig");
const session_credential_churn = @import("../session_credential_churn.zig");
const session_group_durable = @import("../session_group_revoke_durable.zig");

const output_class_counter_slots = std.enums.values(output_class_budget.Class).len * std.enums.values(output_class_budget.Decision).len;

pub fn writePromGauge(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    name: []const u8,
    help: []const u8,
    value: anytype,
) !void {
    try out.print(allocator, "# HELP {s} {s}\n", .{ name, help });
    try out.print(allocator, "# TYPE {s} gauge\n", .{name});
    try out.print(allocator, "{s} {d}\n", .{ name, value });
}

pub fn writePromCounter(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    name: []const u8,
    help: []const u8,
    value: u64,
) !void {
    try out.print(allocator, "# HELP {s} {s}\n", .{ name, help });
    try out.print(allocator, "# TYPE {s} counter\n", .{name});
    try out.print(allocator, "{s} {d}\n", .{ name, value });
}

pub fn writeCertExpiry(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    source: []const u8,
    sni_name: []const u8,
    chain: []const []const u8,
    now_unix: i64,
) !void {
    if (chain.len == 0) return;
    const leaf = crypto_x509.parse(chain[0]) catch return;
    const days = @divFloor(leaf.not_after.epoch_seconds -| now_unix, 86_400);
    try out.print(allocator, "onyx_tls_certificate_expiry_days{{source=\"{s}\",server_name=\"", .{source});
    try server_stats.writePromLabelValue(allocator, out, sni_name);
    try out.print(allocator, "\"}} {d}\n", .{days});
}

/// thisUpdate of the stapled response. A served staple was verified for
/// the leaf before install, so its first SingleResponse is the leaf's.
pub fn ocspStapleThisUpdate(der: []const u8) ?i64 {
    const parsed = ocsp.parse(der) catch return null;
    const single = parsed.responseAt(0) orelse return null;
    return crypto_x509.generalizedTimeToEpoch(single.this_update) catch null;
}

pub fn writeTlsPrometheus(self: anytype, allocator: std.mem.Allocator, out: *std.ArrayList(u8), now_unix: i64) !void {
    try self.tls_stats.writePrometheus(allocator, out);
    try outbound_tls_stats.writePrometheus(allocator, out);
    try writePromGauge(allocator, out, "onyx_tls_delegated_credential_expiry_seconds", "Seconds until the presented delegated credential expires (0 = none)", self.delegatedCredentialSecondsLeft(now_unix) orelse 0);
    const quic = &managed_wt.quic_stats;
    try quic.writePrometheus(allocator, out);

    const staple = self.config.tls_ocsp_staple;
    const status: []const u8 = if (staple == null) "none" else if (now_unix < self.ocsp_staple_valid_until_unix) "good" else "expired";
    try out.appendSlice(allocator, "# HELP onyx_tls_ocsp_staple_status Current OCSP staple state for the default certificate\n# TYPE onyx_tls_ocsp_staple_status gauge\n");
    for ([_][]const u8{ "none", "good", "expired" }) |name| {
        try out.print(allocator, "onyx_tls_ocsp_staple_status{{status=\"{s}\"}} {d}\n", .{ name, @intFromBool(std.mem.eql(u8, name, status)) });
    }
    if (staple) |der| {
        if (ocspStapleThisUpdate(der)) |this_update| {
            try writePromGauge(allocator, out, "onyx_tls_ocsp_staple_age_seconds", "Seconds since the stapled OCSP response's thisUpdate", now_unix -| this_update);
        }
        try writePromGauge(allocator, out, "onyx_tls_ocsp_staple_expires_in_seconds", "Seconds until the stapled OCSP response stops being served", self.ocsp_staple_valid_until_unix -| now_unix);
    }

    try out.appendSlice(allocator, "# HELP onyx_tls_certificate_expiry_days Whole days until the serving leaf certificate's notAfter (negative once expired)\n# TYPE onyx_tls_certificate_expiry_days gauge\n");
    try writeCertExpiry(allocator, out, "default", "", self.config.tls_cert_chain, now_unix);
    if (self.config.tls12_cert_chain.len != 0 and self.config.tls_cert_chain.len != 0 and
        self.config.tls12_cert_chain[0].ptr != self.config.tls_cert_chain[0].ptr)
        try writeCertExpiry(allocator, out, "tls12", "", self.config.tls12_cert_chain, now_unix);
    for (self.config.tls_sni_certs) |entry| {
        const name = if (entry.server_names.len != 0) entry.server_names[0] else "";
        try writeCertExpiry(allocator, out, "sni", name, entry.cert_chain, now_unix);
    }
}

pub fn writeNodeHealthPrometheus(self: anytype, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    const health = self.currentNodeHealth();
    try writePromGauge(allocator, out, "onyx_mesh_quorum", "Whether this node currently holds mesh quorum (1=yes, 0=no)", @as(u8, if (health.mesh_quorum) 1 else 0));
    try writePromGauge(allocator, out, "onyx_mesh_partitioned", "Whether this node sees a mesh partition (1=yes, 0=no)", @as(u8, if (health.mesh_partitioned) 1 else 0));
    try writePromGauge(allocator, out, "onyx_mesh_components", "Mesh connected components known to this node", health.mesh_components);
    try writePromGauge(allocator, out, "onyx_mesh_peers_up", "Mesh peers currently established from this node", health.mesh_peers_up);
    try writePromGauge(allocator, out, "onyx_mesh_peers_total", "Mesh peers tracked by this node", health.mesh_peers_total);
}

pub fn writeRoutePreferencePrometheus(self: anytype, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    const Row = struct { node: u64, ranked: ?u32 };
    var rows: [route_cost.max_ranked_peers]Row = undefined;
    server_mod.lockSpin(&self.route_rank_mu);
    const stats = self.route_rank.stats;
    const tracked = self.route_rank.tracked();
    for (tracked, rows[0..tracked.len]) |entry, *row| row.* = .{ .node = entry.node, .ranked = entry.ranked };
    const row_count = tracked.len;
    self.route_rank_mu.unlock();

    const counters = [_]struct { name: []const u8, help: []const u8, value: u64 }{
        .{ .name = "onyx_route_rank_changes_total", .help = "Ranked mesh peer cost changes (promotion, demotion, or sustained move beyond the margin)", .value = stats.changes },
        .{ .name = "onyx_route_rank_demotions_total", .help = "Mesh peers demoted at once because their link became unusable", .value = stats.demotions },
        .{ .name = "onyx_route_rank_promotions_total", .help = "Mesh peers promoted back to eligible after the hysteresis delay", .value = stats.promotions },
        .{ .name = "onyx_route_rank_held_total", .help = "Mesh peer cost moves beyond the margin held back by hysteresis", .value = stats.held },
        .{ .name = "onyx_route_rank_refused_total", .help = "Mesh peers left unranked because the bounded ranking table was full", .value = stats.refused },
    };
    for (counters) |counter| {
        try out.print(allocator, "# HELP {s} {s}\n# TYPE {s} counter\n{s} {d}\n", .{ counter.name, counter.help, counter.name, counter.name, counter.value });
    }
    var eligible: usize = 0;
    for (rows[0..row_count]) |row| {
        if (row.ranked != null) eligible += 1;
    }
    try writePromGauge(allocator, out, "onyx_route_ranked_peers", "Direct mesh peers tracked by measured-cost route preference", row_count);
    try writePromGauge(allocator, out, "onyx_route_eligible_peers", "Ranked direct mesh peers with a usable measured cost", eligible);
    if (row_count == 0) return;
    try out.appendSlice(allocator, "# HELP onyx_route_peer_cost Hysteresis-stable measured cost of a direct mesh peer (absent while ineligible)\n" ++
        "# TYPE onyx_route_peer_cost gauge\n");
    for (rows[0..row_count]) |row| {
        const cost = row.ranked orelse continue;
        try out.print(allocator, "onyx_route_peer_cost{{node=\"{x:0>16}\"}} {d}\n", .{ row.node, cost });
    }
    try out.appendSlice(allocator, "# HELP onyx_route_peer_eligible Whether a ranked direct mesh peer currently has a usable measured cost\n" ++
        "# TYPE onyx_route_peer_eligible gauge\n");
    for (rows[0..row_count]) |row| {
        try out.print(allocator, "onyx_route_peer_eligible{{node=\"{x:0>16}\"}} {d}\n", .{ row.node, @intFromBool(row.ranked != null) });
    }
}

pub fn writeRelayV2BackpressurePrometheus(self: anytype, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    server_mod.lockSpin(&self.relay_v2_replay_mu);
    const gate = self.relay_v2_gate;
    const rows = self.relay_v2_event_log.len();
    const pacing: struct { emitted: u64 = 0, suppressed: u64 = 0, window_full: u64 = 0, stalled: usize = 0 } =
        if (self.relay_v2_pressure) |*p| .{
            .emitted = p.resend_emitted,
            .suppressed = p.resend_suppressed,
            .window_full = p.window_full_deferred,
            .stalled = p.stalledPeerCount(),
        } else .{};
    self.relay_v2_replay_mu.unlock();
    const counters = [_]struct { name: []const u8, help: []const u8, value: u64 }{
        .{ .name = "onyx_relay_v2_resend_total", .help = "MESSAGE_V2 retained heads re-sent after their paced RTO", .value = pacing.emitted },
        .{ .name = "onyx_relay_v2_resend_suppressed_total", .help = "MESSAGE_V2 re-sends held back because the head's RTO had not elapsed", .value = pacing.suppressed },
        .{ .name = "onyx_relay_v2_resend_window_full_total", .help = "MESSAGE_V2 heads deferred because the peer's in-flight window was full", .value = pacing.window_full },
        .{ .name = "onyx_relay_v2_local_shed_total", .help = "Locally authored MESSAGE_V2 events refused because this origin's retained share was spent", .value = gate.local_shed },
        .{ .name = "onyx_relay_v2_transit_shed_total", .help = "Transit MESSAGE_V2 events left unacknowledged because their origin's retained share was spent", .value = gate.transit_shed },
        .{ .name = "onyx_relay_v2_transit_capacity_withheld_total", .help = "Transit MESSAGE_V2 events left unacknowledged after a store capacity failure", .value = gate.transit_capacity_withheld },
    };
    for (counters) |counter| {
        try out.print(allocator, "# HELP {s} {s}\n# TYPE {s} counter\n{s} {d}\n", .{ counter.name, counter.help, counter.name, counter.name, counter.value });
    }
    try writePromGauge(allocator, out, "onyx_relay_v2_stalled_peers", "Direct peers whose MESSAGE_V2 head reached the resend backoff cap", pacing.stalled);
    try writePromGauge(allocator, out, "onyx_relay_v2_retained_rows", "MESSAGE_V2 events retained until every required node confirms", rows);
    try writePromGauge(allocator, out, "onyx_relay_v2_origin_rows_peak", "Peak retained MESSAGE_V2 rows of one origin seen at admission", gate.peak_origin.rows);
    try writePromGauge(allocator, out, "onyx_relay_v2_deferred", "Inbound MESSAGE_V2 events waiting for authority before admission", self.relay_v2_deferred_published.load(.monotonic));
    try writePromGauge(allocator, out, "onyx_relay_v2_deferred_capacity", "Inbound MESSAGE_V2 deferred queue bound; a full queue closes the feeding link", server_mod.relay_v2_deferred_capacity);
}

pub fn writeResourceBudgetPrometheus(self: anytype, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    try out.print(allocator, "# HELP onyx_resource_budget_refusals_total Client accepts refused by the [resources] memory budget share of their shard\n" ++
        "# TYPE onyx_resource_budget_refusals_total counter\nonyx_resource_budget_refusals_total {d}\n", .{self.resource_budget_refusals.load(.monotonic)});
    const budget = self.config.resource_memory_budget_bytes;
    try writePromGauge(allocator, out, "onyx_resource_memory_budget_bytes", "Configured [resources] memory budget for client connections (0 = admission off)", budget);
    try writePromGauge(allocator, out, "onyx_resource_per_client_bytes", "Committed bytes per client used by [resources] admission (0 = admission off)", if (budget == 0) 0 else self.config.resource_per_client_bytes);
}

pub fn writeOutputClassPrometheus(self: anytype, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    var merged: output_class_budget.Counters = .{};
    const flat: *[output_class_counter_slots]u64 = @ptrCast(&merged.values);
    for (self.reactors) |*reactor| {
        for (flat, &reactor.output_class_published) |*total, *published| total.* +|= published.load(.monotonic);
    }
    try merged.writePrometheus(allocator, out);
}

pub fn writeReactorAcceptPrometheus(self: anytype, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    try out.appendSlice(allocator, "# HELP onyx_reactor_accepts_total Sockets admitted by reactor shard\n" ++
        "# TYPE onyx_reactor_accepts_total counter\n");
    for (self.reactors, 0..) |*reactor, shard| {
        try out.print(allocator, "onyx_reactor_accepts_total{{shard=\"{d}\"}} {d}\n", .{
            shard,
            reactor.accepted_count.load(.acquire),
        });
    }
}

pub fn writeSessionCredentialPrometheus(self: anytype, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    server_mod.lockSpin(&self.session_credential_churn_mu);
    const churn = self.session_credential_churn.snapshot();
    self.session_credential_churn_mu.unlock();
    var churn_buf: [2048]u8 = undefined;
    try out.appendSlice(allocator, try session_credential_churn.renderPrometheus(&churn_buf, churn));
    const now_wall: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    const report = self.session_replica_store.retentionReport(now_wall);
    try writePromGauge(allocator, out, "onyx_session_replica_entries", "Live session replica entries retained", report.entries);
    try writePromGauge(allocator, out, "onyx_session_replica_max_entries", "Configured live session replica entry cap", report.max_entries);
    try writePromGauge(allocator, out, "onyx_session_replica_tombstones", "Session replica revocation tombstones retained", report.tombstones);
    try writePromGauge(allocator, out, "onyx_session_replica_max_tombstones", "Configured soft cap for unknown-token revocation tombstones", report.max_tombstones);
    try writePromGauge(allocator, out, "onyx_session_replica_soft_capped_tombstones", "Tombstones counted against the unknown-token soft cap", report.soft_capped_tombstones);
    try writePromGauge(allocator, out, "onyx_session_replica_exported_tombstones", "Tombstones still exportable to peers by anti-entropy", report.exported_tombstones);
    try writePromGauge(allocator, out, "onyx_session_replica_local_only_tombstones", "Tombstones retained locally after their signed REVOKE expired", report.local_only_tombstones);
    try writePromGauge(allocator, out, "onyx_session_replica_worst_case_retained_bytes", "Worst-case bytes of signed replica wires under the combined entry and tombstone caps", report.worst_case_bytes);
    if (self.account_services) |svc| {
        const fence_stats = session_group_durable.stats(svc.store);
        try writePromGauge(allocator, out, "onyx_session_group_fences", "Durable session group revocation fences persisted in the account store", fence_stats.count);
        try writePromGauge(allocator, out, "onyx_session_group_fences_max", "Configured maximum durable session group revocation fences", fence_stats.max_fences);
    }
}

pub fn writeE2eeGroupPrometheus(self: anytype, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    const state = self.e2eeGroupOperationalState();
    try writePromGauge(allocator, out, "onyx_e2ee_group_local_authoring_enabled", "Whether this node accepts new locally authored E2EEGROUP controls (1=yes, 0=quiesced)", @as(u8, if (state.authoring_enabled) 1 else 0));
    try writePromGauge(allocator, out, "onyx_e2ee_group_current_capable_peers", "Direct mesh peers established with current E2EEGROUP support", state.current_peers);
    try writePromGauge(allocator, out, "onyx_e2ee_group_required_peers", "Configured or authenticated direct mesh peers required before authoring resumes", state.required_peers);
    try writePromGauge(allocator, out, "onyx_e2ee_group_activation_ready", "Whether every required direct mesh peer is current-capable (1=yes, 0=no)", @as(u8, if (state.activationReady()) 1 else 0));
    try writePromGauge(allocator, out, "onyx_e2ee_group_hop_custody", "Exact E2EEGROUP hop wires awaiting peer ACK", state.custody);
    try writePromGauge(allocator, out, "onyx_e2ee_group_ingress_receipts", "E2EEGROUP ingress receipts awaiting ACK_CONFIRM", state.receipts);
    try writePromGauge(allocator, out, "onyx_e2ee_group_pending", "Unsettled exact E2EEGROUP relay identities", state.pending);
}
