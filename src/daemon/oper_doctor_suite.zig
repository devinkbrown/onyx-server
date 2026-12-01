// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Operator diagnostic & hardening audit suite:
//! `DIAG LATENCY|MEMORY|SECURITY|HELIX` and `CONFIG AUDIT`
//! (Q01, Q05, Q06, T01, T02, T05).
//!
//! Pure grading logic is testable without a live server. Every emitted line
//! passes through `credential_redaction.redactInto`, `DIAG SECURITY` emits
//! booleans and counts ONLY (never key material), and `CONFIG AUDIT` never
//! echoes secrets or raw config values.

const std = @import("std");
const credential_redaction = @import("credential_redaction.zig");

pub const LatencyGrade = enum {
    idle,
    ok,
    elevated,
    degraded,

    pub fn label(self: LatencyGrade) []const u8 {
        return @tagName(self);
    }
};

/// Grade a latency series from its observed p99 (microseconds) and sample count (T01).
pub fn gradeLatency(p99_us: u64, count: u64) LatencyGrade {
    if (count == 0) return .idle;
    if (p99_us >= 100_000) return .degraded;
    if (p99_us >= 20_000) return .elevated;
    return .ok;
}

pub const MemoryInput = struct {
    budget_bytes: u64 = 0,
    per_client_bytes: u64 = 0,
    active_clients: usize = 0,
    channels: usize = 0,
    media_rooms: usize = 0,
    outbox_entries: usize = 0,
    valcache_hits: u64 = 0,
    valcache_misses: u64 = 0,
    budget_refusals: u64 = 0,
};

pub const MemoryReport = struct {
    estimated_client_bytes: u64,
    budget_pct: u8,
    valcache_hit_pct: u8,
    status: []const u8,
};

/// Summarize memory residency against `[resources].memory_budget_bytes` and
/// validation-cache hit effectiveness (T05/Q05).
pub fn evaluateMemoryBudget(input: MemoryInput) MemoryReport {
    const est_client_bytes = @as(u64, @intCast(input.active_clients)) *| input.per_client_bytes;
    const budget_pct: u8 = if (input.budget_bytes == 0)
        0
    else
        @intCast(@min(@as(u64, 100), (est_client_bytes *| 100) / input.budget_bytes));

    const total_lookups = input.valcache_hits +| input.valcache_misses;
    const hit_pct: u8 = if (total_lookups == 0)
        0
    else
        @intCast(@min(@as(u64, 100), (input.valcache_hits *| 100) / total_lookups));

    const status: []const u8 = if (input.budget_refusals > 0 or (input.budget_bytes > 0 and budget_pct >= 90))
        "critical"
    else if (input.budget_bytes > 0 and budget_pct >= 75)
        "warn"
    else if (input.budget_bytes == 0)
        "unbounded"
    else
        "ok";

    return .{
        .estimated_client_bytes = est_client_bytes,
        .budget_pct = budget_pct,
        .valcache_hit_pct = hit_pct,
        .status = status,
    };
}

pub const SecurityInput = struct {
    tls_enabled: bool = false,
    ktls_tx: bool = false,
    ktls_rx: bool = false,
    sasl_enabled: bool = false,
    sasl_auth_available: bool = false,
    allow_plaintext_sasl: bool = false,
    s2s_port_enabled: bool = false,
    s2s_secured: bool = false,
    require_secured: bool = false,
    meshpass_roots_count: usize = 0,
    mesh_trust_roots_count: usize = 0,
    cloak_configured: bool = false,
    cloak_opaque: bool = false,
    e2ee_authoring: bool = false,
    two_person_rule: bool = false,
};

pub const SecurityReport = struct {
    posture: []const u8,
    warnings: u8,
};

/// Grade node security posture from booleans and counts only — never key bytes (Q06).
pub fn gradeSecurityPosture(input: SecurityInput) SecurityReport {
    var warnings: u8 = 0;
    if (!input.tls_enabled) warnings += 1;
    if (input.allow_plaintext_sasl) warnings += 1;
    if (!input.cloak_configured) warnings += 1;
    if (input.s2s_port_enabled and !input.s2s_secured) warnings += 1;
    if (input.s2s_port_enabled and !input.require_secured) warnings += 1;

    const posture: []const u8 = if (warnings == 0)
        "hardened"
    else if (warnings <= 2)
        "standard"
    else
        "weak";

    return .{
        .posture = posture,
        .warnings = warnings,
    };
}

pub const HelixInput = struct {
    draining: bool = false,
    session_list_epoch: u64 = 1,
    relay_v2_activation_epoch: u64 = 0,
    blocker_count: usize = 0,
    first_blocker: []const u8 = "none",
    peers_up: usize = 0,
    peers_total: usize = 0,
    quorum: bool = true,
    partitioned: bool = false,
    s2s_links_active: usize = 0,
    s2s_tcp_active: usize = 0,
};

pub const HelixReport = struct {
    ready: bool,
    s2s_continuous: bool,
    status: []const u8,
};

/// Grade Helix hot-upgrade readiness, checkpoint blockers, and S2S continuity (Q05/Q06).
pub fn gradeHelixReadiness(input: HelixInput) HelixReport {
    const ready = input.blocker_count == 0 and input.quorum and !input.partitioned;
    const s2s_continuous = !input.partitioned and input.quorum and
        (input.peers_total == 0 or input.peers_up == input.peers_total) and
        input.s2s_links_active == input.s2s_tcp_active;

    const status: []const u8 = if (input.blocker_count > 0)
        "blocked"
    else if (!ready or !s2s_continuous)
        "degraded"
    else
        "ready";

    return .{
        .ready = ready,
        .s2s_continuous = s2s_continuous,
        .status = status,
    };
}

pub const max_audit_findings: usize = 12;

pub const ConfigAuditInput = struct {
    tls_enabled: bool = false,
    allow_plaintext_sasl: bool = false,
    sasl_enabled: bool = true,
    require_secured: bool = false,
    s2s_port: u16 = 0,
    s2s_secured: bool = false,
    cloak_present: bool = false,
    max_clients: u32 = 1024,
    resource_memory_budget_bytes: u64 = 0,
    media_enabled: bool = false,
    media_dtls_srtp: bool = false,
    ws_enabled: bool = false,
    ws_allow_plain: bool = false,
    registration_timeout_ms: i64 = 30_000,
    ping_timeout_ms: i64 = 60_000,
};

pub const ConfigAuditFinding = struct {
    category: []const u8,
    severity: []const u8,
    check: []const u8,
    detail: []const u8,
};

pub const ConfigAuditReport = struct {
    grade: []const u8 = "hardened",
    warns: u8 = 0,
    infos: u8 = 0,
    findings: [max_audit_findings]ConfigAuditFinding = undefined,
    len: usize = 0,

    pub fn slice(self: *const ConfigAuditReport) []const ConfigAuditFinding {
        return self.findings[0..self.len];
    }

    fn add(self: *ConfigAuditReport, category: []const u8, severity: []const u8, check: []const u8, detail: []const u8) void {
        if (std.mem.eql(u8, severity, "warn")) {
            self.warns +|= 1;
        } else if (std.mem.eql(u8, severity, "info")) {
            self.infos +|= 1;
        }
        if (self.len >= max_audit_findings) return;
        self.findings[self.len] = .{
            .category = category,
            .severity = severity,
            .check = check,
            .detail = detail,
        };
        self.len += 1;
    }
};

/// Audit live server configuration hardening posture without ever rendering
/// secrets, key material, or raw config text (Q01/Q06/T02).
pub fn auditConfig(input: ConfigAuditInput) ConfigAuditReport {
    var report = ConfigAuditReport{};

    if (!input.tls_enabled) {
        report.add("tls", "warn", "tls_disabled", "implicit TLS listener is not configured");
    }
    if (input.ws_enabled and input.ws_allow_plain) {
        report.add("tls", "warn", "ws_plaintext", "plaintext WebSocket listener is enabled");
    }
    if (input.allow_plaintext_sasl) {
        report.add("security", "warn", "plaintext_sasl", "plaintext password SASL is permitted");
    }
    if (!input.sasl_enabled) {
        report.add("security", "info", "sasl_disabled", "SASL authentication is disabled");
    }
    if (!input.cloak_present) {
        report.add("security", "warn", "cloak_disabled", "hostname cloaking is disabled");
    }
    if (input.s2s_port != 0 and !input.s2s_secured) {
        report.add("mesh", "warn", "s2s_unsecured", "S2S listener active without Mooring node identity");
    }
    if (input.s2s_port != 0 and !input.require_secured) {
        report.add("mesh", "warn", "s2s_plaintext_allowed", "require_secured is false on active S2S listener");
    }
    if (input.resource_memory_budget_bytes == 0) {
        report.add("limits", "info", "memory_budget_unbounded", "resource memory budget is 0 (admission off)");
    }
    if (input.max_clients == 0 or input.registration_timeout_ms <= 0 or input.ping_timeout_ms <= 0) {
        report.add("limits", "warn", "missing_connection_bounds", "client cap or registration/ping timeout is disabled");
    }
    if (input.media_enabled and !input.media_dtls_srtp) {
        report.add("media", "info", "media_dtls_srtp_off", "DTLS-SRTP is disabled on media transport");
    }

    if (report.len == 0) {
        report.add("posture", "ok", "baseline_hardened", "all security, TLS, mesh, limits, and media checks passed");
    }

    report.grade = if (report.warns == 0)
        "hardened"
    else if (report.warns <= 2)
        "advisory"
    else
        "needs_attention";

    return report;
}

pub fn emitRedacted(self: anytype, conn: anytype, raw: []const u8) !void {
    var red_buf: [512]u8 = undefined;
    const clean = credential_redaction.redactInto(raw, &red_buf);
    try self.noticeTo(conn, clean);
}

const latency_series_names = [_][]const u8{
    "tls_handshake",
    "privmsg_fanout",
    "mooring_rtt",
    "media_relay",
};

/// Dispatch `DIAG LATENCY|MEMORY|SECURITY|HELIX`. Returns `true` if handled.
pub fn handleDiagSubcommand(self: anytype, conn: anytype, sub: []const u8, params: []const []const u8) !bool {
    _ = params;
    var buf: [512]u8 = undefined;

    if (std.ascii.eqlIgnoreCase(sub, "LATENCY")) {
        const published = @constCast(&self.latency_stats.published);
        while (!published.mutex.tryLock()) std.Thread.yield() catch {};
        defer published.mutex.unlock();

        for (latency_series_names, 0..) |sname, idx| {
            const hist = published.histograms[idx];
            const cnt = hist.totalCount();
            const p50 = hist.valueAtPercentile(50.0);
            const p95 = hist.valueAtPercentile(95.0);
            const p99 = hist.valueAtPercentile(99.0);
            const max_us = hist.maxValue();
            const grade = gradeLatency(p99, cnt);
            const line = std.fmt.bufPrint(&buf, "DIAG LATENCY series={s} grade={s} count={d} p50_us={d} p95_us={d} p99_us={d} max_us={d}", .{
                sname,
                grade.label(),
                cnt,
                p50,
                p95,
                p99,
                max_us,
            }) catch continue;
            try emitRedacted(self, conn, line);
        }
        const summary = std.fmt.bufPrint(&buf, "DIAG LATENCY shards={d} series={d}", .{
            self.reactors.len,
            latency_series_names.len,
        }) catch return true;
        try emitRedacted(self, conn, summary);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "MEMORY")) {
        var active_clients: usize = 0;
        for (self.reactors) |*reactor| {
            active_clients += reactor.clients.len();
        }
        const channels = self.world.channelCount();
        const media_rooms = self.media_rooms.rooms.count();
        const outbox_entries = self.relay_v2_outbox.len();
        const hits = self.validation_cache.hits();
        const misses = self.validation_cache.misses();
        const refusals = self.resource_budget_refusals.load(.acquire);
        const budget = self.config.resource_memory_budget_bytes;
        const per_client = self.config.resource_per_client_bytes;

        const rep = evaluateMemoryBudget(.{
            .budget_bytes = budget,
            .per_client_bytes = per_client,
            .active_clients = active_clients,
            .channels = channels,
            .media_rooms = media_rooms,
            .outbox_entries = outbox_entries,
            .valcache_hits = hits,
            .valcache_misses = misses,
            .budget_refusals = refusals,
        });
        const line = std.fmt.bufPrint(&buf, "DIAG MEMORY status={s} budget_bytes={d} est_client_bytes={d} budget_pct={d} clients={d} channels={d} media_rooms={d} outbox={d} valcache_hits={d} valcache_misses={d} valcache_hit_pct={d} refusals={d}", .{
            rep.status,
            budget,
            rep.estimated_client_bytes,
            rep.budget_pct,
            active_clients,
            channels,
            media_rooms,
            outbox_entries,
            hits,
            misses,
            rep.valcache_hit_pct,
            refusals,
        }) catch return true;
        try emitRedacted(self, conn, line);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "SECURITY")) {
        const tls_enabled = self.config.tls_port != 0 and self.config.tls_cert_chain.len > 0;
        const s2s_port_enabled = self.config.s2s_port != 0;
        const s2s_secured = self.s2sSecured();
        const sasl_ready = self.authenticationAvailable();
        const cloak_configured = self.config.cloak_key != null;
        const e2ee_authoring = self.e2ee_group_local_authoring_enabled.load(.acquire);

        const sec_input = SecurityInput{
            .tls_enabled = tls_enabled,
            .ktls_tx = self.config.tls_ktls_tx,
            .ktls_rx = self.config.tls_ktls_rx,
            .sasl_enabled = self.config.sasl_enabled,
            .sasl_auth_available = sasl_ready,
            .allow_plaintext_sasl = self.config.allow_plaintext_password_sasl,
            .s2s_port_enabled = s2s_port_enabled,
            .s2s_secured = s2s_secured,
            .require_secured = self.config.require_secured,
            .meshpass_roots_count = self.meshpass_roots.len,
            .mesh_trust_roots_count = self.config.mesh_trust_roots.len,
            .cloak_configured = cloak_configured,
            .cloak_opaque = self.config.cloak_opaque,
            .e2ee_authoring = e2ee_authoring,
            .two_person_rule = self.config.two_person_rule,
        };
        const rep = gradeSecurityPosture(sec_input);

        const line1 = std.fmt.bufPrint(&buf, "DIAG SECURITY posture={s} warnings={d} tls={s} ktls_tx={s} ktls_rx={s} sasl={s} sasl_ready={s} plaintext_sasl={s}", .{
            rep.posture,
            rep.warnings,
            if (tls_enabled) "true" else "false",
            if (self.config.tls_ktls_tx) "true" else "false",
            if (self.config.tls_ktls_rx) "true" else "false",
            if (self.config.sasl_enabled) "true" else "false",
            if (sasl_ready) "true" else "false",
            if (self.config.allow_plaintext_password_sasl) "true" else "false",
        }) catch return true;
        try emitRedacted(self, conn, line1);

        const line2 = std.fmt.bufPrint(&buf, "DIAG SECURITY s2s_secured={s} require_secured={s} meshpass_roots={d} trust_roots={d} cloak_configured={s} cloak_opaque={s} e2ee_authoring={s} two_person_rule={s}", .{
            if (s2s_secured) "true" else "false",
            if (self.config.require_secured) "true" else "false",
            self.meshpass_roots.len,
            self.config.mesh_trust_roots.len,
            if (cloak_configured) "true" else "false",
            if (self.config.cloak_opaque) "true" else "false",
            if (e2ee_authoring) "true" else "false",
            if (self.config.two_person_rule) "true" else "false",
        }) catch return true;
        try emitRedacted(self, conn, line2);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "HELIX")) {
        const blocker_name: []const u8 = if (self.upgradeContinuityBlockerLocked()) |b| @tagName(b) else "none";
        const blocker_count: usize = if (std.mem.eql(u8, blocker_name, "none")) 0 else 1;
        const health = self.currentNodeHealth();
        const s2s_links: usize = @intCast(@max(@as(i64, 0), self.stats.s2s_links_active.load(.acquire)));
        const s2s_tcp: usize = @intCast(@max(@as(i64, 0), self.stats.s2s_tcp_active.load(.acquire)));

        const rep = gradeHelixReadiness(.{
            .draining = self.draining,
            .session_list_epoch = self.session_list_epoch,
            .relay_v2_activation_epoch = self.config.relay_v2_activation_epoch,
            .blocker_count = blocker_count,
            .first_blocker = blocker_name,
            .peers_up = health.mesh_peers_up,
            .peers_total = health.mesh_peers_total,
            .quorum = health.mesh_quorum,
            .partitioned = health.mesh_partitioned,
            .s2s_links_active = s2s_links,
            .s2s_tcp_active = s2s_tcp,
        });
        const line = std.fmt.bufPrint(&buf, "DIAG HELIX status={s} ready={s} s2s_continuous={s} epoch={d} relay_v2_epoch={d} draining={s} blocker={s} peers_up={d} peers_total={d} quorum={s} s2s_links={d} s2s_tcp={d}", .{
            rep.status,
            if (rep.ready) "true" else "false",
            if (rep.s2s_continuous) "true" else "false",
            self.session_list_epoch,
            self.config.relay_v2_activation_epoch,
            if (self.draining) "true" else "false",
            blocker_name,
            health.mesh_peers_up,
            health.mesh_peers_total,
            if (health.mesh_quorum) "true" else "false",
            s2s_links,
            s2s_tcp,
        }) catch return true;
        try emitRedacted(self, conn, line);
        return true;
    }

    return false;
}

/// Dispatch `CONFIG AUDIT`. Returns `true` if handled.
pub fn handleConfigSubcommand(self: anytype, conn: anytype, sub: []const u8, params: []const []const u8) !bool {
    _ = params;
    if (!std.ascii.eqlIgnoreCase(sub, "AUDIT")) return false;

    const rep = auditConfig(.{
        .tls_enabled = self.config.tls_port != 0 and self.config.tls_cert_chain.len > 0,
        .allow_plaintext_sasl = self.config.allow_plaintext_password_sasl,
        .sasl_enabled = self.config.sasl_enabled,
        .require_secured = self.config.require_secured,
        .s2s_port = self.config.s2s_port,
        .s2s_secured = self.s2sSecured(),
        .cloak_present = self.config.cloak_key != null,
        .max_clients = self.config.max_clients,
        .resource_memory_budget_bytes = self.config.resource_memory_budget_bytes,
        .media_enabled = self.config.media_enabled,
        .media_dtls_srtp = self.config.media_dtls_srtp,
        .ws_enabled = self.config.ws_enabled,
        .ws_allow_plain = self.config.ws_allow_plain,
        .registration_timeout_ms = self.config.registration_timeout_ms,
        .ping_timeout_ms = self.config.ping_timeout_ms,
    });

    var buf: [512]u8 = undefined;
    for (rep.slice()) |f| {
        const line = std.fmt.bufPrint(&buf, "CONFIG AUDIT category={s} severity={s} check={s} :{s}", .{
            f.category,
            f.severity,
            f.check,
            f.detail,
        }) catch continue;
        try emitRedacted(self, conn, line);
    }
    const summary = std.fmt.bufPrint(&buf, "CONFIG AUDIT grade={s} warns={d} infos={d} findings={d}", .{
        rep.grade,
        rep.warns,
        rep.infos,
        rep.len,
    }) catch return true;
    try emitRedacted(self, conn, summary);
    return true;
}

test "oper_doctor_suite grades latency, memory, security, helix, and config audit" {
    const testing = std.testing;

    try testing.expectEqual(LatencyGrade.idle, gradeLatency(0, 0));
    try testing.expectEqual(LatencyGrade.ok, gradeLatency(500, 10));
    try testing.expectEqual(LatencyGrade.elevated, gradeLatency(25_000, 10));
    try testing.expectEqual(LatencyGrade.degraded, gradeLatency(150_000, 10));

    const mem_ok = evaluateMemoryBudget(.{
        .budget_bytes = 1000,
        .per_client_bytes = 50,
        .active_clients = 10,
        .valcache_hits = 90,
        .valcache_misses = 10,
    });
    try testing.expectEqualStrings("ok", mem_ok.status);
    try testing.expectEqual(@as(u8, 50), mem_ok.budget_pct);
    try testing.expectEqual(@as(u8, 90), mem_ok.valcache_hit_pct);

    const mem_crit = evaluateMemoryBudget(.{
        .budget_bytes = 1000,
        .per_client_bytes = 100,
        .active_clients = 10,
        .budget_refusals = 2,
    });
    try testing.expectEqualStrings("critical", mem_crit.status);

    const sec_hard = gradeSecurityPosture(.{
        .tls_enabled = true,
        .sasl_enabled = true,
        .sasl_auth_available = true,
        .s2s_port_enabled = true,
        .s2s_secured = true,
        .require_secured = true,
        .cloak_configured = true,
    });
    try testing.expectEqualStrings("hardened", sec_hard.posture);
    try testing.expectEqual(@as(u8, 0), sec_hard.warnings);

    const sec_weak = gradeSecurityPosture(.{
        .allow_plaintext_sasl = true,
        .s2s_port_enabled = true,
    });
    try testing.expectEqualStrings("weak", sec_weak.posture);
    try testing.expect(sec_weak.warnings >= 3);

    const hx_ready = gradeHelixReadiness(.{ .peers_up = 2, .peers_total = 2, .s2s_links_active = 2, .s2s_tcp_active = 2 });
    try testing.expect(hx_ready.ready);
    try testing.expect(hx_ready.s2s_continuous);
    try testing.expectEqualStrings("ready", hx_ready.status);

    const hx_blk = gradeHelixReadiness(.{ .blocker_count = 1, .first_blocker = "media_rooms" });
    try testing.expect(!hx_blk.ready);
    try testing.expectEqualStrings("blocked", hx_blk.status);

    const cfg_hard = auditConfig(.{
        .tls_enabled = true,
        .cloak_present = true,
        .s2s_port = 6699,
        .s2s_secured = true,
        .require_secured = true,
        .resource_memory_budget_bytes = 64 * 1024 * 1024,
        .media_enabled = true,
        .media_dtls_srtp = true,
    });
    try testing.expectEqualStrings("hardened", cfg_hard.grade);
    try testing.expectEqual(@as(u8, 0), cfg_hard.warns);
}

test "oper_doctor_suite handlers emit scrubbed notices and never expose key material" {
    const testing = std.testing;

    const FakeHist = struct {
        cnt: u64 = 0,
        p50: u64 = 0,
        p95: u64 = 0,
        p99: u64 = 0,
        max_v: u64 = 0,
        pub fn totalCount(h: @This()) u64 {
            return h.cnt;
        }
        pub fn valueAtPercentile(h: @This(), p: f64) u64 {
            if (p <= 50.0) return h.p50;
            if (p <= 95.0) return h.p95;
            return h.p99;
        }
        pub fn maxValue(h: @This()) u64 {
            return h.max_v;
        }
    };
    const FakeReactor = struct {
        clients_len: usize = 4,
        clients: struct {
            len_val: usize,
            pub fn len(c: @This()) usize {
                return c.len_val;
            }
        },
    };
    const secret_canary = "sst_0123456789abcdef0123456789abcdef";

    const FakeServer = struct {
        allocator: std.mem.Allocator,
        reactors: []FakeReactor,
        latency_stats: struct {
            published: struct {
                mutex: std.atomic.Mutex = .unlocked,
                histograms: [4]FakeHist = .{
                    .{ .cnt = 12, .p50 = 120, .p95 = 350, .p99 = 500, .max_v = 800 },
                    .{ .cnt = 100, .p50 = 40, .p95 = 180, .p99 = 400, .max_v = 900 },
                    .{},
                    .{},
                },
            } = .{},
        } = .{},
        world: struct {
            pub fn channelCount(_: *const @This()) usize {
                return 3;
            }
        } = .{},
        media_rooms: struct {
            rooms: struct {
                pub fn count(_: *const @This()) usize {
                    return 1;
                }
            } = .{},
        } = .{},
        relay_v2_outbox: struct {
            pub fn len(_: *const @This()) usize {
                return 2;
            }
        } = .{},
        validation_cache: struct {
            pub fn hits(_: *const @This()) u64 {
                return 80;
            }
            pub fn misses(_: *const @This()) u64 {
                return 20;
            }
        } = .{},
        resource_budget_refusals: std.atomic.Value(u64) = .init(0),
        config: struct {
            resource_memory_budget_bytes: u64 = 1024 * 1024,
            resource_per_client_bytes: u64 = 4096,
            tls_port: u16 = 6697,
            tls_cert_chain: []const []const u8 = &.{"cert"},
            tls_ktls_tx: bool = true,
            tls_ktls_rx: bool = true,
            sasl_enabled: bool = true,
            allow_plaintext_password_sasl: bool = false,
            s2s_port: u16 = 6699,
            require_secured: bool = true,
            mesh_trust_roots: []const []const u8 = &.{"root1"},
            cloak_key: ?[32]u8 = @splat(0xaa),
            cloak_opaque: bool = true,
            two_person_rule: bool = true,
            relay_v2_activation_epoch: u64 = 7,
            max_clients: u32 = 1024,
            media_enabled: bool = true,
            media_dtls_srtp: bool = true,
            ws_enabled: bool = false,
            ws_allow_plain: bool = false,
            registration_timeout_ms: i64 = 30_000,
            ping_timeout_ms: i64 = 60_000,
            mesh_pass: []const u8 = secret_canary,
        } = .{},
        meshpass_roots: []const u8 = &.{ 1, 2 },
        e2ee_group_local_authoring_enabled: std.atomic.Value(bool) = .init(true),
        draining: bool = false,
        session_list_epoch: u64 = 4,
        stats: struct {
            s2s_links_active: std.atomic.Value(i64) = .init(2),
            s2s_tcp_active: std.atomic.Value(i64) = .init(2),
        } = .{},
        notices: std.ArrayList([]u8) = .empty,

        pub fn deinit(s: *@This()) void {
            for (s.notices.items) |n| s.allocator.free(n);
            s.notices.deinit(s.allocator);
        }
        pub fn s2sSecured(_: *const @This()) bool {
            return true;
        }
        pub fn authenticationAvailable(_: *const @This()) bool {
            return true;
        }
        pub fn upgradeContinuityBlockerLocked(_: *const @This()) ?enum { media_rooms } {
            return null;
        }
        pub fn currentNodeHealth(_: *const @This()) struct {
            mesh_peers_up: u32 = 2,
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

    var r_arr = [_]FakeReactor{.{ .clients = .{ .len_val = 5 } }};
    var srv = FakeServer{ .allocator = testing.allocator, .reactors = &r_arr };
    defer srv.deinit();

    try testing.expect(!try handleDiagSubcommand(&srv, @as(u8, 0), "BUNDLE", &.{"BUNDLE"}));
    try testing.expect(try handleDiagSubcommand(&srv, @as(u8, 0), "LATENCY", &.{"LATENCY"}));
    try testing.expect(try handleDiagSubcommand(&srv, @as(u8, 0), "MEMORY", &.{"MEMORY"}));
    try testing.expect(try handleDiagSubcommand(&srv, @as(u8, 0), "SECURITY", &.{"SECURITY"}));
    try testing.expect(try handleDiagSubcommand(&srv, @as(u8, 0), "HELIX", &.{"HELIX"}));
    try testing.expect(!try handleConfigSubcommand(&srv, @as(u8, 0), "PREVIEW", &.{"PREVIEW"}));
    try testing.expect(try handleConfigSubcommand(&srv, @as(u8, 0), "AUDIT", &.{"AUDIT"}));

    // Scrubbing canary test through emitRedacted.
    try emitRedacted(&srv, @as(u8, 0), "DIAG TEST token=" ++ secret_canary ++ " meshpass=supersecret");

    var saw_latency = false;
    var saw_memory = false;
    var saw_security = false;
    var saw_helix = false;
    var saw_audit = false;
    for (srv.notices.items) |line| {
        try testing.expect(std.mem.indexOf(u8, line, secret_canary) == null);
        try testing.expect(std.mem.indexOf(u8, line, "supersecret") == null);
        try testing.expect(std.mem.indexOf(u8, line, "aaaa") == null);
        if (std.mem.startsWith(u8, line, "DIAG LATENCY series=tls_handshake grade=ok count=12 p50_us=120")) saw_latency = true;
        if (std.mem.startsWith(u8, line, "DIAG MEMORY status=ok")) saw_memory = true;
        if (std.mem.indexOf(u8, line, "cloak_configured=true") != null) saw_security = true;
        if (std.mem.startsWith(u8, line, "DIAG HELIX status=ready ready=true s2s_continuous=true epoch=4")) saw_helix = true;
        if (std.mem.startsWith(u8, line, "CONFIG AUDIT grade=hardened warns=0")) saw_audit = true;
    }
    try testing.expect(saw_latency);
    try testing.expect(saw_memory);
    try testing.expect(saw_security);
    try testing.expect(saw_helix);
    try testing.expect(saw_audit);
}
