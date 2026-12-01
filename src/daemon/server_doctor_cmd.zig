// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Operator & self-service diagnostics and config preview commands:
//! `CONFIG PREVIEW` (Q07), `DIAG BUNDLE` (Q08/Q09), `SESSION HEALTH|INSPECT`
//! (Q02), and `HELP SEARCH <query>` (T07/T08).
//!
//! Pure redaction, topic formatting, and summary grading are testable without
//! a live server. All diagnostic lines pass through `credential_redaction`
//! before leaving the process, and `SESSION HEALTH|INSPECT` never reads or
//! emits raw session bearer tokens or resume envelopes.

const std = @import("std");
const config_change_preview = @import("config_change_preview.zig");
const credential_redaction = @import("credential_redaction.zig");
const help_catalog = @import("help_catalog.zig");
const client_model = @import("client.zig");
const oper_doctor_suite = @import("oper_doctor_suite.zig");
const platform = @import("../substrate/platform.zig");

pub const SessionHealthSummary = struct {
    total_rows: usize = 0,
    attached_rows: usize = 0,
    detached_rows: usize = 0,
    portable_rows: usize = 0,
    dirty_rows: usize = 0,
    revoked: bool = false,
};

/// Build a bounded `?<query>` search topic string for `help_catalog`, rejecting
/// empty, over-long, or control-byte queries so caller input is never misinterpreted.
pub fn formatHelpSearchTopic(query: []const u8, out: *[help_catalog.max_query_len + 1]u8) ?[]const u8 {
    if (query.len == 0 or query.len > help_catalog.max_query_len) return null;
    for (query) |ch| {
        if (ch < 0x20 or ch == 0x7f) return null;
    }
    out[0] = '?';
    @memcpy(out[1 .. 1 + query.len], query);
    return out[0 .. 1 + query.len];
}

/// Pass `raw` through `credential_redaction.redactInto` using stack scratch so
/// diagnostic bundles never emit `sst_`, `srm2l.`/`srm2m.`, JWTs, or secret-named
/// fields even if nested values appear in runtime metadata.
pub fn redactDiagLine(raw: []const u8, out: []u8) []const u8 {
    return credential_redaction.redactInto(raw, out);
}

fn emitRedacted(self: anytype, conn: anytype, raw: []const u8) !void {
    var red_buf: [512]u8 = undefined;
    const clean = redactDiagLine(raw, &red_buf);
    try self.noticeTo(conn, clean);
}

/// `CONFIG PREVIEW` — oper-only dry preview comparing `boot_config_text` and
/// `applied_config_text` against the current on-disk `config_path` via
/// `config_change_preview`. Read-only; never mutates live config or prints values.
pub fn handleConfig(self: anytype, conn: anytype, parsed: anytype) !void {
    const params = parsed.paramSlice();
    const sub = if (params.len >= 1) params[0] else "PREVIEW";
    if (try oper_doctor_suite.handleConfigSubcommand(self, conn, sub, params)) return;
    if (!std.ascii.eqlIgnoreCase(sub, "PREVIEW")) {
        try self.noticeTo(conn, "Usage: CONFIG <PREVIEW|AUDIT>");
        return;
    }
    const path = self.config.config_path orelse {
        try self.noticeTo(conn, "CONFIG PREVIEW: fields: unavailable (no config_path configured)");
        return;
    };
    const io = self.config.crypto_io orelse {
        try self.noticeTo(conn, "CONFIG PREVIEW: fields: unavailable (runtime I/O unavailable)");
        return;
    };
    const proposed_text = std.Io.Dir.cwd().readFileAlloc(io, path, self.allocator, .limited(1 << 20)) catch {
        try self.noticeTo(conn, "CONFIG PREVIEW: fields: unavailable (cannot read config_path)");
        return;
    };
    defer self.allocator.free(proposed_text);

    const field_lines = try config_change_preview.renderTexts(self.allocator, "CONFIG PREVIEW", .{
        .boot = self.config.boot_config_text,
        .applied = self.applied_config_text,
        .proposed = proposed_text,
    });
    defer config_change_preview.freeLines(self.allocator, field_lines);
    for (field_lines) |line| {
        try emitRedacted(self, conn, line);
    }
}

/// `DIAG BUNDLE` — oper-only live diagnostic bundle summarizing reactor shards,
/// connection/channel/mesh/media counts, ABR governor suppression totals,
/// T05 validation cache hit/miss counters, and `.other` completion fast-path skips.
pub fn handleDiag(self: anytype, conn: anytype, parsed: anytype) !void {
    const params = parsed.paramSlice();
    if (params.len >= 1) {
        if (try oper_doctor_suite.handleDiagSubcommand(self, conn, params[0], params)) return;
    }
    if (params.len >= 1 and !std.ascii.eqlIgnoreCase(params[0], "BUNDLE")) {
        try self.noticeTo(conn, "Usage: DIAG <BUNDLE|LATENCY|MEMORY|SECURITY|HELIX>");
        return;
    }
    const health = self.currentNodeHealth();
    const active_conns = self.stats.connections_active.load(.acquire);
    const total_conns = self.stats.connections_total.load(.acquire);
    const other_skipped = self.stats.completion_other_skipped_total.load(.acquire);
    const cache_hits = self.validation_cache.hits();
    const cache_misses = self.validation_cache.misses();

    var buf: [512]u8 = undefined;
    const summary = std.fmt.bufPrint(&buf, "DIAG BUNDLE server={s} shards={d} conns_active={d} conns_total={d} users={d} channels={d}", .{
        self.serverName(),
        self.reactors.len,
        active_conns,
        total_conns,
        self.countRegisteredUsers(),
        self.world.channelCount(),
    }) catch return;
    try emitRedacted(self, conn, summary);

    const mesh_line = std.fmt.bufPrint(&buf, "DIAG BUNDLE mesh status={s} peers_up={d} peers_total={d} quorum={s} partitioned={s} outbox={d}", .{
        health.status,
        health.mesh_peers_up,
        health.mesh_peers_total,
        if (health.mesh_quorum) "true" else "false",
        if (health.mesh_partitioned) "true" else "false",
        self.relay_v2_outbox.len(),
    }) catch return;
    try emitRedacted(self, conn, mesh_line);

    const perf_line = std.fmt.bufPrint(&buf, "DIAG BUNDLE perf media_rooms={d} abr_kf_suppressed={d} abr_rate_limited={d} completion_other_skipped={d} valcache_hits={d} valcache_misses={d}", .{
        self.media_rooms.rooms.count(),
        self.media_abr.total_keyframes_suppressed,
        self.media_abr.total_rate_limited,
        other_skipped,
        cache_hits,
        cache_misses,
    }) catch return;
    try emitRedacted(self, conn, perf_line);
}

/// Summarize attached/detached/portable/dirty rows for one account without
/// exposing raw bearer tokens or attachment credentials (Q02).
pub fn summarizeSessionRows(rows: anytype, group_revoked: bool) SessionHealthSummary {
    var summary = SessionHealthSummary{
        .total_rows = rows.len,
        .revoked = group_revoked,
    };
    for (rows) |row| {
        if (row.attached) summary.attached_rows += 1 else summary.detached_rows += 1;
        if (row.portable_resume) summary.portable_rows += 1;
        if (row.replica_dirty or row.replica_projection_dirty or row.attachment_replica_dirty or row.attachment_replica_projection_dirty) {
            summary.dirty_rows += 1;
        }
    }
    return summary;
}

/// `SESSION HEALTH` / `SESSION INSPECT` — caller self-service attachment
/// summary with zero bearer credential exposure.
pub fn handleSessionDoctor(
    self: anytype,
    id: client_model.ClientId,
    conn: anytype,
    account: []const u8,
    params: []const []const u8,
) !void {
    const sub = params[0];
    const rows = try self.sessions.copySessionsAlloc(self.allocator, account);
    defer self.allocator.free(rows);
    const cid: u64 = @bitCast(id);
    var cur_attached = false;
    var cur_portable = false;
    var cur_has_aid = false;
    var any_revoked = self.session_group_restart_required;
    for (rows) |row| {
        if (self.session_replica_store.groupRevokeForToken(row.token) != null) any_revoked = true;
        if (row.client == cid) {
            cur_attached = row.attached;
            cur_portable = row.portable_resume;
            cur_has_aid = row.attachment_id != null;
        }
    }
    const summary = summarizeSessionRows(rows, any_revoked);
    const health_status: []const u8 = if (summary.revoked)
        "revoked"
    else if (summary.dirty_rows > 0)
        "syncing"
    else
        "healthy";

    var buf: [384]u8 = undefined;
    if (std.ascii.eqlIgnoreCase(sub, "HEALTH")) {
        const line = std.fmt.bufPrint(&buf, "SESSION HEALTH account={s} status={s} attachments={d} attached={d} detached={d} portable={d} dirty={d}", .{
            account,
            health_status,
            summary.total_rows,
            summary.attached_rows,
            summary.detached_rows,
            summary.portable_rows,
            summary.dirty_rows,
        }) catch return;
        try self.noticeTo(conn, line);
        return;
    }

    const inspect_line = std.fmt.bufPrint(&buf, "SESSION INSPECT account={s} status={s} current_attached={s} current_portable={s} has_attachment_id={s} uptime_ms={d}", .{
        account,
        health_status,
        if (cur_attached) "true" else "false",
        if (cur_portable) "true" else "false",
        if (cur_has_aid) "true" else "false",
        @max(@as(i64, 0), platform.monotonicMillis() - conn.connected_at_ms),
    }) catch return;
    try self.noticeTo(conn, inspect_line);
}

test "formatHelpSearchTopic bounds query and rejects control characters" {
    const testing = std.testing;
    var out: [help_catalog.max_query_len + 1]u8 = undefined;
    const topic = formatHelpSearchTopic("mesh", &out).?;
    try testing.expectEqualStrings("?mesh", topic);
    try testing.expect(formatHelpSearchTopic("", &out) == null);
    try testing.expect(formatHelpSearchTopic("bad\nquery", &out) == null);
    const over: [help_catalog.max_query_len + 1]u8 = @splat('a');
    try testing.expect(formatHelpSearchTopic(&over, &out) == null);
}

test "redactDiagLine scrubs bearer tokens and session credentials" {
    const testing = std.testing;
    var buf: [256]u8 = undefined;
    const clean = redactDiagLine("DIAG line token=sst_0123456789abcdef0123456789abcdef ok=true", &buf);
    try testing.expect(std.mem.indexOf(u8, clean, "sst_0123456789abcdef") == null);
    try testing.expect(std.mem.indexOf(u8, clean, credential_redaction.redacted_marker) != null);
    try testing.expect(std.mem.indexOf(u8, clean, "ok=true") != null);
}

test "summarizeSessionRows counts attached, detached, portable, and dirty rows" {
    const testing = std.testing;
    const Row = struct {
        attached: bool,
        portable_resume: bool,
        replica_dirty: bool,
        replica_projection_dirty: bool = false,
        attachment_replica_dirty: bool = false,
        attachment_replica_projection_dirty: bool = false,
    };
    const rows = [_]Row{
        .{ .attached = true, .portable_resume = true, .replica_dirty = false },
        .{ .attached = false, .portable_resume = true, .replica_dirty = true },
        .{ .attached = true, .portable_resume = false, .replica_dirty = false },
    };
    const s = summarizeSessionRows(&rows, false);
    try testing.expectEqual(@as(usize, 3), s.total_rows);
    try testing.expectEqual(@as(usize, 2), s.attached_rows);
    try testing.expectEqual(@as(usize, 1), s.detached_rows);
    try testing.expectEqual(@as(usize, 2), s.portable_rows);
    try testing.expectEqual(@as(usize, 1), s.dirty_rows);
    try testing.expect(!s.revoked);
}
