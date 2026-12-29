// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Public `status.json` builder and directory ranking extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const chanstats_mod = server_mod.chanstats_mod;
const services_mod = server_mod.services_mod;
const platform = server_mod.platform;
const writeJsonEscaped = server_mod.writeJsonEscaped;

pub fn directoryRankScore(public_activity: chanstats_mod.ChanStats.PublicSummary) u64 {
    return public_activity.messages +| (public_activity.active_channels_24h *| 100) +| (public_activity.channels *| 10);
}

pub fn meshAdmissionMode(self: anytype) []const u8 {
    if (self.meshpass_roots.len != 0) return "signed";
    if (self.config.mesh_pass.len != 0) return "shared-secret";
    return "open";
}

/// Pure builder for `status.json` (see `writeStatusJson`). Returns the JSON
/// slice backed by `buf`; on overflow returns whatever was written so far
/// (best-effort, never fails). Separated so it is testable without file I/O.
pub fn buildStatusJson(self: anytype, buf: []u8) []const u8 {
    const Server = @TypeOf(self.*);
    var w = std.Io.Writer.fixed(buf);
    const now_unix = @divTrunc(platform.realtimeMillis(), 1000);
    const uptime: i64 = @max(0, now_unix - self.boot_unix);
    const now_mono: u64 = @intCast(@max(@as(i64, 0), self.nowMs()));

    w.writeAll("{\"generated_at\":") catch return w.buffered();
    w.print("{d}", .{now_unix}) catch return w.buffered();
    w.writeAll(",\"network\":") catch return w.buffered();
    writeJsonEscaped(&w, self.config.network_name) catch return w.buffered();
    w.writeAll(",\"node\":") catch return w.buffered();
    writeJsonEscaped(&w, self.serverName()) catch return w.buffered();
    w.writeAll(",\"description\":") catch return w.buffered();
    writeJsonEscaped(&w, self.config.server_description) catch return w.buffered();
    w.writeAll(",\"icon_url\":") catch return w.buffered();
    if (self.config.network_icon_url.len != 0) {
        writeJsonEscaped(&w, self.config.network_icon_url) catch return w.buffered();
    } else {
        w.writeAll("null") catch return w.buffered();
    }
    w.print(",\"discoverable\":{s}", .{if (self.config.network_discoverable) "true" else "false"}) catch return w.buffered();
    w.print(",\"uptime_seconds\":{d}", .{uptime}) catch return w.buffered();
    w.print(",\"users_online\":{d}", .{self.meshUserCount()}) catch return w.buffered();
    const public_activity = self.chanstats.publicSummary(platform.realtimeMillis());
    w.print(",\"activity\":{{\"channels\":{d},\"messages\":{d},\"active_channels_24h\":{d},\"last_active\":", .{
        public_activity.channels,
        public_activity.messages,
        public_activity.active_channels_24h,
    }) catch return w.buffered();
    if (public_activity.last_active_ms) |last| {
        w.print("{d}", .{@divFloor(last, 1000)}) catch return w.buffered();
    } else {
        w.writeAll("null") catch return w.buffered();
    }
    w.writeAll(",\"heatline\":[") catch return w.buffered();
    for (public_activity.heatline[0..public_activity.heatline_len], 0..) |messages, i| {
        if (i != 0) w.writeAll(",") catch return w.buffered();
        w.print("{d}", .{messages}) catch return w.buffered();
    }
    w.writeAll("]") catch return w.buffered();
    w.writeAll("}") catch return w.buffered();
    w.print(",\"directory\":{{\"listed\":{s},\"rank_score\":{d},\"last_active\":", .{
        if (self.config.network_discoverable) "true" else "false",
        directoryRankScore(public_activity),
    }) catch return w.buffered();
    if (public_activity.last_active_ms) |last| {
        w.print("{d}", .{@divFloor(last, 1000)}) catch return w.buffered();
    } else {
        w.writeAll("null") catch return w.buffered();
    }
    w.writeAll(",\"entry\":{\"network\":") catch return w.buffered();
    writeJsonEscaped(&w, self.config.network_name) catch return w.buffered();
    w.writeAll(",\"node\":") catch return w.buffered();
    writeJsonEscaped(&w, self.serverName()) catch return w.buffered();
    w.writeAll(",\"description\":") catch return w.buffered();
    writeJsonEscaped(&w, self.config.server_description) catch return w.buffered();
    w.print(",\"users_online\":{d},\"channels\":{d},\"messages\":{d},\"active_channels_24h\":{d}}}}}", .{
        self.meshUserCount(),
        public_activity.channels,
        public_activity.messages,
        public_activity.active_channels_24h,
    }) catch return w.buffered();
    w.print(",\"features\":{{\"s2s\":{s},\"websocket\":{s},\"webtransport\":{s},\"proxy_protocol\":{s},\"media\":{s},\"webpush\":{s},\"webauthn\":{s},\"webhook\":{s},\"metrics\":{s},\"sts\":{s},\"raw_public_key\":{s},\"orowasm\":{s},\"geo\":{s},\"connection_throttle\":{s},\"mesh_clone_limit\":{s},\"reputation_gate\":{s},\"dnsbl\":{s}}}", .{
        if (self.config.s2s_port != 0 or self.config.mesh_connect.len != 0) "true" else "false",
        if (self.config.ws_enabled) "true" else "false",
        if (self.config.webtransport_port != 0) "true" else "false",
        if (self.config.proxy_protocol_enabled and self.config.trusted_proxies.len != 0) "true" else "false",
        if (self.config.media_enabled) "true" else "false",
        if (self.config.webpush_vapid_pub.len != 0) "true" else "false",
        if (self.config.webauthn_rp_id != null and self.config.webauthn_origins.len != 0) "true" else "false",
        if (self.config.webhook_enabled) "true" else "false",
        if (self.config.metrics_port != 0) "true" else "false",
        if (self.config.sts_value != null) "true" else "false",
        if (self.config.tls_raw_public_key) "true" else "false",
        if (self.config.wasm_plugin_dir.len != 0) "true" else "false",
        if (self.config.geo_enabled) "true" else "false",
        if (self.config.throttle_connects != 0) "true" else "false",
        if (self.config.max_clones_per_ip_net != 0) "true" else "false",
        if (self.config.reputation_refuse_threshold != 0) "true" else "false",
        if (self.config.dnsbl != null) "true" else "false",
    }) catch return w.buffered();
    w.print(",\"mesh\":{{\"quorum\":{s},\"partitioned\":{s},\"components\":{d}}}", .{
        if (self.partition_quorum) "true" else "false",
        if (self.partition_split) "true" else "false",
        self.partition_components,
    }) catch return w.buffered();
    const relay_v2_roster_digest = std.fmt.bytesToHex(
        self.relay_v2_activation_state.roster_digest,
        .lower,
    );
    w.print(",\"relay_v2\":{{\"bridge_implemented\":true,\"authoring\":\"{s}\",\"authoring_eligible\":{s},\"activation_epoch\":{d},\"roster_count\":{d},\"roster_digest\":", .{
        @tagName(self.relay_v2_activation_state.mode),
        if (self.authoredRelayV2Configured()) "true" else "false",
        self.relay_v2_activation_state.activation_epoch,
        self.config.relay_v2_roster.len,
    }) catch return w.buffered();
    if (self.relay_v2_activation_state.activation_epoch == 0) {
        w.writeAll("null") catch return w.buffered();
    } else {
        w.print("\"{s}\"", .{&relay_v2_roster_digest}) catch return w.buffered();
    }
    w.writeAll("}") catch return w.buffered();
    w.writeAll(",\"mesh_admission\":{\"mode\":") catch return w.buffered();
    writeJsonEscaped(&w, meshAdmissionMode(self)) catch return w.buffered();
    w.print(",\"secured_s2s\":{s},\"require_secured\":{s},\"require_signed_frames\":{s},\"roots\":{d},\"token_present\":{s},\"min_revocation_epoch\":{d}}}", .{
        if (self.s2sSecured()) "true" else "false",
        if (self.config.require_secured) "true" else "false",
        if (self.config.s2s_config.require_signed_frames) "true" else "false",
        self.meshpass_roots.len,
        if (self.mesh_admission_token.len != 0) "true" else "false",
        self.config.mesh_admission_min_revocation_epoch,
    }) catch return w.buffered();
    const kt_status = if (self.account_services) |svc|
        svc.keyTransparencyStatus()
    else
        services_mod.Services.KeyTransparencyStatus{ .enabled = false };
    w.writeAll(",\"accounts\":{\"key_transparency\":{\"enabled\":") catch return w.buffered();
    w.writeAll(if (kt_status.enabled) "true" else "false") catch return w.buffered();
    w.writeAll(",\"available\":") catch return w.buffered();
    w.writeAll(if (kt_status.available) "true" else "false") catch return w.buffered();
    w.writeAll(",\"semantics\":\"observational\",\"scope\":\"node-local\"") catch return w.buffered();
    w.print(",\"entries\":{d},\"root\":", .{kt_status.entries}) catch return w.buffered();
    if (kt_status.enabled and kt_status.available) {
        const root_hex = std.fmt.bytesToHex(kt_status.root, .lower);
        w.print("\"{s}\"", .{&root_hex}) catch return w.buffered();
    } else {
        w.writeAll("null") catch return w.buffered();
    }
    w.writeAll("}}") catch return w.buffered();
    const history_root_hex = std.fmt.bytesToHex(self.history.root(), .lower);
    w.print(",\"history\":{{\"targets\":{d},\"entries\":{d},\"tombstones\":{d},\"root\":\"{s}\"}}", .{
        self.history.targetCount(),
        self.history.totalStoredCount(),
        self.history.tombstoneCount(),
        &history_root_hex,
    }) catch return w.buffered();

    w.writeAll(",\"peers\":[") catch return w.buffered();
    var first = true;
    for (self.peer_health.entries.items) |*slot| {
        const h = &slot.health;
        if (!first) w.writeAll(",") catch return w.buffered();
        first = false;
        w.writeAll("{\"name\":") catch return w.buffered();
        writeJsonEscaped(&w, slot.name()) catch return w.buffered();
        w.print(",\"state\":\"{s}\"", .{Server.peerStatusString(h.state)}) catch return w.buffered();
        w.print(",\"up\":{s}", .{if (h.state == .established) "true" else "false"}) catch return w.buffered();
        if (h.ewma_rtt_ms) |rtt| {
            w.print(",\"rtt_ms\":{d}", .{@as(u64, @intFromFloat(@max(0, rtt)))}) catch return w.buffered();
        } else {
            w.writeAll(",\"rtt_ms\":null") catch return w.buffered();
        }
        w.print(",\"since_seconds\":{d}", .{@divTrunc(h.since(now_mono), 1000)}) catch return w.buffered();
        w.writeAll("}") catch return w.buffered();
    }
    w.writeAll("]}") catch return w.buffered();
    return w.buffered();
}
