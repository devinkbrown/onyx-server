// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Boot glue: map a parsed `config_format.Config` onto the runtime
//! `server.Config`, and load it from a settings file at startup.
//!
//! The daemon previously hardcoded its listen port and ignored config entirely;
//! this wires the (most complete) config parser into the boot path. Mapping is
//! conservative — a field is overridden only when the config supplies a
//! meaningful value, otherwise the caller's defaults stand.
const std = @import("std");
const builtin = @import("builtin");
const dlog = @import("dlog.zig");

const config_format = @import("config_format.zig");
const mooring_handshake = @import("../crypto/mooring_handshake.zig");
const tls_client = @import("../crypto/tls_client.zig");
const server = @import("server.zig");
const webtransport_listener = @import("webtransport_listener.zig");
const oper_mod = @import("oper.zig");
const conn_class = @import("conn_class.zig");
const cidr_mod = @import("../proto/cidr.zig");
const og_mod = @import("operator_groups.zig");
const event_spine = @import("event_spine.zig");
const wasm_bridge = @import("../wasm/host/bridge.zig");
const cadence_frame = @import("../substrate/cadence_frame.zig");
const media_session = @import("../substrate/media_session.zig");
const certfp_bind = @import("certfp_bind.zig");
const certfp = @import("../proto/certfp.zig");
const durable_oper_authority = @import("durable_oper_authority.zig");
const durable_oper_authority_boot = @import("durable_oper_authority_boot.zig");
const node_identity = @import("node_identity.zig");
const store_mod = @import("store.zig");
const resource_limits = @import("resource_limits.zig");
const workload_quota = @import("workload_quota.zig");
const output_class_budget = @import("output_class_budget.zig");

/// The derived web writer uses a 1024-byte path buffer. Its longest filename
/// is `chan_` + a 64-byte slug + `.html`.
pub const windows_stats_web_dir_max_bytes: usize = 1024 - 1 - "chan_".len - 64 - ".html".len;
/// The channel writer also uses a 1024-byte path buffer. A 128-byte slug,
/// `.json`, and the atomic sibling's leading dot/`.tmp` are its longest path.
pub const windows_chanstats_dir_max_bytes: usize = 1024 - 1 - 1 - 128 - ".json".len - ".tmp".len;

pub fn validateWindowsStatsOutputPathLengths(web_dir: []const u8, channel_dir: []const u8) error{
    StatsWebDirTooLong,
    ChannelStatsDirTooLong,
}!void {
    if (web_dir.len > windows_stats_web_dir_max_bytes) return error.StatsWebDirTooLong;
    if (channel_dir.len > windows_chanstats_dir_max_bytes) return error.ChannelStatsDirTooLong;
}

fn requireWritableStatsDir(io: std.Io, path: []const u8) !void {
    if (path.len == 0) return;
    const dir = try std.Io.Dir.cwd().openDir(io, path, .{});
    defer dir.close(io);
    var nonce: [8]u8 = undefined;
    io.random(&nonce);
    var source_buf: [24]u8 = undefined;
    var target_buf: [24]u8 = undefined;
    const source = try std.fmt.bufPrint(&source_buf, ".sp{s}", .{std.fmt.bytesToHex(nonce, .lower)});
    const target = try std.fmt.bufPrint(&target_buf, ".sd{s}", .{std.fmt.bytesToHex(nonce, .lower)});
    const file = try dir.createFile(io, source, .{ .exclusive = true });
    var live_name: ?[]const u8 = source;
    defer if (live_name) |name| dir.deleteFile(io, name) catch {};
    var file_open = true;
    defer if (file_open) file.close(io);
    try file.writeStreamingAll(io, "stats preflight");
    try file.sync(io);
    file.close(io);
    file_open = false;
    try dir.rename(source, dir, target, io);
    live_name = target;
    try dir.deleteFile(io, target);
    live_name = null;
}

/// Check existing output directories with the same create/write/sync/rename/
/// delete rights used by their atomic publishers. Random exclusive probe names
/// cannot replace a published file, and cleanup runs on every error path.
pub fn validateWindowsStatsOutputDirs(io: std.Io, stats: config_format.Config.Stats) !void {
    try validateWindowsStatsOutputPathLengths(stats.dir, stats.channel_dir);
    try requireWritableStatsDir(io, stats.dir);
    try requireWritableStatsDir(io, stats.channel_dir);
}

test "Windows stats output path preflight covers longest atomic filenames" {
    var web: [windows_stats_web_dir_max_bytes + 1]u8 = undefined;
    var channel: [windows_chanstats_dir_max_bytes + 1]u8 = undefined;
    @memset(&web, 'w');
    @memset(&channel, 'c');
    try validateWindowsStatsOutputPathLengths(web[0..windows_stats_web_dir_max_bytes], channel[0..windows_chanstats_dir_max_bytes]);
    try std.testing.expectError(error.StatsWebDirTooLong, validateWindowsStatsOutputPathLengths(&web, ""));
    try std.testing.expectError(error.ChannelStatsDirTooLong, validateWindowsStatsOutputPathLengths("", &channel));
}

test "Windows stats output preflight requires writable existing directories" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const path = try tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(path);
    try validateWindowsStatsOutputDirs(std.testing.io, .{ .dir = path, .channel_dir = path });
    const missing = try std.fmt.allocPrint(allocator, "{s}/missing", .{path});
    defer allocator.free(missing);
    if (validateWindowsStatsOutputDirs(std.testing.io, .{ .channel_dir = missing })) |_| {
        return error.TestExpectedError;
    } else |_| {}
}

/// Deliberately staged OCG2 runtime authority. `observe` is the historical
/// enabled-only behavior: boot and verify the durable image without allowing it
/// to alter live sessions or mint authority records.
pub const Ocg2RuntimeMode = enum {
    disabled,
    observe,
    project,
    mint,
};

/// Runtime stages implemented by this binary. Keep CLI preflight and normal
/// boot on this single predicate. `project` and `mint` boot only because live
/// sessions take the durable image, a failed pass restores the previous
/// session image, and minting still requires the configured authority node.
pub fn ocg2RuntimeModeSupported(mode: Ocg2RuntimeMode) bool {
    return mode == .disabled or mode == .observe or mode == .project or mode == .mint;
}

pub const Ocg2BootConfig = struct {
    enabled: bool = false,
    mode: Ocg2RuntimeMode = .disabled,
    authority: ?durable_oper_authority.Config = null,
};

pub const Ocg2LocalRole = enum { authority, receiver };

pub const Ocg2IdentityError = error{
    Ocg2Disabled,
    MissingNodeIdentity,
    Ocg2AuthorityPublicKeyMismatch,
    Ocg2MintingRequiresAuthority,
};

pub const Ocg2ActivationSource = enum { initialized, restored };

pub const Ocg2Activation = struct {
    state: durable_oper_authority.State,
    source: Ocg2ActivationSource,
};

pub fn mapOcg2BootConfig(cfg: config_format.Config) Ocg2BootConfig {
    if (!cfg.oper_ocg2.enabled) return .{};
    const mode: Ocg2RuntimeMode = if (cfg.oper_ocg2.minting_enabled)
        .mint
    else if (cfg.oper_ocg2.projection_enabled)
        .project
    else
        .observe;
    return .{ .enabled = true, .mode = mode, .authority = .{
        .authority_node_id = cfg.oper_ocg2.authority_node_id,
        .authority_pubkey = cfg.oper_ocg2.authority_public_key.?,
    } };
}

/// Classify this process without ever importing authority private material from
/// shared OCG2 config. If the local node claims the authority short ID, require
/// its complete Ed25519 public key to equal the configured root.
pub fn validateOcg2LocalIdentity(
    cfg: Ocg2BootConfig,
    identity: ?*const node_identity.NodeIdentity,
) Ocg2IdentityError!Ocg2LocalRole {
    if (!cfg.enabled) return error.Ocg2Disabled;
    const local = identity orelse return error.MissingNodeIdentity;
    const authority = cfg.authority orelse return error.Ocg2Disabled;
    if (local.shortId() != authority.authority_node_id) {
        if (cfg.mode == .mint) return error.Ocg2MintingRequiresAuthority;
        return .receiver;
    }
    if (!std.crypto.timing_safe.eql(
        [std.crypto.sign.Ed25519.PublicKey.encoded_length]u8,
        local.sign_kp.public_key,
        authority.authority_pubkey,
    )) return error.Ocg2AuthorityPublicKeyMismatch;
    return .authority;
}

/// Activate the local durable image. Exactly two absent rows are the explicit
/// cold-start case. One absent row is partial state and is never repaired; two
/// present rows are validated and restored against the frozen authority tuple.
pub fn activateOcg2Store(
    allocator: std.mem.Allocator,
    store: *store_mod.OroStore,
    cfg: Ocg2BootConfig,
) durable_oper_authority_boot.Error!Ocg2Activation {
    const authority = cfg.authority orelse return error.InvalidAuthority;
    const marker_present = store.get(.props, durable_oper_authority.marker_key) != null;
    const snapshot_present = store.get(.props, durable_oper_authority.snapshot_key) != null;
    if (marker_present != snapshot_present) return error.PartialInitialization;
    if (!marker_present) return .{
        .state = try durable_oper_authority_boot.initialize(allocator, store, authority),
        .source = .initialized,
    };
    return .{
        .state = try durable_oper_authority_boot.load(allocator, store, authority),
        .source = .restored,
    };
}

/// Overlay non-empty/non-zero config values onto `base` (which carries defaults).
/// `cfg`'s string fields (e.g. host) are borrowed — keep `cfg` alive as long as
/// the returned Config is used.
pub fn mapToServerConfig(cfg: config_format.Config, base: server.Config) server.Config {
    var out = base;
    if (cfg.network.name.len != 0) out.network_name = cfg.network.name;
    if (cfg.network.server_name) |v| out.server_name = v;
    if (cfg.network.description) |v| {
        if (v.len != 0) out.server_description = v;
    }
    if (cfg.network.icon_url) |v| {
        if (v.len != 0) out.network_icon_url = v;
    }
    out.network_discoverable = cfg.network.discoverable;
    if (cfg.motd.text) |t| out.motd_text_raw = t;
    if (cfg.admin.location.len != 0) out.admin_location = cfg.admin.location;
    if (cfg.admin.email.len != 0) out.admin_email = cfg.admin.email;
    out.weather_enabled = cfg.weather.enabled;
    if (cfg.weather.location) |v| out.weather_location = v;
    if (cfg.weather.country) |v| out.weather_country = v;
    if (cfg.weather.units) |v| out.weather_units = v;
    if (cfg.weather.source) |v| out.weather_source = v;
    out.news_enabled = cfg.news.enabled;
    if (cfg.news.source) |v| out.news_source = v;
    out.news_count = cfg.news.count;
    out.geo_enabled = cfg.geo.enabled;
    out.geo_news_insecure_tls = cfg.geo.news_insecure_tls;
    if (cfg.geo.news_ca_bundle) |v| out.geo_news_ca_bundle = v;
    // [tls] groups / delegated_credentials and the [webtransport] QUIC policy.
    // The groups slice borrows `cfg`, which main keeps for the process
    // lifetime (TLS settings are boot-only). Re-enforce `require_hybrid_kex`
    // here so programmatic callers cannot bypass TOML validation.
    const tls_policy = @import("../crypto/tls.zig");
    if (cfg.tls.groups) |groups| {
        if (cfg.tls.require_hybrid_kex) {
            const all_hybrid = for (groups) |g| {
                if (!tls_policy.isHybridGroup(g)) break false;
            } else true;
            out.tls_groups = if (all_hybrid) groups else &tls_policy.hybrid_only_groups;
        } else {
            out.tls_groups = groups;
        }
    } else if (cfg.tls.require_hybrid_kex) {
        out.tls_groups = &tls_policy.hybrid_only_groups;
    }
    out.tls_delegated_credentials = cfg.tls.delegated_credentials;
    out.webtransport_quic = .{
        .resumption = cfg.webtransport.resumption,
        .early_data = cfg.webtransport.resumption and cfg.webtransport.early_data,
        .ticket_lifetime_seconds = cfg.webtransport.ticket_lifetime_seconds,
        .stateless_reset_key = cfg.webtransport.stateless_reset_key,
    };
    if (webtransport_listener.quicGroupOrderFor(out.tls_groups)) |order| {
        @memcpy(out.webtransport_quic.group_order_inline[0..order.len], order.slice());
        out.webtransport_quic.group_order_inline_len = @intCast(order.len);
    }
    out.geo_news_ca_bundle_max_bytes = std.math.cast(usize, cfg.geo.news_ca_bundle_max_bytes) orelse std.math.maxInt(usize);
    out.geo_cmd_cooldown_ms = cfg.geo.cmd_cooldown_ms;
    if (cfg.geo.default_location) |v| out.geo_default_location = v;
    if (cfg.geo.news_cache_dir) |v| out.geo_news_cache_dir = v;
    if (cfg.oper.grants_path) |v| out.oper_grants_path = v;
    if (cfg.oper.event_history_path) |v| out.event_history_path = v;
    if (cfg.trace.file) |v| out.flight_recorder_path = v;
    out.oper_auto_override = cfg.oper.auto_override;
    out.two_person_rule = cfg.oper.two_person_rule;
    if (cfg.wasm.plugin_dir) |v| out.wasm_plugin_dir = v;
    out.wasm_max_plugin_bytes = cfg.wasm.max_plugin_bytes;
    out.wasm_max_memory_bytes = cfg.wasm.max_memory_bytes;
    out.wasm_default_fuel = cfg.wasm.default_fuel;
    out.wasm_allowed_caps = cfg.wasm.allowed_caps;
    out.wasm_allowed_intents = cfg.wasm.allowed_intents;
    out.wasm_registry = cfg.wasm.registry;
    out.wasm_revoked_hashes = cfg.wasm.revoked_blake3;
    out.wasm_disabled_plugins = cfg.wasm.disabled_plugins;
    if (cfg.listen.irc != 0) out.port = cfg.listen.irc;
    if (cfg.listen.host.len != 0) out.host = cfg.listen.host;
    if (cfg.listen.s2s != 0) out.s2s_port = cfg.listen.s2s;
    if (cfg.listen.webtransport != 0) out.webtransport_port = cfg.listen.webtransport;
    out.proxy_protocol_enabled = cfg.listen.proxy_protocol;
    if (cfg.listen.trusted_proxies.len != 0) out.trusted_proxies = cfg.listen.trusted_proxies;
    if (cfg.listen.ws != 0) {
        // Secure-WebSocket browser listener intent. The live listener only
        // stands up once main.zig has loaded the TLS certificate (or in the
        // testing-only `ws_plain` mode) — see server.initReactor's gate.
        out.ws_enabled = true;
        out.ws_port = cfg.listen.ws;
        out.ws_allow_plain = cfg.listen.ws_plain;
    }
    if (cfg.listen.media != 0) out.media_port = cfg.listen.media;
    if (cfg.listen.native_media != 0) out.native_media_port = cfg.listen.native_media;
    if (cfg.listen.media_host.len != 0) out.media_host = cfg.listen.media_host;
    out.media_enabled = cfg.media.enabled;
    if (!out.media_enabled) out.disabled_features = &.{"media"};
    out.media_max_upload_bytes = cfg.media.max_upload_bytes;
    out.media_max_frame_bytes = cfg.media.max_frame_bytes;
    out.media_reorder_window_frames = cfg.media.reorder_window_frames;
    out.media_max_participants = cfg.media.max_participants;
    out.media_sfu_max_breakout_label_bytes = @intCast(cfg.media.sfu_max_breakout_label_bytes);
    out.transcript_config = .{
        .max_text_bytes = @intCast(cfg.media.captions_max_text_bytes),
        .max_speaker_bytes = @intCast(cfg.media.captions_max_speaker_bytes),
        .max_per_channel = @intCast(cfg.media.captions_ring_depth_per_channel),
        .max_channels = @intCast(cfg.media.captions_max_channels),
    };
    out.media_pins_max_per_channel = @intCast(cfg.media.pins_max_per_channel);
    out.media_pins_max_msgid_bytes = @intCast(cfg.media.pins_max_msgid_bytes);
    out.media_reactions_max_token_bytes = @intCast(cfg.media.reactions_max_token_bytes);
    out.native_media_require_mac = cfg.media.native_media_require_mac;
    out.ws_media_relay = cfg.media.ws_media_relay;
    out.media_recording_enabled = cfg.media.recording_enabled;
    out.media_recording_dir = cfg.media.recording_dir;
    out.media_recording_retention_days = cfg.media.recording_retention_days;
    out.media_recording_max_total_bytes = cfg.media.recording_max_total_bytes;
    out.media_recording_max_duration_secs = cfg.media.recording_max_duration_secs;
    out.ws_media_require_mac = cfg.media.ws_media_require_mac;
    out.media_dtls_srtp = cfg.media.dtls_srtp;
    out.media_dtls13 = cfg.media.dtls13;
    if (cfg.media.stun_host) |h| out.media_stun_host = h;
    if (cfg.media.stun_port != 0) out.media_stun_port = cfg.media.stun_port;
    if (cfg.stats.dir.len != 0) out.stats_web_dir = cfg.stats.dir;
    if (cfg.stats.channel_dir.len != 0) out.chanstats_dir = cfg.stats.channel_dir;
    if (cfg.stats.interval_ms != 0) out.stats_interval_ms = cfg.stats.interval_ms;
    out.chanstats_ignore_nicks = cfg.stats.ignore_nicks;
    if (cfg.backup.dir.len != 0) out.backup_dir = cfg.backup.dir;
    if (cfg.backup.interval_ms != 0) out.backup_interval_ms = cfg.backup.interval_ms;
    if (cfg.sasl.account_db) |db| out.account_store_path = db;
    out.guest_issuer_path = cfg.guest_presence.issuer_path orelse "";
    out.community_reporting = cfg.community_reporting;
    // [metrics] — live Prometheus /metrics endpoint. Off unless a port is set;
    // the bind defaults to loopback and is only widened by an explicit address.
    if (cfg.metrics.listen != 0) {
        out.metrics_port = cfg.metrics.listen;
        if (parseIp4Host(cfg.metrics.bind)) |addr| out.metrics_bind_addr = addr;
    }
    out.e2ee_group_authoring_enabled = cfg.e2ee.group_authoring_enabled;
    // [webhook] — Discord-compatible incoming webhook endpoint. Fully gated by
    // `enabled`; the bind defaults to loopback and widens only via an address.
    out.webhook_enabled = cfg.webhook.enabled;
    out.webhook_port = cfg.webhook.listen;
    if (cfg.webhook.bind) |b| {
        if (parseIp4Host(b)) |addr| out.webhook_bind_addr = addr;
    }
    if (cfg.webhook.store_path) |p| out.webhook_store_path = p;
    out.webhook_max_body = cfg.webhook.max_body_bytes;
    out.webhook_rate_per_min = cfg.webhook.rate_per_min;
    out.webhook_rate_burst = cfg.webhook.rate_burst;
    if (cfg.webhook.public_url_base) |u| out.webhook_public_base = u;
    out.webhook_allow_private = cfg.webhook.allow_private_targets;
    if (cfg.geoip.database.len != 0) out.geoip_db_path = cfg.geoip.database;
    if (cfg.geoip.asn_database.len != 0) out.geoip_asn_db_path = cfg.geoip.asn_database;
    out.backlog = cfg.limits.backlog;
    out.max_clients = cfg.limits.max_clients;
    out.workload_quota = cfg.quota;
    // [resources] memory admission. Overflow cannot reach here with a budget
    // set (resourceLimitsError refuses it first); maxInt fails closed anyway.
    out.resource_memory_budget_bytes = cfg.resources.memory_budget_bytes;
    out.resource_per_client_override_bytes = cfg.resources.per_client_memory_bytes;
    out.resource_per_client_bytes = resource_limits.perClientBytes(cfg.resources, resourceLimitsContext(cfg)) orelse std.math.maxInt(u64);
    out.topiclen = cfg.limits.topiclen;
    out.awaylen = cfg.limits.awaylen;
    out.kicklen = cfg.limits.kicklen;
    out.nicklen = cfg.limits.nicklen;
    out.channellen = cfg.limits.channellen;
    out.maxlist = cfg.limits.maxlist;
    out.chanlimit = cfg.limits.chanlimit;
    out.maxtargets = cfg.limits.maxtargets;
    out.keylen = cfg.limits.keylen;
    out.modes_per_line = cfg.limits.modes_per_line;
    out.monitorlimit = cfg.limits.monitorlimit;
    out.silencelimit = cfg.limits.silencelimit;
    out.whowas_max_entries = cfg.limits.whowas_max_entries;
    if (cfg.limits.handshake_timeout_ms != 0) out.registration_timeout_ms = @intCast(cfg.limits.handshake_timeout_ms);
    if (cfg.limits.ping_interval_ms != 0) out.ping_interval_ms = @intCast(cfg.limits.ping_interval_ms);
    if (cfg.limits.ping_timeout_ms != 0) out.ping_timeout_ms = @intCast(cfg.limits.ping_timeout_ms);
    out.max_clones_per_ip = cfg.limits.max_clones_per_ip;
    out.max_clones_per_net = cfg.limits.max_clones_per_net;
    out.nick_delay_ms = cfg.limits.nick_delay_ms;
    out.throttle_connects = cfg.limits.throttle_connects;
    out.throttle_window_ms = cfg.limits.throttle_window_ms;
    out.raid_joins = cfg.limits.raid_joins;
    out.raid_secs = @intCast(@max(@as(u64, 1), cfg.limits.raid_window_ms / 1000));
    out.max_clones_per_ip_net = cfg.limits.max_clones_per_ip_net;
    out.reputation_refuse_threshold = cfg.limits.reputation_refuse_threshold;
    if (cfg.limits.reputation_half_life_ms != 0) out.reputation_half_life_ms = @intCast(cfg.limits.reputation_half_life_ms);
    if (cfg.limits.sweep_interval_ms != 0) out.sweep_interval_ms = @intCast(cfg.limits.sweep_interval_ms);
    out.ring_entries = @intCast(cfg.io.ring_entries);
    out.cqe_batch = @intCast(cfg.io.cqe_batch);
    // `defer_taskrun` is stored and still refused together with `sqpoll`
    // by config check. `ringlane.Ring.init` does not pass
    // `DEFER_TASKRUN` or `SINGLE_ISSUER`. `sqpoll` is opt-in and falls
    // back only on `error.ArgumentsInvalid`. Do not raise `cqe_batch` here.
    // Linux arms provided-buffer multishot recv and zero-copy send. Fixed
    // files stay off: registration idles the ring and Helix inherits raw fds.
    // Other kernels keep the flags clear so PortableRing.init does not refuse
    // the daemon.
    out.features.defer_taskrun = cfg.io.defer_taskrun;
    out.features.sqpoll = cfg.io.sqpoll;
    out.features.sqpoll_idle_ms = cfg.io.sqpoll_idle_ms;
    if (comptime builtin.os.tag == .linux) {
        out.features.buf_ring = true;
        out.features.multishot_recv = true;
        out.features.send_zc = true;
    }
    out.reg_timeout_penalty = cfg.reputation.registration_timeout_penalty;
    out.clone_refuse_penalty = cfg.reputation.clone_refuse_penalty;
    out.session_max_accounts = cfg.sessions.max_accounts;
    out.session_max_per_account = cfg.sessions.max_per_account;
    out.session_resume_composite_issuance = cfg.sessions.resume_composite_issuance;
    out.session_migrate_on_detach = cfg.sessions.migrate_on_detach;
    out.session_max_pending_migrations = cfg.sessions.max_pending_migrations;
    out.session_local_token_ttl_seconds = cfg.sessions.local_token_ttl_seconds;
    out.multiline_max_bytes = @intCast(cfg.ircv3.multiline_max_bytes);
    out.multiline_max_lines = @intCast(cfg.ircv3.multiline_max_lines);
    out.multiline_ref_len = @intCast(cfg.ircv3.multiline_ref_len);
    out.multiline_target_len = @intCast(cfg.ircv3.multiline_target_len);
    out.search_index_config = .{
        .max_words = @intCast(cfg.history.search_max_words),
        .max_ids_per_word = @intCast(cfg.history.search_max_ids_per_word),
        .max_token_bytes = @intCast(cfg.history.search_max_token_bytes),
    };
    out.memo_config = .{
        .max_text_bytes = @intCast(cfg.bouncer.memo_text_max_len),
        .max_from_bytes = @intCast(cfg.bouncer.memo_from_max_len),
        .max_per_account = @intCast(cfg.bouncer.memo_mailbox_depth),
        .max_accounts = @intCast(cfg.bouncer.memo_max_accounts),
    };
    out.content_filter_config = .{
        .max_patterns = @intCast(cfg.filter.max_patterns),
        .max_pattern_len = @intCast(cfg.filter.max_pattern_len),
    };
    if (cfg.node.id != 0) out.node_id = cfg.node.id;
    if (cfg.node.public_key) |v| out.node_public_key = v;
    out.s2s_config = cfg.mesh.s2s;
    if (cfg.mesh.realm.len != 0) out.mesh_realm = cfg.mesh.realm;
    if (cfg.mesh.presence_store_path) |path| out.mesh_presence_store_path = path;
    if (cfg.mesh.mesh_pass) |v| out.mesh_pass = v;
    if (cfg.mesh.admission_token) |v| out.mesh_admission_token = v;
    if (cfg.mesh.trust_roots.len != 0) out.mesh_trust_roots = cfg.mesh.trust_roots;
    if (cfg.mesh.pq_trust_roots.len != 0) out.mesh_pq_trust_roots = cfg.mesh.pq_trust_roots;
    if (cfg.mesh.admission_roots.len != 0) out.mesh_admission_roots = cfg.mesh.admission_roots;
    out.mesh_admission_min_revocation_epoch = cfg.mesh.admission_min_revocation_epoch;
    out.require_pq_auth = cfg.mesh.require_pq_auth;
    // Empty policy removes inherited grants too; historical denial verification
    // decides whether that candidate can be adopted transactionally.
    out.retired_session_group_fences = cfg.mesh.retired_session_group_fences;
    // The activation tuple is one authority. An empty projection cannot remove
    // a staged plan or hot-downgrade an active base (both are forbidden state
    // transitions); a meaningful plan replaces all three fields together.
    // Never mix generations.
    if (cfg.mesh.relay_v2_authoring == .active or
        cfg.mesh.relay_v2_activation_epoch != 0 or
        cfg.mesh.relay_v2_roster.len != 0)
    {
        out.relay_v2_authoring = cfg.mesh.relay_v2_authoring;
        out.relay_v2_activation_epoch = cfg.mesh.relay_v2_activation_epoch;
        out.relay_v2_roster = cfg.mesh.relay_v2_roster;
    }
    out.sasl_enabled = cfg.sasl.enabled or !cfg.sasl.enabled_explicit;
    if (cfg.sasl.realm) |realm| out.sasl_realm = realm;
    out.sasl_decode_max_bytes = cfg.limits.sasl_decode_max_bytes;
    out.sasl_allow_anonymous = cfg.sasl.allow_anonymous;
    out.sasl_oauth_auto_provision = cfg.sasl.oauth_auto_provision;
    // [mesh].connect — peers this node auto-dials at boot (strings borrow cfg).
    if (cfg.mesh.connect.len != 0) out.mesh_connect = cfg.mesh.connect;
    // [webauthn] — passkey RP id + allowed origins (strings borrow cfg, which
    // lives for the process). Both must be present for WEBAUTHN to activate.
    if (cfg.webauthn.rp_id) |v| {
        if (v.len != 0) out.webauthn_rp_id = v;
    }
    if (cfg.webauthn.origins.len != 0) out.webauthn_origins = cfg.webauthn.origins;
    out.webauthn_require_uv = cfg.webauthn.require_uv;
    out.webauthn_require_attestation = cfg.webauthn.require_attestation;
    return out;
}

/// Parse a dotted-quad IPv4 literal into a host-byte-order u32 (e.g. "127.0.0.1"
/// → 0x7f00_0001). Returns null on any malformed input so the caller keeps its
/// secure loopback default rather than binding an unexpected address.
fn parseIp4Host(s: []const u8) ?u32 {
    var octets: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, s, '.');
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= 4) return null;
        octets[i] = std.fmt.parseInt(u8, part, 10) catch return null;
    }
    if (i != 4) return null;
    return (@as(u32, octets[0]) << 24) | (@as(u32, octets[1]) << 16) |
        (@as(u32, octets[2]) << 8) | @as(u32, octets[3]);
}

test "parseIp4Host parses loopback and rejects junk" {
    try std.testing.expectEqual(@as(?u32, 0x7f00_0001), parseIp4Host("127.0.0.1"));
    try std.testing.expectEqual(@as(?u32, 0x0000_0000), parseIp4Host("0.0.0.0"));
    try std.testing.expectEqual(@as(?u32, 0xc0a8_0101), parseIp4Host("192.168.1.1"));
    try std.testing.expectEqual(@as(?u32, null), parseIp4Host("127.0.0"));
    try std.testing.expectEqual(@as(?u32, null), parseIp4Host("not-an-ip"));
    try std.testing.expectEqual(@as(?u32, null), parseIp4Host("256.0.0.1"));
}

test "retired session fence boot projection borrows policy and clears inherited grants" {
    const policy = @import("session_group_retired_policy.zig");
    const grants = [_]policy.Grant{.{ .group_key = @splat(1), .issuer_key = @splat(2), .fact_digest = @splat(3) }};
    var parsed: config_format.Config = .{};
    parsed.mesh.retired_session_group_fences = &grants;
    const mapped = mapToServerConfig(parsed, .{ .port = 6680 });
    try std.testing.expectEqual(@as(usize, 1), mapped.retired_session_group_fences.len);
    try std.testing.expect(mapped.retired_session_group_fences.ptr == grants[0..].ptr);
    parsed.mesh.retired_session_group_fences = &.{};
    const cleared = mapToServerConfig(parsed, mapped);
    try std.testing.expectEqual(@as(usize, 0), cleared.retired_session_group_fences.len);
}

test "geo news CA bundle path and bound reach the server config" {
    var parsed: config_format.Config = .{};
    const defaults = mapToServerConfig(parsed, .{ .port = 6680 });
    try std.testing.expect(!defaults.geo_news_insecure_tls);
    try std.testing.expectEqualStrings("/etc/ssl/certs/ca-certificates.crt", defaults.geo_news_ca_bundle);
    try std.testing.expectEqual(@as(usize, 4 << 20), defaults.geo_news_ca_bundle_max_bytes);
    parsed.geo.news_ca_bundle = "/etc/onyx/news-ca.pem";
    parsed.geo.news_ca_bundle_max_bytes = 1 << 20;
    const mapped = mapToServerConfig(parsed, .{ .port = 6680 });
    try std.testing.expectEqualStrings("/etc/onyx/news-ca.pem", mapped.geo_news_ca_bundle);
    try std.testing.expectEqual(@as(usize, 1 << 20), mapped.geo_news_ca_bundle_max_bytes);
}

test "hybrid TLS policy reaches the TCP and WebTransport group lists" {
    var parsed = try config_format.parseToml(std.testing.allocator,
        \\[node]
        \\id=1
        \\[listen]
        \\irc=6680
        \\webtransport=8443
        \\[tls]
        \\require_hybrid_kex=true
        \\request_client_cert=true
        \\allow_mldsa_client_cert=true
        \\[webtransport]
        \\resumption=true
    , .{});
    defer parsed.deinit(std.testing.allocator);
    const mapped = mapToServerConfig(parsed, .{ .port = 6680 });
    try std.testing.expectEqualSlices(@TypeOf(mapped.tls_groups[0]), &.{.x25519mlkem768}, mapped.tls_groups);
    const quic = mapped.webtransport_quic;
    try std.testing.expectEqualSlices(@TypeOf(quic.groupOrderSlice()[0]), &.{.x25519mlkem768}, quic.groupOrderSlice());
    try std.testing.expect(quic.resumption and !quic.early_data);
    const boot = mapTlsBootConfig(parsed);
    try std.testing.expect(boot.request_client_cert and boot.allow_mldsa_client_cert and boot.strict_alpn);
}

test "tls groups, delegated credentials and the webtransport QUIC policy reach the server config" {
    var parsed: config_format.Config = .{};
    const defaults = mapToServerConfig(parsed, .{ .port = 6680 });
    try std.testing.expectEqualSlices(@TypeOf(defaults.tls_groups[0]), &.{ .x25519mlkem768, .x25519, .secp256r1 }, defaults.tls_groups);
    try std.testing.expect(defaults.tls_delegated_credentials == null);
    try std.testing.expect(!defaults.tls_allow_mldsa_client_cert);
    try std.testing.expect(!defaults.webtransport_quic.resumption);
    try std.testing.expect(!defaults.webtransport_quic.early_data);
    try std.testing.expectEqual(@as(usize, 2), defaults.webtransport_quic.groupOrderSlice().len);

    const groups = [_]@TypeOf(defaults.tls_groups[0]){ .secp256r1, .x25519 };
    parsed.tls.groups = &groups;
    parsed.tls.delegated_credentials = .{ .valid_seconds = 7200, .renew_before_seconds = 3600 };
    parsed.webtransport = .{ .resumption = true, .early_data = true, .ticket_lifetime_seconds = 600, .stateless_reset_key = @splat(7) };
    const mapped = mapToServerConfig(parsed, .{ .port = 6680 });
    try std.testing.expect(mapped.tls_groups.ptr == &groups);
    try std.testing.expectEqual(@as(u32, 7200), mapped.tls_delegated_credentials.?.valid_seconds);
    try std.testing.expect(mapped.webtransport_quic.resumption);
    try std.testing.expect(mapped.webtransport_quic.early_data);
    try std.testing.expectEqual(@as(u32, 600), mapped.webtransport_quic.ticket_lifetime_seconds);
    try std.testing.expectEqual(@as([32]u8, @splat(7)), mapped.webtransport_quic.stateless_reset_key.?);
    try std.testing.expectEqual(@as(usize, 1), mapped.webtransport_quic.groupOrderSlice().len);
    try std.testing.expectEqual(@TypeOf(mapped.webtransport_quic.groupOrderSlice()[0]).x25519, mapped.webtransport_quic.groupOrderSlice()[0]);
}

test "sqpoll idle boot projection reaches the real reactor and neutral preflight" {
    var parsed: config_format.Config = .{};
    parsed.io.sqpoll = true;
    parsed.io.sqpoll_idle_ms = 37;
    const mapped = mapToServerConfig(parsed, .{ .port = 6680 });
    try std.testing.expect(mapped.features.sqpoll);
    try std.testing.expectEqual(@as(u32, 37), mapped.features.sqpoll_idle_ms);
    const neutral = mapIoBootConfig(parsed);
    try std.testing.expectEqual(@as(u32, 37), neutral.sqpoll_idle_ms);
    try std.testing.expect(configCheckError(neutral, .off) == null);
    try std.testing.expect(configCheckError(.{ .sqpoll_idle_ms = 0 }, .off) != null);
    try std.testing.expect(configCheckError(.{ .sqpoll_idle_ms = 60_001 }, .off) != null);
}

test "MESSAGE_V2 activation fields map without reparsing deployment identities" {
    const roster = [_][]const u8{ "local-key", "peer-key" };
    var parsed = config_format.Config{};
    parsed.node.public_key = "local-public-key";
    parsed.mesh.relay_v2_authoring = .active;
    parsed.mesh.relay_v2_activation_epoch = 17;
    parsed.mesh.relay_v2_roster = &roster;

    const mapped = mapToServerConfig(parsed, .{ .port = 0 });
    try testing.expectEqualStrings("local-public-key", mapped.node_public_key.?);
    try testing.expect(mapped.relay_v2_authoring == .active);
    try testing.expectEqual(@as(u64, 17), mapped.relay_v2_activation_epoch);
    try testing.expectEqual(@as(usize, 2), mapped.relay_v2_roster.len);
    try testing.expectEqualStrings("local-key", mapped.relay_v2_roster[0]);
    try testing.expectEqualStrings("peer-key", mapped.relay_v2_roster[1]);
}

test "MESSAGE_V2 empty projection cannot downgrade a base plan" {
    const stale_roster = [_][]const u8{ "stale-local", "stale-peer" };
    const mapped = mapToServerConfig(.{}, .{
        .port = 0,
        .node_public_key = "established-key",
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 42,
        .relay_v2_roster = &stale_roster,
    });

    try testing.expectEqualStrings("established-key", mapped.node_public_key.?);
    try testing.expect(mapped.relay_v2_authoring == .active);
    try testing.expectEqual(@as(u64, 42), mapped.relay_v2_activation_epoch);
    try testing.expectEqual(@as(usize, 2), mapped.relay_v2_roster.len);
}

/// Neutral STS boot projection consumed by `main.zig` to enable IRCv3 STS per
/// session. This struct deliberately holds no wire/policy values — `main.zig`
/// owns the `proto/sts_policy.zig` build + per-session `enableSts` call; here we
/// only surface the parsed `[sts]` config so the boot path stays decoupled.
pub const StsBootConfig = struct {
    enabled: bool = false,
    duration: u32 = 2_592_000,
    port: u16 = 6697,
    preload: bool = false,
};

/// Seed every `[[opers]].certfp` fingerprint into the certfp bind store, binding
/// it to that oper's `account`, so SASL EXTERNAL resolves certfp-only without a
/// prior runtime `CERTADD`. Idempotent: re-applying the same config seed each boot
/// is a no-op replace, and it COEXISTS with runtime `CERTADD` binds (the store is
/// never wiped). Fail-closed per entry: a fingerprint that is not 64 lowercase-hex
/// chars (after case normalization), or whose account is empty/oversize, is
/// skipped with a boot warning rather than aborting. Returns the number of
/// fingerprints successfully bound.
pub fn seedOperCertfpBinds(binds: *certfp_bind.CertfpBindStore, opers: []const config_format.Config.Oper) usize {
    var bound: usize = 0;
    for (opers) |o| {
        if (o.certfp.len == 0) continue;
        if (o.account.len == 0) {
            dlog.log("onyx-server: skipping certfp seed: oper binding has an empty account\n", .{});
            continue;
        }
        for (o.certfp) |raw| {
            if (raw.len != certfp.fingerprint_len) {
                dlog.log("onyx-server: skipping malformed certfp for account '{s}': expected {d} hex chars, got {d}\n", .{ o.account, certfp.fingerprint_len, raw.len });
                continue;
            }
            // Normalize case to lowercase into a fixed buffer; validateFingerprint
            // (via bind) then rejects any non-hex byte fail-closed.
            var lowered: [certfp.fingerprint_len]u8 = undefined;
            for (raw, 0..) |ch, i| lowered[i] = std.ascii.toLower(ch);
            binds.bind(o.account, &lowered) catch |err| {
                dlog.log("onyx-server: skipping invalid certfp for account '{s}': {s}\n", .{ o.account, @errorName(err) });
                continue;
            };
            bound += 1;
        }
    }
    return bound;
}

/// Project the parsed `[sts]` config onto the neutral boot struct. Unlike
/// `mapToServerConfig`, this copies fields verbatim (no zero-means-default
/// overlay): the parser already carries the secure defaults when `[sts]` is
/// omitted, so `main.zig` reads an authoritative snapshot.
pub fn mapStsBootConfig(cfg: config_format.Config) StsBootConfig {
    return .{
        .enabled = cfg.sts.enabled,
        .duration = cfg.sts.duration,
        .port = cfg.sts.port,
        .preload = cfg.sts.preload,
    };
}

/// Neutral projection of `[filehost]` (Comic Chat art host). `server.Config`
/// carries no file-host fields; the server writer consumes this from `Loaded`.
/// String fields borrow `parsed` — keep the owning `Loaded` alive.
pub const FilehostBootConfig = struct {
    enabled: bool = false,
    port: u16 = 0,
    /// Host byte order; loopback default.
    bind_addr: u32 = 0x7f00_0001,
    dir: []const u8 = "",
    public_url_base: []const u8 = "",
    max_body: u32 = 512 * 1024,
    account_quota_bytes: u64 = 8 * 1024 * 1024,
    total_quota_bytes: u64 = 1024 * 1024 * 1024,
    ticket_ttl_secs: u32 = 120,
};

pub fn mapFilehostBootConfig(cfg: config_format.Config) FilehostBootConfig {
    const f = cfg.filehost;
    return .{
        .enabled = f.enabled,
        .port = f.listen,
        .bind_addr = if (f.bind) |b| parseIp4Host(b) orelse 0x7f00_0001 else 0x7f00_0001,
        .dir = f.dir orelse "",
        .public_url_base = f.public_url_base orelse "",
        .max_body = f.max_body,
        .account_quota_bytes = f.account_quota_bytes,
        .total_quota_bytes = f.total_quota_bytes,
        .ticket_ttl_secs = f.ticket_ttl_secs,
    };
}

/// Refusal reason for an enabled-but-incomplete `[filehost]`, else null.
pub fn filehostConfigError(cfg: config_format.Config) ?[]const u8 {
    const f = cfg.filehost;
    if (!f.enabled) return null;
    if (f.listen == 0) return "[filehost] enabled requires a nonzero listen port";
    if (f.dir == null or f.dir.?.len == 0) return "[filehost] enabled requires dir";
    const base = f.public_url_base orelse return "[filehost] enabled requires public_url_base";
    if (!(std.mem.startsWith(u8, base, "https://") or std.mem.startsWith(u8, base, "http://")) or base.len > 256)
        return "[filehost] public_url_base must be an http(s) origin of at most 256 bytes";
    if (f.bind) |b| if (parseIp4Host(b) == null) return "[filehost] bind must be an IPv4 address";
    if (f.account_quota_bytes > f.total_quota_bytes) return "[filehost] account_quota_bytes exceeds total_quota_bytes";
    return null;
}

/// Parse `text` and overlay it onto `base`. Returns the mapped Config plus the
/// owned parsed config (caller must `deinit` it AFTER it is done using the
/// returned Config, since string fields are borrowed). On parse failure returns
/// the error and, when available, fills `diag_out`.
/// Listener settings travel alongside the shared TCP/QUIC group policy
/// mapped above. The main entry point consumes these settings to drive
/// `tls_certs.loadOrBootstrap` and the (separately wired) TLS listener. String
/// fields borrow `parsed` — keep the owning `Loaded` alive while they are used.
pub const TlsBootConfig = struct {
    enabled: bool = false,
    port: u16 = 6697,
    cert_path: ?[]const u8 = null,
    key_path: ?[]const u8 = null,
    pq_cert_file: ?[]const u8 = null,
    pq_key_file: ?[]const u8 = null,
    prefer_pq_cert: bool = true,
    dns_name: []const u8 = "localhost",
    request_client_cert: bool = false,
    allow_mldsa_client_cert: bool = false,
    strict_alpn: bool = true,
    enable_tls12: bool = false,
    enable_resumption: bool = false,
    early_data_max_size: u32 = 0,
    raw_public_key: bool = false,
    ktls: config_format.Config.KtlsMode = .off,
    /// Additional SNI-selectable certificates (`[[tls.sni]]`). Strings borrow
    /// `parsed`; `main.zig` loads each entry's cert+key and hands the material to
    /// the TLS listener. Empty ⇒ no SNI certs (single-cert behavior).
    sni: []const config_format.Config.SniCertDef = &.{},
    /// Server-side ECH acceptance material (`[[tls.ech_keys]]`). Config paths and
    /// key bytes borrow `parsed`; `main.zig` loads the ECHConfigList bytes and the
    /// TLS engine validates the public/private match before wiring the listener.
    ech_keys: []const config_format.Config.EchKeyDef = &.{},
    /// Effective ALPN ids (`[tls] alpn`, default `["irc"]`). Borrows `parsed`.
    alpn: []const []const u8 = config_format.Config.default_tls_alpn,
    cert_compression: bool = false,
    enforce_cert_signature_algorithms: bool = false,
    ticket_lifetime_seconds: ?u32 = null,
    /// Process-wide knobs applied once by `applyTlsProcessKnobs`.
    mooring_max_meshpass_len: ?u16 = null,
    debug_log: bool = false,
};

/// Apply the `[tls]` keys that tune process-wide module state rather than the
/// listener: the Mooring mesh-password cap and outbound TLS client tracing.
/// `main` calls this once at boot, before any mesh link or outbound TLS client
/// exists; a Helix successor applies its own copy at its boot. Absent keys
/// restore the module defaults, so the effective value always matches config.
pub fn applyTlsProcessKnobs(tls: TlsBootConfig) void {
    mooring_handshake.max_meshpass_len = tls.mooring_max_meshpass_len orelse mooring_handshake.default_max_meshpass_len;
    tls_client.debug_log = tls.debug_log;
}

/// Project the parsed `[tls]` section onto the neutral boot struct. Borrows
/// `cfg`'s string fields; keep `cfg` alive as long as the result is used.
pub fn mapTlsBootConfig(cfg: config_format.Config) TlsBootConfig {
    return .{
        .alpn = cfg.tlsAlpnProtocols(),
        .cert_compression = cfg.tls.cert_compression,
        .enforce_cert_signature_algorithms = cfg.tls.enforce_cert_signature_algorithms,
        .ticket_lifetime_seconds = cfg.tls.ticket_lifetime_seconds,
        .mooring_max_meshpass_len = cfg.tls.mooring_max_meshpass_len,
        .debug_log = cfg.tls.debug_log,
        .enabled = cfg.tls.enabled,
        .port = cfg.tls.port,
        .cert_path = cfg.tls.cert_path,
        .key_path = cfg.tls.key_path,
        .pq_cert_file = cfg.tls.pq_cert_file,
        .pq_key_file = cfg.tls.pq_key_file,
        .prefer_pq_cert = cfg.tls.prefer_pq_cert,
        .dns_name = cfg.tls.dns_name,
        .request_client_cert = cfg.tls.request_client_cert,
        .allow_mldsa_client_cert = cfg.tls.allow_mldsa_client_cert,
        .strict_alpn = cfg.tls.strict_alpn,
        .enable_tls12 = cfg.tls.enable_tls12,
        .enable_resumption = cfg.tls.enable_resumption,
        .early_data_max_size = cfg.tls.early_data_max_size,
        .raw_public_key = cfg.tls.raw_public_key,
        .ktls = cfg.tls.ktls,
        .sni = cfg.tls.sni,
        .ech_keys = cfg.tls.ech_keys,
    };
}

/// Neutral boot projection for the in-daemon ACME renewal scheduler. Strings
/// borrow `cfg`; keep the parsed config alive while the scheduler is running.
pub const AcmeBootConfig = struct {
    enabled: bool = false,
    renewal_info: bool = false,
    directory_url: []const u8 = config_format.acme_default_directory_url,
    domain: ?[]const u8 = null,
    contact: ?[]const u8 = null,
    renew_before_days: u16 = 30,
    check_interval_ms: u64 = 12 * 60 * 60 * 1000,
    ca_bundle_path: []const u8 = (config_format.Config.Acme{}).ca_bundle_path,
    ca_bundle_max_bytes: u64 = (config_format.Config.Acme{}).ca_bundle_max_bytes,
    challenge_port: u16 = (config_format.Config.Acme{}).challenge_port,
    max_steps: u32 = (config_format.Config.Acme{}).max_steps,
    debug: bool = false,
    max_response_bytes: u64 = (config_format.Config.Acme{}).max_response_bytes,
    error_body_preview_bytes: u64 = (config_format.Config.Acme{}).error_body_preview_bytes,
    resolv_conf_max_bytes: u64 = (config_format.Config.Acme{}).resolv_conf_max_bytes,
    dns_port: u16 = (config_format.Config.Acme{}).dns_port,
    http01_listen_backlog: u32 = (config_format.Config.Acme{}).http01_listen_backlog,
    http01_accept_poll_ms: u32 = (config_format.Config.Acme{}).http01_accept_poll_ms,
    http01_conn_read_timeout_sec: u32 = (config_format.Config.Acme{}).http01_conn_read_timeout_sec,
};

/// Neutral `[io]` flag projection. `defer_taskrun` stays on the config
/// object and is rejected together with `sqpoll` before boot. The live
/// ring never requests `DEFER_TASKRUN` or `SINGLE_ISSUER`. `sqpoll` is
/// copied onto `server.Config.features` and is opt-in.
pub const IoBootConfig = struct {
    defer_taskrun: bool = false,
    sqpoll: bool = false,
    sqpoll_idle_ms: u32 = config_format.default_sqpoll_idle_ms,
};

pub fn mapIoBootConfig(cfg: config_format.Config) IoBootConfig {
    return .{
        .defer_taskrun = cfg.io.defer_taskrun,
        .sqpoll = cfg.io.sqpoll,
        .sqpoll_idle_ms = cfg.io.sqpoll_idle_ms,
    };
}

/// Kernel reason `--check-config` prints when both flags are set.
/// `RingFeatures.setupFlags` still describes `DEFER_TASKRUN|SINGLE_ISSUER`,
/// and Linux rejects that trio with SQPOLL (`EINVAL`). The live
/// `Ring.init` never passes those two bits. Config check keeps refusing
/// the pair so a file cannot ask for a setup this tree will not arm.
pub const sqpoll_defer_taskrun_reason: []const u8 = "io.sqpoll + io.defer_taskrun rejected: kernel returns EINVAL for IORING_SETUP_SQPOLL|IORING_SETUP_DEFER_TASKRUN|IORING_SETUP_SINGLE_ISSUER";

/// What the daemon actually arms from the configured kTLS intent and the
/// boot-time kernel capability probe. `txrx` arms both directions only when
/// the kernel advertises the TLS ULP; without that capability both directions
/// fail closed to userspace TLS. TLS 1.3 peer KeyUpdate is handled by the
/// kernel-control path: RX installs the rotated receive epoch, and a requested
/// reply is sent under the old TX epoch before installing the rotated TX epoch.
pub const KtlsOffload = struct {
    tx: bool = false,
    rx: bool = false,
};

pub fn resolveKtlsOffload(mode: config_format.Config.KtlsMode, ktls_capable: bool) KtlsOffload {
    if (mode == .off or !ktls_capable) return .{};
    return .{ .tx = true, .rx = mode == .txrx };
}

/// Refusal shared by `--check-config` and normal boot. Null means the loaded
/// file is allowed to start. Io is reported before kTLS when both are unsafe.
pub fn configCheckError(io: IoBootConfig, ktls: config_format.Config.KtlsMode) ?[]const u8 {
    if (io.sqpoll and io.defer_taskrun) return sqpoll_defer_taskrun_reason;
    if (io.sqpoll_idle_ms == 0 or io.sqpoll_idle_ms > 60_000) return "io.sqpoll_idle_ms must be an integer from 1 through 60000";
    _ = ktls; // Every parsed kTLS mode is admissible; capability is resolved at boot.
    return null;
}

/// Refuse configured features before certificate loading or listener advertising.
/// Windows uses the full server with selected native listeners; other
/// portable targets currently open only the plaintext IRC listener. This
/// predicate is shared by preflight and normal boot.
pub fn portableTransportError(os: std.Target.Os.Tag, cfg: config_format.Config) ?[]const u8 {
    if (os == .linux or os == .openbsd) return null;
    if (os == .windows) {
        if (cfg.listen.ws != 0 and !cfg.tls.enabled and !cfg.listen.ws_plain)
            return "Windows WebSocket listener requires TLS or explicit testing-only listen.ws_plain";
        if (cfg.sts.enabled and !cfg.tls.enabled) return "Windows STS requires the native TLS listener";
        if (cfg.listen.webtransport != 0 and !cfg.tls.enabled)
            return "Windows WebTransport listener requires TLS";
        // Account storage uses the shared std.Io-backed WAL; native boot and
        // TLS SASL persistence are covered by windows_full_daemon_smoke.py.
        if (cfg.backup.dir.len != 0 and (!cfg.sasl.enabled or cfg.sasl.account_db == null))
            return "Windows backups require an enabled SASL account store";
        if (cfg.webpush.enabled and (!cfg.sasl.enabled or cfg.sasl.account_db == null))
            return "Windows web push requires an enabled SASL account store";
        if (cfg.mail.enabled and (!cfg.sasl.enabled or cfg.sasl.account_db == null))
            return "Windows mail requires an enabled SASL account store";
        if (cfg.mail.enabled and (cfg.mail.relay_host == null or cfg.mail.from == null))
            return "Windows mail requires a relay host and sender address";
        if (cfg.dnsbl.enabled) {
            if (cfg.dnsbl.zones.len == 0) return "Windows DNS blocklist requires at least one zone";
            @import("dnsbl_resolver.zig").validateZones(cfg.dnsbl.zones) catch return "Windows DNS blocklist zones are invalid";
        }
        if (cfg.acme.enabled and (!cfg.tls.enabled or cfg.tls.cert_path == null or cfg.tls.key_path == null or cfg.acme.domain == null))
            return "Windows ACME renewal requires TLS cert_path, key_path, and an ACME domain";
        if (cfg.ocsp.enabled and (!cfg.tls.enabled or cfg.tls.cert_path == null))
            return "Windows OCSP stapling requires TLS and an on-disk cert_path";
        return null;
    }
    if (cfg.tls.enabled) return "the portable reactor does not support a TLS listener yet";
    if (cfg.listen.ws != 0) return "the portable reactor does not support a WebSocket listener yet";
    if (cfg.sts.enabled) return "the portable reactor cannot advertise STS without a supported TLS listener";
    if (cfg.listen.s2s != 0 or cfg.mesh.connect.len != 0)
        return "the portable reactor does not support mesh listeners or dialing yet";
    if (cfg.listen.webtransport != 0) return "the portable reactor does not support a WebTransport listener yet";
    if (cfg.listen.media != 0 or cfg.listen.native_media != 0)
        return "the portable reactor does not support media listeners yet";
    if (cfg.metrics.listen != 0) return "the portable reactor does not support a metrics listener yet";
    if (cfg.listen.proxy_protocol) return "the portable reactor does not support PROXY protocol headers yet";
    if (cfg.webhook.enabled) return "the portable reactor does not support webhooks yet";
    if (cfg.media.enabled) return "the portable reactor does not support media routing yet";
    if (cfg.sasl.enabled or cfg.sasl.account_db != null) return "the portable reactor does not support account services yet";
    if (cfg.webpush.enabled) return "the portable reactor does not support web push yet";
    if (cfg.mail.enabled) return "the portable reactor does not support mail delivery yet";
    if (cfg.dnsbl.enabled) return "the portable reactor does not support DNS blocklists yet";
    if (cfg.acme.enabled) return "the portable reactor does not support ACME renewal yet";
    if (cfg.ocsp.enabled) return "the portable reactor does not support OCSP stapling yet";
    if (cfg.geo.enabled) return "the portable reactor does not support the weather/news bot yet";
    if (cfg.wasm.plugin_dir != null) return "the portable reactor does not support WASM plugins yet";
    if (cfg.stats.dir.len != 0 or cfg.stats.channel_dir.len != 0)
        return "the portable reactor does not support stats publication yet";
    if (cfg.backup.dir.len != 0) return "the portable reactor does not support backup publication yet";
    if (cfg.geoip.database.len != 0 or cfg.geoip.asn_database.len != 0)
        return "the portable reactor does not support GeoIP yet";
    if (cfg.oper_ocg2.enabled) return "the portable reactor does not support OCG2 oper authority yet";
    return null;
}

test "GAP-X1 portable preflight refuses unsupported listener intent" {
    var cfg: config_format.Config = .{};
    try std.testing.expect(portableTransportError(.openbsd, cfg) == null);
    cfg.tls.enabled = true;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    try std.testing.expect(portableTransportError(.linux, cfg) == null);
    cfg.tls.enabled = false;
    cfg.listen.ws = 443;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.listen.ws = 0;
    cfg.sts.enabled = true;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.sts.enabled = false;
    cfg.listen.s2s = 6900;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.listen.s2s = 0;
    cfg.mesh.connect = &.{"peer.example:6900"};
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.mesh.connect = &.{};
    cfg.listen.webtransport = 4433;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.listen.webtransport = 0;
    cfg.listen.media = 5000;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.listen.media = 0;
    cfg.listen.native_media = 5001;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.listen.native_media = 0;
    cfg.metrics.listen = 9130;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.metrics.listen = 0;
    cfg.listen.proxy_protocol = true;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.listen.proxy_protocol = false;
    cfg.webhook.enabled = true;
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);
    cfg.webhook.enabled = false;
    cfg.sasl.account_db = "accounts.wal";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.sasl.account_db = null;
    cfg.wasm.plugin_dir = "plugins";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.wasm.plugin_dir = null;
    cfg.stats.dir = "stats";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.stats.dir = "";
    try std.testing.expect(portableTransportError(.linux, cfg) == null);
    try std.testing.expect(portableTransportError(.openbsd, cfg) == null);
}

test "Windows full daemon preflight permits selected listeners and refuses unverified features" {
    var cfg: config_format.Config = .{};
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.metrics.listen = 9130;
    cfg.webhook.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    try std.testing.expect(portableTransportError(.freebsd, cfg) != null);

    cfg.limits.num_shards = 2;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.limits.num_shards = 1;
    cfg.tls.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.listen.ws = 8443;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.tls.enabled = false;
    try std.testing.expectEqualStrings("Windows WebSocket listener requires TLS or explicit testing-only listen.ws_plain", portableTransportError(.windows, cfg).?);
    cfg.listen.ws_plain = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.listen.ws_plain = false;
    cfg.listen.ws = 0;
    cfg.sts.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) != null);
    cfg.tls.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.tls.enabled = false;
    cfg.sts.enabled = false;
    cfg.listen.s2s = 6900;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.listen.s2s = 0;
    cfg.mesh.connect = &.{"peer.example:6900"};
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.mesh.connect = &.{};
    cfg.listen.webtransport = 4433;
    try std.testing.expect(portableTransportError(.windows, cfg) != null);
    cfg.tls.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.tls.enabled = false;
    cfg.listen.webtransport = 0;
    cfg.listen.media = 5000;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.listen.media = 0;
    cfg.listen.native_media = 5001;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.listen.native_media = 0;
    cfg.listen.proxy_protocol = true;
    cfg.listen.trusted_proxies = &.{"127.0.0.1"};
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.listen.trusted_proxies = &.{};
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.listen.proxy_protocol = false;
    cfg.media.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.media.enabled = false;
    cfg.sasl.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.sasl.enabled = false;
    cfg.sasl.account_db = "accounts.wal";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.sasl.account_db = null;
    cfg.webpush.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) != null);
    cfg.webpush.enabled = false;
    cfg.mail.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) != null);
    cfg.mail.enabled = false;
    cfg.dnsbl.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) != null);
    cfg.dnsbl.zones = &.{"dnsbl.example.test"};
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.dnsbl.zones = &.{"bad..zone"};
    try std.testing.expect(portableTransportError(.windows, cfg) != null);
    cfg.dnsbl.zones = &.{};
    cfg.dnsbl.enabled = false;
    cfg.acme.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) != null);
    cfg.tls.enabled = true;
    cfg.tls.cert_path = "cert.pem";
    cfg.tls.key_path = "key.pem";
    cfg.acme.domain = "example.test";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.acme.enabled = false;
    cfg.ocsp.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.tls.cert_path = null;
    try std.testing.expect(portableTransportError(.windows, cfg) != null);
    cfg.ocsp.enabled = false;
    cfg.tls.enabled = false;
    cfg.tls.key_path = null;
    cfg.geo.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.geo.enabled = false;
    cfg.wasm.plugin_dir = "plugins";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.wasm.plugin_dir = null;
    cfg.stats.dir = "stats";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.stats.dir = "";
    cfg.stats.channel_dir = "channels";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.stats.channel_dir = "";
    cfg.backup.dir = "backups";
    try std.testing.expectEqualStrings("Windows backups require an enabled SASL account store", portableTransportError(.windows, cfg).?);
    cfg.sasl.enabled = true;
    cfg.sasl.account_db = "accounts.wal";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.backup.dir = "";
    cfg.sasl.enabled = false;
    cfg.sasl.account_db = null;
    cfg.geoip.database = "geoip.db";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.geoip.database = "";
    cfg.geoip.asn_database = "asn.db";
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.geoip.asn_database = "";
    cfg.oper_ocg2.enabled = true;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
    cfg.oper_ocg2.enabled = false;
    try std.testing.expect(portableTransportError(.windows, cfg) == null);
}

/// A configured `[mesh].connect` peer is a mesh neighbor. v2 authoring, oper
/// grants, and Event Spine v2 run on a Mooring SecuredLink, so `--check-config`
/// and boot refuse a dial list left with `require_secured` false. An empty
/// connect list, including a listen-only `s2s` port, keeps today's default.
pub const unsecured_mesh_peer_reason: []const u8 = "mesh.connect without mesh.require_secured is refused: a configured mesh peer must use a Mooring SecuredLink";

pub fn unsecuredMeshPeerError(connect_count: usize, require_secured: bool) ?[]const u8 {
    if (connect_count != 0 and !require_secured) return unsecured_mesh_peer_reason;
    return null;
}

/// True when `conn_class.Builder.add` would accept `c`. Mirrors its checks so the
/// resource context describes the registry boot actually builds (rejected classes
/// are skipped there with a warning). `accepted` holds earlier accepted classes.
fn classAccepted(accepted: []const config_format.Config.ClassDef, c: config_format.Config.ClassDef) bool {
    if (accepted.len >= conn_class.max_classes) return false;
    if (c.name.len == 0 or c.name.len > conn_class.max_name_len) return false;
    for (accepted) |a| {
        if (std.ascii.eqlIgnoreCase(a.name, c.name)) return false;
    }
    if (c.match_texts.len > conn_class.max_cidrs_per_class) return false;
    for (c.match_texts) |t| {
        _ = cidr_mod.Cidr.parse(t) catch return false;
    }
    if (c.ident_glob) |g| if (g.len > conn_class.max_glob_len) return false;
    if (c.host_glob) |g| if (g.len > conn_class.max_glob_len) return false;
    return true;
}

fn classQueueBytes(p: conn_class.Policy) u64 {
    return std.math.add(u64, p.sendq, p.recvq) catch std.math.maxInt(u64);
}

/// Cross-section inputs for `[resources]`: `[limits]`, `[mesh].connect`, the
/// worst-case client queue ceilings and the real connection-record size.
///
/// The per-client worst case is the largest SendQ+RecvQ over every class a
/// client can land in under `conn_class.Registry.classFor`: each accepted class
/// that declares match criteria (whatever its name; a criteria-bearing `server`
/// class still matches clients) plus the `user` fallback (name compared
/// case-insensitively; builtin defaults when no accepted `[class.user]`).
/// Classes the Builder rejects are ignored and criteria-less classes cannot
/// win. The `server` link policy does not size clients.
pub fn resourceLimitsContext(parsed: config_format.Config) resource_limits.Context {
    var user: conn_class.Policy = .{};
    var matched: ?conn_class.Policy = null;
    var accepted: [conn_class.max_classes]config_format.Config.ClassDef = undefined;
    var n: usize = 0;
    for (parsed.classes) |c| {
        if (!classAccepted(accepted[0..n], c)) continue;
        accepted[n] = c;
        n += 1;
        if (std.ascii.eqlIgnoreCase(c.name, "user")) user = c.policy;
        const has_criteria = c.match_texts.len != 0 or c.match_tls or c.match_account or
            c.match_oper or c.ident_glob != null or c.host_glob != null;
        if (!has_criteria) continue;
        if (matched == null or classQueueBytes(c.policy) > classQueueBytes(matched.?)) matched = c.policy;
    }
    const worst = if (matched) |m| (if (classQueueBytes(m) > classQueueBytes(user)) m else user) else user;
    return .{
        .max_clients = parsed.limits.max_clients,
        .num_shards = parsed.limits.num_shards,
        .mesh_connect_len = parsed.mesh.connect.len,
        .sendq_cap_bytes = worst.sendq,
        .recvq_cap_bytes = worst.recvq,
        .conn_fixed_bytes = @sizeOf(server.ConnState),
    };
}

/// Refusal shared by `--check-config`, doctor and normal boot for
/// contradictory `[resources]` limits. Null admits (always for default config).
pub fn resourceLimitsError(parsed: config_format.Config) ?[]const u8 {
    const v = resource_limits.validate(parsed.resources, resourceLimitsContext(parsed)) orelse return null;
    return resource_limits.violationReason(v);
}

/// M12: the cross-field check for `[quota]` against the `max_clients` every
/// shard's governor is built from. Shared by `--check-config`, doctor and
/// boot (via `loadFromText`), so an override set that would not validate is
/// refused before any reactor exists instead of disabling the governor.
pub fn workloadQuotaError(parsed: config_format.Config) ?workload_quota.ResolveError {
    _ = workload_quota.resolve(parsed.limits.max_clients, parsed.quota) catch |err| return err;
    return null;
}

/// Operator-facing explanation for a `workloadQuotaError`.
pub fn workloadQuotaErrorReason(err: workload_quota.ResolveError) []const u8 {
    return switch (err) {
        error.ZeroCapacity => "limits.max_clients is zero",
        error.CapacityTooLarge => "capacity exceeds the governor bound",
        error.ZeroReserve => "recovery_reserve_slots must be at least 1",
        error.ReserveExceedsCapacity => "recovery_reserve_slots must be below limits.max_clients (and every quota field needs a table above 4 slots unless set explicitly to fit)",
        error.InvalidMeshReserve => "mesh_reserve_slots must be at least 1 and below recovery_reserve_slots",
        error.ZeroFloor => "admission_floor_slots must be at least 1",
        error.FloorExceedsShareCeiling => "admission_floor_slots must not exceed max_clients minus recovery_reserve_slots",
        error.ZeroPerPeerCap => "max_recovery_inflight_per_peer must be at least 1",
        error.ZeroRate => "every rate must be at least 1",
        error.ZeroBurst => "every burst must be at least 1",
        error.InvalidPercent => "a percentage is outside 1-100",
        error.AdmissionBurstBelowPressureCeiling => "admission_burst must be at least 9",
        error.PeerRateNotBelowClassRate => "each *_peer_rate_per_sec must be below its class rate_per_sec",
        error.PeerBurstNotBelowClassBurst => "each *_peer_burst must be below its class burst",
        error.RecoveryRateRowsExceeded => "recovery burst + rate * peer_burst / peer_rate exceeds the per-peer table bound (512)",
        error.ExplicitFieldsWhileDisabled => "enabled = false cannot be combined with explicit quota values",
    };
}

/// Why `[quota]` leaves the governor off, or null when every shard runs one.
/// `--check-config` prints it as a warning; it is not a refusal, because
/// small tables (tests, private nodes) have always run unmetered.
pub fn workloadQuotaDisabledReason(parsed: config_format.Config) ?[]const u8 {
    const resolution = workload_quota.resolve(parsed.limits.max_clients, parsed.quota) catch return null;
    return switch (resolution) {
        .enabled => null,
        .disabled => |why| switch (why) {
            .operator_disabled => "[quota] enabled = false: admission and recovery quotas are off; a reconnect storm can take the slots mesh redials and session recovery need",
            .table_too_small => "limits.max_clients is 4 or less: the derived recovery reserve does not fit, so admission and recovery quotas are off (set [quota] values explicitly to govern a small table)",
        },
    };
}

/// M05: one connection class whose SendQ cap is too small for a full-size
/// item of `class`. Never a refusal: the runtime sheds media, defers replay
/// and poisons chat overage as before; this only makes the effect visible.
pub const OutputClassCapWarning = struct {
    /// Class name; borrowed from the parsed config, or "user" (builtin default).
    name: []const u8,
    sendq: u64,
    class: output_class_budget.Class,
    ceiling: u64,
    needed: u64,

    pub fn effect(self: OutputClassCapWarning) []const u8 {
        return switch (self.class) {
            .chat => "one full-size chat line can exceed it and close the connection as SendQ overflow",
            .replay => "CHATHISTORY answers TEMPORARILY_UNAVAILABLE for full-size lines instead of replaying them",
            .media => "media frames up to media.max_frame_bytes can be dropped for these clients",
            .control => "control output can exceed it",
        };
    }
};

/// Upper bound on `outputClassCapWarnings` entries: three output classes for
/// every class plus the builtin `user` fallback.
pub const max_output_class_cap_warnings = (conn_class.max_classes + 1) * 3;

/// M05: every client-facing class (the ones `resourceLimitsContext` sizes:
/// criteria-bearing accepted classes and the `user` fallback) whose per-class
/// output ceilings under `output_class_budget.Policy.default` cannot carry one
/// full-size chat line, replay page or (with `[media] enabled`) media frame.
pub fn outputClassCapWarnings(parsed: config_format.Config, out: *[max_output_class_cap_warnings]OutputClassCapWarning) []OutputClassCapWarning {
    var n: usize = 0;
    var accepted: [conn_class.max_classes]config_format.Config.ClassDef = undefined;
    var accepted_len: usize = 0;
    var user_seen = false;
    for (parsed.classes) |c| {
        if (!classAccepted(accepted[0..accepted_len], c)) continue;
        accepted[accepted_len] = c;
        accepted_len += 1;
        const is_user = std.ascii.eqlIgnoreCase(c.name, "user");
        if (is_user) user_seen = true;
        const has_criteria = c.match_texts.len != 0 or c.match_tls or c.match_account or
            c.match_oper or c.ident_glob != null or c.host_glob != null;
        if (!is_user and !has_criteria) continue;
        n = appendOutputClassCapWarnings(parsed, c.name, c.policy.sendq, out, n);
    }
    if (!user_seen) n = appendOutputClassCapWarnings(parsed, "user", (conn_class.Policy{}).sendq, out, n);
    return out[0..n];
}

/// Warning text goes to a terminal; never echo control or non-ASCII bytes.
fn printableClassName(name: []const u8) bool {
    for (name) |b| if (b < 0x21 or b > 0x7e) return false;
    return true;
}

fn appendOutputClassCapWarnings(
    parsed: config_format.Config,
    name: []const u8,
    sendq: u64,
    out: *[max_output_class_cap_warnings]OutputClassCapWarning,
    start: usize,
) usize {
    var n = start;
    const c = output_class_budget.ceilings(output_class_budget.Policy.default, sendq);
    const media_needed = parsed.media.max_frame_bytes +| server.output_class_media_frame_overhead;
    const checks = [_]struct { class: output_class_budget.Class, ceiling: u64, needed: u64, applies: bool }{
        .{ .class = .chat, .ceiling = c.chat, .needed = server.output_class_chat_line_bytes, .applies = true },
        .{ .class = .replay, .ceiling = c.replay, .needed = server.output_class_replay_page_bytes, .applies = true },
        .{ .class = .media, .ceiling = c.media, .needed = media_needed, .applies = parsed.media.enabled },
    };
    for (checks) |check| {
        if (!check.applies or check.ceiling >= check.needed or n >= out.len) continue;
        out[n] = .{ .name = if (printableClassName(name)) name else "(unprintable name)", .sendq = sendq, .class = check.class, .ceiling = check.ceiling, .needed = check.needed };
        n += 1;
    }
    return n;
}

/// Maximum bytes `resourcesCheckReport` writes (four bounded lines).
pub const max_resources_report_bytes: usize = 1024;

/// W09 `--check-config` report for `[resources]`, written into `buf` as
/// newline-terminated lines (empty when every `[resources]` value is unset).
/// Contradictions are refused earlier by `resourceLimitsError` at load; this
/// states what an accepted table actually enforces, so an operator is never
/// left believing an advisory value is a runtime limit. Never prints basis
/// text. `buf` must hold `max_resources_report_bytes`.
pub fn resourcesCheckReport(parsed: config_format.Config, buf: []u8) error{NoSpaceLeft}![]const u8 {
    std.debug.assert(buf.len >= max_resources_report_bytes);
    const r = parsed.resources;
    var w: std.Io.Writer = .fixed(buf);
    if (r.memory_budget_bytes != 0) {
        const per = resource_limits.perClientBytes(r, resourceLimitsContext(parsed)) orelse std.math.maxInt(u64);
        const admits = if (per == 0) std.math.maxInt(u64) else r.memory_budget_bytes / per;
        w.print("config resources: memory_budget_bytes={d} per_client_bytes={d} admits_clients={d} max_clients={d}; each shard admits its equal share; mesh links and Helix-adopted clients are exempt\n", .{ r.memory_budget_bytes, per, admits, parsed.limits.max_clients }) catch return error.NoSpaceLeft;
    }
    if (r.cpu_max_shards != 0)
        w.print("config resources: cpu_max_shards={d} bounds [limits].num_shards only; host CPU count is not checked\n", .{r.cpu_max_shards}) catch return error.NoSpaceLeft;
    if (r.net_ingress_bytes_per_sec != 0)
        w.writeAll("config WARNING: resources.net_ingress_bytes_per_sec is accepted but not enforced or estimated by this build\n") catch return error.NoSpaceLeft;
    if (r.net_egress_bytes_per_sec != 0)
        w.writeAll("config WARNING: resources.net_egress_bytes_per_sec only bounds capacity estimates; this build does not rate-limit egress\n") catch return error.NoSpaceLeft;
    return w.buffered();
}

/// REHASH keeps `[resources]` and `[limits].max_clients` at their boot values
/// (startup-only) but may change connection classes. Returns the per-client
/// commitment for the candidate classes under the boot budget, or null when
/// that budget cannot hold the live `max_clients` at it (REHASH then refuses
/// before any commit).
pub fn rehashResourcePerClientBytes(boot_budget_bytes: u64, boot_override_bytes: u64, live_max_clients: u32, candidate: config_format.Config) ?u64 {
    const boot: resource_limits.Config = .{ .memory_budget_bytes = boot_budget_bytes, .per_client_memory_bytes = boot_override_bytes };
    var ctx = resourceLimitsContext(candidate);
    ctx.max_clients = live_max_clients;
    if (resource_limits.validate(boot, ctx) != null) return null;
    return resource_limits.perClientBytes(boot, ctx) orelse if (boot_budget_bytes == 0) std.math.maxInt(u64) else null;
}

/// Capacity estimate for the loaded config. It exists only when the operator
/// supplied `[resources.basis]`; the result always names that basis.
pub fn capacityEstimate(parsed: config_format.Config, host: resource_limits.Host) resource_limits.EstimateError!resource_limits.Estimate {
    return resource_limits.estimate(parsed.resources, resourceLimitsContext(parsed), host);
}

/// Listener snapshot `--check-config` compares. Same value `UPGRADE` builds
/// from the running `Server.Config` plus `listenerSetFromConfig` on the file.
pub fn listenerSetFromParsed(parsed: config_format.Config) config_format.ListenerSet {
    return config_format.listenerSetFromConfig(parsed);
}

/// Null when the configured listener ports are unchanged. A difference is an
/// add, a removal, or a port move, which Helix cannot adopt.
pub fn listenerChangeError(
    live: config_format.ListenerSet,
    proposed: config_format.ListenerSet,
) ?[]const u8 {
    return config_format.listenerChangeError(live, proposed);
}

pub fn mapAcmeBootConfig(cfg: config_format.Config) AcmeBootConfig {
    return .{
        .enabled = cfg.acme.enabled,
        .renewal_info = cfg.acme.renewal_info,
        .directory_url = cfg.acme.directory_url,
        .domain = cfg.acme.domain,
        .contact = cfg.acme.contact,
        .renew_before_days = cfg.acme.renew_before_days,
        .check_interval_ms = cfg.acme.check_interval_ms,
        .ca_bundle_path = cfg.acme.ca_bundle_path,
        .ca_bundle_max_bytes = cfg.acme.ca_bundle_max_bytes,
        .challenge_port = cfg.acme.challenge_port,
        .max_steps = cfg.acme.max_steps,
        .debug = cfg.acme.debug,
        .max_response_bytes = cfg.acme.max_response_bytes,
        .error_body_preview_bytes = cfg.acme.error_body_preview_bytes,
        .resolv_conf_max_bytes = cfg.acme.resolv_conf_max_bytes,
        .dns_port = cfg.acme.dns_port,
        .http01_listen_backlog = cfg.acme.http01_listen_backlog,
        .http01_accept_poll_ms = cfg.acme.http01_accept_poll_ms,
        .http01_conn_read_timeout_sec = cfg.acme.http01_conn_read_timeout_sec,
    };
}

pub const Loaded = struct {
    config: server.Config,
    parsed: config_format.Config,
    /// Public-only OCG2 root projection. Main validates the local node identity
    /// and owns any activated state; Server receives no pointer or capability.
    ocg2: Ocg2BootConfig = .{},
    /// Owned oper bindings backing `config.oper_registry` (strings borrow `parsed`).
    oper_bindings: []oper_mod.OperBinding = &.{},
    /// Parsed `[tls]` intent (strings borrow `parsed`); the live listener and
    /// certificate loading are wired by `main.zig`, not here.
    tls: TlsBootConfig = .{},
    /// Parsed `[acme]` renewal intent (strings borrow `parsed`); main owns the
    /// scheduler lifetime because it needs the live server pointer.
    acme: AcmeBootConfig = .{},
    /// Neutral IRCv3 STS boot projection; `main.zig` consumes this to enable STS.
    sts: StsBootConfig = .{},
    /// `[filehost]` projection (strings borrow `parsed`).
    filehost: FilehostBootConfig = .{},
    /// Parsed `[io]` flags. `sqpoll` is copied onto `config.features`.
    /// `defer_taskrun` is stored here and refused with `sqpoll` before
    /// boot. The live ring never requests `DEFER_TASKRUN`.
    io: IoBootConfig = .{},
    /// Number of worker reactor shards to spin up (`ReactorPool` size). 1 = the
    /// single-reactor model. `server.Config` carries no thread-topology field,
    /// so the parsed `[limits].num_shards` rides here for `main.zig` to consume.
    num_shards: u16 = 1,

    pub fn deinit(self: *Loaded, allocator: std.mem.Allocator) void {
        allocator.free(self.oper_bindings);
        if (self.config.class_registry) |*r| r.deinit();
        self.parsed.deinit(allocator);
        self.* = undefined;
    }
};

pub fn loadFromText(
    allocator: std.mem.Allocator,
    text: []const u8,
    base: server.Config,
    resolver: config_format.Resolver,
) !Loaded {
    return loadFromTextImpl(allocator, text, base, resolver, false);
}

/// Preview shares exactly the boot loader but omits configuration-derived log
/// messages. Diagnostics must not reveal secrets or inject terminal escapes.
/// The choice is per call and never mutates the daemon's global logger.
pub fn loadFromTextQuiet(
    allocator: std.mem.Allocator,
    text: []const u8,
    base: server.Config,
    resolver: config_format.Resolver,
) !Loaded {
    return loadFromTextImpl(allocator, text, base, resolver, true);
}

fn loadFromTextImpl(
    allocator: std.mem.Allocator,
    text: []const u8,
    base: server.Config,
    resolver: config_format.Resolver,
    quiet: bool,
) !Loaded {
    var parsed = try config_format.parseToml(allocator, text, resolver);
    errdefer parsed.deinit(allocator);
    if (resourceLimitsError(parsed)) |reason| {
        if (!quiet) dlog.log("onyx-server: refusing config: {s}\n", .{reason});
        return error.ResourceLimitsInvalid;
    }
    if (workloadQuotaError(parsed)) |err| {
        if (!quiet) dlog.log("onyx-server: refusing config: [quota] {s}: {s}\n", .{ @errorName(err), workloadQuotaErrorReason(err) });
        return error.WorkloadQuotaInvalid;
    }
    if (filehostConfigError(parsed)) |reason| {
        if (!quiet) dlog.log("onyx-server: refusing config: {s}\n", .{reason});
        return error.FilehostConfigInvalid;
    }

    // Role-based operator groups: build a transient registry from `[[oper_groups]]`
    // (each a named privilege set, optionally inheriting another). An oper's
    // privileges are resolved from its `class` group, including inheritance.
    // Empty/unknown groups and groups with no effective privileges are skipped.
    var groups = og_mod.Registry.init();
    defer groups.deinit(allocator);
    for (parsed.oper_groups) |g| {
        var pbuf: [32]oper_mod.Privilege = undefined;
        var pn: usize = 0;
        for (g.privileges) |ps| {
            if (std.meta.stringToEnum(oper_mod.Privilege, ps)) |p| {
                if (pn < pbuf.len) {
                    pbuf[pn] = p;
                    pn += 1;
                }
            }
        }
        // Keep the first definition of a name and drop later collisions/invalid
        // blocks (unchanged behavior), but LOG the specific reason so an admin
        // who edited an oper privilege set while leaving the old block in place
        // sees why the stale definition is still winning — instead of a silent
        // no-op at boot/REHASH. `DuplicateGroup` carries the offending name.
        groups.add(allocator, g.name, oper_mod.OperPrivileges.initMany(pbuf[0..pn]), if (g.inherits.len > 0) g.inherits else null) catch |err|
            dlog.log("onyx-server: dropping oper group '{s}': {s}\n", .{ g.name, @errorName(err) });
    }

    // Build the SASL-only operator registry from `[[opers]]` blocks.
    var bindings: std.ArrayList(oper_mod.OperBinding) = .empty;
    errdefer bindings.deinit(allocator);
    for (parsed.opers) |o| {
        if (o.class.len == 0 or groups.get(o.class) == null) {
            if (!quiet) dlog.log("onyx-server: skipping oper binding for account '{s}': unknown or empty class\n", .{o.account});
            continue;
        }
        const privileges = groups.effectivePrivileges(o.class);
        if (privileges.count() == 0) {
            if (!quiet) dlog.log("onyx-server: skipping oper binding for account '{s}': class '{s}' has no privileges\n", .{ o.account, o.class });
            continue;
        }
        try bindings.append(allocator, .{
            .account_name = o.account,
            .class_name = o.class,
            .privileges = privileges,
            .title = o.title,
            .presubscribe_bits = event_spine.categoryMaskFromTokens(o.presubscribe).bits,
        });
    }
    const oper_bindings = try bindings.toOwnedSlice(allocator);
    // toOwnedSlice resets bindings; retain custody until Loaded is returned.
    errdefer allocator.free(oper_bindings);

    var config = mapToServerConfig(parsed, base);
    if (oper_bindings.len != 0) {
        config.oper_registry = try oper_mod.OperRegistry.init(oper_bindings);
    }
    // Build the connection-class registry from `[class.*]`. A malformed class is
    // skipped with a warning rather than aborting boot; the registry always ends
    // up with at least the built-in `user`/`server` fallbacks. The registry value
    // lives on `config` (a copy reaches the daemon, sharing the heap); `Loaded`
    // owns the allocation and frees it once in `deinit` — mirroring oper_registry.
    {
        var cb = conn_class.Builder.init(allocator);
        errdefer cb.deinit();
        for (parsed.classes) |c| {
            cb.add(.{
                .name = c.name,
                .policy = c.policy,
                .cidr_texts = c.match_texts,
                .tls_only = c.match_tls,
                .account_only = c.match_account,
                .oper_only = c.match_oper,
                .ident_glob = c.ident_glob,
                .host_glob = c.host_glob,
            }) catch |e| if (!quiet) dlog.log("onyx-server: skipping connection class '{s}': {s}\n", .{ c.name, @errorName(e) });
        }
        config.class_registry = try cb.finish();
    }
    return .{
        .config = config,
        .parsed = parsed,
        .ocg2 = mapOcg2BootConfig(parsed),
        .oper_bindings = oper_bindings,
        .tls = mapTlsBootConfig(parsed),
        .acme = mapAcmeBootConfig(parsed),
        .sts = mapStsBootConfig(parsed),
        .filehost = mapFilehostBootConfig(parsed),
        .io = mapIoBootConfig(parsed),
        .num_shards = parsed.limits.num_shards,
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "config text overlays the server config" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 42
        \\[listen]
        \\host = "10.0.0.5"
        \\irc = 6700
        \\s2s = 7700
        \\webtransport = 4433
        \\proxy_protocol = true
        \\trusted_proxies = ["127.0.0.1"]
        \\[network]
        \\discoverable = true
        \\[limits]
        \\max_clients = 2048
        \\keylen = 24
        \\[mesh]
        \\realm = "ircxnet"
        \\presence_store_path = "/var/lib/onyx/mesh-presence.wal"
        \\mesh_pass = "shared-secret"
        \\trust_roots = ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
        \\admission_token = "aabbcc"
        \\admission_roots = ["1111111111111111111111111111111111111111111111111111111111111111"]
        \\admission_min_revocation_epoch = 9
        \\connect = ["ircx.us:6900"]
        \\[mesh.routing]
        \\max_nicks = 8192
        \\max_servers = 1024
        \\[mesh.link]
        \\send_credit_bytes = 131072
        \\gossip_interval_ms = 1500
        \\[mesh.gossip]
        \\round_fanout = 5
        \\[mesh.ripple]
        \\witness_quorum = 4
        \\[history.search]
        \\max_words = 4096
        \\max_ids_per_word = 128
        \\max_token_bytes = 32
        \\[ircv3]
        \\multiline_max_bytes = 8192
        \\multiline_max_lines = 8
        \\multiline_ref_len = 32
        \\multiline_target_len = 64
        \\[media]
        \\enabled = true
        \\max_upload_bytes = 12345
        \\max_frame_bytes = 1200
        \\reorder_window_frames = 32
        \\max_participants = 2
        \\captions_max_text_bytes = 512
        \\captions_max_speaker_bytes = 32
        \\captions_ring_depth_per_channel = 16
        \\captions_max_channels = 128
        \\native_media_require_mac = true
        \\[media.sfu]
        \\max_breakout_label_bytes = 16
        \\[media.pins]
        \\max_per_channel = 10
        \\max_msgid_bytes = 32
        \\[media.reactions]
        \\max_token_bytes = 24
        \\[io]
        \\cqe_batch = 512
        \\[bouncer]
        \\memo_text_max_len = 512
        \\memo_from_max_len = 48
        \\memo_mailbox_depth = 16
        \\memo_max_accounts = 4096
        \\[filter]
        \\max_patterns = 512
        \\max_pattern_len = 128
        \\[backup]
        \\dir = "/var/backups/onyx"
        \\interval = "6h"
        \\[sasl]
        \\enabled = false
        \\account_db = "/var/lib/onyx/accounts.db"
        \\realm = "ircxnet"
        \\[tls]
        \\enabled = true
        \\request_client_cert = true
        \\raw_public_key = true
        \\[[tls.ech_keys]]
        \\config_path = "/etc/onyx/echconfig.bin"
        \\private_key = "2222222222222222222222222222222222222222222222222222222222222222"
        \\
    ;
    const base = server.Config{ .port = 6680 };
    var loaded = try loadFromText(allocator, text, base, .{});
    defer loaded.deinit(allocator);

    try testing.expectEqual(@as(u16, 6700), loaded.config.port);
    try testing.expectEqualStrings("10.0.0.5", loaded.config.host);
    try testing.expectEqual(@as(u16, 7700), loaded.config.s2s_port);
    try testing.expectEqual(@as(u16, 4433), loaded.config.webtransport_port);
    try testing.expect(loaded.config.proxy_protocol_enabled);
    try testing.expectEqual(@as(usize, 1), loaded.config.trusted_proxies.len);
    try testing.expectEqualStrings("127.0.0.1", loaded.config.trusted_proxies[0]);
    try testing.expect(loaded.config.network_discoverable);
    try testing.expectEqual(@as(u64, 42), loaded.config.node_id);
    try testing.expectEqual(@as(u31, 2048), loaded.config.max_clients);
    try testing.expectEqual(@as(u32, 24), loaded.config.keylen);
    try testing.expectEqualStrings("ircxnet", loaded.config.mesh_realm);
    try testing.expectEqualStrings("/var/lib/onyx/mesh-presence.wal", loaded.config.mesh_presence_store_path);
    try testing.expectEqualStrings("shared-secret", loaded.config.mesh_pass);
    try testing.expectEqual(@as(usize, 1), loaded.config.mesh_trust_roots.len);
    try testing.expectEqualStrings("aabbcc", loaded.config.mesh_admission_token);
    try testing.expectEqual(@as(usize, 1), loaded.config.mesh_admission_roots.len);
    try testing.expectEqual(@as(u64, 9), loaded.config.mesh_admission_min_revocation_epoch);
    try testing.expect(loaded.config.relay_v2_authoring == .compat);
    try testing.expectEqual(@as(u64, 0), loaded.config.relay_v2_activation_epoch);
    try testing.expectEqual(@as(usize, 0), loaded.config.relay_v2_roster.len);
    try testing.expectEqual(@as(usize, 1), loaded.config.mesh_connect.len);
    try testing.expectEqualStrings("ircx.us:6900", loaded.config.mesh_connect[0]);
    try testing.expectEqual(@as(usize, 8192), loaded.config.s2s_config.routes.max_nicks);
    try testing.expectEqual(@as(usize, 1024), loaded.config.s2s_config.registry.max_nodes);
    try testing.expectEqual(@as(u32, 131072), loaded.config.s2s_config.link.peer_link_config.send_credit);
    try testing.expectEqual(@as(u64, 1500), loaded.config.s2s_config.link.gossip_interval_ms);
    try testing.expectEqual(@as(usize, 5), loaded.config.s2s_config.link.gossip_config.fanout);
    try testing.expectEqual(@as(u8, 4), loaded.config.s2s_config.link.ripple_config.witness_quorum);
    try testing.expect(loaded.config.media_enabled);
    try testing.expectEqual(@as(u64, 12345), loaded.config.media_max_upload_bytes);
    try testing.expectEqual(@as(u64, 1200), loaded.config.media_max_frame_bytes);
    try testing.expectEqual(@as(u32, 32), loaded.config.media_reorder_window_frames);
    try testing.expectEqual(@as(usize, 2), loaded.config.media_max_participants);
    try testing.expectEqual(@as(usize, 16), loaded.config.media_sfu_max_breakout_label_bytes);
    try testing.expectEqual(@as(usize, 512), loaded.config.transcript_config.max_text_bytes);
    try testing.expectEqual(@as(usize, 32), loaded.config.transcript_config.max_speaker_bytes);
    try testing.expectEqual(@as(usize, 16), loaded.config.transcript_config.max_per_channel);
    try testing.expectEqual(@as(usize, 128), loaded.config.transcript_config.max_channels);
    try testing.expectEqual(@as(usize, 10), loaded.config.media_pins_max_per_channel);
    try testing.expectEqual(@as(usize, 32), loaded.config.media_pins_max_msgid_bytes);
    try testing.expectEqual(@as(usize, 24), loaded.config.media_reactions_max_token_bytes);
    const reassembly_cfg = server.mediaReassemblyConfig(loaded.config);
    try testing.expectEqual(@as(u32, 32), reassembly_cfg.window);
    var rx = media_session.Receiver(media_session.default_max_payload_bytes, cadence_frame.window_cap).init(reassembly_cfg);
    _ = &rx;
    try testing.expect(loaded.config.native_media_require_mac);
    try testing.expectEqual(@as(u16, 512), loaded.config.cqe_batch);
    try testing.expect(!loaded.io.defer_taskrun);
    try testing.expect(!loaded.io.sqpoll);
    try testing.expect(!loaded.config.features.defer_taskrun);
    try testing.expect(!loaded.config.features.sqpoll);
    try testing.expect(!loaded.config.features.fixed_files);
    if (comptime builtin.os.tag == .linux) {
        try testing.expect(loaded.config.features.buf_ring);
        try testing.expect(loaded.config.features.multishot_recv);
        try testing.expect(loaded.config.features.send_zc);
    } else {
        try testing.expect(!loaded.config.features.buf_ring);
        try testing.expect(!loaded.config.features.multishot_recv);
        try testing.expect(!loaded.config.features.send_zc);
    }
    try testing.expectEqual(@as(usize, 512), loaded.config.memo_config.max_text_bytes);
    try testing.expectEqual(@as(usize, 48), loaded.config.memo_config.max_from_bytes);
    try testing.expectEqual(@as(usize, 16), loaded.config.memo_config.max_per_account);
    try testing.expectEqual(@as(usize, 4096), loaded.config.memo_config.max_accounts);
    try testing.expectEqual(@as(usize, 4096), loaded.config.search_index_config.max_words);
    try testing.expectEqual(@as(usize, 128), loaded.config.search_index_config.max_ids_per_word);
    try testing.expectEqual(@as(usize, 32), loaded.config.search_index_config.max_token_bytes);
    try testing.expectEqual(@as(usize, 8192), loaded.config.multiline_max_bytes);
    try testing.expectEqual(@as(usize, 8), loaded.config.multiline_max_lines);
    try testing.expectEqual(@as(usize, 32), loaded.config.multiline_ref_len);
    try testing.expectEqual(@as(usize, 64), loaded.config.multiline_target_len);
    try testing.expectEqual(@as(usize, 512), loaded.config.content_filter_config.max_patterns);
    try testing.expectEqual(@as(usize, 128), loaded.config.content_filter_config.max_pattern_len);
    try testing.expectEqualStrings("/var/backups/onyx", loaded.config.backup_dir);
    try testing.expectEqual(@as(i64, 6 * 60 * 60 * 1000), loaded.config.backup_interval_ms);
    try testing.expectEqualStrings("/var/lib/onyx/accounts.db", loaded.config.account_store_path);
    try testing.expect(!loaded.config.sasl_enabled);
    try testing.expectEqualStrings("ircxnet", loaded.config.sasl_realm);
    try testing.expect(loaded.tls.enabled);
    try testing.expect(loaded.tls.request_client_cert);
    try testing.expect(loaded.tls.raw_public_key);
    try testing.expectEqual(@as(usize, 1), loaded.tls.ech_keys.len);
    try testing.expectEqualStrings("/etc/onyx/echconfig.bin", loaded.tls.ech_keys[0].config_path);
    try testing.expectEqual(@as([32]u8, @splat(0x22)), loaded.tls.ech_keys[0].private_key);
}

test "io defer_taskrun and sqpoll project onto Loaded.io and Config.features without touching cqe_batch default" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[io]
        \\defer_taskrun = true
        \\sqpoll = true
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expect(loaded.io.defer_taskrun);
    try testing.expect(loaded.io.sqpoll);
    try testing.expect(loaded.config.features.defer_taskrun);
    try testing.expect(loaded.config.features.sqpoll);
    try testing.expect(!loaded.config.features.fixed_files);
    if (comptime builtin.os.tag == .linux) {
        try testing.expect(loaded.config.features.buf_ring);
        try testing.expect(loaded.config.features.multishot_recv);
        try testing.expect(loaded.config.features.send_zc);
    }
    try testing.expectEqual(@as(u16, 256), loaded.config.cqe_batch);
    const why = configCheckError(loaded.io, loaded.tls.ktls) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, why, "defer_taskrun") != null);
    try testing.expect(std.mem.indexOf(u8, why, "sqpoll") != null);
    try testing.expect(std.mem.indexOf(u8, why, "EINVAL") != null);
}

test "config check rejects sqpoll plus defer_taskrun with the kernel EINVAL reason" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[io]
        \\defer_taskrun = true
        \\sqpoll = true
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    const why = configCheckError(loaded.io, loaded.tls.ktls) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(sqpoll_defer_taskrun_reason, why);
    std.debug.print("GAP-A5 branch=refuse {s}\n", .{why});
}

test "config check admits ktls txrx and resolveKtlsOffload arms both directions" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[tls]
        \\ktls = "txrx"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(config_format.Config.KtlsMode.txrx, loaded.tls.ktls);
    try testing.expect(configCheckError(loaded.io, loaded.tls.ktls) == null);

    const armed = resolveKtlsOffload(.txrx, true);
    try testing.expect(armed.tx);
    try testing.expect(armed.rx);

    const incapable = resolveKtlsOffload(.txrx, false);
    try testing.expect(!incapable.tx);
    try testing.expect(!incapable.rx);

    const tx_only = resolveKtlsOffload(.tx, true);
    try testing.expect(tx_only.tx);
    try testing.expect(!tx_only.rx);

    const off = resolveKtlsOffload(.off, true);
    try testing.expect(!off.tx);
    try testing.expect(!off.rx);
    std.debug.print("GAP-A6 branch=txrx-admitted rx=on-when-kernel-capable\n", .{});
}

test "config check GAP-A2 refuses a mesh peer without require_secured and keeps compat" {
    const allocator = testing.allocator;
    const unsecured =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[mesh]
        \\connect = ["peer.example:6900"]
        \\require_secured = false
        \\
    ;
    var refused = try loadFromText(allocator, unsecured, .{ .port = 6680 }, .{});
    defer refused.deinit(allocator);
    try testing.expect(configCheckError(refused.io, refused.tls.ktls) == null);
    const why = unsecuredMeshPeerError(
        refused.parsed.mesh.connect.len,
        refused.parsed.mesh.require_secured,
    ) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(unsecured_mesh_peer_reason, why);
    try testing.expect(refused.config.relay_v2_authoring == .compat);
    try testing.expect(refused.parsed.mesh.relay_v2_authoring == .compat);

    const secured =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[mesh]
        \\connect = ["peer.example:6900"]
        \\require_secured = true
        \\
    ;
    var allowed = try loadFromText(allocator, secured, .{ .port = 6680 }, .{});
    defer allowed.deinit(allocator);
    try testing.expect(unsecuredMeshPeerError(
        allowed.parsed.mesh.connect.len,
        allowed.parsed.mesh.require_secured,
    ) == null);
    try testing.expect(allowed.config.relay_v2_authoring == .compat);
    try testing.expect(allowed.parsed.mesh.relay_v2_authoring == .compat);

    const listen_only =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\s2s = 7700
        \\
    ;
    var listening = try loadFromText(allocator, listen_only, .{ .port = 6680 }, .{});
    defer listening.deinit(allocator);
    try testing.expectEqual(@as(usize, 0), listening.parsed.mesh.connect.len);
    try testing.expect(listening.parsed.mesh.require_secured);
    try testing.expect(unsecuredMeshPeerError(
        listening.parsed.mesh.connect.len,
        listening.parsed.mesh.require_secured,
    ) == null);

    const empty_connect =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[mesh]
        \\connect = []
        \\
    ;
    var empty = try loadFromText(allocator, empty_connect, .{ .port = 6680 }, .{});
    defer empty.deinit(allocator);
    try testing.expectEqual(@as(usize, 0), empty.parsed.mesh.connect.len);
    try testing.expect(unsecuredMeshPeerError(
        empty.parsed.mesh.connect.len,
        empty.parsed.mesh.require_secured,
    ) == null);
    std.debug.print("GAP-A2 branch=check-config refuse unsecured mesh.connect; compat default\n", .{});
}

test "config check GAP-A7 refuses a listener add or remove with cold restart required" {
    const allocator = testing.allocator;
    const live_text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6667
        \\webtransport = 0
        \\s2s = 6900
        \\
    ;
    var live = try loadFromText(allocator, live_text, .{ .port = 6667 }, .{});
    defer live.deinit(allocator);
    const live_set = listenerSetFromParsed(live.parsed);
    try testing.expect(listenerChangeError(live_set, live_set) == null);
    try testing.expect(configCheckError(live.io, live.tls.ktls) == null);

    const added_text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6667
        \\webtransport = 4433
        \\s2s = 6900
        \\
    ;
    var added = try loadFromText(allocator, added_text, .{ .port = 6667 }, .{});
    defer added.deinit(allocator);
    // A file that merely enables WebTransport is a valid cold boot. The
    // refusal is the delta against the running listener set.
    try testing.expect(configCheckError(added.io, added.tls.ktls) == null);
    const added_why = listenerChangeError(live_set, listenerSetFromParsed(added.parsed)) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(config_format.cold_restart_required_reason, added_why);
    try testing.expect(std.mem.indexOf(u8, added_why, "cold restart required") != null);

    const removed_text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6667
        \\webtransport = 0
        \\s2s = 0
        \\
    ;
    var removed = try loadFromText(allocator, removed_text, .{ .port = 6667 }, .{});
    defer removed.deinit(allocator);
    const removed_why = listenerChangeError(live_set, listenerSetFromParsed(removed.parsed)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, removed_why, "cold restart required") != null);

    const moved_text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6668
        \\s2s = 6900
        \\
    ;
    var moved = try loadFromText(allocator, moved_text, .{ .port = 6667 }, .{});
    defer moved.deinit(allocator);
    try testing.expect(listenerChangeError(live_set, listenerSetFromParsed(moved.parsed)) != null);

    const tls_off =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6667
        \\s2s = 6900
        \\[tls]
        \\enabled = false
        \\
    ;
    var tls_disabled = try loadFromText(allocator, tls_off, .{ .port = 6667 }, .{});
    defer tls_disabled.deinit(allocator);
    // The default TLS port is not a listener while TLS is off.
    try testing.expect(listenerChangeError(live_set, listenerSetFromParsed(tls_disabled.parsed)) == null);

    const tls_on =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6667
        \\s2s = 6900
        \\[tls]
        \\enabled = true
        \\port = 6697
        \\
    ;
    var tls_enabled = try loadFromText(allocator, tls_on, .{ .port = 6667 }, .{});
    defer tls_enabled.deinit(allocator);
    const tls_why = listenerChangeError(live_set, listenerSetFromParsed(tls_enabled.parsed)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, tls_why, "cold restart required") != null);

    const with_tls = listenerSetFromParsed(tls_enabled.parsed);
    try testing.expect(listenerChangeError(with_tls, with_tls) == null);
    std.debug.print("GAP-A7 branch=check-config refuse listener add/remove; cold boot of webtransport stays valid\n", .{});
}

test "config GAP-V1 hold-off: media.dtls13 defaults off" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[media]
        \\dtls_srtp = true
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expect(loaded.config.media_dtls_srtp);
    try testing.expect(!loaded.parsed.media.dtls13);
    try testing.expect(!loaded.config.media_dtls13);
    try testing.expect(configCheckError(loaded.io, loaded.tls.ktls) == null);
    std.debug.print("GAP-V1 branch=hold-off dtls13=off caveat=kept\n", .{});
}

test "media listen overlays media port and candidate host" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\media = 7820
        \\media_host = "203.0.113.5"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(@as(u16, 7820), loaded.config.media_port);
    try testing.expectEqualStrings("203.0.113.5", loaded.config.media_host);
}

test "webhook section overlays the server config and parses the bind address" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[webhook]
        \\enabled = true
        \\listen = 9140
        \\bind = "127.0.0.1"
        \\store_path = "webhooks.tsv"
        \\max_body_bytes = 4096
        \\rate_per_min = 30
        \\rate_burst = 5
        \\public_url_base = "https://irc.example.com"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expect(loaded.config.webhook_enabled);
    try testing.expectEqual(@as(u16, 9140), loaded.config.webhook_port);
    try testing.expectEqual(@as(u32, 0x7f00_0001), loaded.config.webhook_bind_addr);
    try testing.expectEqualStrings("webhooks.tsv", loaded.config.webhook_store_path);
    try testing.expectEqual(@as(u32, 4096), loaded.config.webhook_max_body);
    try testing.expectEqual(@as(u32, 30), loaded.config.webhook_rate_per_min);
    try testing.expectEqual(@as(u32, 5), loaded.config.webhook_rate_burst);
    try testing.expectEqualStrings("https://irc.example.com", loaded.config.webhook_public_base);
    try testing.expect(!loaded.config.webhook_allow_private);
}

test "filehost config section maps onto the boot projection" {
    const allocator = testing.allocator;
    var loaded = try loadFromText(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[filehost]
        \\enabled = true
        \\listen = 9150
        \\bind = "127.0.0.1"
        \\dir = "/var/lib/onyx/art"
        \\public_url_base = "https://art.example.net"
        \\max_body = 65536
        \\account_quota_bytes = 1048576
        \\total_quota_bytes = 10485760
        \\ticket_ttl_secs = 60
        \\
    , .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    const f = loaded.filehost;
    try testing.expect(f.enabled);
    try testing.expectEqual(@as(u16, 9150), f.port);
    try testing.expectEqual(@as(u32, 0x7f00_0001), f.bind_addr);
    try testing.expectEqualStrings("/var/lib/onyx/art", f.dir);
    try testing.expectEqualStrings("https://art.example.net", f.public_url_base);
    try testing.expectEqual(@as(u32, 65536), f.max_body);
    try testing.expectEqual(@as(u64, 1048576), f.account_quota_bytes);
    try testing.expectEqual(@as(u64, 10485760), f.total_quota_bytes);
    try testing.expectEqual(@as(u32, 60), f.ticket_ttl_secs);
}

test "filehost config omitted stays off and incomplete enablement is refused" {
    const allocator = testing.allocator;
    var off = try loadFromText(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{ .port = 6680 }, .{});
    defer off.deinit(allocator);
    try testing.expect(!off.filehost.enabled);
    try testing.expectEqual(@as(u32, 512 * 1024), off.filehost.max_body);
    try testing.expectEqual(@as(u32, 120), off.filehost.ticket_ttl_secs);

    const refused = [_][]const u8{
        "[node]\nid = 1\n[listen]\nirc = 6680\n[filehost]\nenabled = true\nlisten = 9150\npublic_url_base = \"https://a\"\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[filehost]\nenabled = true\nlisten = 9150\ndir = \"art\"\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[filehost]\nenabled = true\ndir = \"art\"\npublic_url_base = \"https://a\"\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[filehost]\nenabled = true\nlisten = 9150\ndir = \"art\"\npublic_url_base = \"ftp://a\"\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[filehost]\nenabled = true\nlisten = 9150\ndir = \"art\"\npublic_url_base = \"https://a\"\nbind = \"nope\"\n",
    };
    for (refused) |text| try testing.expectError(error.FilehostConfigInvalid, loadFromTextQuiet(allocator, text, .{ .port = 6680 }, .{}));
    // Out-of-range max_body is a parse error.
    try testing.expectError(error.ParseError, loadFromTextQuiet(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[filehost]\nmax_body = 8388608\n", .{ .port = 6680 }, .{}));
}

test "webhook omitted keeps the feature off (byte-identical default)" {
    const allocator = testing.allocator;
    var loaded = try loadFromText(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\
    , .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expect(!loaded.config.webhook_enabled);
    try testing.expect(!loaded.config.webhook_allow_private);
    try testing.expectEqual(@as(u16, 0), loaded.config.webhook_port);
}

test "GAP-O11 allow_private_targets reaches the server config without enabling inbound" {
    const allocator = testing.allocator;
    var loaded = try loadFromText(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[webhook]
        \\allow_private_targets = true
        \\
    , .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expect(loaded.config.webhook_allow_private);
    try testing.expect(!loaded.config.webhook_enabled);
}

test "media enabled maps to server gate and disabled feature" {
    const allocator = testing.allocator;

    var disabled = try loadFromText(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[media]
        \\enabled = false
        \\
    , .{ .port = 6680 }, .{});
    defer disabled.deinit(allocator);
    try testing.expect(!disabled.config.media_enabled);
    try testing.expectEqual(@as(usize, 1), disabled.config.disabled_features.len);
    try testing.expectEqualStrings("media", disabled.config.disabled_features[0]);

    var enabled = try loadFromText(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[media]
        \\enabled = true
        \\
    , .{ .port = 6680 }, .{});
    defer enabled.deinit(allocator);
    try testing.expect(enabled.config.media_enabled);
    try testing.expectEqual(@as(usize, 0), enabled.config.disabled_features.len);
}

test "media dtls_srtp maps to the server config gate" {
    const allocator = testing.allocator;

    var off = try loadFromText(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[media]
        \\enabled = true
        \\
    , .{ .port = 6680 }, .{});
    defer off.deinit(allocator);
    try testing.expect(!off.config.media_dtls_srtp);

    var on = try loadFromText(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[media]
        \\enabled = true
        \\dtls_srtp = true
        \\
    , .{ .port = 6680 }, .{});
    defer on.deinit(allocator);
    try testing.expect(on.config.media_dtls_srtp);
}

test "media dtls13 maps to the server config gate independently" {
    const allocator = testing.allocator;

    var off = try loadFromText(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[media]
        \\enabled = true
        \\dtls_srtp = true
        \\
    , .{ .port = 6680 }, .{});
    defer off.deinit(allocator);
    try testing.expect(off.config.media_dtls_srtp);
    try testing.expect(!off.config.media_dtls13);

    var on = try loadFromText(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[media]
        \\enabled = true
        \\dtls_srtp = true
        \\dtls13 = true
        \\
    , .{ .port = 6680 }, .{});
    defer on.deinit(allocator);
    try testing.expect(on.config.media_dtls13);
}

test "media stun server overlays discovery config" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[media]
        \\stun_host = "198.51.100.9"
        \\stun_port = 3478
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqualStrings("198.51.100.9", loaded.config.media_stun_host);
    try testing.expectEqual(@as(u16, 3478), loaded.config.media_stun_port);
}

test "limits durations overlay timeout knobs" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[limits]
        \\handshake_timeout = "15s"
        \\ping_interval = "90s"
        \\ping_timeout = "45s"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(@as(i64, 15_000), loaded.config.registration_timeout_ms);
    try testing.expectEqual(@as(i64, 90_000), loaded.config.ping_interval_ms);
    try testing.expectEqual(@as(i64, 45_000), loaded.config.ping_timeout_ms);
}

test "limits overlay clone caps" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[limits]
        \\max_clones_per_ip = 4
        \\max_clones_per_net = 32
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(@as(u32, 4), loaded.config.max_clones_per_ip);
    try testing.expectEqual(@as(u32, 32), loaded.config.max_clones_per_net);
}

test "wasm plugin_dir maps into the live config" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[wasm]
        \\plugin_dir = "/var/lib/onyx/plugins"
        \\max_plugin_bytes = 4096
        \\max_memory_bytes = 131072
        \\default_fuel = 1234
        \\allowed_caps = ["reply", "log", "hooks", "net:outbound"]
        \\allowed_intents = ["message-content"]
        \\registry = [{ name = "guard", blake3 = "0000000000000000000000000000000000000000000000000000000000000000", tier = "verified", publisher = "1111111111111111111111111111111111111111111111111111111111111111", signature = "22222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222" }]
        \\revoked_blake3 = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
        \\disabled_plugins = ["bridge-discord", "bad.wasm"]
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqualStrings("/var/lib/onyx/plugins", loaded.config.wasm_plugin_dir);
    try testing.expectEqual(@as(usize, 4096), loaded.config.wasm_max_plugin_bytes);
    try testing.expectEqual(@as(usize, 131072), loaded.config.wasm_max_memory_bytes);
    try testing.expectEqual(@as(u64, 1234), loaded.config.wasm_default_fuel);
    try testing.expect(loaded.config.wasm_allowed_caps.has(.reply));
    try testing.expect(loaded.config.wasm_allowed_caps.has(.log));
    try testing.expect(loaded.config.wasm_allowed_caps.has(.hooks));
    try testing.expect(loaded.config.wasm_allowed_caps.has(.net_outbound));
    try testing.expect(!loaded.config.wasm_allowed_caps.has(.time));
    try testing.expect(loaded.config.wasm_allowed_intents.has(.message_content));
    try testing.expectEqual(@as(usize, 1), loaded.config.wasm_registry.len);
    try testing.expectEqualStrings("guard", loaded.config.wasm_registry[0].name);
    try testing.expectEqual(wasm_bridge.TrustTier.verified, loaded.config.wasm_registry[0].tier);
    try testing.expect(loaded.config.wasm_registry[0].publisher != null);
    try testing.expect(loaded.config.wasm_registry[0].signature != null);
    try testing.expectEqual(@as(usize, 1), loaded.config.wasm_revoked_hashes.len);
    try testing.expectEqual(@as(u8, 0xaa), loaded.config.wasm_revoked_hashes[0][0]);
    try testing.expectEqual(@as(usize, 2), loaded.config.wasm_disabled_plugins.len);
    try testing.expectEqualStrings("bridge-discord", loaded.config.wasm_disabled_plugins[0]);
    try testing.expectEqualStrings("bad.wasm", loaded.config.wasm_disabled_plugins[1]);
}

test "limits overlay reputation knobs" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[limits]
        \\reputation_refuse_threshold = 120
        \\reputation_half_life = "90s"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(@as(u32, 120), loaded.config.reputation_refuse_threshold);
    try testing.expectEqual(@as(i64, 90_000), loaded.config.reputation_half_life_ms);
}

test "resources: default config boots unchanged and exposes no estimate without a basis" {
    var loaded = try loadFromText(testing.allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{ .port = 6680 }, .{});
    defer loaded.deinit(testing.allocator);
    try testing.expect(resourceLimitsError(loaded.parsed) == null);
    try testing.expectEqual(resource_limits.Config{}, loaded.parsed.resources);
    try testing.expectError(error.MissingBenchmarkBasis, capacityEstimate(loaded.parsed, .{}));
}

test "resources: --check-config report states what an accepted [resources] table enforces" {
    const head = "[node]\nid=1\n[listen]\nirc=6680\n";
    var buf: [max_resources_report_bytes]u8 = undefined;
    var plain = try loadFromText(testing.allocator, head, .{ .port = 6680 }, .{});
    defer plain.deinit(testing.allocator);
    try testing.expectEqualStrings("", try resourcesCheckReport(plain.parsed, &buf));

    var full = try loadFromText(testing.allocator, head ++ "[limits]\nmax_clients=100\nnum_shards=2\n[resources]\nmemory_budget_bytes=4194304\nper_client_memory_bytes=32768\ncpu_max_shards=4\nnet_ingress_bytes_per_sec=1000\nnet_egress_bytes_per_sec=2000\n", .{ .port = 6680 }, .{});
    defer full.deinit(testing.allocator);
    const report = try resourcesCheckReport(full.parsed, &buf);
    try testing.expect(std.mem.indexOf(u8, report, "config resources: memory_budget_bytes=4194304 per_client_bytes=32768 admits_clients=128 max_clients=100;") != null);
    try testing.expect(std.mem.indexOf(u8, report, "cpu_max_shards=4 bounds [limits].num_shards only") != null);
    try testing.expect(std.mem.indexOf(u8, report, "config WARNING: resources.net_ingress_bytes_per_sec is accepted but not enforced") != null);
    try testing.expect(std.mem.indexOf(u8, report, "config WARNING: resources.net_egress_bytes_per_sec only bounds capacity estimates") != null);
    try testing.expectEqual(@as(usize, 4), std.mem.count(u8, report, "\n"));
    // Contradictions never reach the report: load refuses them first.
    try testing.expectError(error.ResourceLimitsInvalid, loadFromText(testing.allocator, head ++ "[limits]\nmax_clients=100\n[resources]\nmemory_budget_bytes=4194304\n", .{ .port = 6680 }, .{}));
}

test "resources: contradictory limits are refused at load and named by the shared predicate" {
    const head = "[node]\nid=1\n[listen]\nirc=6680\n";
    // 100 clients at 1 MiB sendq cannot fit a 4 MiB budget.
    try testing.expectError(error.ResourceLimitsInvalid, loadFromText(testing.allocator, head ++ "[limits]\nmax_clients=100\n[resources]\nmemory_budget_bytes=4194304\n", .{ .port = 6680 }, .{}));
    // Explicit smaller per-client commitment makes the same budget valid.
    var ok = try loadFromText(testing.allocator, head ++ "[limits]\nmax_clients=100\n[resources]\nmemory_budget_bytes=4194304\nper_client_memory_bytes=32768\n", .{ .port = 6680 }, .{});
    ok.deinit(testing.allocator);
    // cpu_max_shards below [limits].num_shards.
    try testing.expectError(error.ResourceLimitsInvalid, loadFromText(testing.allocator, head ++ "[limits]\nnum_shards=4\n[resources]\ncpu_max_shards=2\n", .{ .port = 6680 }, .{}));
    // mesh.connect longer than net_max_s2s_peers.
    const mesh = "[mesh]\nrequire_secured=true\nconnect=[\"10.0.0.1:6900\",\"10.0.0.2:6900\"]\n";
    try testing.expectError(error.ResourceLimitsInvalid, loadFromText(testing.allocator, head ++ mesh ++ "[resources]\nnet_max_s2s_peers=1\n", .{ .port = 6680 }, .{}));
    var peers = try loadFromText(testing.allocator, head ++ mesh ++ "[resources]\nnet_max_s2s_peers=2\n", .{ .port = 6680 }, .{});
    defer peers.deinit(testing.allocator);
    try testing.expect(resourceLimitsError(peers.parsed) == null);
    // The shared predicate reports the reason text for a hand-built contradiction.
    var bad = peers.parsed;
    bad.resources.net_max_s2s_peers = 1;
    try testing.expect(std.mem.indexOf(u8, resourceLimitsError(bad).?, "net_max_s2s_peers") != null);
}

test "resources: the user class and real ConnState size feed the per-client commitment" {
    const head = "[node]\nid=1\n[listen]\nirc=6680\n";
    var dflt = try loadFromText(testing.allocator, head, .{ .port = 6680 }, .{});
    defer dflt.deinit(testing.allocator);
    const base = resourceLimitsContext(dflt.parsed);
    try testing.expectEqual(@as(u64, @sizeOf(server.ConnState)), base.conn_fixed_bytes);
    try testing.expectEqual(@as(u64, (conn_class.Policy{}).sendq), base.sendq_cap_bytes);
    var classed = try loadFromText(testing.allocator, head ++ "[class.user]\nsendq=\"2M\"\nrecvq=\"16K\"\n", .{ .port = 6680 }, .{});
    defer classed.deinit(testing.allocator);
    const ctx = resourceLimitsContext(classed.parsed);
    try testing.expectEqual(@as(u64, 2 << 20), ctx.sendq_cap_bytes);
    try testing.expectEqual(@as(u64, 16 << 10), ctx.recvq_cap_bytes);
}

test "resources: per-client worst case spans every class a client can land in" {
    const head = "[node]\nid=1\n[listen]\nirc=6680\n";
    // A criteria-bearing custom class larger than `user` sizes the worst case, so
    // 1024 clients x 64 MiB cannot hide under a 2 GiB budget.
    const trusted = head ++ "[limits]\nmax_clients=1024\n[class.trusted]\nsendq=\"64M\"\nrecvq=\"1M\"\nmatch=[\"10.0.0.0/8\"]\n";
    try testing.expectError(error.ResourceLimitsInvalid, loadFromText(testing.allocator, trusted ++ "[resources]\nmemory_budget_bytes=2147483648\n", .{ .port = 6680 }, .{}));
    var big = try loadFromText(testing.allocator, trusted ++ "[resources]\nmemory_budget_bytes=137438953472\n", .{ .port = 6680 }, .{});
    defer big.deinit(testing.allocator);
    const ctx = resourceLimitsContext(big.parsed);
    try testing.expectEqual(@as(u64, 64 << 20), ctx.sendq_cap_bytes);
    try testing.expectEqual(@as(u64, 1 << 20), ctx.recvq_cap_bytes);

    // `user` is case-insensitive, exactly as Builder.ensureBuiltin matches it.
    var upper = try loadFromText(testing.allocator, head ++ "[class.USER]\nsendq=\"64M\"\n", .{ .port = 6680 }, .{});
    defer upper.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 64 << 20), resourceLimitsContext(upper.parsed).sendq_cap_bytes);

    // A criteria-less custom class never wins in classFor, so it adds nothing.
    var inert = try loadFromText(testing.allocator, head ++ "[class.inert]\nsendq=\"99M\"\n", .{ .port = 6680 }, .{});
    defer inert.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, (conn_class.Policy{}).sendq), resourceLimitsContext(inert.parsed).sendq_cap_bytes);

    // A shrunken `user` still yields to a larger matching class.
    var mixed = try loadFromText(testing.allocator, head ++ "[class.user]\nsendq=\"64K\"\n[class.tls]\nsendq=\"8M\"\nmatch_tls=true\n", .{ .port = 6680 }, .{});
    defer mixed.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 8 << 20), resourceLimitsContext(mixed.parsed).sendq_cap_bytes);

    // The server-link class sizes no client unless it declares match criteria.
    var srv = try loadFromText(testing.allocator, head ++ "[class.server]\nsendq=\"32M\"\n", .{ .port = 6680 }, .{});
    defer srv.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, (conn_class.Policy{}).sendq), resourceLimitsContext(srv.parsed).sendq_cap_bytes);
    var srv_match = try loadFromText(testing.allocator, head ++ "[class.server]\nsendq=\"32M\"\nmatch_oper=true\n", .{ .port = 6680 }, .{});
    defer srv_match.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 32 << 20), resourceLimitsContext(srv_match.parsed).sendq_cap_bytes);
}

test "resources: classes the Builder rejects do not size clients" {
    var base: config_format.Config = .{ .node = .{ .id = 1 }, .listen = .{ .irc = 6680 } };
    const huge: conn_class.Policy = .{ .sendq = 64 << 20 };
    const small: conn_class.Policy = .{ .sendq = 2 << 20 };
    const ten: []const []const u8 = &.{"10.0.0.0/8"};
    const bad_cidr: []const []const u8 = &.{"not-a-cidr"};
    const long_name: []const u8 = &@as([conn_class.max_name_len + 1]u8, @splat('x'));
    const long_glob: []const u8 = &@as([conn_class.max_glob_len + 1]u8, @splat('g'));
    var rejected = [_]config_format.Config.ClassDef{
        .{ .name = "badcidr", .policy = huge, .match_texts = bad_cidr },
        .{ .name = "", .policy = huge, .match_texts = ten },
        .{ .name = long_name, .policy = huge, .match_texts = ten },
        .{ .name = "longglob", .policy = huge, .ident_glob = long_glob },
        .{ .name = "hostglob", .policy = huge, .host_glob = long_glob },
        // First of a case-insensitive pair wins; the later duplicate is dropped.
        .{ .name = "Dup", .policy = small, .match_texts = ten },
        .{ .name = "dup", .policy = huge, .match_texts = ten },
    };
    base.classes = &rejected;
    try testing.expectEqual(@as(u64, 2 << 20), resourceLimitsContext(base).sendq_cap_bytes);

    // A user class dropped by the Builder leaves the builtin default in force.
    var user_bad = [_]config_format.Config.ClassDef{
        .{ .name = "user", .policy = huge, .match_texts = bad_cidr },
    };
    base.classes = &user_bad;
    try testing.expectEqual(@as(u64, (conn_class.Policy{}).sendq), resourceLimitsContext(base).sendq_cap_bytes);

    // Past `max_classes` accepted entries the Builder stops adding.
    var names: [conn_class.max_classes + 1][3]u8 = undefined;
    var defs: [conn_class.max_classes + 1]config_format.Config.ClassDef = undefined;
    for (&defs, &names, 0..) |*d, *nm, i| {
        nm.* = .{ 'c', 'a' + @as(u8, @intCast(i / 26)), 'a' + @as(u8, @intCast(i % 26)) };
        d.* = .{ .name = nm, .policy = if (i == conn_class.max_classes) huge else small, .match_texts = ten };
    }
    base.classes = &defs;
    try testing.expectEqual(@as(u64, 2 << 20), resourceLimitsContext(base).sendq_cap_bytes);
}

test "resources: capacity estimate from a parsed basis names the basis and binds on the config cap" {
    const text = "[node]\nid=1\n[listen]\nirc=6680\n[limits]\nmax_clients=500\n[resources.basis]\nname=\"pilot\"\nharness=\"tools/bench_live.py --quick\"\nrevision=\"abc123\"\nmeasured_clients=1000\nrss_per_client_bytes=65536\n";
    var loaded = try loadFromText(testing.allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(testing.allocator);
    const e = try capacityEstimate(loaded.parsed, .{ .memory_bytes = 1 << 40, .fd_limit = 1 << 20 });
    try testing.expectEqual(resource_limits.Constraint.config_max_clients, e.binding);
    try testing.expectEqual(@as(u64, 500), e.max_clients);
    var buf: [512]u8 = undefined;
    const line = try resource_limits.formatEstimate(&buf, e);
    try testing.expect(std.mem.indexOf(u8, line, "basis=pilot") != null);
    try testing.expect(std.mem.indexOf(u8, line, "revision=abc123") != null);
}

test "num_shards lifts onto the boot config and defaults to 1" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[limits]
        \\num_shards = 4
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(@as(u16, 4), loaded.num_shards);

    // Omitted -> single reactor.
    var dflt = try loadFromText(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{ .port = 6680 }, .{});
    defer dflt.deinit(allocator);
    try testing.expectEqual(@as(u16, 1), dflt.num_shards);
}

test "acme section lifts onto the boot config" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[acme]
        \\enabled = true
        \\renewal_info = true
        \\directory_url = "https://acme.example/directory"
        \\domain = "irc.example.test"
        \\contact = "mailto:admin@example.test"
        \\renew_before_days = 15
        \\check_interval = "2h"
        \\ca_bundle_path = "/etc/onyx/acme-ca.pem"
        \\ca_bundle_max_bytes = 1048576
        \\challenge_port = 14403
        \\max_steps = 96
        \\debug = true
        \\max_response_bytes = 131072
        \\error_body_preview_bytes = 256
        \\resolv_conf_max_bytes = 32768
        \\dns_port = 5353
        \\http01_listen_backlog = 32
        \\http01_accept_poll = "500ms"
        \\http01_conn_read_timeout = "10s"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);

    try testing.expect(loaded.acme.enabled);
    try testing.expect(loaded.acme.renewal_info);
    try testing.expectEqualStrings("https://acme.example/directory", loaded.acme.directory_url);
    try testing.expectEqualStrings("irc.example.test", loaded.acme.domain.?);
    try testing.expectEqualStrings("mailto:admin@example.test", loaded.acme.contact.?);
    try testing.expectEqual(@as(u16, 15), loaded.acme.renew_before_days);
    try testing.expectEqual(@as(u64, 2 * 60 * 60 * 1000), loaded.acme.check_interval_ms);
    try testing.expectEqualStrings("/etc/onyx/acme-ca.pem", loaded.acme.ca_bundle_path);
    try testing.expectEqual(@as(u64, 1048576), loaded.acme.ca_bundle_max_bytes);
    try testing.expectEqual(@as(u16, 14403), loaded.acme.challenge_port);
    try testing.expectEqual(@as(u32, 96), loaded.acme.max_steps);
    try testing.expect(loaded.acme.debug);
    try testing.expectEqual(@as(u64, 131072), loaded.acme.max_response_bytes);
    try testing.expectEqual(@as(u64, 256), loaded.acme.error_body_preview_bytes);
    try testing.expectEqual(@as(u64, 32768), loaded.acme.resolv_conf_max_bytes);
    try testing.expectEqual(@as(u16, 5353), loaded.acme.dns_port);
    try testing.expectEqual(@as(u32, 32), loaded.acme.http01_listen_backlog);
    try testing.expectEqual(@as(u32, 500), loaded.acme.http01_accept_poll_ms);
    try testing.expectEqual(@as(u32, 10), loaded.acme.http01_conn_read_timeout_sec);

    var defaults = try loadFromText(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{ .port = 6680 }, .{});
    defer defaults.deinit(allocator);
    try testing.expect(!defaults.acme.renewal_info);
}

test "oper groups project configured privileges and titles" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[[oper_groups]]
        \\name = "observer"
        \\privileges = ["audit_read"]
        \\[[oper_groups]]
        \\name = "admin"
        \\inherits = "observer"
        \\privileges = ["server_rehash"]
        \\[[opers]]
        \\account = "alice"
        \\class = "admin"
        \\title = "Network Guardian"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);

    const registry = loaded.config.oper_registry.?;
    const grant = try registry.elevateAuthenticated(.{ .name = "alice" });
    try testing.expect(grant.privileges.has(.server_rehash));
    try testing.expect(grant.privileges.has(.audit_read));
    try testing.expect(!grant.privileges.has(.server_admin));
    try testing.expectEqualStrings("Network Guardian", grant.title);
}

test "malformed TOML surfaces the specific parse variant, not an opaque ParseError" {
    const allocator = testing.allocator;
    // A duplicate key is a distinct, actionable toml.ParseError variant. The
    // loader must thread it through verbatim so --check-config and the REHASH
    // notice can name the reason (this used to collapse to error.ParseError).
    const text =
        \\[node]
        \\id = 1
        \\id = 2
        \\
    ;
    try testing.expectError(error.DuplicateKey, loadFromText(allocator, text, .{ .port = 6680 }, .{}));
}

test "duplicate [[oper_groups]] name keeps the first definition and still boots" {
    const allocator = testing.allocator;
    // Two blocks named "admin": the first (server_rehash) wins, the duplicate
    // (server_admin) is dropped with a logged reason. Behavior is unchanged —
    // the load must still succeed and resolve to the FIRST definition.
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[[oper_groups]]
        \\name = "admin"
        \\privileges = ["server_rehash"]
        \\[[oper_groups]]
        \\name = "admin"
        \\privileges = ["server_admin"]
        \\[[opers]]
        \\account = "alice"
        \\class = "admin"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);

    const registry = loaded.config.oper_registry.?;
    const grant = try registry.elevateAuthenticated(.{ .name = "alice" });
    // First definition wins: has server_rehash, NOT the duplicate's server_admin.
    try testing.expect(grant.privileges.has(.server_rehash));
    try testing.expect(!grant.privileges.has(.server_admin));
}

test "oper certfp seeds the bind store at boot (string + array, normalized, malformed skipped)" {
    const allocator = testing.allocator;
    // alice: a single lowercase fingerprint. bob: an array with one UPPERCASE
    // fingerprint (must normalize to lowercase) plus one malformed entry (skipped).
    const fp_alice = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const fp_bob_upper = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
    const fp_bob_lower = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[[oper_groups]]
        \\name = "admin"
        \\privileges = ["server_rehash"]
        \\[[opers]]
        \\account = "alice"
        \\class = "admin"
        \\certfp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        \\[[opers]]
        \\account = "bob"
        \\class = "admin"
        \\certfp = ["ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789", "not-a-valid-fingerprint"]
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);

    // The parser owns both certfp forms verbatim.
    try testing.expectEqual(@as(usize, 1), loaded.parsed.opers[0].certfp.len);
    try testing.expectEqualStrings(fp_alice, loaded.parsed.opers[0].certfp[0]);
    try testing.expectEqual(@as(usize, 2), loaded.parsed.opers[1].certfp.len);

    var binds = certfp_bind.CertfpBindStore.init(allocator);
    defer binds.deinit();
    // A pre-existing runtime CERTADD binding must survive the config seed.
    const fp_runtime = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    try binds.bind("carol", fp_runtime);

    const seeded = seedOperCertfpBinds(&binds, loaded.parsed.opers);
    try testing.expectEqual(@as(usize, 2), seeded); // alice's 1 + bob's 1 valid (malformed skipped)

    // A subsequent SASL EXTERNAL with either bound fingerprint resolves the account.
    try testing.expectEqualStrings("alice", binds.accountForFingerprint(fp_alice).?);
    try testing.expectEqualStrings("bob", binds.accountForFingerprint(fp_bob_lower).?); // uppercase normalized
    _ = fp_bob_upper;
    // The malformed entry never bound anything.
    try testing.expect(binds.accountForFingerprint("not-a-valid-fingerprint") == null);
    // Runtime binding untouched (config seed coexists, never wipes).
    try testing.expectEqualStrings("carol", binds.accountForFingerprint(fp_runtime).?);

    // Re-applying the same seed each boot is idempotent (no double count issue at
    // the store level: same account replaces the same key).
    const reseeded = seedOperCertfpBinds(&binds, loaded.parsed.opers);
    try testing.expectEqual(@as(usize, 2), reseeded);
    try testing.expectEqualStrings("alice", binds.accountForFingerprint(fp_alice).?);
    try testing.expectEqualStrings("carol", binds.accountForFingerprint(fp_runtime).?);
}

test "GAP-O3 trace file overlays the flight recorder path" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[trace]
        \\file = "/var/lib/onyx/flight.log"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqualStrings("/var/lib/onyx/flight.log", loaded.parsed.trace.file.?);
    try testing.expectEqualStrings("/var/lib/onyx/flight.log", loaded.config.flight_recorder_path);
}

test "minimal config: unspecified optional fields keep defaults" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 9
        \\[listen]
        \\irc = 6680
        \\
    ;
    const base = server.Config{ .port = 6680 };
    var loaded = try loadFromText(allocator, text, base, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(@as(u16, 6680), loaded.config.port);
    try testing.expectEqual(@as(u64, 9), loaded.config.node_id);
    try testing.expectEqual(@as(u16, 0), loaded.config.s2s_port); // unspecified -> default
}

test "[sessions] registry and composite issuance project onto boot config" {
    const allocator = testing.allocator;
    const base = server.Config{ .port = 6680 };

    // Omitted section: the built-in defaults reach the server config the
    // SessionStore is constructed from (server.zig initWithConfig).
    var defaults = try loadFromText(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", base, .{});
    defer defaults.deinit(allocator);
    try testing.expectEqual(@as(u64, 65536), defaults.config.session_max_accounts);
    try testing.expectEqual(@as(u32, 64), defaults.config.session_max_per_account);
    try testing.expect(!defaults.config.session_resume_composite_issuance);
    try testing.expect(defaults.config.session_migrate_on_detach);
    try testing.expectEqual(@as(u32, 4096), defaults.config.session_max_pending_migrations);
    try testing.expectEqual(@as(u64, 7 * 24 * 3600), defaults.config.session_local_token_ttl_seconds);

    // Explicit override projects through loadFromText -> mapToServerConfig.
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sessions]
        \\max_accounts = 2048
        \\max_per_account = 9
        \\resume_composite_issuance = true
        \\migrate_on_detach = false
        \\max_pending_migrations = 128
        \\local_token_ttl_seconds = 1800
        \\
    ;
    var loaded = try loadFromText(allocator, text, base, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(@as(u64, 2048), loaded.config.session_max_accounts);
    try testing.expectEqual(@as(u32, 9), loaded.config.session_max_per_account);
    try testing.expect(loaded.config.session_resume_composite_issuance);
    try testing.expect(!loaded.config.session_migrate_on_detach);
    try testing.expectEqual(@as(u32, 128), loaded.config.session_max_pending_migrations);
    try testing.expectEqual(@as(u64, 1800), loaded.config.session_local_token_ttl_seconds);

    var explicitly_off = try loadFromText(
        allocator,
        "[node]\nid = 1\n[listen]\nirc = 6680\n[sessions]\nresume_composite_issuance = false\nlocal_token_ttl_seconds = 0\n",
        base,
        .{},
    );
    defer explicitly_off.deinit(allocator);
    try testing.expect(!explicitly_off.config.session_resume_composite_issuance);
    try testing.expectEqual(@as(u64, 0), explicitly_off.config.session_local_token_ttl_seconds);
}

test "tls section projects onto the boot tls config" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[tls]
        \\enabled = true
        \\port = 7001
        \\cert_path = "leaf.pem"
        \\key_path = "leaf.key"
        \\dns_name = "irc.example.test"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expect(loaded.tls.enabled);
    try testing.expectEqual(@as(u16, 7001), loaded.tls.port);
    try testing.expectEqualStrings("leaf.pem", loaded.tls.cert_path.?);
    try testing.expectEqualStrings("leaf.key", loaded.tls.key_path.?);
    try testing.expectEqualStrings("irc.example.test", loaded.tls.dns_name);
}

test "tls policy keys surface on the boot tls projection with safe defaults" {
    const allocator = testing.allocator;
    var plain = try loadFromText(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[tls]\nenabled = true\n", .{ .port = 6680 }, .{});
    defer plain.deinit(allocator);
    try testing.expectEqual(@as(usize, 1), plain.tls.alpn.len);
    try testing.expectEqualStrings("irc", plain.tls.alpn[0]);
    try testing.expect(!plain.tls.cert_compression and !plain.tls.enforce_cert_signature_algorithms and !plain.tls.debug_log);
    try testing.expect(plain.tls.ticket_lifetime_seconds == null and plain.tls.mooring_max_meshpass_len == null);

    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[tls]
        \\enabled = true
        \\alpn = []
        \\cert_compression = true
        \\enforce_cert_signature_algorithms = true
        \\ticket_lifetime = 3600
        \\mooring_max_meshpass_len = 128
        \\debug_log = true
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(@as(usize, 0), loaded.tls.alpn.len);
    try testing.expect(loaded.tls.cert_compression and loaded.tls.enforce_cert_signature_algorithms and loaded.tls.debug_log);
    try testing.expectEqual(@as(?u32, 3600), loaded.tls.ticket_lifetime_seconds);
    try testing.expectEqual(@as(?u16, 128), loaded.tls.mooring_max_meshpass_len);
}

test "applyTlsProcessKnobs sets and restores the Mooring cap and TLS client tracing" {
    const saved_cap = mooring_handshake.max_meshpass_len;
    const saved_debug = tls_client.debug_log;
    defer {
        mooring_handshake.max_meshpass_len = saved_cap;
        tls_client.debug_log = saved_debug;
    }
    applyTlsProcessKnobs(.{ .mooring_max_meshpass_len = 77, .debug_log = true });
    try testing.expectEqual(@as(usize, 77), mooring_handshake.max_meshpass_len);
    try testing.expect(tls_client.debug_log);
    // Absent keys put the module defaults back rather than keeping a stale value.
    applyTlsProcessKnobs(.{});
    try testing.expectEqual(mooring_handshake.default_max_meshpass_len, mooring_handshake.max_meshpass_len);
    try testing.expect(!tls_client.debug_log);
}

test "tls sni entries surface on the boot tls projection" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[tls]
        \\enabled = true
        \\cert_path = "default.pem"
        \\key_path = "default.key"
        \\[[tls.sni]]
        \\server_names = ["irc.example.test"]
        \\cert_path = "example.pem"
        \\key_path = "example.key"
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expect(loaded.tls.enabled);
    try testing.expectEqual(@as(usize, 1), loaded.tls.sni.len);
    try testing.expectEqualStrings("irc.example.test", loaded.tls.sni[0].server_names[0]);
    try testing.expectEqualStrings("example.pem", loaded.tls.sni[0].cert_path);
    try testing.expectEqualStrings("example.key", loaded.tls.sni[0].key_path);
}

test "guest presence issuer path requires explicit nonempty configuration" {
    const allocator = testing.allocator;
    var disabled = try loadFromText(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{ .port = 6680 }, .{});
    defer disabled.deinit(allocator);
    try testing.expectEqualStrings("", disabled.config.guest_issuer_path);
    var enabled = try loadFromText(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[guest_presence]\nissuer_path = '/private/guest.wal'\n", .{ .port = 6680 }, .{});
    defer enabled.deinit(allocator);
    try testing.expectEqualStrings("/private/guest.wal", enabled.config.guest_issuer_path);
    try testing.expectError(error.ParseError, loadFromText(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[guest_presence]\nissuer_path = ''\n", .{ .port = 6680 }, .{}));
    try testing.expectError(error.ParseError, loadFromText(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[guest_presence]\nissuer_path = 42\n", .{ .port = 6680 }, .{}));
    try testing.expectError(error.ParseError, loadFromText(allocator, "guest_presence = false\n[node]\nid = 1\n[listen]\nirc = 6680\n", .{ .port = 6680 }, .{}));
}

test "tls omitted keeps sni empty on the boot projection" {
    const allocator = testing.allocator;
    var loaded = try loadFromText(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expectEqual(@as(usize, 0), loaded.tls.sni.len);
}

test "tls omitted keeps boot defaults" {
    const allocator = testing.allocator;
    const text = "[node]\nid = 1\n[listen]\nirc = 6680\n";
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expect(!loaded.tls.enabled);
    try testing.expectEqual(@as(u16, 6697), loaded.tls.port);
    try testing.expectEqual(@as(?[]const u8, null), loaded.tls.cert_path);
    try testing.expectEqualStrings("localhost", loaded.tls.dns_name);
}

test "sts boot projection maps the parsed [sts] section" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sts]
        \\enabled = true
        \\duration = 604800
        \\port = 7000
        \\preload = true
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    try testing.expect(loaded.sts.enabled);
    try testing.expectEqual(@as(u32, 604800), loaded.sts.duration);
    try testing.expectEqual(@as(u16, 7000), loaded.sts.port);
    try testing.expect(loaded.sts.preload);
}

test "sts boot projection defaults when [sts] omitted" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 9
        \\[listen]
        \\irc = 6680
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    // STS disabled by default; secure defaults still surface to main.zig.
    try testing.expect(!loaded.sts.enabled);
    try testing.expectEqual(@as(u32, 2_592_000), loaded.sts.duration);
    try testing.expectEqual(@as(u16, 6697), loaded.sts.port);
    try testing.expect(!loaded.sts.preload);
}

test "missing required [node].id is rejected" {
    const allocator = testing.allocator;
    const text = "[listen]\nirc = 6680\n";
    try testing.expectError(error.ParseError, loadFromText(allocator, text, .{ .port = 6680 }, .{}));
}

fn testOcg2BootConfig(seed: u8, mode: Ocg2RuntimeMode) !Ocg2BootConfig {
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(seed)), "ocg2-test");
    defer identity.deinit();
    return .{ .enabled = true, .mode = mode, .authority = .{
        .authority_node_id = identity.shortId(),
        .authority_pubkey = identity.sign_kp.public_key,
    } };
}

test "OCG2 config boot mapping exposes disabled observe project and mint modes" {
    const disabled = mapOcg2BootConfig(.{});
    try testing.expect(!disabled.enabled);
    try testing.expectEqual(Ocg2RuntimeMode.disabled, disabled.mode);
    try testing.expect(disabled.authority == null);

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC0)), "ocg2-test");
    defer identity.deinit();
    const root = config_format.Config.OperOcg2{
        .enabled = true,
        .authority_node_id = identity.shortId(),
        .authority_public_key = identity.sign_kp.public_key,
    };

    var cfg = config_format.Config{ .oper_ocg2 = root };
    const observe = mapOcg2BootConfig(cfg);
    try testing.expect(observe.enabled);
    try testing.expectEqual(Ocg2RuntimeMode.observe, observe.mode);
    try testing.expectEqual(identity.shortId(), observe.authority.?.authority_node_id);
    try testing.expectEqualSlices(u8, &identity.sign_kp.public_key, &observe.authority.?.authority_pubkey);

    cfg.oper_ocg2.projection_enabled = true;
    const project = mapOcg2BootConfig(cfg);
    try testing.expect(project.enabled);
    try testing.expectEqual(Ocg2RuntimeMode.project, project.mode);

    cfg.oper_ocg2.minting_enabled = true;
    const mint = mapOcg2BootConfig(cfg);
    try testing.expect(mint.enabled);
    try testing.expectEqual(Ocg2RuntimeMode.mint, mint.mode);
}

test "OCG2 runtime support predicate admits disabled observe project and mint" {
    try testing.expect(ocg2RuntimeModeSupported(.disabled));
    try testing.expect(ocg2RuntimeModeSupported(.observe));
    try testing.expect(ocg2RuntimeModeSupported(.project));
    try testing.expect(ocg2RuntimeModeSupported(.mint));
}

test "DST GAP-A1 mint stays on the authority node and a private key in TOML is refused" {
    const allocator = testing.allocator;
    const mint = try testOcg2BootConfig(0xC5, .mint);
    var authority_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC5)), "ocg2-test");
    defer authority_identity.deinit();
    var receiver_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC6)), "ocg2-test");
    defer receiver_identity.deinit();
    try testing.expectEqual(Ocg2LocalRole.authority, try validateOcg2LocalIdentity(mint, &authority_identity));
    try testing.expectError(error.Ocg2MintingRequiresAuthority, validateOcg2LocalIdentity(mint, &receiver_identity));

    const public_hex = std.fmt.bytesToHex(authority_identity.sign_kp.public_key, .lower);
    const text = try std.fmt.allocPrint(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\account_db = "accounts.oro"
        \\[oper.ocg2]
        \\enabled = true
        \\projection_enabled = true
        \\minting_enabled = true
        \\authority_node_id = "{x:0>16}"
        \\authority_public_key = "{s}"
        \\private_key = "must-never-be-accepted"
        \\
    , .{ authority_identity.shortId(), &public_hex });
    defer allocator.free(text);
    try testing.expectError(error.UnknownOcg2Field, config_format.parseToml(allocator, text, .{}));
    std.debug.print("GAP-A1 branch=mint authority only and toml private key refused\n", .{});
}

test "OCG2 boot identity classification keeps receivers public-only and exact authority full-key bound" {
    const config = try testOcg2BootConfig(0xC1, .observe);
    var authority_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC1)), "ocg2-test");
    defer authority_identity.deinit();
    try testing.expectEqual(Ocg2LocalRole.authority, try validateOcg2LocalIdentity(config, &authority_identity));

    var receiver_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC2)), "ocg2-test");
    defer receiver_identity.deinit();
    try testing.expectEqual(Ocg2LocalRole.receiver, try validateOcg2LocalIdentity(config, &receiver_identity));
    try testing.expectError(error.MissingNodeIdentity, validateOcg2LocalIdentity(config, null));

    authority_identity.sign_kp.public_key[0] ^= 1;
    try testing.expectError(
        error.Ocg2AuthorityPublicKeyMismatch,
        validateOcg2LocalIdentity(config, &authority_identity),
    );
}

test "OCG2 config boot permits projection on both roles and restricts minting to authority" {
    const project = try testOcg2BootConfig(0xC5, .project);
    const mint = try testOcg2BootConfig(0xC5, .mint);
    var authority_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC5)), "ocg2-test");
    defer authority_identity.deinit();
    var receiver_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC6)), "ocg2-test");
    defer receiver_identity.deinit();

    try testing.expectEqual(Ocg2LocalRole.authority, try validateOcg2LocalIdentity(project, &authority_identity));
    try testing.expectEqual(Ocg2LocalRole.receiver, try validateOcg2LocalIdentity(project, &receiver_identity));
    try testing.expectEqual(Ocg2LocalRole.authority, try validateOcg2LocalIdentity(mint, &authority_identity));
    try testing.expectError(
        error.Ocg2MintingRequiresAuthority,
        validateOcg2LocalIdentity(mint, &receiver_identity),
    );
}

test "OCG2 store activation cold restores and rejects key change and partial state" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const config = try testOcg2BootConfig(0xC3, .observe);
    const wrong = try testOcg2BootConfig(0xC4, .observe);
    var store = try store_mod.OroStore.openWithConfig(
        testing.allocator,
        testing.io,
        tmp.dir,
        "config-boot-ocg2.wal",
        .{},
    );
    defer store.deinit();
    var cold = try activateOcg2Store(testing.allocator, &store, config);
    defer cold.state.deinit();
    try testing.expectEqual(Ocg2ActivationSource.initialized, cold.source);
    try testing.expect(store.get(.props, durable_oper_authority.marker_key) != null);
    try testing.expect(store.get(.props, durable_oper_authority.snapshot_key) != null);

    var restored = try activateOcg2Store(testing.allocator, &store, config);
    defer restored.state.deinit();
    try testing.expectEqual(Ocg2ActivationSource.restored, restored.source);
    try testing.expectError(error.InvalidAuthority, activateOcg2Store(testing.allocator, &store, wrong));

    try store.delete(.props, durable_oper_authority.snapshot_key);
    try testing.expectError(error.PartialInitialization, activateOcg2Store(testing.allocator, &store, config));
}

test "[class.*] parses into the connection-class registry with v4/v6 + TLS match" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[class.user]
        \\sendq = "2M"
        \\max_per_ip = 4
        \\[class.server]
        \\sendq = "16M"
        \\[class.trusted]
        \\sendq = "8M"
        \\flood_exempt = true
        \\match = ["10.0.0.0/8", "::1"]
        \\match_tls = true
        \\
    ;
    var loaded = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(allocator);
    const reg = &loaded.config.class_registry.?;
    // Built-in overrides honored; custom class present.
    try testing.expectEqual(@as(u64, 2 << 20), reg.byName("user").?.policy.sendq);
    try testing.expectEqual(@as(u32, 4), reg.byName("user").?.policy.max_per_ip);
    try testing.expectEqual(@as(u64, 16 << 20), reg.byName("server").?.policy.sendq);
    try testing.expect(reg.byName("trusted").?.policy.flood_exempt);
    // Matching: 10.x over TLS -> trusted; without TLS -> user; v6 ::1 TLS -> trusted.
    try testing.expectEqualStrings("trusted", reg.classFor(.{ .ip_text = "10.1.2.3", .is_tls = true }).name);
    try testing.expectEqualStrings("user", reg.classFor(.{ .ip_text = "10.1.2.3", .is_tls = false }).name);
    try testing.expectEqualStrings("trusted", reg.classFor(.{ .ip_text = "::1", .is_tls = true }).name);
    try testing.expectEqualStrings("server", reg.classFor(.{ .is_server_link = true }).name);
}

test "setup quiet loader preserves typed boot projection and rejected input" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 42
        \\[listen]
        \\irc = 6700
        \\[network]
        \\name = "Setup preview"
        \\[[opers]]
        \\account = "ignored-private-account"
        \\class = "missing"
    ;
    var normal = try loadFromText(allocator, text, .{ .port = 6680 }, .{});
    defer normal.deinit(allocator);
    var quiet = try loadFromTextQuiet(allocator, text, .{ .port = 6680 }, .{});
    defer quiet.deinit(allocator);
    try testing.expectEqual(normal.config.port, quiet.config.port);
    try testing.expectEqual(normal.parsed.node.id, quiet.parsed.node.id);
    try testing.expectEqualStrings(normal.parsed.network.name, quiet.parsed.network.name);
    try testing.expectEqual(normal.oper_bindings.len, quiet.oper_bindings.len);
    try testing.expectEqual(@as(usize, 0), quiet.oper_bindings.len);
    try testing.expectError(error.InvalidSyntax, loadFromTextQuiet(allocator, "[listen\n", .{ .port = 6680 }, .{}));
}

test "M12 quota: default config derives the governor and loads unchanged" {
    var loaded = try loadFromText(testing.allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{ .port = 6680 }, .{});
    defer loaded.deinit(testing.allocator);
    try testing.expectEqual(workload_quota.Overrides{}, loaded.parsed.quota);
    try testing.expectEqual(workload_quota.Overrides{}, loaded.config.workload_quota);
    try testing.expect(workloadQuotaError(loaded.parsed) == null);
    try testing.expect(workloadQuotaDisabledReason(loaded.parsed) == null);
}

test "M12 quota: explicit values project into the boot config and take effect" {
    const text = "[node]\nid=1\n[listen]\nirc=6680\n[limits]\nmax_clients=256\n[quota]\nrecovery_reserve_slots=20\nmesh_reserve_slots=8\nadmission_burst=64\nsession_recovery_peer_rate_per_sec=100\n";
    var loaded = try loadFromText(testing.allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(testing.allocator);
    try testing.expectEqual(@as(?u32, 20), loaded.config.workload_quota.recovery_reserve_slots);
    const resolved = (try workload_quota.resolve(loaded.config.max_clients, loaded.config.workload_quota)).enabled;
    try testing.expectEqual(@as(u32, 20), resolved.recovery_reserve_slots);
    try testing.expectEqual(@as(u32, 8), resolved.mesh_reserve_slots);
    try testing.expectEqual(@as(u64, 64), resolved.admission_burst);
    try testing.expectEqual(@as(u64, 100), resolved.session_recovery_peer_rate_per_sec);
}

test "M12 quota: invalid settings are refused at load, never a silently disabled governor" {
    const head = "[node]\nid=1\n[listen]\nirc=6680\n";
    const refused = [_][]const u8{
        // Cross-field rules (workloadQuotaError).
        "[quota]\nrecovery_reserve_slots=1\n",
        "[quota]\nmesh_reserve_slots=32\n",
        "[quota]\nadmission_floor_slots=1000\n",
        "[quota]\nadmission_burst=8\n",
        "[quota]\nsession_recovery_peer_rate_per_sec=128\n",
        "[quota]\nmesh_recovery_burst=100\n",
        "[quota]\nenabled=false\nadmission_burst=64\n",
        "[limits]\nmax_clients=4\n[quota]\nrecovery_reserve_slots=4\n",
        "[limits]\nmax_clients=100\n[quota]\nrecovery_reserve_slots=100\n",
    };
    for (refused) |body| {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const text = try std.mem.concat(arena.allocator(), u8, &.{ head, body });
        var parsed = try config_format.parseToml(testing.allocator, text, .{});
        defer parsed.deinit(testing.allocator);
        try testing.expect(workloadQuotaError(parsed) != null);
        try testing.expect(workloadQuotaErrorReason(workloadQuotaError(parsed).?).len != 0);
        try testing.expectError(error.WorkloadQuotaInvalid, loadFromText(testing.allocator, text, .{ .port = 6680 }, .{}));
    }
    // Shape errors fail the parse itself.
    const malformed = [_][]const u8{
        "[quota]\nrecovery_reserve_slot=8\n", // typo
        "[quota]\nrecovery_reserve_slots=0\n",
        "[quota]\nrecovery_reserve_slots=-3\n",
        "[quota]\nrecovery_reserve_slots=\"8\"\n",
        "[quota]\nrecovery_reserve_slots=4096\n",
        "[quota]\nadmission_rate_per_sec=99999999999\n",
        "[quota]\nenabled=1\n",
    };
    for (malformed) |body| {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const text = try std.mem.concat(arena.allocator(), u8, &.{ head, body });
        try testing.expectError(error.quota, loadFromText(testing.allocator, text, .{ .port = 6680 }, .{}));
    }
    // A top-level scalar named quota is not a table.
    try testing.expectError(error.quota, loadFromText(testing.allocator, "quota=3\n" ++ head, .{ .port = 6680 }, .{}));
}

test "M12 quota: an off governor is reported with its reason" {
    var small = try loadFromText(testing.allocator, "[node]\nid=1\n[listen]\nirc=6680\n[limits]\nmax_clients=4\n", .{ .port = 6680 }, .{});
    defer small.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, workloadQuotaDisabledReason(small.parsed).?, "max_clients is 4 or less") != null);
    var off = try loadFromText(testing.allocator, "[node]\nid=1\n[listen]\nirc=6680\n[quota]\nenabled=false\n", .{ .port = 6680 }, .{});
    defer off.deinit(testing.allocator);
    try testing.expect(std.mem.indexOf(u8, workloadQuotaDisabledReason(off.parsed).?, "enabled = false") != null);
    // Explicit values govern a small table instead of leaving it off.
    var governed = try loadFromText(testing.allocator, "[node]\nid=1\n[listen]\nirc=6680\n[limits]\nmax_clients=4\n[quota]\nrecovery_reserve_slots=2\nmesh_reserve_slots=1\n", .{ .port = 6680 }, .{});
    defer governed.deinit(testing.allocator);
    try testing.expect(workloadQuotaDisabledReason(governed.parsed) == null);
}

test "M05 output caps: default classes warn about nothing" {
    var loaded = try loadFromText(testing.allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{ .port = 6680 }, .{});
    defer loaded.deinit(testing.allocator);
    var buf: [max_output_class_cap_warnings]OutputClassCapWarning = undefined;
    try testing.expectEqual(@as(usize, 0), outputClassCapWarnings(loaded.parsed, &buf).len);
    var media = loaded.parsed;
    media.media.enabled = true;
    try testing.expectEqual(@as(usize, 0), outputClassCapWarnings(media, &buf).len);
}

test "M05 output caps: small SendQ classes still load and are named per output class" {
    const text = "[node]\nid=1\n[listen]\nirc=6680\n[class.user]\nsendq=\"4K\"\n[class.tiny]\nsendq=\"12K\"\nmatch_tls=true\n[class.big]\nsendq=\"8M\"\nmatch_account=true\n[class.inert]\nsendq=\"1K\"\n";
    var loaded = try loadFromText(testing.allocator, text, .{ .port = 6680 }, .{});
    defer loaded.deinit(testing.allocator);
    var buf: [max_output_class_cap_warnings]OutputClassCapWarning = undefined;
    const warnings = outputClassCapWarnings(loaded.parsed, &buf);
    var user_chat = false;
    var user_replay = false;
    var tiny_replay = false;
    for (warnings) |w| {
        // Criteria-less non-user classes never size a client; big fits.
        try testing.expect(!std.mem.eql(u8, w.name, "inert") and !std.mem.eql(u8, w.name, "big"));
        try testing.expect(w.ceiling < w.needed);
        try testing.expect(w.class != .media); // media is off
        if (std.mem.eql(u8, w.name, "user") and w.class == .chat) user_chat = true;
        if (std.mem.eql(u8, w.name, "user") and w.class == .replay) user_replay = true;
        if (std.mem.eql(u8, w.name, "tiny") and w.class == .replay) tiny_replay = true;
        try testing.expect(w.effect().len != 0);
    }
    try testing.expect(user_chat and user_replay and tiny_replay);

    // With media on, a class whose media ceiling cannot carry one
    // max_frame_bytes frame is named too.
    var media = loaded.parsed;
    media.media.enabled = true;
    media.media.max_frame_bytes = 64 * 1024;
    var media_warned = false;
    for (outputClassCapWarnings(media, &buf)) |w| {
        if (w.class == .media and std.mem.eql(u8, w.name, "tiny")) media_warned = true;
    }
    try testing.expect(media_warned);
}

test "community reporting requires complete startup-only configuration" {
    const allocator = testing.allocator;
    const base: server.Config = .{ .port = 6680 };
    const node = "[node]\nid = 1\n[listen]\nirc = 6680\n";
    var off = try loadFromTextQuiet(allocator, node, base, .{});
    defer off.deinit(allocator);
    try testing.expect(!off.config.community_reporting.enabled());
    try testing.expectError(error.ParseError, loadFromTextQuiet(allocator, node ++ "[community_reporting]\nrecipient = \"Care team\"\n", base, .{}));
    try testing.expectError(error.ParseError, loadFromTextQuiet(allocator, node ++ "[community_reporting]\ndirectory = 9\n", base, .{}));
    if (@import("builtin").os.tag != .linux) return;
    var loaded = try loadFromTextQuiet(allocator, node ++
        \\[community_reporting]
        \\directory = "/var/lib/onyx/community-reports"
        \\recipient = "Care team"
        \\reviewer_account = "reviewer"
    , base, .{});
    defer loaded.deinit(allocator);
    try testing.expect(loaded.config.community_reporting.enabled());
    try testing.expectEqualStrings("Care team", loaded.config.community_reporting.recipient.?);
    try testing.expect(loaded.config.community_reporting.canReview("Reviewer"));
}

test "mesh pq_trust_roots maps to server.Config and fails closed when required without pins" {
    const allocator = testing.allocator;
    const base: server.Config = .{ .port = 6680 };
    const classical_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    const pq_hex = "2222222222222222222222222222222222222222222222222222222222222222";
    const good_toml =
        "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\nrequire_pq_auth = true\n" ++
        "trust_roots = [\"" ++ classical_hex ++ "\"]\n" ++
        "pq_trust_roots = [\"hybrid:" ++ pq_hex ++ "\"]\n";
    var loaded = try loadFromTextQuiet(allocator, good_toml, base, .{});
    defer loaded.deinit(allocator);
    try testing.expect(loaded.config.require_pq_auth);
    try testing.expectEqual(@as(usize, 1), loaded.config.mesh_trust_roots.len);
    try testing.expectEqual(@as(usize, 1), loaded.config.mesh_pq_trust_roots.len);
    try testing.expectEqualStrings("hybrid:" ++ pq_hex, loaded.config.mesh_pq_trust_roots[0]);

    const missing_pq_toml =
        "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\nrequire_pq_auth = true\n" ++
        "trust_roots = [\"" ++ classical_hex ++ "\"]\n";
    try testing.expectError(error.ParseError, loadFromTextQuiet(allocator, missing_pq_toml, base, .{}));
}
