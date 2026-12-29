// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Onyx Server daemon configuration: a typed `Config` projected from standard TOML.
//!
//! The canonical config format is **TOML v1.0** (parsed by `proto/toml.zig`).
//! `parseToml` reads a TOML document and overlays it onto a defaulted `Config`,
//! preserving the daemon's value conventions:
//!   * `env:NAME` / `@file:path` string indirection, resolved via `Resolver`.
//!   * durations as quoted strings: `"500ms"`, `"30s"`, `"5m"`, `"2h"`.
//!   * operators as a TOML array-of-tables: `[[opers]]` with `account`/`class`.
//! A field is overridden only when the document supplies it; otherwise the
//! defaults stand. Required: `[node].id` and `[listen].irc`.
const std = @import("std");
const builtin = @import("builtin");
const toml = @import("../proto/toml.zig");
const supported_groups = @import("../proto/supported_groups.zig");
const tls_policy = @import("../crypto/tls.zig");
const tls_server = @import("../crypto/tls_server.zig");
const acme_cli = @import("acme_cli.zig");
const acme_http01_listener = @import("acme_http01_listener.zig");
const acme_runner = @import("acme_runner.zig");
const conn_class = @import("conn_class.zig");
const content_filter_mod = @import("content_filter.zig");
const services_mod = @import("services.zig");
const durable_oper_authority = @import("durable_oper_authority.zig");
const shard = @import("shard.zig");
const store_mod = @import("store.zig");
const memo_mod = @import("memo.zig");
const transcript_mod = @import("transcript.zig");
const sasl_mechrouter = @import("../proto/sasl_mechrouter.zig");
const crypto_sign = @import("../crypto/sign.zig");
const cadence_frame = @import("../substrate/cadence_frame.zig");
const media_room = @import("media_room.zig");
const multiline_mod = @import("../proto/multiline.zig");
const s2s_peer_mod = @import("../substrate/undertow/s2s_peer.zig");
const search_index_mod = @import("search_index.zig");
const relay_v2_activation = @import("relay_v2_activation.zig");
const relay_v2_event_log = @import("relay_v2_event_log.zig");
const retired_fences = @import("session_group_retired_policy.zig");
const resource_limits = @import("resource_limits.zig");
const workload_quota = @import("workload_quota.zig");
pub const max_config_bytes = @import("config_limits.zig").max_source_bytes;
pub const default_sqpoll_idle_ms = @import("ringlane.zig").default_sqpoll_idle_ms;
const node_identity = @import("node_identity.zig");
const node_short_id = @import("../crypto/node_short_id.zig");
const wasm_abi = @import("../wasm/host/abi.zig");
const wasm_bridge = @import("../wasm/host/bridge.zig");

const default_search_index_config = search_index_mod.SearchIndex.Config{};

comptime {
    if (resource_limits.max_cpu_shards != shard.max_shards) @compileError("resource_limits shard ceiling drifted from shard.max_shards");
    if (@bitSizeOf(usize) != 64) @compileError("config_format requires a 64-bit target");
}

/// Indirection callback: given a name (env var) or path (file), return an owned
/// value. Used to resolve `env:NAME` and `@file:path` string values.
pub const LookupFn = *const fn (?*anyopaque, std.mem.Allocator, []const u8) anyerror![]const u8;

pub const Resolver = struct {
    ctx: ?*anyopaque = null,
    env: ?LookupFn = null,
    file: ?LookupFn = null,
};

pub const acme_default_directory_url = "https://acme-v02.api.letsencrypt.org/directory";

pub const Config = struct {
    node: Node = .{},
    network: Network = .{},
    motd: Motd = .{},
    admin: Admin = .{},
    weather: Weather = .{},
    news: News = .{},
    geo: Geo = .{},
    oper: OperSection = .{},
    /// `[trace] file` — operator-named flight-recorder dump. Unset keeps the
    /// ring in memory for oper DEBUG.
    trace: Trace = .{},
    /// Optional process stderr sink, opened again by each Helix successor.
    logging: Logging = .{},
    oper_ocg2: OperOcg2 = .{},
    wasm: Wasm = .{},
    listen: Listen = .{},
    opers: []Oper = &.{},
    oper_groups: []OperGroup = &.{},
    /// `[class.*]` connection classes (owned). Built into a `conn_class.Registry`
    /// by `config_boot`; assignment/enforcement live in the daemon.
    classes: []ClassDef = &.{},
    mesh: Mesh = .{},
    limits: Limits = .{},
    /// `[resources]`: explicit memory/CPU/network limits and the named benchmark
    /// basis of capacity estimates. Defaults are unset and change no behaviour.
    resources: resource_limits.Config = .{},
    /// `[quota]` (M12): explicit per-shard workload governor values. Unset
    /// fields derive from `limits.max_clients`; `config_boot` refuses any set
    /// that does not validate, so a bad value can never switch the governor off.
    quota: workload_quota.Overrides = .{},
    io: Io = .{},
    reputation: Reputation = .{},
    sessions: Sessions = .{},
    ircv3: Ircv3 = .{},
    history: History = .{},
    media: Media = .{},
    stats: Stats = .{},
    backup: Backup = .{},
    metrics: Metrics = .{},
    e2ee: E2ee = .{},
    accounts: Accounts = .{},
    bouncer: Bouncer = .{},
    filter: Filter = .{},
    storage: store_mod.Config = .{},
    webhook: Webhook = .{},
    filehost: Filehost = .{},
    geoip: Geoip = .{},
    sasl: Sasl = .{},
    cloak: Cloak = .{},
    guest_presence: GuestPresence = .{},
    tls: Tls = .{},
    webtransport: WebTransport = .{},
    acme: Acme = .{},
    ocsp: Ocsp = .{},
    webpush: Webpush = .{},
    sts: Sts = .{},
    dnsbl: Dnsbl = .{},
    mail: Mail = .{},
    webauthn: Webauthn = .{},
    community_reporting: @import("community_reporting.zig").Config = .{},

    /// Durable local guest identity issuance. Provision explicitly before use;
    /// an absent path leaves this pipeline disabled.
    pub const GuestPresence = struct {
        issuer_path: ?[]const u8 = null,
    };

    /// `[dnsbl]` connect-time DNS blocklist. When enabled with one or more zones,
    /// each non-loopback client IP is checked against the zones off the hot path;
    /// a listed IP is refused (or network-banned) at registration.
    pub const Dnsbl = struct {
        enabled: bool = false,
        /// Blocklist zones, e.g. ["zen.spamhaus.org", "dnsbl.dronebl.org"].
        zones: []const []const u8 = &.{},
        /// false = refuse the connection; true = add a Warden ban for the IP.
        ward: bool = false,
    };

    /// `[mail]` outbound SMTP submission relay. When enabled with a relay host +
    /// sender, the daemon delivers account email-verification and password-reset
    /// codes out-of-band via the relay (off the hot path, on a background thread).
    /// Disabled (default) = no mail: REGISTER records emails as unverified and the
    /// reset flow is unavailable. Never log in the daemon's own MTA; this is a
    /// submission CLIENT to an existing relay.
    pub const Mail = struct {
        enabled: bool = false,
        /// Submission relay hostname (resolved via DNS A record).
        relay_host: ?[]const u8 = null,
        /// Submission port. 587 = STARTTLS (default); 465 = implicit TLS.
        relay_port: u16 = 587,
        /// false = port 465 implicit TLS (TLS from connect); true = STARTTLS on 587.
        starttls: bool = true,
        /// Skip TLS certificate verification of the relay. Default false.
        /// AUTH to a non-loopback relay is refused unless this is set or
        /// `trust_store_path` loads a non-empty trust anchor.
        insecure_skip_verify: bool = false,
        /// PEM or DER file of relay trust anchors. Empty and unset keep the
        /// sender from treating a remote certificate as verified. Mail stays
        /// disabled unless `[mail] enabled` is set.
        trust_store_path: ?[]const u8 = null,
        /// Envelope sender + `From:` address (e.g. "onyx@example.org").
        from: ?[]const u8 = null,
        /// AUTH credentials for the relay (optional; omitted = no AUTH).
        user: ?[]const u8 = null,
        pass: ?[]const u8 = null,
    };

    pub const Node = struct {
        id: u64 = 0,
        public_key: ?[]const u8 = null,
        secret_key: ?[]const u8 = null,
    };

    /// Network-wide presentation. `name` is advertised in ISUPPORT `NETWORK=`
    /// and the registration welcome burst.
    pub const Network = struct {
        name: []const u8 = "Onyx",
        /// This server's own name (source prefix + S2S identity). Unique per node.
        server_name: ?[]const u8 = null,
        /// Human description of THIS node, shown in VERSION and WHOIS 312 and
        /// gossiped to mesh peers (per-server description). Null = generic tagline.
        description: ?[]const u8 = null,
        /// IRCv3 network icon: a URL to a network logo, advertised as the
        /// `NETWORKICON=<url>` ISUPPORT token when set.
        icon_url: ?[]const u8 = null,
        /// Opt this node into public discovery-directory feeds. Off by default:
        /// status.json still exists, but directories should not index it unless
        /// this flag is explicitly true.
        discoverable: bool = false,
    };

    /// Message of the Day. `text` is served by the MOTD command (split on
    /// newlines into lines). Supports `@file:path` to load from a file; when
    /// empty the daemon's built-in default MOTD is served.
    pub const Motd = struct {
        text: ?[]const u8 = null,
    };

    /// ADMIN command response (RPL_ADMIN*). Operator/network contact details.
    pub const Admin = struct {
        location: []const u8 = "Onyx IRC network",
        email: []const u8 = "admin@onyx.local",
    };

    /// Localized weather for the MOTD `{weather}` placeholder. The daemon reads
    /// `source` (a key=value file written by an external updater: temp_c,
    /// wind_kph, precip_mm, desc, location, country) and renders it in the units
    /// for `units` ("auto" uses `country`/the file's country).
    pub const Weather = struct {
        enabled: bool = false,
        /// Display location override (else the source file's `location`).
        location: ?[]const u8 = null,
        /// ISO country code for unit selection (else the file's `country`).
        country: ?[]const u8 = null,
        /// Unit override: "auto" | "metric" | "imperial" | "uk".
        units: ?[]const u8 = null,
        /// Path to the key=value source file.
        source: ?[]const u8 = null,
    };

    /// Headlines for the MOTD `{news}` placeholder. The daemon reads `source`
    /// (one headline per line) and joins the first `count` into a single line.
    pub const News = struct {
        enabled: bool = false,
        source: ?[]const u8 = null,
        count: u32 = 3,
    };

    /// Live `!weather`/`!news` fantasy bot. When enabled the daemon fetches
    /// wttr.in + the bundled RSS feeds in a background thread.
    pub const Geo = struct {
        enabled: bool = false,
        /// Skip TLS verification for public read-only news feeds. Explicit
        /// operator escape hatch; off by default and warned at boot.
        news_insecure_tls: bool = false,
        /// PEM CA bundle whose certificates are the trust anchors for the live
        /// news fetch. Null = `ca_bundle.default_path`. An unusable bundle
        /// disables the live fetch; it never falls back to insecure.
        news_ca_bundle: ?[]const u8 = null,
        /// Read bound for `news_ca_bundle` (64 KiB..64 MiB).
        news_ca_bundle_max_bytes: u64 = 4 << 20,
        /// Min ms between bot replies per channel (anti-flood). 0 = disabled.
        cmd_cooldown_ms: u32 = 3000,
        /// Fallback `!weather` location when a user has no GeoIP/`location` meta.
        default_location: ?[]const u8 = null,
        /// Directory of updater-written headline files; when set, `!news` reads
        /// these instead of doing in-daemon TLS fetches.
        news_cache_dir: ?[]const u8 = null,
    };

    /// Operator subsystem settings (distinct from the `[[opers]]` bindings).
    /// `[wasm]` — OroWasm plugin module system.
    pub const Wasm = struct {
        /// Directory scanned at boot (and on REHASH) for `*.wasm` control-plane
        /// plugins; each registers IRC commands consulted AFTER the built-in
        /// registry (so a plugin can never shadow a core command). Unset = off.
        plugin_dir: ?[]const u8 = null,
        /// Maximum bytes read for one `.wasm` plugin file.
        max_plugin_bytes: usize = wasm_bridge.max_plugin_bytes,
        /// Maximum linear memory bytes available to one plugin instance.
        max_memory_bytes: usize = wasm_bridge.default_max_memory_bytes,
        /// Instruction fuel budget for each plugin command or hook dispatch.
        default_fuel: u64 = wasm_bridge.default_fuel,
        /// Hostcall capability classes plugins may receive after negotiation.
        allowed_caps: wasm_abi.CapabilitySet = wasm_bridge.default_allowed_caps,
        /// Privileged data-access intents plugins may receive after negotiation.
        allowed_intents: wasm_abi.IntentSet = .empty,
        /// Content-addressed plugin registry pins. Non-empty means only pinned
        /// plugins whose BLAKE3 digest matches are loadable.
        registry: []const wasm_bridge.RegistryPin = &.{},
        /// Revoked plugin BLAKE3 digests. Matching bytes are refused regardless
        /// of plugin name or registry pin.
        revoked_blake3: []const [std.crypto.hash.Blake3.digest_length]u8 = &.{},
        /// Plugin names refused by the local trust policy / kill-switch.
        disabled_plugins: []const []const u8 = &.{},
        /// Explicitly allow loading unpinned/unsigned `.wasm` modules when
        /// `registry` is empty. Defaults to false (fail-closed).
        allow_unpinned: bool = false,
    };

    pub const OperSection = struct {
        /// Path for persisting runtime GRANT/REVOKE grants across restarts.
        grants_path: ?[]const u8 = null,
        /// Path for persisting the Event Spine history ring so `EVENT REPLAY`
        /// survives a USR2 hot-upgrade and a cold restart. Written on the stats
        /// cadence + loaded at boot. Unset = history is per-process-lifetime.
        event_history_path: ?[]const u8 = null,
        /// Auto-enable the +j override umode on elevation for any operator holding
        /// the `oper_override` privilege, so admins get full channel authority
        /// (KICK/MODE/TOPIC/PROP/…) without a manual `/mode +j`. Default false
        /// keeps override an explicit, audited opt-in.
        auto_override: bool = false,
        /// DIE, RESTART, and mesh-scope bans wait for a second distinct oper.
        /// Default off: a single-oper network is unchanged.
        two_person_rule: bool = false,
    };

    pub const Logging = struct {
        /// Append-only regular file owned by the daemon, mode 0600. Unset keeps
        /// inherited stderr (for example journald); never logs protocol payloads.
        stderr_file: ?[]const u8 = null,
    };

    /// `[trace]` flight-recorder file. A fault overwrites this path with the
    /// existing tracelog text. Unset writes nothing.
    pub const Trace = struct {
        file: ?[]const u8 = null,
    };

    /// Inactive OCG2 durable operator-authority root. Every participating node
    /// carries only this public tuple. The authority private seed is never an
    /// OCG2 config value: it comes exclusively from this process's existing
    /// node identity when that identity is the configured authority.
    pub const OperOcg2 = struct {
        enabled: bool = false,
        /// Allow verified durable OCG2 records to affect live operator-session
        /// projection. Kept separate from `enabled` so existing deployments can
        /// load and observe the durable image without changing session authority.
        projection_enabled: bool = false,
        /// Allow the configured authority node to mint new OCG2 records. This
        /// is the final activation stage and requires projection to be enabled.
        minting_enabled: bool = false,
        authority_node_id: u64 = 0,
        authority_public_key: ?[crypto_sign.public_key_len]u8 = null,
    };

    pub const Listen = struct {
        host: []const u8 = "",
        irc: u16 = 0,
        /// Secure-WebSocket (wss) port for browser clients; 0 = disabled.
        /// Requires `[tls]` to be enabled (the listener reuses its certificate).
        ws: u16 = 0,
        /// TESTING ONLY: allow the `ws` listener without TLS (plain `ws://`)
        /// when no certificate is configured. Browsers require wss on the
        /// production page, so this defaults OFF.
        ws_plain: bool = false,
        webtransport: u16 = 0,
        /// Accept HAProxy PROXY protocol v1/v2 headers from trusted proxies
        /// before IRC/TLS/WebSocket framing. Requires `trusted_proxies`.
        proxy_protocol: bool = false,
        /// Source IPs allowed to supply PROXY headers.
        trusted_proxies: []const []const u8 = &.{},
        /// Allowed browser Origin values (`scheme://host[:port]`) for WebSocket
        /// and WebTransport upgrades. Empty disables origin filtering.
        allowed_origins: []const []const u8 = &.{},
        s2s: u16 = 0,
        /// UDP port for the media (SFU) transport plane; 0 = ephemeral.
        media: u16 = 0,
        /// UDP port for the native media transport (our CadenceVox/CadenceVis codec leg);
        /// 0 = ephemeral.
        native_media: u16 = 0,
        /// IP advertised to clients as the server media (ICE) candidate.
        media_host: []const u8 = "",
    };

    /// An operator binding. Onyx Server grants oper SASL-only: `account` is the SASL
    /// account elevated on login (no password — SASL is the auth), and `class`
    /// names its privilege class. There is no OPER-password credential.
    /// A role-based operator group: a named privilege set (optionally inheriting
    /// another group's privileges). An `[[opers]]` block's `class` names its group.
    pub const OperGroup = struct {
        name: []const u8 = "",
        privileges: []const []const u8 = &.{},
        inherits: []const u8 = "",
    };

    pub const Oper = struct {
        account: []const u8 = "",
        class: []const u8 = "",
        /// Optional custom title shown in WHOIS (e.g. "Network Guardian"). When
        /// empty the generic operator/administrator wording is used.
        title: []const u8 = "",
        /// Event-Spine categories this oper is auto-subscribed to on elevation
        /// (e.g. `["ANNOUNCE", "KILL"]`, or `["ALL"]`). Empty = none — the oper
        /// opts in per-category with `EVENT ADD`.
        presubscribe: []const []const u8 = &.{},
        /// TLS client-certificate fingerprints (lowercase-hex SHA-256, 64 chars)
        /// pre-bound to this oper's `account` at boot, so SASL EXTERNAL works
        /// without a prior runtime `CERTADD` (fixes the chicken-and-egg when a
        /// user authenticates certfp-only). Accepts a single string or an array
        /// of strings; each is seeded into the certfp bind store and COEXISTS with
        /// runtime `CERTADD` bindings. Malformed entries are skipped with a boot
        /// warning rather than failing the boot. Case is normalized to lowercase.
        certfp: []const []const u8 = &.{},
    };

    pub const Mesh = struct {
        realm: []const u8 = "",
        /// Durable guest-presence store path (`mesh.presence_store_path`);
        /// required on an active mesh, optional on a standalone node.
        presence_store_path: ?[]const u8 = null,
        trust_roots: []const []const u8 = &.{},
        /// Hybrid Ed25519 + ML-DSA-65 trust-root digests (`[mesh].pq_trust_roots`).
        /// Each entry is a 32-byte BLAKE3 digest in 64-char hex or standard base64
        /// with an optional `"hybrid:"` prefix.
        pq_trust_roots: []const []const u8 = &.{},
        mesh_pass: ?[]const u8 = null,
        /// Encoded MeshPass signed-capability token this node presents in the
        /// encrypted Mooring M1. Accepts hex or standard base64 text.
        admission_token: ?[]const u8 = null,
        /// Ed25519 signer roots accepted for signed MeshPass admission tokens.
        /// Distinct from `trust_roots`, which pins peer node identities.
        admission_roots: []const []const u8 = &.{},
        admission_min_revocation_epoch: u64 = 0,
        /// MESSAGE_V2 rollout phase. `compat` receives and forwards V2 but
        /// authors legacy only. `active` authors V2-eligible events as V2 only.
        /// Operators stage the
        /// epoch and full-mesh roster everywhere while still in compatibility
        /// mode, then flip only this field after the bridge is universal.
        relay_v2_authoring: relay_v2_activation.Mode = .compat,
        /// Monotonic operator-assigned rollout generation, not wall-clock time.
        /// Zero means no activation plan is staged.
        relay_v2_activation_epoch: u64 = 0,
        /// Full secured-mesh Ed25519 node-key roster for the staged generation.
        /// This is deliberately distinct from direct-neighbor `trust_roots`.
        relay_v2_roster: []const []const u8 = &.{},
        /// Exact historical denial facts; never active peer or receipt roots.
        retired_session_group_fences: []const retired_fences.Grant = &.{},
        /// Runtime Undertow peer-driver limits/timers/capacities projected from
        /// `[mesh.routing]`, `[mesh.link]`, `[mesh.gossip]`, and `[mesh.ripple]`.
        ///
        /// Ripple (witnessed failure detection) keys live under **`[mesh.ripple]`**.
        s2s: s2s_peer_mod.Config = .{},
        /// Peers this node dials automatically at boot (and re-dials while the
        /// link is down), each a "host:port" string (IPv6 hosts bracketed,
        /// e.g. "[::1]:6900"). Empty = no auto-connect.
        connect: []const []const u8 = &.{},
        /// When true, refuse plaintext S2S entirely (reject inbound plaintext
        /// peers, never dial plaintext outbound). Only the Mooring-secured path
        /// is permitted; if secured S2S is unavailable, all S2S is dropped rather
        /// than falling back to clear. Default true keeps S2S fail-closed.
        require_secured: bool = true,
        /// When a secured S2S link has a node signing key, require the remote
        /// peer to advertise signed-frame support and reject unsigned state
        /// frames. Default true; explicit false keeps the old mixed-rollout path.
        require_signed_frames: bool = true,
        /// Require hybrid Ed25519 + ML-DSA-65 post-quantum node authentication
        /// on Mooring S2S links (refuse classical-only peers). Default false
        /// permits mixed-version fallback during rolling upgrades.
        require_pq_auth: bool = false,
    };

    pub const Limits = struct {
        backlog: u31 = 128,
        max_clients: u31 = 1024,
        /// Number of worker reactor shards (`ReactorPool` threads). 1 = the
        /// single-reactor model; bounded by `shard.max_shards`.
        num_shards: u16 = 1,
        handshake_timeout_ms: u64 = 30_000,
        ping_interval_ms: u64 = 120_000,
        ping_timeout_ms: u64 = 60_000,
        /// Maximum stored channel topic length in bytes (advertised as TOPICLEN).
        topiclen: u32 = 390,
        /// Maximum away-message length in bytes (advertised as AWAYLEN).
        awaylen: u32 = 256,
        /// Maximum kick-comment length in bytes (advertised as KICKLEN).
        kicklen: u32 = 307,
        /// Maximum nick length in bytes (advertised as NICKLEN; capped at 64).
        nicklen: u32 = 64,
        /// Maximum channel-name length in bytes (advertised as CHANNELLEN).
        channellen: u32 = 64,
        /// Per-channel cap on each list mode +b/+e/+I/+Z (advertised as MAXLIST).
        maxlist: u32 = 100,
        /// Max channels a non-oper may be in (advertised as CHANLIMIT).
        chanlimit: u32 = 50,
        /// Max comma-separated targets per PRIVMSG/NOTICE (advertised MAXTARGETS).
        maxtargets: u32 = 4,
        /// Maximum channel-key (+k) length in bytes (advertised as KEYLEN and
        /// enforced by the MODE +k handler). Capped at 64 — the chanmode
        /// parser's hard key ceiling — so the two set-paths stay consistent.
        keylen: u32 = 64,
        /// Channel-mode changes a client should combine per MODE command
        /// (advertised as MODES). Set to 1 for one mode/target per line.
        modes_per_line: u32 = 4,
        /// Max MONITOR targets per client (advertised as MONITOR).
        monitorlimit: u32 = 128,
        /// Max SILENCE masks per client (advertised as SILENCE).
        silencelimit: u32 = 32,
        /// Max WHOWAS history entries returned per query.
        whowas_max_entries: u32 = 20,
        max_clones_per_ip: u32 = 0,
        max_clones_per_net: u32 = 0,
        /// Nick-delay window (ms): how long a released nick is held against reuse
        /// after its owner exits. `0` disables nick delay entirely.
        nick_delay_ms: u64 = 0,
        /// Connection throttle: max new connections one source IP may open within
        /// `throttle_window_ms`. `0` disables the throttle. Loopback / trusted-proxy
        /// sources are exempt (a shared proxy must not throttle distinct clients).
        throttle_connects: u32 = 0,
        throttle_window_ms: u64 = 10_000,
        /// Network raid guard: default join-throttle for channels without an
        /// explicit `+j`. `raid_joins` joins per `raid_window` before new joins are
        /// denied and a one-shot oper raid alert fires. `0` disables the default.
        raid_joins: u16 = 0,
        raid_window_ms: u64 = 10_000,
        /// Network-wide (mesh) concurrent connections per source IP. `0` disables.
        /// Requires a shared `[mesh] pass` so every node salts IPs identically.
        max_clones_per_ip_net: u32 = 0,
        reputation_refuse_threshold: u32 = 0,
        reputation_half_life_ms: u64 = 60_000,
        /// Period of the io_uring timeout-sweep timer; sets the enforcement
        /// granularity of registration/ping/idle timeouts.
        sweep_interval_ms: u64 = 2_000,
        /// Max decoded SASL AUTHENTICATE payload bytes. May be lowered by config
        /// but not raised above the router's fixed protocol buffer.
        sasl_decode_max_bytes: u32 = sasl_mechrouter.MAX_RAW_MESSAGE,
    };

    /// One `[class.<name>]` connection class as parsed from TOML (owned strings).
    /// `policy` carries the resource/admission/flood limits; the `match_*` fields
    /// carry the criteria a connection must satisfy to be assigned the class.
    pub const ClassDef = struct {
        name: []const u8 = "",
        policy: conn_class.Policy = .{},
        match_texts: []const []const u8 = &.{},
        match_tls: bool = false,
        match_account: bool = false,
        match_oper: bool = false,
        ident_glob: ?[]const u8 = null,
        host_glob: ?[]const u8 = null,
    };

    /// io_uring / per-connection transport tuning.
    pub const Io = struct {
        ring_entries: u32 = 32,
        cqe_batch: u32 = 256,
        /// Parsed and stored. Default off. The live ring never requests
        /// `IORING_SETUP_DEFER_TASKRUN` or `IORING_SETUP_SINGLE_ISSUER`.
        /// `--check-config` still rejects this key together with `sqpoll`.
        defer_taskrun: bool = false,
        /// `IORING_SETUP_SQPOLL` when set. Default off. The live ring keeps
        /// the flag through its setup ladder and falls back only on
        /// `error.ArgumentsInvalid`.
        sqpoll: bool = false,
        /// Idle spin window for an enabled SQPOLL worker. Zero is refused.
        sqpoll_idle_ms: u32 = default_sqpoll_idle_ms,
    };

    /// Decaying IP-reputation penalty weights.
    pub const Reputation = struct {
        registration_timeout_penalty: f64 = 50.0,
        clone_refuse_penalty: f64 = 25.0,
    };

    /// Multi-session / bouncer registry sizing.
    pub const Sessions = struct {
        max_accounts: u64 = 65536,
        max_per_account: u32 = 64,
        /// Rollout gate for attachment-bound composite SESSION credentials.
        /// Off keeps issuance on the legacy token shape while current readers
        /// remain capable of accepting already-issued composite credentials.
        resume_composite_issuance: bool = false,
        /// Replicate detached state only for sessions that requested a portable
        /// resume credential. Runtime kill switch for rolling deploys.
        migrate_on_detach: bool = true,
        max_pending_migrations: u32 = 4096,
        /// Maximum lifetime (in seconds) for local `SESSION TOKEN` / detached
        /// session rows (default 7 days; 0 disables expiration).
        local_token_ttl_seconds: u64 = 7 * 24 * 3600,
    };

    /// `[ircv3]` — live IRCv3 protocol limits surfaced in CAP values and
    /// enforced by the daemon.
    pub const Ircv3 = struct {
        multiline_max_bytes: u64 = multiline_mod.default_max_bytes,
        multiline_max_lines: u64 = multiline_mod.default_max_lines,
        multiline_ref_len: u64 = multiline_mod.default_max_ref_len,
        multiline_target_len: u64 = multiline_mod.default_max_target_len,
    };

    /// `[history.search]` — live draft/search inverted-index sizing.
    pub const History = struct {
        search_max_words: u64 = default_search_index_config.max_words,
        search_max_ids_per_word: u64 = default_search_index_config.max_ids_per_word,
        search_max_token_bytes: u64 = default_search_index_config.max_token_bytes,
    };

    pub const Media = struct {
        enabled: bool = false,
        max_upload_bytes: u64 = 16 * 1024 * 1024,
        max_frame_bytes: u64 = 64 * 1024,
        reorder_window_frames: u32 = cadence_frame.default_reorder_window_frames,
        max_participants: u32 = @intCast(media_room.default_max_participants),
        sfu_max_breakout_label_bytes: u64 = media_room.max_breakout_bytes,
        captions_max_text_bytes: u64 = transcript_mod.max_text_bytes,
        captions_max_speaker_bytes: u64 = transcript_mod.max_speaker_bytes,
        captions_ring_depth_per_channel: u64 = transcript_mod.max_per_channel,
        captions_max_channels: u64 = transcript_mod.max_channels,
        pins_max_per_channel: u64 = 50,
        pins_max_msgid_bytes: u64 = 64,
        reactions_max_token_bytes: u64 = 32,
        /// Require HMAC-tagged native CadenceVox/CadenceVis datagrams. Defaults off until
        /// clients implement the matching Cadence-frame tag contract.
        native_media_require_mac: bool = false,
        /// Primary browser media plane: relay binary WebSocket Cadence frames
        /// (client-held E2EE ciphertext) between call participants. Off by
        /// default; opt-in. Issues MACKEY on MEDIA JOIN; never rewraps onto
        /// native/WebRTC legs (server has no E2EE group key).
        ws_media_relay: bool = false,
        /// Require a valid per-stream MAC tag on every browser media datagram.
        /// When false (default) untagged datagrams still relay, but a present tag
        /// must verify. Prefer true with `ws_media_relay` in production.
        ws_media_require_mac: bool = false,
        /// Terminate DTLS-SRTP (RFC 5764) on the WebRTC UDP media plane so
        /// standard browser/mobile endpoints can key the SRTP leg via a DTLS
        /// handshake. Off by default; when off the media pump is byte-identical.
        dtls_srtp: bool = false,
        /// Additionally offer the DTLS 1.3 (RFC 9147) handshake on the media
        /// plane. Requires `dtls_srtp`. Off by default and independent of it: a
        /// DTLS 1.3-offering peer routes to the 1.3 engine only when this is set,
        /// otherwise it falls through to the hardened 1.2 path. Kept separate
        /// pending real-browser interop validation of the 1.3 handshake.
        dtls13: bool = false,
        /// Strict call recording (packet journal). Off by default; when on,
        /// `recording_dir` is mandatory and recording still requires
        /// unanimous participant consent at runtime.
        recording_enabled: bool = false,
        recording_dir: ?[]const u8 = null,
        recording_retention_days: u32 = 7,
        recording_max_total_bytes: u64 = 512 * 1024 * 1024,
        recording_max_duration_secs: u64 = 4 * 3600,
        /// STUN server (IPv4 literal) queried at boot for the reflexive media
        /// candidate; with stun_port set, overrides listen.media_host on success.
        stun_host: ?[]const u8 = null,
        stun_port: u16 = 0,
    };

    pub const Stats = struct {
        /// Directory to publish web stats into (stats.json + index.html), e.g. an
        /// nginx `root`. Empty = disabled.
        dir: []const u8 = "",
        /// Directory to publish per-CHANNEL statistics JSON into (index.json +
        /// one <slug>.json per channel) for the channel-stats dashboard. nginx
        /// serves it at `/stats/data/`. Empty = channel stats disabled.
        channel_dir: []const u8 = "",
        /// Minimum interval between stats writes, in ms (parsed from a duration).
        interval_ms: i64 = 30_000,
        /// Nicks excluded from chanstats recording (bots/services). Case-insensitive.
        /// Ported from ophion m_chanstats `ignored_nicks`.
        ignore_nicks: []const []const u8 = &.{},
    };

    /// Periodic local backup publication. Off unless `dir` is set.
    pub const Backup = struct {
        /// Directory that receives timestamped account-store and chanstats snapshot
        /// copies plus `latest.json`. Empty = disabled.
        dir: []const u8 = "",
        /// Minimum interval between backup sets, in ms.
        interval_ms: i64 = 24 * 60 * 60 * 1000,
    };

    /// Live Prometheus `/metrics` HTTP endpoint. Off unless `listen` is set.
    pub const Metrics = struct {
        /// TCP port for the `/metrics` listener. 0 (or absent) = disabled.
        listen: u16 = 0,
        /// Bind address for the listener. SECURITY: defaults to loopback
        /// `127.0.0.1` so metrics are never exposed publicly by default. Set to a
        /// private interface (or "0.0.0.0") only deliberately; front it with a
        /// firewall / reverse proxy for remote scraping.
        bind: []const u8 = "127.0.0.1",
    };

    /// `[e2ee]` — process-start policy for E2EEGROUP control authorship.
    pub const E2ee = struct {
        /// New local E2EEGROUP controls are accepted when true. Set false on
        /// every node before the first EGRG cold activation so a restarted
        /// successor remains quiesced until current mesh capability is proven.
        group_authoring_enabled: bool = true,
    };

    /// `[accounts]` — durable services/account policy. These values are applied
    /// when main opens `[sasl].account_db` and constructs the Services layer.
    pub const Accounts = struct {
        /// PBKDF2-HMAC-SHA256 iteration count for account password hashes.
        pbkdf2_rounds: u32 = services_mod.default_pbkdf2_rounds,
        /// Minimum length for newly registered or changed account passwords.
        password_min_len: u64 = services_mod.default_password_min_len,
        /// Maximum length for newly registered or changed account passwords.
        password_max_len: u64 = services_mod.default_password_max_len,
    };

    /// `[bouncer]` — per-account bouncer/offline-message retention limits.
    pub const Bouncer = struct {
        /// Max offline DM body length (bytes).
        memo_text_max_len: u64 = memo_mod.default_max_text_bytes,
        /// Max sender-name length on an offline DM (bytes).
        memo_from_max_len: u64 = memo_mod.default_max_from_bytes,
        /// Offline mailbox depth cap per account (entries).
        memo_mailbox_depth: u64 = memo_mod.default_max_per_account,
        /// Max distinct offline mailboxes.
        memo_max_accounts: u64 = memo_mod.default_max_accounts,
    };

    /// `[filter]` — oper-managed moderation filter sizing.
    pub const Filter = struct {
        /// Max oper-curated content filter patterns.
        max_patterns: u64 = content_filter_mod.default_max_patterns,
        /// Max length of a single content filter pattern (bytes).
        max_pattern_len: u64 = content_filter_mod.default_max_pattern_len,
    };

    /// Discord-compatible incoming webhook endpoint (Gateway interop). OFF by
    /// default: when `enabled` is false the listener never binds and the
    /// `WEBHOOK` command is not registered — the daemon is byte-identical to a
    /// build without this feature.
    pub const Webhook = struct {
        /// Master gate. When false the whole feature is inert.
        enabled: bool = false,
        /// TCP port for the plaintext HTTP listener. 0 = OS-ephemeral (the
        /// feature is gated by `enabled`, not the port; set a fixed port in
        /// production). Front it with a TLS reverse proxy.
        listen: u16 = 0,
        /// Bind address. SECURITY: defaults to loopback `127.0.0.1` (null); set
        /// a private interface only deliberately.
        bind: ?[]const u8 = null,
        /// Path to the TSV binding store (survives restart + USR2). Null = no
        /// persistence (bindings are lost on restart).
        store_path: ?[]const u8 = null,
        /// Max accepted request-body bytes (larger ⇒ 413).
        max_body_bytes: u32 = 8192,
        /// Per-webhook sustained rate (requests/min). 0 disables rate limiting.
        rate_per_min: u32 = 60,
        /// Per-webhook burst capacity.
        rate_burst: u32 = 10,
        /// Public URL base used to render the full webhook URL in the WEBHOOK
        /// CREATE reply (e.g. `https://irc.example.com`). Null ⇒ derived from the
        /// bind/port as `http://<bind>:<port>`.
        public_url_base: ?[]const u8 = null,
        /// Outbound webhooks may target loopback and link-local hosts only when
        /// this is set. Default false. Does not change the inbound listener.
        allow_private_targets: bool = false,
    };

    /// Authenticated Comic Chat art host (`.avb` characters, `.bgb`
    /// backdrops). OFF by default: when `enabled` is false nothing binds.
    /// When enabled, `listen`, `dir`, and `public_url_base` are required.
    pub const Filehost = struct {
        enabled: bool = false,
        /// Plaintext HTTP port behind the TLS reverse proxy. Must be nonzero
        /// when enabled (the public URL needs a fixed upstream).
        listen: u16 = 0,
        /// Bind address. Null ⇒ loopback `127.0.0.1`.
        bind: ?[]const u8 = null,
        /// Blob directory (created 0700; a broader existing dir is refused).
        dir: ?[]const u8 = null,
        /// Public origin prefixed to returned URLs, e.g. `https://art.example.net`.
        public_url_base: ?[]const u8 = null,
        /// Max upload body bytes (larger ⇒ 413). Hard ceiling 4 MiB.
        max_body: u32 = 512 * 1024,
        /// Per-account stored-byte quota.
        account_quota_bytes: u64 = 8 * 1024 * 1024,
        /// Global stored-byte cap (exceeded ⇒ 507).
        total_quota_bytes: u64 = 1024 * 1024 * 1024,
        /// Upload ticket lifetime.
        ticket_ttl_secs: u32 = 120,
    };

    pub const Geoip = struct {
        /// Path to a MaxMind GeoIP database (.mmdb). Empty = GeoIP disabled.
        database: []const u8 = "",
        /// Optional separate ASN database (.mmdb) for the WHOIS AS-number/org
        /// line (city DBs don't carry ASN). Empty = no ASN in WHOIS.
        asn_database: []const u8 = "",
    };

    pub const Sasl = struct {
        enabled: bool = false,
        /// True when `[sasl].enabled` was present. This preserves older configs
        /// where `account_db` alone implied SASL while letting explicit false be
        /// a real off switch.
        enabled_explicit: bool = false,
        allow_anonymous: bool = false,
        oauth_auto_provision: bool = false,
        realm: ?[]const u8 = null,
        /// Path (relative to the daemon cwd) of the WAL-backed account store. When
        /// set, the daemon opens it and verifies SASL credentials against it.
        account_db: ?[]const u8 = null,
        oauth_issuer: ?[]const u8 = null,
        oauth_audience: ?[]const u8 = null,
        /// Optional claim name mapped to the account. Null means "sub".
        oauth_account_claim: ?[]const u8 = null,
        oauth_hmac_key: ?[]const u8 = null,
        oauth_jwks_file: ?[]const u8 = null,
        oauth_pubkey: ?[]const u8 = null,
    };

    pub const Cloak = struct {
        /// Secret passphrase for hostname cloaking. Hashed to a 32-byte key at
        /// boot; when set, every client's real IP is HMAC-cloaked. When absent,
        /// the daemon generates a random per-boot key (privacy on by default).
        secret: ?[]const u8 = null,
        /// Prior cloak secret kept live for ban continuity across a key rotation.
        /// New cloaks always use `secret`; WARD host/mask matching ALSO tests the
        /// cloak computed under this previous key, so bans written before the
        /// rotation keep matching during the grace window. Drop it once the old
        /// bans have aged out. Null = single-key (no rotation in progress).
        previous_secret: ?[]const u8 = null,
        /// Network-identifying suffix carried by cloaked hosts (IP cloaks end
        /// in `.ip.<suffix>` / `.ip6.<suffix>`; hostname cloaks prefix their
        /// token label with `<suffix>-`). Null = the cloak module's default.
        suffix: ?[]const u8 = null,
        /// IP cloak granularity. `"hierarchical"` (default) emits subnet-bannable
        /// tokens plus `a<asn>.<cc>` geo labels; `"opaque"` emits a single token
        /// over the whole address, so nothing about it leaks (not even country/
        /// ASN or subnet membership) at the cost of not being subnet-bannable.
        mode: ?[]const u8 = null,
        /// When true, a logged-in client's visible host becomes the friendly
        /// `<account>.users.<suffix>` — stable across IPs and devices. Explicit
        /// VHOST personas set the host directly and still override it.
        account_cloak: bool = false,
        /// Anonymous-client cloak rotation cadence, in SECONDS. When non-zero, an
        /// UNAUTHENTICATED (not-logged-in) client gets an OPAQUE cloak salted by
        /// the current wall-clock epoch (`floor(now/anon_epoch_secs)`), so a
        /// static-IP anonymous user is neither linkable across epochs nor leaks
        /// subnet co-membership. Logged-in clients are unaffected — they keep
        /// their stable, moderatable account/hierarchical cloak. Wall-clock based
        /// so every mesh node agrees on the epoch. `0` disables rotation
        /// (anonymous clients keep the stable cloak — pre-2026-07 behavior).
        /// Default 1209600 (14 days). Provenance-bearing opaque cloaks keep
        /// host policy effective across rotations without retaining IP history.
        anon_epoch_secs: u64 = 1_209_600,
    };

    /// TLS listener settings. The live listener is wired elsewhere; this section
    /// only describes intent. When `enabled` and no `cert_path`/`key_path` are
    /// given, the daemon bootstraps a self-signed Ed25519 leaf (see
    /// `tls_certs.loadOrBootstrap`) using `dns_name` as the CN/SAN.
    pub const Tls = struct {
        /// Whether to stand up a TLS listener at all.
        enabled: bool = false,
        /// TLS listener port (the conventional IRCS port is 6697).
        port: u16 = 6697,
        /// PEM/DER leaf certificate path. When set together with `key_path`,
        /// the on-disk material is loaded instead of bootstrapping.
        cert_path: ?[]const u8 = null,
        /// PEM/DER private key path; paired with `cert_path`.
        key_path: ?[]const u8 = null,
        /// Optional secondary post-quantum ML-DSA certificate chain + key path.
        /// Both must be set together; when loaded, TLS 1.3 chooses between this
        /// chain and the classical default per ClientHello `signature_algorithms`.
        pq_cert_file: ?[]const u8 = null,
        pq_key_file: ?[]const u8 = null,
        /// Prefer the secondary ML-DSA chain when a client offers both ML-DSA
        /// and the classical default's signature scheme.
        prefer_pq_cert: bool = true,
        /// CN/SAN used for the self-signed bootstrap leaf when no files are set.
        dns_name: []const u8 = "localhost",
        /// Request (but do not require) a client certificate so SASL EXTERNAL
        /// can match its fingerprint to an account. Off by default.
        request_client_cert: bool = false,
        /// Also accept ML-DSA X.509 client proofs on TLS 1.3. Requires
        /// `request_client_cert`; clients may still decline to present a cert.
        allow_mldsa_client_cert: bool = false,
        /// Require X25519MLKEM768 for new TLS 1.3 and WebTransport handshakes.
        /// Requires TLS 1.2 and TCP/QUIC early data to be off. `groups` may be
        /// omitted or contain only X25519MLKEM768. Existing sessions are kept.
        require_hybrid_kex: bool = false,
        /// Also accept ECDHE-AEAD TLS 1.2 on the same listener. Reuse the
        /// configured ECDSA P-256 or RSA identity. An Ed25519 identity needs
        /// a separate ECDSA P-256 leaf generated at boot.
        enable_tls12: bool = false,
        /// Enable TLS 1.3 session tickets and PSK resumption on the live TLS
        /// listener. Off by default so existing deployments keep full-handshake
        /// behavior unless they explicitly opt in.
        enable_resumption: bool = false,
        /// Maximum TLS 1.3 0-RTT application bytes advertised in issued tickets.
        /// Zero disables early data while keeping PSK resumption. Must be zero
        /// when `require_hybrid_kex` is enabled.
        early_data_max_size: u32 = 0,
        /// RFC 7250 raw public keys. When true, a client that offers
        /// `server_certificate_type = RawPublicKey` may receive the leaf SPKI
        /// instead of the X.509 chain. With `request_client_cert`, a client that
        /// offers `client_certificate_type = RawPublicKey` may present a raw
        /// SPKI for SASL EXTERNAL CertFP. Default false keeps the classic path.
        raw_public_key: bool = false,
        /// Additional SNI-selectable certificates (`[[tls.sni]]`, owned). When a
        /// ClientHello's server_name matches an entry's `server_names`, the TLS
        /// layer presents that entry's cert instead of the default leaf above.
        /// Empty ⇒ SNI is not consulted (byte-identical to single-cert behavior).
        sni: []SniCertDef = &.{},
        /// Server-side Encrypted Client Hello keys (`[[tls.ech_keys]]`, owned).
        /// Empty ⇒ ECH acceptance is off and the TLS wire stays byte-identical.
        /// When keys are present the listener also sends their ECHConfigList as
        /// `retry_configs` to a client whose ECH it could not decrypt.
        ech_keys: []EchKeyDef = &.{},
        /// ALPN protocol ids the IRC TLS listener may select, in preference
        /// order (`[tls] alpn`, owned). Null means the default `["irc"]`; an
        /// explicit empty list turns ALPN off. A client omitting ALPN may
        /// still connect. An unmatched offer fails unless strict_alpn is off.
        alpn: ?[]const []const u8 = null,
        /// Reject an ALPN offer with no common protocol (RFC 7301 §3.2).
        strict_alpn: bool = true,
        /// RFC 8879 certificate compression (zlib) for clients that offer it.
        /// The compressed form is sent only when it is smaller. Default off.
        cert_compression: bool = false,
        /// Refuse to present a chain whose non-self-signed certificate
        /// signatures use an algorithm the client did not list in
        /// `signature_algorithms_cert` (or `signature_algorithms`). Default off.
        enforce_cert_signature_algorithms: bool = false,
        /// Lifetime in seconds advertised in issued session tickets, for both
        /// the TLS 1.3 and TLS 1.2 legs. Null keeps each engine's default
        /// (1.3: 86400, 1.2: 7200). Bounded to 1..604800 (RFC 8446 §4.6.1).
        ticket_lifetime_seconds: ?u32 = null,
        /// Maximum Mooring mesh-password length accepted in either direction of
        /// the mesh handshake. Null keeps `mooring_handshake.default_max_meshpass_len`.
        /// Applied once at process start. Must cover `[mesh] mesh_pass`.
        mooring_max_meshpass_len: ?u16 = null,
        /// Trace outbound TLS client handshakes (ACME, OCSP, Web Push, feeds)
        /// to stderr: states, message types, lengths and error names only,
        /// never key material. Applied once at process start. Default off.
        debug_log: bool = false,
        /// `[tls] groups`: ordered key-exchange group preference for TLS 1.3
        /// (RFC 8446 §4.2.7 / §4.2.8), owned. Null keeps
        /// `tls_server.default_groups`. Entries must be supported and distinct;
        /// the QUIC listener uses its supported subset (X25519MLKEM768, x25519)
        /// in the same order. Hybrid-only mode accepts only X25519MLKEM768.
        groups: ?[]const supported_groups.NamedGroup = null,
        /// `[tls] delegated_credentials`: automatic RFC 9345 delegated
        /// credential rotation. Null (the default) presents no DC.
        delegated_credentials: ?DelegatedCredentials = null,
    };

    /// `[tls] delegated_credentials = { valid = "24h", renew_before = "12h" }`.
    /// The daemon mints a fresh short-lived DC from the default leaf on boot
    /// and whenever the active one enters its renewal window or the leaf
    /// changes. The delegated private key lives only in process memory.
    pub const DelegatedCredentials = struct {
        /// DC lifetime in seconds; 1..604800 (RFC 9345 §4.1.3: at most 7 days).
        valid_seconds: u32 = 24 * 60 * 60,
        /// Renew once the active DC has this many seconds or fewer left; must
        /// be below `valid_seconds`.
        renew_before_seconds: u32 = 12 * 60 * 60,
        /// The delegated key's algorithm (`dc_cert_verify_algorithm`).
        algorithm: Algorithm = .ecdsa_p256,

        pub const Algorithm = enum { ecdsa_p256, ed25519 };
    };

    /// `[webtransport]` QUIC policy for the `[listen] webtransport` listener.
    /// Every key defaults off so the QUIC wire stays a full 1-RTT handshake.
    pub const WebTransport = struct {
        /// Issue NewSessionTickets and accept PSK resumption (RFC 9001 §4.5).
        /// The ticket key is random per process and per node, distinct from
        /// the TCP TLS ticket key, so a ticket only resumes on the node and
        /// process that issued it.
        resumption: bool = false,
        /// Accept 0-RTT (RFC 9001 §4.6). Requires `resumption`. OFF by default:
        /// 0-RTT data is replayable (RFC 8446 §8); the listener bounds that
        /// with a per-process replay guard and the ticket-age window.
        early_data: bool = false,
        /// NewSessionTicket lifetime, 1..604800 seconds (RFC 8446 §4.6.1).
        ticket_lifetime_seconds: u32 = 86_400,
        /// Optional static stateless-reset key (RFC 9000 §10.3.2), 32 bytes
        /// as 64 hex characters (env:/@file: indirection allowed). Null
        /// derives the key from the TLS signing key.
        stateless_reset_key: ?[32]u8 = null,
    };

    /// ALPN id list used when `[tls] alpn` is absent.
    pub const default_tls_alpn: []const []const u8 = &.{"irc"};
    /// Upper bounds for `[tls] alpn`: RFC 7301 ids are 1..255 bytes; a short
    /// list keeps the EncryptedExtensions entry small.
    pub const max_tls_alpn_protocols: usize = 8;
    /// RFC 8446 §4.6.1: servers MUST NOT use a ticket lifetime above 7 days.
    pub const max_tls_ticket_lifetime_seconds: u32 = 604_800;

    /// The effective ALPN list for the IRC TLS listener.
    pub fn tlsAlpnProtocols(self: *const Config) []const []const u8 {
        return self.tls.alpn orelse default_tls_alpn;
    }

    /// One `[[tls.sni]]` entry. `main.zig` loads `cert_path` + `key_path` with the
    /// SAME loader as the default cert (`tls_certs.loadOrBootstrap`) and hands the
    /// material to the TLS layer as a `crypto/tls_server.SniCert`. All three fields
    /// are required — a partial entry is a fail-fast parse error.
    pub const SniCertDef = struct {
        /// Host names (or `*.`-wildcard patterns) this cert answers to, matched
        /// case-insensitively by the TLS layer. Must be non-empty.
        server_names: []const []const u8 = &.{},
        /// PEM/DER leaf (or fullchain) certificate path.
        cert_path: []const u8 = "",
        /// PEM/DER private key path.
        key_path: []const u8 = "",
    };

    /// One server-side ECH key declaration. `config_path` points at a single-entry
    /// ECHConfigList; `private_key` is the matching X25519 HPKE recipient key.
    pub const EchKeyDef = struct {
        config_path: []const u8 = "",
        private_key: [32]u8 = @splat(0),
    };

    /// In-daemon ACME renewal scheduler. Issuance uses the existing ACME runner
    /// and writes to the configured `[tls]` cert/key paths; this section only
    /// controls cadence and CA/account inputs.
    /// `[webpush]` — browser Web Push delivery for offline DMs (memo).
    /// Off by default; enabling needs an account store (subscriptions are
    /// account-scoped) and outbound HTTPS (same trust anchors as ACME).
    pub const Webpush = struct {
        enabled: bool = false,
        /// VAPID `sub` claim — an operator contact the push service may use.
        subject: []const u8 = "mailto:ops@eshmaki.me",
        /// Where the ES256 VAPID secret persists (rotating it invalidates
        /// every stored browser subscription).
        vapid_key_path: []const u8 = "onyx-webpush-vapid.key",
    };

    pub const Acme = struct {
        enabled: bool = false,
        directory_url: []const u8 = acme_default_directory_url,
        domain: ?[]const u8 = null,
        contact: ?[]const u8 = null,
        renew_before_days: u16 = 30,
        check_interval_ms: u64 = 12 * 60 * 60 * 1000,
        ca_bundle_path: []const u8 = acme_cli.default_ca_bundle,
        ca_bundle_max_bytes: u64 = acme_cli.default_ca_bundle_max_bytes,
        challenge_port: u16 = acme_cli.default_challenge_port,
        max_steps: u32 = @intCast(acme_runner.default_max_steps),
        debug: bool = false,
        max_response_bytes: u64 = acme_runner.default_max_response_bytes,
        error_body_preview_bytes: u64 = acme_runner.default_error_body_preview_bytes,
        resolv_conf_max_bytes: u64 = acme_runner.default_resolv_conf_max_bytes,
        dns_port: u16 = acme_runner.default_dns_port,
        http01_listen_backlog: u32 = acme_http01_listener.default_listen_backlog,
        http01_accept_poll_ms: u32 = acme_http01_listener.default_accept_poll_ms,
        http01_conn_read_timeout_sec: u32 = acme_http01_listener.default_conn_read_timeout_sec,
        // Fields below were added after the version-1 companion digest; keep
        // them last and listed in `acme_renewal.post_v1_acme_fields`.
        /// Persistent ACME account key (SEC1 PEM, 0600). Null derives
        /// `acme-account.key.pem` beside `[tls].key_path`.
        account_key_path: ?[]const u8 = null,
        /// Challenge type answered: http-01 (default), dns-01, tls-alpn-01.
        challenge: acme_runner.ChallengeType = .http_01,
        /// dns-01 operator hook executable (absolute path; required for dns-01).
        dns_hook: ?[]const u8 = null,
        dns_hook_timeout_ms: u32 = acme_runner.default_dns_hook_timeout_ms,
        dns_propagation_delay_ms: u32 = acme_runner.default_dns_propagation_delay_ms,
        /// Poll the ACME Renewal Information endpoint as an advisory hint.
        /// Disabled by default; it never replaces the configured renewal policy.
        renewal_info: bool = false,
    };

    /// Server-side OCSP stapling. When `enabled` and the `[tls]` leaf carries an
    /// AIA OCSP responder URL, a background worker fetches, verifies, and caches a
    /// staple that is attached to the leaf whenever a client offers status_request.
    /// Off by default so handshakes stay byte-identical unless opted in.
    pub const Ocsp = struct {
        enabled: bool = false,
        /// How often the worker wakes to check whether a (re)fetch is due. The
        /// responder is only contacted when the cached staple is stale or missing.
        check_interval_ms: u64 = 15 * 60 * 1000,
    };

    /// IRCv3 STS (Strict Transport Security) advertisement policy. When enabled,
    /// the daemon advertises an `sts=` capability instructing clients to persist
    /// a secure-transport upgrade for `duration` seconds on the secure `port`.
    /// Disabled by default so plaintext deployments are never forced upgrades.
    /// The actual policy build + per-session advertisement lives in `main.zig`
    /// via `proto/sts_policy.zig`; this section only surfaces the parsed config.
    pub const Sts = struct {
        enabled: bool = false,
        /// Persistence lifetime in seconds advertised to secure clients. Default
        /// is 30 days (2592000), the value recommended by the IRCv3 STS spec.
        duration: u32 = 2_592_000,
        /// Secure (TLS) port clients should reconnect to when upgrading. Default
        /// is the conventional IRC-over-TLS port 6697.
        port: u16 = 6697,
        /// When true, advertise `preload`, signaling the policy may be shipped in
        /// client preload lists. Off by default; only opt in deliberately.
        preload: bool = false,
    };

    /// `[webauthn]` — passkey (WebAuthn/FIDO2) registration + passwordless login
    /// (the `WEBAUTHN` command). Inert until an account uses it; the command
    /// fails closed until BOTH `rp_id` and one or more `origins` are configured,
    /// because a passkey ceremony must be bound to the deploy's exact domain.
    pub const Webauthn = struct {
        /// The Relying Party ID (a registrable domain, e.g. "chat.example").
        /// Passkeys are scoped to this; it must match the site the client's
        /// `navigator.credentials` call runs on. Null ⇒ WEBAUTHN is unavailable.
        rp_id: ?[]const u8 = null,
        /// Allowed top-level origins (e.g. ["https://chat.example"]). A ceremony
        /// whose clientDataJSON `origin` is not on this list is rejected. Empty ⇒
        /// WEBAUTHN is unavailable.
        origins: []const []const u8 = &.{},
        /// Require the User-Verified (UV) flag — not just User-Present (UP) — in
        /// authenticatorData for BOTH registration and passwordless login. Opt-in
        /// (default false); when off the wire behaviour is byte-identical to the
        /// UP-only default.
        require_uv: bool = false,
        /// Require a verified attestation statement at registration: REGISTER-FINISH
        /// must carry an attestationObject and its `fmt` may not be "none". Opt-in
        /// (default false); when off, registration keeps trust-on-first-use and a
        /// present attestation is still verified fail-closed. The attestation
        /// SIGNATURE is verified against the presented statement (self key, or the
        /// x5c leaf cert for packed-basic/fido-u2f), but the x5c leaf is NOT anchored
        /// to a trusted attestation root — there is no bundled FIDO metadata trust
        /// store, so this proves tamper-evidence, not hardware provenance.
        require_attestation: bool = false,
    };

    /// True when this node participates in a mesh but has no shared `[cloak]
    /// secret`. A node is meshed whether it dials peers (`[mesh] connect`) OR
    /// merely listens for inbound S2S (`[listen] s2s`) — a listen-only node
    /// (peers dial in) has the identical hazard. With no shared secret each node
    /// generates its own random per-boot cloak key, so cloaked hosts differ per
    /// node and change on restart — `*!*@<cloak>` and subnet WARD bans neither
    /// federate across the mesh nor survive a restart. All mesh nodes must share
    /// one `[cloak] secret`.
    pub fn meshCloakSecretMissing(self: *const Config) bool {
        const meshed = self.mesh.connect.len != 0 or self.listen.s2s != 0;
        return meshed and self.cloak.secret == null;
    }

    /// The configured mesh cannot start with process-local guest authority.
    pub fn meshPresenceStoreMissing(self: *const Config) bool {
        const meshed = self.listen.s2s != 0 or self.mesh.connect.len != 0 or self.mesh.trust_roots.len != 0 or self.mesh.pq_trust_roots.len != 0;
        return meshed and (if (self.mesh.presence_store_path) |path| path.len == 0 else true);
    }

    pub fn initDefaults(allocator: std.mem.Allocator) !Config {
        const host = try allocator.dupe(u8, "127.0.0.1");
        errdefer allocator.free(host);
        const media_host = try allocator.dupe(u8, "127.0.0.1");
        errdefer allocator.free(media_host);
        const stats_dir = try allocator.dupe(u8, "");
        errdefer allocator.free(stats_dir);
        const stats_channel_dir = try allocator.dupe(u8, "");
        errdefer allocator.free(stats_channel_dir);
        const backup_dir = try allocator.dupe(u8, "");
        errdefer allocator.free(backup_dir);
        const metrics_bind = try allocator.dupe(u8, "127.0.0.1");
        errdefer allocator.free(metrics_bind);
        const geoip_db = try allocator.dupe(u8, "");
        errdefer allocator.free(geoip_db);
        const geoip_asn_db = try allocator.dupe(u8, "");
        errdefer allocator.free(geoip_asn_db);
        const acme_directory_url = try allocator.dupe(u8, acme_default_directory_url);
        errdefer allocator.free(acme_directory_url);
        const acme_ca_bundle_path = try allocator.dupe(u8, acme_cli.default_ca_bundle);
        errdefer allocator.free(acme_ca_bundle_path);
        const webpush_subject = try allocator.dupe(u8, "mailto:ops@eshmaki.me");
        errdefer allocator.free(webpush_subject);
        const webpush_vapid_key_path = try allocator.dupe(u8, "onyx-webpush-vapid.key");
        errdefer allocator.free(webpush_vapid_key_path);
        const network_name = try allocator.dupe(u8, "Onyx");
        errdefer allocator.free(network_name);
        const admin_location = try allocator.dupe(u8, "Onyx IRC network");
        errdefer allocator.free(admin_location);
        const admin_email = try allocator.dupe(u8, "admin@onyx.local");
        errdefer allocator.free(admin_email);
        const mesh_realm = try allocator.dupe(u8, "local");
        errdefer allocator.free(mesh_realm);
        const tls_dns_name = try allocator.dupe(u8, "localhost");
        errdefer allocator.free(tls_dns_name);
        return .{
            .network = .{ .name = network_name },
            .admin = .{
                .location = admin_location,
                .email = admin_email,
            },
            .listen = .{ .host = host, .media_host = media_host },
            .mesh = .{ .realm = mesh_realm },
            .tls = .{ .dns_name = tls_dns_name },
            .stats = .{ .dir = stats_dir, .channel_dir = stats_channel_dir },
            .backup = .{ .dir = backup_dir },
            .metrics = .{ .bind = metrics_bind },
            .geoip = .{ .database = geoip_db, .asn_database = geoip_asn_db },
            .webpush = .{ .subject = webpush_subject, .vapid_key_path = webpush_vapid_key_path },
            .acme = .{ .directory_url = acme_directory_url, .ca_bundle_path = acme_ca_bundle_path },
        };
    }

    pub fn deinit(self: *Config, allocator: std.mem.Allocator) void {
        if (self.storage.encryption_key) |*k| std.crypto.secureZero(u8, k);
        if (self.storage.previous_encryption_key) |*k| std.crypto.secureZero(u8, k);
        if (self.node.public_key) |value| allocator.free(value);
        if (self.node.secret_key) |value| freeSecret(allocator, value);
        allocator.free(self.network.name);
        if (self.network.server_name) |v| allocator.free(v);
        if (self.network.description) |v| allocator.free(v);
        if (self.network.icon_url) |v| allocator.free(v);
        if (self.motd.text) |value| allocator.free(value);
        allocator.free(self.admin.location);
        allocator.free(self.admin.email);
        if (self.weather.location) |v| allocator.free(v);
        if (self.weather.country) |v| allocator.free(v);
        if (self.weather.units) |v| allocator.free(v);
        if (self.weather.source) |v| allocator.free(v);
        if (self.news.source) |v| allocator.free(v);
        if (self.geo.default_location) |v| allocator.free(v);
        if (self.geo.news_cache_dir) |v| allocator.free(v);
        if (self.geo.news_ca_bundle) |v| allocator.free(v);
        if (self.oper.grants_path) |v| allocator.free(v);
        if (self.oper.event_history_path) |v| allocator.free(v);
        if (self.trace.file) |v| allocator.free(v);
        if (self.logging.stderr_file) |v| allocator.free(v);
        if (self.wasm.plugin_dir) |v| allocator.free(v);
        freeWasmRegistry(allocator, self.wasm.registry);
        allocator.free(self.wasm.revoked_blake3);
        freeStringList(allocator, self.wasm.disabled_plugins);
        allocator.free(self.listen.host);
        freeStringList(allocator, self.listen.trusted_proxies);
        freeStringList(allocator, self.listen.allowed_origins);
        allocator.free(self.listen.media_host);
        for (self.opers) |oper| {
            allocator.free(oper.account);
            allocator.free(oper.class);
            allocator.free(oper.title);
            freeStringList(allocator, oper.presubscribe);
            freeStringList(allocator, oper.certfp);
        }
        allocator.free(self.opers);
        for (self.oper_groups) |g| {
            allocator.free(g.name);
            freeStringList(allocator, g.privileges);
            allocator.free(g.inherits);
        }
        allocator.free(self.oper_groups);
        for (self.classes) |c| {
            allocator.free(c.name);
            freeStringList(allocator, c.match_texts);
            if (c.ident_glob) |g| allocator.free(g);
            if (c.host_glob) |g| allocator.free(g);
        }
        allocator.free(self.classes);
        allocator.free(self.mesh.realm);
        freeStringList(allocator, self.mesh.trust_roots);
        freeStringList(allocator, self.mesh.pq_trust_roots);
        freeStringList(allocator, self.mesh.admission_roots);
        freeStringList(allocator, self.mesh.relay_v2_roster);
        allocator.free(self.mesh.retired_session_group_fences);
        freeStringList(allocator, self.mesh.connect);
        freeStringList(allocator, self.dnsbl.zones);
        if (self.mail.relay_host) |value| allocator.free(value);
        if (self.mail.from) |value| allocator.free(value);
        if (self.mail.user) |value| allocator.free(value);
        if (self.mail.pass) |value| freeSecret(allocator, value);
        if (self.mail.trust_store_path) |value| allocator.free(value);
        if (self.webauthn.rp_id) |value| allocator.free(value);
        freeStringList(allocator, self.webauthn.origins);
        if (self.mesh.presence_store_path) |value| allocator.free(value);
        if (self.mesh.mesh_pass) |value| freeSecret(allocator, value);
        if (self.mesh.admission_token) |value| freeSecret(allocator, value);
        if (self.sasl.realm) |value| allocator.free(value);
        if (self.sasl.account_db) |value| allocator.free(value);
        if (self.sasl.oauth_issuer) |value| allocator.free(value);
        if (self.sasl.oauth_audience) |value| allocator.free(value);
        if (self.sasl.oauth_account_claim) |value| allocator.free(value);
        if (self.sasl.oauth_hmac_key) |value| freeSecret(allocator, value);
        if (self.sasl.oauth_jwks_file) |value| allocator.free(value);
        if (self.sasl.oauth_pubkey) |value| allocator.free(value);
        if (self.media.recording_dir) |value| allocator.free(value);
        if (self.media.stun_host) |value| allocator.free(value);
        allocator.free(self.stats.dir);
        allocator.free(self.stats.channel_dir);
        freeStringList(allocator, self.stats.ignore_nicks);
        allocator.free(self.backup.dir);
        allocator.free(self.metrics.bind);
        if (self.webhook.bind) |value| allocator.free(value);
        if (self.webhook.store_path) |value| allocator.free(value);
        if (self.webhook.public_url_base) |value| allocator.free(value);
        if (self.filehost.bind) |value| allocator.free(value);
        if (self.filehost.dir) |value| allocator.free(value);
        if (self.filehost.public_url_base) |value| allocator.free(value);
        allocator.free(self.geoip.database);
        allocator.free(self.geoip.asn_database);
        if (self.cloak.secret) |value| freeSecret(allocator, value);
        if (self.cloak.previous_secret) |value| freeSecret(allocator, value);
        if (self.cloak.suffix) |value| allocator.free(value);
        if (self.cloak.mode) |value| allocator.free(value);
        if (self.guest_presence.issuer_path) |value| allocator.free(value);
        if (self.community_reporting.directory) |value| allocator.free(value);
        if (self.community_reporting.recipient) |value| allocator.free(value);
        if (self.community_reporting.reviewer_account) |value| allocator.free(value);
        allocator.free(self.tls.dns_name);
        if (self.tls.cert_path) |value| allocator.free(value);
        if (self.tls.key_path) |value| allocator.free(value);
        if (self.tls.pq_cert_file) |value| allocator.free(value);
        if (self.tls.pq_key_file) |value| allocator.free(value);
        for (self.tls.sni) |s| {
            freeStringList(allocator, s.server_names);
            allocator.free(s.cert_path);
            allocator.free(s.key_path);
        }
        allocator.free(self.tls.sni);
        for (self.tls.ech_keys) |*key| {
            allocator.free(key.config_path);
            std.crypto.secureZero(u8, &key.private_key);
        }
        allocator.free(self.tls.ech_keys);
        if (self.tls.alpn) |list| freeStringList(allocator, list);
        if (self.tls.groups) |list| allocator.free(list);
        allocator.free(self.acme.directory_url);
        allocator.free(self.acme.ca_bundle_path);
        allocator.free(self.webpush.subject);
        allocator.free(self.webpush.vapid_key_path);
        if (self.acme.domain) |value| allocator.free(value);
        if (self.acme.contact) |value| allocator.free(value);
        if (self.acme.account_key_path) |value| allocator.free(value);
        if (self.acme.dns_hook) |value| allocator.free(value);
        // Basis text is heap-owned only when non-empty (the default is a literal).
        if (self.resources.basis.name.len != 0) allocator.free(self.resources.basis.name);
        if (self.resources.basis.harness.len != 0) allocator.free(self.resources.basis.harness);
        if (self.resources.basis.revision.len != 0) allocator.free(self.resources.basis.revision);
        self.* = .{};
    }
};

// `ParseError` is the daemon's own semantic-projection failure (a value out of
// range, a bad enum, ...); the `toml.ParseError` variants
// (InvalidSyntax/UnexpectedEof/DuplicateKey/...) are threaded through UNCHANGED
// so `--check-config` and the REHASH notice can report the actionable reason a
// TOML file was rejected rather than a single opaque `ParseError`.
pub const TomlError = toml.ParseError || error{
    ParseError,
    @"listen.trusted_proxies",
    @"listen.allowed_origins",
    /// `[quota]`: unknown key, wrong type, or a value outside its range.
    quota,
    /// Retired `[filter]` key names. They are refused rather than ignored so
    /// a stale config cannot silently fall back to defaults.
    @"filter.koshi_max_patterns was renamed to filter.max_patterns",
    @"filter.koshi_pattern_max_len was renamed to filter.max_pattern_len",
    cloak,
    @"cloak.secret",
    @"cloak.previous_secret",
    @"cloak.suffix",
    @"cloak.mode",
    @"cloak.account_cloak",
    @"cloak.anon_epoch_secs",
    HiddenRecorderRefused,
    UnknownOcg2Field,
    MissingOcg2AuthorityNodeId,
    MissingOcg2AuthorityPublicKey,
    InvalidOcg2AuthorityPublicKey,
    Ocg2AuthorityNodeIdMismatch,
    Ocg2RequiresAccountStore,
    Ocg2StorageRecordLimitTooSmall,
    Ocg2StorageWalLimitTooSmall,
    Ocg2ProjectionRequiresEnabled,
    Ocg2MintingRequiresEnabled,
    Ocg2MintingRequiresProjection,
    /// `[tls]` policy keys: wrong type or out of range.
    @"tls.alpn",
    @"tls.strict_alpn",
    @"tls.cert_compression",
    @"tls.enforce_cert_signature_algorithms",
    @"tls.debug_log",
    @"tls.ticket_lifetime",
    @"tls.mooring_max_meshpass_len",
    @"tls.groups",
    @"tls.require_hybrid_kex",
    @"tls.allow_mldsa_client_cert",
    @"tls.pq_cert_file",
    @"tls.pq_key_file",
    @"tls.prefer_pq_cert",
    @"tls.delegated_credentials",
    @"tls.delegated_credentials.key_out_dir is not supported: the delegated private key never leaves process memory",
    /// `[webtransport]` QUIC policy keys: wrong type, out of range, or an
    /// inconsistent combination.
    @"webtransport.resumption",
    @"webtransport.early_data",
    @"webtransport.ticket_lifetime",
    @"webtransport.stateless_reset_key",
    /// Keys that only ever tuned modules outside the daemon; refused.
    @"tls.ratchet_max_skip was removed: it never applied to the daemon",
    @"tls.treekem_max_members was removed: it never applied to the daemon",
    /// Kernel TLS offload was removed (kernel kTLS CVEs): only `ktls = "off"` loads.
    @"tls.ktls was removed for security reasons (kernel TLS CVEs): delete the key or set it to off",
} || std.mem.Allocator.Error;

/// Return a concise operator hint for semantic TLS policy errors. The error
/// names remain the stable diagnostic keys; callers can append this text when
/// they want to explain how to fix the rejected setting.
pub fn tlsPolicyHint(err: anyerror) ?[]const u8 {
    return switch (err) {
        error.@"tls.require_hybrid_kex" => "Set require_hybrid_kex to true or false. When true, use enable_tls12 = false, early_data_max_size = 0 and webtransport.early_data = false. Omit groups or list only hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024).",
        error.@"tls.groups" => "Choose 1 to 8 distinct groups from X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024, x25519 and secp256r1 (P-256 or P256). WebTransport requires at least one QUIC-supported group.",
        error.@"tls.allow_mldsa_client_cert" => "Set allow_mldsa_client_cert to true or false. When true, also set request_client_cert to true. Clients may still decline the certificate request.",
        error.@"tls.pq_cert_file" => "Set both pq_cert_file and pq_key_file together to a matching ML-DSA certificate chain and RFC 9881 seed-only private key.",
        error.@"tls.pq_key_file" => "Set both pq_cert_file and pq_key_file together to a matching ML-DSA certificate chain and RFC 9881 seed-only private key.",
        error.@"tls.prefer_pq_cert" => "Set prefer_pq_cert to true or false.",
        error.@"tls.strict_alpn" => "Set strict_alpn to true or false. The default rejects unmatched ALPN offers. Clients that omit ALPN can still connect.",
        error.@"tls.alpn" => std.fmt.comptimePrint("List up to {d} distinct protocol names of 1 to 255 bytes each. Use alpn = [] to disable ALPN.", .{Config.max_tls_alpn_protocols}),
        error.@"webtransport.early_data" => "Set early_data to true or false. Enabling it requires resumption = true. Leave it off with require_hybrid_kex.",
        error.@"tls.ktls was removed for security reasons (kernel TLS CVEs): delete the key or set it to off" => "Delete the ktls key or set ktls = \"off\". Kernel TLS offload was removed because of kernel kTLS CVEs; record encryption always runs in Armor.",
        error.@"webtransport.resumption" => "Set resumption to true or false. You can resume a session while keeping early_data = false.",
        else => null,
    };
}

/// Conservative fail-closed hint for normal boot: if a supplied config appears
/// to mention the OCG2 section but typed projection fails, main must not fall
/// back to an authority-disabled default. Comments are ignored; false positives
/// only make an already-invalid config fatal.
pub fn containsOcg2Intent(source: []const u8) bool {
    var lines = std.mem.splitScalar(u8, source, '\n');
    while (lines.next()) |raw_line| {
        const line = if (std.mem.indexOfScalar(u8, raw_line, '#')) |comment|
            raw_line[0..comment]
        else
            raw_line;
        if (std.mem.indexOf(u8, line, "oper") != null and
            std.mem.indexOf(u8, line, "ocg2") != null) return true;
    }
    return false;
}

fn optBool(doc: *const toml.Document, path: []const u8) error{ParseError}!?bool {
    return doc.getBoolStrict(path) catch return error.ParseError;
}

fn itemOptBool(val: *const toml.Value, path: []const u8) error{ParseError}!?bool {
    return val.getBoolStrict(path) catch return error.ParseError;
}

/// Parse standard TOML and project it onto a defaulted `Config`.
pub fn parseToml(allocator: std.mem.Allocator, source: []const u8, resolver: Resolver) TomlError!Config {
    if (source.len > max_config_bytes) return error.ParseError;
    // Preserve the underlying toml.ParseError variant instead of collapsing it
    // to a generic `error.ParseError` — the specific reason is surfaced to the
    // operator (see TomlError above).
    var doc = try toml.parse(allocator, source);
    defer doc.deinit(allocator);

    var cfg = try Config.initDefaults(allocator);
    errdefer cfg.deinit(allocator);

    // [node]
    if (doc.getInt("node.id")) |v| {
        if (v < 1) return error.ParseError;
        cfg.node.id = @intCast(v);
    }
    try setOpt(allocator, resolver, doc.getString("node.public_key"), &cfg.node.public_key);
    try setOpt(allocator, resolver, doc.getString("node.secret_key"), &cfg.node.secret_key);

    // [oper.ocg2] — exact public authority tuple. There is intentionally no
    // private-key field; receivers must never be provisioned with authority
    // signing material through a shared daemon config. A quoted, exactly
    // 16-digit hexadecimal node id is accepted because TOML integers are signed
    // i64 while Ed25519-derived node ids occupy the full u64 domain.
    if (doc.get("oper.ocg2")) |ocg2_value| {
        if (ocg2_value.* != .table) return error.ParseError;
        var fields = ocg2_value.table.iterator();
        while (fields.next()) |entry| {
            const key = entry.key_ptr.*;
            if (!std.mem.eql(u8, key, "enabled") and
                !std.mem.eql(u8, key, "projection_enabled") and
                !std.mem.eql(u8, key, "minting_enabled") and
                !std.mem.eql(u8, key, "authority_node_id") and
                !std.mem.eql(u8, key, "authority_public_key"))
                return error.UnknownOcg2Field;
        }
    }
    if (doc.get("oper.ocg2.enabled")) |value| {
        if (value.* != .boolean) return error.ParseError;
        cfg.oper_ocg2.enabled = value.boolean;
    }
    if (doc.get("oper.ocg2.projection_enabled")) |value| {
        if (value.* != .boolean) return error.ParseError;
        cfg.oper_ocg2.projection_enabled = value.boolean;
    }
    if (doc.get("oper.ocg2.minting_enabled")) |value| {
        if (value.* != .boolean) return error.ParseError;
        cfg.oper_ocg2.minting_enabled = value.boolean;
    }
    if (doc.get("oper.ocg2.authority_node_id")) |value| {
        cfg.oper_ocg2.authority_node_id = switch (value.*) {
            .integer => |number| if (number > 0) @intCast(number) else return error.MissingOcg2AuthorityNodeId,
            .string => |text| parseOcg2NodeId(text) orelse return error.MissingOcg2AuthorityNodeId,
            else => return error.ParseError,
        };
    }
    if (doc.get("oper.ocg2.authority_public_key")) |value| {
        if (value.* != .string) return error.ParseError;
        cfg.oper_ocg2.authority_public_key = try parseOcg2PublicKey(allocator, resolver, value.string);
    }

    // [network]
    try setStr(allocator, resolver, doc.getString("network.name"), &cfg.network.name);
    try setOpt(allocator, resolver, doc.getString("network.server_name"), &cfg.network.server_name);
    try setOpt(allocator, resolver, doc.getString("network.description"), &cfg.network.description);
    try setOpt(allocator, resolver, doc.getString("network.icon_url"), &cfg.network.icon_url);
    if (try optBool(&doc, "network.discoverable")) |b| cfg.network.discoverable = b;

    // [motd] — `text` may use `@file:path` to load from disk.
    try setOpt(allocator, resolver, doc.getString("motd.text"), &cfg.motd.text);

    // [admin]
    try setStr(allocator, resolver, doc.getString("admin.location"), &cfg.admin.location);
    try setStr(allocator, resolver, doc.getString("admin.email"), &cfg.admin.email);

    // [weather]
    if (try optBool(&doc, "weather.enabled")) |b| cfg.weather.enabled = b;
    try setOpt(allocator, resolver, doc.getString("weather.location"), &cfg.weather.location);
    try setOpt(allocator, resolver, doc.getString("weather.country"), &cfg.weather.country);
    try setOpt(allocator, resolver, doc.getString("weather.units"), &cfg.weather.units);
    try setOpt(allocator, resolver, doc.getString("weather.source"), &cfg.weather.source);

    // [news]
    if (try optBool(&doc, "news.enabled")) |b| cfg.news.enabled = b;
    try setOpt(allocator, resolver, doc.getString("news.source"), &cfg.news.source);
    cfg.news.count = @intCast(try uintField(doc, "news.count", cfg.news.count, 1, 20));

    // [geo]
    if (try optBool(&doc, "geo.enabled")) |b| cfg.geo.enabled = b;
    if (try optBool(&doc, "geo.news_insecure_tls")) |b| cfg.geo.news_insecure_tls = b;
    cfg.geo.cmd_cooldown_ms = @intCast(try uintField(doc, "geo.cmd_cooldown_ms", cfg.geo.cmd_cooldown_ms, 0, 600000));
    try setOpt(allocator, resolver, doc.getString("geo.default_location"), &cfg.geo.default_location);
    try setOpt(allocator, resolver, doc.getString("geo.news_cache_dir"), &cfg.geo.news_cache_dir);
    try setOpt(allocator, resolver, doc.getString("geo.news_ca_bundle"), &cfg.geo.news_ca_bundle);
    if (cfg.geo.news_ca_bundle) |v| if (v.len == 0) return error.ParseError;
    cfg.geo.news_ca_bundle_max_bytes = try uintField(doc, "geo.news_ca_bundle_max_bytes", cfg.geo.news_ca_bundle_max_bytes, 64 * 1024, 64 * 1024 * 1024);

    // [oper]
    try setOpt(allocator, resolver, doc.getString("oper.grants_path"), &cfg.oper.grants_path);
    try setOpt(allocator, resolver, doc.getString("oper.event_history_path"), &cfg.oper.event_history_path);
    try setOpt(allocator, resolver, doc.getString("trace.file"), &cfg.trace.file);
    if (doc.get("logging")) |value| {
        if (value.* != .table) return error.ParseError;
    }
    if (doc.get("logging.stderr_file")) |value| {
        if (value.* != .string) return error.ParseError;
        try setOpt(allocator, resolver, value.string, &cfg.logging.stderr_file);
        const log_path = cfg.logging.stderr_file.?;
        if (log_path.len == 0 or log_path.len >= 4096 or std.mem.indexOfScalar(u8, log_path, 0) != null)
            return error.ParseError;
    }
    if (try optBool(&doc, "oper.auto_override")) |b| cfg.oper.auto_override = b;
    if (try optBool(&doc, "oper.two_person_rule")) |b| cfg.oper.two_person_rule = b;
    try setOpt(allocator, resolver, doc.getString("wasm.plugin_dir"), &cfg.wasm.plugin_dir);
    if (try optBool(&doc, "wasm.allow_unpinned")) |b| cfg.wasm.allow_unpinned = b;
    cfg.wasm.max_plugin_bytes = @intCast(try uintField(doc, "wasm.max_plugin_bytes", cfg.wasm.max_plugin_bytes, 1024, 64 * 1024 * 1024));
    cfg.wasm.max_memory_bytes = @intCast(try uintField(doc, "wasm.max_memory_bytes", cfg.wasm.max_memory_bytes, 64 * 1024, 16 * 1024 * 1024));
    cfg.wasm.default_fuel = try uintField(doc, "wasm.default_fuel", cfg.wasm.default_fuel, 1, 10_000_000);
    if (doc.getArray("wasm.allowed_caps")) |arr| cfg.wasm.allowed_caps = try parseWasmCaps(arr);
    if (doc.getArray("wasm.allowed_intents")) |arr| cfg.wasm.allowed_intents = try parseWasmIntents(arr);
    if (doc.getArray("wasm.registry")) |arr| {
        freeWasmRegistry(allocator, cfg.wasm.registry);
        cfg.wasm.registry = try parseWasmRegistry(allocator, resolver, arr);
    }
    if (doc.getArray("wasm.revoked_blake3")) |arr| {
        allocator.free(cfg.wasm.revoked_blake3);
        cfg.wasm.revoked_blake3 = try parseHexArrayList(std.crypto.hash.Blake3.digest_length, allocator, arr);
    }
    if (doc.getArray("wasm.disabled_plugins")) |arr| {
        freeStringList(allocator, cfg.wasm.disabled_plugins);
        cfg.wasm.disabled_plugins = try ownStringArray(allocator, resolver, arr);
    }

    // [listen]
    try setStr(allocator, resolver, doc.getString("listen.host"), &cfg.listen.host);
    cfg.listen.irc = try portField(doc, "listen.irc", cfg.listen.irc);
    cfg.listen.ws = try portField(doc, "listen.ws", cfg.listen.ws);
    if (try optBool(&doc, "listen.ws_plain")) |b| cfg.listen.ws_plain = b;
    cfg.listen.webtransport = try portField(doc, "listen.webtransport", cfg.listen.webtransport);
    if (try optBool(&doc, "listen.proxy_protocol")) |b| cfg.listen.proxy_protocol = b;
    if (doc.get("listen.trusted_proxies") != null) {
        const arr = doc.getArray("listen.trusted_proxies") orelse return error.@"listen.trusted_proxies";
        const resolved = ownStringArray(allocator, resolver, arr) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.@"listen.trusted_proxies",
        };
        freeStringList(allocator, cfg.listen.trusted_proxies);
        cfg.listen.trusted_proxies = resolved;
        // Match the runtime's exact IPv4/IPv6 literal parsers. CIDR and
        // hostnames are not supported by trustedProxyMatches.
        for (resolved) |value| {
            if (std.Io.net.IpAddress.parseIp4(value, 0)) |_| continue else |_| {}
            if (std.Io.net.IpAddress.parseIp6(value, 0)) |_| continue else |_| {}
            return error.@"listen.trusted_proxies";
        }
    }
    if (doc.get("listen.allowed_origins") != null) {
        const ws_mod = @import("../proto/websocket.zig");
        const arr = doc.getArray("listen.allowed_origins") orelse return error.@"listen.allowed_origins";
        if (arr.len > 32) return error.@"listen.allowed_origins";
        const resolved = ownStringArray(allocator, resolver, arr) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.@"listen.allowed_origins",
        };
        freeStringList(allocator, cfg.listen.allowed_origins);
        cfg.listen.allowed_origins = resolved;
        for (resolved) |value| {
            if (!ws_mod.isValidOriginValue(value)) return error.@"listen.allowed_origins";
        }
    }
    cfg.listen.s2s = try portField(doc, "listen.s2s", cfg.listen.s2s);
    cfg.listen.media = try portField(doc, "listen.media", cfg.listen.media);
    cfg.listen.native_media = try portField(doc, "listen.native_media", cfg.listen.native_media);
    try setStr(allocator, resolver, doc.getString("listen.media_host"), &cfg.listen.media_host);

    // [mesh]
    try setStr(allocator, resolver, doc.getString("mesh.realm"), &cfg.mesh.realm);
    try setOpt(allocator, resolver, doc.getString("mesh.presence_store_path"), &cfg.mesh.presence_store_path);
    try setOpt(allocator, resolver, doc.getString("mesh.mesh_pass"), &cfg.mesh.mesh_pass);
    try setOpt(allocator, resolver, doc.getString("mesh.admission_token"), &cfg.mesh.admission_token);
    if (doc.getArray("mesh.trust_roots")) |arr| {
        freeStringList(allocator, cfg.mesh.trust_roots);
        cfg.mesh.trust_roots = try ownStringArray(allocator, resolver, arr);
    }
    if (doc.get("mesh.pq_trust_roots")) |value| {
        const arr = switch (value.*) {
            .array => |items| items,
            else => return error.ParseError,
        };
        freeStringList(allocator, cfg.mesh.pq_trust_roots);
        cfg.mesh.pq_trust_roots = try ownStringArray(allocator, resolver, arr);
    }
    if (doc.getArray("mesh.admission_roots")) |arr| {
        freeStringList(allocator, cfg.mesh.admission_roots);
        cfg.mesh.admission_roots = try ownStringArray(allocator, resolver, arr);
    }
    cfg.mesh.admission_min_revocation_epoch = try uintField(
        doc,
        "mesh.admission_min_revocation_epoch",
        cfg.mesh.admission_min_revocation_epoch,
        0,
        std.math.maxInt(u64),
    );
    if (doc.get("mesh.relay_v2_authoring")) |value| {
        cfg.mesh.relay_v2_authoring = switch (value.*) {
            .string => |raw| parseRelayV2Authoring(raw) orelse return error.ParseError,
            else => return error.ParseError,
        };
    }
    if (doc.get("mesh.relay_v2_activation_epoch")) |value| {
        cfg.mesh.relay_v2_activation_epoch = switch (value.*) {
            .integer => |raw| if (raw >= 0) @intCast(raw) else return error.ParseError,
            else => return error.ParseError,
        };
    }
    if (doc.get("mesh.relay_v2_roster")) |value| {
        const items = switch (value.*) {
            .array => |items| items,
            else => return error.ParseError,
        };
        freeStringList(allocator, cfg.mesh.relay_v2_roster);
        cfg.mesh.relay_v2_roster = try ownStringArray(allocator, resolver, items);
    }
    if (doc.get("mesh.retired_session_group_fences")) |value| {
        const items = switch (value.*) {
            .array => |items| items,
            else => return error.ParseError,
        };
        const grants = try parseRetiredFenceGrants(allocator, items);
        allocator.free(cfg.mesh.retired_session_group_fences);
        cfg.mesh.retired_session_group_fences = grants;
    }
    const relay_v2_plan_empty = cfg.mesh.relay_v2_activation_epoch == 0 and
        cfg.mesh.relay_v2_roster.len == 0;
    const relay_v2_plan_complete = cfg.mesh.relay_v2_activation_epoch != 0 and
        cfg.mesh.relay_v2_roster.len != 0;
    if (!relay_v2_plan_empty and !relay_v2_plan_complete) return error.ParseError;
    if (cfg.mesh.relay_v2_authoring == .active and !relay_v2_plan_complete)
        return error.ParseError;
    if (doc.getArray("mesh.connect")) |arr| {
        freeStringList(allocator, cfg.mesh.connect);
        cfg.mesh.connect = try ownStringArray(allocator, resolver, arr);
    }
    if (try optBool(&doc, "mesh.require_secured")) |b| cfg.mesh.require_secured = b;
    if (try optBool(&doc, "mesh.require_signed_frames")) |b| cfg.mesh.require_signed_frames = b;
    if (try optBool(&doc, "mesh.require_pq_auth")) |b| cfg.mesh.require_pq_auth = b;
    try validateMeshPqConfig(allocator, cfg);
    try validateRelayV2ActivationConfig(allocator, cfg);
    try parseMeshS2sConfig(doc, &cfg.mesh.s2s);
    cfg.mesh.s2s.require_signed_frames = cfg.mesh.require_signed_frames;

    // [guest_presence]
    if (doc.get("guest_presence")) |value| if (value.* != .table) return error.ParseError;
    if (doc.get("guest_presence.issuer_path")) |value| if (value.* != .string) return error.ParseError;
    try setOpt(allocator, resolver, doc.getString("guest_presence.issuer_path"), &cfg.guest_presence.issuer_path);
    if (cfg.guest_presence.issuer_path) |path| {
        if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.ParseError;
    }

    // [community_reporting] is opt-in, with all three settings required.
    if (doc.get("community_reporting")) |value| if (value.* != .table) return error.ParseError;
    for ([_][]const u8{ "community_reporting.directory", "community_reporting.recipient", "community_reporting.reviewer_account" }) |key| {
        if (doc.get(key)) |value| if (value.* != .string) return error.ParseError;
    }
    try setOpt(allocator, resolver, doc.getString("community_reporting.directory"), &cfg.community_reporting.directory);
    try setOpt(allocator, resolver, doc.getString("community_reporting.recipient"), &cfg.community_reporting.recipient);
    try setOpt(allocator, resolver, doc.getString("community_reporting.reviewer_account"), &cfg.community_reporting.reviewer_account);
    if (!cfg.community_reporting.valid()) return error.ParseError;

    // [dnsbl]
    if (try optBool(&doc, "dnsbl.enabled")) |b| cfg.dnsbl.enabled = b;
    if (doc.getArray("dnsbl.zones")) |arr| {
        freeStringList(allocator, cfg.dnsbl.zones);
        cfg.dnsbl.zones = try ownStringArray(allocator, resolver, arr);
    }
    if (doc.getString("dnsbl.action")) |a| cfg.dnsbl.ward = std.ascii.eqlIgnoreCase(a, "ward");

    // [mail]
    if (try optBool(&doc, "mail.enabled")) |b| cfg.mail.enabled = b;
    try setOpt(allocator, resolver, doc.getString("mail.relay_host"), &cfg.mail.relay_host);
    cfg.mail.relay_port = @intCast(try uintField(doc, "mail.relay_port", cfg.mail.relay_port, 1, 65535));
    if (try optBool(&doc, "mail.starttls")) |b| cfg.mail.starttls = b;
    if (try optBool(&doc, "mail.insecure_skip_verify")) |b| cfg.mail.insecure_skip_verify = b;
    try setOpt(allocator, resolver, doc.getString("mail.trust_store_path"), &cfg.mail.trust_store_path);
    try setOpt(allocator, resolver, doc.getString("mail.from"), &cfg.mail.from);
    try setOpt(allocator, resolver, doc.getString("mail.user"), &cfg.mail.user);
    try setOpt(allocator, resolver, doc.getString("mail.pass"), &cfg.mail.pass);

    // [webauthn]
    try setOpt(allocator, resolver, doc.getString("webauthn.rp_id"), &cfg.webauthn.rp_id);
    if (doc.getArray("webauthn.origins")) |arr| {
        freeStringList(allocator, cfg.webauthn.origins);
        cfg.webauthn.origins = try ownStringArray(allocator, resolver, arr);
    }
    if (try optBool(&doc, "webauthn.require_uv")) |b| cfg.webauthn.require_uv = b;
    if (try optBool(&doc, "webauthn.require_attestation")) |b| cfg.webauthn.require_attestation = b;

    // [limits]
    cfg.limits.backlog = @intCast(try uintField(doc, "limits.backlog", cfg.limits.backlog, 1, 32767));
    cfg.limits.max_clients = @intCast(try uintField(doc, "limits.max_clients", cfg.limits.max_clients, 1, 32767));
    cfg.limits.num_shards = @intCast(try uintField(doc, "limits.num_shards", cfg.limits.num_shards, 1, shard.max_shards));
    cfg.limits.max_clones_per_ip = @intCast(try uintField(doc, "limits.max_clones_per_ip", cfg.limits.max_clones_per_ip, 0, 65535));
    cfg.limits.max_clones_per_net = @intCast(try uintField(doc, "limits.max_clones_per_net", cfg.limits.max_clones_per_net, 0, 65535));
    cfg.limits.topiclen = @intCast(try uintField(doc, "limits.topiclen", cfg.limits.topiclen, 1, 8192));
    cfg.limits.awaylen = @intCast(try uintField(doc, "limits.awaylen", cfg.limits.awaylen, 1, 256));
    cfg.limits.kicklen = @intCast(try uintField(doc, "limits.kicklen", cfg.limits.kicklen, 1, 400));
    cfg.limits.nicklen = @intCast(try uintField(doc, "limits.nicklen", cfg.limits.nicklen, 1, 64));
    cfg.limits.channellen = @intCast(try uintField(doc, "limits.channellen", cfg.limits.channellen, 2, 200));
    cfg.limits.maxlist = @intCast(try uintField(doc, "limits.maxlist", cfg.limits.maxlist, 1, 10000));
    cfg.limits.chanlimit = @intCast(try uintField(doc, "limits.chanlimit", cfg.limits.chanlimit, 1, 10000));
    cfg.limits.maxtargets = @intCast(try uintField(doc, "limits.maxtargets", cfg.limits.maxtargets, 1, 64));
    cfg.limits.keylen = @intCast(try uintField(doc, "limits.keylen", cfg.limits.keylen, 1, 64));
    cfg.limits.modes_per_line = @intCast(try uintField(doc, "limits.modes_per_line", cfg.limits.modes_per_line, 1, 20));
    cfg.limits.monitorlimit = @intCast(try uintField(doc, "limits.monitorlimit", cfg.limits.monitorlimit, 1, 100000));
    cfg.limits.silencelimit = @intCast(try uintField(doc, "limits.silencelimit", cfg.limits.silencelimit, 1, 256));
    cfg.limits.whowas_max_entries = @intCast(try uintField(doc, "limits.whowas_max_entries", cfg.limits.whowas_max_entries, 1, 100));
    cfg.limits.reputation_refuse_threshold = @intCast(try uintField(doc, "limits.reputation_refuse_threshold", cfg.limits.reputation_refuse_threshold, 0, 1_000_000));
    if (doc.getString("limits.nick_delay")) |s| cfg.limits.nick_delay_ms = try durationMs(s);
    cfg.limits.throttle_connects = @intCast(try uintField(doc, "limits.throttle_connects", cfg.limits.throttle_connects, 0, 1_000_000));
    if (doc.getString("limits.throttle_window")) |s| cfg.limits.throttle_window_ms = try durationMs(s);
    cfg.limits.raid_joins = @intCast(try uintField(doc, "limits.raid_joins", cfg.limits.raid_joins, 0, 65535));
    if (doc.getString("limits.raid_window")) |s| cfg.limits.raid_window_ms = try durationMs(s);
    cfg.limits.max_clones_per_ip_net = @intCast(try uintField(doc, "limits.max_clones_per_ip_net", cfg.limits.max_clones_per_ip_net, 0, 65535));
    if (doc.getString("limits.handshake_timeout")) |s| cfg.limits.handshake_timeout_ms = try durationMs(s);
    if (doc.getString("limits.ping_interval")) |s| cfg.limits.ping_interval_ms = try durationMs(s);
    if (doc.getString("limits.ping_timeout")) |s| cfg.limits.ping_timeout_ms = try durationMs(s);
    if (doc.getString("limits.reputation_half_life")) |s| cfg.limits.reputation_half_life_ms = try durationMs(s);
    if (doc.getString("limits.sweep_interval")) |s| cfg.limits.sweep_interval_ms = try durationMs(s);
    cfg.limits.sasl_decode_max_bytes = @intCast(try uintField(doc, "limits.sasl_decode_max_bytes", cfg.limits.sasl_decode_max_bytes, 64, sasl_mechrouter.MAX_RAW_MESSAGE));

    // [resources]
    try parseResources(allocator, doc, &cfg.resources);

    // [quota]
    try parseQuota(doc, &cfg.quota);

    // [io]
    cfg.io.ring_entries = @intCast(try uintField(doc, "io.ring_entries", cfg.io.ring_entries, 8, 4096));
    cfg.io.cqe_batch = @intCast(try uintField(doc, "io.cqe_batch", cfg.io.cqe_batch, 16, 4096));
    if (try optBool(&doc, "io.defer_taskrun")) |b| cfg.io.defer_taskrun = b;
    if (try optBool(&doc, "io.sqpoll")) |b| cfg.io.sqpoll = b;
    if (doc.get("io.sqpoll_idle_ms") != null) {
        const idle = doc.getInt("io.sqpoll_idle_ms") orelse return error.ParseError;
        if (idle < 1 or idle > 60_000) return error.ParseError;
        cfg.io.sqpoll_idle_ms = @intCast(idle);
    }

    // [reputation]
    cfg.reputation.registration_timeout_penalty = try floatField(doc, "reputation.registration_timeout_penalty", cfg.reputation.registration_timeout_penalty, 0, 1000);
    cfg.reputation.clone_refuse_penalty = try floatField(doc, "reputation.clone_refuse_penalty", cfg.reputation.clone_refuse_penalty, 0, 1000);

    // [accounts]
    cfg.accounts.pbkdf2_rounds = @intCast(try uintField(doc, "accounts.pbkdf2_rounds", cfg.accounts.pbkdf2_rounds, 10_000, 10_000_000));
    cfg.accounts.password_min_len = try uintField(doc, "accounts.password_min_len", cfg.accounts.password_min_len, 1, 64);
    cfg.accounts.password_max_len = try uintField(doc, "accounts.password_max_len", cfg.accounts.password_max_len, 64, 4096);
    if (cfg.accounts.password_min_len > cfg.accounts.password_max_len) return error.ParseError;

    // [bouncer]
    cfg.bouncer.memo_text_max_len = try uintField(doc, "bouncer.memo_text_max_len", cfg.bouncer.memo_text_max_len, 64, 2048);
    cfg.bouncer.memo_from_max_len = try uintField(doc, "bouncer.memo_from_max_len", cfg.bouncer.memo_from_max_len, 16, 128);
    cfg.bouncer.memo_mailbox_depth = try uintField(doc, "bouncer.memo_mailbox_depth", cfg.bouncer.memo_mailbox_depth, 8, 1024);
    cfg.bouncer.memo_max_accounts = try uintField(doc, "bouncer.memo_max_accounts", cfg.bouncer.memo_max_accounts, 1024, 1048576);

    // [filter]
    if (doc.get("filter.koshi_max_patterns") != null) return error.@"filter.koshi_max_patterns was renamed to filter.max_patterns";
    if (doc.get("filter.koshi_pattern_max_len") != null) return error.@"filter.koshi_pattern_max_len was renamed to filter.max_pattern_len";
    cfg.filter.max_patterns = try uintField(doc, "filter.max_patterns", cfg.filter.max_patterns, 16, 4096);
    cfg.filter.max_pattern_len = try uintField(doc, "filter.max_pattern_len", cfg.filter.max_pattern_len, 16, 1024);

    // [storage]
    cfg.storage.max_record_bytes = @intCast(try uintField(doc, "storage.max_record_bytes", cfg.storage.max_record_bytes, 65536, 268435456));
    cfg.storage.max_wal_bytes = @intCast(try uintField(doc, "storage.max_wal_bytes", cfg.storage.max_wal_bytes, 1048576, 4294967296));
    cfg.storage.changefeed_capacity = @intCast(try uintField(doc, "storage.changefeed_capacity", cfg.storage.changefeed_capacity, 8, 4096));
    const has_enc_key = doc.get("storage.encryption_key") != null;
    const has_enc_key_file = doc.get("storage.encryption_key_file") != null;
    const has_prev_key = doc.get("storage.previous_encryption_key") != null;
    const has_prev_key_file = doc.get("storage.previous_encryption_key_file") != null;
    if (has_enc_key and has_enc_key_file) return error.ParseError;
    if (has_prev_key and has_prev_key_file) return error.ParseError;
    if ((has_prev_key or has_prev_key_file) and !(has_enc_key or has_enc_key_file)) return error.ParseError;
    if (has_enc_key) {
        const raw = doc.getString("storage.encryption_key") orelse return error.ParseError;
        const resolved = try resolveStr(allocator, resolver, raw);
        defer {
            std.crypto.secureZero(u8, @constCast(resolved));
            allocator.free(resolved);
        }
        cfg.storage.encryption_key = try parseHexStorageKey(resolved);
    } else if (has_enc_key_file) {
        const raw = doc.getString("storage.encryption_key_file") orelse return error.ParseError;
        const path = try resolveStr(allocator, resolver, raw);
        defer allocator.free(path);
        cfg.storage.encryption_key = try loadStorageKeyFile(path);
    }
    if (has_prev_key) {
        const raw = doc.getString("storage.previous_encryption_key") orelse return error.ParseError;
        const resolved = try resolveStr(allocator, resolver, raw);
        defer {
            std.crypto.secureZero(u8, @constCast(resolved));
            allocator.free(resolved);
        }
        cfg.storage.previous_encryption_key = try parseHexStorageKey(resolved);
    } else if (has_prev_key_file) {
        const raw = doc.getString("storage.previous_encryption_key_file") orelse return error.ParseError;
        const path = try resolveStr(allocator, resolver, raw);
        defer allocator.free(path);
        cfg.storage.previous_encryption_key = try loadStorageKeyFile(path);
    }

    // [sessions]
    cfg.sessions.max_accounts = try uintField(doc, "sessions.max_accounts", cfg.sessions.max_accounts, 1, std.math.maxInt(u32));
    // Session registry capsules encode the per-account count as u16. Keep the
    // runtime cap inside that durable/hot-upgrade representation.
    cfg.sessions.max_per_account = @intCast(try uintField(doc, "sessions.max_per_account", cfg.sessions.max_per_account, 1, std.math.maxInt(u16)));
    if (try optBool(&doc, "sessions.resume_composite_issuance")) |b|
        cfg.sessions.resume_composite_issuance = b;
    if (try optBool(&doc, "sessions.migrate_on_detach")) |b| cfg.sessions.migrate_on_detach = b;
    cfg.sessions.max_pending_migrations = @intCast(try uintField(doc, "sessions.max_pending_migrations", cfg.sessions.max_pending_migrations, 16, 1_000_000));
    cfg.sessions.local_token_ttl_seconds = try uintField(doc, "sessions.local_token_ttl_seconds", cfg.sessions.local_token_ttl_seconds, 0, 365 * 24 * 3600);

    // [ircv3]
    cfg.ircv3.multiline_max_bytes = try uintField(doc, "ircv3.multiline_max_bytes", cfg.ircv3.multiline_max_bytes, 4096, 262144);
    cfg.ircv3.multiline_max_lines = try uintField(doc, "ircv3.multiline_max_lines", cfg.ircv3.multiline_max_lines, 2, 1024);
    cfg.ircv3.multiline_ref_len = try uintField(doc, "ircv3.multiline_ref_len", cfg.ircv3.multiline_ref_len, 1, 128);
    cfg.ircv3.multiline_target_len = try uintField(doc, "ircv3.multiline_target_len", cfg.ircv3.multiline_target_len, 8, 255);

    // [history.search]
    cfg.history.search_max_words = try uintField(doc, "history.search.max_words", cfg.history.search_max_words, 256, 1_048_576);
    cfg.history.search_max_ids_per_word = try uintField(doc, "history.search.max_ids_per_word", cfg.history.search_max_ids_per_word, 16, 65_536);
    cfg.history.search_max_token_bytes = try uintField(doc, "history.search.max_token_bytes", cfg.history.search_max_token_bytes, 8, 256);

    // [media]
    // A recorder that bypasses the in-call consent bit cannot be configured.
    if (doc.get("media.hidden_recorder") != null or
        doc.get("media.record_without_consent") != null)
        return error.HiddenRecorderRefused;
    if (try optBool(&doc, "media.enabled")) |b| cfg.media.enabled = b;
    cfg.media.max_upload_bytes = try uintField(doc, "media.max_upload_bytes", cfg.media.max_upload_bytes, 0, 1024 * 1024 * 1024);
    cfg.media.max_frame_bytes = try uintField(doc, "media.max_frame_bytes", cfg.media.max_frame_bytes, 0, 16 * 1024 * 1024);
    cfg.media.reorder_window_frames = @intCast(try uintField(doc, "media.reorder_window_frames", cfg.media.reorder_window_frames, 1, cadence_frame.window_cap));
    cfg.media.max_participants = @intCast(try uintField(doc, "media.max_participants", cfg.media.max_participants, 1, media_room.max_participants));
    cfg.media.sfu_max_breakout_label_bytes = try uintField(doc, "media.sfu.max_breakout_label_bytes", cfg.media.sfu_max_breakout_label_bytes, 8, 256);
    cfg.media.captions_max_text_bytes = try uintField(doc, "media.captions_max_text_bytes", cfg.media.captions_max_text_bytes, 64, 4000);
    cfg.media.captions_max_speaker_bytes = try uintField(doc, "media.captions_max_speaker_bytes", cfg.media.captions_max_speaker_bytes, 16, 256);
    cfg.media.captions_ring_depth_per_channel = try uintField(doc, "media.captions_ring_depth_per_channel", cfg.media.captions_ring_depth_per_channel, 16, 4096);
    cfg.media.captions_max_channels = try uintField(doc, "media.captions_max_channels", cfg.media.captions_max_channels, 64, 1048576);
    cfg.media.pins_max_per_channel = try uintField(doc, "media.pins.max_per_channel", cfg.media.pins_max_per_channel, 1, 1024);
    cfg.media.pins_max_msgid_bytes = try uintField(doc, "media.pins.max_msgid_bytes", cfg.media.pins_max_msgid_bytes, 8, 256);
    cfg.media.reactions_max_token_bytes = try uintField(doc, "media.reactions.max_token_bytes", cfg.media.reactions_max_token_bytes, 8, 256);
    if (try optBool(&doc, "media.native_media_require_mac")) |b| cfg.media.native_media_require_mac = b;
    if (try optBool(&doc, "media.ws_media_relay")) |b| cfg.media.ws_media_relay = b;
    if (try optBool(&doc, "media.ws_media_require_mac")) |b| cfg.media.ws_media_require_mac = b;
    if (try optBool(&doc, "media.dtls_srtp")) |b| cfg.media.dtls_srtp = b;
    if (try optBool(&doc, "media.dtls13")) |b| cfg.media.dtls13 = b;
    if (try optBool(&doc, "media.recording_enabled")) |b| cfg.media.recording_enabled = b;
    try setOpt(allocator, resolver, doc.getString("media.recording_dir"), &cfg.media.recording_dir);
    cfg.media.recording_retention_days = @intCast(try uintField(doc, "media.recording_retention_days", cfg.media.recording_retention_days, 0, 3650));
    cfg.media.recording_max_total_bytes = try uintField(doc, "media.recording_max_total_bytes", cfg.media.recording_max_total_bytes, 65536, 64 * 1024 * 1024 * 1024);
    cfg.media.recording_max_duration_secs = try uintField(doc, "media.recording_max_duration_secs", cfg.media.recording_max_duration_secs, 1, 7 * 24 * 3600);
    if (cfg.media.recording_enabled and (cfg.media.recording_dir == null or cfg.media.recording_dir.?.len == 0)) return error.ParseError;
    try setOpt(allocator, resolver, doc.getString("media.stun_host"), &cfg.media.stun_host);

    try setStr(allocator, resolver, doc.getString("stats.dir"), &cfg.stats.dir);
    try setStr(allocator, resolver, doc.getString("stats.channel_dir"), &cfg.stats.channel_dir);
    if (doc.getString("stats.interval")) |s| cfg.stats.interval_ms = @intCast(try durationMs(s));
    if (doc.getArray("stats.ignore_nicks")) |arr| {
        freeStringList(allocator, cfg.stats.ignore_nicks);
        cfg.stats.ignore_nicks = try ownStringArray(allocator, resolver, arr);
    }

    try setStr(allocator, resolver, doc.getString("backup.dir"), &cfg.backup.dir);
    if (doc.getString("backup.interval")) |s| cfg.backup.interval_ms = @intCast(try durationMs(s));

    // [metrics] — live Prometheus /metrics endpoint. `listen` = 0/absent off;
    // `bind` defaults to loopback (security: not public by default).
    cfg.metrics.listen = try portField(doc, "metrics.listen", cfg.metrics.listen);
    try setStr(allocator, resolver, doc.getString("metrics.bind"), &cfg.metrics.bind);

    if (try optBool(&doc, "e2ee.group_authoring_enabled")) |b|
        cfg.e2ee.group_authoring_enabled = b;

    // [webhook] — Discord-compatible incoming webhook endpoint. OFF by default.
    if (try optBool(&doc, "webhook.enabled")) |b| cfg.webhook.enabled = b;
    cfg.webhook.listen = try portField(doc, "webhook.listen", cfg.webhook.listen);
    try setOpt(allocator, resolver, doc.getString("webhook.bind"), &cfg.webhook.bind);
    try setOpt(allocator, resolver, doc.getString("webhook.store_path"), &cfg.webhook.store_path);
    cfg.webhook.max_body_bytes = @intCast(try uintField(doc, "webhook.max_body_bytes", cfg.webhook.max_body_bytes, 1, 1 << 20));
    cfg.webhook.rate_per_min = @intCast(try uintField(doc, "webhook.rate_per_min", cfg.webhook.rate_per_min, 0, 1_000_000));
    cfg.webhook.rate_burst = @intCast(try uintField(doc, "webhook.rate_burst", cfg.webhook.rate_burst, 1, 1_000_000));
    try setOpt(allocator, resolver, doc.getString("webhook.public_url_base"), &cfg.webhook.public_url_base);
    if (try optBool(&doc, "webhook.allow_private_targets")) |b| cfg.webhook.allow_private_targets = b;
    // [filehost] — Comic Chat art host. OFF by default; required keys are
    // enforced by config_boot.filehostConfigError when enabled.
    if (try optBool(&doc, "filehost.enabled")) |b| cfg.filehost.enabled = b;
    cfg.filehost.listen = try portField(doc, "filehost.listen", cfg.filehost.listen);
    try setOpt(allocator, resolver, doc.getString("filehost.bind"), &cfg.filehost.bind);
    try setOpt(allocator, resolver, doc.getString("filehost.dir"), &cfg.filehost.dir);
    try setOpt(allocator, resolver, doc.getString("filehost.public_url_base"), &cfg.filehost.public_url_base);
    cfg.filehost.max_body = @intCast(try uintField(doc, "filehost.max_body", cfg.filehost.max_body, 16, 4 * 1024 * 1024));
    cfg.filehost.account_quota_bytes = try uintField(doc, "filehost.account_quota_bytes", cfg.filehost.account_quota_bytes, 1, 1 << 40);
    cfg.filehost.total_quota_bytes = try uintField(doc, "filehost.total_quota_bytes", cfg.filehost.total_quota_bytes, 1, 1 << 50);
    cfg.filehost.ticket_ttl_secs = @intCast(try uintField(doc, "filehost.ticket_ttl_secs", cfg.filehost.ticket_ttl_secs, 10, 3600));

    try setStr(allocator, resolver, doc.getString("geoip.database"), &cfg.geoip.database);
    try setStr(allocator, resolver, doc.getString("geoip.asn_database"), &cfg.geoip.asn_database);
    cfg.media.stun_port = try portField(doc, "media.stun_port", cfg.media.stun_port);

    // [sasl]
    if (try optBool(&doc, "sasl.enabled")) |b| {
        cfg.sasl.enabled = b;
        cfg.sasl.enabled_explicit = true;
    }
    try setOpt(allocator, resolver, doc.getString("sasl.realm"), &cfg.sasl.realm);
    try setOpt(allocator, resolver, doc.getString("sasl.account_db"), &cfg.sasl.account_db);
    if (try optBool(&doc, "sasl.allow_anonymous")) |b| cfg.sasl.allow_anonymous = b;
    if (try optBool(&doc, "sasl.oauth_auto_provision")) |b| cfg.sasl.oauth_auto_provision = b;
    try setOpt(allocator, resolver, doc.getString("sasl.oauth_issuer"), &cfg.sasl.oauth_issuer);
    try setOpt(allocator, resolver, doc.getString("sasl.oauth_audience"), &cfg.sasl.oauth_audience);
    try setOpt(allocator, resolver, doc.getString("sasl.oauth_account_claim"), &cfg.sasl.oauth_account_claim);
    try setOpt(allocator, resolver, doc.getString("sasl.oauth_hmac_key"), &cfg.sasl.oauth_hmac_key);
    try setOpt(allocator, resolver, doc.getString("sasl.oauth_jwks_file"), &cfg.sasl.oauth_jwks_file);
    try setOpt(allocator, resolver, doc.getString("sasl.oauth_pubkey"), &cfg.sasl.oauth_pubkey);
    const oauth_key_sources: usize =
        @as(usize, @intFromBool(cfg.sasl.oauth_hmac_key != null)) +
        @as(usize, @intFromBool(cfg.sasl.oauth_jwks_file != null)) +
        @as(usize, @intFromBool(cfg.sasl.oauth_pubkey != null));
    if (oauth_key_sources > 1) return error.ParseError;

    if (cfg.oper_ocg2.minting_enabled and !cfg.oper_ocg2.enabled)
        return error.Ocg2MintingRequiresEnabled;
    if (cfg.oper_ocg2.minting_enabled and !cfg.oper_ocg2.projection_enabled)
        return error.Ocg2MintingRequiresProjection;
    if (cfg.oper_ocg2.projection_enabled and !cfg.oper_ocg2.enabled)
        return error.Ocg2ProjectionRequiresEnabled;

    if (cfg.oper_ocg2.enabled) {
        if (cfg.oper_ocg2.authority_node_id == 0) return error.MissingOcg2AuthorityNodeId;
        const public_key = cfg.oper_ocg2.authority_public_key orelse return error.MissingOcg2AuthorityPublicKey;
        _ = std.crypto.sign.Ed25519.PublicKey.fromBytes(public_key) catch
            return error.InvalidOcg2AuthorityPublicKey;
        if (node_short_id.shortId(node_identity.nodeIdFromPublicKey(public_key)) !=
            cfg.oper_ocg2.authority_node_id)
            return error.Ocg2AuthorityNodeIdMismatch;
        const sasl_enabled = cfg.sasl.enabled or !cfg.sasl.enabled_explicit;
        if (!sasl_enabled or cfg.sasl.account_db == null) return error.Ocg2RequiresAccountStore;
        if (cfg.storage.max_record_bytes < durable_oper_authority.max_store_payload_bytes)
            return error.Ocg2StorageRecordLimitTooSmall;
        if (cfg.storage.max_wal_bytes < durable_oper_authority.max_store_wal_record_bytes)
            return error.Ocg2StorageWalLimitTooSmall;
    } else if (cfg.oper_ocg2.authority_node_id != 0 or cfg.oper_ocg2.authority_public_key != null) {
        return error.ParseError;
    }

    // [cloak]
    if (doc.get("cloak")) |value| if (value.* != .table) return error.cloak;
    if (doc.get("cloak.secret")) |value| if (value.* != .string) return error.@"cloak.secret";
    if (doc.get("cloak.previous_secret")) |value| if (value.* != .string) return error.@"cloak.previous_secret";
    if (doc.get("cloak.suffix")) |value| if (value.* != .string) return error.@"cloak.suffix";
    if (doc.get("cloak.mode")) |value| if (value.* != .string) return error.@"cloak.mode";
    if (doc.get("cloak.account_cloak")) |value| if (value.* != .boolean) return error.@"cloak.account_cloak";
    if (doc.get("cloak.anon_epoch_secs")) |value| if (value.* != .integer) return error.@"cloak.anon_epoch_secs";
    try setCloakOpt(allocator, resolver, doc.getString("cloak.secret"), &cfg.cloak.secret, error.@"cloak.secret");
    try setCloakOpt(allocator, resolver, doc.getString("cloak.previous_secret"), &cfg.cloak.previous_secret, error.@"cloak.previous_secret");
    try setCloakOpt(allocator, resolver, doc.getString("cloak.suffix"), &cfg.cloak.suffix, error.@"cloak.suffix");
    try setCloakOpt(allocator, resolver, doc.getString("cloak.mode"), &cfg.cloak.mode, error.@"cloak.mode");
    if (cfg.cloak.mode) |mode| {
        if (!std.mem.eql(u8, mode, "opaque") and !std.mem.eql(u8, mode, "hierarchical")) return error.@"cloak.mode";
    }
    for ([_]?[]const u8{ cfg.cloak.secret, cfg.cloak.previous_secret }) |secret| {
        if (secret) |value| if (std.mem.trim(u8, value, " \t\r\n").len == 0) return error.ParseError;
    }
    if (cfg.cloak.suffix) |suffix| {
        var suffix_buf: [253]u8 = undefined;
        _ = @import("../proto/cloak.zig").normalizeSuffix(&suffix_buf, suffix) catch return error.ParseError;
    }
    if (try optBool(&doc, "cloak.account_cloak")) |b| cfg.cloak.account_cloak = b;
    // 0 disables anon rotation; cap at ~1 year so a fat-fingered value can't
    // wedge the epoch far in the future.
    cfg.cloak.anon_epoch_secs = try uintField(doc, "cloak.anon_epoch_secs", cfg.cloak.anon_epoch_secs, 0, 31_536_000);

    // [tls]
    if (try optBool(&doc, "tls.enabled")) |b| cfg.tls.enabled = b;
    cfg.tls.port = try portField(doc, "tls.port", cfg.tls.port);
    try setOpt(allocator, resolver, doc.getString("tls.cert_path"), &cfg.tls.cert_path);
    try setOpt(allocator, resolver, doc.getString("tls.key_path"), &cfg.tls.key_path);
    try setOpt(allocator, resolver, doc.getString("tls.pq_cert_file"), &cfg.tls.pq_cert_file);
    try setOpt(allocator, resolver, doc.getString("tls.pq_key_file"), &cfg.tls.pq_key_file);
    if ((cfg.tls.pq_cert_file != null) != (cfg.tls.pq_key_file != null)) {
        return if (cfg.tls.pq_cert_file == null) error.@"tls.pq_cert_file" else error.@"tls.pq_key_file";
    }
    if (doc.get("tls.prefer_pq_cert")) |value| switch (value.*) {
        .boolean => |b| cfg.tls.prefer_pq_cert = b,
        else => return error.@"tls.prefer_pq_cert",
    };
    try setStr(allocator, resolver, doc.getString("tls.dns_name"), &cfg.tls.dns_name);
    if (try optBool(&doc, "tls.request_client_cert")) |b| cfg.tls.request_client_cert = b;
    if (try optBool(&doc, "tls.enable_tls12")) |b| cfg.tls.enable_tls12 = b;
    if (try optBool(&doc, "tls.enable_resumption")) |b| cfg.tls.enable_resumption = b;
    cfg.tls.early_data_max_size = @intCast(try uintField(doc, "tls.early_data_max_size", cfg.tls.early_data_max_size, 0, std.math.maxInt(u32)));
    if (try optBool(&doc, "tls.raw_public_key")) |b| cfg.tls.raw_public_key = b;
    // Kernel TLS offload was removed for security reasons. The key is accepted
    // only as "off" so existing configs keep loading; anything else is an error.
    if (doc.get("tls.ktls")) |value| switch (value.*) {
        .string => |mode| if (!std.mem.eql(u8, mode, "off")) return error.@"tls.ktls was removed for security reasons (kernel TLS CVEs): delete the key or set it to off",
        else => return error.@"tls.ktls was removed for security reasons (kernel TLS CVEs): delete the key or set it to off",
    };
    try parseTlsPolicy(allocator, resolver, doc, &cfg);
    try parseWebTransportPolicy(allocator, resolver, doc, &cfg);
    if (cfg.tls.require_hybrid_kex) {
        if (cfg.tls.enable_tls12 or cfg.tls.early_data_max_size != 0 or cfg.webtransport.early_data)
            return error.@"tls.require_hybrid_kex";
        if (cfg.tls.groups) |groups| {
            for (groups) |group| {
                if (!tls_policy.isHybridGroup(group)) return error.@"tls.require_hybrid_kex";
            }
        }
    }

    // [[tls.sni]] — additional SNI-selectable certificates. Each entry pairs one
    // or more host names with an on-disk cert+key; main.zig loads the material
    // (same loader as the default cert). All three keys are required — a partial
    // entry is a fail-fast config error, matching the `[[opers]]` idiom.
    if (doc.getArray("tls.sni")) |arr| {
        var list: std.ArrayList(Config.SniCertDef) = .empty;
        errdefer {
            for (list.items) |s| {
                freeStringList(allocator, s.server_names);
                allocator.free(s.cert_path);
                allocator.free(s.key_path);
            }
            list.deinit(allocator);
        }
        for (arr) |*item| {
            const names = if (item.getArray("server_names")) |narr|
                try ownStringArray(allocator, resolver, narr)
            else
                return error.ParseError;
            errdefer freeStringList(allocator, names);
            if (names.len == 0) return error.ParseError;
            const cert_path = try resolveStr(allocator, resolver, item.getString("cert_path") orelse return error.ParseError);
            errdefer allocator.free(cert_path);
            const key_path = try resolveStr(allocator, resolver, item.getString("key_path") orelse return error.ParseError);
            errdefer allocator.free(key_path);
            try list.append(allocator, .{ .server_names = names, .cert_path = cert_path, .key_path = key_path });
        }
        cfg.tls.sni = try list.toOwnedSlice(allocator);
    }

    // [[tls.ech_keys]] — server-side ECH acceptance material. The TLS engine wants
    // bytes from a published ECHConfigList plus the matching X25519 private key;
    // main.zig loads the config bytes and tls_server validates the key match before
    // wiring the listener.
    if (doc.getArray("tls.ech_keys")) |arr| {
        var list: std.ArrayList(Config.EchKeyDef) = .empty;
        errdefer {
            for (list.items) |*key| {
                allocator.free(key.config_path);
                std.crypto.secureZero(u8, &key.private_key);
            }
            list.deinit(allocator);
        }
        for (arr) |*item| {
            const config_path = try resolveStr(allocator, resolver, item.getString("config_path") orelse return error.ParseError);
            errdefer allocator.free(config_path);
            const private_key_hex_owned = try resolveStr(allocator, resolver, item.getString("private_key") orelse return error.ParseError);
            defer allocator.free(private_key_hex_owned);
            const private_key_hex = std.mem.trim(u8, private_key_hex_owned, " \t\r\n");
            var private_key: [32]u8 = undefined;
            if (private_key_hex.len != private_key.len * 2) return error.ParseError;
            _ = std.fmt.hexToBytes(&private_key, private_key_hex) catch return error.ParseError;
            errdefer std.crypto.secureZero(u8, &private_key);
            try list.append(allocator, .{ .config_path = config_path, .private_key = private_key });
            std.crypto.secureZero(u8, &private_key);
        }
        cfg.tls.ech_keys = try list.toOwnedSlice(allocator);
    }

    // [acme]
    if (try optBool(&doc, "acme.enabled")) |b| cfg.acme.enabled = b;
    if (try optBool(&doc, "acme.renewal_info")) |b| cfg.acme.renewal_info = b;
    try setStr(allocator, resolver, doc.getString("acme.directory_url"), &cfg.acme.directory_url);
    try setOpt(allocator, resolver, doc.getString("acme.domain"), &cfg.acme.domain);
    try setOpt(allocator, resolver, doc.getString("acme.contact"), &cfg.acme.contact);
    cfg.acme.renew_before_days = @intCast(try uintField(doc, "acme.renew_before_days", cfg.acme.renew_before_days, 1, 89));
    if (doc.getString("acme.check_interval")) |s| cfg.acme.check_interval_ms = try durationMs(s);
    try setStr(allocator, resolver, doc.getString("acme.ca_bundle_path"), &cfg.acme.ca_bundle_path);
    cfg.acme.ca_bundle_max_bytes = try uintField(doc, "acme.ca_bundle_max_bytes", cfg.acme.ca_bundle_max_bytes, 64 * 1024, 64 * 1024 * 1024);
    cfg.acme.challenge_port = try portField(doc, "acme.challenge_port", cfg.acme.challenge_port);
    if (cfg.acme.challenge_port == 0) return error.ParseError;
    cfg.acme.max_steps = @intCast(try uintField(doc, "acme.max_steps", cfg.acme.max_steps, 8, 1024));
    if (try optBool(&doc, "acme.debug")) |b| cfg.acme.debug = b;
    cfg.acme.max_response_bytes = try uintField(doc, "acme.max_response_bytes", cfg.acme.max_response_bytes, 16 * 1024, 4 * 1024 * 1024);
    cfg.acme.error_body_preview_bytes = try uintField(doc, "acme.error_body_preview_bytes", cfg.acme.error_body_preview_bytes, 0, 4096);
    cfg.acme.resolv_conf_max_bytes = try uintField(doc, "acme.resolv_conf_max_bytes", cfg.acme.resolv_conf_max_bytes, 4 * 1024, 1024 * 1024);
    cfg.acme.dns_port = try portField(doc, "acme.dns_port", cfg.acme.dns_port);
    if (cfg.acme.dns_port == 0) return error.ParseError;
    cfg.acme.http01_listen_backlog = @intCast(try uintField(doc, "acme.http01_listen_backlog", cfg.acme.http01_listen_backlog, 1, 1024));
    if (doc.getString("acme.http01_accept_poll")) |s| {
        const ms = try durationMs(s);
        if (ms < 50 or ms > 5000) return error.ParseError;
        cfg.acme.http01_accept_poll_ms = @intCast(ms);
    }
    if (doc.getString("acme.http01_conn_read_timeout")) |s| {
        const ms = try durationMs(s);
        if (ms < 1000 or ms > 60_000 or ms % 1000 != 0) return error.ParseError;
        cfg.acme.http01_conn_read_timeout_sec = @intCast(ms / 1000);
    }
    if (doc.getString("acme.challenge")) |s| {
        cfg.acme.challenge = acme_runner.ChallengeType.fromString(s) orelse return error.ParseError;
    }
    try setOpt(allocator, resolver, doc.getString("acme.account_key_path"), &cfg.acme.account_key_path);
    if (cfg.acme.account_key_path) |p| {
        // The account key must never alias the certificate chain or key file.
        if (p.len == 0) return error.ParseError;
        if (cfg.tls.cert_path) |c| if (std.mem.eql(u8, p, c)) return error.ParseError;
        if (cfg.tls.key_path) |k| if (std.mem.eql(u8, p, k)) return error.ParseError;
    }
    try setOpt(allocator, resolver, doc.getString("acme.dns_hook"), &cfg.acme.dns_hook);
    if (cfg.acme.dns_hook) |h| {
        // exec'd directly (no shell, no PATH search): must be absolute.
        if (!std.fs.path.isAbsolute(h)) return error.ParseError;
    }
    if (doc.getString("acme.dns_hook_timeout")) |s| {
        const ms = try durationMs(s);
        if (ms < 1000 or ms > 600_000) return error.ParseError;
        cfg.acme.dns_hook_timeout_ms = @intCast(ms);
    }
    if (doc.getString("acme.dns_propagation_delay")) |s| {
        const ms = try durationMs(s);
        if (ms > 3_600_000) return error.ParseError;
        cfg.acme.dns_propagation_delay_ms = @intCast(ms);
    }
    if (cfg.acme.challenge == .dns_01 and cfg.acme.dns_hook == null) return error.ParseError;

    // [ocsp]
    if (try optBool(&doc, "ocsp.enabled")) |b| cfg.ocsp.enabled = b;
    if (doc.getString("ocsp.check_interval")) |s| cfg.ocsp.check_interval_ms = try durationMs(s);

    // [webpush]
    if (try optBool(&doc, "webpush.enabled")) |b| cfg.webpush.enabled = b;
    try setStr(allocator, resolver, doc.getString("webpush.subject"), &cfg.webpush.subject);
    try setStr(allocator, resolver, doc.getString("webpush.vapid_key_path"), &cfg.webpush.vapid_key_path);

    // [sts]
    if (try optBool(&doc, "sts.enabled")) |b| cfg.sts.enabled = b;
    cfg.sts.duration = @intCast(try uintField(doc, "sts.duration", cfg.sts.duration, 0, std.math.maxInt(u32)));
    cfg.sts.port = try portField(doc, "sts.port", cfg.sts.port);
    if (try optBool(&doc, "sts.preload")) |b| cfg.sts.preload = b;

    // [[opers]] arrays-of-tables
    if (doc.getArray("opers")) |arr| {
        var list: std.ArrayList(Config.Oper) = .empty;
        errdefer {
            for (list.items) |o| {
                allocator.free(o.account);
                allocator.free(o.class);
                allocator.free(o.title);
                freeStringList(allocator, o.presubscribe);
                freeStringList(allocator, o.certfp);
            }
            list.deinit(allocator);
        }
        for (arr) |*item| {
            const account_raw = item.getString("account") orelse return error.ParseError;
            const account = try resolveStr(allocator, resolver, account_raw);
            errdefer allocator.free(account);
            const class = if (item.getString("class")) |c|
                try resolveStr(allocator, resolver, c)
            else
                try allocator.dupe(u8, "");
            errdefer allocator.free(class);
            const title = if (item.getString("title")) |t|
                try resolveStr(allocator, resolver, t)
            else
                try allocator.dupe(u8, "");
            errdefer allocator.free(title);
            const presubscribe: []const []const u8 = if (item.getArray("presubscribe")) |parr|
                try ownStringArray(allocator, resolver, parr)
            else
                &.{};
            errdefer freeStringList(allocator, presubscribe);
            // `certfp` accepts a single string or an array of strings; both are
            // owned verbatim here (validation/normalization happens at seed time
            // so a malformed entry warns-and-skips rather than failing the boot).
            const certfp_list: []const []const u8 = try ownStringOrArray(allocator, resolver, item, "certfp");
            errdefer freeStringList(allocator, certfp_list);
            try list.append(allocator, .{ .account = account, .class = class, .title = title, .presubscribe = presubscribe, .certfp = certfp_list });
        }
        cfg.opers = try list.toOwnedSlice(allocator);
    }

    // [[oper_groups]] role-based privilege sets
    if (doc.getArray("oper_groups")) |arr| {
        var list: std.ArrayList(Config.OperGroup) = .empty;
        errdefer {
            for (list.items) |g| {
                allocator.free(g.name);
                freeStringList(allocator, g.privileges);
                allocator.free(g.inherits);
            }
            list.deinit(allocator);
        }
        for (arr) |*item| {
            const name = try resolveStr(allocator, resolver, item.getString("name") orelse return error.ParseError);
            errdefer allocator.free(name);
            const privileges: []const []const u8 = if (item.getArray("privileges")) |parr|
                try ownStringArray(allocator, resolver, parr)
            else
                &.{};
            errdefer freeStringList(allocator, privileges);
            const inherits = if (item.getString("inherits")) |s|
                try resolveStr(allocator, resolver, s)
            else
                try allocator.dupe(u8, "");
            try list.append(allocator, .{ .name = name, .privileges = privileges, .inherits = inherits });
        }
        cfg.oper_groups = try list.toOwnedSlice(allocator);
    }

    // [class.*] connection classes — a table of named sub-tables. Each becomes a
    // ClassDef (policy + match criteria); config_boot builds the live Registry.
    if (doc.get("class")) |class_val| switch (class_val.*) {
        .table => |tbl| {
            var list: std.ArrayList(Config.ClassDef) = .empty;
            errdefer {
                for (list.items) |c| {
                    allocator.free(c.name);
                    freeStringList(allocator, c.match_texts);
                    if (c.ident_glob) |g| allocator.free(g);
                    if (c.host_glob) |g| allocator.free(g);
                }
                list.deinit(allocator);
            }
            var it = tbl.iterator();
            while (it.next()) |entry| {
                const item = entry.value_ptr;
                if (std.meta.activeTag(item.*) != .table) continue;
                const name = try allocator.dupe(u8, entry.key_ptr.*);
                errdefer allocator.free(name);
                var policy = conn_class.Policy{};
                policy.sendq = try classSize(item, "sendq", policy.sendq);
                policy.recvq = try classSize(item, "recvq", policy.recvq);
                policy.max_clients = try classU32(item, "max_clients", policy.max_clients);
                policy.max_per_ip = try classU32(item, "max_per_ip", policy.max_per_ip);
                policy.max_per_account = try classU32(item, "max_per_account", policy.max_per_account);
                policy.max_per_host = try classU32(item, "max_per_host", policy.max_per_host);
                policy.max_channels = try classU32(item, "max_channels", policy.max_channels);
                policy.ping_interval_ms = try classDur(item, "ping_interval", policy.ping_interval_ms);
                policy.ping_timeout_ms = try classDur(item, "ping_timeout", policy.ping_timeout_ms);
                policy.register_timeout_ms = try classDur(item, "register_timeout", policy.register_timeout_ms);
                policy.flood_lines = try classU32(item, "flood_lines", policy.flood_lines);
                policy.flood_window_ms = try classDur(item, "flood_window", policy.flood_window_ms);
                policy.flood_excess = try classU32(item, "flood_excess", policy.flood_excess);
                policy.flood_targets = try classU32(item, "flood_targets", policy.flood_targets);
                policy.require_tls = (try itemOptBool(item, "require_tls")) orelse policy.require_tls;
                policy.require_sasl = (try itemOptBool(item, "require_sasl")) orelse policy.require_sasl;
                policy.flood_exempt = (try itemOptBool(item, "flood_exempt")) orelse policy.flood_exempt;
                policy.nick_delay_exempt = (try itemOptBool(item, "nick_delay_exempt")) orelse policy.nick_delay_exempt;
                policy.max_targets = try classU32(item, "max_targets", policy.max_targets);
                policy.monitor = try classU32(item, "monitor", policy.monitor);
                policy.silence = try classU32(item, "silence", policy.silence);
                const match_texts: []const []const u8 = if (item.getArray("match")) |marr|
                    try ownStringArray(allocator, resolver, marr)
                else
                    &.{};
                errdefer freeStringList(allocator, match_texts);
                const ident_glob: ?[]const u8 = if (item.getString("match_ident")) |g| try resolveStr(allocator, resolver, g) else null;
                errdefer if (ident_glob) |g| allocator.free(g);
                const host_glob: ?[]const u8 = if (item.getString("match_host")) |g| try resolveStr(allocator, resolver, g) else null;
                errdefer if (host_glob) |g| allocator.free(g);
                try list.append(allocator, .{
                    .name = name,
                    .policy = policy,
                    .match_texts = match_texts,
                    .match_tls = (try itemOptBool(item, "match_tls")) orelse false,
                    .match_account = (try itemOptBool(item, "match_account")) orelse false,
                    .match_oper = (try itemOptBool(item, "match_oper")) orelse false,
                    .ident_glob = ident_glob,
                    .host_glob = host_glob,
                });
            }
            cfg.classes = try list.toOwnedSlice(allocator);
        },
        else => {},
    };

    // Required-field validation.
    if (cfg.node.id == 0) return error.ParseError;
    if (cfg.listen.irc == 0) return error.ParseError;
    for (cfg.opers) |o| if (o.account.len == 0) return error.ParseError;

    return cfg;
}

/// Read a class byte-size field: a string ("1M") parsed via `conn_class.parseSize`
/// or a bare integer (bytes). Missing → `current`.
fn classSize(item: *const toml.Value, key: []const u8, current: u64) TomlError!u64 {
    if (item.getString(key)) |s| return conn_class.parseSize(s) catch return error.ParseError;
    if (item.getInt(key)) |n| {
        if (n < 0) return error.ParseError;
        return @intCast(n);
    }
    return current;
}

/// Read a class duration field (ms): a string ("120s") via `parseDurationMs` or a
/// bare integer (ms). Missing → `current`.
fn classDur(item: *const toml.Value, key: []const u8, current: u64) TomlError!u64 {
    if (item.getString(key)) |s| return conn_class.parseDurationMs(s) catch return error.ParseError;
    if (item.getInt(key)) |n| {
        if (n < 0) return error.ParseError;
        return @intCast(n);
    }
    return current;
}

/// Read a class u32 count field. Missing → `current`.
fn classU32(item: *const toml.Value, key: []const u8, current: u32) TomlError!u32 {
    if (item.getInt(key)) |n| {
        if (n < 0 or n > std.math.maxInt(u32)) return error.ParseError;
        return @intCast(n);
    }
    return current;
}

fn parseOcg2PublicKey(
    allocator: std.mem.Allocator,
    resolver: Resolver,
    raw: []const u8,
) TomlError![crypto_sign.public_key_len]u8 {
    const owned = try resolveStr(allocator, resolver, raw);
    defer allocator.free(owned);
    const text = std.mem.trim(u8, owned, " \t\r\n");
    var out: [crypto_sign.public_key_len]u8 = undefined;
    if (text.len == out.len * 2) {
        const decoded = std.fmt.hexToBytes(&out, text) catch
            return error.InvalidOcg2AuthorityPublicKey;
        if (decoded.len != out.len) return error.InvalidOcg2AuthorityPublicKey;
    } else {
        const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(text) catch
            return error.InvalidOcg2AuthorityPublicKey;
        if (decoded_len != out.len) return error.InvalidOcg2AuthorityPublicKey;
        std.base64.standard.Decoder.decode(&out, text) catch
            return error.InvalidOcg2AuthorityPublicKey;
    }
    return out;
}

fn parseOcg2NodeId(text: []const u8) ?u64 {
    if (text.len != 16) return null;
    const node_id = std.fmt.parseUnsigned(u64, text, 16) catch return null;
    return if (node_id == 0) null else node_id;
}

fn parseHexStorageKey(raw: []const u8) TomlError![32]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len != 64) return error.ParseError;
    var key: [32]u8 = undefined;
    errdefer std.crypto.secureZero(u8, &key);
    _ = std.fmt.hexToBytes(&key, trimmed) catch return error.ParseError;
    return key;
}

fn loadStorageKeyFile(path: []const u8) TomlError![32]u8 {
    if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.ParseError;
    var io_backend: std.Io.Threaded = .init_single_threaded;
    const io = io_backend.io();
    const file = std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only }) catch return error.ParseError;
    defer file.close(io);
    const st = file.stat(io) catch return error.ParseError;
    if (st.kind != .file or st.size == 0 or st.size > 256) return error.ParseError;
    if (comptime builtin.os.tag != .windows and std.posix.mode_t != u0) {
        if ((st.permissions.toMode() & 0o077) != 0) return error.ParseError;
    }
    var buf: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const n = file.readPositionalAll(io, buf[0..@intCast(st.size)], 0) catch return error.ParseError;
    if (n != st.size) return error.ParseError;
    return parseHexStorageKey(buf[0..n]);
}

/// Resolve a raw TOML string into an owned value, honoring `env:NAME` /
/// `@file:path` indirection; a plain string is duped verbatim.
fn resolveStr(allocator: std.mem.Allocator, resolver: Resolver, raw: []const u8) TomlError![]const u8 {
    if (std.mem.startsWith(u8, raw, "env:")) {
        const name = raw["env:".len..];
        if (name.len == 0) return error.ParseError;
        const func = resolver.env orelse return error.ParseError;
        return func(resolver.ctx, allocator, name) catch return error.ParseError;
    }
    if (std.mem.startsWith(u8, raw, "@file:")) {
        const path = raw["@file:".len..];
        if (path.len == 0) return error.ParseError;
        const func = resolver.file orelse return error.ParseError;
        return func(resolver.ctx, allocator, path) catch return error.ParseError;
    }
    return allocator.dupe(u8, raw);
}

// Scoped resolver keeps allocation failure distinct and never includes values in errors.
fn setCloakOpt(allocator: std.mem.Allocator, resolver: Resolver, raw: ?[]const u8, slot: *?[]const u8, comptime invalid: TomlError) TomlError!void {
    const value = raw orelse return;
    const owned = if (std.mem.startsWith(u8, value, "env:")) blk: {
        const name = value[4..];
        if (name.len == 0) return invalid;
        const lookup = resolver.env orelse return invalid;
        break :blk lookup(resolver.ctx, allocator, name) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return invalid,
        };
    } else if (std.mem.startsWith(u8, value, "@file:")) blk: {
        const path = value[6..];
        if (path.len == 0) return invalid;
        const lookup = resolver.file orelse return invalid;
        break :blk lookup(resolver.ctx, allocator, path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return invalid,
        };
    } else try allocator.dupe(u8, value);
    if (slot.*) |old| allocator.free(old);
    slot.* = owned;
}

/// Overlay an optional string field when the TOML supplies one.
fn setOpt(allocator: std.mem.Allocator, resolver: Resolver, raw: ?[]const u8, slot: *?[]const u8) TomlError!void {
    const value = raw orelse return;
    const owned = try resolveStr(allocator, resolver, value);
    if (slot.*) |old| allocator.free(old);
    slot.* = owned;
}

/// Overlay a non-optional (default-duped) string field when supplied.
fn setStr(allocator: std.mem.Allocator, resolver: Resolver, raw: ?[]const u8, slot: *[]const u8) TomlError!void {
    const value = raw orelse return;
    const owned = try resolveStr(allocator, resolver, value);
    allocator.free(slot.*);
    slot.* = owned;
}

fn ownStringArray(allocator: std.mem.Allocator, resolver: Resolver, arr: []const toml.Value) TomlError![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (list.items) |s| allocator.free(s);
        list.deinit(allocator);
    }
    for (arr) |*item| {
        const raw = switch (item.*) {
            .string => |s| s,
            else => return error.ParseError,
        };
        const owned = try resolveStr(allocator, resolver, raw);
        list.append(allocator, owned) catch |err| {
            allocator.free(owned);
            return err;
        };
    }
    return list.toOwnedSlice(allocator);
}

fn parseWasmCaps(arr: []const toml.Value) TomlError!wasm_abi.CapabilitySet {
    var caps = wasm_abi.CapabilitySet.empty;
    for (arr) |*item| {
        const raw = switch (item.*) {
            .string => |s| s,
            else => return error.ParseError,
        };
        const cap = wasm_abi.Capability.fromToken(raw) orelse return error.ParseError;
        caps.insert(cap);
    }
    return caps;
}

fn parseWasmIntents(arr: []const toml.Value) TomlError!wasm_abi.IntentSet {
    var intents = wasm_abi.IntentSet.empty;
    for (arr) |*item| {
        const raw = switch (item.*) {
            .string => |s| s,
            else => return error.ParseError,
        };
        const intent = wasm_abi.Intent.fromToken(raw) orelse return error.ParseError;
        intents.insert(intent);
    }
    return intents;
}

fn parseWasmRegistry(allocator: std.mem.Allocator, resolver: Resolver, arr: []const toml.Value) TomlError![]const wasm_bridge.RegistryPin {
    var list: std.ArrayList(wasm_bridge.RegistryPin) = .empty;
    errdefer {
        for (list.items) |pin| allocator.free(pin.name);
        list.deinit(allocator);
    }
    for (arr) |*item| {
        if (item.* != .table) return error.ParseError;
        const raw_name = item.getString("name") orelse return error.ParseError;
        const raw_hash = item.getString("blake3") orelse return error.ParseError;
        const raw_tier = item.getString("tier") orelse "listed";
        const raw_publisher = item.getString("publisher");
        const raw_signature = item.getString("signature");
        if (raw_hash.len != std.crypto.hash.Blake3.digest_length * 2) return error.ParseError;
        var digest: [std.crypto.hash.Blake3.digest_length]u8 = undefined;
        _ = std.fmt.hexToBytes(&digest, raw_hash) catch return error.ParseError;
        const tier = wasm_bridge.TrustTier.fromToken(raw_tier) orelse return error.ParseError;
        if ((raw_publisher == null) != (raw_signature == null)) return error.ParseError;
        const publisher = if (raw_publisher) |raw| try parseHexArray(crypto_sign.public_key_len, raw) else null;
        const signature = if (raw_signature) |raw| try parseHexArray(crypto_sign.signature_len, raw) else null;
        const name = try resolveStr(allocator, resolver, raw_name);
        errdefer allocator.free(name);
        try list.append(allocator, .{ .name = name, .blake3 = digest, .tier = tier, .publisher = publisher, .signature = signature });
    }
    return list.toOwnedSlice(allocator);
}

fn parseHexArray(comptime len: usize, raw: []const u8) TomlError![len]u8 {
    if (raw.len != len * 2) return error.ParseError;
    var out: [len]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, raw) catch return error.ParseError;
    return out;
}

fn parseHexArrayList(comptime len: usize, allocator: std.mem.Allocator, arr: []const toml.Value) TomlError![]const [len]u8 {
    var list: std.ArrayList([len]u8) = .empty;
    errdefer list.deinit(allocator);
    for (arr) |*item| {
        const raw = switch (item.*) {
            .string => |s| s,
            else => return error.ParseError,
        };
        try list.append(allocator, try parseHexArray(len, raw));
    }
    return list.toOwnedSlice(allocator);
}

fn freeWasmRegistry(allocator: std.mem.Allocator, pins: []const wasm_bridge.RegistryPin) void {
    for (pins) |pin| allocator.free(pin.name);
    allocator.free(pins);
}

/// Own a TOML field that may be either a single string OR an array of strings
/// (e.g. `certfp = "abc…"` or `certfp = ["abc…", "def…"]`). Returns an owned,
/// resolved string list; an absent field yields the empty slice.
fn ownStringOrArray(
    allocator: std.mem.Allocator,
    resolver: Resolver,
    item: *const toml.Value,
    key: []const u8,
) TomlError![]const []const u8 {
    if (item.getArray(key)) |arr| return ownStringArray(allocator, resolver, arr);
    if (item.getString(key)) |s| {
        var list: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (list.items) |v| allocator.free(v);
            list.deinit(allocator);
        }
        const owned = try resolveStr(allocator, resolver, s);
        errdefer allocator.free(owned);
        try list.append(allocator, owned);
        return list.toOwnedSlice(allocator);
    }
    return &.{};
}

fn portField(doc: toml.Document, path: []const u8, current: u16) TomlError!u16 {
    const v = doc.getInt(path) orelse return current;
    if (v < 0 or v > 65535) return error.ParseError;
    return @intCast(v);
}

/// `[tls]` handshake policy keys. Each key is type-checked: a present key of
/// the wrong type, or a value outside its range, is a named config error rather
/// than a silent fallback to the default.
fn parseTlsPolicy(allocator: std.mem.Allocator, resolver: Resolver, doc: toml.Document, cfg: *Config) TomlError!void {
    // These two keys were only ever applied by unit tests: the double ratchet
    // and TreeKEM modules they tuned are not part of the daemon. Refuse them so
    // an operator does not believe they have an effect.
    if (doc.get("tls.ratchet_max_skip") != null) return error.@"tls.ratchet_max_skip was removed: it never applied to the daemon";
    if (doc.get("tls.treekem_max_members") != null) return error.@"tls.treekem_max_members was removed: it never applied to the daemon";

    if (doc.get("tls.require_hybrid_kex")) |value| switch (value.*) {
        .boolean => |b| cfg.tls.require_hybrid_kex = b,
        else => return error.@"tls.require_hybrid_kex",
    };
    if (doc.get("tls.allow_mldsa_client_cert")) |value| switch (value.*) {
        .boolean => |b| cfg.tls.allow_mldsa_client_cert = b,
        else => return error.@"tls.allow_mldsa_client_cert",
    };
    if (cfg.tls.allow_mldsa_client_cert and !cfg.tls.request_client_cert)
        return error.@"tls.allow_mldsa_client_cert";
    if (doc.get("tls.alpn")) |value| {
        const items = switch (value.*) {
            .array => |arr| arr,
            else => return error.@"tls.alpn",
        };
        if (items.len > Config.max_tls_alpn_protocols) return error.@"tls.alpn";
        const list = ownStringArray(allocator, resolver, items) catch |err| switch (err) {
            error.ParseError => return error.@"tls.alpn",
            else => return err,
        };
        errdefer freeStringList(allocator, list);
        for (list, 0..) |id, index| {
            if (id.len == 0 or id.len > 255) return error.@"tls.alpn";
            for (list[0..index]) |prior| if (std.mem.eql(u8, prior, id)) return error.@"tls.alpn";
        }
        if (cfg.tls.alpn) |old| freeStringList(allocator, old);
        cfg.tls.alpn = list;
    }
    if (doc.get("tls.strict_alpn")) |value| switch (value.*) {
        .boolean => |b| cfg.tls.strict_alpn = b,
        else => return error.@"tls.strict_alpn",
    };
    if (doc.get("tls.cert_compression")) |value| switch (value.*) {
        .boolean => |b| cfg.tls.cert_compression = b,
        else => return error.@"tls.cert_compression",
    };
    if (doc.get("tls.enforce_cert_signature_algorithms")) |value| switch (value.*) {
        .boolean => |b| cfg.tls.enforce_cert_signature_algorithms = b,
        else => return error.@"tls.enforce_cert_signature_algorithms",
    };
    if (doc.get("tls.debug_log")) |value| switch (value.*) {
        .boolean => |b| cfg.tls.debug_log = b,
        else => return error.@"tls.debug_log",
    };
    if (doc.get("tls.ticket_lifetime")) |value| {
        const seconds: u64 = switch (value.*) {
            .integer => |n| if (n < 0) return error.@"tls.ticket_lifetime" else @intCast(n),
            .string => |s| (durationMs(s) catch return error.@"tls.ticket_lifetime") / 1000,
            else => return error.@"tls.ticket_lifetime",
        };
        if (seconds == 0 or seconds > Config.max_tls_ticket_lifetime_seconds) return error.@"tls.ticket_lifetime";
        cfg.tls.ticket_lifetime_seconds = @intCast(seconds);
    }
    if (doc.get("tls.groups")) |value| {
        const items = switch (value.*) {
            .array => |arr| arr,
            else => return error.@"tls.groups",
        };
        if (items.len == 0 or items.len > tls_policy.max_groups) return error.@"tls.groups";
        const list = try allocator.alloc(supported_groups.NamedGroup, items.len);
        errdefer allocator.free(list);
        for (items, list) |*item, *slot| {
            const name = switch (item.*) {
                .string => |text| text,
                else => return error.@"tls.groups",
            };
            slot.* = tls_server.groupFromName(name) orelse return error.@"tls.groups";
        }
        tls_server.validateGroups(list) catch return error.@"tls.groups";
        // WebTransport requires at least one QUIC-implemented group.
        if (cfg.listen.webtransport != 0) {
            const webtransport_listener = @import("webtransport_listener.zig");
            const quic_capable = for (list) |group| {
                if (webtransport_listener.quicGroupFor(group) != null) break true;
            } else false;
            if (!quic_capable) return error.@"tls.groups";
        }
        if (cfg.tls.groups) |old| allocator.free(old);
        cfg.tls.groups = list;
    }
    if (doc.get("tls.delegated_credentials")) |value| {
        if (value.* != .table) return error.@"tls.delegated_credentials";
        if (value.get("key_out_dir") != null)
            return error.@"tls.delegated_credentials.key_out_dir is not supported: the delegated private key never leaves process memory";
        var dc: Config.DelegatedCredentials = .{};
        var it = value.table.iterator();
        while (it.next()) |entry| {
            const key = entry.key_ptr.*;
            if (std.mem.eql(u8, key, "valid")) {
                dc.valid_seconds = durationSecondsField(entry.value_ptr, 1, max_delegated_credential_seconds) orelse return error.@"tls.delegated_credentials";
            } else if (std.mem.eql(u8, key, "renew_before")) {
                dc.renew_before_seconds = durationSecondsField(entry.value_ptr, 1, max_delegated_credential_seconds) orelse return error.@"tls.delegated_credentials";
            } else if (std.mem.eql(u8, key, "algorithm")) {
                const text = switch (entry.value_ptr.*) {
                    .string => |t| t,
                    else => return error.@"tls.delegated_credentials",
                };
                dc.algorithm = std.meta.stringToEnum(Config.DelegatedCredentials.Algorithm, text) orelse return error.@"tls.delegated_credentials";
            } else return error.@"tls.delegated_credentials";
        }
        if (dc.renew_before_seconds >= dc.valid_seconds) return error.@"tls.delegated_credentials";
        cfg.tls.delegated_credentials = dc;
    }
    if (doc.get("tls.mooring_max_meshpass_len")) |value| {
        const n = switch (value.*) {
            .integer => |n| n,
            else => return error.@"tls.mooring_max_meshpass_len",
        };
        // Keep headroom below u16 max (65535) for Mooring M1 fixed framing,
        // hybrid SignedPrekey, and Ed25519/ML-DSA-65 signatures.
        if (n < 1 or n > 49152) return error.@"tls.mooring_max_meshpass_len";
        cfg.tls.mooring_max_meshpass_len = @intCast(n);
    }
    // The cap applies to our own outbound M1 too: a node whose own mesh
    // password exceeds it could never complete a Mooring handshake.
    // With `[mesh] admission_token` set, outbound M1 carries the decoded
    // token instead of the password, so the cap must admit it too.
    if (cfg.tls.mooring_max_meshpass_len) |cap| {
        if (cfg.mesh.mesh_pass) |pass| if (pass.len > cap) return error.@"tls.mooring_max_meshpass_len";
        if (cfg.mesh.admission_token) |token| {
            if (admissionTokenDecodedLenBound(token) > cap) return error.@"tls.mooring_max_meshpass_len";
        }
    }
}

/// `[webtransport]` QUIC policy keys. Type and range errors are named; 0-RTT
/// without resumption is refused because it could never take effect.
fn parseWebTransportPolicy(allocator: std.mem.Allocator, resolver: Resolver, doc: toml.Document, cfg: *Config) TomlError!void {
    if (doc.get("webtransport.resumption")) |value| switch (value.*) {
        .boolean => |b| cfg.webtransport.resumption = b,
        else => return error.@"webtransport.resumption",
    };
    if (doc.get("webtransport.early_data")) |value| switch (value.*) {
        .boolean => |b| cfg.webtransport.early_data = b,
        else => return error.@"webtransport.early_data",
    };
    if (doc.get("webtransport.ticket_lifetime")) |value| {
        cfg.webtransport.ticket_lifetime_seconds = durationSecondsField(value, 1, Config.max_tls_ticket_lifetime_seconds) orelse
            return error.@"webtransport.ticket_lifetime";
    }
    if (doc.get("webtransport.stateless_reset_key")) |value| {
        const raw = switch (value.*) {
            .string => |text| text,
            else => return error.@"webtransport.stateless_reset_key",
        };
        const resolved = try resolveStr(allocator, resolver, raw);
        defer {
            std.crypto.secureZero(u8, @constCast(resolved));
            allocator.free(resolved);
        }
        const text = std.mem.trim(u8, resolved, " \t\r\n");
        if (text.len != 64) return error.@"webtransport.stateless_reset_key";
        var key: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&key, text) catch return error.@"webtransport.stateless_reset_key";
        if (std.mem.allEqual(u8, &key, 0)) return error.@"webtransport.stateless_reset_key";
        cfg.webtransport.stateless_reset_key = key;
    }
    if (cfg.webtransport.early_data and !cfg.webtransport.resumption) return error.@"webtransport.early_data";
}

/// RFC 9345 §4.1.3: a delegated credential is valid for at most 7 days.
const max_delegated_credential_seconds: u64 = 7 * 24 * 60 * 60;

/// A duration given either as integer seconds or as a duration string
/// ("24h", "90m"), bounded to `min..max` seconds. Null on any other shape.
fn durationSecondsField(value: *const toml.Value, min: u64, max: u64) ?u32 {
    const seconds: u64 = switch (value.*) {
        .integer => |n| if (n < 0) return null else @intCast(n),
        .string => |text| (durationMs(text) catch return null) / 1000,
        else => return null,
    };
    if (seconds < min or seconds > max or seconds > std.math.maxInt(u32)) return null;
    return @intCast(seconds);
}

/// Largest admission token M1 can carry.
const max_admission_token_len: usize = @import("../proto/meshpass.zig").max_token_len;

/// Decoded byte length of `[mesh] admission_token`, following the daemon's
/// decoder (hex first, then standard base64). Text that decodes as neither
/// returns the largest token length, so the bound never under-counts.
fn admissionTokenDecodedLenBound(text: []const u8) usize {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed.len != 0 and trimmed.len % 2 == 0 and trimmed.len / 2 <= max_admission_token_len) {
        const all_hex = for (trimmed) |c| {
            if (!std.ascii.isHex(c)) break false;
        } else true;
        if (all_hex) return trimmed.len / 2;
    }
    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(trimmed) catch return max_admission_token_len;
    if (decoded_len == 0 or decoded_len > max_admission_token_len) return max_admission_token_len;
    return decoded_len;
}

fn parseRelayV2Authoring(s: []const u8) ?relay_v2_activation.Mode {
    if (std.mem.eql(u8, s, "compat")) return .compat;
    if (std.mem.eql(u8, s, "active")) return .active;
    return null;
}

fn pqRootDigestLessThan(_: void, lhs: [32]u8, rhs: [32]u8) bool {
    return std.mem.order(u8, &lhs, &rhs) == .lt;
}

/// Validate `[mesh].pq_trust_roots` and fail closed when `require_pq_auth` is
/// paired with classical trust/admission roots without PQ hybrid trust roots.
fn validateMeshPqConfig(allocator: std.mem.Allocator, cfg: Config) TomlError!void {
    if (cfg.mesh.pq_trust_roots.len > relay_v2_activation.max_roster_entries) {
        return error.ParseError;
    }
    if (cfg.mesh.pq_trust_roots.len != 0) {
        const decoded = try allocator.alloc([32]u8, cfg.mesh.pq_trust_roots.len);
        defer allocator.free(decoded);
        for (cfg.mesh.pq_trust_roots, decoded) |entry, *out| {
            out.* = node_identity.decodeHybridRootDigest(entry) orelse return error.ParseError;
        }
        std.mem.sort([32]u8, decoded, {}, pqRootDigestLessThan);
        for (decoded[1..], decoded[0 .. decoded.len - 1]) |digest, prior| {
            if (std.crypto.timing_safe.eql([32]u8, digest, prior)) return error.ParseError;
        }
    }
    if (cfg.mesh.require_pq_auth and
        (cfg.mesh.trust_roots.len != 0 or cfg.mesh.admission_roots.len != 0) and
        cfg.mesh.pq_trust_roots.len == 0)
    {
        return error.ParseError;
    }
}

/// Non-mutating deployment validation for every MESSAGE_V2 activation input.
/// An explicit seed or public identity makes the local roster identity knowable
/// to `--check-config`. Runtime init then binds a configured public identity to
/// the private identity loaded from the persisted keyfile.
fn validateRelayV2ActivationConfig(allocator: std.mem.Allocator, cfg: Config) TomlError!void {
    if (cfg.mesh.relay_v2_activation_epoch == 0) return;
    if (!cfg.mesh.require_secured or !cfg.mesh.require_signed_frames or
        cfg.mesh.trust_roots.len == 0 or
        cfg.mesh.trust_roots.len + 1 > relay_v2_event_log.default_max_confirmed_nodes_per_row or
        cfg.mesh.relay_v2_roster.len < 2 or cfg.mesh.relay_v2_roster.len > 4096)
        return error.ParseError;

    var derived_local: ?node_identity.NodeIdentity = null;
    defer if (derived_local) |*local| local.deinit();
    const local_key: [32]u8 = if (cfg.node.secret_key) |configured_seed| blk: {
        derived_local = node_identity.fromConfig(configured_seed, cfg.mesh.realm) catch
            return error.ParseError;
        const derived_key = derived_local.?.sign_kp.public_key;
        if (cfg.node.public_key) |encoded| {
            const expected = relay_v2_activation.decodePublicKey(encoded) catch return error.ParseError;
            if (!std.crypto.timing_safe.eql([32]u8, expected, derived_key))
                return error.ParseError;
        }
        break :blk derived_key;
    } else relay_v2_activation.decodePublicKey(cfg.node.public_key orelse return error.ParseError) catch
        return error.ParseError;

    var roster = relay_v2_activation.canonicalizeRoster(allocator, cfg.mesh.relay_v2_roster) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ParseError,
    };
    defer roster.deinit();
    if (!roster.contains(local_key)) return error.ParseError;
    relay_v2_activation.validate(.{
        .mode = cfg.mesh.relay_v2_authoring,
        .activation_epoch = cfg.mesh.relay_v2_activation_epoch,
        .roster_digest = roster.digest,
    }) catch return error.ParseError;

    const direct_nodes = try allocator.alloc(u64, cfg.mesh.trust_roots.len + 1);
    defer allocator.free(direct_nodes);
    direct_nodes[0] = node_short_id.shortId(node_identity.nodeIdFromPublicKey(local_key));
    for (cfg.mesh.trust_roots, direct_nodes[1..]) |encoded, *short_id| {
        const key = relay_v2_activation.decodePublicKey(encoded) catch return error.ParseError;
        if (!roster.contains(key)) return error.ParseError;
        short_id.* = node_short_id.shortId(node_identity.nodeIdFromPublicKey(key));
    }
    std.mem.sort(u64, direct_nodes, {}, std.sort.asc(u64));
    for (direct_nodes[1..], direct_nodes[0 .. direct_nodes.len - 1]) |node, prior| {
        if (node == prior) return error.ParseError;
    }
}

fn retiredFenceDigest(raw: []const u8) TomlError!retired_fences.Digest {
    if (raw.len != 64) return error.ParseError;
    for (raw) |byte| if (!std.ascii.isDigit(byte) and !(byte >= 'a' and byte <= 'f')) return error.ParseError;
    var result: retired_fences.Digest = undefined;
    _ = std.fmt.hexToBytes(&result, raw) catch return error.ParseError;
    return result;
}

fn parseRetiredFenceGrants(allocator: std.mem.Allocator, items: []const toml.Value) TomlError![]retired_fences.Grant {
    if (items.len > retired_fences.max_grants) return error.ParseError;
    const raw = try allocator.alloc(retired_fences.Grant, items.len);
    defer allocator.free(raw);
    for (items, raw) |*item, *grant| {
        if (item.* != .table or item.table.count() != 3) return error.ParseError;
        grant.* = .{
            .group_key = try retiredFenceDigest(item.getString("group_key") orelse return error.ParseError),
            .issuer_key = try retiredFenceDigest(item.getString("issuer_key") orelse return error.ParseError),
            .fact_digest = try retiredFenceDigest(item.getString("fact_digest") orelse return error.ParseError),
        };
    }
    return retired_fences.canonicalize(allocator, raw) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ParseError,
    };
}

const retired_fence_config_fixture =
    "[node]\nid=1\n[listen]\nirc=6680\n" ++
    "[[mesh.retired_session_group_fences]]\ngroup_key=\"" ++ "2222222222222222222222222222222222222222222222222222222222222222" ++ "\"\nissuer_key=\"" ++ "3333333333333333333333333333333333333333333333333333333333333333" ++ "\"\nfact_digest=\"" ++ "4444444444444444444444444444444444444444444444444444444444444444" ++ "\"\n" ++
    "[[mesh.retired_session_group_fences]]\ngroup_key=\"" ++ "1111111111111111111111111111111111111111111111111111111111111111" ++ "\"\nissuer_key=\"" ++ "3333333333333333333333333333333333333333333333333333333333333333" ++ "\"\nfact_digest=\"" ++ "5555555555555555555555555555555555555555555555555555555555555555" ++ "\"\n";

test "wipeSecretBytes zeroes credential bytes" {
    var buf = "cloak-secret-value!!".*;
    wipeSecretBytes(&buf);
    for (buf) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "retired session fence config owns canonical grants and rejects ambiguous authority" {
    const allocator = std.testing.allocator;
    var parsed = try parseToml(allocator, retired_fence_config_fixture, .{});
    defer parsed.deinit(allocator);
    const grants = parsed.mesh.retired_session_group_fences;
    try std.testing.expectEqual(@as(usize, 2), grants.len);
    try std.testing.expectEqual(@as(u8, 0x11), grants[0].group_key[0]);
    try std.testing.expectEqual(@as(u8, 0x22), grants[1].group_key[0]);
    try retired_fences.validateCanonical(grants);
    for ([_][]const u8{
        "[node]\nid=1\n[listen]\nirc=6680\n[mesh]\nretired_session_group_fences=\"ignored\"\n",
        "[node]\nid=1\n[listen]\nirc=6680\n[mesh]\nretired_session_group_fences=[1]\n",
        "[node]\nid=1\n[listen]\nirc=6680\n[[mesh.retired_session_group_fences]]\ngroup_key=\"bad\"\n",
        retired_fence_config_fixture ++ "unknown_authority=true\n",
        "[node]\nid=1\n[listen]\nirc=6680\n[[mesh.retired_session_group_fences]]\ngroup_key=\"" ++ "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" ++ "\"\nissuer_key=\"" ++ "3333333333333333333333333333333333333333333333333333333333333333" ++ "\"\nfact_digest=\"" ++ "4444444444444444444444444444444444444444444444444444444444444444" ++ "\"\n",
        "[node]\nid=1\n[listen]\nirc=6680\n[[mesh.retired_session_group_fences]]\ngroup_key=\"" ++ "0000000000000000000000000000000000000000000000000000000000000000" ++ "\"\nissuer_key=\"" ++ "3333333333333333333333333333333333333333333333333333333333333333" ++ "\"\nfact_digest=\"" ++ "4444444444444444444444444444444444444444444444444444444444444444" ++ "\"\n",
    }) |invalid| try std.testing.expectError(error.ParseError, parseToml(allocator, invalid, .{}));
    const duplicate: [retired_fences.max_grants + 1]toml.Value = @splat(.{ .integer = 0 });
    try std.testing.expectError(error.ParseError, parseRetiredFenceGrants(allocator, &duplicate));
    const same = "[[mesh.retired_session_group_fences]]\ngroup_key=\"" ++ "1111111111111111111111111111111111111111111111111111111111111111" ++ "\"\nissuer_key=\"" ++ "3333333333333333333333333333333333333333333333333333333333333333" ++ "\"\nfact_digest=\"" ++ "5555555555555555555555555555555555555555555555555555555555555555" ++ "\"\n";
    try std.testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n" ++ same ++ same, .{}));
}

test "retired session fence config allocation failures release policy and retry" {
    const Exercise = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var parsed = try parseToml(allocator, retired_fence_config_fixture, .{});
            defer parsed.deinit(allocator);
            try retired_fences.validateCanonical(parsed.mesh.retired_session_group_fences);
            try std.testing.expectEqual(@as(usize, 2), parsed.mesh.retired_session_group_fences.len);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Exercise.run, .{});
}

test "retired session fence maximum export fits shared config source budget" {
    const allocator = std.testing.allocator;
    var text = std.Io.Writer.Allocating.init(allocator);
    defer text.deinit();
    try text.writer.writeAll("[node]\nid=1\n[listen]\nirc=6680\n");
    for (0..retired_fences.max_grants) |index| {
        var group: [32]u8 = @splat(1);
        std.mem.writeInt(u32, group[0..4], @intCast(index + 1), .big);
        const encoded = std.fmt.bytesToHex(group, .lower);
        try text.writer.print("[[mesh.retired_session_group_fences]]\ngroup_key = \"{s}\"\nissuer_key = \"3333333333333333333333333333333333333333333333333333333333333333\"\nfact_digest = \"4444444444444444444444444444444444444444444444444444444444444444\"\n\n", .{encoded});
    }
    // Leave room for all 4096 active-roster key strings and field delimiters.
    try std.testing.expect(text.written().len > 1 << 20);
    try std.testing.expect(text.written().len + 4096 * 67 + 256 < max_config_bytes);
    var parsed = try parseToml(allocator, text.written(), .{});
    defer parsed.deinit(allocator);
    try std.testing.expectEqual(retired_fences.max_grants, parsed.mesh.retired_session_group_fences.len);
    const oversized = try allocator.alloc(u8, max_config_bytes + 1);
    defer allocator.free(oversized);
    @memset(oversized, ' ');
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.ParseError, parseToml(failing.allocator(), oversized, .{}));
}

test "sqpoll idle configuration is strict bounded and defaults to the measured burst profile" {
    const allocator = std.testing.allocator;
    const base = "[node]\nid=1\n[listen]\nirc=6680\n[io]\n";
    var defaults = try parseToml(allocator, base, .{});
    defer defaults.deinit(allocator);
    try std.testing.expect(!defaults.io.sqpoll);
    try std.testing.expectEqual(@as(u32, 10), defaults.io.sqpoll_idle_ms);
    for ([_]u32{ 1, 10, 1000, 60_000 }) |idle| {
        const text = try std.fmt.allocPrint(allocator, "{s}sqpoll=true\nsqpoll_idle_ms={d}\n", .{ base, idle });
        defer allocator.free(text);
        var parsed = try parseToml(allocator, text, .{});
        defer parsed.deinit(allocator);
        try std.testing.expect(parsed.io.sqpoll);
        try std.testing.expectEqual(idle, parsed.io.sqpoll_idle_ms);
    }
    for ([_][]const u8{ "0", "-1", "60001", "true", "\"10\"", "1.5" }) |invalid| {
        const text = try std.fmt.allocPrint(allocator, "{s}sqpoll_idle_ms={s}\n", .{ base, invalid });
        defer allocator.free(text);
        try std.testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }
}

fn parseMeshS2sConfig(doc: toml.Document, cfg: *s2s_peer_mod.Config) TomlError!void {
    cfg.routes.max_nicks = @intCast(try uintField(doc, "mesh.routing.max_nicks", cfg.routes.max_nicks, 64, 10_000_000));
    cfg.routes.max_channels = @intCast(try uintField(doc, "mesh.routing.max_channels", cfg.routes.max_channels, 16, 1_000_000));
    cfg.routes.max_nodes_per_channel = @intCast(try uintField(doc, "mesh.routing.max_nodes_per_channel", cfg.routes.max_nodes_per_channel, 4, 4096));
    cfg.routes.max_name_len = @intCast(try uintField(doc, "mesh.routing.max_name_len", cfg.routes.max_name_len, 16, 256));
    cfg.registry.max_nodes = @intCast(try uintField(doc, "mesh.routing.max_servers", cfg.registry.max_nodes, 8, 65536));
    cfg.registry.max_name_len = @intCast(try uintField(doc, "mesh.routing.max_server_name_len", cfg.registry.max_name_len, 16, 255));
    cfg.registry.max_description_len = @intCast(try uintField(doc, "mesh.routing.max_server_desc_len", cfg.registry.max_description_len, 32, 1024));

    cfg.link.gossip_config.fanout = @intCast(try uintField(doc, "mesh.gossip.round_fanout", cfg.link.gossip_config.fanout, 1, 64));
    cfg.link.gossip_config.max_member_deltas = @intCast(try uintField(doc, "mesh.gossip.max_member_deltas", cfg.link.gossip_config.max_member_deltas, 1, 1024));
    cfg.link.gossip_config.max_suspicions = @intCast(try uintField(doc, "mesh.gossip.max_suspicions", cfg.link.gossip_config.max_suspicions, 1, 1024));
    cfg.link.view_config.active_capacity = @intCast(try uintField(doc, "mesh.gossip.view_active_capacity", cfg.link.view_config.active_capacity, 2, 64));
    cfg.link.view_config.passive_capacity = @intCast(try uintField(doc, "mesh.gossip.view_passive_capacity", cfg.link.view_config.passive_capacity, cfg.link.view_config.active_capacity + 1, 4096));
    cfg.link.view_config.shuffle_active_count = @intCast(try uintField(doc, "mesh.gossip.view_shuffle_active", cfg.link.view_config.shuffle_active_count, 0, cfg.link.view_config.active_capacity));
    cfg.link.view_config.shuffle_passive_count = @intCast(try uintField(doc, "mesh.gossip.view_shuffle_passive", cfg.link.view_config.shuffle_passive_count, 0, cfg.link.view_config.passive_capacity));

    // Ripple (witnessed failure detection): [mesh.ripple] only.
    cfg.link.ripple_config.suspicion_timeout_ms = @intCast(try uintField(doc, "mesh.ripple.suspicion_timeout_ms", @as(u64, @intCast(cfg.link.ripple_config.suspicion_timeout_ms)), 0, 120_000));
    // Floor of 2: a single accuser must never bury a peer (see gossip_round.zig
    // RippleConfig.sanitized). Reject a configured quorum of 0/1 at parse time.
    cfg.link.ripple_config.witness_quorum = @intCast(try uintField(doc, "mesh.ripple.witness_quorum", cfg.link.ripple_config.witness_quorum, 2, 16));

    cfg.link.peer_link_config.send_credit = @intCast(try uintField(doc, "mesh.link.send_credit_bytes", cfg.link.peer_link_config.send_credit, 4096, 16_777_216));
    cfg.link.peer_link_config.replay_window = try uintField(doc, "mesh.link.replay_window", cfg.link.peer_link_config.replay_window, 8, 4096);
    cfg.link.peer_link_config.handshake_timeout_ms = try uintField(doc, "mesh.link.handshake_timeout_ms", cfg.link.peer_link_config.handshake_timeout_ms, 1000, 120_000);
    cfg.link.peer_link_config.heartbeat_interval_ms = try uintField(doc, "mesh.link.heartbeat_interval_ms", cfg.link.peer_link_config.heartbeat_interval_ms, 1000, 120_000);
    cfg.link.peer_link_config.idle_timeout_ms = try uintField(doc, "mesh.link.idle_timeout_ms", cfg.link.peer_link_config.idle_timeout_ms, 5000, 600_000);
    cfg.link.peer_link_config.drain_timeout_ms = try uintField(doc, "mesh.link.drain_timeout_ms", cfg.link.peer_link_config.drain_timeout_ms, 500, 60_000);
    cfg.link.gossip_interval_ms = try uintField(doc, "mesh.link.gossip_interval_ms", cfg.link.gossip_interval_ms, 100, 60_000);
    cfg.link.repair_interval_ms = try uintField(doc, "mesh.link.repair_interval_ms", cfg.link.repair_interval_ms, 200, 120_000);
    cfg.link.gossip_config.fanout = @intCast(try uintField(doc, "mesh.link.gossip_fanout", cfg.link.gossip_config.fanout, 1, 64));
    cfg.link.view_config.active_capacity = @intCast(try uintField(doc, "mesh.link.view_active_capacity", cfg.link.view_config.active_capacity, 2, 64));
    cfg.link.view_config.passive_capacity = @intCast(try uintField(doc, "mesh.link.view_passive_capacity", cfg.link.view_config.passive_capacity, cfg.link.view_config.active_capacity + 1, 4096));
    cfg.link.burst_limits.max_burst_bytes = @intCast(try uintField(doc, "mesh.link.burst_max_bytes", cfg.link.burst_limits.max_burst_bytes, 4096, 16_777_216));
    cfg.link.burst_limits.max_records = @intCast(try uintField(doc, "mesh.link.burst_max_records", cfg.link.burst_limits.max_records, 16, 65536));

    if (cfg.link.view_config.passive_capacity <= cfg.link.view_config.active_capacity) return error.ParseError;
    if (cfg.link.view_config.shuffle_active_count + cfg.link.view_config.shuffle_passive_count == 0) return error.ParseError;
    if (cfg.link.view_config.shuffle_active_count > cfg.link.view_config.active_capacity) return error.ParseError;
    if (cfg.link.view_config.shuffle_passive_count > cfg.link.view_config.passive_capacity) return error.ParseError;
}

/// Integer that is either `0` (unset) or within `min..max`; non-integers fail.
fn resourceUint(doc: toml.Document, path: []const u8, current: u64, min: u64, max: u64) TomlError!u64 {
    if (doc.get(path)) |v| if (v.* != .integer) return error.ParseError;
    const v = try uintField(doc, path, current, 0, max);
    if (v != 0 and v < min) return error.ParseError;
    return v;
}

fn resourceKeyAllowed(key: []const u8, allowed: []const []const u8) bool {
    for (allowed) |name| if (std.mem.eql(u8, key, name)) return true;
    return false;
}

fn resourceBasisText(allocator: std.mem.Allocator, doc: toml.Document, path: []const u8) TomlError![]const u8 {
    const v = doc.get(path) orelse return "";
    if (v.* != .string or !resource_limits.validBasisText(v.string)) return error.ParseError;
    return try allocator.dupe(u8, v.string);
}

/// Project `[resources]` / `[resources.basis]`. Unknown keys, wrong types and
/// out-of-range values fail closed (a silently ignored limit is worse than a
/// refused boot). The basis is all-or-nothing and its text is owned copies;
/// `out` is only mutated once every field has parsed.
fn parseResources(allocator: std.mem.Allocator, doc: toml.Document, out: *resource_limits.Config) TomlError!void {
    const root = doc.get("resources") orelse return;
    if (root.* != .table) return error.ParseError;
    const keys = [_][]const u8{
        "memory_budget_bytes",      "per_client_memory_bytes", "cpu_max_shards", "net_ingress_bytes_per_sec",
        "net_egress_bytes_per_sec", "net_max_s2s_peers",       "fd_reserve",     "basis",
    };
    var it = root.table.iterator();
    while (it.next()) |entry| if (!resourceKeyAllowed(entry.key_ptr.*, &keys)) return error.ParseError;

    var next = out.*;
    next.memory_budget_bytes = try resourceUint(doc, "resources.memory_budget_bytes", next.memory_budget_bytes, 1 << 20, 1 << 50);
    next.per_client_memory_bytes = try resourceUint(doc, "resources.per_client_memory_bytes", next.per_client_memory_bytes, 1024, 1 << 30);
    next.cpu_max_shards = @intCast(try resourceUint(doc, "resources.cpu_max_shards", next.cpu_max_shards, 1, shard.max_shards));
    next.net_ingress_bytes_per_sec = try resourceUint(doc, "resources.net_ingress_bytes_per_sec", next.net_ingress_bytes_per_sec, 1, 1 << 40);
    next.net_egress_bytes_per_sec = try resourceUint(doc, "resources.net_egress_bytes_per_sec", next.net_egress_bytes_per_sec, 1, 1 << 40);
    next.net_max_s2s_peers = @intCast(try resourceUint(doc, "resources.net_max_s2s_peers", next.net_max_s2s_peers, 1, 65535));
    if (doc.get("resources.fd_reserve")) |v| if (v.* != .integer) return error.ParseError;
    next.fd_reserve = @intCast(try uintField(doc, "resources.fd_reserve", next.fd_reserve, 0, 65535));

    if (doc.get("resources.basis")) |bv| {
        if (bv.* != .table) return error.ParseError;
        const basis_keys = [_][]const u8{ "name", "harness", "revision", "measured_clients", "rss_per_client_bytes", "egress_bytes_per_sec_per_client" };
        var bit = bv.table.iterator();
        while (bit.next()) |entry| if (!resourceKeyAllowed(entry.key_ptr.*, &basis_keys)) return error.ParseError;
        var basis: resource_limits.BenchmarkBasis = .{};
        basis.measured_clients = @intCast(try resourceUint(doc, "resources.basis.measured_clients", 0, 1, 1_000_000));
        basis.rss_per_client_bytes = try resourceUint(doc, "resources.basis.rss_per_client_bytes", 0, 1, 1 << 30);
        basis.egress_bytes_per_sec_per_client = try resourceUint(doc, "resources.basis.egress_bytes_per_sec_per_client", 0, 1, 1 << 30);
        basis.name = try resourceBasisText(allocator, doc, "resources.basis.name");
        errdefer if (basis.name.len != 0) allocator.free(basis.name);
        basis.harness = try resourceBasisText(allocator, doc, "resources.basis.harness");
        errdefer if (basis.harness.len != 0) allocator.free(basis.harness);
        basis.revision = try resourceBasisText(allocator, doc, "resources.basis.revision");
        errdefer if (basis.revision.len != 0) allocator.free(basis.revision);
        resource_limits.checkBasis(basis) catch return error.ParseError;
        next.basis = basis;
    }
    out.* = next;
}

/// Largest accepted `[quota]` rate or burst. Far above any useful value and
/// small enough that the governor's GCRA arithmetic cannot overflow.
const quota_max_rate: u64 = 1 << 24;

/// Project `[quota]`. Unknown keys, wrong types, zero, negative and
/// out-of-range values fail closed with `error.quota`; `out` is only mutated
/// once every field has parsed. Cross-field rules are `config_boot`'s
/// `workloadQuotaError`.
fn parseQuota(doc: toml.Document, out: *workload_quota.Overrides) TomlError!void {
    const root = doc.get("quota") orelse return;
    if (root.* != .table) return error.quota;
    const info = @typeInfo(workload_quota.Overrides).@"struct";
    var it = root.table.iterator();
    keys: while (it.next()) |entry| {
        inline for (info.field_names) |name| if (std.mem.eql(u8, entry.key_ptr.*, name)) continue :keys;
        return error.quota;
    }
    var next: workload_quota.Overrides = .{};
    inline for (info.field_names, info.field_types) |name, T| {
        if (root.table.getPtr(name)) |v| {
            if (T == bool) {
                if (v.* != .boolean) return error.quota;
                @field(next, name) = v.boolean;
            } else {
                if (v.* != .integer or v.integer < 1) return error.quota;
                const Int = @typeInfo(T).optional.child;
                const max: u64 = if (Int == u32) workload_quota.max_pool_capacity else quota_max_rate;
                if (@as(u64, @intCast(v.integer)) > max) return error.quota;
                @field(next, name) = @intCast(v.integer);
            }
        }
    }
    out.* = next;
}

fn uintField(doc: toml.Document, path: []const u8, current: u64, min: u64, max: u64) TomlError!u64 {
    const v = doc.getInt(path) orelse return current;
    if (v < 0) return error.ParseError;
    const u: u64 = @intCast(v);
    if (u < min or u > max) return error.ParseError;
    return u;
}

fn floatField(doc: toml.Document, path: []const u8, current: f64, min: f64, max: f64) TomlError!f64 {
    const v = doc.getFloat(path) orelse return current;
    if (v < min or v > max) return error.ParseError;
    return v;
}

/// Parse a duration string ("500ms" | "30s" | "5m" | "2h") into milliseconds.
fn durationMs(text: []const u8) TomlError!u64 {
    const units = [_]struct { suffix: []const u8, scale: u64 }{
        .{ .suffix = "ms", .scale = 1 },
        .{ .suffix = "s", .scale = 1000 },
        .{ .suffix = "m", .scale = 60_000 },
        .{ .suffix = "h", .scale = 3_600_000 },
    };
    for (units) |unit| {
        if (std.mem.endsWith(u8, text, unit.suffix)) {
            const digits = text[0 .. text.len - unit.suffix.len];
            const n = std.fmt.parseInt(u64, digits, 10) catch return error.ParseError;
            if (n == 0 or n > std.math.maxInt(u64) / unit.scale) return error.ParseError;
            return n * unit.scale;
        }
    }
    return error.ParseError;
}

fn freeStringList(allocator: std.mem.Allocator, list: []const []const u8) void {
    for (list) |item| allocator.free(item);
    allocator.free(list);
}

/// Credential-bearing config strings are secure-zeroed before free.
/// Split out so the wipe is testable on caller memory before the free.
fn wipeSecretBytes(value: []const u8) void {
    std.crypto.secureZero(u8, @constCast(value));
}

fn freeSecret(allocator: std.mem.Allocator, value: []const u8) void {
    wipeSecretBytes(value);
    allocator.free(value);
}

/// Ports of listeners Helix can carry only when that listener already existed
/// in the predecessor. Zero means the listener is not configured. TLS counts
/// only when `[tls] enabled` is set: the struct default of 6697 is not itself
/// a listener.
pub const ListenerSet = struct {
    irc: u16 = 0,
    tls: u16 = 0,
    ws: u16 = 0,
    webtransport: u16 = 0,
    s2s: u16 = 0,
    media: u16 = 0,
    native_media: u16 = 0,

    pub fn eql(self: ListenerSet, other: ListenerSet) bool {
        return self.irc == other.irc and
            self.tls == other.tls and
            self.ws == other.ws and
            self.webtransport == other.webtransport and
            self.s2s == other.s2s and
            self.media == other.media and
            self.native_media == other.native_media;
    }
};

/// Shared by `--check-config --against` and the UPGRADE command. The operator
/// sees this before SIGUSR2; a later adopt is not how the refusal is discovered.
pub const cold_restart_required_reason: []const u8 = "cold restart required: adding or removing a configured listener has no Helix checkpoint";

pub fn listenerSetFromConfig(cfg: Config) ListenerSet {
    return .{
        .irc = cfg.listen.irc,
        .tls = if (cfg.tls.enabled) cfg.tls.port else 0,
        .ws = cfg.listen.ws,
        .webtransport = cfg.listen.webtransport,
        .s2s = cfg.listen.s2s,
        .media = cfg.listen.media,
        .native_media = cfg.listen.native_media,
    };
}

pub fn listenerChangeError(live: ListenerSet, proposed: ListenerSet) ?[]const u8 {
    if (live.eql(proposed)) return null;
    return cold_restart_required_reason;
}

/// How a change to one named config field can take effect (Q07).
/// `reloadable` is claimed only where a REHASH path applies the value live;
/// `restart_required` covers the `ListenerSet` ports (see
/// `listenerChangeError`) plus node identity / mesh realm, which REHASH
/// refuses as cold maintenance; `startup_only` covers values consumed only
/// while constructing the process at startup. Anything unlisted is
/// `startup_only`: fail-closed, never guessed reloadable.
pub const ConfigFieldClass = enum {
    reloadable,
    restart_required,
    startup_only,
};

const reloadable_config_fields = [_][]const u8{
    // `applyReloadedLimits` on REHASH: clone caps, nick delay, throttle, raid.
    "limits.max_clones_per_ip",
    "limits.max_clones_per_net",
    "limits.max_clones_per_ip_net",
    "limits.nick_delay",
    "limits.throttle_connects",
    "limits.throttle_window",
    "limits.raid_joins",
    "limits.raid_window",
    // Connection-class registry and oper bindings are rebuilt on REHASH.
    "class",
    "opers",
    // Wasm policy is repointed and plugins rescanned on REHASH.
    "wasm.plugin_dir",
    "wasm.max_plugin_bytes",
    "wasm.max_memory_bytes",
    "wasm.default_fuel",
    "wasm.allowed_caps",
    "wasm.allowed_intents",
    "wasm.registry",
    "wasm.revoked_blake3",
    "wasm.disabled_plugins",
    "wasm.allow_unpinned",
    // Cert material is re-read and swapped for new handshakes on REHASH.
    "tls.cert_path",
    "tls.key_path",
    "tls.dns_name",
    // Process-wide TLS knobs applied via `applyTlsProcessKnobs` on REHASH.
    "tls.mooring_max_meshpass_len",
    "tls.debug_log",
} ++ tls_sni_ech_reloadable_fields;

/// SNI certificates and ECH keys are re-read and swapped transactionally with
/// the default certificate on REHASH (ACME renewal reloads only the default
/// certificate). Native Windows keeps them
/// as static Helix-proof inputs, so there they still need a restart.
const tls_sni_ech_reloadable_fields: [if (builtin.os.tag == .windows) 0 else 2][]const u8 =
    if (builtin.os.tag == .windows) .{} else .{ "tls.sni", "tls.ech_keys" };

const restart_required_config_fields = [_][]const u8{
    // Every `ListenerSet` member: `listenerChangeError` above.
    "listen.host",
    "listen.irc",
    "listen.ws",
    "listen.webtransport",
    "listen.s2s",
    "listen.media",
    "listen.native_media",
    "tls.enabled",
    "tls.port",
    // REHASH refuses these as cold maintenance, keeping the current config.
    "node.id",
    "mesh.realm",
};

const startup_only_config_fields = [_][]const u8{
    // Group and proof settings are projected when the listeners start.
    "tls.require_hybrid_kex",
    "tls.pq_cert_file",
    "tls.pq_key_file",
    "tls.prefer_pq_cert",
    "tls.alpn",
    "tls.strict_alpn",
    "tls.groups",
    "tls.enable_tls12",
    "tls.request_client_cert",
    "tls.allow_mldsa_client_cert",
    "tls.early_data_max_size",
    "webtransport.early_data",
    // Opened by `main` at startup (and by each Helix successor).
    "logging.stderr_file",
    // The metrics listener is started once from the boot projection.
    "metrics.listen",
    "metrics.bind",
    // Cloak keys and cadence are derived/copied only at boot in `main`.
    "cloak.secret",
    "cloak.previous_secret",
    "cloak.suffix",
    "cloak.mode",
    "cloak.account_cloak",
    "cloak.anon_epoch_secs",
    // Reactor topology is fixed when the pool is spun up at startup.
    "limits.num_shards",
    // Resource limits are read once into the boot projection and admission state.
    "resources.memory_budget_bytes",
    "resources.per_client_memory_bytes",
    "resources.cpu_max_shards",
    "resources.net_ingress_bytes_per_sec",
    "resources.net_egress_bytes_per_sec",
    "resources.net_max_s2s_peers",
    "resources.fd_reserve",
    "resources.basis",
    // M12 governors are built once per reactor at startup.
    "quota",
    // OCG2 owns process-lifetime state; REHASH reports it restart-only.
    "oper_ocg2.enabled",
    "oper_ocg2.projection_enabled",
    "oper_ocg2.minting_enabled",
    // Network identity, mesh trust/authoring, IO reactor, history index bounds,
    // and experimental media transport are fixed at startup.
    "network.name",
    "network.server_name",
    "network.discoverable",
    "mesh.trust_roots",
    "mesh.pq_trust_roots",
    "mesh.relay_v2_authoring",
    "mesh.require_secured",
    "mesh.require_signed_frames",
    "mesh.require_pq_auth",
    "media.enabled",
    "media.dtls13",
    "media.max_participants",
    "io.ring_entries",
    "io.cqe_batch",
    "io.defer_taskrun",
    "io.sqpoll",
    "history.search.max_words",
    "history.search.max_ids_per_word",
    "history.search.max_token_bytes",
};

/// Every field with a proven classification, for change previews.
/// Fields absent from both documents are unchanged by definition.
pub const classified_config_fields: []const []const u8 = &reloadable_config_fields ++ &restart_required_config_fields ++ &startup_only_config_fields;

fn tomlValuesEqual(a: *const toml.Value, b: *const toml.Value, depth: usize) bool {
    if (depth > 4) return false;
    if (std.meta.activeTag(a.*) != std.meta.activeTag(b.*)) return false;
    return switch (a.*) {
        .string => |s| std.mem.eql(u8, s, b.string),
        .integer => |n| n == b.integer,
        .float => |f| f == b.float,
        .boolean => |v| v == b.boolean,
        .array => |items| blk: {
            if (items.len != b.array.len) break :blk false;
            for (items, b.array) |x, y| {
                if (!tomlValuesEqual(&x, &y, depth + 1)) break :blk false;
            }
            break :blk true;
        },
        .table => |*map| blk: {
            if (map.count() != b.table.count()) break :blk false;
            var it = map.iterator();
            while (it.next()) |entry| {
                const other = b.table.get(entry.key_ptr.*) orelse break :blk false;
                if (!tomlValuesEqual(entry.value_ptr, &other, depth + 1)) break :blk false;
            }
            break :blk true;
        },
    };
}

/// True when `field` differs between two parsed TOML documents (present in
/// one only, or with a different value). Values are never exposed.
pub fn configFieldChanged(base: *const toml.Document, proposed: *const toml.Document, field: []const u8) bool {
    const a = base.get(field);
    const b = proposed.get(field);
    if (a == null and b == null) return false;
    if (a == null or b == null) return true;
    return !tomlValuesEqual(a.?, b.?, 0);
}

/// Pure classification of a dotted TOML field name (exact, case-sensitive).
/// Unknown or unproven fields classify `startup_only`.
pub fn configFieldClass(field: []const u8) ConfigFieldClass {
    for (reloadable_config_fields) |name| {
        if (std.mem.eql(u8, field, name)) return .reloadable;
    }
    for (restart_required_config_fields) |name| {
        if (std.mem.eql(u8, field, name)) return .restart_required;
    }
    for (startup_only_config_fields) |name| {
        if (std.mem.eql(u8, field, name)) return .startup_only;
    }
    return .startup_only;
}

test "configFieldClass: provably reloadable fields classify reloadable" {
    // Applied live by the REHASH path: anti-abuse limits, connection
    // classes, oper bindings, Wasm policy, and TLS cert material.
    for ([_][]const u8{
        "limits.max_clones_per_ip",
        "limits.max_clones_per_net",
        "limits.max_clones_per_ip_net",
        "limits.nick_delay",
        "limits.throttle_connects",
        "limits.throttle_window",
        "limits.raid_joins",
        "limits.raid_window",
        "class",
        "opers",
        "wasm.plugin_dir",
        "wasm.max_plugin_bytes",
        "wasm.max_memory_bytes",
        "wasm.default_fuel",
        "wasm.allowed_caps",
        "wasm.allowed_intents",
        "wasm.registry",
        "wasm.revoked_blake3",
        "wasm.disabled_plugins",
        "wasm.allow_unpinned",
        "tls.cert_path",
        "tls.key_path",
        "tls.dns_name",
        "tls.mooring_max_meshpass_len",
        "tls.debug_log",
    }) |field| {
        try testing.expectEqual(ConfigFieldClass.reloadable, configFieldClass(field));
    }
}

test "configFieldClass: listener fields classify restart_required and agree with listenerChangeError" {
    for ([_][]const u8{
        "listen.host",
        "listen.irc",
        "listen.ws",
        "listen.webtransport",
        "listen.s2s",
        "listen.media",
        "listen.native_media",
        "tls.enabled",
        "tls.port",
        "node.id",
        "mesh.realm",
    }) |field| {
        try testing.expectEqual(ConfigFieldClass.restart_required, configFieldClass(field));
    }

    // Agreement: an unchanged set has no cold-restart reason, and every
    // ListenerSet member moved to a new port produces exactly that reason.
    const live_cfg = Config{ .listen = .{ .irc = 6667, .ws = 8080, .webtransport = 8443, .s2s = 6900, .media = 5000, .native_media = 5001 }, .tls = .{ .enabled = true, .port = 6697 } };
    const live = listenerSetFromConfig(live_cfg);
    try testing.expect(listenerChangeError(live, live) == null);
    var proposed_cfg = live_cfg;
    proposed_cfg.listen.irc = 6668;
    try testing.expectEqualStrings(cold_restart_required_reason, listenerChangeError(live, listenerSetFromConfig(proposed_cfg)).?);
    proposed_cfg = live_cfg;
    proposed_cfg.listen.ws = 8081;
    try testing.expect(listenerChangeError(live, listenerSetFromConfig(proposed_cfg)) != null);
    proposed_cfg = live_cfg;
    proposed_cfg.listen.webtransport = 8444;
    try testing.expect(listenerChangeError(live, listenerSetFromConfig(proposed_cfg)) != null);
    proposed_cfg = live_cfg;
    proposed_cfg.listen.s2s = 6901;
    try testing.expect(listenerChangeError(live, listenerSetFromConfig(proposed_cfg)) != null);
    proposed_cfg = live_cfg;
    proposed_cfg.listen.media = 5002;
    try testing.expect(listenerChangeError(live, listenerSetFromConfig(proposed_cfg)) != null);
    proposed_cfg = live_cfg;
    proposed_cfg.listen.native_media = 5003;
    try testing.expect(listenerChangeError(live, listenerSetFromConfig(proposed_cfg)) != null);
    proposed_cfg = live_cfg;
    proposed_cfg.tls.port = 6698;
    try testing.expect(listenerChangeError(live, listenerSetFromConfig(proposed_cfg)) != null);
    proposed_cfg = live_cfg;
    proposed_cfg.tls.enabled = false;
    try testing.expect(listenerChangeError(live, listenerSetFromConfig(proposed_cfg)) != null);
}

test "configFieldClass: startup-consumed fields classify startup_only" {
    for ([_][]const u8{
        "logging.stderr_file",
        "metrics.listen",
        "metrics.bind",
        "cloak.secret",
        "cloak.previous_secret",
        "cloak.suffix",
        "cloak.mode",
        "cloak.account_cloak",
        "cloak.anon_epoch_secs",
        "limits.num_shards",
        "oper_ocg2.enabled",
        "oper_ocg2.projection_enabled",
        "oper_ocg2.minting_enabled",
    }) |field| {
        try testing.expectEqual(ConfigFieldClass.startup_only, configFieldClass(field));
    }
}

test "configFieldClass: unknown and unproven fields fail closed to startup_only" {
    for ([_][]const u8{
        "",
        "nope",
        "limits.max_clients",
        "network.name",
        "tls.enable_resumption",
        "listen.ws_plain",
        "limits.max_clones_per_ip.extra",
        "TLS.CERT_PATH",
    }) |field| {
        try testing.expectEqual(ConfigFieldClass.startup_only, configFieldClass(field));
    }
}

test "configFieldChanged: detects value, presence, and table changes only" {
    const allocator = testing.allocator;
    var base = try toml.parse(allocator, "[limits]\nnick_delay = 5\n[cloak]\nsecret = \"a\"\n");
    defer base.deinit(allocator);
    var same = try toml.parse(allocator, "[limits]\nnick_delay = 5\n[cloak]\nsecret = \"a\"\n");
    defer same.deinit(allocator);
    var changed = try toml.parse(allocator, "[limits]\nnick_delay = 9\n[cloak]\nsecret = \"a\"\n[tls]\ncert_path = \"/tmp/c.pem\"\n");
    defer changed.deinit(allocator);
    try testing.expect(!configFieldChanged(&base, &same, "limits.nick_delay"));
    try testing.expect(!configFieldChanged(&base, &same, "cloak.secret"));
    try testing.expect(configFieldChanged(&base, &changed, "limits.nick_delay"));
    try testing.expect(!configFieldChanged(&base, &changed, "cloak.secret"));
    try testing.expect(configFieldChanged(&base, &changed, "tls.cert_path"));
    try testing.expect(!configFieldChanged(&base, &changed, "listen.irc"));
    try testing.expect(classified_config_fields.len >= reloadable_config_fields.len);
    for (classified_config_fields, 0..) |field, i| {
        for (classified_config_fields[i + 1 ..]) |other| {
            try testing.expect(!std.mem.eql(u8, field, other));
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "parseToml: core sections project onto Config" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 42
        \\
        \\[listen]
        \\host = "10.0.0.5"
        \\irc = 6700
        \\s2s = 7700
        \\
        \\[limits]
        \\max_clients = 2048
        \\handshake_timeout = "15s"
        \\ping_interval = "90s"
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u64, 42), cfg.node.id);
    try testing.expectEqualStrings("10.0.0.5", cfg.listen.host);
    try testing.expectEqual(@as(u16, 6700), cfg.listen.irc);
    try testing.expectEqual(@as(u16, 7700), cfg.listen.s2s);
    try testing.expectEqual(@as(u31, 2048), cfg.limits.max_clients);
    try testing.expectEqual(@as(u64, 15_000), cfg.limits.handshake_timeout_ms);
    try testing.expectEqual(@as(u64, 90_000), cfg.limits.ping_interval_ms);
    // Unspecified optional fields keep their defaults.
    try testing.expectEqual(@as(u64, 60_000), cfg.limits.ping_timeout_ms);
    try testing.expectEqualStrings("local", cfg.mesh.realm);
}

test "parseToml: [limits] keylen round-trips and rejects out-of-range" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[limits]
        \\keylen = 40
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u32, 40), cfg.limits.keylen);

    // Absent key keeps the default.
    var dflt = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{});
    defer dflt.deinit(allocator);
    try testing.expectEqual(@as(u32, 64), dflt.limits.keylen);

    // Parse boundaries accept: 1 (min) and 64 (the parser's key ceiling).
    var lo = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[limits]\nkeylen=1\n", .{});
    defer lo.deinit(allocator);
    try testing.expectEqual(@as(u32, 1), lo.limits.keylen);
    var hi = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[limits]\nkeylen=64\n", .{});
    defer hi.deinit(allocator);
    try testing.expectEqual(@as(u32, 64), hi.limits.keylen);

    // 0 (below min) and 65 (above the parser's 64-byte ceiling) both fail closed.
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[limits]\nkeylen=0\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[limits]\nkeylen=65\n", .{}));
}

test "GAP-O3 trace file is the operator path" {
    const allocator = testing.allocator;
    var cfg = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[trace]\nfile = \"/var/lib/onyx/flight.log\"\n", .{});
    defer cfg.deinit(allocator);
    try testing.expectEqualStrings("/var/lib/onyx/flight.log", cfg.trace.file.?);

    var absent = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{});
    defer absent.deinit(allocator);
    try testing.expect(absent.trace.file == null);
}

test "parseToml: backup section projects directory and cadence" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[backup]
        \\dir = "/var/backups/onyx"
        \\interval = "12h"
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqualStrings("/var/backups/onyx", cfg.backup.dir);
    try testing.expectEqual(@as(i64, 12 * 60 * 60 * 1000), cfg.backup.interval_ms);
}

test "parseToml: network discoverable defaults private and parses opt-in" {
    const allocator = testing.allocator;

    var dflt = try parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\
    , .{});
    defer dflt.deinit(allocator);
    try testing.expect(!dflt.network.discoverable);

    var public = try parseToml(allocator,
        \\[node]
        \\id = 1
        \\[network]
        \\discoverable = true
        \\[listen]
        \\irc = 6680
        \\
    , .{});
    defer public.deinit(allocator);
    try testing.expect(public.network.discoverable);
}

test "parseToml: network name defaults to Onyx and parses an override" {
    const allocator = testing.allocator;

    // No [network] name -> the built-in public network-name default (Onyx),
    // which feeds ISUPPORT NETWORK= and the 001 RPL_WELCOME burst via
    // config_boot -> setNetworkName at boot.
    var dflt = try parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\
    , .{});
    defer dflt.deinit(allocator);
    try testing.expectEqualStrings("Onyx", dflt.network.name);

    // An explicit [network] name overrides the default verbatim.
    var named = try parseToml(allocator,
        \\[node]
        \\id = 1
        \\[network]
        \\name = "Acme"
        \\[listen]
        \\irc = 6680
        \\
    , .{});
    defer named.deinit(allocator);
    try testing.expectEqualStrings("Acme", named.network.name);
}

test "parseToml: wasm allowed_caps parses hostcall policy and rejects unknown tokens" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[wasm]
        \\allowed_caps = ["reply", "STORE", "hooks", "net:outbound"]
        \\allowed_intents = ["message-content"]
        \\registry = [{ name = "guard", blake3 = "0000000000000000000000000000000000000000000000000000000000000000", tier = "verified", publisher = "1111111111111111111111111111111111111111111111111111111111111111", signature = "22222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222" }]
        \\revoked_blake3 = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
        \\disabled_plugins = ["bad", "bridge-discord.wasm"]
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.wasm.allowed_caps.has(.reply));
    try testing.expect(cfg.wasm.allowed_caps.has(.store));
    try testing.expect(cfg.wasm.allowed_caps.has(.hooks));
    try testing.expect(cfg.wasm.allowed_caps.has(.net_outbound));
    try testing.expect(!cfg.wasm.allowed_caps.has(.time));
    try testing.expect(cfg.wasm.allowed_intents.has(.message_content));
    try testing.expectEqual(@as(usize, 1), cfg.wasm.registry.len);
    try testing.expectEqualStrings("guard", cfg.wasm.registry[0].name);
    try testing.expectEqual(wasm_bridge.TrustTier.verified, cfg.wasm.registry[0].tier);
    try testing.expect(cfg.wasm.registry[0].publisher != null);
    try testing.expect(cfg.wasm.registry[0].signature != null);
    try testing.expectEqual(@as(u8, 0x11), cfg.wasm.registry[0].publisher.?[0]);
    try testing.expectEqual(@as(u8, 0x22), cfg.wasm.registry[0].signature.?[0]);
    try testing.expectEqual(@as(usize, 1), cfg.wasm.revoked_blake3.len);
    try testing.expectEqual(@as(u8, 0xaa), cfg.wasm.revoked_blake3[0][0]);
    try testing.expectEqual(@as(usize, 2), cfg.wasm.disabled_plugins.len);
    try testing.expectEqualStrings("bad", cfg.wasm.disabled_plugins[0]);
    try testing.expectEqualStrings("bridge-discord.wasm", cfg.wasm.disabled_plugins[1]);

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[wasm]
        \\allowed_caps = ["reply", "net:inbound"]
        \\
    , .{}));

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[wasm]
        \\allowed_intents = ["plaintext"]
        \\
    , .{}));

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[wasm]
        \\revoked_blake3 = ["aa"]
        \\
    , .{}));

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[wasm]
        \\registry = [{ name = "guard", blake3 = "0000000000000000000000000000000000000000000000000000000000000000", publisher = "1111111111111111111111111111111111111111111111111111111111111111" }]
        \\
    , .{}));
}

test "parseToml: [[opers]] array-of-tables + trust_roots list" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[mesh]
        \\realm = "ircxnet"
        \\mesh_pass = "shared-secret"
        \\trust_roots = ["root-a", "root-b"]
        \\admission_token = "aabbcc"
        \\admission_roots = ["signer-a", "signer-b"]
        \\admission_min_revocation_epoch = 7
        \\connect = ["ircx.us:6900", "[::1]:7900"]
        \\[[opers]]
        \\account = "admin"
        \\class = "netadmin"
        \\[[opers]]
        \\account = "helper"
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqualStrings("ircxnet", cfg.mesh.realm);
    try testing.expectEqualStrings("shared-secret", cfg.mesh.mesh_pass.?);
    try testing.expectEqual(@as(usize, 2), cfg.mesh.trust_roots.len);
    try testing.expectEqualStrings("root-b", cfg.mesh.trust_roots[1]);
    try testing.expectEqualStrings("aabbcc", cfg.mesh.admission_token.?);
    try testing.expectEqual(@as(usize, 2), cfg.mesh.admission_roots.len);
    try testing.expectEqualStrings("signer-b", cfg.mesh.admission_roots[1]);
    try testing.expectEqual(@as(u64, 7), cfg.mesh.admission_min_revocation_epoch);
    try testing.expectEqual(@as(usize, 2), cfg.mesh.connect.len);
    try testing.expectEqualStrings("ircx.us:6900", cfg.mesh.connect[0]);
    try testing.expectEqualStrings("[::1]:7900", cfg.mesh.connect[1]);
    try testing.expectEqual(@as(usize, 2), cfg.opers.len);
    try testing.expectEqualStrings("admin", cfg.opers[0].account);
    try testing.expectEqualStrings("netadmin", cfg.opers[0].class);
    try testing.expectEqualStrings("helper", cfg.opers[1].account);
    try testing.expectEqualStrings("", cfg.opers[1].class);
}

test "parseToml: [[opers]] certfp accepts a single string or an array" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[[opers]]
        \\account = "single"
        \\class = "admin"
        \\certfp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        \\[[opers]]
        \\account = "multi"
        \\class = "admin"
        \\certfp = ["aaaa", "bbbb"]
        \\[[opers]]
        \\account = "none"
        \\class = "admin"
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(usize, 3), cfg.opers.len);
    // Single string -> one-element list.
    try testing.expectEqual(@as(usize, 1), cfg.opers[0].certfp.len);
    try testing.expectEqualStrings("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", cfg.opers[0].certfp[0]);
    // Array -> multi-element list (owned verbatim; validation is at seed time).
    try testing.expectEqual(@as(usize, 2), cfg.opers[1].certfp.len);
    try testing.expectEqualStrings("aaaa", cfg.opers[1].certfp[0]);
    try testing.expectEqualStrings("bbbb", cfg.opers[1].certfp[1]);
    // Omitted -> empty (default), no allocation.
    try testing.expectEqual(@as(usize, 0), cfg.opers[2].certfp.len);
}

test "parseToml: [dnsbl] enabled + zones + action project onto Config" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[dnsbl]
        \\enabled = true
        \\zones = ["zen.spamhaus.org", "dnsbl.dronebl.org"]
        \\action = "ward"
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.dnsbl.enabled);
    try testing.expectEqual(@as(usize, 2), cfg.dnsbl.zones.len);
    try testing.expectEqualStrings("zen.spamhaus.org", cfg.dnsbl.zones[0]);
    try testing.expectEqualStrings("dnsbl.dronebl.org", cfg.dnsbl.zones[1]);
    try testing.expect(cfg.dnsbl.ward); // action = "ward"
}

test "parseToml: [dnsbl] defaults are disabled, no zones, refuse" {
    const allocator = testing.allocator;
    var cfg = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer cfg.deinit(allocator);
    try testing.expect(!cfg.dnsbl.enabled);
    try testing.expectEqual(@as(usize, 0), cfg.dnsbl.zones.len);
    try testing.expect(!cfg.dnsbl.ward);
}

test "parseToml: listen proxy protocol and SASL enabled gate project" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\proxy_protocol = true
        \\trusted_proxies = ["127.0.0.1", "::1"]
        \\[sasl]
        \\enabled = false
        \\realm = "ircxnet"
        \\account_db = "accounts.oro"
        \\allow_anonymous = true
        \\oauth_issuer = "https://issuer.example"
        \\oauth_audience = "onyx"
        \\oauth_account_claim = "preferred_username"
        \\oauth_hmac_key = "test-secret"
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.listen.proxy_protocol);
    try testing.expectEqual(@as(usize, 2), cfg.listen.trusted_proxies.len);
    try testing.expectEqualStrings("127.0.0.1", cfg.listen.trusted_proxies[0]);
    try testing.expect(!cfg.sasl.enabled);
    try testing.expect(cfg.sasl.enabled_explicit);
    try testing.expect(cfg.sasl.allow_anonymous);
    try testing.expectEqualStrings("ircxnet", cfg.sasl.realm.?);
    try testing.expectEqualStrings("accounts.oro", cfg.sasl.account_db.?);
    try testing.expectEqualStrings("https://issuer.example", cfg.sasl.oauth_issuer.?);
    try testing.expectEqualStrings("onyx", cfg.sasl.oauth_audience.?);
    try testing.expectEqualStrings("preferred_username", cfg.sasl.oauth_account_claim.?);
    try testing.expectEqualStrings("test-secret", cfg.sasl.oauth_hmac_key.?);

    var omitted = try parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\
    , .{});
    defer omitted.deinit(allocator);
    try testing.expect(!omitted.sasl.enabled_explicit);
    try testing.expect(!omitted.sasl.allow_anonymous);
    try testing.expect(!omitted.sasl.oauth_auto_provision);
    try testing.expect(omitted.sasl.oauth_account_claim == null);
}

test "parseToml: filehost section defaults off and round-trips every key" {
    const allocator = testing.allocator;
    var omitted = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{});
    defer omitted.deinit(allocator);
    try testing.expect(!omitted.filehost.enabled);
    try testing.expect(omitted.filehost.dir == null);
    try testing.expectEqual(@as(u32, 512 * 1024), omitted.filehost.max_body);

    var cfg = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[filehost]\nenabled=true\nlisten=9150\nbind=\"10.0.0.2\"\ndir=\"art\"\npublic_url_base=\"https://a.example\"\nmax_body=1024\naccount_quota_bytes=2048\ntotal_quota_bytes=4096\nticket_ttl_secs=30\n", .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.filehost.enabled);
    try testing.expectEqual(@as(u16, 9150), cfg.filehost.listen);
    try testing.expectEqualStrings("10.0.0.2", cfg.filehost.bind.?);
    try testing.expectEqualStrings("art", cfg.filehost.dir.?);
    try testing.expectEqualStrings("https://a.example", cfg.filehost.public_url_base.?);
    try testing.expectEqual(@as(u32, 1024), cfg.filehost.max_body);
    try testing.expectEqual(@as(u64, 2048), cfg.filehost.account_quota_bytes);
    try testing.expectEqual(@as(u64, 4096), cfg.filehost.total_quota_bytes);
    try testing.expectEqual(@as(u32, 30), cfg.filehost.ticket_ttl_secs);
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[filehost]\nticket_ttl_secs=1\n", .{}));
}

test "GAP-O11 outbound webhook private targets default off and parse on" {
    const allocator = testing.allocator;
    var omitted = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{});
    defer omitted.deinit(allocator);
    try testing.expect(!omitted.webhook.allow_private_targets);
    try testing.expect(!omitted.webhook.enabled);

    var allowed = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[webhook]\nallow_private_targets=true\n", .{});
    defer allowed.deinit(allocator);
    try testing.expect(allowed.webhook.allow_private_targets);
    try testing.expect(!allowed.webhook.enabled);
}

test "GAP-O9 two-person rule defaults off and parses on" {
    const allocator = testing.allocator;
    var omitted = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{});
    defer omitted.deinit(allocator);
    try testing.expect(!omitted.oper.two_person_rule);

    var enabled = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[oper]\ntwo_person_rule=true\n", .{});
    defer enabled.deinit(allocator);
    try testing.expect(enabled.oper.two_person_rule);
}

test "GAP-P0b OAuth auto provision config defaults false and accepts true" {
    const allocator = testing.allocator;
    var omitted = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[sasl]\n", .{});
    defer omitted.deinit(allocator);
    try testing.expect(!omitted.sasl.oauth_auto_provision);

    var enabled = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[sasl]\noauth_auto_provision=true\n", .{});
    defer enabled.deinit(allocator);
    try testing.expect(enabled.sasl.oauth_auto_provision);
}

test "OCG2 config freezes exact public authority tuple and account store dependency" {
    const allocator = testing.allocator;
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xB1)));
    const public_key = kp.public_key.toBytes();
    const authority_node_id = node_short_id.shortId(node_identity.nodeIdFromPublicKey(public_key));
    const public_hex = std.fmt.bytesToHex(public_key, .lower);
    const text = try std.fmt.allocPrint(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\account_db = "accounts.oro"
        \\[oper.ocg2]
        \\enabled = true
        \\authority_node_id = {d}
        \\authority_public_key = "{s}"
        \\
    , .{ authority_node_id, &public_hex });
    defer allocator.free(text);
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.oper_ocg2.enabled);
    try testing.expectEqual(authority_node_id, cfg.oper_ocg2.authority_node_id);
    try testing.expectEqualSlices(u8, &public_key, &cfg.oper_ocg2.authority_public_key.?);

    const missing_key =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\account_db = "accounts.oro"
        \\[oper.ocg2]
        \\enabled = true
        \\authority_node_id = 1
        \\
    ;
    try testing.expectError(error.MissingOcg2AuthorityPublicKey, parseToml(allocator, missing_key, .{}));

    const missing_store = try std.fmt.allocPrint(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[oper.ocg2]
        \\enabled = true
        \\authority_node_id = {d}
        \\authority_public_key = "{s}"
        \\
    , .{ authority_node_id, &public_hex });
    defer allocator.free(missing_store);
    try testing.expectError(error.Ocg2RequiresAccountStore, parseToml(allocator, missing_store, .{}));

    const wrong_node = try std.fmt.allocPrint(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\account_db = "accounts.oro"
        \\[oper.ocg2]
        \\enabled = true
        \\authority_node_id = {d}
        \\authority_public_key = "{s}"
        \\
    , .{ authority_node_id ^ 1, &public_hex });
    defer allocator.free(wrong_node);
    try testing.expectError(error.Ocg2AuthorityNodeIdMismatch, parseToml(allocator, wrong_node, .{}));

    const undersized_store = try std.fmt.allocPrint(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\account_db = "accounts.oro"
        \\[storage]
        \\max_record_bytes = 65536
        \\[oper.ocg2]
        \\enabled = true
        \\authority_node_id = {d}
        \\authority_public_key = "{s}"
        \\
    , .{ authority_node_id, &public_hex });
    defer allocator.free(undersized_store);
    try testing.expectError(
        error.Ocg2StorageRecordLimitTooSmall,
        parseToml(allocator, undersized_store, .{}),
    );

    const private_field = try std.fmt.allocPrint(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\account_db = "accounts.oro"
        \\[oper.ocg2]
        \\enabled = true
        \\authority_node_id = {d}
        \\authority_public_key = "{s}"
        \\private_key = "must-never-be-accepted"
        \\
    , .{ authority_node_id, &public_hex });
    defer allocator.free(private_field);
    try testing.expectError(error.UnknownOcg2Field, parseToml(allocator, private_field, .{}));

    var high_seed: u16 = 0;
    var high_public_key: [crypto_sign.public_key_len]u8 = undefined;
    var high_node_id: u64 = 0;
    while (high_seed <= std.math.maxInt(u8)) : (high_seed += 1) {
        const high_kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(
            @as([32]u8, @splat(@as(u8, @intCast(high_seed)))),
        );
        const candidate_key = high_kp.public_key.toBytes();
        const candidate_id = node_short_id.shortId(node_identity.nodeIdFromPublicKey(candidate_key));
        if (candidate_id > std.math.maxInt(i64)) {
            high_public_key = candidate_key;
            high_node_id = candidate_id;
            break;
        }
    }
    try testing.expect(high_node_id > std.math.maxInt(i64));
    const high_public_hex = std.fmt.bytesToHex(high_public_key, .lower);
    const high_id_text = try std.fmt.allocPrint(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\account_db = "accounts.oro"
        \\[oper.ocg2]
        \\enabled = true
        \\authority_node_id = "{x:0>16}"
        \\authority_public_key = "{s}"
        \\
    , .{ high_node_id, &high_public_hex });
    defer allocator.free(high_id_text);
    var high_cfg = try parseToml(allocator, high_id_text, .{});
    defer high_cfg.deinit(allocator);
    try testing.expectEqual(high_node_id, high_cfg.oper_ocg2.authority_node_id);
}

test "parseToml: OCG2 activation flags default off and accept staged projection and minting" {
    const allocator = testing.allocator;
    var defaults = try parseToml(
        allocator,
        "[node]\nid = 1\n[listen]\nirc = 6680\n",
        .{},
    );
    defer defaults.deinit(allocator);
    try testing.expect(!defaults.oper_ocg2.enabled);
    try testing.expect(!defaults.oper_ocg2.projection_enabled);
    try testing.expect(!defaults.oper_ocg2.minting_enabled);

    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xB2)));
    const public_key = kp.public_key.toBytes();
    const authority_node_id = node_short_id.shortId(node_identity.nodeIdFromPublicKey(public_key));
    const public_hex = std.fmt.bytesToHex(public_key, .lower);

    const projection_text = try std.fmt.allocPrint(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\account_db = "accounts.oro"
        \\[oper.ocg2]
        \\enabled = true
        \\projection_enabled = true
        \\authority_node_id = "{x:0>16}"
        \\authority_public_key = "{s}"
        \\
    , .{ authority_node_id, &public_hex });
    defer allocator.free(projection_text);
    var projection = try parseToml(allocator, projection_text, .{});
    defer projection.deinit(allocator);
    try testing.expect(projection.oper_ocg2.enabled);
    try testing.expect(projection.oper_ocg2.projection_enabled);
    try testing.expect(!projection.oper_ocg2.minting_enabled);

    const minting_text = try std.fmt.allocPrint(allocator,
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
        \\
    , .{ authority_node_id, &public_hex });
    defer allocator.free(minting_text);
    var minting = try parseToml(allocator, minting_text, .{});
    defer minting.deinit(allocator);
    try testing.expect(minting.oper_ocg2.enabled);
    try testing.expect(minting.oper_ocg2.projection_enabled);
    try testing.expect(minting.oper_ocg2.minting_enabled);
}

test "parseToml: OCG2 activation flags reject unsafe combinations types and unknown fields" {
    const allocator = testing.allocator;
    try testing.expectError(
        error.Ocg2ProjectionRequiresEnabled,
        parseToml(allocator,
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[oper.ocg2]
            \\projection_enabled = true
            \\
        , .{}),
    );
    try testing.expectError(
        error.Ocg2MintingRequiresEnabled,
        parseToml(allocator,
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[oper.ocg2]
            \\projection_enabled = true
            \\minting_enabled = true
            \\
        , .{}),
    );

    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xB3)));
    const public_key = kp.public_key.toBytes();
    const authority_node_id = node_short_id.shortId(node_identity.nodeIdFromPublicKey(public_key));
    const public_hex = std.fmt.bytesToHex(public_key, .lower);
    const mint_without_projection = try std.fmt.allocPrint(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\account_db = "accounts.oro"
        \\[oper.ocg2]
        \\enabled = true
        \\minting_enabled = true
        \\authority_node_id = "{x:0>16}"
        \\authority_public_key = "{s}"
        \\
    , .{ authority_node_id, &public_hex });
    defer allocator.free(mint_without_projection);
    try testing.expectError(
        error.Ocg2MintingRequiresProjection,
        parseToml(allocator, mint_without_projection, .{}),
    );

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[oper.ocg2]
        \\projection_enabled = "yes"
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[oper.ocg2]
        \\minting_enabled = 1
        \\
    , .{}));
    try testing.expectError(error.UnknownOcg2Field, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[oper.ocg2]
        \\projection = true
        \\
    , .{}));
}

test "parseToml: [accounts] pbkdf2 rounds project with bounded policy range" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[accounts]
        \\pbkdf2_rounds = 250000
        \\password_min_len = 12
        \\password_max_len = 1024
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u32, 250_000), cfg.accounts.pbkdf2_rounds);
    try testing.expectEqual(@as(u64, 12), cfg.accounts.password_min_len);
    try testing.expectEqual(@as(u64, 1024), cfg.accounts.password_max_len);

    var omitted = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer omitted.deinit(allocator);
    try testing.expectEqual(services_mod.default_pbkdf2_rounds, omitted.accounts.pbkdf2_rounds);
    try testing.expectEqual(@as(u64, services_mod.default_password_min_len), omitted.accounts.password_min_len);
    try testing.expectEqual(@as(u64, services_mod.default_password_max_len), omitted.accounts.password_max_len);

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[accounts]
        \\pbkdf2_rounds = 9999
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[accounts]
        \\pbkdf2_rounds = 10000001
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[accounts]
        \\password_min_len = 65
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[accounts]
        \\password_max_len = 63
        \\
    , .{}));
}

test "parseToml: [bouncer] memo limits project with bounded policy ranges" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[bouncer]
        \\memo_text_max_len = 512
        \\memo_from_max_len = 48
        \\memo_mailbox_depth = 16
        \\memo_max_accounts = 2048
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u64, 512), cfg.bouncer.memo_text_max_len);
    try testing.expectEqual(@as(u64, 48), cfg.bouncer.memo_from_max_len);
    try testing.expectEqual(@as(u64, 16), cfg.bouncer.memo_mailbox_depth);
    try testing.expectEqual(@as(u64, 2048), cfg.bouncer.memo_max_accounts);

    var omitted = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer omitted.deinit(allocator);
    try testing.expectEqual(@as(u64, memo_mod.default_max_text_bytes), omitted.bouncer.memo_text_max_len);
    try testing.expectEqual(@as(u64, memo_mod.default_max_from_bytes), omitted.bouncer.memo_from_max_len);
    try testing.expectEqual(@as(u64, memo_mod.default_max_per_account), omitted.bouncer.memo_mailbox_depth);
    try testing.expectEqual(@as(u64, memo_mod.default_max_accounts), omitted.bouncer.memo_max_accounts);

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[bouncer]
        \\memo_text_max_len = 63
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[bouncer]
        \\memo_mailbox_depth = 1025
        \\
    , .{}));
}

test "parseToml: [sessions] registry and composite issuance parse with safe defaults" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sessions]
        \\max_accounts = 2048
        \\max_per_account = 9
        \\resume_composite_issuance = false
        \\migrate_on_detach = false
        \\max_pending_migrations = 128
        \\local_token_ttl_seconds = 3600
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u64, 2048), cfg.sessions.max_accounts);
    try testing.expectEqual(@as(u32, 9), cfg.sessions.max_per_account);
    try testing.expect(!cfg.sessions.resume_composite_issuance);
    try testing.expect(!cfg.sessions.migrate_on_detach);
    try testing.expectEqual(@as(u32, 128), cfg.sessions.max_pending_migrations);
    try testing.expectEqual(@as(u64, 3600), cfg.sessions.local_token_ttl_seconds);

    var omitted = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer omitted.deinit(allocator);
    try testing.expectEqual(@as(u64, 65536), omitted.sessions.max_accounts);
    try testing.expectEqual(@as(u32, 64), omitted.sessions.max_per_account);
    try testing.expect(!omitted.sessions.resume_composite_issuance);
    try testing.expect(omitted.sessions.migrate_on_detach);
    try testing.expectEqual(@as(u32, 4096), omitted.sessions.max_pending_migrations);
    try testing.expectEqual(@as(u64, 7 * 24 * 3600), omitted.sessions.local_token_ttl_seconds);

    var enabled = try parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sessions]
        \\resume_composite_issuance = true
        \\
    , .{});
    defer enabled.deinit(allocator);
    try testing.expect(enabled.sessions.resume_composite_issuance);

    // Zero and above-max are hard parse errors, never a silent clamp.
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sessions]
        \\max_per_account = 0
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sessions]
        \\max_per_account = 65536
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sessions]
        \\max_accounts = 0
        \\
    , .{}));
}

test "parseToml: [filter] content filter limits project with bounded policy ranges" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[filter]
        \\max_patterns = 512
        \\max_pattern_len = 128
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u64, 512), cfg.filter.max_patterns);
    try testing.expectEqual(@as(u64, 128), cfg.filter.max_pattern_len);

    var omitted = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer omitted.deinit(allocator);
    try testing.expectEqual(@as(u64, content_filter_mod.default_max_patterns), omitted.filter.max_patterns);
    try testing.expectEqual(@as(u64, content_filter_mod.default_max_pattern_len), omitted.filter.max_pattern_len);

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[filter]
        \\max_patterns = 15
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[filter]
        \\max_pattern_len = 1025
        \\
    , .{}));

    // The retired Koshi key names are refused, never silently ignored.
    try testing.expectError(error.@"filter.koshi_max_patterns was renamed to filter.max_patterns", parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[filter]
        \\koshi_max_patterns = 256
        \\
    , .{}));
    try testing.expectError(error.@"filter.koshi_pattern_max_len was renamed to filter.max_pattern_len", parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[filter]
        \\koshi_pattern_max_len = 256
        \\
    , .{}));
}

test "parseToml: [history.search] limits project with bounded policy ranges" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[history.search]
        \\max_words = 4096
        \\max_ids_per_word = 128
        \\max_token_bytes = 32
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u64, 4096), cfg.history.search_max_words);
    try testing.expectEqual(@as(u64, 128), cfg.history.search_max_ids_per_word);
    try testing.expectEqual(@as(u64, 32), cfg.history.search_max_token_bytes);

    var omitted = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer omitted.deinit(allocator);
    const defaults = search_index_mod.SearchIndex.Config{};
    try testing.expectEqual(@as(u64, defaults.max_words), omitted.history.search_max_words);
    try testing.expectEqual(@as(u64, defaults.max_ids_per_word), omitted.history.search_max_ids_per_word);
    try testing.expectEqual(@as(u64, defaults.max_token_bytes), omitted.history.search_max_token_bytes);

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[history.search]
        \\max_words = 255
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[history.search]
        \\max_ids_per_word = 15
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[history.search]
        \\max_token_bytes = 257
        \\
    , .{}));
}

test "parseToml: [ircv3] multiline limits project with bounded policy ranges" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[ircv3]
        \\multiline_max_bytes = 8192
        \\multiline_max_lines = 8
        \\multiline_ref_len = 32
        \\multiline_target_len = 64
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u64, 8192), cfg.ircv3.multiline_max_bytes);
    try testing.expectEqual(@as(u64, 8), cfg.ircv3.multiline_max_lines);
    try testing.expectEqual(@as(u64, 32), cfg.ircv3.multiline_ref_len);
    try testing.expectEqual(@as(u64, 64), cfg.ircv3.multiline_target_len);

    var omitted = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer omitted.deinit(allocator);
    try testing.expectEqual(@as(u64, multiline_mod.default_max_bytes), omitted.ircv3.multiline_max_bytes);
    try testing.expectEqual(@as(u64, multiline_mod.default_max_lines), omitted.ircv3.multiline_max_lines);
    try testing.expectEqual(@as(u64, multiline_mod.default_max_ref_len), omitted.ircv3.multiline_ref_len);
    try testing.expectEqual(@as(u64, multiline_mod.default_max_target_len), omitted.ircv3.multiline_target_len);

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[ircv3]
        \\multiline_max_bytes = 4095
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[ircv3]
        \\multiline_max_lines = 1
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[ircv3]
        \\multiline_ref_len = 129
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[ircv3]
        \\multiline_target_len = 7
        \\
    , .{}));
}

test "parseToml: [storage] store limits project with bounded policy ranges" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[storage]
        \\max_record_bytes = 131072
        \\max_wal_bytes = 2097152
        \\changefeed_capacity = 128
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(usize, 131072), cfg.storage.max_record_bytes);
    try testing.expectEqual(@as(usize, 2097152), cfg.storage.max_wal_bytes);
    try testing.expectEqual(@as(usize, 128), cfg.storage.changefeed_capacity);

    var omitted = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer omitted.deinit(allocator);
    const store_defaults = store_mod.Config{};
    try testing.expectEqual(store_defaults.max_record_bytes, omitted.storage.max_record_bytes);
    try testing.expectEqual(store_defaults.max_wal_bytes, omitted.storage.max_wal_bytes);
    try testing.expectEqual(store_defaults.changefeed_capacity, omitted.storage.changefeed_capacity);

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[storage]
        \\max_record_bytes = 65535
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[storage]
        \\max_wal_bytes = 4294967297
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[storage]
        \\changefeed_capacity = 7
        \\
    , .{}));
}

test "parseToml: [sasl] rejects multiple OAuth key sources" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[sasl]
        \\oauth_hmac_key = "secret"
        \\oauth_pubkey = "{}"
        \\
    ;
    try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
}

test "parseToml: [mesh].require_secured projects onto Config and defaults true" {
    const allocator = testing.allocator;
    // Explicit false.
    {
        const text =
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[mesh]
            \\realm = "ircxnet"
            \\require_secured = false
            \\require_signed_frames = false
            \\
        ;
        var cfg = try parseToml(allocator, text, .{});
        defer cfg.deinit(allocator);
        try testing.expect(!cfg.mesh.require_secured);
        try testing.expect(!cfg.mesh.require_signed_frames);
        try testing.expect(!cfg.mesh.s2s.require_signed_frames);
    }
    // Omitted → secure-by-default.
    {
        const text =
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[mesh]
            \\realm = "ircxnet"
            \\
        ;
        var cfg = try parseToml(allocator, text, .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.mesh.require_secured);
        try testing.expect(cfg.mesh.require_signed_frames);
        try testing.expect(cfg.mesh.s2s.require_signed_frames);
    }
}

test "parseToml: MESSAGE_V2 activation plan is explicit complete and type-strict" {
    const allocator = testing.allocator;
    const local_seed: [32]u8 = @splat(0x11);
    const local_seed_hex = std.fmt.bytesToHex(local_seed, .lower);
    var local = try node_identity.fromSeed(local_seed, "activation-test");
    defer local.deinit();
    var peer = try node_identity.fromSeed(@as([32]u8, @splat(0x22)), "activation-test");
    defer peer.deinit();
    var third = try node_identity.fromSeed(@as([32]u8, @splat(0x33)), "activation-test");
    defer third.deinit();
    const local_key = std.fmt.bytesToHex(local.sign_kp.public_key, .lower);
    const peer_key = std.fmt.bytesToHex(peer.sign_kp.public_key, .lower);
    const third_key = std.fmt.bytesToHex(third.sign_kp.public_key, .lower);
    const base =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\
    ;

    {
        var cfg = try parseToml(allocator, base, .{});
        defer cfg.deinit(allocator);
        try testing.expectEqual(relay_v2_activation.Mode.compat, cfg.mesh.relay_v2_authoring);
        try testing.expectEqual(@as(u64, 0), cfg.mesh.relay_v2_activation_epoch);
        try testing.expectEqual(@as(usize, 0), cfg.mesh.relay_v2_roster.len);
    }

    inline for (.{ relay_v2_activation.Mode.compat, .active }) |mode| {
        const mode_text = if (mode == .compat) "compat" else "active";
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\nsecret_key = \"{s}\"\n[listen]\nirc = 6680\n[mesh]\nrealm = \"activation-test\"\nrequire_secured = true\nrequire_signed_frames = true\ntrust_roots = [\"{s}\"]\nrelay_v2_authoring = \"{s}\"\nrelay_v2_activation_epoch = 7\nrelay_v2_roster = [\"{s}\", \"{s}\"]\n",
            .{ &local_seed_hex, &peer_key, mode_text, &local_key, &peer_key },
        );
        defer allocator.free(text);
        var cfg = try parseToml(allocator, text, .{});
        defer cfg.deinit(allocator);
        try testing.expectEqual(mode, cfg.mesh.relay_v2_authoring);
        try testing.expectEqual(@as(u64, 7), cfg.mesh.relay_v2_activation_epoch);
        try testing.expectEqual(@as(usize, 2), cfg.mesh.relay_v2_roster.len);
    }

    // Persisted-keyfile deployments preflight with the matching public key;
    // runtime init binds it to the private identity loaded by main.
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\npublic_key = \"{s}\"\n[listen]\nirc = 6680\n[mesh]\nrealm = \"activation-test\"\nrequire_secured = true\nrequire_signed_frames = true\ntrust_roots = [\"{s}\"]\nrelay_v2_activation_epoch = 7\nrelay_v2_roster = [\"{s}\", \"{s}\"]\n",
            .{ &local_key, &peer_key, &local_key, &peer_key },
        );
        defer allocator.free(text);
        var cfg = try parseToml(allocator, text, .{});
        defer cfg.deinit(allocator);
        try testing.expectEqualStrings(&local_key, cfg.node.public_key.?);
    }
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\npublic_key = \"{s}\"\nsecret_key = \"{s}\"\n[listen]\nirc = 6680\n[mesh]\nrealm = \"activation-test\"\nrequire_secured = true\nrequire_signed_frames = true\ntrust_roots = [\"{s}\"]\nrelay_v2_activation_epoch = 7\nrelay_v2_roster = [\"{s}\", \"{s}\"]\n",
            .{ &peer_key, &local_seed_hex, &peer_key, &local_key, &peer_key },
        );
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }

    // A preflight must reject an unsecured activation plan.
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\nsecret_key = \"{s}\"\n[listen]\nirc = 6680\n[mesh]\nrealm = \"activation-test\"\nrequire_secured = false\nrequire_signed_frames = true\ntrust_roots = [\"{s}\"]\nrelay_v2_activation_epoch = 7\nrelay_v2_roster = [\"{s}\", \"{s}\"]\n",
            .{ &local_seed_hex, &peer_key, &local_key, &peer_key },
        );
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }
    // Direct roots are mandatory and bind every configured neighbor.
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\nsecret_key = \"{s}\"\n[listen]\nirc = 6680\n[mesh]\nrealm = \"activation-test\"\nrequire_secured = true\nrequire_signed_frames = true\nrelay_v2_activation_epoch = 7\nrelay_v2_roster = [\"{s}\", \"{s}\"]\n",
            .{ &local_seed_hex, &local_key, &peer_key },
        );
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\nrealm = \"activation-test\"\nrequire_secured = true\nrequire_signed_frames = true\ntrust_roots = [\"{s}\"]\nrelay_v2_activation_epoch = 7\nrelay_v2_roster = [\"{s}\", \"{s}\"]\n",
            .{ &peer_key, &local_key, &peer_key },
        );
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }
    const duplicate_roster = try std.fmt.allocPrint(allocator, "[\"{s}\", \"{s}\"]", .{ &local_key, &local_key });
    defer allocator.free(duplicate_roster);
    const missing_local_roster = try std.fmt.allocPrint(allocator, "[\"{s}\", \"{s}\"]", .{ &peer_key, &third_key });
    defer allocator.free(missing_local_roster);
    for ([_][]const u8{ "[\"aa\", \"bb\"]", duplicate_roster, missing_local_roster }) |roster_text| {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\nsecret_key = \"{s}\"\n[listen]\nirc = 6680\n[mesh]\nrealm = \"activation-test\"\nrequire_secured = true\nrequire_signed_frames = true\ntrust_roots = [\"{s}\"]\nrelay_v2_activation_epoch = 7\nrelay_v2_roster = {s}\n",
            .{ &local_seed_hex, &peer_key, roster_text },
        );
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }

    const invalid_mesh = [_][]const u8{
        "relay_v2_authoring = 1\n",
        "relay_v2_authoring = \"ACTIVE\"\n",
        "relay_v2_activation_epoch = \"7\"\n",
        "relay_v2_activation_epoch = -1\nrelay_v2_roster = [\"aa\"]\n",
        "relay_v2_activation_epoch = 7\n",
        "relay_v2_roster = [\"aa\"]\n",
        "relay_v2_roster = \"aa\"\n",
        "relay_v2_activation_epoch = 7\nrelay_v2_roster = [1]\n",
        "relay_v2_authoring = \"active\"\n",
    };
    for (invalid_mesh) |mesh| {
        const text = try std.fmt.allocPrint(allocator, "{s}[mesh]\n{s}", .{ base, mesh });
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }
}

test "parseToml: MESSAGE_V2 activation plan survives every allocation failure" {
    const AllocationSweep = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const local_seed: [32]u8 = @splat(0x61);
            const local_seed_hex = std.fmt.bytesToHex(local_seed, .lower);
            var local = try node_identity.fromSeed(local_seed, "activation-oom");
            defer local.deinit();
            var peer = try node_identity.fromSeed(@as([32]u8, @splat(0x62)), "activation-oom");
            defer peer.deinit();
            const local_key = std.fmt.bytesToHex(local.sign_kp.public_key, .lower);
            const peer_key = std.fmt.bytesToHex(peer.sign_kp.public_key, .lower);
            const text = try std.fmt.allocPrint(
                allocator,
                "[node]\nid = 1\nsecret_key = \"{s}\"\n[listen]\nirc = 6680\n[mesh]\nrealm = \"activation-oom\"\nrequire_secured = true\nrequire_signed_frames = true\ntrust_roots = [\"{s}\"]\nrelay_v2_activation_epoch = 7\nrelay_v2_roster = [\"{s}\", \"{s}\"]\n",
                .{ &local_seed_hex, &peer_key, &peer_key, &local_key },
            );
            defer allocator.free(text);
            var cfg = try parseToml(allocator, text, .{});
            defer cfg.deinit(allocator);
            try testing.expectEqual(@as(u64, 7), cfg.mesh.relay_v2_activation_epoch);
            try testing.expectEqual(@as(usize, 2), cfg.mesh.relay_v2_roster.len);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, AllocationSweep.run, .{});
}

test "parseToml: live mesh S2S sub-sections project onto peer driver config" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[mesh.routing]
        \\max_nicks = 8192
        \\max_channels = 2048
        \\max_nodes_per_channel = 128
        \\max_name_len = 80
        \\max_servers = 1024
        \\max_server_name_len = 90
        \\max_server_desc_len = 512
        \\[mesh.gossip]
        \\round_fanout = 5
        \\max_member_deltas = 128
        \\max_suspicions = 96
        \\view_active_capacity = 10
        \\view_passive_capacity = 80
        \\view_shuffle_active = 3
        \\view_shuffle_passive = 6
        \\[mesh.ripple]
        \\suspicion_timeout_ms = 9000
        \\witness_quorum = 4
        \\[mesh.link]
        \\send_credit_bytes = 131072
        \\replay_window = 128
        \\handshake_timeout_ms = 11000
        \\heartbeat_interval_ms = 16000
        \\idle_timeout_ms = 60000
        \\drain_timeout_ms = 6000
        \\gossip_interval_ms = 1500
        \\repair_interval_ms = 3000
        \\gossip_fanout = 2
        \\view_active_capacity = 4
        \\view_passive_capacity = 12
        \\burst_max_bytes = 262144
        \\burst_max_records = 1024
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);

    try testing.expectEqual(@as(usize, 8192), cfg.mesh.s2s.routes.max_nicks);
    try testing.expectEqual(@as(usize, 2048), cfg.mesh.s2s.routes.max_channels);
    try testing.expectEqual(@as(usize, 128), cfg.mesh.s2s.routes.max_nodes_per_channel);
    try testing.expectEqual(@as(usize, 80), cfg.mesh.s2s.routes.max_name_len);
    try testing.expectEqual(@as(usize, 1024), cfg.mesh.s2s.registry.max_nodes);
    try testing.expectEqual(@as(usize, 90), cfg.mesh.s2s.registry.max_name_len);
    try testing.expectEqual(@as(usize, 512), cfg.mesh.s2s.registry.max_description_len);
    try testing.expectEqual(@as(u32, 131072), cfg.mesh.s2s.link.peer_link_config.send_credit);
    try testing.expectEqual(@as(u64, 128), cfg.mesh.s2s.link.peer_link_config.replay_window);
    try testing.expectEqual(@as(u64, 11000), cfg.mesh.s2s.link.peer_link_config.handshake_timeout_ms);
    try testing.expectEqual(@as(u64, 16000), cfg.mesh.s2s.link.peer_link_config.heartbeat_interval_ms);
    try testing.expectEqual(@as(u64, 60000), cfg.mesh.s2s.link.peer_link_config.idle_timeout_ms);
    try testing.expectEqual(@as(u64, 6000), cfg.mesh.s2s.link.peer_link_config.drain_timeout_ms);
    try testing.expectEqual(@as(u64, 1500), cfg.mesh.s2s.link.gossip_interval_ms);
    try testing.expectEqual(@as(u64, 3000), cfg.mesh.s2s.link.repair_interval_ms);
    try testing.expectEqual(@as(usize, 2), cfg.mesh.s2s.link.gossip_config.fanout);
    try testing.expectEqual(@as(usize, 128), cfg.mesh.s2s.link.gossip_config.max_member_deltas);
    try testing.expectEqual(@as(usize, 96), cfg.mesh.s2s.link.gossip_config.max_suspicions);
    try testing.expectEqual(@as(usize, 4), cfg.mesh.s2s.link.view_config.active_capacity);
    try testing.expectEqual(@as(usize, 12), cfg.mesh.s2s.link.view_config.passive_capacity);
    try testing.expectEqual(@as(usize, 3), cfg.mesh.s2s.link.view_config.shuffle_active_count);
    try testing.expectEqual(@as(usize, 6), cfg.mesh.s2s.link.view_config.shuffle_passive_count);
    try testing.expectEqual(@as(i64, 9000), cfg.mesh.s2s.link.ripple_config.suspicion_timeout_ms);
    try testing.expectEqual(@as(u8, 4), cfg.mesh.s2s.link.ripple_config.witness_quorum);
    try testing.expectEqual(@as(usize, 262144), cfg.mesh.s2s.link.burst_limits.max_burst_bytes);
    try testing.expectEqual(@as(usize, 1024), cfg.mesh.s2s.link.burst_limits.max_records);

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[mesh.link]
        \\send_credit_bytes = 4095
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[mesh.routing]
        \\max_servers = 7
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[mesh.gossip]
        \\view_shuffle_active = 5
        \\[mesh.link]
        \\view_active_capacity = 4
        \\
    , .{}));
}

test "parseToml: mesh.ripple only (no Japanese sazanami alias)" {
    const allocator = testing.allocator;
    {
        const text =
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[mesh.ripple]
            \\suspicion_timeout_ms = 7000
            \\witness_quorum = 3
            \\
        ;
        var cfg = try parseToml(allocator, text, .{});
        defer cfg.deinit(allocator);
        try testing.expectEqual(@as(u32, 7000), cfg.mesh.s2s.link.ripple_config.suspicion_timeout_ms);
        try testing.expectEqual(@as(u8, 3), cfg.mesh.s2s.link.ripple_config.witness_quorum);
    }
    {
        // Japanese legacy section name must not apply any settings.
        const text =
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[mesh.sazanami]
            \\suspicion_timeout_ms = 9999
            \\witness_quorum = 9
            \\
        ;
        var cfg = try parseToml(allocator, text, .{});
        defer cfg.deinit(allocator);
        const dflt = s2s_peer_mod.Config{};
        try testing.expectEqual(dflt.link.ripple_config.suspicion_timeout_ms, cfg.mesh.s2s.link.ripple_config.suspicion_timeout_ms);
        try testing.expectEqual(dflt.link.ripple_config.witness_quorum, cfg.mesh.s2s.link.ripple_config.witness_quorum);
    }
}

test "parseToml: env: indirection resolves through the Resolver" {
    const allocator = testing.allocator;
    const Ctx = struct {
        fn env(_: ?*anyopaque, a: std.mem.Allocator, name: []const u8) anyerror![]const u8 {
            try testing.expectEqualStrings("MIZ_SECRET", name);
            return a.dupe(u8, "s3kr3t");
        }
    };
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[cloak]
        \\secret = "env:MIZ_SECRET"
        \\suffix = "ircxnet"
        \\
    ;
    var cfg = try parseToml(allocator, text, .{ .env = Ctx.env });
    defer cfg.deinit(allocator);
    try testing.expectEqualStrings("s3kr3t", cfg.cloak.secret.?);
    try testing.expectEqualStrings("ircxnet", cfg.cloak.suffix.?);
    // mode/account_cloak default when the keys are absent.
    try testing.expect(cfg.cloak.mode == null);
    try testing.expect(cfg.cloak.account_cloak == false);
}

test "parseToml: [cloak] mode and account_cloak parse" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[cloak]
        \\secret = "s3kr3t"
        \\previous_secret = "old-s3kr3t"
        \\mode = "opaque"
        \\account_cloak = true
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqualStrings("opaque", cfg.cloak.mode.?);
    try testing.expect(cfg.cloak.account_cloak == true);
    try testing.expectEqualStrings("old-s3kr3t", cfg.cloak.previous_secret.?);
    // anon_epoch_secs defaults to 14 days when absent.
    try testing.expectEqual(@as(u64, 1_209_600), cfg.cloak.anon_epoch_secs);
}

test "parseToml: [cloak] anon_epoch_secs parses and 0 disables rotation" {
    const allocator = testing.allocator;
    const on =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[cloak]
        \\anon_epoch_secs = 3600
        \\
    ;
    var cfg_on = try parseToml(allocator, on, .{});
    defer cfg_on.deinit(allocator);
    try testing.expectEqual(@as(u64, 3600), cfg_on.cloak.anon_epoch_secs);

    const off =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[cloak]
        \\anon_epoch_secs = 0
        \\
    ;
    var cfg_off = try parseToml(allocator, off, .{});
    defer cfg_off.deinit(allocator);
    try testing.expectEqual(@as(u64, 0), cfg_off.cloak.anon_epoch_secs);

    // Out-of-range (> ~1 year) is rejected.
    try testing.expectError(error.ParseError, parseToml(
        allocator,
        "[node]\nid=1\n[listen]\nirc=6680\n[cloak]\nanon_epoch_secs=99999999999\n",
        .{},
    ));
}

test "parseToml: required fields and ranges are enforced" {
    const allocator = testing.allocator;
    // Missing [node].id.
    try testing.expectError(error.ParseError, parseToml(allocator, "[listen]\nirc = 6680\n", .{}));
    // Missing [listen].irc.
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid = 1\n", .{}));
    // Port out of range.
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=70000\n", .{}));
    // Bad duration.
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=1\n[limits]\nping_interval=\"5x\"\n", .{}));
    // Malformed TOML: the underlying toml.ParseError variant is threaded through
    // verbatim (not collapsed to error.ParseError) so operators see the reason.
    try testing.expectError(error.InvalidSyntax, parseToml(allocator, "[node\nid=1\n", .{}));
}

test "parseToml: [io] / [reputation] / sweep_interval lift" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[limits]
        \\sweep_interval = "500ms"
        \\sasl_decode_max_bytes = 256
        \\[io]
        \\ring_entries = 256
        \\cqe_batch = 512
        \\[reputation]
        \\registration_timeout_penalty = 80.0
        \\clone_refuse_penalty = 10
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u64, 500), cfg.limits.sweep_interval_ms);
    try testing.expectEqual(@as(u32, 256), cfg.limits.sasl_decode_max_bytes);
    try testing.expectEqual(@as(u32, 256), cfg.io.ring_entries);
    try testing.expectEqual(@as(u32, 512), cfg.io.cqe_batch);
    try testing.expect(!cfg.io.defer_taskrun);
    try testing.expect(!cfg.io.sqpoll);
    try testing.expectEqual(@as(f64, 80.0), cfg.reputation.registration_timeout_penalty);
    try testing.expectEqual(@as(f64, 10.0), cfg.reputation.clone_refuse_penalty);
    // out-of-range ring_entries rejected
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=1\n[io]\nring_entries=4\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=1\n[io]\ncqe_batch=8\n", .{}));
    var flagged = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=1\n[io]\ndefer_taskrun=true\nsqpoll=true\n", .{});
    defer flagged.deinit(allocator);
    try testing.expect(flagged.io.defer_taskrun);
    try testing.expect(flagged.io.sqpoll);
    // Cannot promise SASL payloads beyond the compiled router buffer.
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=1\n[limits]\nsasl_decode_max_bytes=4096\n", .{}));
}

test "parseToml: [resources] table projects into Config.resources and rejects out-of-range values" {
    const allocator = testing.allocator;
    const head = "[node]\nid=1\n[listen]\nirc=1\n";
    var dflt = try parseToml(allocator, head, .{});
    defer dflt.deinit(allocator);
    try testing.expectEqual(resource_limits.Config{}, dflt.resources);

    var cfg = try parseToml(allocator, head ++
        \\[resources]
        \\memory_budget_bytes = 536870912
        \\per_client_memory_bytes = 65536
        \\cpu_max_shards = 4
        \\net_ingress_bytes_per_sec = 1000000
        \\net_egress_bytes_per_sec = 2000000
        \\net_max_s2s_peers = 3
        \\fd_reserve = 128
        \\[resources.basis]
        \\name = "pilot-1"
        \\harness = "tools/bench_live.py --quick"
        \\revision = "0.9.0+5bdd9dc55d99"
        \\measured_clients = 1000
        \\rss_per_client_bytes = 65536
        \\
    , .{});
    defer cfg.deinit(allocator);
    const r = cfg.resources;
    try testing.expectEqual(@as(u64, 536870912), r.memory_budget_bytes);
    try testing.expectEqual(@as(u64, 65536), r.per_client_memory_bytes);
    try testing.expectEqual(@as(u16, 4), r.cpu_max_shards);
    try testing.expectEqual(@as(u64, 1000000), r.net_ingress_bytes_per_sec);
    try testing.expectEqual(@as(u64, 2000000), r.net_egress_bytes_per_sec);
    try testing.expectEqual(@as(u32, 3), r.net_max_s2s_peers);
    try testing.expectEqual(@as(u32, 128), r.fd_reserve);
    try testing.expectEqualStrings("pilot-1", r.basis.name);
    try testing.expectEqualStrings("tools/bench_live.py --quick", r.basis.harness);
    try testing.expectEqualStrings("0.9.0+5bdd9dc55d99", r.basis.revision);
    try testing.expectEqual(@as(u32, 1000), r.basis.measured_clients);
    try resource_limits.checkBasis(r.basis);

    const bad = [_][]const u8{
        "[resources]\nmemory_budget_bytes = -1\n",
        "[resources]\nmemory_budget_bytes = 1024\n", // below 1 MiB floor
        "[resources]\nmemory_budget_bytes = \"big\"\n", // wrong type
        "[resources]\nper_client_memory_bytes = 10\n",
        "[resources]\ncpu_max_shards = 4097\n",
        "[resources]\ncpu_max_shards = -2\n",
        "[resources]\nnet_max_s2s_peers = 70000\n",
        "[resources]\nfd_reserve = 70000\n",
        "[resources]\nfd_reserve = true\n",
        "[resources]\nmemory_budget = 1048576\n", // unknown key (typo)
        "[resources]\nbasis = 3\n",
        "[resources.basis]\nname = \"a\"\n", // partial basis
        "[resources.basis]\nname = \"a\"\nharness = \"h\"\nrevision = \"r\"\nmeasured_clients = 1\n", // no rss
        "[resources.basis]\nname = \"a\\nb\"\nharness = \"h\"\nrevision = \"r\"\nmeasured_clients = 1\nrss_per_client_bytes = 1\n",
        "[resources.basis]\nname = \"\"\nharness = \"h\"\nrevision = \"r\"\nmeasured_clients = 1\nrss_per_client_bytes = 1\n",
        "[resources.basis]\nname = \"a\"\nharness = \"h\"\nrevision = \"r\"\nmeasured_clients = 1\nrss_per_client_bytes = 1\nextra = 1\n",
    };
    // A non-table `resources` must precede every table header to be top-level.
    try testing.expectError(error.ParseError, parseToml(allocator, "resources = 5\n" ++ head, .{}));
    for (bad) |frag| {
        const text = try std.fmt.allocPrint(allocator, "{s}{s}", .{ head, frag });
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }
}

fn resourcesBasisAllocationProbe(allocator: std.mem.Allocator) !void {
    var cfg = try parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 1
        \\[resources]
        \\cpu_max_shards = 2
        \\[resources.basis]
        \\name = "n"
        \\harness = "h"
        \\revision = "r"
        \\measured_clients = 5
        \\rss_per_client_bytes = 7
        \\
    , .{});
    cfg.deinit(allocator);
}

test "parseToml: [resources] basis ownership survives every allocation failure and a rejected basis leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, resourcesBasisAllocationProbe, .{});
    // The basis text is allocated before the incomplete-basis refusal.
    try testing.expectError(error.ParseError, parseToml(testing.allocator, "[node]\nid=1\n[listen]\nirc=1\n[resources.basis]\nname=\"a\"\nharness=\"h\"\nrevision=\"r\"\nmeasured_clients=1\n", .{}));
}

test "configFieldClass: resources fields classify startup_only explicitly" {
    for ([_][]const u8{ "resources.memory_budget_bytes", "resources.cpu_max_shards", "resources.basis", "resources.fd_reserve" }) |field| {
        try testing.expectEqual(ConfigFieldClass.startup_only, configFieldClass(field));
    }
}

test "parseToml: num_shards lifts and defaults to 1" {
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
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u16, 4), cfg.limits.num_shards);

    // Omitted -> single-reactor default.
    var dflt = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{});
    defer dflt.deinit(allocator);
    try testing.expectEqual(@as(u16, 1), dflt.limits.num_shards);

    // Zero shards is invalid (a reactor pool needs >= 1 worker).
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=1\n[limits]\nnum_shards=0\n", .{}));
}

test "parseToml: minimal config keeps defaults" {
    const allocator = testing.allocator;
    var cfg = try parseToml(allocator, "[node]\nid = 9\n[listen]\nirc = 6680\n", .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u64, 9), cfg.node.id);
    try testing.expectEqual(@as(u16, 6680), cfg.listen.irc);
    try testing.expectEqual(@as(u16, 0), cfg.listen.s2s);
    try testing.expectEqualStrings("127.0.0.1", cfg.listen.host);
    try testing.expect(!cfg.media.native_media_require_mac);
    try testing.expect(!cfg.media.dtls_srtp);
}

test "parseToml: media.dtls_srtp defaults off and lifts when set" {
    const allocator = testing.allocator;
    var dflt = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{});
    defer dflt.deinit(allocator);
    try testing.expect(!dflt.media.dtls_srtp);

    var cfg = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[media]\ndtls_srtp = true\n", .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.media.dtls_srtp);
}

test "parseToml: media.dtls13 defaults off and lifts independently of dtls_srtp" {
    const allocator = testing.allocator;
    var dflt = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n", .{});
    defer dflt.deinit(allocator);
    try testing.expect(!dflt.media.dtls13);

    var cfg = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[media]\ndtls_srtp = true\ndtls13 = true\n", .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.media.dtls_srtp);
    try testing.expect(cfg.media.dtls13);
}

test "GAP-V4 config refuses a hidden recorder" {
    const allocator = testing.allocator;
    try testing.expectError(error.HiddenRecorderRefused, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[media]\nhidden_recorder = true\n", .{}));
    try testing.expectError(error.HiddenRecorderRefused, parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[media]\nrecord_without_consent = true\n", .{}));
}

test "parseToml: media sizing keys default, lift, and validate ranges" {
    const allocator = testing.allocator;
    const base =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\
    ;
    var dflt = try parseToml(allocator, base, .{});
    defer dflt.deinit(allocator);
    try testing.expectEqual(cadence_frame.default_reorder_window_frames, dflt.media.reorder_window_frames);
    try testing.expectEqual(@as(u32, @intCast(media_room.default_max_participants)), dflt.media.max_participants);
    try testing.expectEqual(@as(u64, transcript_mod.max_text_bytes), dflt.media.captions_max_text_bytes);
    try testing.expectEqual(@as(u64, transcript_mod.max_speaker_bytes), dflt.media.captions_max_speaker_bytes);
    try testing.expectEqual(@as(u64, transcript_mod.max_per_channel), dflt.media.captions_ring_depth_per_channel);
    try testing.expectEqual(@as(u64, transcript_mod.max_channels), dflt.media.captions_max_channels);
    try testing.expectEqual(@as(u64, media_room.max_breakout_bytes), dflt.media.sfu_max_breakout_label_bytes);
    try testing.expectEqual(@as(u64, 50), dflt.media.pins_max_per_channel);
    try testing.expectEqual(@as(u64, 64), dflt.media.pins_max_msgid_bytes);
    try testing.expectEqual(@as(u64, 32), dflt.media.reactions_max_token_bytes);

    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[media]
        \\reorder_window_frames = 32
        \\max_participants = 2
        \\captions_max_text_bytes = 512
        \\captions_max_speaker_bytes = 32
        \\captions_ring_depth_per_channel = 16
        \\captions_max_channels = 128
        \\[media.sfu]
        \\max_breakout_label_bytes = 16
        \\[media.pins]
        \\max_per_channel = 10
        \\max_msgid_bytes = 32
        \\[media.reactions]
        \\max_token_bytes = 24
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u32, 32), cfg.media.reorder_window_frames);
    try testing.expectEqual(@as(u32, 2), cfg.media.max_participants);
    try testing.expectEqual(@as(u64, 512), cfg.media.captions_max_text_bytes);
    try testing.expectEqual(@as(u64, 32), cfg.media.captions_max_speaker_bytes);
    try testing.expectEqual(@as(u64, 16), cfg.media.captions_ring_depth_per_channel);
    try testing.expectEqual(@as(u64, 128), cfg.media.captions_max_channels);
    try testing.expectEqual(@as(u64, 16), cfg.media.sfu_max_breakout_label_bytes);
    try testing.expectEqual(@as(u64, 10), cfg.media.pins_max_per_channel);
    try testing.expectEqual(@as(u64, 32), cfg.media.pins_max_msgid_bytes);
    try testing.expectEqual(@as(u64, 24), cfg.media.reactions_max_token_bytes);

    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media]\nreorder_window_frames = 0\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media]\nmax_participants = 0\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media]\ncaptions_max_text_bytes = 63\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media]\ncaptions_max_speaker_bytes = 15\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media]\ncaptions_ring_depth_per_channel = 15\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media]\ncaptions_max_channels = 63\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media.sfu]\nmax_breakout_label_bytes = 7\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media.pins]\nmax_per_channel = 0\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media.pins]\nmax_msgid_bytes = 7\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, base ++ "[media.reactions]\nmax_token_bytes = 7\n", .{}));

    const too_wide_window = try std.fmt.allocPrint(allocator, "{s}[media]\nreorder_window_frames = {d}\n", .{ base, cadence_frame.window_cap + 1 });
    defer allocator.free(too_wide_window);
    try testing.expectError(error.ParseError, parseToml(allocator, too_wide_window, .{}));

    const too_many_participants = try std.fmt.allocPrint(allocator, "{s}[media]\nmax_participants = {d}\n", .{ base, media_room.max_participants + 1 });
    defer allocator.free(too_many_participants);
    try testing.expectError(error.ParseError, parseToml(allocator, too_many_participants, .{}));
}

test "parseToml: [tls] section projects onto Config" {
    // Arrange
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[tls]
        \\enabled = true
        \\port = 7000
        \\cert_path = "/etc/onyx/leaf.pem"
        \\key_path = "/etc/onyx/leaf.key"
        \\dns_name = "irc.example.test"
        \\request_client_cert = true
        \\enable_tls12 = true
        \\enable_resumption = true
        \\early_data_max_size = 16384
        \\raw_public_key = true
        \\[[tls.ech_keys]]
        \\config_path = "/etc/onyx/echconfig.bin"
        \\private_key = "1111111111111111111111111111111111111111111111111111111111111111"
        \\
    ;

    // Act
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);

    // Assert
    try testing.expect(cfg.tls.enabled);
    try testing.expectEqual(@as(u16, 7000), cfg.tls.port);
    try testing.expectEqualStrings("/etc/onyx/leaf.pem", cfg.tls.cert_path.?);
    try testing.expectEqualStrings("/etc/onyx/leaf.key", cfg.tls.key_path.?);
    try testing.expectEqualStrings("irc.example.test", cfg.tls.dns_name);
    try testing.expect(cfg.tls.request_client_cert);
    // These three keys were declared in the schema but never parsed — a TLS 1.2
    // opt-in (and resumption/0-RTT) was silently ignored. Guard the wiring.
    try testing.expect(cfg.tls.enable_tls12);
    try testing.expect(cfg.tls.enable_resumption);
    try testing.expectEqual(@as(u32, 16384), cfg.tls.early_data_max_size);
    try testing.expect(cfg.tls.raw_public_key);
    try testing.expectEqual(@as(usize, 1), cfg.tls.ech_keys.len);
    try testing.expectEqualStrings("/etc/onyx/echconfig.bin", cfg.tls.ech_keys[0].config_path);
    try testing.expectEqual(@as([32]u8, @splat(0x11)), cfg.tls.ech_keys[0].private_key);
}

test "parseToml: [[tls.ech_keys]] rejects malformed private key" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[tls]
        \\enabled = true
        \\[[tls.ech_keys]]
        \\config_path = "/etc/onyx/echconfig.bin"
        \\private_key = "abcd"
        \\
    ;

    try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
}

test "parseToml: [tls] policy keys default to the safe values" {
    const allocator = testing.allocator;
    var cfg = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[tls]\nenabled = true\n", .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.tls.alpn == null);
    try testing.expect(cfg.tls.strict_alpn and !cfg.tls.require_hybrid_kex and !cfg.tls.allow_mldsa_client_cert);
    try testing.expectEqual(@as(usize, 1), cfg.tlsAlpnProtocols().len);
    try testing.expectEqualStrings("irc", cfg.tlsAlpnProtocols()[0]);
    try testing.expect(!cfg.tls.cert_compression);
    try testing.expect(!cfg.tls.enforce_cert_signature_algorithms);
    try testing.expect(cfg.tls.ticket_lifetime_seconds == null);
    try testing.expect(cfg.tls.mooring_max_meshpass_len == null);
    try testing.expect(!cfg.tls.debug_log);
}

test "parseToml: [tls] policy keys project onto Config" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[mesh]
        \\mesh_pass = "0123456789"
        \\[tls]
        \\enabled = true
        \\alpn = ["irc", "ircv3"]
        \\strict_alpn = false
        \\cert_compression = true
        \\enforce_cert_signature_algorithms = true
        \\ticket_lifetime = "12h"
        \\mooring_max_meshpass_len = 512
        \\debug_log = true
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(usize, 2), cfg.tlsAlpnProtocols().len);
    try testing.expectEqualStrings("irc", cfg.tlsAlpnProtocols()[0]);
    try testing.expectEqualStrings("ircv3", cfg.tlsAlpnProtocols()[1]);
    try testing.expect(!cfg.tls.strict_alpn);
    try testing.expect(cfg.tls.cert_compression);
    try testing.expect(cfg.tls.enforce_cert_signature_algorithms);
    try testing.expectEqual(@as(?u32, 43_200), cfg.tls.ticket_lifetime_seconds);
    try testing.expectEqual(@as(?u16, 512), cfg.tls.mooring_max_meshpass_len);
    try testing.expect(cfg.tls.debug_log);

    var off = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[tls]\nalpn = []\nticket_lifetime = 604800\n", .{});
    defer off.deinit(allocator);
    try testing.expectEqual(@as(usize, 0), off.tlsAlpnProtocols().len);
    try testing.expectEqual(@as(?u32, 604_800), off.tls.ticket_lifetime_seconds);

    // A cap that admits the decoded admission token (10 bytes) is accepted.
    var max_meshpass_ok = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[tls]\nmooring_max_meshpass_len = 49152\n", .{});
    defer max_meshpass_ok.deinit(allocator);
    try testing.expectEqual(@as(?u16, 49152), max_meshpass_ok.tls.mooring_max_meshpass_len);

    var token_fits = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\nadmission_token = \"AAECAwQFBgcICQ==\"\n[tls]\nmooring_max_meshpass_len = 10\n", .{});
    defer token_fits.deinit(allocator);
    try testing.expectEqual(@as(?u16, 10), token_fits.tls.mooring_max_meshpass_len);
}

test "parseToml: [tls] policy keys fail closed on bad values" {
    const allocator = testing.allocator;
    const Case = struct { text: []const u8, err: TomlError };
    const cases = [_]Case{
        .{ .text = "[tls]\nalpn = \"irc\"\n", .err = error.@"tls.alpn" },
        .{ .text = "[tls]\nstrict_alpn = 1\n", .err = error.@"tls.strict_alpn" },
        .{ .text = "[tls]\nalpn = [\"\"]\n", .err = error.@"tls.alpn" },
        .{ .text = "[tls]\nalpn = [\"irc\", \"irc\"]\n", .err = error.@"tls.alpn" },
        .{ .text = "[tls]\nalpn = [1]\n", .err = error.@"tls.alpn" },
        .{ .text = "[tls]\nalpn = [\"a\",\"b\",\"c\",\"d\",\"e\",\"f\",\"g\",\"h\",\"i\"]\n", .err = error.@"tls.alpn" },
        .{ .text = "[tls]\ncert_compression = \"yes\"\n", .err = error.@"tls.cert_compression" },
        .{ .text = "[tls]\nenforce_cert_signature_algorithms = 1\n", .err = error.@"tls.enforce_cert_signature_algorithms" },
        .{ .text = "[tls]\ndebug_log = \"on\"\n", .err = error.@"tls.debug_log" },
        .{ .text = "[tls]\nticket_lifetime = 0\n", .err = error.@"tls.ticket_lifetime" },
        .{ .text = "[tls]\nticket_lifetime = 604801\n", .err = error.@"tls.ticket_lifetime" },
        .{ .text = "[tls]\nticket_lifetime = \"169h\"\n", .err = error.@"tls.ticket_lifetime" },
        .{ .text = "[tls]\nticket_lifetime = -5\n", .err = error.@"tls.ticket_lifetime" },
        .{ .text = "[tls]\nmooring_max_meshpass_len = 0\n", .err = error.@"tls.mooring_max_meshpass_len" },
        .{ .text = "[tls]\nmooring_max_meshpass_len = 49153\n", .err = error.@"tls.mooring_max_meshpass_len" },
        .{ .text = "[tls]\nmooring_max_meshpass_len = 65536\n", .err = error.@"tls.mooring_max_meshpass_len" },
        .{ .text = "[mesh]\nmesh_pass = \"0123456789\"\n[tls]\nmooring_max_meshpass_len = 9\n", .err = error.@"tls.mooring_max_meshpass_len" },
        // M1 carries the decoded admission token instead: 10 bytes as hex, as
        // base64, and an undecodable token bounded at the 448-byte maximum.
        .{ .text = "[mesh]\nadmission_token = \"00112233445566778899\"\n[tls]\nmooring_max_meshpass_len = 9\n", .err = error.@"tls.mooring_max_meshpass_len" },
        .{ .text = "[mesh]\nadmission_token = \"AAECAwQFBgcICQ==\"\n[tls]\nmooring_max_meshpass_len = 9\n", .err = error.@"tls.mooring_max_meshpass_len" },
        .{ .text = "[mesh]\nadmission_token = \"!!\"\n[tls]\nmooring_max_meshpass_len = 447\n", .err = error.@"tls.mooring_max_meshpass_len" },
        .{ .text = "[tls]\nratchet_max_skip = 64\n", .err = error.@"tls.ratchet_max_skip was removed: it never applied to the daemon" },
        .{ .text = "[tls]\ntreekem_max_members = 2\n", .err = error.@"tls.treekem_max_members was removed: it never applied to the daemon" },
        .{ .text = "[mesh]\nrequire_secured = \"false\"\n", .err = error.ParseError },
        .{ .text = "[tls]\nenabled = \"true\"\n", .err = error.ParseError },
        .{ .text = "[media]\nhidden_recorder = 1\n", .err = error.HiddenRecorderRefused },
    };
    for (cases) |case| {
        const text = try std.fmt.allocPrint(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n{s}", .{case.text});
        defer allocator.free(text);
        try testing.expectError(case.err, parseToml(allocator, text, .{}));
    }
}

test "configFieldClass: SNI and ECH material reload with the certificate on REHASH" {
    const expected: ConfigFieldClass = if (builtin.os.tag == .windows) .startup_only else .reloadable;
    try testing.expectEqual(expected, configFieldClass("tls.sni"));
    try testing.expectEqual(expected, configFieldClass("tls.ech_keys"));
}

test "GAP-K6 parseToml: [[tls.sni]] is the operator certificate list" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[tls]
        \\enabled = true
        \\cert_path = "/etc/onyx/default.pem"
        \\key_path = "/etc/onyx/default.key"
        \\[[tls.sni]]
        \\server_names = ["irc.example.test", "*.example.test"]
        \\cert_path = "/etc/onyx/example.pem"
        \\key_path = "/etc/onyx/example.key"
        \\[[tls.sni]]
        \\server_names = ["alt.test"]
        \\cert_path = "/etc/onyx/alt.pem"
        \\key_path = "/etc/onyx/alt.key"
        \\[[tls.ech_keys]]
        \\config_path = "/etc/onyx/echconfig.bin"
        \\private_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), cfg.tls.sni.len);
    try std.testing.expectEqualStrings("irc.example.test", cfg.tls.sni[0].server_names[0]);
    try std.testing.expectEqualStrings("*.example.test", cfg.tls.sni[0].server_names[1]);
    try std.testing.expectEqualStrings("/etc/onyx/example.pem", cfg.tls.sni[0].cert_path);
    try std.testing.expectEqualStrings("alt.test", cfg.tls.sni[1].server_names[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg.tls.ech_keys.len);
    try std.testing.expectEqualStrings("/etc/onyx/echconfig.bin", cfg.tls.ech_keys[0].config_path);
}

test "parseToml: [[tls.sni]] projects additional SNI certs onto Config" {
    // Arrange
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[tls]
        \\enabled = true
        \\cert_path = "/etc/onyx/default.pem"
        \\key_path = "/etc/onyx/default.key"
        \\[[tls.sni]]
        \\server_names = ["irc.example.test", "*.example.test"]
        \\cert_path = "/etc/onyx/example.pem"
        \\key_path = "/etc/onyx/example.key"
        \\[[tls.sni]]
        \\server_names = ["alt.test"]
        \\cert_path = "/etc/onyx/alt.pem"
        \\key_path = "/etc/onyx/alt.key"
        \\
    ;

    // Act
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);

    // Assert: the default cert is unaffected and both SNI entries parse in order.
    try testing.expectEqualStrings("/etc/onyx/default.pem", cfg.tls.cert_path.?);
    try testing.expectEqual(@as(usize, 2), cfg.tls.sni.len);
    try testing.expectEqual(@as(usize, 2), cfg.tls.sni[0].server_names.len);
    try testing.expectEqualStrings("irc.example.test", cfg.tls.sni[0].server_names[0]);
    try testing.expectEqualStrings("*.example.test", cfg.tls.sni[0].server_names[1]);
    try testing.expectEqualStrings("/etc/onyx/example.pem", cfg.tls.sni[0].cert_path);
    try testing.expectEqualStrings("/etc/onyx/example.key", cfg.tls.sni[0].key_path);
    try testing.expectEqual(@as(usize, 1), cfg.tls.sni[1].server_names.len);
    try testing.expectEqualStrings("alt.test", cfg.tls.sni[1].server_names[0]);
    try testing.expectEqualStrings("/etc/onyx/alt.pem", cfg.tls.sni[1].cert_path);
}

test "parseToml: [[tls.sni]] absent keeps sni empty (byte-identical default path)" {
    const allocator = testing.allocator;
    var cfg = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[tls]\nenabled=true\n", .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(usize, 0), cfg.tls.sni.len);
}

test "parseToml: a [[tls.sni]] entry missing required keys is rejected" {
    const allocator = testing.allocator;
    const base = "[node]\nid=1\n[listen]\nirc=6680\n[tls]\nenabled=true\n";
    // Missing key_path.
    try testing.expectError(error.ParseError, parseToml(
        allocator,
        base ++ "[[tls.sni]]\nserver_names=[\"a.test\"]\ncert_path=\"a.pem\"\n",
        .{},
    ));
    // Missing cert_path.
    try testing.expectError(error.ParseError, parseToml(
        allocator,
        base ++ "[[tls.sni]]\nserver_names=[\"a.test\"]\nkey_path=\"a.key\"\n",
        .{},
    ));
    // Missing server_names entirely.
    try testing.expectError(error.ParseError, parseToml(
        allocator,
        base ++ "[[tls.sni]]\ncert_path=\"a.pem\"\nkey_path=\"a.key\"\n",
        .{},
    ));
    // Empty server_names list.
    try testing.expectError(error.ParseError, parseToml(
        allocator,
        base ++ "[[tls.sni]]\nserver_names=[]\ncert_path=\"a.pem\"\nkey_path=\"a.key\"\n",
        .{},
    ));
}

test "parseToml: pq_cert_file and pq_key_file must be paired and prefer_pq_cert is boolean" {
    const base = "[node]\nid=1\n[listen]\nirc=6680\n[tls]\n";
    try testing.expectError(error.@"tls.pq_key_file", parseToml(testing.allocator, base ++ "pq_cert_file='pq.pem'\n", .{}));
    try testing.expectError(error.@"tls.pq_cert_file", parseToml(testing.allocator, base ++ "pq_key_file='pq.key'\n", .{}));
    try testing.expectError(error.@"tls.prefer_pq_cert", parseToml(testing.allocator, base ++ "prefer_pq_cert='yes'\n", .{}));
    var cfg = try parseToml(testing.allocator, base ++ "pq_cert_file='pq.pem'\npq_key_file='pq.key'\nprefer_pq_cert=false\n", .{});
    defer cfg.deinit(testing.allocator);
    try testing.expectEqualStrings("pq.pem", cfg.tls.pq_cert_file.?);
    try testing.expectEqualStrings("pq.key", cfg.tls.pq_key_file.?);
    try testing.expect(!cfg.tls.prefer_pq_cert);
}

test "parseToml: hybrid-only TLS excludes TLS 1.2, alternative groups and early data" {
    const base = "[node]\nid=1\n[listen]\nirc=6680\n[tls]\n";
    const strict = base ++ "require_hybrid_kex=true\n";
    for ([_][]const u8{
        strict ++ "enable_tls12=true\n",
        strict ++ "groups=['x25519']\n",
        strict ++ "groups=['MLKEM768']\n",
        strict ++ "groups=['X25519MLKEM768', 'P-256']\n",
        strict ++ "early_data_max_size=1\n",
        strict ++ "[webtransport]\nresumption=true\nearly_data=true\n",
        base ++ "require_hybrid_kex='true'\n",
    }) |bad| try testing.expectError(error.@"tls.require_hybrid_kex", parseToml(testing.allocator, bad, .{}));
    for ([_][]const u8{
        base ++ "allow_mldsa_client_cert=true\n",
        base ++ "request_client_cert=true\nallow_mldsa_client_cert=1\n",
    }) |bad| try testing.expectError(error.@"tls.allow_mldsa_client_cert", parseToml(testing.allocator, bad, .{}));
    var good = try parseToml(testing.allocator, strict ++ "groups=['X25519MLKEM768', 'SecP384r1MLKEM1024']\nenable_resumption=true\nrequest_client_cert=true\nallow_mldsa_client_cert=true\n", .{});
    defer good.deinit(testing.allocator);
    try testing.expect(good.tls.require_hybrid_kex and good.tls.allow_mldsa_client_cert);
}

test "tlsPolicyHint: rejected policy keys keep actionable repair guidance" {
    const hybrid = error.@"tls.require_hybrid_kex";
    const groups = error.@"tls.groups";
    const mldsa = error.@"tls.allow_mldsa_client_cert";
    const strict_alpn = error.@"tls.strict_alpn";

    const hybrid_hint = tlsPolicyHint(hybrid) orelse "";
    for ([_][]const u8{ "require_hybrid_kex", "enable_tls12", "early_data_max_size", "webtransport.early_data", "X25519MLKEM768" }) |part|
        try testing.expect(std.mem.indexOf(u8, hybrid_hint, part) != null);

    const groups_hint = tlsPolicyHint(groups) orelse "";
    for ([_][]const u8{ "1 to 8", "X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "x25519", "WebTransport", "P-256" }) |part|
        try testing.expect(std.mem.indexOf(u8, groups_hint, part) != null);

    const mldsa_hint = tlsPolicyHint(mldsa) orelse "";
    for ([_][]const u8{ "allow_mldsa_client_cert", "request_client_cert", "decline" }) |part|
        try testing.expect(std.mem.indexOf(u8, mldsa_hint, part) != null);

    const alpn_hint = tlsPolicyHint(strict_alpn) orelse "";
    for ([_][]const u8{ "true or false", "unmatched ALPN", "omit ALPN" }) |part|
        try testing.expect(std.mem.indexOf(u8, alpn_hint, part) != null);

    try testing.expect(std.mem.indexOf(u8, tlsPolicyHint(error.@"tls.alpn").?, "distinct") != null);
    try testing.expect(std.mem.indexOf(u8, tlsPolicyHint(error.@"webtransport.early_data").?, "resumption = true") != null);
    try testing.expect(std.mem.indexOf(u8, tlsPolicyHint(error.@"webtransport.resumption").?, "early_data = false") != null);
    try testing.expect(tlsPolicyHint(error.ParseError) == null);
}

test "parseToml: tls.groups maps IANA names in order and rejects bad lists" {
    const allocator = testing.allocator;
    const base = "[node]\nid=1\n[listen]\nirc=6680\n[tls]\n";
    {
        var cfg = try parseToml(allocator, base, .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.tls.groups == null);
    }
    {
        var cfg = try parseToml(allocator, base ++ "groups = [\"x25519\", \"P-256\", \"X25519MLKEM768\"]\n", .{});
        defer cfg.deinit(allocator);
        try testing.expectEqualSlices(supported_groups.NamedGroup, &.{ .x25519, .secp256r1, .x25519mlkem768 }, cfg.tls.groups.?);
    }
    for ([_][]const u8{
        "groups = []\n",
        "groups = [\"x448\"]\n",
        "groups = [\"x25519\", \"X25519\"]\n",
        "groups = \"x25519\"\n",
        "groups = [1]\n",
    }) |line| {
        const text = try std.mem.concat(allocator, u8, &.{ base, line });
        defer allocator.free(text);
        try testing.expectError(error.@"tls.groups", parseToml(allocator, text, .{}));
    }
    // secp256r1 alone is now supported for both TCP TLS and QUIC/WebTransport.
    {
        var cfg = try parseToml(allocator, base ++ "groups = [\"secp256r1\"]\n", .{});
        defer cfg.deinit(allocator);
        try testing.expectEqualSlices(supported_groups.NamedGroup, &.{.secp256r1}, cfg.tls.groups.?);
    }
    {
        var cfg = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\nwebtransport=8443\n[tls]\ngroups = [\"secp256r1\"]\n", .{});
        defer cfg.deinit(allocator);
        try testing.expectEqualSlices(supported_groups.NamedGroup, &.{.secp256r1}, cfg.tls.groups.?);
    }
}

test "parseToml: tls.delegated_credentials parses lifetimes and fails closed" {
    const allocator = testing.allocator;
    const base = "[node]\nid=1\n[listen]\nirc=6680\n[tls]\n";
    {
        var cfg = try parseToml(allocator, base, .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.tls.delegated_credentials == null);
    }
    {
        var cfg = try parseToml(allocator, base ++ "delegated_credentials = { valid = \"24h\" }\n", .{});
        defer cfg.deinit(allocator);
        const dc = cfg.tls.delegated_credentials.?;
        try testing.expectEqual(@as(u32, 86_400), dc.valid_seconds);
        try testing.expectEqual(@as(u32, 43_200), dc.renew_before_seconds);
        try testing.expectEqual(Config.DelegatedCredentials.Algorithm.ecdsa_p256, dc.algorithm);
    }
    {
        var cfg = try parseToml(allocator, base ++ "delegated_credentials = { valid = \"168h\", renew_before = 3600, algorithm = \"ed25519\" }\n", .{});
        defer cfg.deinit(allocator);
        const dc = cfg.tls.delegated_credentials.?;
        try testing.expectEqual(@as(u32, 604_800), dc.valid_seconds);
        try testing.expectEqual(@as(u32, 3600), dc.renew_before_seconds);
        try testing.expectEqual(Config.DelegatedCredentials.Algorithm.ed25519, dc.algorithm);
    }
    for ([_][]const u8{
        "delegated_credentials = { valid = \"169h\" }\n",
        "delegated_credentials = { valid = \"1h\", renew_before = \"1h\" }\n",
        "delegated_credentials = { valid = 0 }\n",
        "delegated_credentials = { algorithm = \"rsa\" }\n",
        "delegated_credentials = { lifetime = \"24h\" }\n",
        "delegated_credentials = true\n",
    }) |line| {
        const text = try std.mem.concat(allocator, u8, &.{ base, line });
        defer allocator.free(text);
        try testing.expectError(error.@"tls.delegated_credentials", parseToml(allocator, text, .{}));
    }
    try testing.expectError(
        error.@"tls.delegated_credentials.key_out_dir is not supported: the delegated private key never leaves process memory",
        parseToml(allocator, base ++ "delegated_credentials = { key_out_dir = \"/tmp\", valid = \"24h\" }\n", .{}),
    );
}

test "parseToml: webtransport QUIC policy defaults off and validates" {
    const allocator = testing.allocator;
    const base = "[node]\nid=1\n[listen]\nirc=6680\n";
    {
        var cfg = try parseToml(allocator, base, .{});
        defer cfg.deinit(allocator);
        try testing.expect(!cfg.webtransport.resumption);
        try testing.expect(!cfg.webtransport.early_data);
        try testing.expectEqual(@as(u32, 86_400), cfg.webtransport.ticket_lifetime_seconds);
        try testing.expect(cfg.webtransport.stateless_reset_key == null);
    }
    {
        var cfg = try parseToml(allocator, base ++ "[webtransport]\nresumption = true\nearly_data = true\nticket_lifetime = \"12h\"\nstateless_reset_key = \"" ++ "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f" ++ "\"\n", .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.webtransport.resumption);
        try testing.expect(cfg.webtransport.early_data);
        try testing.expectEqual(@as(u32, 43_200), cfg.webtransport.ticket_lifetime_seconds);
        try testing.expectEqual(@as([32]u8, @splat(0x0f)), cfg.webtransport.stateless_reset_key.?);
    }
    try testing.expectError(error.@"webtransport.early_data", parseToml(allocator, base ++ "[webtransport]\nearly_data = true\n", .{}));
    try testing.expectError(error.@"webtransport.resumption", parseToml(allocator, base ++ "[webtransport]\nresumption = 1\n", .{}));
    try testing.expectError(error.@"webtransport.ticket_lifetime", parseToml(allocator, base ++ "[webtransport]\nticket_lifetime = \"169h\"\n", .{}));
    try testing.expectError(error.@"webtransport.stateless_reset_key", parseToml(allocator, base ++ "[webtransport]\nstateless_reset_key = \"abcd\"\n", .{}));
    try testing.expectError(error.@"webtransport.stateless_reset_key", parseToml(allocator, base ++ "[webtransport]\nstateless_reset_key = \"" ++ "0000000000000000000000000000000000000000000000000000000000000000" ++ "\"\n", .{}));
}

test "parseToml: ktls = \"off\" is accepted and every other value is a removal error" {
    const allocator = testing.allocator;
    const base = "[node]\nid=1\n[listen]\nirc=6680\n[tls]\n";
    var cfg = try parseToml(allocator, base ++ "ktls = \"off\"\n", .{});
    cfg.deinit(allocator);
    for ([_][]const u8{ "ktls = \"txrx\"\n", "ktls = \"tx\"\n", "ktls = \"bogus\"\n", "ktls = true\n", "ktls = 1\n" }) |line| {
        const text = try std.fmt.allocPrint(allocator, "{s}{s}", .{ base, line });
        defer allocator.free(text);
        try testing.expectError(error.@"tls.ktls was removed for security reasons (kernel TLS CVEs): delete the key or set it to off", parseToml(allocator, text, .{}));
    }
    try testing.expect(tlsPolicyHint(error.@"tls.ktls was removed for security reasons (kernel TLS CVEs): delete the key or set it to off") != null);
}

test "parseToml: [tls] omitted keeps secure defaults" {
    // Arrange
    const allocator = testing.allocator;
    const text = "[node]\nid = 1\n[listen]\nirc = 6680\n";

    // Act
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);

    // Assert
    try testing.expect(!cfg.tls.enabled);
    try testing.expectEqual(@as(u16, 6697), cfg.tls.port);
    try testing.expectEqual(@as(?[]const u8, null), cfg.tls.cert_path);
    try testing.expectEqual(@as(?[]const u8, null), cfg.tls.key_path);
    try testing.expectEqualStrings("localhost", cfg.tls.dns_name);
}

test "parseToml: [acme] section projects onto Config" {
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
        \\renew_before_days = 45
        \\check_interval = "6h"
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
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);

    try testing.expect(cfg.acme.enabled);
    try testing.expect(cfg.acme.renewal_info);
    try testing.expectEqualStrings("https://acme.example/directory", cfg.acme.directory_url);
    try testing.expectEqualStrings("irc.example.test", cfg.acme.domain.?);
    try testing.expectEqualStrings("mailto:admin@example.test", cfg.acme.contact.?);
    try testing.expectEqual(@as(u16, 45), cfg.acme.renew_before_days);
    try testing.expectEqual(@as(u64, 6 * 60 * 60 * 1000), cfg.acme.check_interval_ms);
    try testing.expectEqualStrings("/etc/onyx/acme-ca.pem", cfg.acme.ca_bundle_path);
    try testing.expectEqual(@as(u64, 1048576), cfg.acme.ca_bundle_max_bytes);
    try testing.expectEqual(@as(u16, 14403), cfg.acme.challenge_port);
    try testing.expectEqual(@as(u32, 96), cfg.acme.max_steps);
    try testing.expect(cfg.acme.debug);
    try testing.expectEqual(@as(u64, 131072), cfg.acme.max_response_bytes);
    try testing.expectEqual(@as(u64, 256), cfg.acme.error_body_preview_bytes);
    try testing.expectEqual(@as(u64, 32768), cfg.acme.resolv_conf_max_bytes);
    try testing.expectEqual(@as(u16, 5353), cfg.acme.dns_port);
    try testing.expectEqual(@as(u32, 32), cfg.acme.http01_listen_backlog);
    try testing.expectEqual(@as(u32, 500), cfg.acme.http01_accept_poll_ms);
    try testing.expectEqual(@as(u32, 10), cfg.acme.http01_conn_read_timeout_sec);
}

test "parseToml: [acme] challenge, account key and dns-01 hook keys" {
    const allocator = testing.allocator;
    const head =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[tls]
        \\enabled = true
        \\cert_path = "/etc/onyx/tls/cert.pem"
        \\key_path = "/etc/onyx/tls/key.pem"
        \\[acme]
        \\
    ;
    {
        var cfg = try parseToml(allocator, head ++
            \\challenge = "dns-01"
            \\account_key_path = "/etc/onyx/tls/acct.pem"
            \\dns_hook = "/usr/local/libexec/onyx-dns-hook"
            \\dns_hook_timeout = "2m"
            \\dns_propagation_delay = "90s"
            \\
        , .{});
        defer cfg.deinit(allocator);
        try testing.expectEqual(acme_runner.ChallengeType.dns_01, cfg.acme.challenge);
        try testing.expectEqualStrings("/etc/onyx/tls/acct.pem", cfg.acme.account_key_path.?);
        try testing.expectEqualStrings("/usr/local/libexec/onyx-dns-hook", cfg.acme.dns_hook.?);
        try testing.expectEqual(@as(u32, 120_000), cfg.acme.dns_hook_timeout_ms);
        try testing.expectEqual(@as(u32, 90_000), cfg.acme.dns_propagation_delay_ms);
    }
    {
        var cfg = try parseToml(allocator, head ++ "challenge = \"tls-alpn-01\"\n", .{});
        defer cfg.deinit(allocator);
        try testing.expectEqual(acme_runner.ChallengeType.tls_alpn_01, cfg.acme.challenge);
        try testing.expectEqual(@as(?[]const u8, null), cfg.acme.account_key_path);
    }
    // Defaults.
    {
        var cfg = try parseToml(allocator, head, .{});
        defer cfg.deinit(allocator);
        try testing.expectEqual(acme_runner.ChallengeType.http_01, cfg.acme.challenge);
        try testing.expectEqual(@as(?[]const u8, null), cfg.acme.dns_hook);
        try testing.expectEqual(acme_runner.default_dns_hook_timeout_ms, cfg.acme.dns_hook_timeout_ms);
        try testing.expectEqual(acme_runner.default_dns_propagation_delay_ms, cfg.acme.dns_propagation_delay_ms);
    }
    // Fail closed.
    const bad = [_][]const u8{
        "challenge = \"tls-sni-01\"\n",
        "challenge = \"dns-01\"\n", // no hook
        "challenge = \"dns-01\"\ndns_hook = \"hook.sh\"\n", // relative
        "account_key_path = \"/etc/onyx/tls/key.pem\"\n", // aliases [tls].key_path
        "account_key_path = \"/etc/onyx/tls/cert.pem\"\n", // aliases [tls].cert_path
        "account_key_path = \"\"\n",
        "dns_hook_timeout = \"500ms\"\n",
        "dns_hook_timeout = \"11m\"\n",
        "dns_propagation_delay = \"2h\"\n",
    };
    for (bad) |tail| {
        const text = try std.mem.concat(allocator, u8, &.{ head, tail });
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }
}

test "parseToml: [geo] news TLS defaults verify and the CA bundle is configurable" {
    const allocator = testing.allocator;
    {
        var cfg = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[geo]\nenabled = true\n", .{});
        defer cfg.deinit(allocator);
        try testing.expect(!cfg.geo.news_insecure_tls);
        try testing.expectEqual(@as(?[]const u8, null), cfg.geo.news_ca_bundle);
        try testing.expectEqual(@as(u64, 4 << 20), cfg.geo.news_ca_bundle_max_bytes);
    }
    {
        var cfg = try parseToml(allocator,
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[geo]
            \\news_insecure_tls = true
            \\news_ca_bundle = "/etc/onyx/news-ca.pem"
            \\news_ca_bundle_max_bytes = 1048576
            \\
        , .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.geo.news_insecure_tls);
        try testing.expectEqualStrings("/etc/onyx/news-ca.pem", cfg.geo.news_ca_bundle.?);
        try testing.expectEqual(@as(u64, 1048576), cfg.geo.news_ca_bundle_max_bytes);
    }
    const bad = [_][]const u8{
        "[node]\nid = 1\n[listen]\nirc = 6680\n[geo]\nnews_ca_bundle = \"\"\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[geo]\nnews_ca_bundle_max_bytes = 1024\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[geo]\nnews_ca_bundle_max_bytes = 134217728\n",
    };
    for (bad) |text| try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
}

test "parseToml: [acme] omitted keeps renewal disabled defaults and validates ranges" {
    const allocator = testing.allocator;
    var cfg = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer cfg.deinit(allocator);

    try testing.expect(!cfg.acme.enabled);
    try testing.expect(!cfg.acme.renewal_info);
    try testing.expectEqualStrings(acme_default_directory_url, cfg.acme.directory_url);
    try testing.expectEqual(@as(?[]const u8, null), cfg.acme.domain);
    try testing.expectEqual(@as(?[]const u8, null), cfg.acme.contact);
    try testing.expectEqual(@as(u16, 30), cfg.acme.renew_before_days);
    try testing.expectEqual(@as(u64, 12 * 60 * 60 * 1000), cfg.acme.check_interval_ms);
    try testing.expectEqualStrings(acme_cli.default_ca_bundle, cfg.acme.ca_bundle_path);
    try testing.expectEqual(@as(u64, acme_cli.default_ca_bundle_max_bytes), cfg.acme.ca_bundle_max_bytes);
    try testing.expectEqual(acme_cli.default_challenge_port, cfg.acme.challenge_port);
    try testing.expectEqual(@as(u32, @intCast(acme_runner.default_max_steps)), cfg.acme.max_steps);
    try testing.expect(!cfg.acme.debug);
    try testing.expectEqual(@as(u64, acme_runner.default_max_response_bytes), cfg.acme.max_response_bytes);
    try testing.expectEqual(@as(u64, acme_runner.default_error_body_preview_bytes), cfg.acme.error_body_preview_bytes);
    try testing.expectEqual(@as(u64, acme_runner.default_resolv_conf_max_bytes), cfg.acme.resolv_conf_max_bytes);
    try testing.expectEqual(acme_runner.default_dns_port, cfg.acme.dns_port);
    try testing.expectEqual(@as(u32, acme_http01_listener.default_listen_backlog), cfg.acme.http01_listen_backlog);
    try testing.expectEqual(acme_http01_listener.default_accept_poll_ms, cfg.acme.http01_accept_poll_ms);
    try testing.expectEqual(acme_http01_listener.default_conn_read_timeout_sec, cfg.acme.http01_conn_read_timeout_sec);

    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[acme]
        \\renew_before_days = 0
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[acme]
        \\renew_before_days = 90
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[acme]
        \\check_interval = "0s"
        \\
    , .{}));
    try testing.expectError(error.ParseError, parseToml(allocator,
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[acme]
        \\renewal_info = "true"
        \\
    , .{}));
}

test "parseToml: [sts] section projects onto Config" {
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
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.sts.enabled);
    try testing.expectEqual(@as(u32, 604800), cfg.sts.duration);
    try testing.expectEqual(@as(u16, 7000), cfg.sts.port);
    try testing.expect(cfg.sts.preload);
}

test "parseToml: [sts] omitted keeps secure defaults" {
    const allocator = testing.allocator;
    var cfg = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer cfg.deinit(allocator);
    // STS off by default; never force-upgrade a plaintext deployment.
    try testing.expect(!cfg.sts.enabled);
    try testing.expectEqual(@as(u32, 2_592_000), cfg.sts.duration);
    try testing.expectEqual(@as(u16, 6697), cfg.sts.port);
    try testing.expect(!cfg.sts.preload);
}

test "parseToml: [webauthn] section projects rp_id + origins" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[webauthn]
        \\rp_id = "chat.example"
        \\origins = ["https://chat.example", "https://alt.example:8443"]
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expectEqualStrings("chat.example", cfg.webauthn.rp_id.?);
    try testing.expectEqual(@as(usize, 2), cfg.webauthn.origins.len);
    try testing.expectEqualStrings("https://chat.example", cfg.webauthn.origins[0]);
    try testing.expectEqualStrings("https://alt.example:8443", cfg.webauthn.origins[1]);
    // Hardening flags default off.
    try testing.expect(!cfg.webauthn.require_uv);
    try testing.expect(!cfg.webauthn.require_attestation);
}

test "parseToml: [webauthn] require_uv + require_attestation project when set" {
    const allocator = testing.allocator;
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[webauthn]
        \\rp_id = "chat.example"
        \\origins = ["https://chat.example"]
        \\require_uv = true
        \\require_attestation = true
        \\
    ;
    var cfg = try parseToml(allocator, text, .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.webauthn.require_uv);
    try testing.expect(cfg.webauthn.require_attestation);
}

test "parseToml: [webauthn] omitted leaves the feature inert" {
    const allocator = testing.allocator;
    var cfg = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.webauthn.rp_id == null);
    try testing.expectEqual(@as(usize, 0), cfg.webauthn.origins.len);
    try testing.expect(!cfg.webauthn.require_uv);
    try testing.expect(!cfg.webauthn.require_attestation);
}

test "meshCloakSecretMissing: cloak federation guard flags meshed node with no shared secret" {
    const allocator = testing.allocator;

    // Meshed (has a peer) but no [cloak] secret → per-boot random keys that break
    // ban federation and evaporate on restart. The guard must fire.
    {
        var cfg = try parseToml(allocator,
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[mesh]
            \\connect = ["[::1]:6900"]
            \\
        , .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.meshCloakSecretMissing());
    }

    // Meshed WITH a shared secret → keys are derived, cloaks federate. No fire.
    {
        var cfg = try parseToml(allocator,
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[mesh]
            \\connect = ["[::1]:6900"]
            \\[cloak]
            \\secret = "shared-across-the-mesh"
            \\
        , .{});
        defer cfg.deinit(allocator);
        try testing.expect(!cfg.meshCloakSecretMissing());
    }

    // Listen-only mesh node (peers dial IN, empty [mesh] connect) with no secret
    // → same federation hazard; the guard must fire on [listen] s2s too.
    {
        var cfg = try parseToml(allocator,
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\s2s = 7700
            \\
        , .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.meshCloakSecretMissing());
    }

    // Standalone node (no peers, no s2s listener), no secret → per-boot key is
    // fine, nothing to federate. No fire.
    {
        var cfg = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
        defer cfg.deinit(allocator);
        try testing.expect(!cfg.meshCloakSecretMissing());
    }
}

test {
    testing.refAllDecls(@This());
}

test "persistent logging configuration owns its path and rejects malformed settings" {
    const base = "[node]\nid=1\n[listen]\nirc=6680\n";
    var cfg = try parseToml(testing.allocator, base ++ "[logging]\nstderr_file=\"/var/log/onyx-server.log\"\n", .{});
    defer cfg.deinit(testing.allocator);
    try testing.expectEqualStrings("/var/log/onyx-server.log", cfg.logging.stderr_file.?);
    var absent = try parseToml(testing.allocator, base, .{});
    defer absent.deinit(testing.allocator);
    try testing.expect(absent.logging.stderr_file == null);
    try testing.expectError(error.ParseError, parseToml(testing.allocator, base ++ "[logging]\nstderr_file=42\n", .{}));
    try testing.expectError(error.ParseError, parseToml(testing.allocator, base ++ "[logging]\nstderr_file=\"\"\n", .{}));
}

test "persistent logging configuration releases ownership at every allocation failure" {
    const Sweep = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var cfg = try parseToml(allocator, "[node]\nid=1\n[listen]\nirc=6680\n[logging]\nstderr_file=\"/var/log/onyx-server.log\"\n", .{});
            defer cfg.deinit(allocator);
            try testing.expectEqualStrings("/var/log/onyx-server.log", cfg.logging.stderr_file.?);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Sweep.run, .{});
}

test "parseToml: cloak rejects empty secrets and malformed public suffixes" {
    inline for (.{
        "[cloak]\nsecret=''\n",
        "[cloak]\nprevious_secret='  '\n",
        "[cloak]\nsuffix='bad suffix'\n",
        "[cloak]\nsuffix='-bad.onyx'\n",
    }) |section| {
        try testing.expectError(error.ParseError, parseToml(testing.allocator, "[node]\nid=1\n[listen]\nirc=6680\n" ++ section, .{}));
    }
}

test "trusted proxy configuration accepts only literal IP addresses" {
    const a = std.testing.allocator;
    const valid = "[node]\nid=1\n[listen]\nirc=6680\nproxy_protocol = true\ntrusted_proxies = [\"127.0.0.1\", \"::1\", \"2001:db8::1234\", \"::ffff:192.0.2.1\"]\n";
    var parsed = try parseToml(a, valid, .{});
    defer parsed.deinit(a);
    try std.testing.expectEqual(@as(usize, 4), parsed.listen.trusted_proxies.len);
    var empty = try parseToml(a, "[node]\nid=1\n[listen]\nirc=6680\nproxy_protocol = true\ntrusted_proxies = []\n", .{});
    defer empty.deinit(a);
    try std.testing.expect(empty.listen.proxy_protocol and empty.listen.trusted_proxies.len == 0);
    const invalid = [_][]const u8{
        "[node]\nid=1\n[listen]\nirc=6680\ntrusted_proxies = [\"127.0.0.1/32\"]\n",
        "[node]\nid=1\n[listen]\nirc=6680\ntrusted_proxies = [\"proxy.example\"]\n",
        "[node]\nid=1\n[listen]\nirc=6680\ntrusted_proxies = [\"\"]\n",
        "[node]\nid=1\n[listen]\nirc=6680\ntrusted_proxies = [\"127.0.0.1\", \"999.1.2.3\"]\n",
        "[node]\nid=1\n[listen]\nirc=6680\ntrusted_proxies = [\"2001:db8:::1\"]\n",
        "[node]\nid=1\n[listen]\nirc=6680\ntrusted_proxies = \"127.0.0.1\"\n",
        "[node]\nid=1\n[listen]\nirc=6680\ntrusted_proxies = [1]\n",
    };
    for (invalid) |text| {
        try std.testing.expectError(error.@"listen.trusted_proxies", parseToml(a, text, .{}));
        try std.testing.expectError(error.@"listen.trusted_proxies", @import("config_boot.zig").loadFromTextQuiet(a, text, .{ .port = 6680 }, .{}));
    }
    var loaded = try @import("config_boot.zig").loadFromTextQuiet(a, valid, .{ .port = 6680 }, .{});
    defer loaded.deinit(a);
    try std.testing.expectEqual(@as(usize, 4), loaded.config.trusted_proxies.len);
}

test "allowed_origins configuration validates origin entries and maps to boot config" {
    const a = std.testing.allocator;
    const valid = "[node]\nid=1\n[listen]\nirc=6680\nallowed_origins = [\"https://chat.onyx.example\", \"http://127.0.0.1:8080\"]\n";
    var loaded = try @import("config_boot.zig").loadFromTextQuiet(a, valid, .{ .port = 6680 }, .{});
    defer loaded.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), loaded.config.allowed_origins.len);
    try std.testing.expectEqualStrings("https://chat.onyx.example", loaded.config.allowed_origins[0]);

    for ([_][]const u8{
        "[node]\nid=1\n[listen]\nirc=6680\nallowed_origins = [\"not-an-origin\"]\n",
        "[node]\nid=1\n[listen]\nirc=6680\nallowed_origins = [\"https://chat.onyx.example/path\"]\n",
        "[node]\nid=1\n[listen]\nirc=6680\nallowed_origins = \"https://chat.onyx.example\"\n",
    }) |bad| {
        try std.testing.expectError(error.@"listen.allowed_origins", parseToml(a, bad, .{}));
    }
}

fn trustedProxyInvalidAllocationProbe(allocator: std.mem.Allocator) !void {
    const text = "[node]\nid=1\n[listen]\nirc=6680\ntrusted_proxies = [\"127.0.0.1\", \"::1\", \"bad.invalid\"]\n";
    var parsed = parseToml(allocator, text, .{}) catch |err| switch (err) {
        error.@"listen.trusted_proxies" => return,
        else => return err,
    };
    parsed.deinit(allocator);
    return error.TestUnexpectedResult;
}

test "trusted proxy invalid list frees every owned allocation under OOM" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, trustedProxyInvalidAllocationProbe, .{});
}

fn cloakTestLookup(_: ?*anyopaque, allocator: std.mem.Allocator, name: []const u8) anyerror![]const u8 {
    const value = if (std.mem.eql(u8, name, "MODE")) "opaque" else if (std.mem.eql(u8, name, "mode-file")) "hierarchical" else return error.NotFound;
    return allocator.dupe(u8, value);
}

test "cloak configuration validates shape parserValue types and mode" {
    const a = std.testing.allocator;
    const base = "[node]\nid=1\n[listen]\nirc=6680\n";
    const Case = struct { text: []const u8, expected: TomlError };
    const cases = [_]Case{
        .{ .text = "[cloak]\nsecret=42\n", .expected = error.@"cloak.secret" },
        .{ .text = "[cloak]\nsecret=[]\n", .expected = error.@"cloak.secret" },
        .{ .text = "[cloak]\nprevious_secret={}\n", .expected = error.@"cloak.previous_secret" },
        .{ .text = "[cloak]\nsuffix=false\n", .expected = error.@"cloak.suffix" },
        .{ .text = "[cloak]\nmode=1\n", .expected = error.@"cloak.mode" },
        .{ .text = "[cloak]\nmode=\"OPAQUE\"\n", .expected = error.@"cloak.mode" },
        .{ .text = "[cloak]\nmode=\"opaque-typo\"\n", .expected = error.@"cloak.mode" },
        .{ .text = "[cloak]\naccount_cloak=\"true\"\n", .expected = error.@"cloak.account_cloak" },
        .{ .text = "[cloak]\nanon_epoch_secs=\"0\"\n", .expected = error.@"cloak.anon_epoch_secs" },
        .{ .text = "[cloak]\nanon_epoch_secs=-1\n", .expected = error.ParseError },
        .{ .text = "[cloak]\nanon_epoch_secs=31536001\n", .expected = error.ParseError },
        .{ .text = "[cloak]\nsecret=null\n", .expected = error.InvalidNumber },
    };
    try std.testing.expectError(error.cloak, parseToml(a, "cloak=7\n" ++ base, .{}));
    for (cases) |case| {
        const text = try std.mem.concat(a, u8, &.{ base, case.text });
        defer a.free(text);
        try std.testing.expectError(case.expected, parseToml(a, text, .{}));
    }
    var defaults = try parseToml(a, base, .{});
    defer defaults.deinit(a);
    try std.testing.expect(defaults.cloak.secret == null and defaults.cloak.previous_secret == null and defaults.cloak.mode == null);
    try std.testing.expect(!defaults.cloak.account_cloak);
    try std.testing.expectEqual(@as(u64, 1_209_600), defaults.cloak.anon_epoch_secs);
    const resolver = Resolver{ .env = cloakTestLookup, .file = cloakTestLookup };
    for ([_][]const u8{ "opaque", "hierarchical", "env:MODE", "@file:mode-file" }) |input| {
        const text = try std.fmt.allocPrint(a, "{s}[cloak]\nsecret=\"new\"\nprevious_secret=\"old\"\nmode=\"{s}\"\naccount_cloak=true\nanon_epoch_secs=0\n", .{ base, input });
        defer a.free(text);
        var cfg = try parseToml(a, text, resolver);
        defer cfg.deinit(a);
        try std.testing.expectEqualStrings("new", cfg.cloak.secret.?);
        try std.testing.expectEqualStrings("old", cfg.cloak.previous_secret.?);
        try std.testing.expectEqualStrings(if (std.mem.eql(u8, input, "env:MODE")) "opaque" else if (std.mem.eql(u8, input, "@file:mode-file")) "hierarchical" else input, cfg.cloak.mode.?);
        try std.testing.expect(cfg.cloak.account_cloak);
        try std.testing.expectEqual(@as(u64, 0), cfg.cloak.anon_epoch_secs);
    }
}

test "cloak configuration allocation failures release projected values" {
    const Probe = struct {
        fn run(a: std.mem.Allocator) !void {
            var cfg = try parseToml(a, "[node]\nid=1\n[listen]\nirc=6680\n[cloak]\nsecret=\"new\"\nprevious_secret=\"old\"\nmode=\"env:MODE\"\n", .{ .env = cloakTestLookup });
            defer cfg.deinit(a);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Probe.run, .{});
}

test "cloak parserValue descendant tables rejected by field" {
    const a = std.testing.allocator;
    const base = "[node]\nid=1\n[listen]\nirc=6680\n";
    const Case = struct { name: []const u8, expected: TomlError };
    for ([_]Case{
        .{ .name = "secret", .expected = error.@"cloak.secret" },
        .{ .name = "previous_secret", .expected = error.@"cloak.previous_secret" },
        .{ .name = "suffix", .expected = error.@"cloak.suffix" },
        .{ .name = "mode", .expected = error.@"cloak.mode" },
        .{ .name = "account_cloak", .expected = error.@"cloak.account_cloak" },
        .{ .name = "anon_epoch_secs", .expected = error.@"cloak.anon_epoch_secs" },
    }) |case| {
        for ([_]bool{ false, true }) |array_table| {
            const text = try std.fmt.allocPrint(a, "{s}{s}cloak.{s}{s}\nx=1\n", .{ base, if (array_table) "[[" else "[", case.name, if (array_table) "]]" else "]" });
            defer a.free(text);
            try std.testing.expectError(case.expected, parseToml(a, text, .{}));
        }
    }
}

test "cloak parserValue bare date secret retains text" {
    const a = std.testing.allocator;
    var cfg = try parseToml(a, "[node]\nid=1\n[listen]\nirc=6680\n[cloak]\nsecret=1979-05-27\n", .{});
    defer cfg.deinit(a);
    try std.testing.expectEqualStrings("1979-05-27", cfg.cloak.secret.?);
}

fn cloakOomLookup(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8) anyerror![]const u8 {
    return error.OutOfMemory;
}

test "cloak parserValue resolver failures retain field or allocation error" {
    const a = std.testing.allocator;
    const base = "[node]\nid=1\n[listen]\nirc=6680\n[cloak]\n";
    const Case = struct { field: []const u8, expected: TomlError };
    for ([_]Case{
        .{ .field = "secret", .expected = error.@"cloak.secret" },
        .{ .field = "previous_secret", .expected = error.@"cloak.previous_secret" },
        .{ .field = "mode", .expected = error.@"cloak.mode" },
    }) |case| {
        for ([_][]const u8{ "env:MISSING", "@file:missing" }) |reference| {
            const text = try std.fmt.allocPrint(a, "{s}{s}=\"{s}\"\n", .{ base, case.field, reference });
            defer a.free(text);
            try std.testing.expectError(case.expected, parseToml(a, text, .{ .env = cloakTestLookup, .file = cloakTestLookup }));
            try std.testing.expectError(error.OutOfMemory, parseToml(a, text, .{ .env = cloakOomLookup, .file = cloakOomLookup }));
        }
    }
}

test "parseToml: [limits] whowas_max_entries projects with bounded range" {
    const allocator = testing.allocator;
    var cfg = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[limits]\nwhowas_max_entries = 42\n", .{});
    defer cfg.deinit(allocator);
    try testing.expectEqual(@as(u32, 42), cfg.limits.whowas_max_entries);

    var defaults = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer defaults.deinit(allocator);
    try testing.expectEqual(@as(u32, 20), defaults.limits.whowas_max_entries);

    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[limits]\nwhowas_max_entries = 0\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[limits]\nwhowas_max_entries = 101\n", .{}));
}

test "parseToml: [media] recording keys default off and require a directory when enabled" {
    const allocator = testing.allocator;
    var defaults = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n", .{});
    defer defaults.deinit(allocator);
    try testing.expect(!defaults.media.recording_enabled);
    try testing.expect(defaults.media.recording_dir == null);
    try testing.expectEqual(@as(u32, 7), defaults.media.recording_retention_days);

    var enabled = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[media]\nrecording_enabled = true\nrecording_dir = \"recordings\"\nrecording_retention_days = 3\n", .{});
    defer enabled.deinit(allocator);
    try testing.expect(enabled.media.recording_enabled);
    try testing.expectEqualStrings("recordings", enabled.media.recording_dir.?);
    try testing.expectEqual(@as(u32, 3), enabled.media.recording_retention_days);

    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[media]\nrecording_enabled = true\n", .{}));
    try testing.expectError(error.ParseError, parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[media]\nrecording_enabled = true\nrecording_dir = \"\"\n", .{}));
}

test "parseToml: [mesh].presence_store_path is owned and optional" {
    const allocator = testing.allocator;
    var source = "[node]\nid = 1\n[listen]\nirc = 6667\n[mesh]\npresence_store_path = \"state/mesh-presence.wal\"\n".*;
    var cfg = try parseToml(allocator, &source, .{});
    defer cfg.deinit(allocator);
    @memset(&source, 0);
    try testing.expectEqualStrings("state/mesh-presence.wal", cfg.mesh.presence_store_path.?);

    var defaults = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6667\n", .{});
    defer defaults.deinit(allocator);
    try testing.expect(defaults.mesh.presence_store_path == null);
}

test "active mesh requires a durable guest presence path" {
    var cfg = try parseToml(testing.allocator, "[node]\nid = 1\n[listen]\nirc = 6667\n", .{});
    defer cfg.deinit(testing.allocator);
    try testing.expect(!cfg.meshPresenceStoreMissing());

    var listener = cfg;
    listener.listen.s2s = 7000;
    try testing.expect(listener.meshPresenceStoreMissing());
    listener.mesh.presence_store_path = "";
    try testing.expect(listener.meshPresenceStoreMissing());
    listener.mesh.presence_store_path = "private/mesh.wal";
    try testing.expect(!listener.meshPresenceStoreMissing());

    var dialer = cfg;
    dialer.mesh.connect = &.{"peer.example:7000"};
    try testing.expect(dialer.meshPresenceStoreMissing());

    var trusted = cfg;
    trusted.mesh.trust_roots = &.{"configured-root"};
    try testing.expect(trusted.meshPresenceStoreMissing());
}

test "parseToml: [storage].encryption_key validates 64-hex key and rejects malformed inputs" {
    const allocator = testing.allocator;
    const valid_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const good_text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[storage]
        \\encryption_key = "
    ++ valid_hex ++ "\"\n";
    var cfg = try parseToml(allocator, good_text, .{});
    defer cfg.deinit(allocator);
    try testing.expect(cfg.storage.encryption_key != null);

    const bad_len =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[storage]
        \\encryption_key = "abcd"
        \\
    ;
    try testing.expectError(error.ParseError, parseToml(allocator, bad_len, .{}));

    const bad_hex =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[storage]
        \\encryption_key = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
        \\
    ;
    try testing.expectError(error.ParseError, parseToml(allocator, bad_hex, .{}));
}

test "parseToml: [storage] key file permissions, mutual exclusion, and rotation keys" {
    const allocator = testing.allocator;
    const key1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const key2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const f1 = try tmp.dir.createFile(testing.io, "key1.hex", .{ .read = true, .truncate = true });
    try f1.writePositionalAll(testing.io, key1 ++ "\n", 0);
    if (comptime builtin.os.tag != .windows and std.posix.mode_t != u0) {
        try f1.setPermissions(testing.io, .fromMode(0o600));
    }
    f1.close(testing.io);

    const f2 = try tmp.dir.createFile(testing.io, "key2.hex", .{ .read = true, .truncate = true });
    try f2.writePositionalAll(testing.io, key2, 0);
    if (comptime builtin.os.tag != .windows and std.posix.mode_t != u0) {
        try f2.setPermissions(testing.io, .fromMode(0o600));
    }
    f2.close(testing.io);

    const p1 = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/key1.hex", .{tmp.sub_path});
    defer allocator.free(p1);
    const p2 = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/key2.hex", .{tmp.sub_path});
    defer allocator.free(p2);

    // 0o600 key files with rotation succeed.
    const ok_text = try std.fmt.allocPrint(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[storage]\nencryption_key_file = \"{s}\"\nprevious_encryption_key_file = \"{s}\"\n", .{ p1, p2 });
    defer allocator.free(ok_text);
    var ok_cfg = try parseToml(allocator, ok_text, .{});
    defer ok_cfg.deinit(allocator);
    try testing.expect(ok_cfg.storage.encryption_key != null);
    try testing.expect(ok_cfg.storage.previous_encryption_key != null);
    try testing.expect(!std.mem.eql(u8, &ok_cfg.storage.encryption_key.?, &ok_cfg.storage.previous_encryption_key.?));

    // Mutual exclusion rejected.
    const both_primary = try std.fmt.allocPrint(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[storage]\nencryption_key = \"{s}\"\nencryption_key_file = \"{s}\"\n", .{ key1, p1 });
    defer allocator.free(both_primary);
    try testing.expectError(error.ParseError, parseToml(allocator, both_primary, .{}));

    const both_prev = try std.fmt.allocPrint(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[storage]\nencryption_key = \"{s}\"\nprevious_encryption_key = \"{s}\"\nprevious_encryption_key_file = \"{s}\"\n", .{ key1, key2, p2 });
    defer allocator.free(both_prev);
    try testing.expectError(error.ParseError, parseToml(allocator, both_prev, .{}));

    // previous_encryption_key without primary rejected.
    const prev_only = "[node]\nid = 1\n[listen]\nirc = 6680\n[storage]\nprevious_encryption_key = \"" ++ key2 ++ "\"\n";
    try testing.expectError(error.ParseError, parseToml(allocator, prev_only, .{}));

    // POSIX group/world-readable key file (0o644) rejected.
    if (comptime builtin.os.tag != .windows and std.posix.mode_t != u0) {
        const f_bad = try tmp.dir.createFile(testing.io, "world.hex", .{ .read = true, .truncate = true });
        try f_bad.writePositionalAll(testing.io, key1, 0);
        try f_bad.setPermissions(testing.io, .fromMode(0o644));
        f_bad.close(testing.io);
        const p_bad = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/world.hex", .{tmp.sub_path});
        defer allocator.free(p_bad);
        const bad_mode = try std.fmt.allocPrint(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[storage]\nencryption_key_file = \"{s}\"\n", .{p_bad});
        defer allocator.free(bad_mode);
        try testing.expectError(error.ParseError, parseToml(allocator, bad_mode, .{}));
    }
}

test "parseToml: [mesh].pq_trust_roots validates formats, duplicates, presence store, and require_pq_auth" {
    const allocator = testing.allocator;
    const d1: [32]u8 = @splat(0x1a);
    const d2: [32]u8 = @splat(0x2b);
    const d3: [32]u8 = @splat(0x3c);
    const d1_hex = std.fmt.bytesToHex(d1, .lower);
    const d1_upper = std.fmt.bytesToHex(d1, .upper);
    const d2_hex = std.fmt.bytesToHex(d2, .lower);
    var d1_b64_buf: [std.base64.standard.Encoder.calcSize(32)]u8 = undefined;
    const d1_b64 = std.base64.standard.Encoder.encode(&d1_b64_buf, &d1);
    var d3_b64_buf: [std.base64.standard.Encoder.calcSize(32)]u8 = undefined;
    const d3_b64 = std.base64.standard.Encoder.encode(&d3_b64_buf, &d3);

    // Valid mixed encodings (plain hex, hybrid:-prefixed hex, base64) + require_pq_auth + classical roots.
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\nrequire_pq_auth = true\ntrust_roots = [\"{s}\"]\nadmission_roots = [\"{s}\"]\npq_trust_roots = [\"{s}\", \"hybrid:{s}\", \"{s}\"]\n",
            .{ d1_hex, d2_hex, d1_hex, d2_hex, d3_b64 },
        );
        defer allocator.free(text);
        var cfg = try parseToml(allocator, text, .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.mesh.require_pq_auth);
        try testing.expectEqual(@as(usize, 3), cfg.mesh.pq_trust_roots.len);
        try testing.expectEqualStrings(&d1_hex, cfg.mesh.pq_trust_roots[0]);
        try testing.expect(cfg.meshPresenceStoreMissing());
    }

    // pq_trust_roots alone marks a node meshed for meshPresenceStoreMissing.
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\npq_trust_roots = [\"hybrid:{s}\"]\n",
            .{d1_hex},
        );
        defer allocator.free(text);
        var cfg = try parseToml(allocator, text, .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.meshPresenceStoreMissing());
    }

    // TOFU with require_pq_auth = true (no classical pins) remains permitted.
    {
        var cfg = try parseToml(allocator, "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\nrequire_pq_auth = true\n", .{});
        defer cfg.deinit(allocator);
        try testing.expect(cfg.mesh.require_pq_auth);
        try testing.expectEqual(@as(usize, 0), cfg.mesh.pq_trust_roots.len);
    }

    // Classical trust_roots with require_pq_auth = false remains permitted without pq_trust_roots.
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\ntrust_roots = [\"{s}\"]\n",
            .{d1_hex},
        );
        defer allocator.free(text);
        var cfg = try parseToml(allocator, text, .{});
        defer cfg.deinit(allocator);
        try testing.expect(!cfg.mesh.require_pq_auth);
    }

    // require_pq_auth = true + trust_roots without pq_trust_roots fails closed.
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\nrequire_pq_auth = true\ntrust_roots = [\"{s}\"]\n",
            .{d1_hex},
        );
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }

    // require_pq_auth = true + admission_roots without pq_trust_roots fails closed.
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\nrequire_pq_auth = true\nadmission_roots = [\"{s}\"]\n",
            .{d1_hex},
        );
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }

    // Duplicate decoded digests across different spellings fail closed.
    const dup_pairs = [_][2][]const u8{
        .{ &d1_hex, &d1_hex },
        .{ &d1_hex, &d1_upper },
        .{ &d1_hex, d1_b64 },
    };
    for (dup_pairs) |pair| {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\npq_trust_roots = [\"{s}\", \"{s}\"]\n",
            .{ pair[0], pair[1] },
        );
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }
    {
        const text = try std.fmt.allocPrint(
            allocator,
            "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\npq_trust_roots = [\"{s}\", \"hybrid:{s}\"]\n",
            .{ d1_hex, d1_hex },
        );
        defer allocator.free(text);
        try testing.expectError(error.ParseError, parseToml(allocator, text, .{}));
    }

    // Malformed entries and wrong TOML shapes fail closed.
    const invalid_cases = [_][]const u8{
        "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\npq_trust_roots = [\"\"]\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\npq_trust_roots = [\"hybrid:\"]\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\npq_trust_roots = [\"not-a-digest\"]\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\npq_trust_roots = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
        "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\npq_trust_roots = [123]\n",
    };
    for (invalid_cases) |bad| {
        try testing.expectError(error.ParseError, parseToml(allocator, bad, .{}));
    }
}

test "parseToml: [mesh].pq_trust_roots releases ownership across all allocation failures" {
    const Sweep = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const text =
                "[node]\nid = 1\n[listen]\nirc = 6680\n[mesh]\nrequire_pq_auth = true\n" ++
                "trust_roots = [\"1111111111111111111111111111111111111111111111111111111111111111\"]\n" ++
                "pq_trust_roots = [\"hybrid:1111111111111111111111111111111111111111111111111111111111111111\", \"2222222222222222222222222222222222222222222222222222222222222222\"]\n";
            var cfg = try parseToml(allocator, text, .{});
            defer cfg.deinit(allocator);
            try testing.expectEqual(@as(usize, 2), cfg.mesh.pq_trust_roots.len);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Sweep.run, .{});
}
