// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Daemon-owned WebTransport listener (layer 7): the live UDP endpoint that
//! turns the from-scratch QUIC (`quic_conn`) + HTTP/3 + WebTransport
//! (`http3_conn`) stack into a real running server, and bridges each
//! WebTransport session to the daemon's ordinary IRC listener over a loopback
//! TCP proxy.
//!
//! Threading model (mirrors `native_media_transport.zig` exactly): a single
//! pump thread blocks on a UDP socket with a short recv timeout so it can
//! observe the stop flag, and is torn down + joined on `shutdown`/`deinit`.
//! No reactor / dispatch changes: the daemon already serves IRC over TCP, so
//! the WT user is handed to it as an ordinary local client via a loopback TCP
//! connection — there is no cross-thread injection into the reactor.
//!
//! Data flow for one WebTransport session
//! --------------------------------------
//!   browser ──QUIC/H3/WT bidi stream──▶ this pump ──TCP 127.0.0.1:irc──▶ daemon
//!   daemon  ──TCP──▶ this pump ──writeWtStream──▶ browser
//! IRC is a CRLF line protocol; we proxy raw bytes and let the daemon do all
//! the IRC framing. The WT bidi data stream is the first bidi stream the client
//! opens after the session is established.
//!
//! Connection demux (per inbound datagram)
//! ---------------------------------------
//! QUIC carries the connection identity in the packet's Destination Connection
//! ID. We demux:
//!   * long-header (Initial / Handshake) packets by the *client-chosen* DCID
//!     (stable for the whole handshake, RFC 9001 §5.2); a previously-unseen
//!     Initial DCID mints a new connection with a server-chosen SCID.
//!   * short-header (1-RTT) packets by our server SCID (the DCID the client
//!     addresses once it has learned our SCID, RFC 9000 §7.2).
//! Both keys point at the same connection slot, so a connection is reachable by
//! either id across its lifetime.
//!
//! DoS resistance / bounds (documented simplifications)
//! ----------------------------------------------------
//!   * `max_connections` caps the live connection table; a flood of fresh
//!     Initials past the cap is dropped (no per-flood allocation).
//!   * Each `Conn`/`Http3Conn`/proxy is fixed-shape; the QUIC engine already
//!     bounds per-connection buffers (flow control, bounded datagram inbox).
//!   * Anti-amplification (RFC 9000 §8.1): every new server connection is
//!     amplification-limited to 3× the bytes received until the peer's address
//!     is validated (a decrypted Handshake packet, or a returned Retry token).
//!     This gate lives in the `quic_conn` layer; the listener feeds it.
//!   * Version Negotiation (RFC 9000 §17.2.1): an Initial with an unsupported
//!     QUIC version is answered with a VN packet (listing v1) and no connection
//!     is created. The VN reply is always ≤ the triggering Initial, never an
//!     amplifier.
//!   * Retry (RFC 9000 §8.1.2): OFF by default (fast path). When
//!     `retry_policy = .always` (or `.under_load` past `retry_load_threshold`
//!     live connections), a fresh Initial WITHOUT a valid address-validation
//!     token is answered with a Retry packet instead of proceeding; the client
//!     re-sends its Initial carrying the token and is validated immediately. A
//!     replayed/expired/wrong-IP token is rejected (falls back to a new Retry).
//!   * Stateless reset (RFC 9000 §10.3): a short-header (1-RTT) datagram whose
//!     DCID matches no live connection is answered with a Stateless Reset. The
//!     16-byte token is HMAC(static_key, DCID) (§10.3.2): the static key is
//!     `stateless_reset_key` or is derived from the TLS signing key, so a
//!     restarted process recognises its predecessor's connections. Each new
//!     connection advertises its token in `stateless_reset_token` (§18.2). The
//!     reset is shaped like a 1-RTT packet, strictly shorter than the trigger
//!     (§10.3.3, loops terminate), never sent for a datagram that ends in one of
//!     our own tokens (a reflected reset), and token-bucket rate-limited (§21.11).
//!   * One server SCID per connection. Connection migration + path validation
//!     (RFC 9000 §9) ARE supported: a 1-RTT packet from a new source address on
//!     an established connection triggers a PATH_CHALLENGE to the new address
//!     (3×-budget-limited), and only a matching PATH_RESPONSE migrates `conn.peer`
//!     to it — the QUIC core (`quic_conn`) owns the state machine; the listener
//!     feeds it the per-datagram source and routes probes to the candidate path.
//!   * One WebTransport session per QUIC connection, one IRC bridge per
//!     session (the common deployment shape; `http3_conn` rejects a 2nd CONNECT).
//!   * Dual-stack UDP (`DualStackUdpSocket`): Linux uses one mapped socket;
//!     OpenBSD uses native sockets per family at the same port. Both serve peers
//!     (Linux IPv4 sources arrive mapped, surfaced back as real
//!     ipv4 `TransportAddress` for PROXY-protocol + logging). The per-connection
//!     peer address + reply path are family-agnostic — they already use
//!     `TransportAddress`. The media plane keeps its own IPv4-only `MediaSocket`.
//!   * PROXY-protocol carry of the real client address is OPTIONAL and OFF by
//!     default: the daemon sees the bridge's loopback identity. When the daemon
//!     trusts loopback as a PROXY source, set `send_proxy_header = true` to
//!     prepend a PROXY v1 line carrying the QUIC peer's address.

const std = @import("std");
const runtime_pause = @import("runtime_pause.zig");
pub const dormant_spawn_options: std.Thread.SpawnConfig = .{};
const platform = @import("../substrate/platform.zig");
const dlog = @import("dlog.zig");
const builtin = @import("builtin");
const sys = if (builtin.os.tag == .windows) std.os.linux else std.posix.system;
const os_runtime = @import("os_runtime.zig");
const native_network = @import("native_network.zig");
const posix = std.posix;
const TcpSocket = if (builtin.os.tag == .windows) usize else sys.fd_t;

const win = struct {
    const invalid_socket = std.math.maxInt(usize);
    const af_inet: i32 = 2;
    const af_inet6: i32 = 23;
    const sock_stream: i32 = 1;
    const ipproto_tcp: i32 = 6;
    const sol_socket: i32 = 0xffff;
    const so_error: i32 = 0x1007;
    const so_exclusiveaddruse: i32 = ~@as(i32, 0x0004);
    const fionbio: u32 = 0x8004667e;
    const interrupted: i32 = 10004;
    const would_block: i32 = 10035;
    const in_progress: i32 = 10036;
    const already: i32 = 10037;
    const SockAddr4 = extern struct { family: u16, port: u16, addr: [4]u8, zero: [8]u8 = @splat(0) };
    const SockAddr6 = extern struct { family: u16, port: u16, flowinfo: u32 = 0, addr: [16]u8, scope_id: u32 = 0 };
    const FdSet = extern struct { count: u32, sockets: [64]usize };
    const Timeval = extern struct { seconds: i32, microseconds: i32 };
    comptime {
        if (@sizeOf(SockAddr4) != 16 or @sizeOf(SockAddr6) != 28 or @sizeOf(FdSet) != 520 or @sizeOf(Timeval) != 8)
            @compileError("Windows WebTransport TCP socket ABI shape changed");
    }
    extern "ws2_32" fn WSAStartup(version_requested: u16, data: *anyopaque) callconv(.winapi) i32;
    extern "ws2_32" fn WSACleanup() callconv(.winapi) i32;
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) i32;
    extern "ws2_32" fn WSASocketW(family: i32, socket_type: i32, protocol: i32, protocol_info: ?*anyopaque, group: u32, flags: u32) callconv(.winapi) usize;
    extern "ws2_32" fn closesocket(socket: usize) callconv(.winapi) i32;
    extern "ws2_32" fn ioctlsocket(socket: usize, command: u32, value: *u32) callconv(.winapi) i32;
    extern "ws2_32" fn bind(socket: usize, address: *const SockAddr4, address_len: i32) callconv(.winapi) i32;
    extern "ws2_32" fn listen(socket: usize, backlog: i32) callconv(.winapi) i32;
    extern "ws2_32" fn getsockname(socket: usize, address: *SockAddr4, address_len: *i32) callconv(.winapi) i32;
    extern "ws2_32" fn getpeername(socket: usize, address: *anyopaque, address_len: *i32) callconv(.winapi) i32;
    extern "ws2_32" fn getsockopt(socket: usize, level: i32, option: i32, value: *anyopaque, length: *i32) callconv(.winapi) i32;
    extern "ws2_32" fn setsockopt(socket: usize, level: i32, option: i32, value: *const anyopaque, length: i32) callconv(.winapi) i32;
    extern "ws2_32" fn connect(socket: usize, address: *const anyopaque, address_len: i32) callconv(.winapi) i32;
    extern "ws2_32" fn accept(socket: usize, address: ?*anyopaque, address_len: ?*i32) callconv(.winapi) usize;
    extern "ws2_32" fn select(ignored_nfds: i32, readfds: ?*FdSet, writefds: ?*FdSet, exceptfds: ?*FdSet, timeout: *Timeval) callconv(.winapi) i32;
    extern "ws2_32" fn send(socket: usize, bytes: [*]const u8, length: i32, flags: i32) callconv(.winapi) i32;
    extern "ws2_32" fn recv(socket: usize, bytes: [*]u8, length: i32, flags: i32) callconv(.winapi) i32;
};

const quic_conn = @import("../proto/quic_conn.zig");
const quic_packet = @import("../proto/quic_packet.zig");
const quic_retry = @import("../proto/quic_retry.zig");
const http3_conn = @import("../proto/http3_conn.zig");
const quic_transport_params = @import("../proto/quic_transport_params.zig");
const quic_handshake = @import("../proto/quic_handshake.zig");
const supported_groups = @import("../proto/supported_groups.zig");
const tls_resumption = @import("../crypto/tls_resumption.zig");

/// Process-wide time-bounded single-use guard for accepted QUIC 0-RTT binders
/// (RFC 8446 §8). It is deliberately NOT carried across Helix: every listener
/// construction (cold start, `initRestored`) instead arms a quiet window of one
/// replay-retention period during which all 0-RTT is rejected (the handshake
/// still resumes at 1-RTT), so a flight captured before the restart cannot be
/// replayed into the new process (`armEarlyDataQuietWindow`).
var quic_replay_guard: quic_handshake.EarlyDataReplayGuard = .{};
/// RFC 8446 §8.3 ticket-age tolerance used for QUIC 0-RTT; also sizes the
/// replay guard's retention and the post-restart quiet window.
const quic_early_data_skew_ms: u32 = 10_000;

/// Process-wide QUIC handshake counters for `/metrics`. Globals (like the
/// replay guard) so listener copies across Helix never split or double count.
pub const QuicStats = struct {
    const group_count = @typeInfo(quic_handshake.KeyExchangeGroup).@"enum".field_names.len;
    /// Completed full handshakes by the fresh QUIC key-exchange group.
    groups: [group_count]std.atomic.Value(u64) = @splat(.init(0)),
    /// Completed PSK-resumed handshakes by their fresh key-exchange group.
    resumed_groups: [group_count]std.atomic.Value(u64) = @splat(.init(0)),
    /// Handshakes that completed with a PSK (RFC 8446 §2.2).
    resumptions: std.atomic.Value(u64) = .init(0),
    /// Completed handshakes whose 0-RTT offer was accepted / refused.
    early_data_accepted: std.atomic.Value(u64) = .init(0),
    early_data_rejected: std.atomic.Value(u64) = .init(0),
    /// Stateless Reset datagrams actually sent (RFC 9000 §10.3).
    stateless_resets_sent: std.atomic.Value(u64) = .init(0),

    fn onEstablished(
        self: *QuicStats,
        group: quic_handshake.KeyExchangeGroup,
        resumed: bool,
        early_offered: bool,
        early_accepted: bool,
    ) void {
        const group_index: usize = @backingInt(group);
        const groups = if (resumed) &self.resumed_groups else &self.groups;
        _ = groups[group_index].fetchAdd(1, .monotonic);
        if (resumed) _ = self.resumptions.fetchAdd(1, .monotonic);
        if (early_accepted) {
            _ = self.early_data_accepted.fetchAdd(1, .monotonic);
        } else if (early_offered) {
            _ = self.early_data_rejected.fetchAdd(1, .monotonic);
        }
    }

    /// Render every QUIC series, including zero-valued group labels, without
    /// allocating internally. Keep the established names and labels stable.
    pub fn writePrometheus(self: *const QuicStats, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
        try writeQuicCounterHeader(allocator, out, "onyx_quic_handshake_group_total", "Completed full QUIC handshakes by key exchange group");
        inline for (@typeInfo(quic_handshake.KeyExchangeGroup).@"enum".field_names, 0..) |name, index| {
            try out.print(allocator, "onyx_quic_handshake_group_total{{group=\"{s}\"}} {d}\n", .{ name, self.groups[index].load(.acquire) });
        }
        try writeQuicCounterHeader(allocator, out, "onyx_quic_resumed_handshake_group_total", "Completed resumed QUIC handshakes by fresh key exchange group");
        inline for (@typeInfo(quic_handshake.KeyExchangeGroup).@"enum".field_names, 0..) |name, index| {
            try out.print(allocator, "onyx_quic_resumed_handshake_group_total{{group=\"{s}\"}} {d}\n", .{ name, self.resumed_groups[index].load(.acquire) });
        }
        try writeQuicCounter(allocator, out, "onyx_quic_resumptions_total", "QUIC handshakes completed with PSK resumption", self.resumptions.load(.acquire));
        try writeQuicCounter(allocator, out, "onyx_quic_early_data_accepted_total", "QUIC handshakes whose 0-RTT was accepted", self.early_data_accepted.load(.acquire));
        try writeQuicCounter(allocator, out, "onyx_quic_early_data_rejected_total", "QUIC handshakes whose offered 0-RTT was rejected", self.early_data_rejected.load(.acquire));
        try writeQuicCounter(allocator, out, "onyx_quic_stateless_resets_sent_total", "QUIC Stateless Reset datagrams sent", self.stateless_resets_sent.load(.acquire));
    }

    fn writeQuicCounterHeader(allocator: std.mem.Allocator, out: *std.ArrayList(u8), name: []const u8, help: []const u8) !void {
        try out.print(allocator, "# HELP {s} {s}\n# TYPE {s} counter\n", .{ name, help, name });
    }

    fn writeQuicCounter(allocator: std.mem.Allocator, out: *std.ArrayList(u8), name: []const u8, help: []const u8, value: u64) !void {
        try writeQuicCounterHeader(allocator, out, name, help);
        try out.print(allocator, "{s} {d}\n", .{ name, value });
    }
};
pub var quic_stats: QuicStats = .{};

/// Operator QUIC policy from `[webtransport]` and `[tls] groups`. Applied to a
/// listener on cold start and to every Helix candidate, so a successor never
/// silently runs with a different policy than its configuration.
pub const QuicGroupOrder = struct {
    items: [quic_handshake.max_groups]quic_handshake.KeyExchangeGroup = undefined,
    len: usize = 0,

    pub fn slice(self: *const QuicGroupOrder) []const quic_handshake.KeyExchangeGroup {
        return self.items[0..self.len];
    }
};

pub const QuicPolicy = struct {
    resumption: bool = false,
    early_data: bool = false,
    ticket_lifetime_seconds: u32 = 86_400,
    stateless_reset_key: ?[32]u8 = null,
    group_order: []const quic_handshake.KeyExchangeGroup = &quic_handshake.default_group_order,
    group_order_inline: [quic_handshake.max_groups]quic_handshake.KeyExchangeGroup = undefined,
    group_order_inline_len: u8 = 0,

    pub fn groupOrderSlice(self: *const QuicPolicy) []const quic_handshake.KeyExchangeGroup {
        if (self.group_order_inline_len != 0) return self.group_order_inline[0..self.group_order_inline_len];
        return self.group_order;
    }
};

/// True when WebTransport should bridge over loopback using PROXY v2 +
/// `PP2_TYPE_SSL` (so the IRC listener sees real peer IPs and `is_tls = true`).
pub fn webtransportUsesLoopbackProxy(proxy_enabled: bool, trusted_proxies: []const []const u8) bool {
    if (!proxy_enabled) return false;
    for (trusted_proxies) |trusted| {
        if (std.mem.eql(u8, trusted, "127.0.0.1") or
            std.mem.eql(u8, trusted, "::1") or
            std.ascii.eqlIgnoreCase(trusted, "::ffff:127.0.0.1")) return true;
    }
    return false;
}

/// Map a TLS named group to the QUIC handshake enum when supported by QUIC.
pub fn quicGroupFor(group: supported_groups.NamedGroup) ?quic_handshake.KeyExchangeGroup {
    return switch (group) {
        .x25519mlkem768 => .x25519mlkem768,
        .secp256r1mlkem768 => .secp256r1mlkem768,
        .secp384r1mlkem1024 => .secp384r1mlkem1024,
        .mlkem512 => .mlkem512,
        .mlkem768 => .mlkem768,
        .mlkem1024 => .mlkem1024,
        .x25519 => .x25519,
        .secp256r1 => .secp256r1,
        else => null,
    };
}

/// The QUIC listener's group order for a `[tls] groups` list: the subset the
/// QUIC handshake implements, in the operator's order. Returned by value so it
/// has no lifetime tie to the config. Null when the list names no QUIC group.
pub fn quicGroupOrderFor(groups: []const supported_groups.NamedGroup) ?QuicGroupOrder {
    var out: QuicGroupOrder = .{};
    for (groups) |group| {
        const mapped = quicGroupFor(group) orelse continue;
        var seen = false;
        for (out.items[0..out.len]) |prior| if (prior == mapped) {
            seen = true;
            break;
        };
        if (!seen and out.len < out.items.len) {
            out.items[out.len] = mapped;
            out.len += 1;
        }
    }
    return if (out.len == 0) null else out;
}
const proxy_protocol = @import("../proto/proxy_protocol.zig");
const media_socket = @import("../substrate/media_socket.zig");
const dualstack_udp = @import("dualstack_udp.zig");
const windows_udp = @import("helix/native_windows_udp_socket.zig");
const windows_tcp = @import("helix/native_windows_socket.zig");

pub const MediaSocket = media_socket.MediaSocket;
pub const DualStackUdpSocket = dualstack_udp.DualStackUdpSocket;
pub const TransportAddress = media_socket.TransportAddress;
pub const loopback_be = media_socket.loopback_be;
pub const any_be = media_socket.any_be;

/// Default cap on concurrent QUIC connections (DoS bound). A flood of fresh
/// handshakes past this is dropped without allocation.
pub const default_max_connections: usize = 256;

/// Default live-connection count at/above which the `.under_load` Retry policy
/// starts forcing a stateless Retry round trip (half the connection cap).
pub const default_retry_load_threshold: usize = 128;

/// Default stateless-reset rate (RFC 9000 §10.3 / §21.11): a steady cap on
/// resets per second once the burst is spent, and a burst allowance for short
/// spikes. Kept low — a reset is only ever owed for a genuinely-unknown 1-RTT
/// DCID (e.g. a peer talking to state we lost on restart), so legitimate demand
/// is small, while a spoofed flood is throttled to a non-amplifying trickle.
pub const default_reset_rate_per_s: f64 = 100.0;
pub const default_reset_burst: u32 = 20;

/// Retry address-validation policy (RFC 9000 §8.1.2). See the field docs on
/// `WebTransportListener.retry_policy`.
pub const RetryPolicy = enum {
    /// Never issue a Retry; mint connections directly (anti-amplification still
    /// applies). The default fast path.
    never,
    /// Issue a Retry for every tokenless new Initial.
    always,
    /// Issue a Retry only once the live connection count reaches the threshold.
    under_load,
};

/// Scratch read buffer size for a single UDP datagram (QUIC keeps datagrams
/// under ~1252 bytes; allow generous slack).
const recv_buf_len: usize = 2048;

/// Scratch buffer for one TCP↔WT pump pass.
const proxy_chunk_len: usize = 4096;

/// Periodic timer tick: how often (in pump iterations of `recv_timeout_ms`) we
/// run `onTimeout` on every live connection to drive idle/PTO timers.
const recv_timeout_ms: u32 = 100;

fn lockSpin(mutex: *std.atomic.Mutex) void {
    while (!mutex.tryLock()) std.Thread.yield() catch {};
}

pub const Error = error{
    AlreadyStarted,
    BindFailed,
} || std.mem.Allocator.Error;

/// TLS material + transport identity the listener needs to stand up a QUIC
/// server connection. Mirrors what the daemon already loaded for its TLS
/// listener; `signing_key` is whichever key matches the leaf cert.
pub const TlsConfig = struct {
    cert_chain: []const []const u8,
    signing_key: quic_handshake.SigningKey,
};

/// One live QUIC connection and everything layered on it: the HTTP/3 +
/// WebTransport driver and (once a session is established) the loopback TCP
/// proxy carrying IRC bytes.
const Connection = struct {
    /// Server-chosen source connection id (the DCID short-header packets carry).
    scid: [quic_packet.max_connection_id_len]u8,
    scid_len: u8,
    /// Client-chosen Initial DCID (stable for the handshake); the other demux key.
    /// After a Retry this is the *post-Retry* DCID (= the server's Retry SCID),
    /// which the client now addresses; the ORIGINAL pre-Retry DCID lives in
    /// `orig_dcid` below and is what the `original_destination_connection_id`
    /// transport parameter must echo (RFC 9000 §7.3).
    init_dcid: [quic_packet.max_connection_id_len]u8,
    init_dcid_len: u8,
    /// The DCID of the client's FIRST Initial (RFC 9000 §7.3 ODCID). Without a
    /// Retry this equals `init_dcid`; after a Retry it is the pre-Retry DCID
    /// recovered from the token. Stable storage borrowed by the transport params.
    orig_dcid: [quic_packet.max_connection_id_len]u8,
    orig_dcid_len: u8,
    /// When this connection was minted after a Retry, the SCID the server placed
    /// in the Retry packet (= this connection's post-Retry `init_dcid`), which the
    /// `retry_source_connection_id` transport parameter MUST echo. Zero-length
    /// (`retry_scid_len == 0`) when no Retry occurred.
    retry_scid: [quic_packet.max_connection_id_len]u8,
    retry_scid_len: u8 = 0,
    /// The peer's UDP return address (learned from the first datagram; this layer
    /// does not support migration, so it is fixed for the connection's life).
    peer: TransportAddress,
    conn: *quic_conn.Conn,
    h3: *http3_conn.Http3Conn,
    /// Loopback TCP fd to the daemon's IRC listener, once a session establishes.
    irc_fd: ?TcpSocket = null,
    /// Tail bytes consumed from the WebTransport stream but not yet accepted by
    /// the nonblocking IRC socket. Kept per connection so a slow IRC client
    /// cannot stall the shared UDP pump or cause already-read bytes to vanish.
    pending_irc_write: std.ArrayList(u8) = .empty,
    /// Whether we already opened a server→client WT bidi stream for IRC output.
    /// We instead reuse the client's first WT bidi data stream; this records it.
    wt_stream_id: ?u64 = null,
    /// Whether the client's WT data stream has been observed yet.
    have_wt_stream: bool = false,
    /// Whether this connection's completed handshake was counted in
    /// `quic_stats` (exactly once).
    handshake_counted: bool = false,

    fn scidSlice(self: *const Connection) []const u8 {
        return self.scid[0..self.scid_len];
    }
    fn initDcidSlice(self: *const Connection) []const u8 {
        return self.init_dcid[0..self.init_dcid_len];
    }
    fn origDcidSlice(self: *const Connection) []const u8 {
        return self.orig_dcid[0..self.orig_dcid_len];
    }
    /// The `retry_source_connection_id` to advertise, or null when no Retry
    /// occurred for this connection.
    fn retryScidSlice(self: *const Connection) ?[]const u8 {
        if (self.retry_scid_len == 0) return null;
        return self.retry_scid[0..self.retry_scid_len];
    }
};

pub const WebTransportListener = struct {
    allocator: std.mem.Allocator,
    tls: TlsConfig,
    /// Local TCP port of the daemon's IRC listener (loopback bridge target).
    irc_port: u16,
    /// Borrowed daemon bind host; Windows bridges to an exact interface bind.
    irc_host: []const u8 = "127.0.0.1",
    /// Prepend a PROXY-protocol v1 header carrying the real QUIC peer address.
    /// Off by default (loopback identity); see module doc.
    send_proxy_header: bool = false,
    /// When `send_proxy_header` is true, emit PROXY protocol v2 with a
    /// `PP2_TYPE_SSL` (`PP2_CLIENT_SSL`) TLV so the loopback IRC listener
    /// recognizes the bridged WebTransport session as TLS-terminated.
    proxy_v2_tls: bool = false,
    /// Allowed browser Origin values for WebTransport Extended CONNECT.
    allowed_origins: []const []const u8 = &.{},
    /// Test-only switch forwarding the deterministic `/big` HTTP/3 response route.
    allow_test_big_route: bool = false,
    /// Interop / echo mode: when set, every WebTransport datagram received on a
    /// session is echoed straight back to the peer (RFC 9297/9220 datagram leg).
    /// Off in production (the IRC bridge carries stream bytes, not datagrams);
    /// the browser interop harness flips this on to validate the datagram path.
    echo_wt_datagrams: bool = false,
    max_connections: usize = default_max_connections,
    /// Test-only override used to force a live IRC bridge into backpressure.
    test_bridge_send_buffer: ?i32 = null,
    /// Diagnostic latch set after any bridge yields to socket backpressure.
    bridge_backpressure_seen: std.atomic.Value(bool) = .init(false),

    /// Retry policy (RFC 9000 §8.1.2). `.never` is the default fast path — a new
    /// Initial mints a connection directly (still anti-amplification-limited).
    /// `.always` issues a Retry for every tokenless Initial. `.under_load` issues
    /// a Retry only once the live connection count reaches `retry_load_threshold`
    /// (a cheap DoS valve: under attack, force every client through a stateless
    /// round trip before any per-connection state is allocated).
    retry_policy: RetryPolicy = .never,
    /// Live-connection count at/above which `.under_load` starts issuing Retries.
    retry_load_threshold: usize = default_retry_load_threshold,
    /// Per-process address-validation / stateless-reset key bundle (RFC 9000
    /// §8.1.2 / §10.3). Minted on first use from the OS CSPRNG.
    retry_secret: ?quic_retry.Secret = null,
    /// Bounded single-use cache for accepted Retry tokens (replay defense).
    token_replay: quic_retry.ReplayCache = .{},

    socket: ?DualStackUdpSocket = null,
    thread: ?std.Thread = null,
    worker_mutex: std.atomic.Mutex = .unlocked,
    legacy_joining: bool = false,
    worker_id: ?std.Thread.Id = null,
    runtime: runtime_pause.WorkerState = .{},
    stop_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// Bound local UDP port (0 until started).
    port: u16 = 0,

    /// Demux table: connection-id (owned dupe) → connection index in `conns`.
    by_cid: std.StringHashMapUnmanaged(usize) = .empty,
    /// Live connections. A slot is null once torn down (compacted lazily).
    conns: std.ArrayListUnmanaged(?*Connection) = .empty,

    /// Monotonic counter feeding the server-chosen SCID so each connection gets
    /// a unique id (no migration / no rotation — one SCID per connection).
    scid_counter: u64 = 0,

    /// Stateless-reset rate limiter (RFC 9000 §10.3 / §21.11): an unbounded reset
    /// responder is itself a reflection/DoS amplifier, so we cap resets to a
    /// token-bucket rate. `reset_tokens` is the current allowance (refilled over
    /// time up to `reset_burst`); `reset_last_refill_ns` is the last refill tick.
    reset_tokens: f64 = @floatFromInt(default_reset_burst),
    reset_last_refill_ns: u64 = 0,
    /// Resets per second once the burst is exhausted.
    reset_rate_per_s: f64 = default_reset_rate_per_s,
    /// Maximum reset burst (token-bucket capacity).
    reset_burst: u32 = default_reset_burst,
    /// Operator-supplied static stateless-reset key (RFC 9000 §10.3.2). When
    /// null the key is derived from the TLS signing key (`staticResetKey`), so
    /// every process serving the same certificate key — including one started
    /// after a crash, the case resets exist for — derives the same tokens.
    stateless_reset_key: ?[32]u8 = null,
    /// Cache of the key derived from the TLS signing key (cleared on TLS swap).
    derived_reset_key: ?[32]u8 = null,
    /// Tokens of recently emitted resets, so a reflected reset of ours is never
    /// answered (RFC 9000 §10.3.3 loop avoidance).
    recent_resets: quic_retry.RecentResets = .{},

    /// QUIC session resumption (RFC 9001 §4.5). Null ticket key = off: no
    /// NewSessionTicket is issued. Rotate by moving the old key to
    /// `quic_previous_ticket_key`.
    quic_ticket_key: ?[32]u8 = null,
    quic_previous_ticket_key: ?[32]u8 = null,
    quic_ticket_lifetime_seconds: u32 = 86_400,
    /// 0-RTT (RFC 9001 §4.6). OFF by default; needs `quic_ticket_key` too.
    /// The replay guard is process-wide (`quic_replay_guard`, time-bounded,
    /// with a post-start quiet window); it is per node, so multi-node replay
    /// protection needs a per-node ticket key (RFC 8446 §8 / RFC 9001 §9.2).
    /// NOTE: no config loader sets the `quic_*` / `stateless_reset_key`
    /// fields yet and they are not carried in `Snapshot` (integrator work).
    quic_enable_early_data: bool = false,
    /// Server key-exchange group order (HRR + key_share choice).
    quic_group_order_buf: [quic_handshake.max_groups]quic_handshake.KeyExchangeGroup = .{ .x25519mlkem768, .x25519, .x25519, .x25519, .x25519, .x25519, .x25519, .x25519 },
    quic_group_order_len: usize = quic_handshake.default_group_order.len,

    /// Install the operator QUIC policy. Resumption draws a fresh random
    /// ticket key for this process (distinct from the TCP TLS ticket key and
    /// never shared with another node), so a ticket resumes only here; a key
    /// already installed by an earlier call is kept. Turning resumption off
    /// wipes the keys. 0-RTT needs resumption (RFC 9001 §4.6.1).
    pub fn applyQuicPolicy(self: *WebTransportListener, policy: QuicPolicy) !void {
        if (policy.early_data and !policy.resumption) return error.InvalidQuicPolicy;
        if (policy.ticket_lifetime_seconds == 0 or policy.ticket_lifetime_seconds > 604_800) return error.InvalidQuicPolicy;
        const order = policy.groupOrderSlice();
        if (order.len == 0 or order.len > quic_handshake.max_groups) return error.InvalidQuicPolicy;
        var ticket_key: ?[32]u8 = self.quic_ticket_key;
        if (policy.resumption and ticket_key == null) {
            var fresh: [32]u8 = undefined;
            try platform.fillOsEntropy(&fresh);
            ticket_key = fresh;
        }
        if (!policy.resumption) {
            if (self.quic_ticket_key) |*key| std.crypto.secureZero(u8, key);
            if (self.quic_previous_ticket_key) |*key| std.crypto.secureZero(u8, key);
            ticket_key = null;
            self.quic_previous_ticket_key = null;
        }
        const reset_changed = !std.meta.eql(self.stateless_reset_key, policy.stateless_reset_key);
        self.quic_ticket_key = ticket_key;
        self.quic_ticket_lifetime_seconds = policy.ticket_lifetime_seconds;
        self.quic_enable_early_data = policy.resumption and policy.early_data;
        @memcpy(self.quic_group_order_buf[0..order.len], order);
        self.quic_group_order_len = order.len;
        self.stateless_reset_key = policy.stateless_reset_key;
        if (reset_changed) self.derived_reset_key = null;
    }

    pub fn init(allocator: std.mem.Allocator, tls: TlsConfig, irc_port: u16) WebTransportListener {
        armEarlyDataQuietWindow(wallClockSeconds());
        return .{ .allocator = allocator, .tls = tls, .irc_port = irc_port };
    }

    pub fn deinit(self: *WebTransportListener) void {
        self.runtime.requireDetached() catch @panic("managed worker must join and detach before deinit");
        self.shutdown();
        // Tear down any connections that survived (shutdown joins the pump first,
        // so nothing races us here).
        for (self.conns.items) |maybe| {
            if (maybe) |c| self.destroyConnection(c);
        }
        self.conns.deinit(self.allocator);
        var it = self.by_cid.keyIterator();
        while (it.next()) |k| self.allocator.free(k.*);
        self.by_cid.deinit(self.allocator);
        if (self.retry_secret) |*key| std.crypto.secureZero(u8, std.mem.asBytes(key));
        self.* = undefined;
    }

    /// Bind on `bind_be`:`port` (port 0 = ephemeral) and spawn the pump thread.
    ///
    /// `bind_be` is the legacy IPv4-in-network-byte-order bind selector kept for
    /// the existing `main.zig`/test call sites; it is mapped onto the dual-stack
    /// socket's `BindAddr` (so the socket itself is always `AF_INET6` with
    /// `IPV6_V6ONLY=0`, serving both families):
    ///   * `any_be` (0.0.0.0) → bind `[::]` (all interfaces, both families).
    ///   * `loopback_be` (127.0.0.1) → bind `::ffff:127.0.0.1` (v4-mapped loopback).
    ///   * any other configured v4 address → bind it v4-mapped.
    pub fn start(self: *WebTransportListener, bind_be: u32, port: u16) Error!void {
        return self.startAddress(bindAddrFromBe(bind_be), port);
    }

    fn startAddress(self: *WebTransportListener, address: DualStackUdpSocket.BindAddr, port: u16) Error!void {
        if (self.socket != null or self.runtime.view != null) return error.AlreadyStarted;
        var sock = DualStackUdpSocket.bind(address, port) catch return error.BindFailed;
        self.port = sock.localPort() catch {
            sock.deinit();
            return error.BindFailed;
        };
        sock.setRecvTimeoutMs(recv_timeout_ms);
        self.socket = sock;

        self.stop_flag.store(false, .release);
        self.thread = std.Thread.spawn(.{}, pumpLoop, .{self}) catch {
            self.socket.?.deinit();
            self.socket = null;
            return error.BindFailed;
        };
    }

    pub fn prepareColdResources(self: *WebTransportListener, io: std.Io, address: DualStackUdpSocket.BindAddr, port: u16) !void {
        if (self.socket != null or self.thread != null or self.runtime.view != null) return error.AlreadyStarted;
        try self.validatePolicy();
        try validateTls(self.tls);
        try self.runtime.pause.bindIo(io);
        var socket = try DualStackUdpSocket.bind(address, port);
        errdefer socket.deinit();
        socket.setRecvTimeoutMs(recv_timeout_ms);
        const actual_port = try socket.localPort();
        _ = try socket.capture();
        // NEW cold identity is prepared fallibly before READY. Inherited restore
        // never calls this and never replaces an existing Retry/reset secret.
        var seed: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        if (self.retry_secret == null) {
            try platform.fillOsEntropy(&seed);
            self.retry_secret = quic_retry.Secret.fromSeed(seed);
        }
        self.socket = socket;
        self.port = actual_port;
    }
    pub fn prepareInheritedResources(self: *WebTransportListener, io: std.Io) !void {
        lockSpin(&self.worker_mutex);
        defer self.worker_mutex.unlock();
        if (self.legacy_joining or self.thread != null or self.worker_id != null or self.runtime.view != null) return error.AlreadyStarted;
        const socket = if (self.socket) |*sock| sock else return error.NotPrepared;
        _ = try socket.capture();
        try self.runtime.pause.bindIo(io);
    }
    pub fn validateDormantRegistration(self: *WebTransportListener, control: *runtime_pause.start_gate.Control, view: *const runtime_pause.start_gate.View, slot: runtime_pause.start_gate.Slot) !void {
        try self.runtime.validateRegistration(control, view, slot, .webtransport, 0, self, dormant_spawn_options);
    }
    pub fn prepareDormantWorker(self: *WebTransportListener, control: *runtime_pause.start_gate.Control, view: *const runtime_pause.start_gate.View, slot: runtime_pause.start_gate.Slot) !void {
        try self.runtime.validatePreparation(control, view, slot, .webtransport, 0, self, dormant_spawn_options);
        lockSpin(&self.worker_mutex);
        defer self.worker_mutex.unlock();
        if (self.legacy_joining or self.thread != null or self.worker_id != null) return error.AlreadyStarted;
        try self.validatePolicy();
        const socket = if (self.socket) |*sock| sock else return error.NotPrepared;
        _ = try socket.capture();
        self.stop_flag.store(false, .release);
        try self.runtime.prepare(control, view, slot, .webtransport, 0, WebTransportListener, self, pumpLoop, dormant_spawn_options);
    }
    /// Start only the already-bound cold owner. The temporary latch retains
    /// its socket through spawn, and a failed spawn leaves cleanup to the
    /// caller rather than closing a resource already published for Helix.
    pub fn startPreparedLegacyWorker(self: *WebTransportListener) !void {
        lockSpin(&self.worker_mutex);
        if (self.runtime.view != null or self.legacy_joining or self.thread != null or self.worker_id != null) {
            self.worker_mutex.unlock();
            return error.Busy;
        }
        if (self.runtime.pause.io == null or self.socket == null) {
            self.worker_mutex.unlock();
            return error.NotPrepared;
        }
        self.validatePolicy() catch |err| {
            self.worker_mutex.unlock();
            return err;
        };
        _ = self.socket.?.capture() catch |err| {
            self.worker_mutex.unlock();
            return err;
        };
        self.legacy_joining = true;
        self.stop_flag.store(false, .release);
        self.worker_mutex.unlock();
        const thread = std.Thread.spawn(dormant_spawn_options, pumpLoop, .{self}) catch |err| {
            lockSpin(&self.worker_mutex);
            self.stop_flag.store(true, .release);
            self.legacy_joining = false;
            self.worker_mutex.unlock();
            return err;
        };
        lockSpin(&self.worker_mutex);
        std.debug.assert(self.legacy_joining and self.thread == null);
        self.thread = thread;
        self.legacy_joining = false;
        self.worker_mutex.unlock();
    }
    /// Signals this owner only. Runtime Control owns all actual joins.
    pub fn requestStopAndWake(self: *WebTransportListener) void {
        self.stop_flag.store(true, .release);
        self.runtime.wakeForStop();
    }
    pub fn detachAfterJoined(self: *WebTransportListener) !void {
        try self.runtime.detachAfterJoined();
    }
    pub fn requireParked(self: *WebTransportListener) !void {
        try self.runtime.requireParked();
    }
    /// Validate the configured cold owner while its actual worker is parked.
    /// Observation only: neither captures a fake unstarted/paused execution nor
    /// grants current readiness, mutates a shared descriptor or releases Gate.
    pub fn requirePreparedConfiguration(self: *WebTransportListener, expected_tls: TlsConfig, expected: Policy) !void {
        try self.runtime.requireParked();
        if (self.stop_flag.load(.acquire) or self.runtime.entered.load(.acquire) or self.runtime.exited.load(.acquire)) return error.NotPrepared;
        try self.validatePolicy();
        try validateTls(expected_tls);
        if (!std.mem.eql(u8, &try tlsDigest(self.tls), &try tlsDigest(expected_tls))) return error.ConfigMismatch;
        const actual: Policy = .{
            .irc_port = self.irc_port,
            .send_proxy_header = self.send_proxy_header,
            .echo_wt_datagrams = self.echo_wt_datagrams,
            .max_connections = self.max_connections,
            .retry_policy = self.retry_policy,
            .retry_load_threshold = self.retry_load_threshold,
            .reset_rate_per_s = self.reset_rate_per_s,
            .reset_burst = self.reset_burst,
        };
        if (!std.meta.eql(actual, expected)) return error.ConfigMismatch;
        const socket = if (self.socket) |*sock| sock else return error.NotPrepared;
        _ = try socket.capture();
    }
    pub fn requireActivated(self: *WebTransportListener) !void {
        if (self.stop_flag.load(.acquire)) return error.Stopped;
        try self.runtime.requireActivated();
    }
    pub fn requestPause(self: *WebTransportListener, epoch: u64) !runtime_pause.Token {
        return self.runtime.pause.request(epoch);
    }
    pub fn awaitPaused(self: *WebTransportListener, token: runtime_pause.Token, deadline: std.Io.Clock.Timestamp) !void {
        try self.runtime.pause.awaitPaused(token, deadline);
    }
    pub fn resumePaused(self: *WebTransportListener, token: runtime_pause.Token) !void {
        try self.runtime.pause.resumePaused(token);
    }
    pub fn capturePaused(self: *WebTransportListener, token: runtime_pause.Token) !Snapshot {
        lockSpin(&self.worker_mutex);
        const running = self.thread != null or self.runtime.view != null;
        self.worker_mutex.unlock();
        if (!running) return error.NotRunning;
        try self.runtime.pause.requirePaused(token);
        return self.captureIdle(.paused);
    }
    /// Capture the settled listener graph while its sole pump is parked at a
    /// packet boundary. This owns QUIC and H3 state but only *describes* bridge
    /// TCP sockets; their physical transfer belongs to the Helix control path.
    pub fn capturePausedActive(self: *WebTransportListener, token: runtime_pause.Token, allocator: std.mem.Allocator) !ActiveSnapshot {
        lockSpin(&self.worker_mutex);
        const running = self.thread != null or self.runtime.view != null;
        self.worker_mutex.unlock();
        if (!running) return error.NotRunning;
        try self.runtime.pause.requirePaused(token);
        return self.captureActive(allocator, .paused);
    }
    /// The same detached graph capture for a source whose worker has not been
    /// started yet. This is also useful for deterministic socket-level tests.
    pub fn captureUnstartedActive(self: *WebTransportListener, allocator: std.mem.Allocator) !ActiveSnapshot {
        lockSpin(&self.worker_mutex);
        defer self.worker_mutex.unlock();
        if (self.legacy_joining or self.thread != null or self.worker_id != null or self.runtime.view != null) return error.NotQuiescent;
        return self.captureActive(allocator, .unstarted);
    }
    fn captureActive(self: *WebTransportListener, allocator: std.mem.Allocator, execution: Execution) !ActiveSnapshot {
        if (self.conns.items.len > snapshot_max_slots or self.liveCount() > self.max_connections) return error.SnapshotTooLarge;
        var base = self.captureCommon(execution) catch |err| {
            logActiveSnapshotFailure("base capture", err);
            return err;
        };
        errdefer base.deinit();
        var rows: std.ArrayList(ActiveConnectionSnapshot) = .empty;
        errdefer {
            for (rows.items) |*row| row.deinit(allocator);
            rows.deinit(allocator);
        }
        for (self.conns.items, 0..) |maybe, slot| {
            const conn = maybe orelse continue;
            if (!conn.conn.isEstablished() or conn.conn.isClosing()) return error.ActiveQuicContinuityUnsupported;
            if (self.by_cid.get(conn.scidSlice()) != slot or self.by_cid.get(conn.initDcidSlice()) != slot)
                return invalidActiveSnapshot("CID registry relation");
            var quic = conn.conn.captureEstablishedServerSnapshot(allocator) catch |err| {
                logActiveSnapshotFailure("QUIC capture", err);
                return err;
            };
            errdefer quic.deinit(allocator);
            var h3 = conn.h3.captureServerSnapshot(allocator) catch |err| {
                logActiveSnapshotFailure("H3 capture", err);
                return err;
            };
            errdefer h3.deinit(allocator);
            const bridge: ?BridgeIdentity = if (conn.irc_fd) |fd| observeBridge(fd) catch |err| {
                logActiveSnapshotFailure("bridge observation", err);
                return err;
            } else null;
            const pending_irc_write = try allocator.dupe(u8, conn.pending_irc_write.items);
            errdefer allocator.free(pending_irc_write);
            try rows.append(allocator, .{
                .slot = slot,
                .scid = canonicalCid(conn.scidSlice()),
                .scid_len = conn.scid_len,
                .init_dcid = canonicalCid(conn.initDcidSlice()),
                .init_dcid_len = conn.init_dcid_len,
                .orig_dcid = canonicalCid(conn.origDcidSlice()),
                .orig_dcid_len = conn.orig_dcid_len,
                .retry_scid = canonicalCid(conn.retryScidSlice() orelse &.{}),
                .retry_scid_len = conn.retry_scid_len,
                .peer = conn.peer,
                .bridge = bridge,
                .wt_stream_id = conn.wt_stream_id,
                .have_wt_stream = conn.have_wt_stream,
                .pending_irc_write = pending_irc_write,
                .quic = quic,
                .h3 = h3,
            });
        }
        var result: ActiveSnapshot = .{ .base = base, .irc_host_digest = ircHostDigest(self.irc_host), .slot_count = self.conns.items.len, .connections = try rows.toOwnedSlice(allocator) };
        errdefer result.deinit(allocator);
        result.validate(self.tls) catch |err| {
            logActiveSnapshotFailure("result validation", err);
            return err;
        };
        if (self.by_cid.count() != result.cidCount()) return invalidActiveSnapshot("CID registry count");
        return result;
    }
    pub fn hasLiveWorker(self: *WebTransportListener) bool {
        lockSpin(&self.worker_mutex);
        defer self.worker_mutex.unlock();
        return self.thread != null or self.runtime.view != null;
    }

    /// Publish a new serving certificate on an unstarted, idle listener when
    /// no QUIC connection can borrow the previous generation. The caller keeps
    /// replacement storage alive for this listener's full lifetime.
    pub fn replaceTlsUnstartedIdle(self: *WebTransportListener, replacement: TlsConfig) !void {
        lockSpin(&self.worker_mutex);
        defer self.worker_mutex.unlock();
        if (self.legacy_joining or self.thread != null or self.worker_id != null or self.runtime.view != null) return error.NotQuiescent;
        try validateTls(replacement);
        var prior = try self.captureIdle(.unstarted);
        defer prior.deinit();
        self.tls = replacement;
        if (self.derived_reset_key) |*k| std.crypto.secureZero(u8, k);
        self.derived_reset_key = null;
    }

    /// Publish a new serving certificate only while the pump is parked and no
    /// QUIC connection can still borrow the previous generation. The caller
    /// keeps replacement storage alive for this listener's full lifetime.
    pub fn replaceTlsPausedIdle(self: *WebTransportListener, token: runtime_pause.Token, replacement: TlsConfig) !void {
        try self.runtime.pause.requirePaused(token);
        try validateTls(replacement);
        var prior = try self.captureIdle(.paused);
        defer prior.deinit();
        self.tls = replacement;
        if (self.derived_reset_key) |*k| std.crypto.secureZero(u8, k);
        self.derived_reset_key = null;
    }
    pub fn captureUnstarted(self: *WebTransportListener) !Snapshot {
        lockSpin(&self.worker_mutex);
        defer self.worker_mutex.unlock();
        if (self.legacy_joining or self.thread != null or self.worker_id != null or self.runtime.view != null) return error.NotQuiescent;
        return self.captureIdle(.unstarted);
    }
    // All pump-owned state is read at actual arrival; configured callback/TLS
    // storage and IRC target ownership are supplied by the whole runtime cut.
    fn captureIdle(self: *WebTransportListener, execution: Execution) !Snapshot {
        if (self.by_cid.count() != 0) return error.ActiveQuicContinuityUnsupported;
        for (self.conns.items) |conn| if (conn != null) return error.ActiveQuicContinuityUnsupported;
        return self.captureCommon(execution);
    }
    fn captureCommon(self: *WebTransportListener, execution: Execution) !Snapshot {
        self.validatePolicy() catch |err| {
            logActiveSnapshotFailure("listener policy validation", err);
            return err;
        };
        const socket = if (self.socket) |*sock| sock else return error.NotPrepared;
        const captured_socket = socket.capture() catch |err| {
            logActiveSnapshotFailure("listener socket capture", err);
            return err;
        };
        const digest = tlsDigest(self.tls) catch |err| {
            logActiveSnapshotFailure("listener TLS digest", err);
            return err;
        };
        const carry: Snapshot = .{ .socket = captured_socket, .tls_digest = digest, .irc_port = self.irc_port, .send_proxy_header = self.send_proxy_header, .echo_wt_datagrams = self.echo_wt_datagrams, .max_connections = self.max_connections, .retry_policy = self.retry_policy, .retry_load_threshold = self.retry_load_threshold, .retry_secret = self.retry_secret, .token_replay = self.token_replay, .scid_counter = self.scid_counter, .reset_tokens = self.reset_tokens, .reset_last_refill_ns = self.reset_last_refill_ns, .reset_rate_per_s = self.reset_rate_per_s, .reset_burst = self.reset_burst, .execution = execution };
        carry.validate(self.tls) catch |err| {
            logActiveSnapshotFailure("listener snapshot validation", err);
            return err;
        };
        return carry;
    }

    /// Prepare the detached successor's entire QUIC/H3/CID graph. `self` must
    /// already own the transferred UDP socket via initTransferred, and its pump
    /// must not have started. Bridge records come from the authenticated Helix
    /// control path, one per live IRC-side TCP socket. The accepted daemon-side
    /// TCP clients remain an external whole-server join. A failure destroys all
    /// candidate state and never mutates the paused source.
    pub fn prepareActiveConnectionsWindows(self: *WebTransportListener, carry: *const ActiveSnapshot, bridges: []BridgeTransfer) !void {
        if (comptime builtin.os.tag != .windows) return error.Unsupported;
        lockSpin(&self.worker_mutex);
        defer self.worker_mutex.unlock();
        if (self.legacy_joining or self.thread != null or self.worker_id != null or self.runtime.view != null or
            self.conns.items.len != 0 or self.by_cid.count() != 0) return error.NotQuiescent;
        try carry.validate(self.tls);
        var present = try self.captureIdle(.unstarted);
        defer present.deinit();
        present.execution = carry.base.execution;
        // Winsock assigns a new process-local SOCKET value to the imported
        // duplicate. initTransferred already checked its endpoint against the
        // source observation and authenticated source handle.
        present.socket.primary.device = carry.base.socket.primary.device;
        if (!std.meta.eql(present, carry.base)) return error.ConfigMismatch;
        if (!std.mem.eql(u8, &carry.irc_host_digest, &ircHostDigest(self.irc_host))) return error.ConfigMismatch;

        var bridge_count: usize = 0;
        for (carry.connections) |row| if (row.bridge != null) {
            bridge_count += 1;
        };
        if (bridges.len != bridge_count) return error.ConfigMismatch;
        var cursor: usize = 0;
        for (carry.connections) |row| if (row.bridge) |bridge| {
            const transfer = bridges[cursor];
            if (transfer.slot != row.slot or transfer.source_socket != bridge.source_socket or
                transfer.target_pid != std.os.windows.GetCurrentProcessId() or transfer.transfer.consumed)
                return error.ConfigMismatch;
            cursor += 1;
        };

        try self.conns.resize(self.allocator, carry.slot_count);
        @memset(self.conns.items, null);
        errdefer self.clearPreparedConnections();
        for (carry.connections) |*row| {
            const conn = try self.restoreActiveConnection(row);
            self.conns.items[row.slot] = conn;
            try self.indexCid(conn.initDcidSlice(), row.slot);
            try self.indexCid(conn.scidSlice(), row.slot);
        }
        cursor = 0;
        for (carry.connections) |row| if (row.bridge) |expected| {
            const fd = try bridges[cursor].transfer.import();
            cursor += 1;
            // closeTcp balances one Winsock startup per bridge, including for
            // an imported duplicate that did not originate in connectIrcTcp.
            var startup: [408]u8 align(8) = @splat(0);
            if (win.WSAStartup(0x0202, &startup) != 0) {
                _ = win.closesocket(fd);
                return error.WinsockUnavailable;
            }
            var owned = true;
            errdefer if (owned) closeTcp(fd);
            const observed = try observeBridge(fd);
            if (!TransportAddress.eql(observed.local, expected.local) or
                !TransportAddress.eql(observed.peer, expected.peer)) return error.BridgeIdentityMismatch;
            if (!setNonBlocking(fd)) return error.BridgeModeFailed;
            const conn = self.conns.items[row.slot].?;
            conn.irc_fd = fd;
            owned = false;
        };
    }

    /// Restore a Linux candidate using private duplicates of borrowed inherited
    /// bridge descriptors. The authenticated carry binds device/inode and
    /// endpoints to each descriptor before duplication. Originals are never consumed, read, shut down or modified; any
    /// failure destroys the staged graph and closes only candidate duplicates.
    pub fn prepareActiveConnectionsInherited(self: *WebTransportListener, carry: *const ActiveSnapshot, bridges: []const BridgeFd) !void {
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        lockSpin(&self.worker_mutex);
        defer self.worker_mutex.unlock();
        if (self.legacy_joining or self.thread != null or self.worker_id != null or self.runtime.view != null or
            self.conns.items.len != 0 or self.by_cid.count() != 0) return error.NotQuiescent;
        try carry.validate(self.tls);
        var present = try self.captureIdle(.unstarted);
        defer present.deinit();
        present.execution = carry.base.execution;
        if (!std.meta.eql(present, carry.base) or
            !std.mem.eql(u8, &carry.irc_host_digest, &ircHostDigest(self.irc_host))) return error.ConfigMismatch;
        var cursor: usize = 0;
        for (carry.connections) |row| if (row.bridge) |expected| {
            if (cursor >= bridges.len or bridges[cursor].slot != row.slot or bridges[cursor].fd < 0 or
                @as(usize, @intCast(bridges[cursor].fd)) != expected.source_socket) return error.ConfigMismatch;
            if (!std.meta.eql(try observeInheritedBridge(row.slot, bridges[cursor].fd), bridges[cursor])) return error.BridgeIdentityMismatch;
            const observed = try observeBridge(bridges[cursor].fd);
            if (!std.meta.eql(observed, expected)) return error.BridgeIdentityMismatch;
            // Duplicates share status flags. Observe; never mutate the source.
            const flags = sys.fcntl(bridges[cursor].fd, posix.F.GETFL, @as(usize, 0));
            if (posix.errno(flags) != .SUCCESS or !@as(posix.O, @bitCast(@as(u32, @intCast(flags)))).NONBLOCK) return error.BridgeModeFailed;
            cursor += 1;
        };
        if (cursor != bridges.len) return error.ConfigMismatch;
        try self.conns.resize(self.allocator, carry.slot_count);
        @memset(self.conns.items, null);
        errdefer self.clearPreparedConnections();
        for (carry.connections) |*row| {
            const conn = try self.restoreActiveConnection(row);
            self.conns.items[row.slot] = conn;
            try self.indexCid(conn.initDcidSlice(), row.slot);
            try self.indexCid(conn.scidSlice(), row.slot);
        }
        for (bridges) |bridge| {
            const result = sys.fcntl(bridge.fd, posix.F.DUPFD_CLOEXEC, @as(usize, 0));
            if (posix.errno(result) != .SUCCESS) return error.BridgeDuplicateFailed;
            self.conns.items[bridge.slot].?.irc_fd = @intCast(result);
        }
    }

    fn restoreActiveConnection(self: *WebTransportListener, row: *const ActiveConnectionSnapshot) !*Connection {
        const conn = try self.allocator.create(Connection);
        errdefer self.allocator.destroy(conn);
        conn.* = .{
            .scid = row.scid,
            .scid_len = row.scid_len,
            .init_dcid = row.init_dcid,
            .init_dcid_len = row.init_dcid_len,
            .orig_dcid = row.orig_dcid,
            .orig_dcid_len = row.orig_dcid_len,
            .retry_scid = row.retry_scid,
            .retry_scid_len = row.retry_scid_len,
            .peer = row.peer,
            .conn = undefined,
            .h3 = undefined,
            .irc_fd = null,
            .wt_stream_id = row.wt_stream_id,
            .have_wt_stream = row.have_wt_stream,
            // An established handshake in an adopted active snapshot is not a
            // new terminal outcome in this process generation.
            .handshake_counted = true,
        };
        errdefer conn.pending_irc_write.deinit(self.allocator);
        try conn.pending_irc_write.appendSlice(self.allocator, row.pending_irc_write);
        const qconn = try self.allocator.create(quic_conn.Conn);
        errdefer self.allocator.destroy(qconn);
        qconn.* = try quic_conn.Conn.restoreEstablishedServerSnapshot(self.allocator, &row.quic, .{
            .cert_chain = self.tls.cert_chain,
            .signing_key = self.tls.signing_key,
            .alpn_protocols = &[_][]const u8{"h3"},
            .transport_params = serverTransportParams(conn.scidSlice(), conn.origDcidSlice(), conn.retryScidSlice()),
            .local_cid = conn.scidSlice(),
        });
        errdefer qconn.deinit();
        const h3 = try self.allocator.create(http3_conn.Http3Conn);
        errdefer self.allocator.destroy(h3);
        h3.* = try http3_conn.Http3Conn.restoreServerSnapshot(self.allocator, qconn, &row.h3);
        conn.conn = qconn;
        conn.h3 = h3;
        return conn;
    }

    fn clearPreparedConnections(self: *WebTransportListener) void {
        for (self.conns.items) |maybe| if (maybe) |conn| self.destroyConnection(conn);
        self.conns.items.len = 0;
        var keys = self.by_cid.keyIterator();
        while (keys.next()) |key| self.allocator.free(key.*);
        self.by_cid.deinit(self.allocator);
        self.by_cid = .empty;
    }
    fn validatePolicy(self: *const WebTransportListener) !void {
        if (self.irc_port == 0 or self.max_connections == 0 or self.retry_load_threshold == 0 or !std.math.isFinite(self.reset_rate_per_s) or self.reset_rate_per_s <= 0 or self.reset_burst == 0 or !std.math.isFinite(self.reset_tokens) or self.reset_tokens < 0 or self.reset_tokens > @as(f64, @floatFromInt(self.reset_burst))) return error.InvalidConfig;
    }
    /// Both transferred socket references are consumed on entry. This function
    /// performs no entropy, bind, connect, flag/option mutation or packet read.
    pub fn initInherited(allocator: std.mem.Allocator, tls: TlsConfig, fd: posix.fd_t, ipv4_fd: ?posix.fd_t, carry: *const Snapshot) !WebTransportListener {
        carry.validate(tls) catch |err| {
            _ = sys.close(fd);
            if (ipv4_fd) |other| if (other != fd) {
                _ = sys.close(other);
            };
            return err;
        };
        const socket = try DualStackUdpSocket.initInherited(fd, ipv4_fd, &carry.socket);
        return initRestored(allocator, tls, socket, carry);
    }

    /// Consume one authenticated Windows UDP duplicate and restore the idle
    /// QUIC owner without binding or starting its worker. The socket import
    /// checks the source handle and complete endpoint before owner publication.
    pub fn initTransferred(allocator: std.mem.Allocator, tls: TlsConfig, transfer: *windows_udp.Transfer, carry: *const Snapshot) !WebTransportListener {
        const socket = try DualStackUdpSocket.initTransferred(transfer, &carry.socket);
        return initRestored(allocator, tls, socket, carry);
    }

    fn initRestored(allocator: std.mem.Allocator, tls: TlsConfig, socket: DualStackUdpSocket, carry: *const Snapshot) !WebTransportListener {
        var held = socket;
        errdefer held.deinit();
        try carry.validate(tls);
        var owner = init(allocator, tls, carry.irc_port);
        owner.socket = held;
        owner.port = carry.socket.primary.port;
        owner.send_proxy_header = carry.send_proxy_header;
        owner.echo_wt_datagrams = carry.echo_wt_datagrams;
        owner.max_connections = carry.max_connections;
        owner.retry_policy = carry.retry_policy;
        owner.retry_load_threshold = carry.retry_load_threshold;
        owner.retry_secret = carry.retry_secret;
        owner.token_replay = carry.token_replay;
        owner.scid_counter = carry.scid_counter;
        owner.reset_tokens = carry.reset_tokens;
        owner.reset_last_refill_ns = carry.reset_last_refill_ns;
        owner.reset_rate_per_s = carry.reset_rate_per_s;
        owner.reset_burst = carry.reset_burst;
        return owner;
    }

    /// Signal the pump to stop, join it, and close the UDP socket. Idempotent.
    pub fn shutdown(self: *WebTransportListener) void {
        self.runtime.requireDetached() catch @panic("managed stop requires Runtime Control join and source detach");
        lockSpin(&self.worker_mutex);
        if (self.legacy_joining or self.worker_id == std.Thread.getCurrentId()) {
            self.worker_mutex.unlock();
            @panic("WebTransport worker must finish spawn or be joined from another thread");
        }
        self.legacy_joining = true;
        self.stop_flag.store(true, .release);
        const thread = self.thread;
        self.thread = null;
        self.worker_mutex.unlock();
        self.runtime.wakeForStop();
        if (thread) |t| t.join();
        lockSpin(&self.worker_mutex);
        defer self.worker_mutex.unlock();
        std.debug.assert(self.worker_id == null);
        if (self.socket) |*s| {
            s.deinit();
            self.socket = null;
        }
        self.legacy_joining = false;
    }

    // -----------------------------------------------------------------------
    // Pump thread
    // -----------------------------------------------------------------------

    fn pumpLoop(self: *WebTransportListener) void {
        lockSpin(&self.worker_mutex);
        self.worker_id = std.Thread.getCurrentId();
        self.worker_mutex.unlock();
        defer {
            lockSpin(&self.worker_mutex);
            self.worker_id = null;
            self.worker_mutex.unlock();
        }
        self.runtime.markEntered();
        defer self.runtime.markExited();
        var buf: [recv_buf_len]u8 = undefined;
        while (!self.stop_flag.load(.acquire)) {
            self.runtime.pause.boundary();
            if (self.stop_flag.load(.acquire)) break;
            const sock = if (self.socket) |*s| s else return;
            if (sock.recvFrom(&buf)) |got| {
                self.handleDatagram(got.data, got.from);
            }
            // On every wake (datagram or timeout) advance per-connection timers
            // and pump the IRC bridges. This is the periodic tick.
            self.serviceAll();
        }
    }

    /// Process one inbound UDP datagram: demux to (or create) a connection, feed
    /// the QUIC engine, service H3/WT, and flush owed datagrams to the peer.
    ///
    /// A previously-unseen connection id triggers the address-validation policy
    /// (RFC 9000 §8): Version Negotiation for an unsupported version, an optional
    /// Retry to force an address round trip, and — once a connection is minted —
    /// the per-connection 3× anti-amplification limit in `quic_conn`.
    fn handleDatagram(self: *WebTransportListener, data: []const u8, from: TransportAddress) void {
        if (data.len == 0) return;
        const cid = peekDestCid(data) orelse return;

        if (self.lookup(cid)) |conn| {
            self.feedConnection(conn, data, from);
            return;
        }

        // Unknown connection id. Only a long-header (Initial) packet may create a
        // new connection; a short header (1-RTT) for an unknown cid gets a
        // Stateless Reset (RFC 9000 §10.3) so the peer learns its connection is
        // gone (e.g. our state was lost on restart) — subject to never-amplify +
        // rate-limit guards in `sendStatelessReset`.
        if ((data[0] & 0x80) == 0) {
            self.sendStatelessReset(cid, data, from);
            return;
        }

        const conn = self.admitNewInitial(data, from) orelse return;
        dbg("admitted new QUIC connection from {d}-byte Initial", .{data.len});
        self.feedConnection(conn, data, from);
    }

    /// Apply the RFC 9000 §8 admission policy to a long-header Initial from an
    /// unknown connection id and, if it passes, mint the connection. Returns null
    /// (after possibly emitting a VN or Retry packet) when no connection should
    /// be created for this datagram.
    fn admitNewInitial(self: *WebTransportListener, data: []const u8, from: TransportAddress) ?*Connection {
        const hdr = parseInitialHeader(data) orelse {
            // A long header we cannot parse as an Initial (e.g. a 0-RTT/Retry/
            // Handshake for an unknown cid): drop without state.
            return null;
        };

        // Version Negotiation (RFC 9000 §17.2.1): unsupported version → reply with
        // a VN packet listing v1 and create NO connection. The VN is ≤ the
        // triggering datagram, so it never amplifies.
        if (!quic_retry.supportsVersion(hdr.version)) {
            self.sendVersionNegotiation(hdr, from, data.len);
            return null;
        }

        // Retry / address-validation token policy (RFC 9000 §8.1.2).
        if (self.retryActive()) {
            if (hdr.token.len > 0) {
                // The client returned a token. Accept it only if it authenticates
                // for THIS source IP, is unexpired, and is not a replay; then the
                // new connection is address-validated immediately (no 3× limit).
                // The token carries the client's ORIGINAL (pre-Retry) DCID, which
                // we recover here to set the ODCID transport parameter; the
                // current `hdr.dcid` is the SCID we chose in the Retry packet, so
                // it becomes the `retry_source_connection_id` (RFC 9000 §7.3).
                var odcid_buf: [quic_packet.max_connection_id_len]u8 = undefined;
                if (self.acceptToken(hdr.token, from, &odcid_buf)) |odcid| {
                    const conn = self.createConnection(hdr.dcid, from, .{
                        .original_dcid = odcid,
                        .retry_scid = hdr.dcid,
                    }) orelse return null;
                    conn.conn.markAddressValidated();
                    return conn;
                }
                // A bad/expired/replayed token: fall through and issue a fresh
                // Retry rather than trusting it.
            }
            // No token (or a rejected one): issue a Retry and create no state.
            self.sendRetry(hdr, from);
            return null;
        }

        // Fast path: mint the connection directly. It is still subject to the
        // per-connection 3× anti-amplification limit until a Handshake packet
        // validates the address. No Retry → ODCID == the first-Initial DCID.
        return self.createConnection(hdr.dcid, from, .{ .original_dcid = hdr.dcid });
    }

    /// Whether the Retry policy is currently active for a new Initial.
    fn retryActive(self: *const WebTransportListener) bool {
        return switch (self.retry_policy) {
            .never => false,
            .always => true,
            .under_load => self.liveCount() >= self.retry_load_threshold,
        };
    }

    /// Lazily mint (once) and return the per-process address-validation secret.
    fn secret(self: *WebTransportListener) *const quic_retry.Secret {
        if (self.retry_secret == null) self.retry_secret = quic_retry.Secret.generate();
        return &self.retry_secret.?;
    }

    /// Verify a returned Retry token: authenticates under our key, was minted for
    /// `from`'s IP, is unexpired, and is not a replay. On success records it
    /// (single-use) and returns the client's ORIGINAL (pre-Retry) DCID recovered
    /// from the token, written into `out_dcid`. Returns null if invalid.
    fn acceptToken(
        self: *WebTransportListener,
        token: []const u8,
        from: TransportAddress,
        out_dcid: *[quic_packet.max_connection_id_len]u8,
    ) ?[]const u8 {
        const sec = self.secret();
        var addr = from;
        const v = quic_retry.Token.verify(
            token,
            sec,
            addr.bytes(),
            out_dcid,
            nowNs(),
            quic_retry.default_token_lifetime_ns,
        ) catch return null;
        // Authenticated + fresh; enforce single-use (replay defense).
        self.token_replay.checkAndRecord(token) catch return null;
        return v.original_dcid;
    }

    /// Emit a Retry packet (RFC 9000 §17.2.5): a fresh server SCID + an
    /// address-validation token binding the client IP and original DCID. Creates
    /// no per-connection state — the client must re-send its Initial with the
    /// token. Failure to build/send is silently dropped (the client will retry).
    fn sendRetry(self: *WebTransportListener, hdr: InitialHeader, from: TransportAddress) void {
        const sec = self.secret();
        // Mint the token (bind IP + the client's original DCID + issue time).
        var addr = from;
        var token_buf: [quic_retry.max_token_len]u8 = undefined;
        const token = quic_retry.Token.seal(&token_buf, sec, addr.bytes(), hdr.dcid, nowNs()) catch return;

        // A fresh server SCID (the connection-id the client will address next).
        var scid: [8]u8 = undefined;
        if (self.scid_counter == std.math.maxInt(u64)) return;
        std.mem.writeInt(u64, scid[0..8], self.scid_counter, .big);
        self.scid_counter += 1;

        // Retry's DCID = the client's SCID (so the client recognises the reply).
        var out: [quic_retry.retry_packet_max]u8 = undefined;
        const n = quic_retry.encodeRetry(&out, hdr.scid, &scid, token_buf[0..token], hdr.dcid) catch return;
        const sock = if (self.socket) |*s| s else return;
        sock.sendTo(from, out[0..n]);
    }

    /// Emit a Version Negotiation packet (RFC 9000 §17.2.1) in response to an
    /// unsupported-version Initial. The VN swaps the connection ids and lists the
    /// versions we support (v1). It is sent only when it cannot exceed the
    /// triggering datagram's size (`trigger_len`), so it can never amplify.
    fn sendVersionNegotiation(self: *WebTransportListener, hdr: InitialHeader, from: TransportAddress, trigger_len: usize) void {
        var out: [256]u8 = undefined;
        // Our DCID = the client's SCID; our SCID = the client's DCID (§17.2.1).
        const n = quic_retry.encodeVersionNegotiation(&out, hdr.scid, hdr.dcid) catch return;
        if (n > trigger_len) return; // never amplify (defensive; always holds here)
        const sock = if (self.socket) |*s| s else return;
        sock.sendTo(from, out[0..n]);
    }

    /// Emit a Stateless Reset (RFC 9000 §10.3) in response to a short-header
    /// (1-RTT) datagram whose Destination Connection ID matches no live
    /// connection. The reset tells the peer its connection no longer exists (e.g.
    /// our state was lost across a restart) so it can fail fast instead of timing
    /// out.
    ///
    /// Security properties enforced here:
    ///   * Never amplify (§10.3.3): the reset is shaped like an ordinary 1-RTT
    ///     packet and MUST NOT be larger than the triggering datagram. We also
    ///     refuse to respond at all unless the incoming packet is large enough to
    ///     plausibly carry a reset (`min_stateless_reset_len`), so a tiny probe
    ///     gets nothing. The reset length is `min(incoming_len, sized cap)` and is
    ///     always ≤ the incoming size.
    ///   * Token derivation (§10.3): the 16-byte token is HMAC(reset_key, DCID)
    ///     under the per-process reset key. We derive it from the *incoming* DCID:
    ///     we cannot reset a CID we never chose (we have no record of it), so —
    ///     per standard server behaviour — we treat the DCID the peer addressed as
    ///     the connection id and key the token off it. A peer that genuinely holds
    ///     that connection recognises the token (it observed the same derivation
    ///     when we issued the id); a spoofer cannot forge or correlate it without
    ///     the key.
    ///   * Rate limit (§21.11): a token-bucket caps resets so an attacker cannot
    ///     turn the endpoint into a reflection amplifier by flooding unknown CIDs.
    fn sendStatelessReset(self: *WebTransportListener, dcid: []const u8, trigger: []const u8, from: TransportAddress) void {
        // §10.3.3: strictly shorter than the trigger (so resets can never ping-
        // pong at a fixed size), capped so a large datagram is never reflected,
        // and at least the minimum reset size; otherwise send nothing.
        const max_reset_len: usize = 64;
        const reset_len = quic_retry.statelessResetLen(trigger.len, max_reset_len) orelse return;

        // Never answer what could itself be one of our resets (§10.3.3): a
        // datagram ending in the token we would emit for this DCID, or in one we
        // recently emitted.
        const key = self.staticResetKey();
        if (quic_retry.mightBeOwnReset(&key, &self.recent_resets, dcid, trigger)) return;

        // Rate limit before doing any further work (§21.11).
        if (!self.takeResetToken()) return;

        const token = quic_retry.statelessResetTokenWithKey(&key, dcid);
        var out: [64]u8 = undefined;
        const n = quic_retry.encodeStatelessReset(out[0..reset_len], token) catch return;
        if (n >= trigger.len) return; // defensive: never amplify
        self.recent_resets.record(token);
        const sock = if (self.socket) |*s| s else return;
        sock.sendTo(from, out[0..n]);
        _ = quic_stats.stateless_resets_sent.fetchAdd(1, .monotonic);
    }

    /// The static stateless-reset key (RFC 9000 §10.3.2): the operator key
    /// when configured, else HKDF of the TLS signing key's private material.
    pub fn staticResetKey(self: *WebTransportListener) [32]u8 {
        if (self.stateless_reset_key) |k| return k;
        if (self.derived_reset_key) |k| return k;
        const k = deriveResetKeyFromSigningKey(self.tls.signing_key);
        self.derived_reset_key = k;
        return k;
    }

    /// The process-wide 0-RTT replay guard. A global (not a listener field)
    /// so listener struct copies across Helix/candidate handling never alias
    /// or double-free it; it is internally synchronized.
    fn replayGuard(_: *WebTransportListener) ?*quic_handshake.EarlyDataReplayGuard {
        return &quic_replay_guard;
    }

    /// Token-bucket gate for stateless resets (RFC 9000 §21.11). Refills
    /// `reset_rate_per_s` tokens per second up to `reset_burst`, then consumes one
    /// per reset. Returns false (drop the reset) when the bucket is empty.
    fn takeResetToken(self: *WebTransportListener) bool {
        const now = nowNs();
        if (self.reset_last_refill_ns == 0) self.reset_last_refill_ns = now;
        if (now > self.reset_last_refill_ns) {
            const elapsed_s = @as(f64, @floatFromInt(now - self.reset_last_refill_ns)) /
                @as(f64, @floatFromInt(std.time.ns_per_s));
            self.reset_tokens = @min(
                @as(f64, @floatFromInt(self.reset_burst)),
                self.reset_tokens + elapsed_s * self.reset_rate_per_s,
            );
            self.reset_last_refill_ns = now;
        }
        if (self.reset_tokens < 1.0) return false;
        self.reset_tokens -= 1.0;
        return true;
    }

    /// Drive QUIC recv → H3 service → flush for one connection, then handle any
    /// session lifecycle events and pump its IRC bridge. `from` is the datagram's
    /// UDP source address, fed into the QUIC core so connection migration + path
    /// validation (RFC 9000 §9) can run; after recv we reconcile `conn.peer` with
    /// whatever path the core migrated to (so replies and the PROXY header follow
    /// a validated address change).
    fn feedConnection(self: *WebTransportListener, conn: *Connection, data: []const u8, from: TransportAddress) void {
        const now = nowNs();
        conn.conn.recvDatagramFrom(data, pathFromAddr(from), now) catch |err| {
            // A malformed/undecryptable datagram is dropped by the lower layer;
            // a hard error means the connection is unusable → tear it down.
            dbg("recvDatagramFrom error: {s} → teardown", .{@errorName(err)});
            // A local TLS rejection before establishment leaves one pending
            // CONNECTION_CLOSE at the highest available encryption level. Give
            // the QUIC core exactly one chance to emit it before releasing the
            // connection. Other errors (especially OOM) never trigger a close.
            if (err == error.HandshakeFailed and !conn.conn.isEstablished() and conn.conn.close_pending) {
                self.flush(conn, now);
            }
            self.teardownConnection(conn);
            return;
        };
        // Follow a validated migration: the core only changes its primary path on
        // a matching PATH_RESPONSE, so this address is already validated.
        conn.peer = addrFromPath(conn.conn.currentPath());
        // A pre-establishment close is terminal and skips H3, timers, and bridge
        // handling. A local protocol close still needs its one owed datagram;
        // a received peer close has no pending reply and stays silent.
        if (!conn.conn.isEstablished() and conn.conn.isClosing()) {
            if (conn.conn.close_pending) {
                dbg("pre-establishment local close → flush then teardown", .{});
                self.flush(conn, now);
            } else {
                dbg("pre-establishment peer close → teardown", .{});
            }
            self.teardownConnection(conn);
            return;
        }
        noteHandshakeOutcome(conn);
        self.serviceConnection(conn, now);
    }

    /// Count a newly completed server handshake once: PSK resumption and the
    /// 0-RTT verdict (RFC 9001 §4.6.2: accepted only when EncryptedExtensions
    /// carried `early_data`).
    fn noteHandshakeOutcome(conn: *Connection) void {
        if (conn.handshake_counted or !conn.conn.isEstablished()) return;
        conn.handshake_counted = true;
        const hs = switch (conn.conn.handshake) {
            .server => |*server| server,
            else => return,
        };
        quic_stats.onEstablished(hs.keyExchangeGroup(), hs.isResumed(), hs.early_data_offered, hs.earlyDataAccepted());
    }

    /// Run H3 service + event handling + bridge pump + flush for one connection.
    /// Any step that destroys the connection short-circuits the rest (the `conn`
    /// pointer is freed by `teardownConnection`, so nothing may touch it after).
    fn serviceConnection(self: *WebTransportListener, conn: *Connection, now: u64) void {
        conn.h3.service() catch |err| {
            dbg("serviceConnection: h3.service error {s} → teardown", .{@errorName(err)});
            self.teardownConnection(conn);
            return;
        };
        self.drainEvents(conn); // never tears down (only opens/closes the bridge)
        if (self.echo_wt_datagrams) self.pumpDatagramEcho(conn);
        if (!self.pumpBridge(conn)) return; // may tear down on a TCP/WT fault
        self.flush(conn, now);

        // Drive idle / PTO timers.
        if (conn.conn.onTimeout(now)) |owed| {
            if (owed) self.flush(conn, now);
        } else |err| {
            // Idle timeout (or fatal) → close the connection.
            dbg("serviceConnection: onTimeout error {s} → teardown", .{@errorName(err)});
            self.teardownConnection(conn);
            return;
        }
        if (conn.conn.isClosing()) {
            dbg("serviceConnection: conn.isClosing() → teardown", .{});
            self.teardownConnection(conn);
        }
    }

    /// Periodic per-iteration work: advance timers + pump bridges for every live
    /// connection (called on every pump wake so an idle connection still ticks).
    fn serviceAll(self: *WebTransportListener) void {
        const now = nowNs();
        var i: usize = 0;
        while (i < self.conns.items.len) : (i += 1) {
            const conn = self.conns.items[i] orelse continue;
            self.serviceConnection(conn, now);
        }
    }

    // -----------------------------------------------------------------------
    // WebTransport session events → IRC loopback bridge
    // -----------------------------------------------------------------------

    fn drainEvents(self: *WebTransportListener, conn: *Connection) void {
        while (conn.h3.nextEvent()) |ev| {
            switch (ev) {
                .session_established => {
                    self.openBridge(conn);
                },
                .session_closed => {
                    self.closeBridge(conn);
                },
                .connect_rejected => {},
                // A plain HTTP/3 GET/POST/… was answered directly by the H3
                // layer (curl/browser probe). It never opens the IRC bridge.
                .http_responded => {},
            }
        }
        // Discover the client's WT bidi data stream once established.
        if (conn.irc_fd != null and !conn.have_wt_stream) {
            if (firstClientWtBidiStream(conn.h3)) |sid| {
                conn.wt_stream_id = sid;
                conn.have_wt_stream = true;
            }
        }
    }

    /// On session establishment, open the loopback TCP connection to the IRC
    /// listener (the daemon will treat this as an ordinary local client).
    fn openBridge(self: *WebTransportListener, conn: *Connection) void {
        if (conn.irc_fd != null) return; // already bridged (one session per conn)
        const fd = (if (comptime builtin.os.tag == .windows)
            connectIrcTcpWindows(self.irc_port, self.irc_host)
        else
            connectLoopbackTcp(self.irc_port)) orelse return;
        // Non-blocking so the single pump thread never stalls on a slow read.
        if (!setNonBlocking(fd) or (self.send_proxy_header and !self.writeProxyHeader(conn, fd))) {
            closeTcp(fd);
            return;
        }
        if (self.test_bridge_send_buffer) |size| {
            if (comptime builtin.os.tag != .windows) {
                if (posix.errno(sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&size), @sizeOf(i32))) != .SUCCESS) {
                    closeTcp(fd);
                    return;
                }
            }
        }
        conn.irc_fd = fd;
    }

    fn closeBridge(self: *WebTransportListener, conn: *Connection) void {
        _ = self;
        if (conn.irc_fd) |fd| {
            closeTcp(fd);
            conn.irc_fd = null;
        }
        conn.pending_irc_write.clearRetainingCapacity();
        conn.have_wt_stream = false;
        conn.wt_stream_id = null;
    }

    /// Move bytes both directions between the WT data stream and the TCP socket.
    /// WT bidi stream → TCP, and TCP → `writeWtStream`. Non-blocking. Returns
    /// `false` if the connection was torn down (a TCP/WT fault); the caller must
    /// then NOT touch `conn` again (the pointer is freed). Returns `true` if the
    /// connection is still alive (including the no-bridge-yet and IRC-closed
    /// cases — the latter closes only the session, not the QUIC connection).
    fn pumpBridge(self: *WebTransportListener, conn: *Connection) bool {
        const fd = conn.irc_fd orelse return true;
        const sid = conn.wt_stream_id orelse return true;

        var buf: [proxy_chunk_len]u8 = undefined;

        // WT stream → TCP (browser → IRC daemon).
        // First resume any tail left by a previous partial write. A blocked
        // socket yields to the rest of the UDP pump; the bounded per-connection
        // queue is retried on the next service iteration.
        var can_read_wt = true;
        if (conn.pending_irc_write.items.len > 0) {
            switch (writeSomeFd(fd, conn.pending_irc_write.items)) {
                .written => |n| consumePendingPrefix(&conn.pending_irc_write, n),
                .blocked => {
                    self.bridge_backpressure_seen.store(true, .release);
                    can_read_wt = false;
                },
                .failed => {
                    self.teardownConnection(conn);
                    return false;
                },
            }
            if (conn.pending_irc_write.items.len > 0) can_read_wt = false;
        }
        if (can_read_wt) {
            while (true) {
                const n = conn.h3.readWtStream(sid, &buf);
                if (n == 0) break;
                switch (writeSomeFd(fd, buf[0..n])) {
                    .written => |written| if (written < n) {
                        conn.pending_irc_write.appendSlice(self.allocator, buf[written..n]) catch {
                            self.teardownConnection(conn);
                            return false;
                        };
                        self.bridge_backpressure_seen.store(true, .release);
                        break;
                    },
                    .blocked => {
                        conn.pending_irc_write.appendSlice(self.allocator, buf[0..n]) catch {
                            self.teardownConnection(conn);
                            return false;
                        };
                        self.bridge_backpressure_seen.store(true, .release);
                        break;
                    },
                    .failed => {
                        self.teardownConnection(conn);
                        return false;
                    },
                }
            }
        }

        // TCP → WT stream (IRC daemon → browser).
        while (true) {
            if (comptime builtin.os.tag == .windows) {
                const received = win.recv(fd, &buf, @intCast(buf.len), 0);
                if (received == 0) {
                    conn.h3.closeSession() catch {};
                    self.closeBridge(conn);
                    return true;
                }
                if (received < 0) {
                    switch (win.WSAGetLastError()) {
                        win.would_block => break,
                        win.interrupted => continue,
                        else => {
                            self.teardownConnection(conn);
                            return false;
                        },
                    }
                }
                conn.h3.writeWtStream(sid, buf[0..@intCast(received)], false) catch {
                    self.teardownConnection(conn);
                    return false;
                };
                continue;
            }
            const rc = sys.read(fd, &buf, buf.len);
            switch (posix.errno(rc)) {
                .SUCCESS => {
                    const n: usize = @intCast(rc);
                    if (n == 0) {
                        // Daemon closed the IRC connection → close the WT session
                        // (but keep the QUIC connection alive to deliver the FIN).
                        conn.h3.closeSession() catch {};
                        self.closeBridge(conn);
                        return true;
                    }
                    conn.h3.writeWtStream(sid, buf[0..n], false) catch {
                        self.teardownConnection(conn);
                        return false;
                    };
                },
                .AGAIN => break, // no more TCP data right now
                .INTR => continue,
                else => {
                    self.teardownConnection(conn);
                    return false;
                },
            }
        }
        return true;
    }

    /// Interop datagram-echo pump (only runs when `echo_wt_datagrams` is set).
    /// Drains every WebTransport datagram the session has received and re-queues
    /// each one back to the peer verbatim. The queued datagrams are flushed by
    /// the caller's subsequent `flush(conn)`. Bounded: `recvWtDatagram` yields at
    /// most the engine's bounded datagram inbox per service tick, so this loop
    /// cannot run unbounded. Echo failures are non-fatal (a full send queue just
    /// drops; the next tick retries the next datagram).
    fn pumpDatagramEcho(self: *WebTransportListener, conn: *Connection) void {
        _ = self;
        while (conn.h3.recvWtDatagram() catch null) |payload| {
            defer conn.h3.allocator.free(payload);
            conn.h3.sendWtDatagram(payload) catch {};
        }
    }

    /// Prepend a PROXY v1 line carrying the real QUIC peer address. Works for
    /// both families: an IPv4 peer (incl. an IPv4-mapped one, surfaced as a
    /// 4-byte address) → TCP4 with a 127.0.0.1 destination; a native IPv6 peer →
    /// TCP6 with a ::1 destination. The peer address is already a
    /// `TransportAddress`, so the family is just its `ip_len`.
    fn writeProxyHeader(self: *WebTransportListener, conn: *Connection, fd: TcpSocket) bool {
        var out: [proxy_protocol.v1_max_line_len]u8 = undefined;
        const peer = conn.peer;
        var dst_ip: [16]u8 = @splat(0);
        const family: proxy_protocol.Family = switch (peer.ip_len) {
            4 => blk: {
                dst_ip[0..4].* = [_]u8{ 127, 0, 0, 1 };
                break :blk .tcp4;
            },
            16 => blk: {
                dst_ip[15] = 1; // ::1
                break :blk .tcp6;
            },
            else => return false, // never publish a bridge without its mandatory header
        };
        const hdr = proxy_protocol.Header{
            .family = family,
            .src_ip = peer.ip,
            .dst_ip = dst_ip,
            .src_port = peer.port,
            .dst_port = if (self.proxy_v2_tls) self.irc_port else 0,
            .tls = self.proxy_v2_tls,
        };
        const line = (if (self.proxy_v2_tls) proxy_protocol.buildV2(&out, hdr) else proxy_protocol.buildV1(&out, hdr)) catch return false;
        return writeAllFd(fd, line);
    }

    /// Flush all datagrams the QUIC engine owes. Most go to the connection's
    /// current primary path (`conn.peer`); a datagram carrying a `dest` override
    /// is a path-validation probe (a PATH_CHALLENGE, RFC 9000 §8.2.1) bound for a
    /// candidate (not-yet-migrated) address, so it is routed there instead. App
    /// data thus keeps flowing to the old path while the new one is validated.
    fn flush(self: *WebTransportListener, conn: *Connection, now: u64) void {
        var out: std.ArrayList(quic_conn.OutDatagram) = .empty;
        defer {
            for (out.items) |d| self.allocator.free(d.bytes);
            out.deinit(self.allocator);
        }
        _ = conn.conn.sendDatagramsAt(&out, now) catch |err| {
            dbg("sendDatagrams error: {s}", .{@errorName(err)});
            return;
        };
        const sock = if (self.socket) |*s| s else return;
        if (out.items.len > 0) {
            var total: usize = 0;
            for (out.items) |d| total += d.bytes.len;
            dbg("flush: sending {d} datagram(s), {d} bytes total", .{ out.items.len, total });
        }
        for (out.items) |d| {
            const dst = if (d.dest) |p| addrFromPath(p) else conn.peer;
            sock.sendTo(dst, d.bytes);
        }
    }

    // -----------------------------------------------------------------------
    // Connection table
    // -----------------------------------------------------------------------

    fn lookup(self: *WebTransportListener, cid: []const u8) ?*Connection {
        const idx = self.by_cid.get(cid) orelse return null;
        return self.conns.items[idx];
    }

    /// Address-validation provenance for a new connection. `original_dcid` is the
    /// DCID of the client's first Initial (RFC 9000 §7.3 ODCID); when the
    /// connection followed a Retry, `retry_scid` is the SCID the server chose in
    /// the Retry packet. Without a Retry, `original_dcid == init_dcid` and
    /// `retry_scid == null`.
    const RetryInfo = struct {
        original_dcid: []const u8,
        retry_scid: ?[]const u8 = null,
    };

    fn createConnection(
        self: *WebTransportListener,
        init_dcid: []const u8,
        from: TransportAddress,
        retry: RetryInfo,
    ) ?*Connection {
        if (self.liveCount() >= self.max_connections) return null;
        if (init_dcid.len > quic_packet.max_connection_id_len) return null;
        if (retry.original_dcid.len > quic_packet.max_connection_id_len) return null;
        if (retry.retry_scid) |rs| {
            if (rs.len > quic_packet.max_connection_id_len) return null;
        }

        // Mint a unique server SCID (8 bytes: counter || marker).
        var scid: [8]u8 = undefined;
        if (self.scid_counter == std.math.maxInt(u64)) return null;
        std.mem.writeInt(u64, scid[0..8], self.scid_counter, .big);
        self.scid_counter += 1;

        const conn = self.allocator.create(Connection) catch return null;
        errdefer self.allocator.destroy(conn);

        // Populate the connection's *stable* connection-id storage FIRST so the
        // QUIC transport parameters can borrow it (the handshake holds the param
        // slices by reference and encodes them lazily into EncryptedExtensions,
        // long after this function returns — a local `scid`/`init_dcid` would be a
        // dangling pointer by then).
        conn.pending_irc_write = .empty;
        conn.scid = undefined;
        conn.scid_len = @intCast(scid.len);
        conn.init_dcid = undefined;
        conn.init_dcid_len = @intCast(init_dcid.len);
        @memcpy(conn.scid[0..scid.len], &scid);
        @memcpy(conn.init_dcid[0..init_dcid.len], init_dcid);
        // ODCID = the original (pre-Retry) DCID — equals init_dcid without a Retry.
        conn.orig_dcid = undefined;
        conn.orig_dcid_len = @intCast(retry.original_dcid.len);
        @memcpy(conn.orig_dcid[0..retry.original_dcid.len], retry.original_dcid);
        // retry_source_connection_id, only when a Retry happened.
        conn.retry_scid_len = 0;
        if (retry.retry_scid) |rs| {
            conn.retry_scid_len = @intCast(rs.len);
            @memcpy(conn.retry_scid[0..rs.len], rs);
        }

        const qconn = self.allocator.create(quic_conn.Conn) catch {
            self.allocator.destroy(conn);
            return null;
        };
        // RFC 9000 §7.3: the server MUST set `original_destination_connection_id`
        // to the client's first-Initial DCID (and `initial_source_connection_id`
        // to its own SCID). A real QUIC client (curl/ngtcp2) validates this and
        // closes with TRANSPORT_PARAMETER_ERROR (0x08) if it is missing/wrong —
        // both must point at the stable per-connection storage above.
        const reset_key = self.staticResetKey();
        const early_guard: ?*quic_handshake.EarlyDataReplayGuard = if (self.quic_enable_early_data and self.quic_ticket_key != null) self.replayGuard() else null;
        qconn.* = quic_conn.Conn.initServer(self.allocator, .{
            .cert_chain = self.tls.cert_chain,
            .signing_key = self.tls.signing_key,
            .alpn_protocols = &[_][]const u8{"h3"},
            .transport_params = serverTransportParams(conn.scidSlice(), conn.origDcidSlice(), conn.retryScidSlice()),
            .local_cid = conn.scidSlice(),
            // RFC 9000 §10.3 / §18.2: advertise the token a later Stateless
            // Reset for this SCID will carry, derived from the static key.
            .stateless_reset_token = quic_retry.statelessResetTokenWithKey(&reset_key, conn.scidSlice()),
            .group_order = self.quic_group_order_buf[0..self.quic_group_order_len],
            .ticket_key = self.quic_ticket_key,
            .previous_ticket_key = self.quic_previous_ticket_key,
            .ticket_lifetime_seconds = self.quic_ticket_lifetime_seconds,
            .now_unix_seconds = wallClockSeconds(),
            .enable_early_data = early_guard != null,
            .replay_guard = early_guard,
            .early_data_age_skew_ms = quic_early_data_skew_ms,
        }) catch {
            self.allocator.destroy(qconn);
            self.allocator.destroy(conn);
            return null;
        };

        const h3 = self.allocator.create(http3_conn.Http3Conn) catch {
            qconn.deinit();
            self.allocator.destroy(qconn);
            self.allocator.destroy(conn);
            return null;
        };
        h3.* = http3_conn.Http3Conn.init(self.allocator, qconn);
        h3.allowed_origins = self.allowed_origins;
        h3.allow_test_big_route = self.allow_test_big_route;

        conn.peer = from;
        conn.conn = qconn;
        conn.h3 = h3;
        conn.irc_fd = null;
        conn.wt_stream_id = null;
        conn.have_wt_stream = false;

        // Register the connection slot.
        const idx = self.appendSlot(conn) catch {
            self.destroyConnection(conn);
            return null;
        };

        // Index by both demux keys; failure to index → drop the connection.
        self.indexCid(conn.initDcidSlice(), idx) catch {
            self.removeSlot(idx);
            self.destroyConnection(conn);
            return null;
        };
        self.indexCid(conn.scidSlice(), idx) catch {
            _ = self.by_cid.remove(conn.initDcidSlice());
            self.removeSlot(idx);
            self.destroyConnection(conn);
            return null;
        };
        return conn;
    }

    fn indexCid(self: *WebTransportListener, cid: []const u8, idx: usize) !void {
        // Avoid a duplicate-key dupe leak if init_dcid == scid (never, but safe).
        if (self.by_cid.contains(cid)) {
            try self.by_cid.put(self.allocator, cid, idx);
            return;
        }
        const key = try self.allocator.dupe(u8, cid);
        errdefer self.allocator.free(key);
        try self.by_cid.put(self.allocator, key, idx);
    }

    fn appendSlot(self: *WebTransportListener, conn: *Connection) !usize {
        // Reuse a freed slot if one exists.
        for (self.conns.items, 0..) |slot, i| {
            if (slot == null) {
                self.conns.items[i] = conn;
                return i;
            }
        }
        try self.conns.append(self.allocator, conn);
        return self.conns.items.len - 1;
    }

    fn removeSlot(self: *WebTransportListener, idx: usize) void {
        if (idx < self.conns.items.len) self.conns.items[idx] = null;
    }

    /// Remove a connection from the table (freeing its cid keys) and destroy it.
    fn teardownConnection(self: *WebTransportListener, conn: *Connection) void {
        // Find + clear its slot.
        for (self.conns.items, 0..) |slot, i| {
            if (slot == conn) {
                self.conns.items[i] = null;
                break;
            }
        }
        // Remove all demux keys belonging to this connection (including rotated SCIDs).
        self.unindexCid(conn.initDcidSlice());
        self.unindexCid(conn.scidSlice());
        self.unindexConnectionCids(conn);
        self.destroyConnection(conn);
    }

    fn unindexConnectionCids(self: *WebTransportListener, conn: *const Connection) void {
        for (conn.conn.local_cids) |entry| {
            if (entry.active) self.unindexCid(entry.cid.slice());
        }
    }

    pub fn indexRotatedScid(self: *WebTransportListener, conn: *Connection, cid: []const u8) !void {
        for (self.conns.items, 0..) |slot, i| {
            if (slot == conn) {
                try self.indexCid(cid, i);
                return;
            }
        }
        return error.ConnectionNotFound;
    }

    fn unindexCid(self: *WebTransportListener, cid: []const u8) void {
        if (self.by_cid.fetchRemove(cid)) |kv| {
            self.allocator.free(kv.key);
        }
    }

    fn destroyConnection(self: *WebTransportListener, conn: *Connection) void {
        if (conn.irc_fd) |fd| closeTcp(fd);
        conn.pending_irc_write.deinit(self.allocator);
        conn.h3.deinit();
        self.allocator.destroy(conn.h3);
        conn.conn.deinit();
        self.allocator.destroy(conn.conn);
        self.allocator.destroy(conn);
    }

    fn liveCount(self: *const WebTransportListener) usize {
        var n: usize = 0;
        for (self.conns.items) |slot| {
            if (slot != null) n += 1;
        }
        return n;
    }
};

// ===========================================================================
// Helpers
// ===========================================================================

/// Local transport parameters for a server connection. Generous stream/data
/// windows so a full IRC session streams without artificial flow-control stalls.
///
/// `scid` is this server's chosen Source Connection ID (→ `initial_source_
/// connection_id`). `original_dcid` is the Destination Connection ID the client
/// put in its very first Initial; RFC 9000 §7.3 requires the server to echo it
/// as `original_destination_connection_id` so the client can authenticate that
/// the transport parameters came from the endpoint it addressed. Both slices
/// must outlive the handshake (the encoder borrows them); callers pass the
/// connection's stable per-connection storage.
/// Static stateless-reset key from the TLS signing key's private material
/// (RFC 9000 §10.3.2 static key; HKDF with a dedicated label, so the reset key
/// reveals nothing about the signing key and is unrelated to other uses).
fn deriveResetKeyFromSigningKey(key: quic_handshake.SigningKey) [32]u8 {
    var buf: [600]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const ikm: []const u8 = switch (key) {
        .ed25519 => |kp| blk: {
            buf[0] = 1;
            @memcpy(buf[1..65], &kp.secret_key.bytes);
            break :blk buf[0..65];
        },
        .ecdsa_p256 => |kp| blk: {
            buf[0] = 2;
            @memcpy(buf[1..33], &kp.secret_key.bytes);
            break :blk buf[0..33];
        },
        .rsa => |k| blk: {
            buf[0] = 3;
            const n = @min(k.d.len, buf.len - 1);
            @memcpy(buf[1 .. 1 + n], k.d[0..n]);
            break :blk buf[0 .. 1 + n];
        },
        .mldsa => |k| blk: {
            buf[0] = 4;
            @memcpy(buf[1..33], &k.seed);
            break :blk buf[0..33];
        },
    };
    return quic_retry.deriveStaticResetKey(ikm);
}

/// Reject all QUIC 0-RTT for one replay-retention window from `now_s`: this
/// process's guard has not seen what a predecessor (crashed process or Helix
/// source) accepted, and a replay of such a flight can pass the ticket-age
/// check for up to 2·skew after its first acceptance (RFC 8446 §8.3).
fn armEarlyDataQuietWindow(now_s: i64) void {
    quic_replay_guard.refuseUntil(now_s + quic_handshake.EarlyDataReplayGuard.retentionSeconds(quic_early_data_skew_ms));
}

/// Wall-clock Unix seconds for ticket issue/expiry (the QUIC engine reads no
/// clock itself).
fn wallClockSeconds() i64 {
    if (comptime builtin.os.tag != .linux) return @divTrunc(@import("../substrate/platform.zig").realtimeMillis(), 1000);
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.REALTIME, &ts);
    return @intCast(ts.sec);
}

fn serverTransportParams(
    scid: []const u8,
    original_dcid: []const u8,
    retry_scid: ?[]const u8,
) quic_transport_params.TransportParameters {
    return .{
        .original_destination_connection_id = original_dcid,
        .initial_source_connection_id = scid,
        // RFC 9000 §7.3: present only when the connection followed a Retry; it is
        // the SCID the server chose in the Retry packet. ngtcp2/curl rejects the
        // handshake (TRANSPORT_PARAMETER_ERROR) if this is missing after a Retry
        // or present without one.
        .retry_source_connection_id = retry_scid,
        .max_idle_timeout = 30_000,
        .initial_max_data = 1 << 20,
        .initial_max_stream_data_bidi_local = 256 * 1024,
        .initial_max_stream_data_bidi_remote = 256 * 1024,
        .initial_max_streams_bidi = 100,
        // RFC 9000 §18.2: advertise a non-trivial uni-stream window + ack delay
        // bits + active CID limit so an interop client's H3 control/QPACK uni
        // streams flow and its CID bookkeeping is satisfied.
        .initial_max_stream_data_uni = 256 * 1024,
        .initial_max_streams_uni = 8,
        .active_connection_id_limit = 2,
        // RFC 9221 §3: advertise a non-zero max DATAGRAM frame size so the peer
        // may send QUIC DATAGRAM frames. WebTransport datagrams (RFC 9297/9220)
        // ride these, so a browser (Chrome) only enables WT datagrams once it
        // sees this. 1200 comfortably covers a WT datagram (quarter-stream-id
        // varint + payload) inside the QUIC min-MTU envelope.
        .max_datagram_frame_size = 1200,
    };
}

/// Map the listener's `TransportAddress` onto the QUIC core's socketless
/// `PathAddress` (the core never imports the socket layer). They mirror each
/// other field-for-field (16-byte IP slot + len + port).
fn pathFromAddr(addr: TransportAddress) quic_conn.PathAddress {
    return quic_conn.PathAddress.fromParts(addr.ip[0..addr.ip_len], addr.port);
}

/// The inverse of `pathFromAddr`: turn a migrated `PathAddress` from the QUIC
/// core back into the listener's `TransportAddress` for sending.
fn addrFromPath(path: quic_conn.PathAddress) TransportAddress {
    return .{ .ip = path.ip, .ip_len = path.ip_len, .port = path.port };
}

/// Peek the Destination Connection ID out of a QUIC packet header without
/// decrypting. Long header: parse the dcid-len-prefixed field. Short header:
/// the dcid is a fixed 8 bytes (our server SCID length) — we issue 8-byte SCIDs.
fn peekDestCid(data: []const u8) ?[]const u8 {
    if (data.len < 1) return null;
    const is_long = (data[0] & 0x80) != 0;
    if (is_long) {
        // first(1) + version(4) + dcid_len(1) + dcid...
        if (data.len < 6) return null;
        const dcid_len = data[5];
        if (dcid_len > quic_packet.max_connection_id_len) return null;
        if (data.len < 6 + dcid_len) return null;
        return data[6 .. 6 + dcid_len];
    }
    // Short header: first(1) + dcid(8). We always issue 8-byte SCIDs.
    const dcid_len: usize = 8;
    if (data.len < 1 + dcid_len) return null;
    return data[1 .. 1 + dcid_len];
}

/// The fields of a long-header Initial the admission policy needs, parsed
/// without decrypting. Slices borrow from the input datagram.
const InitialHeader = struct {
    version: u32,
    /// The client-chosen Destination Connection ID (stable for the handshake;
    /// also the "original DCID" the Retry token binds, RFC 9000 §17.2.5.2).
    dcid: []const u8,
    /// The client's Source Connection ID (becomes the Retry/VN reply's DCID).
    scid: []const u8,
    /// The address-validation token the client echoed (empty on a first Initial).
    token: []const u8,
};

/// Parse a long-header Initial's version, connection ids, and token, bounds-
/// checked. Returns null for a non-Initial long header or any truncation, so a
/// malformed datagram is dropped without allocation (and never amplifies).
///
/// Layout (RFC 9000 §17.2.2): first(1) ‖ version(4) ‖ DCIDL(1) ‖ DCID ‖
/// SCIDL(1) ‖ SCID ‖ TokenLen(varint) ‖ Token ‖ Length(varint) ‖ ...
fn parseInitialHeader(data: []const u8) ?InitialHeader {
    if (data.len < 6) return null;
    if ((data[0] & 0x80) == 0) return null; // not a long header

    // Long packet type lives in bits 4–5 of the first byte. Only Initial (0b00)
    // may create a connection via this path; the type bits are NOT
    // header-protected on a long header, so we can read them in the clear.
    const ptype = (data[0] >> 4) & 0x03;
    if (ptype != @backingInt(quic_packet.LongPacketType.initial)) return null;

    const version = std.mem.readInt(u32, data[1..5], .big);

    var pos: usize = 5;
    if (pos >= data.len) return null;
    const dcid_len = data[pos];
    pos += 1;
    if (dcid_len > quic_packet.max_connection_id_len) return null;
    if (pos + dcid_len + 1 > data.len) return null;
    const dcid = data[pos .. pos + dcid_len];
    pos += dcid_len;

    const scid_len = data[pos];
    pos += 1;
    if (scid_len > quic_packet.max_connection_id_len) return null;
    if (pos + scid_len > data.len) return null;
    const scid = data[pos .. pos + scid_len];
    pos += scid_len;

    // Token length varint, then the token bytes.
    const tok_vi = decodeVarintAt(data, pos) orelse return null;
    pos += tok_vi.len;
    const tok_len = std.math.cast(usize, tok_vi.value) orelse return null;
    if (pos + tok_len > data.len) return null;
    const token = data[pos .. pos + tok_len];

    return .{ .version = version, .dcid = dcid, .scid = scid, .token = token };
}

/// A QUIC varint decoded from `data[off..]` (RFC 9000 §16). Returns null on
/// truncation. Tolerant of non-minimal encodings (the spec permits them).
const DecodedVarint = struct { value: u64, len: usize };
fn decodeVarintAt(data: []const u8, off: usize) ?DecodedVarint {
    if (off >= data.len) return null;
    const tag = data[off] >> 6;
    const len: usize = switch (tag) {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        else => unreachable,
    };
    if (off + len > data.len) return null;
    var value: u64 = data[off] & 0x3f;
    var i: usize = 1;
    while (i < len) : (i += 1) value = (value << 8) | data[off + i];
    return .{ .value = value, .len = len };
}

/// The QUIC stream id of the first *client-opened* WebTransport bidirectional
/// stream registered on the session, distinct from the CONNECT stream. This is
/// the WT data channel carrying the IRC byte stream.
fn firstClientWtBidiStream(h3: *http3_conn.Http3Conn) ?u64 {
    const s = if (h3.session) |*ss| ss else return null;
    for (s.streams.items) |wt| {
        if (wt.is_bidirectional and wt.stream_id != s.session_id.stream_id) {
            return wt.stream_id;
        }
    }
    return null;
}

/// Map the legacy IPv4-in-network-byte-order bind selector to the dual-stack
/// socket's `BindAddr`. `any_be` (0) → bind `[::]` (all interfaces, both
/// families). A configured v4 address → bind it v4-mapped (`::ffff:a.b.c.d`), so
/// a v4-only operator config still works over the single dual-stack socket.
fn bindAddrFromBe(bind_be: u32) DualStackUdpSocket.BindAddr {
    if (bind_be == any_be) return .any;
    // `bind_be` is already in network byte order; its bytes are the v4 octets.
    return .{ .v4_mapped = @bitCast(bind_be) };
}

fn nowNs() u64 {
    if (comptime builtin.os.tag == .windows) return @as(u64, @intCast(@max(@import("../substrate/platform.zig").monotonicMillis(), 0))) * std.time.ns_per_ms;
    var ts: sys.timespec = undefined;
    if (posix.errno(sys.clock_gettime(posix.CLOCK.MONOTONIC, &ts)) != .SUCCESS) @panic("WebTransport monotonic clock unavailable");
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// Diagnostic tracing for QUIC/HTTP3 interop debugging, gated on the
/// `ONYX_QUIC_DEBUG` environment variable (any non-empty value enables it).
/// Off by default and zero-cost on the hot path beyond the env check; intended
/// for `tools/quic_interop.sh` runs and field interop triage, never normal
/// operation.
// 0 = unread, 1 = disabled, 2 = enabled; multiple reactor shards may log.
var dbg_enabled: std.atomic.Value(u8) = .init(0);
fn dbg(comptime fmt: []const u8, args: anytype) void {
    const cached = dbg_enabled.load(.monotonic);
    const on = if (cached == 0) blk: {
        const enabled = envIsSet("ONYX_QUIC_DEBUG");
        dbg_enabled.store(if (enabled) 2 else 1, .monotonic);
        break :blk enabled;
    } else cached == 2;
    if (!on) return;
    dlog.log("[quic-dbg] " ++ fmt ++ "\n", args);
}

/// Whether environment variable `name` is present and non-empty. Reads
/// `/proc/self/environ` via raw syscalls on Linux and the native process
/// environment on Windows. The no-libc Linux target has no getenv wrapper.
fn envIsSet(comptime name: []const u8) bool {
    if (comptime builtin.os.tag == .windows) return @import("../substrate/platform.zig").windowsEnvFlagSet(name);
    if (comptime builtin.os.tag != .linux) {
        var key: [128:0]u8 = undefined;
        if (name.len >= key.len or std.mem.indexOfScalar(u8, name, 0) != null) return false;
        @memcpy(key[0..name.len], name);
        key[name.len] = 0;
        const value = std.c.getenv(key[0..name.len :0]) orelse return false;
        return value[0] != 0;
    }
    const path = "/proc/self/environ";
    const O_RDONLY = 0;
    const rc = sys.open(path, .{ .ACCMODE = .RDONLY }, 0);
    _ = O_RDONLY;
    const signed_fd: isize = @bitCast(rc);
    if (signed_fd < 0) return false;
    const fd: sys.fd_t = @intCast(rc);
    defer _ = sys.close(fd);

    var buf: [16384]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = sys.read(fd, buf[total..].ptr, buf.len - total);
        const sn: isize = @bitCast(n);
        if (sn <= 0) break;
        total += n;
    }
    var it = std.mem.splitScalar(u8, buf[0..total], 0);
    while (it.next()) |record| {
        const eq = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        if (std.mem.eql(u8, record[0..eq], name)) return record.len > eq + 1;
    }
    return false;
}

fn sleepMs(ms: u32) void {
    if (comptime builtin.os.tag == .windows) return os_runtime.sleepMillis(ms);
    if (comptime builtin.os.tag != .linux) return os_runtime.sleepMillis(ms);
    var req = sys.timespec{ .sec = @divTrunc(ms, 1000), .nsec = @as(isize, ms % 1000) * 1_000_000 };
    _ = sys.nanosleep(&req, null);
}

fn closeTcp(fd: TcpSocket) void {
    if (comptime builtin.os.tag == .windows) {
        _ = win.closesocket(fd);
        _ = win.WSACleanup();
        return;
    }
    _ = sys.close(fd);
}

fn connectLoopbackTcp(port: u16) ?TcpSocket {
    if (comptime builtin.os.tag == .windows) return connectLoopbackTcpWindows(port);
    if (comptime builtin.os.tag != .linux) return native_network.connect(.{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } }, 1000) catch null;
    const rc = sys.socket(posix.AF.INET, sys.SOCK.STREAM | sys.SOCK.CLOEXEC, sys.IPPROTO.TCP);
    if (posix.errno(rc) != .SUCCESS) return null;
    const fd: sys.fd_t = @intCast(rc);
    var addr = sys.sockaddr.in{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f00_0001),
    };
    if (posix.errno(sys.connect(fd, @ptrCast(&addr), @sizeOf(sys.sockaddr.in))) != .SUCCESS) {
        _ = sys.close(fd);
        return null;
    }
    return fd;
}

fn connectLoopbackTcpWindows(port: u16) ?usize {
    return connectLoopbackTcpWindowsFamily(port, false) orelse connectLoopbackTcpWindowsFamily(port, true);
}

fn connectLoopbackTcpWindowsFamily(port: u16, ipv6: bool) ?usize {
    const address: std.Io.net.IpAddress = if (ipv6)
        .{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = port } }
    else
        .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    return connectTcpWindowsAddress(address);
}

fn connectIrcTcpWindows(port: u16, host: []const u8) ?usize {
    if (comptime builtin.os.tag != .windows) return null;
    if (std.mem.eql(u8, host, "0.0.0.0") or std.mem.eql(u8, host, "::") or std.mem.eql(u8, host, ""))
        return connectLoopbackTcpWindows(port);
    return connectTcpWindowsAddress(std.Io.net.IpAddress.parse(host, port) catch return null);
}

fn connectTcpWindowsAddress(target: std.Io.net.IpAddress) ?usize {
    if (comptime builtin.os.tag != .windows) return null;
    var startup: [408]u8 align(8) = @splat(0);
    if (win.WSAStartup(0x0202, &startup) != 0) return null;
    const fd = win.WSASocketW(if (target == .ip6) win.af_inet6 else win.af_inet, win.sock_stream, win.ipproto_tcp, null, 0, 1);
    if (fd == win.invalid_socket) {
        _ = win.WSACleanup();
        return null;
    }
    var keep = false;
    defer if (!keep) {
        _ = win.closesocket(fd);
        _ = win.WSACleanup();
    };
    var nonblocking: u32 = 1;
    if (win.ioctlsocket(fd, win.fionbio, &nonblocking) != 0) return null;
    const connected = switch (target) {
        .ip6 => |address6| blk: {
            const address = win.SockAddr6{ .family = win.af_inet6, .port = std.mem.nativeToBig(u16, address6.port), .addr = address6.bytes, .scope_id = address6.interface.index };
            break :blk win.connect(fd, &address, @sizeOf(win.SockAddr6));
        },
        .ip4 => |address4| blk: {
            const address = win.SockAddr4{ .family = win.af_inet, .port = std.mem.nativeToBig(u16, address4.port), .addr = address4.bytes };
            break :blk win.connect(fd, &address, @sizeOf(win.SockAddr4));
        },
    };
    if (connected != 0) {
        switch (win.WSAGetLastError()) {
            win.would_block, win.in_progress, win.already => {},
            else => return null,
        }
        var writes = win.FdSet{ .count = 1, .sockets = @splat(0) };
        writes.sockets[0] = fd;
        var timeout = win.Timeval{ .seconds = 1, .microseconds = 0 };
        if (win.select(0, null, &writes, null, &timeout) <= 0) return null;
    }
    var socket_error: i32 = 0;
    var error_length: i32 = @sizeOf(i32);
    if (win.getsockopt(fd, win.sol_socket, win.so_error, &socket_error, &error_length) != 0 or
        error_length != @sizeOf(i32) or socket_error != 0) return null;
    keep = true;
    return fd;
}

fn setNonBlocking(fd: TcpSocket) bool {
    if (comptime builtin.os.tag == .windows) {
        var enabled: u32 = 1;
        return win.ioctlsocket(fd, win.fionbio, &enabled) == 0;
    }
    os_runtime.setNonblocking(fd) catch return false;
    return true;
}

fn writeAllFd(fd: TcpSocket, bytes: []const u8) bool {
    if (comptime builtin.os.tag == .windows) {
        const deadline = nowNs() + std.time.ns_per_s;
        var sent: usize = 0;
        while (sent < bytes.len) {
            if (nowNs() >= deadline) return false;
            const amount: i32 = @intCast(@min(bytes.len - sent, std.math.maxInt(i32)));
            const rc = win.send(fd, bytes[sent..].ptr, amount, 0);
            if (rc > 0) {
                sent += @intCast(rc);
                continue;
            }
            if (rc == 0) return false;
            switch (win.WSAGetLastError()) {
                win.interrupted => continue,
                win.would_block => {
                    const now = nowNs();
                    if (now >= deadline) return false;
                    var writes = win.FdSet{ .count = 1, .sockets = @splat(0) };
                    writes.sockets[0] = fd;
                    const remaining_ms: u64 = @min((deadline - now) / std.time.ns_per_ms, 50);
                    var timeout = win.Timeval{ .seconds = 0, .microseconds = @intCast(remaining_ms * 1000) };
                    if (win.select(0, null, &writes, null, &timeout) < 0) return false;
                },
                else => return false,
            }
        }
        return true;
    }
    // Small one-shot writes (such as the optional PROXY header) also need a
    // deadline. Stream data uses writeSomeFd below and is retained per peer.
    const deadline = nowNs() + std.time.ns_per_s;
    var sent: usize = 0;
    while (sent < bytes.len) {
        switch (writeSomeFd(fd, bytes[sent..])) {
            .written => |n| sent += n,
            .failed => return false,
            .blocked => {
                const now = nowNs();
                if (now >= deadline) return false;
                var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
                const remaining = @min((deadline - now) / std.time.ns_per_ms, 50);
                const ready = sys.poll(&fds, 1, @intCast(remaining));
                if (ready < 0 and posix.errno(ready) != .INTR) return false;
                if (fds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL) != 0) return false;
            },
        }
    }
    return true;
}

const NonblockingWrite = union(enum) { written: usize, blocked, failed };

/// Attempt one nonblocking stream write. The caller owns retry/queue policy;
/// this helper never waits and never retries EAGAIN in a tight loop.
fn writeSomeFd(fd: TcpSocket, bytes: []const u8) NonblockingWrite {
    if (bytes.len == 0) return .{ .written = 0 };
    if (comptime builtin.os.tag == .windows) {
        const amount: i32 = @intCast(@min(bytes.len, std.math.maxInt(i32)));
        const rc = win.send(fd, bytes.ptr, amount, 0);
        if (rc > 0) return .{ .written = @intCast(rc) };
        if (rc == 0) return .failed;
        return switch (win.WSAGetLastError()) {
            win.would_block, win.interrupted => .blocked,
            else => .failed,
        };
    }
    if (comptime builtin.os.tag == .linux) {
        const rc = sys.sendto(fd, bytes.ptr, bytes.len, posix.MSG.NOSIGNAL | posix.MSG.DONTWAIT, null, 0);
        return switch (posix.errno(rc)) {
            .SUCCESS => if (rc > 0) .{ .written = @intCast(rc) } else .failed,
            .AGAIN, .INTR => .blocked,
            else => .failed,
        };
    } else {
        const rc = sys.send(fd, bytes.ptr, bytes.len, posix.MSG.NOSIGNAL | posix.MSG.DONTWAIT);
        return switch (posix.errno(rc)) {
            .SUCCESS => if (rc > 0) .{ .written = @intCast(rc) } else .failed,
            .AGAIN, .INTR => .blocked,
            else => .failed,
        };
    }
}

fn consumePendingPrefix(pending: *std.ArrayList(u8), len: usize) void {
    std.debug.assert(len <= pending.items.len);
    const remaining = pending.items.len - len;
    std.mem.copyForwards(u8, pending.items[0..remaining], pending.items[len..]);
    pending.items.len = remaining;
}

// ===========================================================================
// Tests
// ===========================================================================

const testing = std.testing;
const Ed25519 = std.crypto.sign.Ed25519;
const x509_selfsign = @import("../proto/x509_selfsign.zig");
const webtransport = @import("../proto/webtransport.zig");
const qpack = @import("../proto/http3_qpack.zig");

// ---- pure unit tests: demux header parsing --------------------------------

test "peekDestCid extracts the long-header DCID" {
    // first | version(4) | dcid_len=4 | dcid(4) | scid_len=0 | ...
    const pkt = [_]u8{
        0xc0, // long header, Initial
        0x00, 0x00, 0x00, 0x01, // version 1
        0x04, 0xde, 0xad, 0xbe, 0xef, // dcid_len + dcid
        0x00, // scid_len
    };
    const cid = peekDestCid(&pkt) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad, 0xbe, 0xef }, cid);
}

test "peekDestCid extracts the short-header 8-byte DCID" {
    const pkt = [_]u8{ 0x40, 1, 2, 3, 4, 5, 6, 7, 8, 0xaa, 0xbb };
    const cid = peekDestCid(&pkt) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, cid);
}

test "peekDestCid rejects a truncated header" {
    try testing.expect(peekDestCid(&[_]u8{0xc0}) == null);
    try testing.expect(peekDestCid(&[_]u8{ 0x40, 1, 2 }) == null);
}

// ---- listener lifecycle: bind / port / clean shutdown ---------------------

const TestServerKeys = struct {
    kp: Ed25519.KeyPair,
    cert_buf: [1024]u8,
    cert: []const u8,
    cert_chain: [1][]const u8,

    fn init(self: *TestServerKeys) !void {
        try self.initSeed(0x37);
    }

    fn initSeed(self: *TestServerKeys, seed: u8) !void {
        self.kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(seed)));
        self.cert = try x509_selfsign.buildSelfSigned(&self.cert_buf, .{
            .common_name = "wt.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{ 0x51, 0x99 },
            .key_pair = self.kp,
            .dns_names = &.{"wt.test"},
            .is_ca = true,
        });
        self.cert_chain = .{self.cert};
    }
};

test "WebTransportListener: bind, port, and clean re-startable shutdown" {
    var keys: TestServerKeys = undefined;
    try keys.init();
    var lst = WebTransportListener.init(testing.allocator, .{
        .cert_chain = &keys.cert_chain,
        .signing_key = .{ .ed25519 = keys.kp },
    }, 0);
    defer lst.deinit();

    try lst.start(loopback_be, 0);
    try testing.expect(lst.port != 0);
    const before_stop = nowNs();
    lst.shutdown();
    try testing.expect(nowNs() - before_stop < std.time.ns_per_s);
    // Re-start cleanly on a fresh ephemeral port.
    try lst.start(loopback_be, 0);
    try testing.expect(lst.port != 0);
}

// ---- REAL-UDP-SOCKET end-to-end: live QUIC/H3/WT handshake + bridge --------

/// A loopback "IRC server": a blocking TCP listener thread that accepts one
/// connection, reads the bytes the bridge forwards, echoes a fixed reply, and
/// records what it saw. Stands in for the daemon's IRC listener so the test can
/// assert the WT→TCP→WT loopback proxy round-trips real bytes.
const FakeIrcServer = struct {
    listen_fd: TcpSocket,
    port: u16,
    thread: ?std.Thread = null,
    got: [256]u8 = undefined,
    got_len: std.atomic.Value(usize) = .init(0),
    reply: []const u8,
    reply_ready: std.atomic.Value(bool) = .init(true),
    allow_drain: std.atomic.Value(bool) = .init(true),
    drain_after_reply_bytes: usize = 0,
    drained_bytes: std.atomic.Value(usize) = .init(0),

    fn start(reply: []const u8) !*FakeIrcServer {
        return startWithDrain(reply, 0);
    }

    fn startWithDrain(reply: []const u8, drain_after_reply_bytes: usize) !*FakeIrcServer {
        if (comptime builtin.os.tag == .windows) return startWindows(reply);
        const self = try testing.allocator.create(FakeIrcServer);
        errdefer testing.allocator.destroy(self);
        const rc = sys.socket(posix.AF.INET, sys.SOCK.STREAM | sys.SOCK.CLOEXEC, sys.IPPROTO.TCP);
        if (posix.errno(rc) != .SUCCESS) return error.SocketFailed;
        self.listen_fd = @intCast(rc);
        errdefer _ = sys.close(self.listen_fd);
        var addr = sys.sockaddr.in{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f00_0001) };
        if (posix.errno(sys.bind(self.listen_fd, @ptrCast(&addr), @sizeOf(sys.sockaddr.in))) != .SUCCESS)
            return error.BindFailed;
        if (posix.errno(sys.listen(self.listen_fd, 4)) != .SUCCESS) return error.ListenFailed;
        var sa: sys.sockaddr.in = undefined;
        var slen: posix.socklen_t = @sizeOf(sys.sockaddr.in);
        _ = sys.getsockname(self.listen_fd, @ptrCast(&sa), &slen);
        self.port = std.mem.bigToNative(u16, sa.port);
        self.got_len = .init(0);
        self.reply = reply;
        self.reply_ready = .init(drain_after_reply_bytes == 0);
        self.allow_drain = .init(drain_after_reply_bytes == 0);
        self.drain_after_reply_bytes = drain_after_reply_bytes;
        self.drained_bytes = .init(0);
        self.thread = try std.Thread.spawn(.{}, accept, .{self});
        return self;
    }

    fn startWindows(reply: []const u8) !*FakeIrcServer {
        if (comptime builtin.os.tag != .windows) return error.SocketFailed;
        const self = try testing.allocator.create(FakeIrcServer);
        errdefer testing.allocator.destroy(self);
        var startup: [408]u8 align(8) = @splat(0);
        if (win.WSAStartup(0x0202, &startup) != 0) return error.SocketFailed;
        errdefer _ = win.WSACleanup();
        const fd = win.WSASocketW(win.af_inet, win.sock_stream, win.ipproto_tcp, null, 0, 1);
        if (fd == win.invalid_socket) return error.SocketFailed;
        self.listen_fd = fd;
        errdefer _ = win.closesocket(fd);
        const exclusive: i32 = 1;
        if (win.setsockopt(fd, win.sol_socket, win.so_exclusiveaddruse, &exclusive, @sizeOf(i32)) != 0) return error.SocketFailed;
        const address = win.SockAddr4{ .family = win.af_inet, .port = 0, .addr = .{ 127, 0, 0, 1 } };
        if (win.bind(fd, &address, @sizeOf(win.SockAddr4)) != 0) return error.BindFailed;
        if (win.listen(fd, 4) != 0) return error.ListenFailed;
        var bound: win.SockAddr4 = undefined;
        var length: i32 = @sizeOf(win.SockAddr4);
        if (win.getsockname(fd, &bound, &length) != 0 or length != @sizeOf(win.SockAddr4)) return error.SocketFailed;
        self.port = std.mem.bigToNative(u16, bound.port);
        self.got_len = .init(0);
        self.reply = reply;
        self.reply_ready = .init(true);
        self.allow_drain = .init(true);
        self.drain_after_reply_bytes = 0;
        self.drained_bytes = .init(0);
        self.thread = try std.Thread.spawn(.{}, accept, .{self});
        return self;
    }

    fn accept(self: *FakeIrcServer) void {
        if (comptime builtin.os.tag == .windows) return self.acceptWindows();
        var polls = [_]posix.pollfd{.{ .fd = self.listen_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (sys.poll(&polls, 1, 5000) <= 0) return;
        const cfd_rc = sys.accept(self.listen_fd, null, null);
        if (posix.errno(cfd_rc) != .SUCCESS) return;
        const cfd: sys.fd_t = @intCast(cfd_rc);
        defer _ = sys.close(cfd);
        if (self.drain_after_reply_bytes != 0) {
            const receive_buffer: i32 = 4096;
            if (posix.errno(sys.setsockopt(cfd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&receive_buffer), @sizeOf(i32))) != .SUCCESS) return;
        }
        const timeout = sys.timeval{ .sec = if (self.drain_after_reply_bytes == 0) 2 else 10, .usec = 0 };
        if (posix.errno(sys.setsockopt(cfd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&timeout), @sizeOf(@TypeOf(timeout)))) != .SUCCESS) return;
        var total: usize = 0;
        while (total < self.got.len) {
            const rc = sys.read(cfd, self.got[total..].ptr, self.got.len - total);
            if (posix.errno(rc) != .SUCCESS or rc == 0) return;
            total += @intCast(rc);
            if (std.mem.endsWith(u8, self.got[0..total], "NICK wtuser\r\n")) break;
        }
        self.got_len.store(total, .release);
        while (!self.reply_ready.load(.acquire)) sleepMs(1);
        _ = writeAllFd(cfd, self.reply);
        if (self.drain_after_reply_bytes != 0) {
            while (!self.allow_drain.load(.acquire)) sleepMs(1);
            var remaining = self.drain_after_reply_bytes;
            var drained: usize = 0;
            var scratch: [8192]u8 = undefined;
            const deadline = nowNs() + 15 * std.time.ns_per_s;
            while (remaining > 0 and nowNs() < deadline) {
                const rc = sys.read(cfd, &scratch, @min(scratch.len, remaining));
                switch (posix.errno(rc)) {
                    .SUCCESS => {
                        if (rc == 0) break;
                        const n: usize = @intCast(rc);
                        remaining -= n;
                        drained += n;
                    },
                    .AGAIN, .INTR => sleepMs(1),
                    else => break,
                }
            }
            self.drained_bytes.store(drained, .release);
            return;
        }
        // Hold the connection open briefly so the reply is flushed.
        sleepMs(50);
    }

    fn acceptWindows(self: *FakeIrcServer) void {
        if (comptime builtin.os.tag != .windows) return;
        var reads = win.FdSet{ .count = 1, .sockets = @splat(0) };
        reads.sockets[0] = self.listen_fd;
        var timeout = win.Timeval{ .seconds = 5, .microseconds = 0 };
        if (win.select(0, &reads, null, null, &timeout) <= 0) return;
        const fd = win.accept(self.listen_fd, null, null);
        if (fd == win.invalid_socket) return;
        defer _ = win.closesocket(fd);
        const receive_timeout_ms: i32 = 2000;
        if (win.setsockopt(fd, win.sol_socket, 0x1006, &receive_timeout_ms, @sizeOf(i32)) != 0) return;
        var total: usize = 0;
        while (total < self.got.len) {
            const received = win.recv(fd, self.got[total..].ptr, @intCast(self.got.len - total), 0);
            if (received <= 0) return;
            total += @intCast(received);
            if (std.mem.endsWith(u8, self.got[0..total], "NICK wtuser\r\n")) break;
        }
        self.got_len.store(total, .release);
        _ = writeAllFd(fd, self.reply);
        if (self.drain_after_reply_bytes != 0) {
            while (!self.allow_drain.load(.acquire)) sleepMs(1);
            var remaining = self.drain_after_reply_bytes;
            var drained: usize = 0;
            var scratch: [8192]u8 = undefined;
            while (remaining > 0) {
                const received = win.recv(fd, &scratch, @intCast(@min(scratch.len, remaining)), 0);
                if (received <= 0) break;
                const n: usize = @intCast(received);
                remaining -= n;
                drained += n;
            }
            self.drained_bytes.store(drained, .release);
            return;
        }
        sleepMs(50);
    }

    fn join(self: *FakeIrcServer) usize {
        if (self.thread) |t| t.join();
        const drained = self.drained_bytes.load(.acquire);
        if (comptime builtin.os.tag == .windows) {
            _ = win.closesocket(self.listen_fd);
            _ = win.WSACleanup();
        } else _ = sys.close(self.listen_fd);
        testing.allocator.destroy(self);
        return drained;
    }
};

test "WebTransportListener: live UDP QUIC/H3/WT session bridges IRC bytes both ways" {
    try exerciseLiveBridge(false, false, false);
}

test "WebTransportListener: native IPv6 QUIC/H3/WT bridges IRC with mandatory PROXY header" {
    try exerciseLiveBridge(true, true, false);
}

test "WebTransportListener: queued client bytes do not starve IRC replies" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    try exerciseLiveBridge(false, false, true);
}

fn exerciseLiveBridge(ipv6: bool, proxy: bool, backpressure: bool) !void {
    // End-to-end over the DUAL-STACK socket: `lst.start` now binds an AF_INET6
    // socket with IPV6_V6ONLY=0, and the client below is a plain IPv4 loopback
    // `MediaSocket`. So this also proves the full QUIC/H3/WT handshake + IRC
    // bridge still completes after the socket swap, with the v4 client reaching
    // the dual-stack server as an IPv4-mapped source surfaced back as ipv4.
    const alloc = testing.allocator;
    var keys: TestServerKeys = undefined;
    try keys.init();

    // Fake IRC server the bridge will dial on loopback. In the backpressure
    // case it sends the marker while deliberately not reading the large client
    // payload, then drains only after the test confirms the marker was relayed.
    const reply = if (backpressure) ":server NOTICE * :while blocked\r\n" else ":server NOTICE * :hi from irc\r\n";
    const backpressure_bytes: usize = if (backpressure) 64 * 1024 else 0;
    var irc = try FakeIrcServer.startWithDrain(reply, backpressure_bytes);
    var irc_joined = false;

    var lst = WebTransportListener.init(alloc, .{
        .cert_chain = &keys.cert_chain,
        .signing_key = .{ .ed25519 = keys.kp },
    }, irc.port);
    defer lst.deinit();
    defer if (!irc_joined) {
        irc.reply_ready.store(true, .release);
        irc.allow_drain.store(true, .release);
        _ = irc.join();
    };
    lst.send_proxy_header = proxy;
    if (backpressure) lst.test_bridge_send_buffer = 4096;
    try lst.startAddress(if (ipv6) .loopback_v6 else .{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
    const server_port = lst.port;

    // A real IPv4 UDP socket acting as the QUIC/WT client. It addresses the
    // dual-stack server at 127.0.0.1:server_port; the server sees it as a
    // v4-mapped source and replies via the same dual-stack socket.
    var cli_sock = try DualStackUdpSocket.bind(if (ipv6) .loopback_v6 else .{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
    defer cli_sock.deinit();
    cli_sock.setRecvTimeoutMs(100);
    var loopback6: [16]u8 = @splat(0);
    loopback6[15] = 1;
    const server_addr = try TransportAddress.fromBytes(if (ipv6) &loopback6 else &[_]u8{ 127, 0, 0, 1 }, server_port);

    // Build the client QUIC connection. Its Initial DCID is what the server's
    // listener will demux + mint a connection for.
    const client_cid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    const initial_dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
    var client = try quic_conn.Conn.initClient(alloc, .{
        .alpn_protocols = &[_][]const u8{"h3"},
        .transport_params = .{
            .initial_source_connection_id = &client_cid,
            .initial_max_data = 1 << 20,
            .initial_max_stream_data_bidi_local = 256 * 1024,
            .initial_max_stream_data_bidi_remote = 256 * 1024,
            .initial_max_streams_bidi = 100,
        },
        .local_cid = &client_cid,
        .initial_dcid = &initial_dcid,
        .x25519_seed = @as([32]u8, @splat(0x42)),
        .client_random = @as([32]u8, @splat(0x11)),
    });
    defer client.deinit();

    // Drive the QUIC handshake over the REAL UDP socket pair.
    var established = false;
    var round: usize = 0;
    while (round < 40 and !established) : (round += 1) {
        try sendQuic(alloc, &client, &cli_sock, server_addr);
        // Receive whatever the server flushed back.
        try recvQuicAll(&client, &cli_sock);
        if (client.isEstablished()) established = true;
    }
    try testing.expect(established);

    // Now run the WT control + Extended CONNECT, then open a WT bidi data stream
    // and write an IRC line. We reuse the codecs directly (no WtClient struct).
    try sendControlAndConnect(alloc, &client, "irc.example", "/wt");
    // Drive until the CONNECT is answered 200.
    var ok = false;
    round = 0;
    var connect_stream: u64 = undefined;
    connect_stream = lastOpenedBidi(&client);
    while (round < 40 and !ok) : (round += 1) {
        try sendQuic(alloc, &client, &cli_sock, server_addr);
        try recvQuicAll(&client, &cli_sock);
        ok = connectAnswered200(alloc, &client, connect_stream) catch false;
    }
    try testing.expect(ok);

    // Open a WT bidi data stream and write an IRC registration line.
    const session_id = try webtransport.SessionId.initClientBidirectional(connect_stream);
    const data_stream = try client.openStream();
    const prefix = try webtransport.encodeStreamSignal(alloc, webtransport.StreamType.webtransport_bidirectional, session_id);
    defer alloc.free(prefix);
    try client.sendStream(data_stream, prefix, false);
    const irc_line = "NICK wtuser\r\n";
    try client.sendStream(data_stream, irc_line, false);

    if (backpressure) {
        round = 0;
        while (round < 60 and irc.got_len.load(.acquire) == 0) : (round += 1) {
            try sendQuic(alloc, &client, &cli_sock, server_addr);
            try recvQuicAll(&client, &cli_sock);
            sleepMs(2);
        }
        try testing.expect(irc.got_len.load(.acquire) > 0);

        const payload = try alloc.alloc(u8, backpressure_bytes);
        defer alloc.free(payload);
        for (payload, 0..) |*byte, i| byte.* = @truncate(i *% 17 + 3);
        try client.sendStream(data_stream, payload, false);
        round = 0;
        while (round < 100 and !lst.bridge_backpressure_seen.load(.acquire)) : (round += 1) {
            try sendQuic(alloc, &client, &cli_sock, server_addr);
            try recvQuicAll(&client, &cli_sock);
            sleepMs(2);
        }
        try testing.expect(lst.bridge_backpressure_seen.load(.acquire));

        irc.reply_ready.store(true, .release);
        var blocked_reply_buf: [256]u8 = undefined;
        var blocked_reply_total: usize = 0;
        round = 0;
        while (round < 60 and blocked_reply_total < reply.len) : (round += 1) {
            try sendQuic(alloc, &client, &cli_sock, server_addr);
            try recvQuicAll(&client, &cli_sock);
            blocked_reply_total += readWtBidi(&client, data_stream, blocked_reply_buf[blocked_reply_total..], session_id);
            sleepMs(2);
        }
        try testing.expectEqualStrings(reply, blocked_reply_buf[0..blocked_reply_total]);

        irc.allow_drain.store(true, .release);
        const drained = irc.join();
        irc_joined = true;
        try testing.expectEqual(backpressure_bytes, drained);
        return;
    }

    // Pump until the fake IRC server has seen the forwarded bytes AND the client
    // has received the server's echoed reply over the WT data stream.
    var reply_buf: [256]u8 = undefined;
    var reply_total: usize = 0;
    round = 0;
    while (round < 60) : (round += 1) {
        try sendQuic(alloc, &client, &cli_sock, server_addr);
        try recvQuicAll(&client, &cli_sock);
        // Read any WT-stream bytes the server proxied from the IRC reply.
        reply_total += readWtBidi(&client, data_stream, reply_buf[reply_total..], session_id);
        if (irc.got_len.load(.acquire) > 0 and reply_total >= irc.reply.len) break;
        sleepMs(5);
    }

    // The fake IRC server received the IRC line forwarded by the bridge.
    const received = irc.got[0..irc.got_len.load(.acquire)];
    if (proxy) {
        const header = try proxy_protocol.parseV1(received);
        try testing.expectEqual(proxy_protocol.Family.tcp6, header.header.family);
        try testing.expectEqualSlices(u8, &loopback6, header.header.srcBytes());
        try testing.expectEqualSlices(u8, &loopback6, header.header.dstBytes());
        try testing.expectEqual(try cli_sock.localPort(), header.header.src_port);
        try testing.expectEqual(@as(u16, 0), header.header.dst_port);
        try testing.expectEqualStrings(irc_line, received[header.consumed..]);
    } else try testing.expectEqualStrings(irc_line, received);
    // The client received the IRC server's reply, proxied back over the WT stream.
    try testing.expectEqualStrings(irc.reply, reply_buf[0..reply_total]);
}

// -- test-only QUIC/WT client glue over a real UDP socket -------------------

fn sendQuic(alloc: std.mem.Allocator, conn: *quic_conn.Conn, sock: anytype, dst: TransportAddress) !void {
    var out: std.ArrayList(quic_conn.OutDatagram) = .empty;
    defer {
        for (out.items) |d| alloc.free(d.bytes);
        out.deinit(alloc);
    }
    _ = try conn.sendDatagrams(&out);
    for (out.items) |d| sock.sendTo(dst, d.bytes);
}

fn recvQuicAll(conn: *quic_conn.Conn, sock: anytype) !void {
    var buf: [recv_buf_len]u8 = undefined;
    var tries: usize = 0;
    while (tries < 8) : (tries += 1) {
        const got = sock.recvFrom(&buf) orelse return;
        conn.recvDatagram(got.data) catch {};
    }
}

fn sendControlAndConnect(alloc: std.mem.Allocator, conn: *quic_conn.Conn, authority: []const u8, path: []const u8) !void {
    const ctl = try conn.openUniStream();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    var vbuf: [8]u8 = undefined;
    try out.appendSlice(alloc, try webtransport.encodeVarint(http3_conn.UniStreamType.control, &vbuf));
    const body = try http3_conn.encodeSettingsBody(alloc, http3_conn.Settings.serverDefault());
    defer alloc.free(body);
    try http3_conn.encodeFrame(alloc, &out, http3_conn.FrameType.settings, body);
    try conn.sendStream(ctl, out.items, false);

    const cs = try conn.openStream();
    const block = try http3_conn.encodeConnectHeaders(alloc, authority, path);
    defer alloc.free(block);
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try http3_conn.encodeFrame(alloc, &req, http3_conn.FrameType.headers, block);
    try conn.sendStream(cs, req.items, false);
}

/// The last bidi stream id this client opened (the CONNECT stream).
fn lastOpenedBidi(conn: *quic_conn.Conn) u64 {
    // Client bidi ids are 0,4,8,…; next_bidi_stream points past the last issued.
    return conn.next_bidi_stream - 4;
}

fn connectAnswered200(alloc: std.mem.Allocator, conn: *quic_conn.Conn, cs: u64) !bool {
    var scratch: [2048]u8 = undefined;
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(alloc);
    while (true) {
        const n = conn.readStream(cs, &scratch);
        if (n == 0) break;
        try buf.appendSlice(alloc, scratch[0..n]);
    }
    var pos: usize = 0;
    const frame = (try http3_conn.findFrame(buf.items, &pos, http3_conn.FrameType.headers)) orelse return false;
    var section = try qpack.decodeFieldSectionAlloc(alloc, frame.payload);
    defer section.deinit(alloc);
    for (section.headers) |h| {
        if (std.mem.eql(u8, h.name, ":status") and std.mem.eql(u8, h.value, "200")) return true;
    }
    return false;
}

/// Read WT-bidi payload from a client-opened stream: the server never sends a
/// signal prefix back on this stream (it reuses the same stream id), so the
/// bytes are the raw proxied IRC reply.
fn readWtBidi(conn: *quic_conn.Conn, sid: u64, dst: []u8, session_id: webtransport.SessionId) usize {
    _ = session_id;
    if (dst.len == 0) return 0;
    return conn.readStream(sid, dst);
}

// ===========================================================================
// Address-validation policy tests (RFC 9000 §8 / §17.2.1 / §17.2.5)
// ===========================================================================

/// Build a synthetic long-header Initial header with the given fields and an
/// optional token, into `out`. Returns the slice. This is only the header (no
/// frames/padding) — enough to drive the listener's admission/parse path.
fn buildInitialHeader(out: []u8, version: u32, dcid: []const u8, scid: []const u8, token: []const u8) []const u8 {
    var pos: usize = 0;
    out[pos] = 0xc0; // long header, fixed bit, Initial type (0b00)
    pos += 1;
    std.mem.writeInt(u32, out[pos..][0..4], version, .big);
    pos += 4;
    out[pos] = @intCast(dcid.len);
    pos += 1;
    @memcpy(out[pos..][0..dcid.len], dcid);
    pos += dcid.len;
    out[pos] = @intCast(scid.len);
    pos += 1;
    @memcpy(out[pos..][0..scid.len], scid);
    pos += scid.len;
    // Token length varint (1-byte form for < 64).
    out[pos] = @intCast(token.len);
    pos += 1;
    @memcpy(out[pos..][0..token.len], token);
    pos += token.len;
    // A minimal Length varint + a byte so the packet looks structurally sane.
    out[pos] = 0x00;
    pos += 1;
    return out[0..pos];
}

test "parseInitialHeader extracts version, cids, and token; rejects truncation" {
    var buf: [64]u8 = undefined;
    const dcid = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    const scid = [_]u8{ 0x11, 0x22 };
    const token = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    const pkt = buildInitialHeader(&buf, 0x0000_0001, &dcid, &scid, &token);

    const hdr = parseInitialHeader(pkt) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, 0x0000_0001), hdr.version);
    try testing.expectEqualSlices(u8, &dcid, hdr.dcid);
    try testing.expectEqualSlices(u8, &scid, hdr.scid);
    try testing.expectEqualSlices(u8, &token, hdr.token);

    // A short-header (no long bit) is not an Initial.
    try testing.expect(parseInitialHeader(&[_]u8{ 0x40, 1, 2, 3, 4, 5, 6, 7, 8 }) == null);
    // Truncated mid-header → null (no panic).
    try testing.expect(parseInitialHeader(pkt[0..7]) == null);
}

/// A listener bound to a real UDP socket but NOT started (no pump thread), so we
/// can call `handleDatagram` directly and read what it sends from a peer socket.
const PolicyFixture = struct {
    keys: TestServerKeys,
    lst: WebTransportListener,
    peer: MediaSocket,
    server_addr: TransportAddress,
    peer_addr: TransportAddress,

    fn init(self: *PolicyFixture, policy: RetryPolicy) !void {
        try self.keys.init();
        self.lst = WebTransportListener.init(testing.allocator, .{
            .cert_chain = &self.keys.cert_chain,
            .signing_key = .{ .ed25519 = self.keys.kp },
        }, 0);
        self.lst.retry_policy = policy;
        // Bind the listener's DUAL-STACK UDP socket WITHOUT spawning the pump
        // thread (so we can call `handleDatagram` directly). Restrict it to
        // mapped IPv4 loopback because every fixture peer below is loopback.
        var sock = try DualStackUdpSocket.bind(.{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
        self.lst.port = try sock.localPort();
        sock.setRecvTimeoutMs(200);
        self.lst.socket = sock;

        // A peer socket to send Initials from and read VN/Retry replies on.
        self.peer = try MediaSocket.bind(loopback_be, 0);
        self.peer.setRecvTimeoutMs(300);
        self.server_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, self.lst.port);
        self.peer_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, try self.peer.localPort());
    }

    fn deinit(self: *PolicyFixture) void {
        // The listener never started its pump, so deinit just frees state +
        // closes the socket we handed it.
        self.lst.deinit();
        self.peer.deinit();
    }

    /// Feed `data` to the listener as if it arrived from the peer, then read one
    /// reply datagram the listener sent back (or null on timeout).
    fn exchange(self: *PolicyFixture, data: []const u8, reply: []u8) ?usize {
        self.lst.handleDatagram(data, self.peer_addr);
        const got = self.peer.recvFrom(reply) orelse return null;
        return got.data.len;
    }
};

test "pre-establishment unsupported proof sends one Initial CONNECTION_CLOSE before teardown" {
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();

    // The client advertises Ed25519 CertificateVerify only. A valid P-256
    // server certificate/key therefore makes the server reject the ClientHello
    // before ServerHello, while the client also offers the hybrid key share.
    const ecdsa_p256 = @import("../crypto/ecdsa_p256.zig");
    const server_key = try ecdsa_p256.KeyPair.generateDeterministic(@splat(0x6b));
    var server_cert_buf: [2048]u8 = undefined;
    const server_cert = try x509_selfsign.buildSelfSignedEcdsaP256(&server_cert_buf, .{
        .common_name = "wt.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x62, 0x19 },
        .key_pair = server_key,
        .dns_names = &.{"wt.test"},
        .is_ca = true,
    });
    const server_cert_chain = [_][]const u8{server_cert};
    fx.lst.tls = .{
        .cert_chain = &server_cert_chain,
        .signing_key = .{ .ecdsa_p256 = server_key },
    };

    const client_cid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    const initial_dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
    var client = try quic_conn.Conn.initClient(testing.allocator, .{
        .alpn_protocols = &.{"h3"},
        .transport_params = .{
            .initial_source_connection_id = &client_cid,
            .initial_max_data = 1 << 20,
            .initial_max_stream_data_bidi_local = 256 * 1024,
            .initial_max_stream_data_bidi_remote = 256 * 1024,
            .initial_max_streams_bidi = 100,
        },
        .local_cid = &client_cid,
        .initial_dcid = &initial_dcid,
        .x25519_seed = @splat(0x42),
        .offer_hybrid = true,
        .hybrid_seed = @splat(0x43),
        .client_random = @splat(0x11),
    });
    defer client.deinit();

    var groups_before: [QuicStats.group_count]u64 = undefined;
    var resumed_groups_before: [QuicStats.group_count]u64 = undefined;
    for (0..QuicStats.group_count) |i| {
        groups_before[i] = quic_stats.groups[i].load(.acquire);
        resumed_groups_before[i] = quic_stats.resumed_groups[i].load(.acquire);
    }
    const stats_before = .{
        .groups = groups_before,
        .resumed_groups = resumed_groups_before,
        .resumptions = quic_stats.resumptions.load(.acquire),
        .early_data_accepted = quic_stats.early_data_accepted.load(.acquire),
        .early_data_rejected = quic_stats.early_data_rejected.load(.acquire),
    };

    // Drive the real UDP flight through the unstarted fixture. The hybrid share
    // can split the ClientHello across Initial packets, so feed ACKs back to the
    // client and continue until the server rejects the proof.
    var inbound_buf: [recv_buf_len]u8 = undefined;
    var inbound_count: usize = 0;
    var reply_buf: [recv_buf_len]u8 = undefined;
    var reply_count: usize = 0;
    var close_count: usize = 0;
    var round: usize = 0;
    while (round < 12 and !client.isClosing()) : (round += 1) {
        try sendQuic(testing.allocator, &client, &fx.peer, fx.server_addr);
        while (fx.lst.socket.?.recvFrom(&inbound_buf)) |inbound| {
            inbound_count += 1;
            fx.lst.handleDatagram(inbound.data, inbound.from);
        }
        while (fx.peer.recvFrom(&reply_buf)) |reply| {
            reply_count += 1;
            const long_header = try quic_packet.decodeLongHeader(reply.data);
            try testing.expectEqual(quic_packet.LongPacketType.initial, long_header.header.packet_type);
            try testing.expectEqual(quic_retry.quic_version_1, long_header.header.version);

            const closing_before = client.isClosing();
            try client.recvDatagram(reply.data);
            if (!closing_before and client.isClosing()) close_count += 1;
        }
        if (!client.isClosing()) sleepMs(2);
    }
    try testing.expect(inbound_count > 0);
    try testing.expect(reply_count > 0);
    try testing.expectEqual(@as(usize, 1), close_count);
    try testing.expect(client.isClosing());
    try testing.expect(!client.isEstablished());
    try testing.expectEqual(@as(?u64, 0x128), client.close_error);
    try testing.expect(client.handshake_keys == null);
    try testing.expect(client.app_keys == null);
    try testing.expectEqual(@as(usize, 0), client.recv_datagrams.items.len);
    var app_buf: [1]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), client.readStream(0, &app_buf));

    try testing.expectEqual(@as(usize, 0), fx.lst.liveCount());
    try testing.expectEqual(@as(usize, 0), fx.lst.by_cid.count());
    for (0..QuicStats.group_count) |i| {
        try testing.expectEqual(stats_before.groups[i], quic_stats.groups[i].load(.acquire));
        try testing.expectEqual(stats_before.resumed_groups[i], quic_stats.resumed_groups[i].load(.acquire));
    }
    try testing.expectEqual(stats_before.resumptions, quic_stats.resumptions.load(.acquire));
    try testing.expectEqual(stats_before.early_data_accepted, quic_stats.early_data_accepted.load(.acquire));
    try testing.expectEqual(stats_before.early_data_rejected, quic_stats.early_data_rejected.load(.acquire));
}

test "version negotiation — an Initial with version 0xff000099 yields a VN listing v1 and no connection" {
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();

    // A real client Initial is padded to ≥1200 bytes (RFC 9000 §14.1), so the VN
    // reply (a few dozen bytes) never amplifies. We mimic that here: the parsed
    // header is the same, but the on-wire datagram is padded so the VN passes the
    // never-amplify guard.
    var buf: [1300]u8 = @splat(0);
    const dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
    const scid = [_]u8{ 0xb1, 0xb2, 0xb3, 0xb4 };
    const hdr = buildInitialHeader(&buf, 0xff00_0099, &dcid, &scid, &.{});
    const pkt = buf[0..1200]; // header + trailing zero PADDING to 1200 bytes
    _ = hdr;

    var reply: [256]u8 = undefined;
    const n = fx.exchange(pkt, &reply) orelse return error.TestUnexpectedResult;

    // A VN packet: high bit set, version field == 0, lists v1 in the trailer.
    try testing.expect((reply[0] & 0x80) != 0);
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, reply[1..5], .big));
    try testing.expectEqual(quic_retry.quic_version_1, std.mem.readInt(u32, reply[n - 4 ..][0..4], .big));
    // No connection was created for an unsupported version.
    try testing.expectEqual(@as(usize, 0), fx.lst.liveCount());
    // VN never amplifies relative to the trigger.
    try testing.expect(n <= pkt.len);
}

test "retry — a tokenless Initial under .always policy is answered with a Retry and no connection" {
    var fx: PolicyFixture = undefined;
    try fx.init(.always);
    defer fx.deinit();

    var buf: [64]u8 = undefined;
    const dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
    const scid = [_]u8{ 0xb1, 0xb2, 0xb3, 0xb4 };
    const pkt = buildInitialHeader(&buf, quic_retry.quic_version_1, &dcid, &scid, &.{});

    var reply: [256]u8 = undefined;
    const n = fx.exchange(pkt, &reply) orelse return error.TestUnexpectedResult;

    // The reply is a Retry packet: long header, Retry type bits 0b11.
    try testing.expect((reply[0] & 0x80) != 0);
    try testing.expectEqual(@as(u8, @backingInt(quic_packet.LongPacketType.retry)), (reply[0] >> 4) & 0x03);
    // Retry's DCID = the client's SCID (so the client recognises the reply).
    try testing.expectEqual(@as(u8, scid.len), reply[5]);
    try testing.expectEqualSlices(u8, &scid, reply[6 .. 6 + scid.len]);
    // No connection state was allocated.
    try testing.expectEqual(@as(usize, 0), fx.lst.liveCount());
    // The Retry's integrity tag (last 16 bytes) verifies against the §5.8
    // construction over the pseudo-packet (binding the client's original DCID).
    const expected_tag = try quic_retry.retryIntegrityTag(&dcid, reply[0 .. n - quic_retry.tag_len]);
    try testing.expectEqualSlices(u8, &expected_tag, reply[n - quic_retry.tag_len .. n]);
}

test "retry — a client returning a valid token is address-validated immediately (no 3x cap)" {
    var fx: PolicyFixture = undefined;
    try fx.init(.always);
    defer fx.deinit();

    const dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
    const scid = [_]u8{ 0xb1, 0xb2, 0xb3, 0xb4 };

    // Step 1: tokenless Initial → the listener issues a Retry carrying a token.
    var buf: [128]u8 = undefined;
    const pkt = buildInitialHeader(&buf, quic_retry.quic_version_1, &dcid, &scid, &.{});
    var reply: [256]u8 = undefined;
    const rn = fx.exchange(pkt, &reply) orelse return error.TestUnexpectedResult;

    // Extract the token from the Retry: after first(1)+ver(4)+DCIDL(1)+DCID+
    // SCIDL(1)+SCID, the token runs to the 16-byte integrity tag.
    var pos: usize = 5;
    const r_dcidl = reply[pos];
    pos += 1 + r_dcidl;
    const r_scidl = reply[pos];
    pos += 1 + r_scidl;
    const token = reply[pos .. rn - quic_retry.tag_len];
    try testing.expect(token.len > 0);

    // Step 2: the client re-sends its Initial WITH the token. It must now be
    // accepted, the connection created, and the address validated (no 3× cap).
    // We call `admitNewInitial` directly (the admission decision under test);
    // feeding the synthetic header through the full recv path would tear the
    // connection down on the (intentionally undecryptable) body.
    var buf2: [256]u8 = undefined;
    const pkt2 = buildInitialHeader(&buf2, quic_retry.quic_version_1, &dcid, &scid, token);
    const conn = fx.lst.admitNewInitial(pkt2, fx.peer_addr) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 1), fx.lst.liveCount());
    try testing.expect(conn.conn.isAddressValidated());

    // Step 3: a REPLAY of the same token (new DCID, same IP) is rejected — the
    // listener issues a fresh Retry instead of a second validated connection.
    const dcid2 = [_]u8{ 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8 };
    var buf3: [256]u8 = undefined;
    const pkt3 = buildInitialHeader(&buf3, quic_retry.quic_version_1, &dcid2, &scid, token);
    try testing.expect(fx.lst.admitNewInitial(pkt3, fx.peer_addr) == null);
    // No new validated connection for the replayed token.
    try testing.expect(fx.lst.lookup(&dcid2) == null);
}

test "retry — a token from a different client IP is rejected" {
    var fx: PolicyFixture = undefined;
    try fx.init(.always);
    defer fx.deinit();

    const dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };

    // Seal a token bound to a DIFFERENT IP than the peer's loopback address.
    const sec = fx.lst.secret();
    var token_buf: [quic_retry.max_token_len]u8 = undefined;
    const tn = try quic_retry.Token.seal(&token_buf, sec, &[_]u8{ 203, 0, 113, 5 }, &dcid, nowNs());

    var buf: [256]u8 = undefined;
    const scid = [_]u8{ 0xb1, 0xb2 };
    const pkt = buildInitialHeader(&buf, quic_retry.quic_version_1, &dcid, &scid, token_buf[0..tn]);
    // The Initial arrives from the peer's loopback IP, which the token does NOT
    // match → rejected → a fresh Retry, no connection.
    var reply: [256]u8 = undefined;
    _ = fx.exchange(pkt, &reply) orelse return error.TestUnexpectedResult;
    try testing.expect(fx.lst.lookup(&dcid) == null);
    try testing.expectEqual(@as(u8, @backingInt(quic_packet.LongPacketType.retry)), (reply[0] >> 4) & 0x03);
}

test "retry policy .never mints a connection directly (default fast path unaffected)" {
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();

    var buf: [64]u8 = undefined;
    const dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
    const scid = [_]u8{ 0xb1, 0xb2, 0xb3, 0xb4 };
    const pkt = buildInitialHeader(&buf, quic_retry.quic_version_1, &dcid, &scid, &.{});

    // No Retry/VN under .never: the connection is created directly (still
    // anti-amplification-limited until a Handshake validates the address). We
    // exercise the admission decision in isolation (admitNewInitial) since the
    // synthetic header has no valid encrypted body to feed through recv.
    const conn = fx.lst.admitNewInitial(pkt, fx.peer_addr) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 1), fx.lst.liveCount());
    try testing.expect(!conn.conn.isAddressValidated());
}

// ===========================================================================
// Stateless-reset emit (RFC 9000 §10.3) tests
// ===========================================================================

/// Build a synthetic short-header (1-RTT) datagram with an 8-byte DCID followed
/// by `body_len` padding bytes (so the whole datagram is `1 + 8 + body_len`).
/// The first byte has the high bit CLEAR (short header) and the fixed bit set.
fn buildShortHeaderDatagram(out: []u8, dcid: [8]u8, body_len: usize) []const u8 {
    out[0] = 0x40; // short header form (high bit 0), fixed bit 1
    @memcpy(out[1..9], &dcid);
    var i: usize = 0;
    while (i < body_len) : (i += 1) out[9 + i] = @intCast(i & 0xff);
    return out[0 .. 9 + body_len];
}

test "stateless reset — an unknown short-header DCID yields a reset carrying the HMAC-derived token" {
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();

    // A 1-RTT packet for a DCID no live connection owns, large enough to carry a
    // reset (≥ min_stateless_reset_len). No connection exists, so the listener
    // must answer with a Stateless Reset.
    const dcid = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };
    var buf: [128]u8 = undefined;
    const pkt = buildShortHeaderDatagram(&buf, dcid, 40); // 49-byte datagram

    var reply: [256]u8 = undefined;
    const n = fx.exchange(pkt, &reply) orelse return error.TestUnexpectedResult;

    // Shaped like a 1-RTT packet: high bit clear, fixed bit set.
    try testing.expectEqual(@as(u8, 0x00), reply[0] & 0x80);
    try testing.expectEqual(@as(u8, 0x40), reply[0] & 0x40);
    // Never amplifies: the reset is strictly smaller than the trigger
    // (RFC 9000 §10.3.3), so two endpoints can never loop at a fixed size.
    try testing.expect(n < pkt.len);
    try testing.expect(n >= quic_retry.min_stateless_reset_len);

    // The trailing 16 bytes are the stateless-reset token = HMAC(static key, DCID).
    const expected = quic_retry.statelessResetTokenWithKey(&fx.lst.staticResetKey(), &dcid);
    try testing.expectEqualSlices(u8, &expected, reply[n - quic_retry.stateless_reset_token_len .. n]);

    // No connection was created for the unknown short-header packet.
    try testing.expectEqual(@as(usize, 0), fx.lst.liveCount());
}

test "stateless reset — a too-small datagram yields nothing (never amplify)" {
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();

    // A short-header packet smaller than min_stateless_reset_len (21 bytes): the
    // listener must NOT reply (no amplification, and a reset that small is
    // invalid anyway). 1 + 8 + 5 = 14 bytes < 21.
    const dcid = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    var buf: [64]u8 = undefined;
    const pkt = buildShortHeaderDatagram(&buf, dcid, 5);
    try testing.expect(pkt.len < quic_retry.min_stateless_reset_len);

    var reply: [256]u8 = undefined;
    // No reply (timeout → null).
    try testing.expect(fx.exchange(pkt, &reply) == null);
}

test "stateless reset — the emit is rate-limited (token bucket)" {
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();

    // Drain the burst to a tiny allowance so the limiter is exercised quickly.
    fx.lst.reset_burst = 3;
    fx.lst.reset_tokens = 3.0;
    fx.lst.reset_rate_per_s = 0.0; // no refill within the test window
    fx.lst.reset_last_refill_ns = nowNs();

    const dcid = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11 };
    var buf: [128]u8 = undefined;
    const pkt = buildShortHeaderDatagram(&buf, dcid, 40);

    // The first 3 unknown short-header packets each get a reset; the bucket then
    // empties and further ones are dropped (no reply).
    var reply: [256]u8 = undefined;
    var got: usize = 0;
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        if (fx.exchange(pkt, &reply) != null) got += 1;
    }
    try testing.expectEqual(@as(usize, 3), got);
}

test "stateless reset — never answers a datagram that could be one of our own resets" {
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();
    const dcid = [_]u8{ 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };
    var buf: [128]u8 = undefined;
    var reply: [256]u8 = undefined;
    // Ends in the token we would emit for this very DCID (a reset bounced
    // between two nodes sharing the static key): no reply.
    var pkt = buildShortHeaderDatagram(&buf, dcid, 40);
    buf[pkt.len - 16 ..][0..16].* = quic_retry.statelessResetTokenWithKey(&fx.lst.staticResetKey(), &dcid);
    try testing.expect(fx.exchange(pkt, &reply) == null);

    // Our own emitted reset, reflected back at us from the same source: its
    // DCID bytes are random, but its tail is a token we just sent: no reply.
    pkt = buildShortHeaderDatagram(&buf, dcid, 50);
    const n = fx.exchange(pkt, &reply) orelse return error.TestUnexpectedResult;
    var echo: [256]u8 = undefined;
    @memcpy(echo[0..n], reply[0..n]);
    try testing.expect(fx.exchange(echo[0..n], &reply) == null);
}

test "QUIC policy — [tls] groups map to the QUIC subset in operator order" {
    const o1 = quicGroupOrderFor(&.{ .x25519mlkem768, .x25519, .secp256r1 }).?;
    try testing.expectEqualSlices(quic_handshake.KeyExchangeGroup, &.{ .x25519mlkem768, .x25519, .secp256r1 }, o1.slice());
    const o2 = quicGroupOrderFor(&.{ .secp256r1, .x25519, .x25519mlkem768 }).?;
    try testing.expectEqualSlices(quic_handshake.KeyExchangeGroup, &.{ .secp256r1, .x25519, .x25519mlkem768 }, o2.slice());
    const o3 = quicGroupOrderFor(&.{ .x25519, .secp256r1 }).?;
    try testing.expectEqualSlices(quic_handshake.KeyExchangeGroup, &.{ .x25519, .secp256r1 }, o3.slice());
    const o4 = quicGroupOrderFor(&.{.x25519mlkem768}).?;
    try testing.expectEqualSlices(quic_handshake.KeyExchangeGroup, &.{.x25519mlkem768}, o4.slice());
    const o5 = quicGroupOrderFor(&.{ .secp384r1mlkem1024, .secp256r1mlkem768, .mlkem768 }).?;
    try testing.expectEqualSlices(quic_handshake.KeyExchangeGroup, &.{ .secp384r1mlkem1024, .secp256r1mlkem768, .mlkem768 }, o5.slice());
    const o6 = quicGroupOrderFor(&.{.secp256r1}).?;
    try testing.expectEqualSlices(quic_handshake.KeyExchangeGroup, &.{.secp256r1}, o6.slice());
}

test "QUIC policy — applyQuicPolicy wires resumption, 0-RTT, lifetime, reset key and groups into new connections" {
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();
    try testing.expectError(error.InvalidQuicPolicy, fx.lst.applyQuicPolicy(.{ .early_data = true }));
    const operator_key: [32]u8 = @splat(0x5c);
    const mapped = quicGroupOrderFor(&.{ .x25519, .x25519mlkem768 }).?;
    try fx.lst.applyQuicPolicy(.{
        .resumption = true,
        .early_data = true,
        .ticket_lifetime_seconds = 3600,
        .stateless_reset_key = operator_key,
        .group_order = mapped.slice(),
    });
    const first_ticket_key = fx.lst.quic_ticket_key.?;
    try testing.expect(!std.mem.allEqual(u8, &first_ticket_key, 0));
    try testing.expectEqualSlices(u8, &operator_key, &fx.lst.staticResetKey());
    const dcid = [_]u8{ 9, 8, 7, 6, 5, 4, 3, 2 };
    const conn = fx.lst.createConnection(&dcid, fx.peer_addr, .{ .original_dcid = &dcid }) orelse return error.TestUnexpectedResult;
    const cfg = conn.conn.handshake.server.config;
    try testing.expectEqualSlices(u8, &first_ticket_key, &cfg.ticket_key.?);
    try testing.expect(cfg.enable_early_data);
    try testing.expect(cfg.replay_guard != null);
    try testing.expectEqual(@as(u32, 3600), cfg.ticket_lifetime_seconds);
    try testing.expectEqualSlices(quic_handshake.KeyExchangeGroup, &.{ .x25519, .x25519mlkem768 }, cfg.group_order);
    try testing.expectEqualSlices(u8, &quic_retry.statelessResetTokenWithKey(&operator_key, conn.scidSlice()), &cfg.stateless_reset_token.?);
    // Re-applying (a Helix candidate) keeps this process's ticket key.
    try fx.lst.applyQuicPolicy(.{ .resumption = true });
    try testing.expectEqualSlices(u8, &first_ticket_key, &fx.lst.quic_ticket_key.?);
    try testing.expect(!fx.lst.quic_enable_early_data);
    // Turning resumption off removes the keys and with them 0-RTT.
    try fx.lst.applyQuicPolicy(.{});
    try testing.expect(fx.lst.quic_ticket_key == null);
    try testing.expect(!fx.lst.quic_enable_early_data);
}

test "QUIC policy — two listeners never share a ticket key (a foreign-node ticket cannot resume)" {
    var a: PolicyFixture = undefined;
    try a.init(.never);
    defer a.deinit();
    var b: PolicyFixture = undefined;
    try b.init(.never);
    defer b.deinit();
    try a.lst.applyQuicPolicy(.{ .resumption = true, .early_data = true });
    try b.lst.applyQuicPolicy(.{ .resumption = true, .early_data = true });
    try testing.expect(!std.mem.eql(u8, &a.lst.quic_ticket_key.?, &b.lst.quic_ticket_key.?));
}

test "WebTransport QUIC stats — handshake verdicts and sent stateless resets are counted" {
    const before = quic_stats.resumptions.load(.monotonic);
    const accepted_before = quic_stats.early_data_accepted.load(.monotonic);
    const rejected_before = quic_stats.early_data_rejected.load(.monotonic);
    const hybrid_idx = @backingInt(quic_handshake.KeyExchangeGroup.x25519mlkem768);
    const classic_idx = @backingInt(quic_handshake.KeyExchangeGroup.x25519);
    const full_hybrid_before = quic_stats.groups[hybrid_idx].load(.monotonic);
    const resumed_classic_before = quic_stats.resumed_groups[classic_idx].load(.monotonic);
    quic_stats.onEstablished(.x25519mlkem768, true, true, true);
    quic_stats.onEstablished(.x25519, true, true, false);
    quic_stats.onEstablished(.x25519mlkem768, false, false, false);
    try testing.expectEqual(before + 2, quic_stats.resumptions.load(.monotonic));
    try testing.expectEqual(accepted_before + 1, quic_stats.early_data_accepted.load(.monotonic));
    try testing.expectEqual(rejected_before + 1, quic_stats.early_data_rejected.load(.monotonic));
    try testing.expectEqual(full_hybrid_before + 1, quic_stats.groups[hybrid_idx].load(.monotonic));
    try testing.expectEqual(resumed_classic_before + 1, quic_stats.resumed_groups[classic_idx].load(.monotonic));

    var rendered: std.ArrayList(u8) = .empty;
    defer rendered.deinit(testing.allocator);
    try quic_stats.writePrometheus(testing.allocator, &rendered);
    try testing.expect(std.mem.indexOf(u8, rendered.items, "onyx_quic_handshake_group_total{group=\"x25519mlkem768\"}") != null);
    try testing.expect(std.mem.indexOf(u8, rendered.items, "onyx_quic_resumed_handshake_group_total{group=\"x25519\"}") != null);
    try testing.expect(std.mem.indexOf(u8, rendered.items, "onyx_quic_early_data_accepted_total ") != null);
    try testing.expect(std.mem.indexOf(u8, rendered.items, "onyx_quic_stateless_resets_sent_total ") != null);

    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();
    const resets_before = quic_stats.stateless_resets_sent.load(.monotonic);
    const dcid = [_]u8{ 0xfe, 0xed, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };
    var buf: [128]u8 = undefined;
    const pkt = buildShortHeaderDatagram(&buf, dcid, 40);
    var reply: [256]u8 = undefined;
    _ = fx.exchange(pkt, &reply) orelse return error.TestUnexpectedResult;
    try testing.expect(quic_stats.stateless_resets_sent.load(.monotonic) > resets_before);
}

test "stateless reset — tokens come from a static key and are advertised in the transport parameters" {
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();
    // Derived from the TLS signing key: a second listener (e.g. after a
    // restart) with the same key derives the same tokens.
    var twin = WebTransportListener.init(testing.allocator, fx.lst.tls, 0);
    defer twin.deinit();
    try testing.expectEqualSlices(u8, &fx.lst.staticResetKey(), &twin.staticResetKey());
    // An operator key overrides the derivation; a forged key does not match.
    twin.stateless_reset_key = quic_retry.deriveStaticResetKey("operator");
    try testing.expect(!std.mem.eql(u8, &fx.lst.staticResetKey(), &twin.staticResetKey()));

    const dcid = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const conn = fx.lst.createConnection(&dcid, fx.peer_addr, .{ .original_dcid = &dcid }) orelse return error.TestUnexpectedResult;
    const advertised = conn.conn.handshake.server.config.stateless_reset_token.?;
    try testing.expectEqualSlices(u8, &quic_retry.statelessResetTokenWithKey(&fx.lst.staticResetKey(), conn.scidSlice()), &advertised);
    // Resumption and 0-RTT are off unless configured.
    try testing.expect(conn.conn.handshake.server.config.ticket_key == null);
    try testing.expect(!conn.conn.handshake.server.config.enable_early_data);
}

test "0-RTT replay guard — every listener construction (cold start or Helix initRestored) arms a quiet window" {
    const now = wallClockSeconds();
    var fx: PolicyFixture = undefined;
    try fx.init(.never);
    defer fx.deinit();
    const retention = quic_handshake.EarlyDataReplayGuard.retentionSeconds(quic_early_data_skew_ms);
    // A binder a predecessor process accepted is unknown to this guard; it is
    // still refused for the whole window in which its replay could pass the
    // ticket-age check.
    var binder: [32]u8 = @splat(0xc3);
    std.mem.writeInt(i64, binder[0..8], now, .little);
    try testing.expect(!quic_replay_guard.checkAndRecord(&binder, now, retention));
    try testing.expect(!quic_replay_guard.checkAndRecord(&binder, now + retention - 1, retention));
    // After the window the guard works normally (single use).
    try testing.expect(quic_replay_guard.checkAndRecord(&binder, now + retention + 1, retention));
    try testing.expect(!quic_replay_guard.checkAndRecord(&binder, now + retention + 1, retention));
}

// ===========================================================================
// Path-address mapping (listener ↔ QUIC core) tests
// ===========================================================================

test "path mapping — TransportAddress round-trips through the QUIC-core PathAddress" {
    const ta = try TransportAddress.fromBytes(&[_]u8{ 198, 51, 100, 7 }, 4433);
    const path = pathFromAddr(ta);
    try testing.expectEqual(@as(u8, 4), path.ip_len);
    try testing.expectEqual(@as(u16, 4433), path.port);
    const back = addrFromPath(path);
    try testing.expect(back.eql(ta));

    // IPv6 (16-byte) addresses map losslessly too.
    const ta6 = try TransportAddress.fromBytes(&[_]u8{ 0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, 5060);
    const back6 = addrFromPath(pathFromAddr(ta6));
    try testing.expect(back6.eql(ta6));
}

// ===========================================================================
// Real third-party interop: curl --http3 → our QUIC/HTTP3 stack
// ===========================================================================

/// Whether the system `curl` supports HTTP/3 (so the interop test is meaningful).
/// Runs `curl --version` and scans for the http3 feature; returns false on any
/// error (curl missing / unspawnable) so the caller skips rather than fails.
fn curlHasHttp3(allocator: std.mem.Allocator) bool {
    const io = std.testing.io;
    const res = std.process.run(allocator, io, .{
        .argv = &.{ "curl", "--version" },
    }) catch return false;
    defer allocator.free(res.stdout);
    defer allocator.free(res.stderr);
    switch (res.term) {
        .exited => |code| if (code != 0) return false,
        else => return false,
    }
    // The Features line lists "HTTP3"; the Protocols/banner also contain
    // "http3"/"HTTP3". A case-insensitive substring scan is robust.
    return asciiContainsIgnoreCase(res.stdout, "http3");
}

fn asciiContainsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or haystack.len < needle.len) return needle.len == 0;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        var match = true;
        for (needle, 0..) |c, j| {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(c)) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

test "interop: curl --http3 GET / gets 200 from the live QUIC/HTTP3 listener" {
    const allocator = testing.allocator;
    const io = std.testing.io;

    // Skip on a box whose curl lacks HTTP/3 (CI without an h3 curl still passes).
    if (!curlHasHttp3(allocator)) return error.SkipZigTest;

    // Stand up the real listener on an ephemeral UDP loopback port with a fresh
    // self-signed cert (the same stack `main.zig` runs). irc_port = 0: a plain
    // GET is answered by the H3 layer and never touches the IRC bridge.
    var keys: TestServerKeys = undefined;
    try keys.init();
    var lst = WebTransportListener.init(allocator, .{
        .cert_chain = &keys.cert_chain,
        .signing_key = .{ .ed25519 = keys.kp },
    }, 0);
    defer lst.deinit();
    lst.start(loopback_be, 0) catch |err| {
        // A sandbox that forbids binding a UDP socket cannot run this test.
        dlog.log("interop: bind failed ({s}); skipping\n", .{@errorName(err)});
        return error.SkipZigTest;
    };
    const port = lst.port;
    try testing.expect(port != 0);

    // Drive curl --http3 against it. Force h3 (no Alt-Svc upgrade dance), accept
    // the self-signed cert (-k), bound the time so a hang fails fast.
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/", .{port});
    // curl's own --max-time 8 bounds the request; no separate spawn timeout.
    const res = std.process.run(allocator, io, .{
        .argv = &.{ "curl", "--http3-only", "-k", "-sS", "--max-time", "8", url },
    }) catch |err| {
        dlog.log("interop: failed to spawn curl ({s})\n", .{@errorName(err)});
        return error.SkipZigTest;
    };
    defer allocator.free(res.stdout);
    defer allocator.free(res.stderr);

    // curl must exit 0 and the body must be the GET / response.
    switch (res.term) {
        .exited => |code| {
            if (code != 0) {
                dlog.log("interop: curl exited {d}; stderr: {s}\n", .{ code, res.stderr });
                return error.CurlFailed;
            }
        },
        else => {
            dlog.log("interop: curl terminated abnormally; stderr: {s}\n", .{res.stderr});
            return error.CurlFailed;
        },
    }
    try testing.expect(asciiContainsIgnoreCase(res.stdout, "onyx quic ok"));
}

/// The deterministic `/big` body byte at absolute offset `i` — mirrors
/// `http3_conn.bigBodyByteAt` so the test can recompute the expected body and
/// assert the curl download is byte-exact. Kept in lockstep with that function.
fn expectedBigByte(i: usize) u8 {
    const col: u8 = @intCast(i % 64);
    const row: u8 = @intCast((i / 64) % 26);
    if (col == 63) return '\n';
    return 0x21 + ((col + row) % 0x5e);
}

test "interop: curl --http3 large transfer + multi-request + Retry round-trip (deep)" {
    const allocator = testing.allocator;
    const io = std.testing.io;

    // Skip on a box whose curl lacks HTTP/3 (mirrors tools/quic_interop_deep.sh).
    if (!curlHasHttp3(allocator)) return error.SkipZigTest;

    var keys: TestServerKeys = undefined;
    try keys.init();

    // ---- variant A: large transfer + multi-request (retry off) -------------
    {
        var lst = WebTransportListener.init(allocator, .{
            .cert_chain = &keys.cert_chain,
            .signing_key = .{ .ed25519 = keys.kp },
        }, 0);
        defer lst.deinit();
        lst.allow_test_big_route = true;
        lst.start(loopback_be, 0) catch |err| {
            dlog.log("interop-deep: bind failed ({s}); skipping\n", .{@errorName(err)});
            return error.SkipZigTest;
        };
        const port = lst.port;
        try testing.expect(port != 0);

        // Large transfer: download a 256 KiB /big body to a temp file and verify
        // its exact length and byte-exact content (the deterministic pattern that
        // flows through the real flow-control + congestion + ACK paths).
        const big_n: usize = 256 * 1024;
        var url_buf: [96]u8 = undefined;
        const big_url = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/big?n={d}", .{ port, big_n });
        const big = std.process.run(allocator, io, .{
            .argv = &.{ "curl", "--http3-only", "-k", "-sS", "--max-time", "30", big_url },
        }) catch |err| {
            dlog.log("interop-deep: curl spawn failed ({s})\n", .{@errorName(err)});
            return error.SkipZigTest;
        };
        defer allocator.free(big.stdout);
        defer allocator.free(big.stderr);
        switch (big.term) {
            .exited => |c| if (c != 0) {
                dlog.log("interop-deep: curl /big exited {d}; stderr: {s}\n", .{ c, big.stderr });
                return error.CurlFailed;
            },
            else => return error.CurlFailed,
        }
        // Exact length …
        try testing.expectEqual(big_n, big.stdout.len);
        // … and byte-exact content (spot-check a spread of offsets incl. the
        // boundaries — a full compare would also be correct but this is cheap and
        // catches reordering/duplication/truncation just as well).
        const probes = [_]usize{ 0, 1, 63, 64, 1000, 65535, 65536, 131072, big_n - 2, big_n - 1 };
        for (probes) |off| {
            try testing.expectEqual(expectedBigByte(off), big.stdout[off]);
        }

        // Multiple requests on ONE connection: one curl invocation, several URLs.
        // Each `-o`/url pair writes to /dev/null; `-w` prints a per-request line.
        var u_root: [64]u8 = undefined;
        var u_big: [80]u8 = undefined;
        var u_404: [80]u8 = undefined;
        const root_url = try std.fmt.bufPrint(&u_root, "https://127.0.0.1:{d}/", .{port});
        const small_big_url = try std.fmt.bufPrint(&u_big, "https://127.0.0.1:{d}/big?n=65536", .{port});
        const nf_url = try std.fmt.bufPrint(&u_404, "https://127.0.0.1:{d}/nonexistent", .{port});
        const multi = std.process.run(allocator, io, .{
            .argv = &.{
                "curl",      "--http3-only",                    "-k", "-sS",       "--max-time", "30",
                "-w",        "%{http_code} %{size_download}\n", "-o", "/dev/null", root_url,     "-o",
                "/dev/null", small_big_url,                     "-o", "/dev/null", nf_url,
            },
        }) catch return error.SkipZigTest;
        defer allocator.free(multi.stdout);
        defer allocator.free(multi.stderr);
        switch (multi.term) {
            .exited => |c| if (c != 0) {
                dlog.log("interop-deep: curl multi exited {d}; stderr: {s}\n", .{ c, multi.stderr });
                return error.CurlFailed;
            },
            else => return error.CurlFailed,
        }
        // Each request returned its correct status + body size, over one conn.
        try testing.expect(asciiContainsIgnoreCase(multi.stdout, "200 13"));
        try testing.expect(asciiContainsIgnoreCase(multi.stdout, "200 65536"));
        try testing.expect(asciiContainsIgnoreCase(multi.stdout, "404 10"));

        lst.shutdown();
    }

    // ---- variant B: Retry round-trip (address validation on) ---------------
    {
        var lst = WebTransportListener.init(allocator, .{
            .cert_chain = &keys.cert_chain,
            .signing_key = .{ .ed25519 = keys.kp },
        }, 0);
        defer lst.deinit();
        lst.start(loopback_be, 0) catch return error.SkipZigTest;
        lst.retry_policy = .always; // force a Retry for every tokenless Initial.
        const port = lst.port;
        try testing.expect(port != 0);

        var url_buf: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/", .{port});
        // curl must transparently handle the Retry packet (re-send its Initial
        // with the token) and still complete the handshake + GET → 200.
        const res = std.process.run(allocator, io, .{
            .argv = &.{ "curl", "--http3-only", "-k", "-sS", "--max-time", "15", url },
        }) catch return error.SkipZigTest;
        defer allocator.free(res.stdout);
        defer allocator.free(res.stderr);
        switch (res.term) {
            .exited => |c| if (c != 0) {
                dlog.log("interop-deep: Retry curl exited {d}; stderr: {s}\n", .{ c, res.stderr });
                return error.CurlFailed;
            },
            else => return error.CurlFailed,
        }
        try testing.expect(asciiContainsIgnoreCase(res.stdout, "onyx quic ok"));

        lst.shutdown();
    }
}

test "WebTransportListener: native bridge write failure retires a broken peer without SIGPIPE" {
    if (comptime builtin.os.tag != .openbsd) return;
    var pair: [2]sys.fd_t = undefined;
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(sys.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0, &pair)));
    defer _ = sys.close(pair[0]);
    _ = sys.close(pair[1]);
    try testing.expect(!writeAllFd(pair[0], "retired-peer"));
    try testing.expect(!setNonBlocking(-1));
    try testing.expect(!writeAllFd(-1, "invalid-peer"));
}

test "WebTransportListener: queued bridge writes resume exact bytes after backpressure" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var pair: [2]sys.fd_t = undefined;
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(sys.socketpair(posix.AF.UNIX, sys.SOCK.STREAM | sys.SOCK.CLOEXEC | sys.SOCK.NONBLOCK, 0, &pair)));
    defer _ = sys.close(pair[0]);
    defer _ = sys.close(pair[1]);

    const payload = try testing.allocator.alloc(u8, 4 * 1024 * 1024);
    defer testing.allocator.free(payload);
    for (payload, 0..) |*byte, i| byte.* = @truncate(i *% 31 + 7);
    const received = try testing.allocator.alloc(u8, payload.len);
    defer testing.allocator.free(received);

    var sent: usize = 0;
    while (sent < payload.len) {
        switch (writeSomeFd(pair[0], payload[sent..])) {
            .written => |n| sent += n,
            .blocked => break,
            .failed => return error.BridgeWriteFailed,
        }
    }
    try testing.expect(sent > 0 and sent < payload.len);

    var pending: std.ArrayList(u8) = .empty;
    defer pending.deinit(testing.allocator);
    try pending.appendSlice(testing.allocator, payload[sent..]);
    var received_len: usize = 0;
    while (pending.items.len > 0) {
        switch (writeSomeFd(pair[0], pending.items)) {
            .written => |n| consumePendingPrefix(&pending, n),
            .blocked => {
                const before = received_len;
                received_len += drainBridgeTestSocket(pair[1], received[received_len..]);
                if (received_len == before) sleepMs(1);
            },
            .failed => return error.BridgeWriteFailed,
        }
    }
    while (received_len < received.len) {
        const n = drainBridgeTestSocket(pair[1], received[received_len..]);
        if (n == 0) break;
        received_len += n;
    }
    try testing.expectEqual(payload.len, received_len);
    try testing.expectEqualSlices(u8, payload, received);
}

fn drainBridgeTestSocket(fd: sys.fd_t, out: []u8) usize {
    var total: usize = 0;
    while (total < out.len) {
        const rc = sys.read(fd, out[total..].ptr, out.len - total);
        switch (posix.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return total;
                total += @intCast(rc);
            },
            .AGAIN, .INTR => return total,
            else => return total,
        }
    }
    return total;
}

const BridgeBackpressureWrite = struct {
    fd: sys.fd_t,
    bytes: []const u8,
    done: std.atomic.Value(bool) = .init(false),
    result: bool = false,

    fn run(self: *BridgeBackpressureWrite) void {
        self.result = writeAllFd(self.fd, self.bytes);
        self.done.store(true, .release);
    }
};

test "WebTransportListener: one-shot bridge writes time out instead of spinning on EAGAIN" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var pair: [2]sys.fd_t = undefined;
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(sys.socketpair(posix.AF.UNIX, sys.SOCK.STREAM | sys.SOCK.CLOEXEC | sys.SOCK.NONBLOCK, 0, &pair)));
    defer _ = sys.close(pair[0]);
    defer _ = sys.close(pair[1]);

    const payload = try testing.allocator.alloc(u8, 4 * 1024 * 1024);
    defer testing.allocator.free(payload);
    @memset(payload, 0x5a);
    var ctx: BridgeBackpressureWrite = .{ .fd = pair[0], .bytes = payload };
    const thread = try std.Thread.spawn(.{}, BridgeBackpressureWrite.run, .{&ctx});
    sleepMs(1200);
    const completed_before_drain = ctx.done.load(.acquire);
    if (!completed_before_drain) {
        var scratch: [8192]u8 = undefined;
        const deadline = nowNs() + 5 * std.time.ns_per_s;
        while (!ctx.done.load(.acquire) and nowNs() < deadline) {
            const rc = sys.read(pair[1], &scratch, scratch.len);
            switch (posix.errno(rc)) {
                .SUCCESS => if (rc == 0) break,
                .AGAIN, .INTR => sleepMs(1),
                else => break,
            }
        }
    }
    thread.join();
    try testing.expect(completed_before_drain);
    try testing.expect(!ctx.result);
}

pub const Execution = enum(u8) { unstarted = 0, paused = 1 };
pub const Snapshot = struct {
    socket: dualstack_udp.Snapshot,
    tls_digest: [32]u8,
    irc_port: u16,
    send_proxy_header: bool,
    echo_wt_datagrams: bool,
    max_connections: usize,
    retry_policy: RetryPolicy,
    retry_load_threshold: usize,
    retry_secret: ?quic_retry.Secret,
    token_replay: quic_retry.ReplayCache,
    scid_counter: u64,
    reset_tokens: f64,
    reset_last_refill_ns: u64,
    reset_rate_per_s: f64,
    reset_burst: u32,
    execution: Execution,
    pub fn deinit(self: *Snapshot) void {
        if (self.retry_secret) |*secret_key| std.crypto.secureZero(u8, std.mem.asBytes(secret_key));
        self.* = undefined;
    }
    pub fn validateConfiguration(self: *const Snapshot, tls: TlsConfig, expected: Policy) !void {
        try self.validate(tls);
        const actual: Policy = .{ .irc_port = self.irc_port, .send_proxy_header = self.send_proxy_header, .echo_wt_datagrams = self.echo_wt_datagrams, .max_connections = self.max_connections, .retry_policy = self.retry_policy, .retry_load_threshold = self.retry_load_threshold, .reset_rate_per_s = self.reset_rate_per_s, .reset_burst = self.reset_burst };
        if (!std.meta.eql(actual, expected)) return error.ConfigMismatch;
    }
    pub fn validate(self: *const Snapshot, tls: TlsConfig) !void {
        try self.socket.validate();
        try validateTls(tls);
        if (!std.mem.eql(u8, &self.tls_digest, &try tlsDigest(tls))) return error.ConfigMismatch;
        if (self.irc_port == 0 or self.max_connections == 0 or self.retry_load_threshold == 0 or self.token_replay.next >= quic_retry.ReplayCache.capacity or !std.math.isFinite(self.reset_rate_per_s) or self.reset_rate_per_s <= 0 or self.reset_burst == 0 or !std.math.isFinite(self.reset_tokens) or self.reset_tokens < 0 or self.reset_tokens > @as(f64, @floatFromInt(self.reset_burst))) return error.InvalidSnapshot;
        for (self.token_replay.entries, self.token_replay.valid, 0..) |entry, valid, i| {
            if (!valid) {
                for (entry) |byte| if (byte != 0) return error.InvalidSnapshot;
            } else {
                if (self.retry_secret == null) return error.InvalidSnapshot;
                for (self.token_replay.entries[0..i], self.token_replay.valid[0..i]) |prior, used| {
                    if (used and std.mem.eql(u8, &entry, &prior)) return error.InvalidSnapshot;
                }
            }
        }
    }
};

/// The table is physically capped even if an operator configures a larger
/// live-connection limit. Every nested QUIC/H3 snapshot has its own byte and
/// row bounds; this caps their aggregate multiplication during Helix staging.
pub const snapshot_max_slots: usize = 256;

fn logActiveSnapshotFailure(comptime stage: []const u8, err: anyerror) void {
    if (comptime builtin.os.tag == .windows) {
        std.debug.print("onyx-server: Windows WebTransport snapshot {s} failed: {s}\n", .{ stage, @errorName(err) });
    }
}

fn invalidActiveSnapshot(comptime stage: []const u8) error{InvalidSnapshot} {
    logActiveSnapshotFailure(stage, error.InvalidSnapshot);
    return error.InvalidSnapshot;
}

fn canonicalCid(cid: []const u8) [quic_packet.max_connection_id_len]u8 {
    var result: [quic_packet.max_connection_id_len]u8 = @splat(0);
    @memcpy(result[0..cid.len], cid);
    return result;
}

fn ircHostDigest(host: []const u8) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("onyx/companion/webtransport/irc-host/1");
    hash.update(host);
    return hash.finalResult();
}

fn validAddress(address: TransportAddress) bool {
    return (address.ip_len == 4 or address.ip_len == 16) and address.port != 0 and
        std.mem.allEqual(u8, address.ip[address.ip_len..], 0);
}

/// Source-side physical identity for an IRC bridge. An authenticated external
/// Helix transfer row must name this exact source SOCKET; the candidate then
/// verifies both endpoints on the imported connected TCP socket before use.
pub const BridgeIdentity = struct {
    source_socket: usize,
    local: TransportAddress,
    peer: TransportAddress,

    fn validate(self: BridgeIdentity, irc_port: u16) !void {
        if (self.source_socket == win.invalid_socket or !validAddress(self.local) or
            !validAddress(self.peer) or self.local.ip_len != self.peer.ip_len or
            self.peer.port != irc_port) return error.InvalidSnapshot;
    }
};

fn windowsBridgeAddress(address: win.SockAddr6, len: i32) !TransportAddress {
    switch (address.family) {
        win.af_inet => {
            if (len != @sizeOf(win.SockAddr4)) return error.InvalidBridgeSocket;
            const v4: *const win.SockAddr4 = @ptrCast(&address);
            return TransportAddress.fromBytes(&v4.addr, std.mem.bigToNative(u16, v4.port));
        },
        win.af_inet6 => {
            if (len != @sizeOf(win.SockAddr6)) return error.InvalidBridgeSocket;
            const mapped = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
            if (std.mem.eql(u8, address.addr[0..12], &mapped))
                return TransportAddress.fromBytes(address.addr[12..16], std.mem.bigToNative(u16, address.port));
            return TransportAddress.fromBytes(&address.addr, std.mem.bigToNative(u16, address.port));
        },
        else => return error.InvalidBridgeSocket,
    }
}

fn nativeBridgeAddress(address: *const posix.sockaddr.storage, len: posix.socklen_t) !TransportAddress {
    if (address.family == posix.AF.INET and len == @sizeOf(posix.sockaddr.in)) {
        const v4: *const posix.sockaddr.in = @ptrCast(@alignCast(address));
        return TransportAddress.fromBytes(&@as([4]u8, @bitCast(v4.addr)), std.mem.bigToNative(u16, v4.port));
    }
    if (address.family == posix.AF.INET6 and len == @sizeOf(posix.sockaddr.in6)) {
        const v6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(address));
        // TransportAddress has no scope. Refuse identities it cannot preserve.
        if (v6.scope_id != 0) return error.InvalidBridgeSocket;
        const mapped = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        return TransportAddress.fromBytes(if (std.mem.eql(u8, v6.addr[0..12], &mapped)) v6.addr[12..16] else &v6.addr, std.mem.bigToNative(u16, v6.port));
    }
    return error.InvalidBridgeSocket;
}

/// Borrowed Linux descriptor manifest. The sealed checkpoint authenticates
/// device/inode identity; active preparation creates its own CLOEXEC duplicate.
pub const BridgeFd = struct { slot: usize, fd: i32, device: u64, inode: u64 };

/// Observe the Linux open-file identity without changing its shared flags.
pub fn observeInheritedBridge(slot: usize, fd: i32) !BridgeFd {
    if (comptime builtin.os.tag != .linux) return error.Unsupported;
    var stat: std.os.linux.Statx = std.mem.zeroes(std.os.linux.Statx);
    if (posix.errno(std.os.linux.statx(fd, "", std.os.linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true }, &stat)) != .SUCCESS or
        !stat.mask.TYPE or !stat.mask.INO or (stat.mode & posix.S.IFMT) != posix.S.IFSOCK or stat.ino == 0) return error.InvalidBridgeSocket;
    _ = try observeBridge(fd);
    return .{ .slot = slot, .fd = fd, .device = (@as(u64, stat.dev_major) << 32) | stat.dev_minor, .inode = stat.ino };
}

pub fn observeBridge(fd: TcpSocket) !BridgeIdentity {
    if (comptime builtin.os.tag != .windows) {
        var kind: c_int = 0;
        var length: posix.socklen_t = @sizeOf(c_int);
        if (posix.errno(sys.getsockopt(fd, posix.SOL.SOCKET, posix.SO.TYPE, std.mem.asBytes(&kind), &length)) != .SUCCESS or
            length != @sizeOf(c_int) or kind != posix.SOCK.STREAM) return error.InvalidBridgeSocket;
        var local: posix.sockaddr.storage = undefined;
        var peer: posix.sockaddr.storage = undefined;
        var local_len: posix.socklen_t = @sizeOf(@TypeOf(local));
        var peer_len: posix.socklen_t = @sizeOf(@TypeOf(peer));
        if (posix.errno(sys.getsockname(fd, @ptrCast(&local), &local_len)) != .SUCCESS or
            posix.errno(sys.getpeername(fd, @ptrCast(&peer), &peer_len)) != .SUCCESS) return error.InvalidBridgeSocket;
        return .{ .source_socket = @intCast(fd), .local = try nativeBridgeAddress(&local, local_len), .peer = try nativeBridgeAddress(&peer, peer_len) };
    }
    var local = std.mem.zeroes(win.SockAddr6);
    var peer = std.mem.zeroes(win.SockAddr6);
    var local_len: i32 = @sizeOf(win.SockAddr6);
    var peer_len: i32 = @sizeOf(win.SockAddr6);
    if (win.getsockname(fd, @ptrCast(&local), &local_len) != 0 or
        win.getpeername(fd, &peer, &peer_len) != 0) return error.InvalidBridgeSocket;
    return .{
        .source_socket = fd,
        .local = try windowsBridgeAddress(local, local_len),
        .peer = try windowsBridgeAddress(peer, peer_len),
    };
}

pub const ActiveConnectionSnapshot = struct {
    slot: usize,
    scid: [quic_packet.max_connection_id_len]u8,
    scid_len: u8,
    init_dcid: [quic_packet.max_connection_id_len]u8,
    init_dcid_len: u8,
    orig_dcid: [quic_packet.max_connection_id_len]u8,
    orig_dcid_len: u8,
    retry_scid: [quic_packet.max_connection_id_len]u8,
    retry_scid_len: u8,
    peer: TransportAddress,
    bridge: ?BridgeIdentity,
    wt_stream_id: ?u64,
    have_wt_stream: bool,
    /// Bytes already consumed from H3 but awaiting a writable IRC bridge.
    pending_irc_write: []u8,
    quic: quic_conn.ConnSnapshot,
    h3: http3_conn.Http3Snapshot,

    fn deinit(self: *ActiveConnectionSnapshot, allocator: std.mem.Allocator) void {
        self.h3.deinit(allocator);
        self.quic.deinit(allocator);
        std.crypto.secureZero(u8, self.pending_irc_write);
        allocator.free(self.pending_irc_write);
        self.* = undefined;
    }

    fn scidSlice(self: *const ActiveConnectionSnapshot) []const u8 {
        return self.scid[0..self.scid_len];
    }
    fn initDcidSlice(self: *const ActiveConnectionSnapshot) []const u8 {
        return self.init_dcid[0..self.init_dcid_len];
    }
    fn origDcidSlice(self: *const ActiveConnectionSnapshot) []const u8 {
        return self.orig_dcid[0..self.orig_dcid_len];
    }
    fn retryScidSlice(self: *const ActiveConnectionSnapshot) ?[]const u8 {
        return if (self.retry_scid_len == 0) null else self.retry_scid[0..self.retry_scid_len];
    }

    fn validate(self: *const ActiveConnectionSnapshot, base: *const Snapshot) !void {
        if (self.slot >= snapshot_max_slots or self.scid_len != 8 or
            self.init_dcid_len == 0 or self.init_dcid_len > quic_packet.max_connection_id_len or
            self.orig_dcid_len == 0 or self.orig_dcid_len > quic_packet.max_connection_id_len or
            (self.retry_scid_len != 0 and self.retry_scid_len != self.init_dcid_len) or
            !std.mem.allEqual(u8, self.scid[self.scid_len..], 0) or
            !std.mem.allEqual(u8, self.init_dcid[self.init_dcid_len..], 0) or
            !std.mem.allEqual(u8, self.orig_dcid[self.orig_dcid_len..], 0) or
            !std.mem.allEqual(u8, self.retry_scid[self.retry_scid_len..], 0) or
            !validAddress(self.peer) or
            (self.have_wt_stream != (self.wt_stream_id != null)) or
            self.pending_irc_write.len > proxy_chunk_len) return invalidActiveSnapshot("row shape");
        if (self.pending_irc_write.len != 0 and self.wt_stream_id == null) return invalidActiveSnapshot("pending bridge without WT stream");
        if (self.retry_scid_len == 0 and !std.mem.eql(u8, self.initDcidSlice(), self.origDcidSlice())) return invalidActiveSnapshot("row original CID relation");
        if (self.retryScidSlice()) |retry| if (!std.mem.eql(u8, retry, self.initDcidSlice())) return invalidActiveSnapshot("row retry CID relation");
        if (std.mem.readInt(u64, self.scid[0..8], .big) >= base.scid_counter) return invalidActiveSnapshot("row SCID counter");
        self.quic.validate() catch |err| {
            logActiveSnapshotFailure("row QUIC validation", err);
            return err;
        };
        self.h3.validate() catch |err| {
            logActiveSnapshotFailure("row H3 validation", err);
            return err;
        };
        if (!std.mem.eql(u8, self.quic.scid.slice(), self.scidSlice()) or
            !quic_conn.PathAddress.eql(self.quic.path, pathFromAddr(self.peer))) return invalidActiveSnapshot("row QUIC identity");
        if (self.bridge) |bridge| {
            bridge.validate(base.irc_port) catch |err| {
                logActiveSnapshotFailure("row bridge validation", err);
                return err;
            };
            if (self.h3.session == null or self.h3.session.?.closed) return invalidActiveSnapshot("row bridge session");
        }
        if (self.wt_stream_id) |sid| {
            const session = self.h3.session orelse return invalidActiveSnapshot("row WT session");
            if (session.closed or self.bridge == null) return invalidActiveSnapshot("row WT bridge");
            var found = false;
            for (session.streams) |stream| {
                if (stream.stream_id == sid and stream.is_bidirectional and sid != session.session_id) found = true;
            }
            if (!found) return invalidActiveSnapshot("row WT stream");
        }
    }
};

/// Owned settled active graph. The source TCP SOCKET numbers are manifests,
/// never portable handles. No candidate may run this graph until all matching
/// bridge duplicates and the daemon's accepted-side clients are prepared.
pub const ActiveSnapshot = struct {
    base: Snapshot,
    irc_host_digest: [32]u8,
    slot_count: usize,
    connections: []ActiveConnectionSnapshot,

    pub fn deinit(self: *ActiveSnapshot, allocator: std.mem.Allocator) void {
        for (self.connections) |*row| row.deinit(allocator);
        allocator.free(self.connections);
        self.base.deinit();
        self.* = undefined;
    }

    fn cidCount(self: *const ActiveSnapshot) usize {
        var total: usize = 0;
        for (self.connections) |*row| total += if (std.mem.eql(u8, row.scidSlice(), row.initDcidSlice())) @as(usize, 1) else 2;
        return total;
    }

    pub fn validate(self: *const ActiveSnapshot, tls: TlsConfig) !void {
        self.base.validate(tls) catch |err| {
            logActiveSnapshotFailure("table base validation", err);
            return err;
        };
        if (self.slot_count > snapshot_max_slots or self.connections.len > self.slot_count or
            self.connections.len > self.base.max_connections) return error.SnapshotTooLarge;
        for (self.connections, 0..) |*row, i| {
            if (row.slot >= self.slot_count or (i > 0 and self.connections[i - 1].slot >= row.slot)) return invalidActiveSnapshot("table row order");
            try row.validate(&self.base);
            for (self.connections[0..i]) |*prior| {
                if (std.mem.eql(u8, prior.scidSlice(), row.scidSlice()) or
                    std.mem.eql(u8, prior.scidSlice(), row.initDcidSlice()) or
                    std.mem.eql(u8, prior.initDcidSlice(), row.scidSlice()) or
                    std.mem.eql(u8, prior.initDcidSlice(), row.initDcidSlice())) return invalidActiveSnapshot("table CID uniqueness");
                if (row.bridge) |bridge| if (prior.bridge) |other| {
                    if (bridge.source_socket == other.source_socket or
                        (TransportAddress.eql(bridge.local, other.local) and
                            TransportAddress.eql(bridge.peer, other.peer))) return invalidActiveSnapshot("table bridge uniqueness");
                };
            }
        }
    }
};

/// The Helix control layer authenticates these rows alongside ActiveSnapshot.
/// Each record is one-use and must come from WSADuplicateSocketW for the exact
/// source SOCKET and target PID stated here. Candidate preparation consumes it.
pub const BridgeTransfer = struct {
    slot: usize,
    source_socket: usize,
    target_pid: u32,
    transfer: windows_tcp.Transfer,
};
fn tlsDigest(tls: TlsConfig) ![32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("onyx/companion/webtransport/tls-config/1");
    try hashTlsValue(&hash, tls);
    return hash.finalResult();
}
/// Validate possession against the actual configured leaf before dormancy.
/// Chain policy/expiry and shared certificate owner remain whole-runtime joins.
fn validateTls(tls: TlsConfig) !void {
    const x509 = @import("../crypto/x509.zig");
    if (tls.cert_chain.len == 0) return error.InvalidConfig;
    for (tls.cert_chain) |der| _ = try x509.parse(der);
    const certificate = try x509.parse(tls.cert_chain[0]);
    const challenge = "onyx/webtransport/configured-key-possession/1";
    if (tls.signing_key == .mldsa) {
        const mldsa_key = tls.signing_key.mldsa;
        if (!mldsa_key.matchesLeafSpki(certificate.spki_der)) return error.ConfigMismatch;
        var sig_buf: [@import("../crypto/tls_mldsa_sign.zig").max_signature_len]u8 = undefined;
        const sig_len = try mldsa_key.signCertificateVerify(challenge, &sig_buf);
        const leaf = try @import("../crypto/tls_mldsa.zig").parseSpki(certificate.spki_der);
        try leaf.verify(mldsa_key.scheme, challenge, sig_buf[0..sig_len]);
        return;
    }
    const public = try x509.extractPublicKey(certificate.spki_der);
    switch (tls.signing_key) {
        .mldsa => unreachable,
        .ed25519 => |key| {
            if (public != .ed25519 or !std.mem.eql(u8, public.ed25519, &key.public_key.bytes)) return error.ConfigMismatch;
            const sig = try key.sign(challenge, null);
            try sig.verify(challenge, key.public_key);
        },
        .ecdsa_p256 => |key| {
            if (public != .ecdsa_p256 or !std.mem.eql(u8, public.ecdsa_p256, &key.public_key.toUncompressedSec1())) return error.ConfigMismatch;
            // Constant-time signer: std's KeyPair.sign leaks the nonce through
            // P256.mul timing (see crypto/p256_ct.zig).
            const sig = try @import("../crypto/ecdsa_p256.zig").sign(challenge, key);
            try sig.verify(challenge, key.public_key);
        },
        .rsa => |key| {
            const rsa_sign = @import("../crypto/rsa_sign.zig");
            const rsa_verify = @import("../crypto/rsa_verify.zig");
            if (public != .rsa or !std.mem.eql(u8, key.n, public.rsa.modulus) or !std.mem.eql(u8, key.e, public.rsa.exponent) or key.n.len > 1024) return error.ConfigMismatch;
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(challenge, &digest, .{});
            var signature: [1024]u8 = undefined;
            defer std.crypto.secureZero(u8, &signature);
            const encoded = try rsa_sign.signPkcs1v15(key, .sha256, &digest, &signature);
            if (!rsa_verify.verifyPkcs1v15(.{ .n = key.n, .e = key.e }, .sha256, &digest, encoded)) return error.ConfigMismatch;
        },
    }
}

fn hashTlsValue(hash: *std.crypto.hash.sha2.Sha256, value: anytype) !void {
    const T = @TypeOf(value);
    switch (@typeInfo(T)) {
        .pointer => |p| {
            if (p.size != .slice) @compileError("TLS pin refuses raw pointers");
            if (p.child == u8) return runtime_pause.hashBytes(hash, value);
            try runtime_pause.hashConfigValue(hash, std.math.cast(u32, value.len) orelse return error.Capacity);
            for (value) |inner| try hashTlsValue(hash, inner);
        },
        .array => for (value) |inner| try hashTlsValue(hash, inner),
        .optional => {
            try runtime_pause.hashConfigValue(hash, value != null);
            if (value) |inner| try hashTlsValue(hash, inner);
        },
        .@"struct" => |info| inline for (info.field_names) |name| try hashTlsValue(hash, @field(value, name)),
        .@"union" => |info| {
            const tag = std.meta.activeTag(value);
            try runtime_pause.hashConfigValue(hash, @backingInt(tag));
            inline for (info.field_names) |name| if (tag == @field(info.tag_type.?, name)) try hashTlsValue(hash, @field(value, name));
        },
        else => try runtime_pause.hashConfigValue(hash, value),
    }
}

test "Windows WebTransport cold legacy worker pauses and captures its bound UDP owner" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    var keys: TestServerKeys = undefined;
    try keys.init();
    const tls: TlsConfig = .{ .cert_chain = &keys.cert_chain, .signing_key = .{ .ed25519 = keys.kp } };
    var owner = WebTransportListener.init(testing.allocator, tls, 6667);
    defer owner.deinit();
    try testing.expectError(error.NotPrepared, owner.startPreparedLegacyWorker());
    try owner.prepareColdResources(testing.io, .any, 0);
    const source_fd = owner.socket.?.fd;
    const source_port = owner.port;
    try owner.startPreparedLegacyWorker();
    try testing.expectError(error.Busy, owner.startPreparedLegacyWorker());
    const token = try owner.requestPause(1);
    try owner.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    var carry = try owner.capturePaused(token);
    defer carry.deinit();
    try testing.expectEqual(Execution.paused, carry.execution);
    try testing.expectEqual(@as(u64, @intCast(source_fd)), carry.socket.primary.device);
    try testing.expectEqual(source_port, carry.socket.primary.port);
    try testing.expect(carry.retry_secret != null);
    try owner.resumePaused(token);
    owner.shutdown();
    try testing.expect(owner.thread == null and owner.worker_id == null and !owner.legacy_joining and owner.socket == null);
}

test "Windows Helix WebTransport imports idle QUIC owner and parks inherited worker" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    var keys: TestServerKeys = undefined;
    try keys.init();
    const tls: TlsConfig = .{ .cert_chain = &keys.cert_chain, .signing_key = .{ .ed25519 = keys.kp } };
    var source = WebTransportListener.init(testing.allocator, tls, 6667);
    defer source.deinit();
    source.retry_policy = .always;
    source.send_proxy_header = true;
    try source.prepareColdResources(testing.io, .loopback_v6, 0);
    source.scid_counter = 18;
    source.reset_tokens = 3.5;
    var carry = try source.captureUnstarted();
    defer carry.deinit();
    const source_fd = source.socket.?.fd;

    var transfer = try windows_udp.duplicateForProcess(source_fd, std.os.windows.GetCurrentProcessId());
    var successor = try WebTransportListener.initTransferred(testing.allocator, tls, &transfer, &carry);
    defer successor.deinit();
    try testing.expect(transfer.consumed);
    try testing.expect(successor.socket.?.fd != source_fd);
    try testing.expectEqual(carry.socket.primary.port, successor.port);
    var restored = try successor.captureUnstarted();
    defer restored.deinit();
    try testing.expectEqualDeep(carry.retry_secret, restored.retry_secret);
    try testing.expectEqualDeep(carry.token_replay, restored.token_replay);
    try testing.expectEqual(carry.scid_counter, restored.scid_counter);
    try testing.expectEqual(carry.reset_tokens, restored.reset_tokens);
    try testing.expectEqualDeep(carry.socket, try source.socket.?.capture());

    try successor.prepareInheritedResources(testing.io);
    const specs = [_]runtime_pause.start_gate.ParticipantSpec{.{ .kind = .webtransport, .instance = 0, .owner_identity = &successor }};
    const gate = try runtime_pause.start_gate.create(testing.allocator, testing.io, &specs);
    defer {
        successor.requestStopAndWake();
        if (gate.view.inspect().phase == .preparing) gate.control.cancelAllAndJoin() else gate.control.joinAll();
        successor.detachAfterJoined() catch unreachable;
        gate.control.destroyJoined();
    }
    try successor.prepareDormantWorker(gate.control, gate.view, try gate.view.slot(.webtransport, 0, &successor));
    try gate.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    const expected: Policy = .{ .irc_port = 6667, .send_proxy_header = true, .echo_wt_datagrams = false, .max_connections = default_max_connections, .retry_policy = .always, .retry_load_threshold = default_retry_load_threshold, .reset_rate_per_s = default_reset_rate_per_s, .reset_burst = default_reset_burst };
    try successor.requirePreparedConfiguration(tls, expected);
    try testing.expect(!successor.runtime.entered.load(.acquire));

    var invalid = carry;
    defer invalid.deinit();
    invalid.tls_digest[0] ^= 1;
    var rejected = try windows_udp.duplicateForProcess(source_fd, std.os.windows.GetCurrentProcessId());
    try testing.expectError(error.ConfigMismatch, WebTransportListener.initTransferred(testing.allocator, tls, &rejected, &invalid));
    try testing.expect(rejected.consumed);
    try testing.expectEqualDeep(carry.socket, try source.socket.?.capture());
}

test "Windows WebTransport active snapshot restores an established QUIC and H3 table without a bridge" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    var keys: TestServerKeys = undefined;
    try keys.init();
    const tls: TlsConfig = .{ .cert_chain = &keys.cert_chain, .signing_key = .{ .ed25519 = keys.kp } };
    var source = WebTransportListener.init(testing.allocator, tls, 6667);
    defer source.deinit();
    try source.prepareColdResources(testing.io, .{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
    try source.startPreparedLegacyWorker();

    var peer_socket = try DualStackUdpSocket.bind(.{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
    defer peer_socket.deinit();
    peer_socket.setRecvTimeoutMs(100);
    const server_address = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, source.port);
    const client_cid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    const initial_dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
    var client = try quic_conn.Conn.initClient(testing.allocator, .{
        .alpn_protocols = &[_][]const u8{"h3"},
        .transport_params = .{
            .initial_source_connection_id = &client_cid,
            .initial_max_data = 1 << 20,
            .initial_max_stream_data_bidi_local = 256 * 1024,
            .initial_max_stream_data_bidi_remote = 256 * 1024,
            .initial_max_streams_bidi = 100,
        },
        .local_cid = &client_cid,
        .initial_dcid = &initial_dcid,
        .x25519_seed = @as([32]u8, @splat(0x42)),
        .client_random = @as([32]u8, @splat(0x11)),
    });
    defer client.deinit();
    var round: usize = 0;
    while (round < 40 and !client.isEstablished()) : (round += 1) {
        try sendQuic(testing.allocator, &client, &peer_socket, server_address);
        try recvQuicAll(&client, &peer_socket);
    }
    try testing.expect(client.isEstablished());
    try sendControlAndConnect(testing.allocator, &client, "irc.example", "/wt");
    const connect_stream = lastOpenedBidi(&client);
    round = 0;
    while (round < 40 and !(connectAnswered200(testing.allocator, &client, connect_stream) catch false)) : (round += 1) {
        try sendQuic(testing.allocator, &client, &peer_socket, server_address);
        try recvQuicAll(&client, &peer_socket);
    }
    try testing.expect(round < 40);

    const pause = try source.requestPause(100);
    try source.awaitPaused(pause, std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    defer source.resumePaused(pause) catch {};
    var active = try source.capturePausedActive(pause, testing.allocator);
    defer active.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), active.connections.len);
    try testing.expect(active.connections[0].bridge == null);
    try testing.expectEqual(@as(usize, 2), active.cidCount());
    const old_slot = active.connections[0].slot;
    active.connections[0].slot = active.slot_count;
    try testing.expectError(error.InvalidSnapshot, active.validate(tls));
    active.connections[0].slot = old_slot;
    var transfer = try windows_udp.duplicateForProcess(source.socket.?.fd, std.os.windows.GetCurrentProcessId());
    var candidate = try WebTransportListener.initTransferred(testing.allocator, tls, &transfer, &active.base);
    defer candidate.deinit();
    active.irc_host_digest[0] ^= 1;
    try testing.expectError(error.ConfigMismatch, candidate.prepareActiveConnectionsWindows(&active, &.{}));
    active.irc_host_digest[0] ^= 1;
    try candidate.prepareActiveConnectionsWindows(&active, &.{});
    var restored = try candidate.captureUnstartedActive(testing.allocator);
    defer restored.deinit(testing.allocator);
    try testing.expectEqualDeep(active.connections[0].scid, restored.connections[0].scid);
    try testing.expectEqualDeep(active.connections[0].h3, restored.connections[0].h3);
    try testing.expectEqualDeep(active.connections[0].quic, restored.connections[0].quic);
}

test "Helix Linux WebTransport active graph preserves physical bridge and traffic across restore" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var keys: TestServerKeys = undefined;
    try keys.init();
    const tls: TlsConfig = .{ .cert_chain = &keys.cert_chain, .signing_key = .{ .ed25519 = keys.kp } };
    const listen_result = sys.socket(posix.AF.INET, sys.SOCK.STREAM | sys.SOCK.CLOEXEC | sys.SOCK.NONBLOCK, sys.IPPROTO.TCP);
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(listen_result));
    const listen_fd: posix.fd_t = @intCast(listen_result);
    defer _ = sys.close(listen_fd);
    var bind_address = sys.sockaddr.in{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f00_0001) };
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(sys.bind(listen_fd, @ptrCast(&bind_address), @sizeOf(@TypeOf(bind_address)))));
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(sys.listen(listen_fd, 4)));
    var address_len: posix.socklen_t = @sizeOf(@TypeOf(bind_address));
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(sys.getsockname(listen_fd, @ptrCast(&bind_address), &address_len)));
    var source = WebTransportListener.init(testing.allocator, tls, std.mem.bigToNative(u16, bind_address.port));
    defer source.deinit();
    try source.prepareColdResources(testing.io, .{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
    try source.startPreparedLegacyWorker();

    var peer_socket = try DualStackUdpSocket.bind(.{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
    defer peer_socket.deinit();
    peer_socket.setRecvTimeoutMs(100);
    const server_address = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, source.port);
    const client_cid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    const initial_dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
    var client = try quic_conn.Conn.initClient(testing.allocator, .{
        .alpn_protocols = &[_][]const u8{"h3"},
        .transport_params = .{
            .initial_source_connection_id = &client_cid,
            .initial_max_data = 1 << 20,
            .initial_max_stream_data_bidi_local = 256 * 1024,
            .initial_max_stream_data_bidi_remote = 256 * 1024,
            .initial_max_streams_bidi = 100,
        },
        .local_cid = &client_cid,
        .initial_dcid = &initial_dcid,
        .x25519_seed = @as([32]u8, @splat(0x42)),
        .client_random = @as([32]u8, @splat(0x11)),
    });
    defer client.deinit();
    var round: usize = 0;
    while (round < 40 and !client.isEstablished()) : (round += 1) {
        try sendQuic(testing.allocator, &client, &peer_socket, server_address);
        try recvQuicAll(&client, &peer_socket);
    }
    try testing.expect(client.isEstablished());
    try sendControlAndConnect(testing.allocator, &client, "irc.example", "/wt");
    const connect_stream = lastOpenedBidi(&client);
    round = 0;
    while (round < 40 and !(connectAnswered200(testing.allocator, &client, connect_stream) catch false)) : (round += 1) {
        try sendQuic(testing.allocator, &client, &peer_socket, server_address);
        try recvQuicAll(&client, &peer_socket);
    }
    try testing.expect(round < 40);

    const accepted_result = sys.accept4(listen_fd, null, null, sys.SOCK.CLOEXEC | sys.SOCK.NONBLOCK);
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(accepted_result));
    const accepted_fd: posix.fd_t = @intCast(accepted_result);
    defer _ = sys.close(accepted_fd);
    const session_id = try webtransport.SessionId.initClientBidirectional(connect_stream);
    const data_stream = try client.openStream();
    const prefix = try webtransport.encodeStreamSignal(testing.allocator, webtransport.StreamType.webtransport_bidirectional, session_id);
    defer testing.allocator.free(prefix);
    try client.sendStream(data_stream, prefix, false);
    try client.sendStream(data_stream, "before\r\n", false);
    var received: [256]u8 = undefined;
    var received_len: usize = 0;
    round = 0;
    while (round < 40 and received_len < "before\r\n".len) : (round += 1) {
        try sendQuic(testing.allocator, &client, &peer_socket, server_address);
        try recvQuicAll(&client, &peer_socket);
        const result = sys.read(accepted_fd, received[received_len..].ptr, received.len - received_len);
        if (posix.errno(result) == .SUCCESS) received_len += result;
    }
    try testing.expectEqualStrings("before\r\n", received[0..received_len]);
    const pause = try source.requestPause(100);
    try source.awaitPaused(pause, std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    defer source.resumePaused(pause) catch {};
    var active = try source.capturePausedActive(pause, testing.allocator);
    defer active.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), active.connections.len);
    try testing.expect(active.connections[0].bridge != null);
    try testing.expectEqual(@as(usize, 2), active.cidCount());
    const old_slot = active.connections[0].slot;
    active.connections[0].slot = active.slot_count;
    try testing.expectError(error.InvalidSnapshot, active.validate(tls));
    active.connections[0].slot = old_slot;
    const checkpoint = @import("helix/linux_webtransport_checkpoint.zig");
    const bridge_fd = try observeInheritedBridge(active.connections[0].slot, @intCast(active.connections[0].bridge.?.source_socket));
    const accepted_identity = try observeBridge(accepted_fd);
    var bridges = [_]BridgeFd{bridge_fd};
    var accepted = [_]checkpoint.AcceptedIrcSocket{.{ .fd = @intCast(accepted_fd), .local = accepted_identity.local, .peer = accepted_identity.peer }};
    var body: checkpoint.Body = .{ .snapshot = active, .udp_fd = source.socket.?.fd, .bridges = &bridges, .accepted = &accepted };
    const wire = try checkpoint.encode(testing.allocator, &body, tls);
    defer checkpoint.freeEncoded(testing.allocator, wire);
    const view = try checkpoint.validateWire(wire);
    try testing.expectEqual(body.udp_fd, view.udp_fd);
    var bridge_iter = view.bridgeIterator();
    try testing.expectEqualDeep(bridge_fd, bridge_iter.next().?);
    try testing.expect(bridge_iter.next() == null);
    try testing.checkAllAllocationFailures(testing.allocator, testLinuxCheckpointDecode, .{ wire, tls });
    try testing.checkAllAllocationFailures(testing.allocator, testLinuxActiveRestore, .{ &active, tls, body.udp_fd, &bridges });
    // Missing physical counterpart must reject even if the rest of the graph is valid.
    body.accepted = &.{};
    try testing.expectError(error.InvalidSnapshot, checkpoint.encode(testing.allocator, &body, tls));
    body.accepted = &accepted;
    const old_peer = accepted[0].peer;
    accepted[0].peer.port ^= 1;
    try testing.expectError(error.InvalidSnapshot, checkpoint.encode(testing.allocator, &body, tls));
    accepted[0].peer = old_peer;
    const duplicate = sys.fcntl(body.udp_fd, posix.F.DUPFD_CLOEXEC, @as(usize, 0));
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(duplicate));
    var candidate = try WebTransportListener.initInherited(testing.allocator, tls, @intCast(duplicate), null, &active.base);
    defer candidate.deinit();
    bridges[0].inode ^= 1;
    try testing.expectError(error.BridgeIdentityMismatch, candidate.prepareActiveConnectionsInherited(&active, &bridges));
    try testing.expectEqual(@as(usize, 0), candidate.conns.items.len);
    bridges[0].inode ^= 1;
    try candidate.prepareActiveConnectionsInherited(&active, &bridges);
    var restored = try candidate.captureUnstartedActive(testing.allocator);
    defer restored.deinit(testing.allocator);
    try testing.expectEqualDeep(active.connections[0].h3, restored.connections[0].h3);
    try testing.expectEqualDeep(active.connections[0].quic, restored.connections[0].quic);
    try testing.expect(active.connections[0].bridge.?.source_socket != restored.connections[0].bridge.?.source_socket);
    try testing.expectEqualDeep(active.connections[0].bridge.?.local, restored.connections[0].bridge.?.local);
    try testing.expectEqualDeep(active.connections[0].bridge.?.peer, restored.connections[0].bridge.?.peer);
    source.shutdown();
    source.clearPreparedConnections();
    try candidate.prepareInheritedResources(testing.io);
    try candidate.startPreparedLegacyWorker();
    try client.sendStream(data_stream, "after\r\n", false);
    try testing.expect(writeAllFd(accepted_fd, "reply\r\n"));
    received_len = 0;
    var reply: [256]u8 = undefined;
    var reply_len: usize = 0;
    round = 0;
    while (round < 40 and (received_len < "after\r\n".len or reply_len < "reply\r\n".len)) : (round += 1) {
        try sendQuic(testing.allocator, &client, &peer_socket, server_address);
        try recvQuicAll(&client, &peer_socket);
        const result = sys.read(accepted_fd, received[received_len..].ptr, received.len - received_len);
        if (posix.errno(result) == .SUCCESS) received_len += result;
        reply_len += readWtBidi(&client, data_stream, reply[reply_len..], session_id);
    }
    try testing.expectEqualStrings("after\r\n", received[0..received_len]);
    try testing.expectEqualStrings("reply\r\n", reply[0..reply_len]);
}

fn testLinuxCheckpointDecode(allocator: std.mem.Allocator, wire: []const u8, tls: TlsConfig) !void {
    const checkpoint = @import("helix/linux_webtransport_checkpoint.zig");
    var decoded = try checkpoint.decode(allocator, wire, tls);
    defer decoded.deinit(allocator);
    const reencoded = try checkpoint.encode(allocator, &decoded, tls);
    defer checkpoint.freeEncoded(allocator, reencoded);
    try testing.expectEqualSlices(u8, wire, reencoded);
}

fn testLinuxActiveRestore(allocator: std.mem.Allocator, active: *const ActiveSnapshot, tls: TlsConfig, udp_fd: i32, bridges: []const BridgeFd) !void {
    const duplicate = sys.fcntl(udp_fd, posix.F.DUPFD_CLOEXEC, @as(usize, 0));
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(duplicate));
    var candidate = try WebTransportListener.initInherited(allocator, tls, @intCast(duplicate), null, &active.base);
    defer candidate.deinit();
    try candidate.prepareActiveConnectionsInherited(active, bridges);
    try testing.expect(candidate.conns.items[active.connections[0].slot].?.handshake_counted);
    var restored = try candidate.captureUnstartedActive(allocator);
    defer restored.deinit(allocator);
    try testing.expectEqualDeep(active.connections[0].quic, restored.connections[0].quic);
    try testing.expectEqualDeep(active.connections[0].h3, restored.connections[0].h3);
}

test "companion runtime webtransport real pump preserves Retry replay reset state and active guard" {
    // Live UDP sockets; no Windows datagram backend here.
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    var keys: TestServerKeys = undefined;
    try keys.init();
    const tls: TlsConfig = .{ .cert_chain = &keys.cert_chain, .signing_key = .{ .ed25519 = keys.kp } };
    var owner = WebTransportListener.init(testing.allocator, tls, 6667);
    defer owner.deinit();
    owner.retry_policy = .always;
    owner.send_proxy_header = true;
    try owner.prepareColdResources(testing.io, .loopback_v6, 0);
    owner.scid_counter = 18;
    owner.reset_tokens = 3.5;
    owner.reset_last_refill_ns = nowNs();
    const from = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, 9999);
    var token_bytes: [256]u8 = undefined;
    const signed_len = try quic_retry.Token.seal(&token_bytes, &owner.retry_secret.?, from.bytes(), "cid-old", nowNs());
    var cid: [quic_packet.max_connection_id_len]u8 = undefined;
    try testing.expectEqualSlices(u8, "cid-old", owner.acceptToken(token_bytes[0..signed_len], from, &cid).?);
    const specs = [_]runtime_pause.start_gate.ParticipantSpec{.{ .kind = .webtransport, .instance = 0, .owner_identity = &owner }};
    const gate = try runtime_pause.start_gate.create(testing.allocator, testing.io, &specs);
    defer {
        owner.requestStopAndWake();
        if (gate.view.inspect().phase == .preparing) gate.control.cancelAllAndJoin() else gate.control.joinAll();
        owner.detachAfterJoined() catch unreachable;
        gate.control.destroyJoined();
    }
    const pause = try owner.requestPause(1);
    try owner.prepareDormantWorker(gate.control, gate.view, try gate.view.slot(.webtransport, 0, &owner));
    try gate.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    const expected_policy: Policy = .{ .irc_port = 6667, .send_proxy_header = true, .echo_wt_datagrams = false, .max_connections = default_max_connections, .retry_policy = .always, .retry_load_threshold = default_retry_load_threshold, .reset_rate_per_s = default_reset_rate_per_s, .reset_burst = default_reset_burst };
    try owner.requirePreparedConfiguration(tls, expected_policy);
    var wrong_policy = expected_policy;
    wrong_policy.send_proxy_header = false;
    try testing.expectError(error.ConfigMismatch, owner.requirePreparedConfiguration(tls, wrong_policy));
    var other_keys: TestServerKeys = undefined;
    try other_keys.initSeed(0x38);
    const other_tls: TlsConfig = .{ .cert_chain = &other_keys.cert_chain, .signing_key = .{ .ed25519 = other_keys.kp } };
    // Independently valid matching certificate/key, but a foreign owner policy.
    try validateTls(other_tls);
    try testing.expectError(error.ConfigMismatch, owner.requirePreparedConfiguration(other_tls, expected_policy));
    // Configuration checks observe the actual held socket without changing it.
    try testing.expectEqual(false, owner.runtime.entered.load(.acquire));
    try owner.requirePreparedConfiguration(tls, expected_policy);
    gate.control.releaseAll();
    try owner.awaitPaused(pause, std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try owner.requireActivated();
    var carry = try owner.capturePaused(pause);
    defer carry.deinit();
    var configured: Policy = .{ .irc_port = 6667, .send_proxy_header = true, .echo_wt_datagrams = false, .max_connections = default_max_connections, .retry_policy = .always, .retry_load_threshold = default_retry_load_threshold, .reset_rate_per_s = default_reset_rate_per_s, .reset_burst = default_reset_burst };
    try carry.validateConfiguration(tls, configured);
    configured.send_proxy_header = false;
    try testing.expectError(error.ConfigMismatch, carry.validateConfiguration(tls, configured));
    const arg: if (builtin.os.tag == .linux) usize else c_int = 0;
    const duplicate = sys.fcntl(owner.socket.?.fd, (if (@import("builtin").os.tag == .openbsd) @as(c_int, 10) else std.posix.F.DUPFD_CLOEXEC), arg);
    try testing.expect(posix.errno(duplicate) == .SUCCESS);
    var fail = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    if (carry.socket.primary.inode == 0) {
        try testing.expectError(error.UnverifiableSocketIdentity, WebTransportListener.initInherited(fail.allocator(), tls, @intCast(duplicate), null, &carry));
        try testing.expect(posix.errno(sys.fcntl(@intCast(duplicate), posix.F.GETFD, arg)) != .SUCCESS);
        var unchanged = try owner.capturePaused(pause);
        defer unchanged.deinit();
        try testing.expectEqualDeep(carry, unchanged);
        try testing.expectEqual(@as(u64, 18), owner.scid_counter);
        try testing.expectEqual(@as(f64, 3.5), owner.reset_tokens);
        try testing.expect(owner.acceptToken(token_bytes[0..signed_len], from, &cid) == null);
    } else {
        var successor = try WebTransportListener.initInherited(fail.allocator(), tls, @intCast(duplicate), null, &carry);
        defer successor.deinit();
        var same = try successor.captureUnstarted();
        defer same.deinit();
        try testing.expectEqualDeep(carry.token_replay, same.token_replay);
        try testing.expectEqualDeep(carry.retry_secret, same.retry_secret);
        try testing.expectEqual(@as(u64, 18), successor.scid_counter);
        try testing.expectEqual(@as(f64, 3.5), successor.reset_tokens);
        try testing.expect(successor.acceptToken(token_bytes[0..signed_len], from, &cid) == null);
    }
    try testing.expectEqual(@as(usize, 0), fail.alloc_index);
    var tampered = carry;
    defer tampered.deinit();
    tampered.token_replay.next = quic_retry.ReplayCache.capacity;
    try testing.expectError(error.InvalidSnapshot, tampered.validate(tls));
    tampered = carry;
    tampered.tls_digest[0] ^= 1;
    const bad = sys.fcntl(owner.socket.?.fd, (if (@import("builtin").os.tag == .openbsd) @as(c_int, 10) else std.posix.F.DUPFD_CLOEXEC), arg);
    try testing.expect(posix.errno(bad) == .SUCCESS);
    try testing.expectError(error.ConfigMismatch, WebTransportListener.initInherited(testing.allocator, tls, @intCast(bad), null, &tampered));
    try testing.expect(posix.errno(sys.fcntl(@intCast(bad), posix.F.GETFD, arg)) != .SUCCESS);
    // Genuine local connection construction, not a fake non-null pointer.
    _ = owner.createConnection("cid-new", from, .{ .original_dcid = "cid-new" }) orelse return error.TestUnexpectedResult;
    try testing.expectError(error.ActiveQuicContinuityUnsupported, owner.capturePaused(pause));
    try owner.resumePaused(pause);
}

pub const Policy = struct {
    irc_port: u16,
    send_proxy_header: bool,
    echo_wt_datagrams: bool,
    max_connections: usize,
    retry_policy: RetryPolicy,
    retry_load_threshold: usize,
    reset_rate_per_s: f64,
    reset_burst: u32,
};
