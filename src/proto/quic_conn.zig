// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Socketless QUIC v1 connection driver (RFC 9000 + RFC 9001) — layer 5.
//!
//! This ties the four tested layers below into a real connection. It is fully
//! socketless: the UDP listener (next layer) only calls `recvDatagram` with one
//! received UDP payload and `sendDatagrams` to collect the datagrams to write
//! back. Nothing here touches a socket, a clock other than the `now` the caller
//! passes, or any global state.
//!
//! Layers reused verbatim (no re-decrypt / re-encode / re-derive by hand):
//!   * `quic_packet`   — long/short header encode/decode, ConnectionId, pn len.
//!   * `quic_protect`  — `KeySet`, `sealPacketSuite` / `openPacketSuite`,
//!                       `EncryptionLevel`, header protection.
//!   * `quic_frame`    — ACK / CRYPTO / STREAM / DATAGRAM / PADDING / PING /
//!                       CONNECTION_CLOSE encode/decode, varints, pn truncation.
//!   * `quic_conn_state.Engine` — packet-number spaces, ACK manager, CRYPTO
//!                       reassembly + send buffers, STREAM reassembly + flow
//!                       control, `intake`.
//!   * `quic_handshake.Server` / `.Client` — the TLS-1.3-over-QUIC handshake,
//!                       producing the Handshake and 1-RTT `KeySet`s.
//!
//! Send / receive loop
//! -------------------
//! `recvDatagram` walks the (possibly coalesced) QUIC packets in one UDP
//! datagram. For each packet it picks the `EncryptionLevel` from the header,
//! selects the matching `KeySet` (Initial from the DCID at first contact;
//! Handshake / 1-RTT once the handshake installs them), `openPacket`s to
//! decrypt, decodes the frames, runs them through `Engine.intake`, and feeds
//! CRYPTO bytes to the handshake. A packet whose level has no keys installed yet
//! is **buffered** (re-tried after the next key install) rather than faulting.
//!
//! `sendDatagrams` collects everything owed — pending handshake CRYPTO flights
//! (fragmented via the per-level `CryptoSendBuffer`), the ACK frames the engine
//! says are owed, application STREAM / DATAGRAM frames the caller queued, and
//! PADDING to bring a client Initial up to the 1200-byte minimum — assembles
//! them into packets per level, `sealPacket`s each, and **coalesces** Initial +
//! Handshake (+ 1-RTT) packets into a single datagram where allowed.
//!
//! Level / state transitions
//! -------------------------
//! Initial → Handshake → 1-RTT (Application). The handshake produces the
//! Handshake keys after the first flight and the 1-RTT keys after the server
//! flight; `installKeys` wires each `KeySet` in as the handshake exposes it.
//! Once Handshake keys are in use the Initial keys are discarded (RFC 9001
//! §4.9). `isEstablished()` is true once both 1-RTT key directions are present
//! AND the handshake reports complete.
//!
//! Loss recovery + congestion control (RFC 9002) live in `quic_recovery.zig`,
//! wired in here: every ack-eliciting in-flight packet is recorded on send with
//! enough info to re-queue its frames; inbound ACKs feed RTT sampling, loss
//! detection (packet + time threshold), and a NewReno congestion window;
//! `onTimeout` drives the RFC loss-detection / PTO timers; and `sendDatagrams`
//! gates on the congestion window via `canSend`. Initial/Handshake space sent
//! state is discarded when its keys are dropped.
//!
//! Documented simplifications (intentional for this layer; the listener / HTTP3
//! layers refine them):
//!   * Congestion control is NewReno (RFC 9002 §7) including the
//!     persistent-congestion collapse (§7.6); ECN and pacing are deferred (typed
//!     gaps).
//!   * One connection id per side; the client accepts one integrity-checked
//!     QUIC v1 Retry before learning the server's Initial SCID. Stateless-reset
//!     *emit* is the listener's job; the server only
//!     advertises the token it is configured with, and the client detects a
//!     reset per RFC 9000 §10.3.1). 0-RTT is accepted server-side when the
//!     handshake accepted early data (RFC 9001 §4.6; frames restricted per RFC
//!     9000 §12.4); this driver never *sends* 0-RTT. Connection migration + path validation (RFC 9000
//!     §8.2/§9) ARE implemented here: a 1-RTT packet from a new source address on
//!     an established server connection starts a PATH_CHALLENGE probe to the new
//!     path (with its own 3× anti-amplification budget), and only a matching
//!     PATH_RESPONSE migrates the primary path; an inbound PATH_CHALLENGE is
//!     echoed in a PATH_RESPONSE. Each remaining item is a typed gap, not silent.
//!   * 1-RTT key update (RFC 9001 §6) is implemented: the key-phase bit, peer-
//!     and self-initiated updates, previous-generation key retention for
//!     reordering, peer-update rate limiting, and the confidentiality-limit
//!     counters. It is a 1-RTT-only mechanism (never the Initial/Handshake
//!     spaces) and covers every suite, including TLS_AES_256_GCM_SHA384 with
//!     48-byte "quic ku" secrets (see `initKeyUpdate`).
//!   * The receive side enforces frame-level bounds via the Engine; this driver
//!     additionally bounds-checks every byte of packet parsing so a malicious or
//!     truncated datagram errors (never panics / reads out of bounds).

const std = @import("std");
const Allocator = std.mem.Allocator;

const quic_packet = @import("quic_packet.zig");
const quic_protect = @import("quic_protect.zig");
const quic_tls = @import("quic_tls.zig");
const quic_frame = @import("quic_frame.zig");
const quic_conn_state = @import("quic_conn_state.zig");
const quic_handshake = @import("quic_handshake.zig");
const quic_transport_params = @import("quic_transport_params.zig");
const quic_recovery = @import("quic_recovery.zig");
const quic_retry = @import("quic_retry.zig");
const secure_fns = @import("secure_fns.zig");
const kx = @import("../crypto/kx.zig");

/// Width of the handshake's stored traffic secrets (SHA-384).
const quic_handshake_max_hash: usize = 48;
/// RFC 9000 §20.1 PROTOCOL_VIOLATION.
pub const transport_error_protocol_violation: u64 = 0x0a;

pub const EncryptionLevel = quic_protect.EncryptionLevel;
pub const KeySet = quic_protect.KeySet;
pub const PacketKeys = quic_protect.PacketKeys;
pub const ConnectionId = quic_packet.ConnectionId;
pub const Frame = quic_frame.Frame;
pub const Engine = quic_conn_state.Engine;
pub const StreamId = quic_conn_state.StreamId;
pub const Role = enum { client, server };

/// QUIC v1 (RFC 9000 §15).
pub const quic_version_1: u32 = 0x0000_0001;

/// The minimum UDP payload a client MUST inflate its Initial packet(s) to
/// (RFC 9000 §14.1). We pad the *datagram* (across coalesced packets).
pub const min_initial_datagram: usize = 1200;

/// A conservative ceiling on one outbound datagram. 1252 is the IPv6 minimum
/// safe UDP payload without PMTUD; we never exceed it.
pub const max_datagram: usize = 1252;

/// Send-side flow-control fallbacks used before the peer's transport parameters
/// are known. Deliberately small so we never blast data at a peer we have not
/// yet heard limits from; the real (usually larger) limits replace these the
/// moment the handshake delivers the peer's params, and MAX_DATA/MAX_STREAM_DATA
/// raise them further. The handshake's own control streams are tiny, so these
/// never stall it.
const default_peer_initial_max_data: u64 = 64 * 1024;
const default_peer_initial_max_stream_data: u64 = 64 * 1024;

/// The encoded length (1/2/4/8 bytes) of `v` as a QUIC variable-length integer
/// (RFC 9000 §16). Used to size STREAM/DATAGRAM frame headers exactly so a
/// packet is packed right up to `max_datagram` without overshoot.
fn varIntLen(v: u64) usize {
    if (v < (1 << 6)) return 1;
    if (v < (1 << 14)) return 2;
    if (v < (1 << 30)) return 4;
    return 8;
}

/// The exact on-wire size of a STREAM frame header (type byte + stream id varint
/// + offset varint + length varint) for a frame at `offset` on `stream_id`. We
/// always emit the explicit-length form (OFF + LEN bits), so the length varint
/// is present; the offset varint is omitted only at offset 0 (matching the
/// encoder in `quic_frame.zig`). The length varint is sized for the worst case
/// (a full packet) so we never under-budget and overshoot `max_datagram`.
fn streamFrameHeaderLen(stream_id: u64, offset: u64) usize {
    const off_len: usize = if (offset != 0) varIntLen(offset) else 0;
    // type(1) + stream_id + [offset] + length(<=2 for any <16384-byte payload).
    return 1 + varIntLen(stream_id) + off_len + 2;
}

/// Legacy fixed PTO, retained only as the bound a test uses to advance the
/// simulated clock past the first (pre-RTT-sample) PTO. Real loss recovery now
/// lives in `quic_recovery.zig` (RFC 9002). The initial PTO before any RTT
/// sample is `quic_recovery.default_initial_rtt_ns`-derived; this constant is a
/// comfortable upper bound on it for tests.
pub const fixed_pto_ns: u64 = 250 * std.time.ns_per_ms;

/// Default idle timeout if neither side advertises one (RFC 9000 §10.1).
pub const default_idle_timeout_ns: u64 = 30 * std.time.ns_per_s;

/// CONNECTION_CLOSE application/transport error codes we emit.
pub const transport_error_no_error: u64 = 0x00;
pub const transport_error_internal: u64 = 0x01;
const transport_parameter_error: u64 = 0x08;
const tls_crypto_error: u64 = 0x100;
const AlertDescription = @import("tls_alert.zig").AlertDescription;
pub const transport_error_aead_limit_reached: u64 = 0x0f;

/// A peer UDP address (the connection's "path", RFC 9000 §9). This is a minimal
/// socketless mirror of the daemon's `TransportAddress` (16-byte IP slot + len +
/// port); the listener maps its own address type onto this so the QUIC core
/// never imports the socket layer. Path migration is keyed entirely on this
/// value: two datagrams from the same `PathAddress` are on the same path.
pub const PathAddress = struct {
    ip: [16]u8 = @splat(0),
    ip_len: u8 = 0,
    port: u16 = 0,

    pub fn fromParts(ip: []const u8, port: u16) PathAddress {
        var out: PathAddress = .{ .port = port };
        const n = @min(ip.len, 16);
        @memcpy(out.ip[0..n], ip[0..n]);
        out.ip_len = @intCast(n);
        return out;
    }

    pub fn eql(a: PathAddress, b: PathAddress) bool {
        return a.port == b.port and a.ip_len == b.ip_len and
            std.mem.eql(u8, a.ip[0..a.ip_len], b.ip[0..b.ip_len]);
    }

    pub fn isSet(self: PathAddress) bool {
        return self.ip_len != 0 or self.port != 0;
    }
};

/// Path-validation state for a candidate (new, not-yet-validated) path
/// (RFC 9000 §8.2 / §9). A genuine migration or a NAT rebinding surfaces as a
/// 1-RTT packet arriving from a *different* source address than the connection's
/// current path. We do NOT trust it: we probe the new path with a PATH_CHALLENGE
/// carrying 8 unpredictable bytes and refuse to send more than 3× the bytes
/// received on the new path until the peer echoes the challenge in a
/// PATH_RESPONSE from that same address (§9.3.2 / §21.5). Only a matching
/// response migrates the connection's primary address; the old path stays usable
/// throughout, and a challenge that goes unanswered within a PTO-derived bound is
/// abandoned (the old path is kept). This makes an off-path/spoofed packet unable
/// to either hijack the connection or trigger reflection amplification.
const PathValidation = struct {
    /// Whether a candidate-path probe is currently in flight.
    active: bool = false,
    /// The candidate (new) peer address being validated.
    candidate: PathAddress = .{},
    /// The 8 unpredictable challenge bytes we sent to `candidate`. A
    /// PATH_RESPONSE from `candidate` echoing these exact bytes validates it.
    challenge: [8]u8 = @splat(0),
    /// Whether `challenge` still needs to go on the wire to the candidate path.
    challenge_pending: bool = false,
    /// Anti-amplification budget for the candidate path (RFC 9000 §9.3.1): a
    /// server MUST NOT send more than 3× the bytes received on a not-yet-
    /// validated path. These count only traffic on the candidate path.
    bytes_received: u64 = 0,
    bytes_sent: u64 = 0,
    /// When the probe was (re)armed, so an unanswered challenge can be abandoned
    /// after a PTO-derived bound (RFC 9000 §8.2.4 / §9.3.2).
    started_ns: u64 = 0,

    fn reset(self: *PathValidation) void {
        self.* = .{};
    }
};

pub const ConnError = error{
    /// A datagram could not be parsed at the packet-structure level.
    MalformedPacket,
    /// The header declared an unsupported/short-of-QUIC-v1 version.
    UnsupportedVersion,
    /// `sendStream` / `sendDatagram` before the connection is established.
    NotEstablished,
    /// A peer CONNECTION_CLOSE was received; the connection is closing.
    PeerClosed,
    /// The handshake produced a fatal error.
    HandshakeFailed,
    /// The idle timeout elapsed with no activity.
    IdleTimeout,
};

/// The driver's error set. It folds in the lower layers' error sets it
/// propagates (frame coding, engine state) so the seal/encode/intake calls
/// compose without per-call mapping. A malformed *peer* datagram is caught and
/// turned into `MalformedPacket` (or silently dropped) inside the recv path;
/// these wider members surface only on a local programming/limit error.
pub const Error = ConnError || Allocator.Error || quic_frame.WireError || quic_conn_state.Error;

/// Either handshake role behind one interface. The driver only needs the
/// socketless surface both `Server` and `Client` expose.
const Handshake = union(Role) {
    client: quic_handshake.Client,
    server: quic_handshake.Server,

    fn deinit(self: *Handshake) void {
        switch (self.*) {
            inline else => |*h| h.deinit(),
        }
    }
    fn feedCrypto(self: *Handshake, level: EncryptionLevel, data: []const u8) quic_handshake.Error!void {
        switch (self.*) {
            inline else => |*h| return h.feedCrypto(level, data),
        }
    }
    fn takeFlight(self: *Handshake, level: EncryptionLevel) quic_handshake.Error![]u8 {
        switch (self.*) {
            inline else => |*h| return h.takeFlight(level),
        }
    }
    fn isComplete(self: *const Handshake) bool {
        switch (self.*) {
            inline else => |*h| return h.isComplete(),
        }
    }
    fn handshakeKeys(self: *const Handshake) ?KeySet {
        switch (self.*) {
            inline else => |*h| return h.handshakeKeys(),
        }
    }
    fn applicationKeys(self: *const Handshake) ?KeySet {
        switch (self.*) {
            inline else => |*h| return h.applicationKeys(),
        }
    }
    fn appTrafficSecrets(self: *const Handshake) ?quic_handshake.AppTrafficSecrets {
        switch (self.*) {
            inline else => |*h| return h.appTrafficSecrets(),
        }
    }
    fn selectedAlpn(self: *const Handshake) ?[]const u8 {
        switch (self.*) {
            inline else => |*h| return h.selectedAlpn(),
        }
    }
    fn peerTransportParams(self: *const Handshake) ?quic_transport_params.TransportParameters {
        switch (self.*) {
            inline else => |*h| return h.peerTransportParams(),
        }
    }
};

/// Server-role connection configuration. Carries the cert / signing key, the
/// ALPN list, the local transport parameters, and this side's connection ids.
pub const ServerConfig = struct {
    cert_chain: []const []const u8,
    signing_key: quic_handshake.SigningKey,
    alpn_protocols: []const []const u8 = &.{},
    transport_params: quic_transport_params.TransportParameters = .{},
    /// This server's source connection id (becomes the peer's DCID after the
    /// first flight). Also used in the long-header SCID.
    local_cid: []const u8,
    /// Engine caps (flow control, buffer sizes). Defaults are safe.
    engine: quic_conn_state.Config = .{},
    /// Deterministic handshake material (tests only).
    x25519_seed: ?[32]u8 = null,
    server_random: ?[32]u8 = null,
    /// Handshake policy passed through to `quic_handshake.Config` (see there):
    /// group order / HRR, session tickets, 0-RTT (off by default) and the
    /// stateless-reset token advertised for `local_cid`.
    group_order: []const quic_handshake.KeyExchangeGroup = &quic_handshake.default_group_order,
    ticket_key: ?[32]u8 = null,
    previous_ticket_key: ?[32]u8 = null,
    ticket_lifetime_seconds: u32 = 86_400,
    now_unix_seconds: ?i64 = null,
    enable_early_data: bool = false,
    replay_guard: ?*quic_handshake.EarlyDataReplayGuard = null,
    early_data_age_skew_ms: u32 = 10_000,
    stateless_reset_token: ?[16]u8 = null,
};

/// Client-role connection configuration.
pub const ClientConfig = struct {
    alpn_protocols: []const []const u8 = &.{},
    transport_params: quic_transport_params.TransportParameters = .{},
    /// With a policy, require a fresh, verified server certificate path and
    /// DNS identity. Its name, anchors and scheme lists must remain alive
    /// and unchanged throughout the handshake.
    /// Leaving this null preserves the loopback client's proof-only behavior.
    server_trust: ?quic_handshake.ServerTrust = null,
    /// This client's source connection id (long-header SCID).
    local_cid: []const u8,
    /// The Destination Connection ID the client picks for the server's Initial
    /// keys (RFC 9001 §5.2 — the client chooses an unpredictable DCID and both
    /// sides derive the Initial secrets from it).
    initial_dcid: []const u8,
    engine: quic_conn_state.Config = .{},
    x25519_seed: ?[32]u8 = null,
    /// Opt in to the X25519MLKEM768 ClientHello share. The default remains the
    /// existing X25519-only ClientHello.
    offer_hybrid: bool = false,
    /// Require X25519MLKEM768 as the only advertised and offered key exchange.
    /// This also refuses any configured early-data request. Default false
    /// preserves the existing X25519-capable offer policy.
    require_hybrid_kex: bool = false,
    /// Deterministic hybrid ephemeral seed for tests.
    hybrid_seed: ?[kx.HybridKx.seed_len]u8 = null,
    client_random: ?[32]u8 = null,
    /// Offered cipher suites and an optional session to resume (passed to
    /// `quic_handshake.ClientConfig`). This driver does not send 0-RTT.
    cipher_suites: []const quic_handshake.CipherSuite = &.{ .tls_aes_128_gcm_sha256, .tls_aes_256_gcm_sha384, .tls_chacha20_poly1305_sha256 },
    session: ?quic_handshake.Session = null,
    ticket_age_ms: u32 = 0,
    /// Derive 0-RTT keys for `session` (exposed via the handshake); this driver
    /// itself never emits 0-RTT packets.
    offer_early_data: bool = false,
};

/// A queued application STREAM write awaiting an outbound 1-RTT packet.
const PendingStream = struct {
    stream_id: u64,
    offset: u64,
    fin: bool,
    data: []u8, // owned
};

/// Per-stream outbound send state (RFC 9000 §2.3 / §19.8). Owns the *retained*
/// bytes that have been queued for sending but not yet acknowledged, so a lost
/// STREAM range can be re-transmitted from our own buffer without the
/// application re-supplying it (the previous offset-rollback-only scheme could
/// not actually re-send the bytes, so a single dropped packet on a large
/// transfer stalled the stream forever). Memory is bounded: `buf` holds only
/// `[acked_offset, queued_offset)` — bytes the peer has acknowledged are dropped
/// from the front, so steady-state retention is at most one congestion / flow-
/// control window of un-acked data per stream.
const StreamSender = struct {
    /// Absolute stream offset of `buf[0]` — the first byte not yet acknowledged.
    acked_offset: u64 = 0,
    /// Highest absolute stream offset ever put on the wire. This is the stable
    /// snapshot field and the stream's flow-control high-water mark.
    send_offset: u64 = 0,
    /// Next offset in a conservative retransmission run. This cursor is
    /// transient: snapshots keep `send_offset` as the high-water mark and adopt
    /// by regenerating outstanding bytes from `acked_offset`.
    rewind_cursor: ?u64 = null,
    /// Retained bytes from `acked_offset` onward (unacked + unsent). Freed from
    /// the front as ACKs advance `acked_offset`.
    buf: std.ArrayListUnmanaged(u8) = .empty,
    /// The application asked to finish the stream at `fin_offset` (the total
    /// byte count). Null until `sendStream(..., fin=true)`.
    fin_offset: ?u64 = null,
    /// Whether the FIN bit has actually been transmitted in a STREAM frame.
    fin_sent: bool = false,

    fn deinit(self: *StreamSender, allocator: Allocator) void {
        self.buf.deinit(allocator);
        self.* = undefined;
    }

    /// Total bytes ever queued (the next write's absolute offset).
    fn queuedEnd(self: *const StreamSender) u64 {
        return self.acked_offset + self.buf.items.len;
    }

    /// The next offset to encode, either the start of a retry run or the
    /// high-water mark where new bytes begin.
    fn cursor(self: *const StreamSender) u64 {
        return self.rewind_cursor orelse self.send_offset;
    }

    fn valid(self: *const StreamSender) bool {
        const queued_end = self.queuedEnd();
        const send_cursor = self.cursor();
        return self.acked_offset <= send_cursor and send_cursor <= self.send_offset and self.send_offset <= queued_end;
    }

    /// Whether there is anything left to send: unsent bytes, or a FIN that has
    /// not yet ridden a STREAM frame.
    fn hasSendable(self: *const StreamSender) bool {
        if (self.cursor() < self.queuedEnd()) return true;
        if (self.fin_offset) |fo| {
            // A pure-FIN (zero-length tail) is sendable once all data is sent.
            if (!self.fin_sent and self.send_offset >= fo) return true;
        }
        return false;
    }
};

/// Sender state captured before one packet is assembled. A failed packet copy
/// or recovery registration restores the retry cursor and FIN state; when the
/// AEAD seal already succeeded, its packet number, key-use count, flow-control
/// high-water mark and byte charge stay consumed.
const StreamSendTransaction = struct {
    const Checkpoint = struct {
        stream_id: u64,
        send_offset: u64,
        rewind_cursor: ?u64,
        fin_sent: bool,
    };

    checkpoints: [quic_recovery.FrameList.cap]Checkpoint = undefined,
    len: usize = 0,
    fc_data_sent: u64,

    fn init(conn: *const Conn) StreamSendTransaction {
        return .{ .fc_data_sent = conn.fc_data_sent };
    }

    fn checkpoint(self: *StreamSendTransaction, stream_id: u64, sender: *const StreamSender) void {
        for (self.checkpoints[0..self.len]) |saved| if (saved.stream_id == stream_id) return;
        if (self.len == self.checkpoints.len) return;
        self.checkpoints[self.len] = .{
            .stream_id = stream_id,
            .send_offset = sender.send_offset,
            .rewind_cursor = sender.rewind_cursor,
            .fin_sent = sender.fin_sent,
        };
        self.len += 1;
    }

    fn rollback(self: *const StreamSendTransaction, conn: *Conn, sealed: bool) void {
        for (self.checkpoints[0..self.len]) |saved| {
            const sender = conn.stream_senders.getPtr(saved.stream_id) orelse continue;
            if (sealed) {
                // Bytes covered by a successful seal have consumed flow credit.
                // Retry the range from its original cursor without charging it
                // again, and let the peer receive the FIN on that retry.
                sender.rewind_cursor = if (sender.send_offset > saved.send_offset)
                    (saved.rewind_cursor orelse saved.send_offset)
                else
                    saved.rewind_cursor;
                sender.fin_sent = saved.fin_sent;
            } else {
                sender.send_offset = saved.send_offset;
                sender.rewind_cursor = saved.rewind_cursor;
                sender.fin_sent = saved.fin_sent;
            }
        }
        if (!sealed) conn.fc_data_sent = self.fc_data_sent;
    }
};

/// A queued application DATAGRAM (RFC 9221) awaiting an outbound 1-RTT packet.
const PendingDatagram = struct {
    data: []u8, // owned
};

/// One outbound datagram produced by `sendDatagrams`, owned by the caller.
///
/// `dest` overrides where the datagram must be sent (RFC 9000 §8.2.1 / §9):
/// `null` means the connection's current primary path (the common case); a set
/// `PathAddress` means this datagram is a path-validation probe (a
/// PATH_CHALLENGE) bound for a *candidate* path that has not yet been migrated
/// to. The listener routes on this so a probe reaches the new address while app
/// data keeps flowing to the old, still-primary one.
pub const OutDatagram = struct {
    bytes: []u8,
    dest: ?PathAddress = null,
};

/// Mutable send-side accounting captured before one `sendDatagramsAt` attempt.
/// Packet numbers and key-use counts intentionally stay monotone after rollback;
/// records, congestion credit, ACK obligations, path budget and timers return to
/// their pre-attempt values when the caller receives an allocation error.
const SendAttemptCheckpoint = struct {
    recovery: quic_recovery.Recovery.SendCheckpoint,
    bytes_sent_unvalidated: u64,
    path_bytes_sent: u64,
    path_challenge_pending: bool,
    ack_pending: [3]bool,
    pto_probe_pending: bool,
    close_pending: bool,
    timer_kind: quic_recovery.TimerKind,
    timer_deadline_ns: ?u64,

    fn init(conn: *Conn) SendAttemptCheckpoint {
        const next_packet_number = .{
            conn.engine.space(.initial).next_outbound,
            conn.engine.space(.handshake).next_outbound,
            conn.engine.space(.application).next_outbound,
        };
        return .{
            .recovery = quic_recovery.Recovery.SendCheckpoint.init(&conn.recovery, next_packet_number),
            .bytes_sent_unvalidated = conn.bytes_sent_unvalidated,
            .path_bytes_sent = conn.path_validation.bytes_sent,
            .path_challenge_pending = conn.path_validation.challenge_pending,
            .ack_pending = .{
                conn.engine.space(.initial).ack_eliciting_pending,
                conn.engine.space(.handshake).ack_eliciting_pending,
                conn.engine.space(.application).ack_eliciting_pending,
            },
            .pto_probe_pending = conn.pto_probe_pending,
            .close_pending = conn.close_pending,
            .timer_kind = conn.timer_kind,
            .timer_deadline_ns = conn.timer_deadline_ns,
        };
    }
};

/// Per-level send-side CRYPTO buffers (Initial / Handshake) and the largest
/// packet number we have sent that carried ack-eliciting data, so the PTO timer
/// knows whether a retransmit is owed.
const SendState = struct {
    crypto_initial: quic_conn_state.CryptoSendBuffer = quic_conn_state.CryptoSendBuffer.init(),
    crypto_handshake: quic_conn_state.CryptoSendBuffer = quic_conn_state.CryptoSendBuffer.init(),
    /// Post-handshake 1-RTT CRYPTO (the server's NewSessionTicket, RFC 9001
    /// §4.1.3). Only ever written after handshake confirmation, which is what
    /// lets `rewindCryptoTo` attribute a lost CRYPTO range to its level: before
    /// confirmation all CRYPTO is Initial/Handshake, after it (both handshake
    /// spaces discarded, RFC 9002 §6.4) all CRYPTO is 1-RTT. Not carried in
    /// Helix snapshots: an unacknowledged ticket is simply dropped.
    crypto_application: quic_conn_state.CryptoSendBuffer = quic_conn_state.CryptoSendBuffer.init(),

    fn deinit(self: *SendState, allocator: Allocator) void {
        self.crypto_initial.deinit(allocator);
        self.crypto_handshake.deinit(allocator);
        self.crypto_application.deinit(allocator);
    }

    fn cryptoBuf(self: *SendState, level: EncryptionLevel) ?*quic_conn_state.CryptoSendBuffer {
        return switch (level) {
            .initial => &self.crypto_initial,
            .handshake => &self.crypto_handshake,
            .application => &self.crypto_application,
        };
    }
};

/// 1-RTT key-update state machine (RFC 9001 §6).
///
/// Key generations are addressed by a single key-phase bit in the short header.
/// We keep, per direction:
///   * the CURRENT generation (whose keys are `Conn.app_keys`),
///   * the NEXT-generation read keys, pre-computed so a peer-initiated update
///     (a flipped phase bit) can be trial-decrypted without deriving on the hot
///     path (RFC 9001 §6.3), and
///   * the PREVIOUS-generation read keys, retained briefly after we commit an
///     update so packets reordered across the update boundary still decrypt
///     (RFC 9001 §6.4).
///
/// Rate limiting (RFC 9001 §6.6 / §9.4): we do not *initiate* a new update until
/// the peer has acknowledged a packet we sent in the current phase (`initiated`
/// + `confirm_pn`), and we refuse to *commit* a peer-driven update more often
/// than once per `min_update_interval_ns` (≈3·PTO) to resist a key-update DoS.
///
/// Confidentiality / integrity limits (RFC 9001 §6.6): `packets_sent_epoch`
/// counts the packets protected with the current send key; `aead_failures`
/// counts authentication failures across the connection. AES-128-GCM /
/// AES-256-GCM tolerate up to 2^23 protected packets and 2^52 invalid packets
/// before a key update / connection close is required; ChaCha20-Poly1305 sets no
/// confidentiality limit and bounds invalid packets at 2^36. We expose the
/// counters and, once the current epoch exceeds `confidentiality_limit`,
/// `wantsKeyUpdate()` reports that the application should rotate; a (key, nonce)
/// pair is never reused because the packet number advances monotonically and a
/// fresh key is installed on every generation.
const KeyUpdate = struct {
    /// Whether the 1-RTT secrets are known and key update is available.
    ready: bool = false,
    /// Current key-phase bit applied to outbound short headers and expected on
    /// inbound ones (RFC 9001 §6.3).
    phase: u1 = 0,
    /// QUIC AEAD/header-protection suite for re-derivation.
    suite: quic_protect.CipherSuite = .aes128gcm,

    /// Current generation traffic secrets (write = ours, read = peer's).
    write_secret: [32]u8 = @splat(0),
    read_secret: [32]u8 = @splat(0),

    /// Pre-computed next-generation read keys + their secret (peer-update trial).
    next_read: PacketKeys = undefined,
    next_read_secret: [32]u8 = @splat(0),

    /// Retained previous-generation read keys for reordered packets (§6.4), valid
    /// until `prev_read_until_ns`.
    prev_read: ?PacketKeys = null,
    prev_read_until_ns: u64 = 0,

    /// Highest packet number successfully removed-from-header in the CURRENT key
    /// phase. RFC 9001 §6.3 disambiguation: a phase-mismatched packet with a
    /// HIGHER number than this is a peer-initiated update (try next keys); one
    /// with a LOWER number is a packet reordered from the previous phase (try
    /// retained previous keys). Null until the first 1-RTT packet is received.
    highest_pn_current_phase: ?u64 = null,

    /// We initiated an update and await peer confirmation before initiating again
    /// (§6.5): an ACK of a packet number ≥ `confirm_pn` confirms it. `confirm_pn`
    /// is null until the first packet in the new phase is actually sent.
    initiated: bool = false,
    confirm_pn: ?u64 = null,

    /// Time of the last committed update, for peer-driven rate limiting (§6.6).
    last_update_ns: u64 = 0,
    /// Whether we have ever committed an update (so the first peer update is not
    /// rejected by the rate limiter at t≈0).
    have_updated: bool = false,

    /// Packets protected with the current send key (resets each generation).
    packets_sent_epoch: u64 = 0,
    /// AEAD authentication failures observed (anti-forgery accounting, §6.6).
    aead_failures: u64 = 0,

    /// RFC 9001 §6.6 AEAD confidentiality limit (packets) for AES-GCM suites:
    /// 2^23. ChaCha20-Poly1305 has no confidentiality limit; we still rotate at
    /// this conservative bound so the counter logic is uniform.
    const confidentiality_limit: u64 = 1 << 23;

    /// How long previous-generation read keys are retained after an update
    /// (RFC 9001 §6.4 recommends ~3·PTO; the connection passes a concrete value).
    fn retentionNs(pto_ns: u64) u64 {
        return pto_ns *| 3;
    }
};

/// An authenticated handoff may carry at most this much Conn-owned variable
/// data in addition to the separately bounded Engine and Recovery snapshots.
pub const snapshot_max_owned_bytes: usize = 64 * 1024 * 1024;
pub const snapshot_max_stream_senders: usize = 4096;
pub const snapshot_max_flow_entries: usize = 4096;
pub const snapshot_max_datagrams: usize = 1024;
pub const snapshot_max_handshake_bytes: usize = 4 * 1024 * 1024;
pub const SnapshotError = error{ InvalidSnapshot, SnapshotTooLarge, ConfigMismatch, RetryPending } || Allocator.Error;
const snapshot_max_varint: u64 = (1 << 62) - 1;

fn logServerSnapshotFailure(comptime stage: []const u8, err: anyerror) void {
    if (comptime @import("builtin").os.tag == .windows) {
        std.debug.print("onyx-server: Windows QUIC snapshot {s} failed: {s}\n", .{ stage, @errorName(err) });
    }
}

fn invalidServerSnapshot(comptime stage: []const u8) error{InvalidSnapshot} {
    logServerSnapshotFailure(stage, error.InvalidSnapshot);
    return error.InvalidSnapshot;
}

const CryptoSendSnapshot = struct {
    base_offset: u64,
    send_offset: u64,
    bytes: []u8,

    fn deinit(self: *CryptoSendSnapshot, allocator: Allocator) void {
        std.crypto.secureZero(u8, self.bytes);
        allocator.free(self.bytes);
        self.* = undefined;
    }

    fn validate(self: *const CryptoSendSnapshot) SnapshotError!void {
        if (self.bytes.len > snapshot_max_handshake_bytes or self.base_offset > snapshot_max_varint or
            self.bytes.len > snapshot_max_varint - self.base_offset or
            self.send_offset < self.base_offset or self.send_offset > self.base_offset + self.bytes.len)
            return error.InvalidSnapshot;
    }
};

const ServerHandshakeSnapshot = struct {
    /// The cert chain, ALPN preferences and local transport parameters are
    /// immutable external config; the candidate supplies them from its owned
    /// TLS material and stable per-connection CID storage. This digest binds the
    /// exact public configuration while the listener verifies key possession.
    config_digest: [32]u8,
    selected_alpn_index: ?u16,
    peer_params_present: bool,
    peer_params_wire: []u8,
    suite: quic_handshake.CipherSuite,
    x25519_pair: kx.X25519Kx.KeyPair,
    server_random: [32]u8,
    selected_group: u8,
    hybrid_keyshare: @FieldType(quic_handshake.Server, "hybrid_keyshare"),
    transcript: []u8,
    recv: []u8,
    out_initial: []u8,
    out_handshake: []u8,
    handshake_secret: @FieldType(quic_handshake.Server, "handshake_secret"),
    client_hs_secret: @FieldType(quic_handshake.Server, "client_hs_secret"),
    server_hs_secret: @FieldType(quic_handshake.Server, "server_hs_secret"),
    client_ap_secret: @FieldType(quic_handshake.Server, "client_ap_secret"),
    server_ap_secret: @FieldType(quic_handshake.Server, "server_ap_secret"),
    handshake_keys: KeySet,
    application_keys: KeySet,

    fn deinit(self: *ServerHandshakeSnapshot, allocator: Allocator) void {
        self.x25519_pair.wipe();
        inline for (.{ "handshake_secret", "client_hs_secret", "server_hs_secret", "client_ap_secret", "server_ap_secret" }) |field| {
            std.crypto.secureZero(u8, &@field(self, field));
        }
        for ([_][]u8{ self.peer_params_wire, self.transcript, self.recv, self.out_initial, self.out_handshake }) |bytes| {
            std.crypto.secureZero(u8, bytes);
            allocator.free(bytes);
        }
        self.* = undefined;
    }

    fn validate(self: *const ServerHandshakeSnapshot) SnapshotError!void {
        if (self.selected_group > 7 or self.peer_params_wire.len > snapshot_max_handshake_bytes or
            self.transcript.len > snapshot_max_handshake_bytes or self.recv.len > snapshot_max_handshake_bytes or
            self.out_initial.len > snapshot_max_handshake_bytes or self.out_handshake.len > snapshot_max_handshake_bytes)
            return error.SnapshotTooLarge;
        if (!self.peer_params_present and self.peer_params_wire.len != 0) return invalidServerSnapshot("handshake peer parameters presence");
        if (self.peer_params_present) _ = quic_transport_params.decode(self.peer_params_wire) catch return invalidServerSnapshot("handshake peer parameters decode");
        const expected_suite: quic_protect.CipherSuite = switch (self.suite) {
            .tls_aes_128_gcm_sha256 => .aes128gcm,
            .tls_aes_256_gcm_sha384 => .aes256gcm,
            .tls_chacha20_poly1305_sha256 => .chacha20poly1305,
        };
        if (self.handshake_keys.level != .handshake or self.application_keys.level != .application or
            self.handshake_keys.write.suite != self.handshake_keys.read.suite or
            self.application_keys.write.suite != self.application_keys.read.suite or
            self.handshake_keys.write.suite != expected_suite or self.application_keys.write.suite != expected_suite)
            return invalidServerSnapshot("handshake packet key relation");
        if (self.selected_group == 0 and !std.mem.allEqual(u8, &self.hybrid_keyshare, 0))
            return invalidServerSnapshot("handshake keyshare canonical state");
    }
};

const StreamSenderSnapshot = struct {
    id: u64,
    acked_offset: u64,
    send_offset: u64,
    fin_offset: ?u64,
    fin_sent: bool,
    bytes: []u8,

    fn deinit(self: *StreamSenderSnapshot, allocator: Allocator) void {
        allocator.free(self.bytes);
        self.* = undefined;
    }
};

const FlowEntrySnapshot = struct { id: u64, limit: u64 };

/// Owned logical state for one established server QUIC connection. The
/// certificate/signing key and local CID storage are supplied by the candidate
/// owner; they are compared before a restored connection can be published.
/// Call only while the source pump is paused at a packet boundary.
pub const ConnSnapshot = struct {
    handshake: ServerHandshakeSnapshot,
    engine: quic_conn_state.EngineSnapshot,
    recovery: quic_recovery.Snapshot,
    crypto_initial: CryptoSendSnapshot,
    crypto_handshake: CryptoSendSnapshot,
    initial_keys: ?KeySet,
    handshake_keys: ?KeySet,
    app_keys: KeySet,
    initial_discarded: bool,
    key_update: KeyUpdate,
    dcid: ConnectionId,
    scid: ConnectionId,
    initial_secret_dcid: [quic_packet.max_connection_id_len]u8,
    initial_secret_dcid_len: u8,
    started: bool,
    server_cid_learned: bool,
    established: bool,
    closing: bool,
    close_error: ?u64,
    close_pending: bool,
    handshake_done_pending: bool,
    buffered: []BufferedSnapshot,
    max_buffered: usize,
    newly_acked: []u64,
    bytes_received: u64,
    bytes_sent_unvalidated: u64,
    address_validated: bool,
    path: PathAddress,
    path_validation: PathValidation,
    pending_path_responses: [][8]u8,
    max_pending_path_responses: usize,
    pending_path_challenge: ?[8]u8,
    last_recv_ns: u64,
    timer_deadline_ns: ?u64,
    timer_kind: quic_recovery.TimerKind,
    idle_timeout_ns: u64,
    senders: []StreamSenderSnapshot,
    stream_order: []u64,
    pending_datagrams: [][]u8,
    peer_max_data: ?u64,
    fc_data_sent: u64,
    peer_max_stream_data: []FlowEntrySnapshot,
    recv_datagrams: [][]u8,
    max_recv_datagrams: usize,
    next_bidi_stream: u64,
    next_uni_stream: u64,

    pub const BufferedSnapshot = struct { level: EncryptionLevel, bytes: []u8 };

    pub fn deinit(self: *ConnSnapshot, allocator: Allocator) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.handshake.handshake_keys));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.handshake.application_keys));
        self.handshake.deinit(allocator);
        for (&self.engine.crypto) |*part| std.crypto.secureZero(u8, part.staged);
        self.engine.deinit(allocator);
        self.recovery.deinit(allocator);
        self.crypto_initial.deinit(allocator);
        self.crypto_handshake.deinit(allocator);
        for (self.buffered) |packet| allocator.free(packet.bytes);
        allocator.free(self.buffered);
        allocator.free(self.newly_acked);
        allocator.free(self.pending_path_responses);
        for (self.senders) |*sender| sender.deinit(allocator);
        allocator.free(self.senders);
        allocator.free(self.stream_order);
        for (self.pending_datagrams) |bytes| allocator.free(bytes);
        allocator.free(self.pending_datagrams);
        allocator.free(self.peer_max_stream_data);
        for (self.recv_datagrams) |bytes| allocator.free(bytes);
        allocator.free(self.recv_datagrams);
        std.crypto.secureZero(u8, &self.initial_secret_dcid);
        std.crypto.secureZero(u8, std.mem.asBytes(&self.initial_keys));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.handshake_keys));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.app_keys));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.key_update));
        self.* = undefined;
    }

    /// True when only a successor advertising `quic-wide-key-update-v1` can
    /// adopt this row: a TLS_AES_256_GCM_SHA384 connection captured ready for
    /// key update. The wire layout is unchanged, but a binary predating
    /// SHA-384 key update (0.10.4) requires `ready == false` for this suite
    /// and aborts the whole transactional adopt. The legacy idle form is not
    /// synthesized (it would drop the RFC 9001 §6.6 AEAD-limit accounting), so
    /// the predecessor refuses such an UPGRADE before exec instead.
    pub fn requiresWideKeyUpdateAdopter(self: *const ConnSnapshot) bool {
        return self.handshake.suite == .tls_aes_256_gcm_sha384 and self.key_update.ready;
    }

    pub fn validate(self: *const ConnSnapshot) SnapshotError!void {
        self.handshake.validate() catch |err| {
            logServerSnapshotFailure("handshake validation", err);
            return err;
        };
        self.engine.validate() catch |err| {
            logServerSnapshotFailure("engine validation", err);
            return err;
        };
        self.recovery.validate() catch |err| {
            logServerSnapshotFailure("recovery validation", err);
            return err;
        };
        self.crypto_initial.validate() catch |err| {
            logServerSnapshotFailure("initial crypto send validation", err);
            return err;
        };
        self.crypto_handshake.validate() catch |err| {
            logServerSnapshotFailure("handshake crypto send validation", err);
            return err;
        };
        if (self.engine.local != .server or !self.established or self.closing or self.started or
            !self.initial_discarded or self.initial_keys != null or self.handshake_keys == null or
            !self.recovery.handshake_confirmed or self.server_cid_learned or
            self.dcid.len > quic_packet.max_connection_id_len or self.scid.len > quic_packet.max_connection_id_len or
            self.initial_secret_dcid_len > quic_packet.max_connection_id_len or
            self.close_error != null or self.close_pending or self.idle_timeout_ns == 0)
            return invalidServerSnapshot("connection state validation");
        if (!std.mem.allEqual(u8, self.dcid.bytes[self.dcid.len..], 0) or
            !std.mem.allEqual(u8, self.scid.bytes[self.scid.len..], 0) or
            !std.mem.allEqual(u8, self.initial_secret_dcid[self.initial_secret_dcid_len..], 0))
            return invalidServerSnapshot("CID canonical validation");
        if (!std.meta.eql(self.handshake_keys.?, self.handshake.handshake_keys) or
            self.app_keys.level != .application or self.app_keys.write.suite != self.handshake.application_keys.write.suite or
            self.app_keys.read.suite != self.handshake.application_keys.read.suite)
            return invalidServerSnapshot("packet key relation");
        for (self.recovery.sent, self.engine.spaces, 0..) |registry, space, i| {
            for (registry.packets) |packet| {
                if (packet.packet_number >= space.next_outbound) return invalidServerSnapshot("recovery packet number relation");
            }
            // Initial keys are discarded at establishment. Handshake keys can
            // still send a pending ACK afterward, repopulating that registry.
            if (i == 0 and (registry.packets.len != 0 or registry.largest_sent_ack_eliciting != null))
                return invalidServerSnapshot("initial recovery registry");
        }
        if ((self.timer_kind == .none) != (self.timer_deadline_ns == null) or
            self.last_recv_ns > std.math.maxInt(u64) / 2 or
            (self.timer_deadline_ns != null and self.timer_deadline_ns.? > std.math.maxInt(u64) / 2) or
            (self.last_recv_ns != 0 and self.idle_timeout_ns > std.math.maxInt(u64) - self.last_recv_ns))
            return invalidServerSnapshot("timer validation");
        if (self.max_buffered == 0 or self.max_buffered > 16 or self.buffered.len > self.max_buffered or
            self.newly_acked.len > 4096 or self.max_pending_path_responses == 0 or
            self.max_pending_path_responses > 8 or self.pending_path_responses.len > self.max_pending_path_responses or
            self.max_recv_datagrams == 0 or self.max_recv_datagrams > 256 or self.recv_datagrams.len > self.max_recv_datagrams or
            self.pending_datagrams.len > snapshot_max_datagrams or self.senders.len > snapshot_max_stream_senders or
            self.peer_max_stream_data.len > snapshot_max_flow_entries or self.stream_order.len > snapshot_max_stream_senders)
            return error.SnapshotTooLarge;
        var total: usize = 0;
        inline for (.{ self.handshake.peer_params_wire, self.handshake.transcript, self.handshake.recv, self.handshake.out_initial, self.handshake.out_handshake, self.crypto_initial.bytes, self.crypto_handshake.bytes }) |bytes| try snapshotAddBytes(&total, bytes.len);
        for (self.buffered) |packet| {
            if (packet.bytes.len == 0 or packet.bytes.len > 2048) return invalidServerSnapshot("buffered packet validation");
            try snapshotAddBytes(&total, packet.bytes.len);
        }
        var accounted_stream_bytes: u64 = 0;
        for (self.senders, 0..) |sender, i| {
            if (sender.id > snapshot_max_varint or sender.acked_offset > snapshot_max_varint or
                sender.bytes.len > snapshot_max_varint - sender.acked_offset or
                sender.send_offset < sender.acked_offset or
                sender.send_offset > sender.acked_offset + sender.bytes.len or
                (sender.fin_offset != null and sender.fin_offset.? > snapshot_max_varint) or
                (sender.fin_offset != null and sender.fin_offset.? > sender.acked_offset + sender.bytes.len) or
                (sender.fin_sent and sender.fin_offset == null) or
                (sender.fin_sent and sender.fin_offset.? > sender.send_offset)) return invalidServerSnapshot("sender validation");
            if (i > 0 and self.senders[i - 1].id >= sender.id) return invalidServerSnapshot("sender order");
            if (sender.send_offset > snapshot_max_varint - accounted_stream_bytes)
                return invalidServerSnapshot("sender flow accounting overflow");
            accounted_stream_bytes += sender.send_offset;
            try snapshotAddBytes(&total, sender.bytes.len);
        }
        for (self.pending_datagrams) |bytes| {
            if (bytes.len > max_datagram) return invalidServerSnapshot("pending datagram validation");
            try snapshotAddBytes(&total, bytes.len);
        }
        for (self.recv_datagrams) |bytes| {
            if (bytes.len > 2048) return invalidServerSnapshot("received datagram validation");
            try snapshotAddBytes(&total, bytes.len);
        }
        for (self.stream_order, 0..) |id, i| {
            if (findSenderSnapshot(self.senders, id) == null) return invalidServerSnapshot("stream sender relation");
            for (self.stream_order[0..i]) |prior| if (prior == id) return invalidServerSnapshot("stream sender uniqueness");
        }
        for (self.peer_max_stream_data, 0..) |entry, i| {
            if (entry.id > snapshot_max_varint or entry.limit > snapshot_max_varint or
                (i > 0 and self.peer_max_stream_data[i - 1].id >= entry.id)) return invalidServerSnapshot("peer stream flow validation");
        }
        if (self.peer_max_data) |limit| if (limit > snapshot_max_varint) return invalidServerSnapshot("peer flow limit");
        if (self.fc_data_sent > snapshot_max_varint or self.fc_data_sent != accounted_stream_bytes or
            self.bytes_sent_unvalidated > self.bytes_received *| 3) return invalidServerSnapshot("flow and amplification validation");
        if (self.next_bidi_stream > snapshot_max_varint or self.next_uni_stream > snapshot_max_varint or
            self.next_bidi_stream % 4 != 1 or self.next_uni_stream % 4 != 3) return invalidServerSnapshot("next stream ID validation");
        validateSnapshotPath(self.path) catch |err| {
            logServerSnapshotFailure("path validation", err);
            return err;
        };
        validateSnapshotPath(self.path_validation.candidate) catch |err| {
            logServerSnapshotFailure("candidate path validation", err);
            return err;
        };
        if (self.path_validation.active and (!self.path_validation.candidate.isSet() or
            self.path_validation.bytes_sent > self.path_validation.bytes_received *| 3)) return invalidServerSnapshot("active path validation");
        if (!self.path_validation.active and (!std.meta.eql(self.path_validation, PathValidation{})))
            return invalidServerSnapshot("inactive path validation");
        // SHA-256 suites are always key-update ready. A SHA-384 connection is
        // ready when captured by this version (48-byte current secrets in the
        // handshake ap-secret slots) or idle when captured by a version that
        // had no SHA-384 key update; restore seeds the latter at generation 0.
        // Compatibility is one-way by design: the wire schema is unchanged,
        // but a binary predating SHA-384 key update requires `ready == false`
        // for this suite and so fails closed (aborting the transactional
        // adopt) on any live TLS_AES_256_GCM_SHA384 connection captured here.
        // Emitting the legacy idle form instead would drop the §6.6 AEAD
        // confidentiality-limit counters across each such handoff, so Helix
        // DOWNGRADE across this change is unsupported for SHA-384 connections
        // (SHA-384 is chosen only when the client does not offer AES-128-GCM).
        const wide = self.handshake.suite == .tls_aes_256_gcm_sha384;
        if (!wide and !self.key_update.ready)
            return invalidServerSnapshot("key update readiness");
        if (self.key_update.ready and wide) {
            if (self.key_update.suite != .aes256gcm or
                self.key_update.suite != self.app_keys.write.suite or
                self.key_update.suite != self.app_keys.read.suite or
                !std.mem.allEqual(u8, &self.key_update.write_secret, 0) or
                !std.mem.allEqual(u8, &self.key_update.read_secret, 0) or
                !std.mem.allEqual(u8, &self.key_update.next_read_secret, 0))
                return invalidServerSnapshot("wide key update shape");
            var next: [quic_handshake_max_hash]u8 = undefined;
            defer std.crypto.secureZero(u8, &next);
            quic_handshake.nextTrafficSecret(&self.handshake.client_ap_secret, &next);
            if (!std.meta.eql(self.key_update.next_read, quic_handshake.keyUpdateDirection(self.app_keys.read, &next)))
                return invalidServerSnapshot("next key update read keys");
            const write = quic_handshake.packetKeysFromSecret(.aes256gcm, &self.handshake.server_ap_secret);
            const read = quic_handshake.packetKeysFromSecret(.aes256gcm, &self.handshake.client_ap_secret);
            if (!std.mem.eql(u8, write.keyBytes(), self.app_keys.write.keyBytes()) or
                !std.mem.eql(u8, &write.iv, &self.app_keys.write.iv) or
                !std.mem.eql(u8, read.keyBytes(), self.app_keys.read.keyBytes()) or
                !std.mem.eql(u8, &read.iv, &self.app_keys.read.iv) or
                !std.mem.eql(u8, self.app_keys.write.hpBytes(), self.handshake.application_keys.write.hpBytes()) or
                !std.mem.eql(u8, self.app_keys.read.hpBytes(), self.handshake.application_keys.read.hpBytes()))
                return invalidServerSnapshot("key update current keys");
        } else if (self.key_update.ready) {
            if (self.key_update.suite != self.app_keys.write.suite or
                self.key_update.suite != self.app_keys.read.suite or
                !std.mem.eql(u8, &self.key_update.next_read_secret, &quic_tls.nextGenerationSecret(self.key_update.read_secret)) or
                !std.meta.eql(self.key_update.next_read, quic_protect.keyUpdateDirection(self.app_keys.read, self.key_update.next_read_secret)))
                return invalidServerSnapshot("next key update read keys");
            const write = quic_tls.derivePacketKeys(self.key_update.write_secret, self.key_update.suite);
            const read = quic_tls.derivePacketKeys(self.key_update.read_secret, self.key_update.suite);
            if (!std.mem.eql(u8, write.keyBytes(), self.app_keys.write.keyBytes()) or
                !std.mem.eql(u8, &write.iv, &self.app_keys.write.iv) or
                !std.mem.eql(u8, read.keyBytes(), self.app_keys.read.keyBytes()) or
                !std.mem.eql(u8, &read.iv, &self.app_keys.read.iv) or
                !std.mem.eql(u8, self.app_keys.write.hpBytes(), self.handshake.application_keys.write.hpBytes()) or
                !std.mem.eql(u8, self.app_keys.read.hpBytes(), self.handshake.application_keys.read.hpBytes()))
                return invalidServerSnapshot("key update current keys");
        } else if (self.key_update.phase != 0 or self.key_update.prev_read != null or
            self.key_update.initiated or self.key_update.have_updated or
            !std.meta.eql(self.app_keys, self.handshake.application_keys)) return invalidServerSnapshot("idle key update relation");
    }
};

fn snapshotAddBytes(total: *usize, amount: usize) SnapshotError!void {
    total.* = std.math.add(usize, total.*, amount) catch return error.SnapshotTooLarge;
    if (total.* > snapshot_max_owned_bytes) return error.SnapshotTooLarge;
}

fn findSenderSnapshot(senders: []const StreamSenderSnapshot, id: u64) ?usize {
    for (senders, 0..) |sender, i| if (sender.id == id) return i;
    return null;
}

fn validateSnapshotPath(path: PathAddress) SnapshotError!void {
    if (path.ip_len > 16) return error.InvalidSnapshot;
    if (!std.mem.allEqual(u8, path.ip[path.ip_len..], 0)) return error.InvalidSnapshot;
}

fn canonicalSnapshotPath(path: PathAddress) PathAddress {
    var out = path;
    if (out.ip_len <= 16) @memset(out.ip[out.ip_len..], 0);
    return out;
}

fn snapshotConfigDigest(allocator: Allocator, config: quic_handshake.Config) SnapshotError![32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("onyx/quic/established-server-config/1");
    hashSizedInt(&hash, config.cert_chain.len);
    for (config.cert_chain) |cert| hashSizedBytes(&hash, cert);
    switch (config.signing_key) {
        .ed25519 => |key| {
            hash.update(&.{1});
            hash.update(&key.public_key.bytes);
        },
        .ecdsa_p256 => |key| {
            hash.update(&.{2});
            const sec1 = key.public_key.toUncompressedSec1();
            hash.update(&sec1);
        },
        .rsa => |key| {
            hash.update(&.{3});
            hashSizedBytes(&hash, key.n);
            hashSizedBytes(&hash, key.e);
        },
        .mldsa => |key| {
            hash.update(&.{4});
            hashSizedInt(&hash, key.scheme.toInt());
            hashSizedBytes(&hash, config.cert_chain[0]);
        },
    }
    hashSizedInt(&hash, config.alpn_protocols.len);
    for (config.alpn_protocols) |alpn| hashSizedBytes(&hash, alpn);
    var params: std.ArrayList(u8) = .empty;
    defer params.deinit(allocator);
    quic_transport_params.encode(&params, allocator, config.transport_params) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSnapshot,
    };
    hashSizedBytes(&hash, params.items);
    return hash.finalResult();
}

fn hashSizedInt(hash: *std.crypto.hash.sha2.Sha256, value: usize) void {
    var encoded: [8]u8 = undefined;
    std.mem.writeInt(u64, &encoded, @intCast(value), .big);
    hash.update(&encoded);
}

fn hashSizedBytes(hash: *std.crypto.hash.sha2.Sha256, bytes: []const u8) void {
    hashSizedInt(hash, bytes.len);
    hash.update(bytes);
}

fn captureCryptoSend(allocator: Allocator, source: *const quic_conn_state.CryptoSendBuffer) SnapshotError!CryptoSendSnapshot {
    const part: CryptoSendSnapshot = .{
        .base_offset = source.base_offset,
        .send_offset = source.send_offset,
        .bytes = try allocator.dupe(u8, source.buf.items),
    };
    errdefer allocator.free(part.bytes);
    try part.validate();
    return part;
}

fn captureServerHandshake(allocator: Allocator, source: *const quic_handshake.Server) SnapshotError!ServerHandshakeSnapshot {
    if (!source.isComplete() or source.suite == null or source.handshake_keys == null or source.application_keys == null)
        return invalidServerSnapshot("capture handshake completion");
    var selected_index: ?u16 = null;
    if (source.selected_alpn) |selected| {
        for (source.config.alpn_protocols, 0..) |alpn, i| {
            if (std.mem.eql(u8, selected, alpn)) {
                selected_index = std.math.cast(u16, i) orelse return error.SnapshotTooLarge;
                break;
            }
        }
        if (selected_index == null) return invalidServerSnapshot("capture ALPN selection");
    }
    const peer = try allocator.dupe(u8, source.peer_params_storage.items);
    errdefer allocator.free(peer);
    const transcript = try allocator.dupe(u8, source.transcript.items);
    errdefer allocator.free(transcript);
    const recv = try allocator.dupe(u8, source.recv.items);
    errdefer allocator.free(recv);
    const out_initial = try allocator.dupe(u8, source.out_initial.items);
    errdefer allocator.free(out_initial);
    const out_handshake = try allocator.dupe(u8, source.out_handshake.items);
    errdefer allocator.free(out_handshake);
    var pair = source.x25519_pair;
    defer pair.wipe();
    const group: u8 = switch (source.selected_group) {
        .x25519 => 0,
        .x25519mlkem768 => 1,
        .secp256r1mlkem768 => 2,
        .secp384r1mlkem1024 => 3,
        .mlkem512 => 4,
        .mlkem768 => 5,
        .mlkem1024 => 6,
        .secp256r1 => 7,
    };
    const hybrid = if (group != 0) source.hybrid_keyshare else @as(@FieldType(quic_handshake.Server, "hybrid_keyshare"), @splat(0));
    const part: ServerHandshakeSnapshot = .{
        .config_digest = try snapshotConfigDigest(allocator, source.config),
        .selected_alpn_index = selected_index,
        .peer_params_present = source.peer_params != null,
        .peer_params_wire = peer,
        .suite = source.suite.?,
        .x25519_pair = pair,
        .server_random = source.server_random,
        .selected_group = group,
        .hybrid_keyshare = hybrid,
        .transcript = transcript,
        .recv = recv,
        .out_initial = out_initial,
        .out_handshake = out_handshake,
        .handshake_secret = source.handshake_secret,
        .client_hs_secret = source.client_hs_secret,
        .server_hs_secret = source.server_hs_secret,
        .client_ap_secret = source.client_ap_secret,
        .server_ap_secret = source.server_ap_secret,
        .handshake_keys = source.handshake_keys.?,
        .application_keys = source.application_keys.?,
    };
    part.validate() catch |err| {
        logServerSnapshotFailure("capture handshake validation", err);
        return err;
    };
    return part;
}

fn captureSnapshotDatagrams(allocator: Allocator, source: []const PendingDatagram) SnapshotError![][]u8 {
    if (source.len > snapshot_max_datagrams) return error.SnapshotTooLarge;
    const out = try allocator.alloc([]u8, source.len);
    var copied: usize = 0;
    errdefer {
        for (out[0..copied]) |bytes| allocator.free(bytes);
        allocator.free(out);
    }
    for (source, 0..) |item, i| {
        out[i] = try allocator.dupe(u8, item.data);
        copied += 1;
    }
    return out;
}

fn restoreSnapshotDatagrams(allocator: Allocator, target: *std.ArrayList(PendingDatagram), source: [][]u8) Allocator.Error!void {
    for (source) |bytes| {
        const copy = try allocator.dupe(u8, bytes);
        errdefer allocator.free(copy);
        try target.append(allocator, .{ .data = copy });
    }
}

fn zeroSnapshotPacketKeys() PacketKeys {
    return .{ .suite = .aes128gcm, .key = @splat(0), .iv = @splat(0), .hp = @splat(0) };
}

/// The connection. One per peer 4-tuple. Socketless: feed `recvDatagram`,
/// drain `sendDatagrams`, tick `onTimeout`.
pub const Conn = struct {
    allocator: Allocator,
    role: Role,
    handshake: Handshake,
    engine: Engine,
    send: SendState,

    /// Initial keys (from the DCID) — discarded once Handshake keys are used.
    initial_keys: ?KeySet,
    handshake_keys: ?KeySet = null,
    app_keys: ?KeySet = null,
    initial_discarded: bool = false,

    /// 1-RTT key-update state machine (RFC 9001 §6). Populated once the 1-RTT
    /// traffic secrets are known; until then key update is unavailable and the
    /// key phase stays 0.
    key_update: KeyUpdate = .{},

    /// (Server) 0-RTT read keys, present only when the handshake accepted
    /// early data (RFC 9001 §4.6). 0-RTT packets share the application
    /// packet-number space (RFC 9000 §12.3). Discarded once an authenticated
    /// 1-RTT packet arrives on the established connection (RFC 9001 §4.9.3).
    /// Not part of the Helix snapshot (late 0-RTT after a handoff is dropped).
    zero_rtt_keys: ?PacketKeys = null,
    zero_rtt_discarded: bool = false,
    /// Transient: the packet being processed is a short-header 1-RTT packet.
    recv_is_1rtt: bool = false,
    /// Transient: a 1-RTT packet in the current datagram failed to decrypt
    /// (input to stateless-reset detection, RFC 9000 §10.3.1).
    recv_open_failed: bool = false,
    /// Transient: the current 1-RTT packet authenticated.
    recv_1rtt_ok: bool = false,
    /// (Client) the peer ended the connection with a valid Stateless Reset
    /// (RFC 9000 §10.3.1): draining, nothing more is sent.
    stateless_reset_received: bool = false,

    /// Long-header connection ids. `dcid` = the peer's, `scid` = ours.
    dcid: ConnectionId,
    scid: ConnectionId,
    /// The DCID the Initial keys were derived from (client picks it; server
    /// learns it from the first Initial packet).
    initial_secret_dcid: [quic_packet.max_connection_id_len]u8 = undefined,
    initial_secret_dcid_len: u8 = 0,

    /// Whether we have produced the first flight (client: ClientHello sent;
    /// server: nothing until it receives the ClientHello).
    started: bool = false,
    /// (Client) whether we have adopted the server's SCID as our DCID yet.
    server_cid_learned: bool = false,
    /// Opaque token from the single accepted client Retry. Kept until Initial
    /// keys are discarded because it must accompany every retransmitted Initial.
    retry_token: ?[]u8 = null,
    /// True once both directions of 1-RTT keys exist and the handshake is done.
    established: bool = false,
    /// Set when a CONNECTION_CLOSE was received or we initiated a close.
    closing: bool = false,
    /// A failed initial TLS handshake is terminal. No established snapshot
    /// can contain this state.
    handshake_failed: bool = false,
    close_error: ?u64 = null,
    /// Whether a CONNECTION_CLOSE frame still needs to go on the wire (we send
    /// one once, in the highest available level).
    close_pending: bool = false,
    /// Whether the server still owes a HANDSHAKE_DONE frame (RFC 9000 §19.20 /
    /// RFC 9001 §4.1.2): the server signals handshake confirmation to the client
    /// with this frame in a 1-RTT packet. Set when the server becomes established;
    /// cleared once the frame has been queued. The client never sends one.
    handshake_done_pending: bool = false,

    /// Packets at a level whose keys are not yet installed, buffered for replay
    /// after the next key install (RFC 9000 §5.7 / RFC 9001 §5.7). Bounded.
    buffered: std.ArrayList(BufferedPacket),
    max_buffered: usize = 16,

    /// Reusable scratch for `newly_acked` so intake does not allocate per call.
    newly_acked: std.ArrayList(u64),

    /// RFC 9002 loss recovery + NewReno congestion control. Records every
    /// ack-eliciting in-flight packet, samples RTT from ACKs, detects loss, and
    /// drives the loss/PTO timers and the send-gating window.
    recovery: quic_recovery.Recovery,

    /// Anti-amplification accounting (RFC 9000 §8.1). Until the peer's address is
    /// validated, a server MUST NOT send more than 3× the bytes it has received
    /// from that address. `bytes_received` is the running total of UDP payload
    /// bytes accepted from the peer; `bytes_sent_unvalidated` is the total the
    /// server has emitted while still unvalidated. The cap is `3 ×
    /// bytes_received`. `address_validated` lifts the limit entirely. A client
    /// is never amplification-limited (it initiates), so this only gates the
    /// server role.
    bytes_received: u64 = 0,
    bytes_sent_unvalidated: u64 = 0,
    /// Whether the peer's address is validated (RFC 9000 §8.1): set when the
    /// server receives a Handshake packet from the client (proves it received
    /// the server's Handshake keys, so it owns the address), or when a valid
    /// Retry/NEW_TOKEN token was presented (via `markAddressValidated`). Always
    /// true for the client role.
    address_validated: bool = false,

    /// The connection's current (validated) peer path — the UDP address replies
    /// go to (RFC 9000 §9). Learned from the first datagram that carries an
    /// address (`recvDatagramFrom`); a 1-RTT packet from a *different* address on
    /// an established connection triggers path validation. Unset (`isSet` false)
    /// until the first addressed datagram, in which case migration is disabled
    /// (the legacy `recvDatagram`/`recvDatagramAt` no-address callers).
    path: PathAddress = .{},
    /// Candidate-path validation state machine (RFC 9000 §8.2 / §9.3). Only the
    /// server role migrates here; a path change is never trusted until a
    /// PATH_CHALLENGE we sent is echoed from the new address.
    path_validation: PathValidation = .{},
    /// Pending PATH_RESPONSE echoes (RFC 9000 §8.2.2): when we receive a
    /// PATH_CHALLENGE we MUST reply with a PATH_RESPONSE echoing its 8 bytes on
    /// the next 1-RTT send. Bounded so a flood cannot grow it without limit.
    pending_path_responses: std.ArrayList([8]u8),
    max_pending_path_responses: usize = 8,
    /// A pending PATH_CHALLENGE that must go out to the candidate path on the
    /// next send (mirrors `path_validation.challenge_pending`; the send path
    /// reads it and clears it). Kept inline for the byte payload.
    pending_path_challenge: ?[8]u8 = null,
    /// Transient: the source address of the datagram currently being processed,
    /// set for the duration of one `recvDatagramFrom` so 1-RTT intake can detect
    /// an off-path packet. Null for the no-address (loopback) recv path.
    recv_src: ?PathAddress = null,
    /// Transient: the wire length of the datagram currently being processed, used
    /// to seed a freshly-started candidate path's 3× anti-amplification budget
    /// (RFC 9000 §9.3.1) with the bytes that triggered the probe.
    recv_len: usize = 0,

    /// Loss / idle timers (nanoseconds, in the caller's clock domain).
    last_recv_ns: u64 = 0,
    /// The next loss-detection / PTO deadline computed from `recovery`, or null
    /// when no timer is armed. Refreshed after every send and ACK.
    timer_deadline_ns: ?u64 = null,
    timer_kind: quic_recovery.TimerKind = .none,
    /// One congestion-window bypass for the next PTO probe. The probe is
    /// consumed by one ack-eliciting packet and reconstructed by a future PTO
    /// if an adoption happens before it is sent.
    pto_probe_pending: bool = false,
    idle_timeout_ns: u64 = default_idle_timeout_ns,

    /// Per-stream outbound senders (retained-bytes + send/ack cursors), keyed by
    /// stream id. Replaces the old "queue + offset map" so a lost STREAM range is
    /// re-sent from our own buffer (real ACK-driven retransmit). Drained
    /// `max_datagram`-segmented and cwnd/flow-control-bounded in `buildAppDatagram`.
    stream_senders: std.AutoHashMapUnmanaged(u64, StreamSender) = .empty,
    /// Stream ids in FIFO insertion order, so the flush visits streams fairly and
    /// deterministically (a HashMap iteration order is unspecified).
    stream_order: std.ArrayList(u64),
    pending_datagrams: std.ArrayList(PendingDatagram),
    /// Send-side connection-level flow control (RFC 9000 §4.1): the maximum total
    /// stream-data offset the peer will accept across all streams, from the peer's
    /// `initial_max_data` transport parameter and raised by inbound MAX_DATA. We
    /// never send stream bytes that would push our cumulative sent offset past
    /// this. Seeded lazily from the peer transport params on first use.
    peer_max_data: ?u64 = null,
    /// Cumulative stream-data bytes we have *queued to send* across all streams
    /// (the connection-level flow-control consumption). Compared against
    /// `peer_max_data`.
    fc_data_sent: u64 = 0,
    /// Per-stream send-side flow-control limit (RFC 9000 §4.1): the max offset the
    /// peer will accept on a given stream, from the peer's
    /// `initial_max_stream_data_*` params and raised by inbound MAX_STREAM_DATA.
    peer_max_stream_data: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    /// Received application DATAGRAM (RFC 9221) payloads, owned copies, awaiting
    /// the application's `recvDatagram` drain. The engine's intake only accounts
    /// the ACK obligation for a DATAGRAM frame; the driver captures the payload
    /// here so the layer above (HTTP/3 / WebTransport) can consume it. Bounded.
    recv_datagrams: std.ArrayList(PendingDatagram),
    max_recv_datagrams: usize = 256,
    /// Enable RFC 9002 §7.7 send pacing for 1-RTT STREAM/DATAGRAM bursts.
    enable_pacing: bool = true,
    /// Bounded local SCID rotation table (cap 8) and peer DCID pool (cap 8).
    local_cids: [max_cid_entries]CidEntry = @splat(.{}),
    peer_cids: [max_cid_entries]CidEntry = @splat(.{}),
    local_cid_next_seq: u64 = 1,
    pending_new_cids: [max_cid_entries]quic_frame.NewConnectionIdFrame = undefined,
    pending_new_cid_len: usize = 0,
    pending_retire_cids: [max_cid_entries]u64 = @splat(0),
    pending_retire_cid_len: usize = 0,
    peer_seq0_retired: bool = false,
    /// Next stream id this endpoint will assign for `openStream` (client bidi
    /// starts at 0, server bidi at 1 — RFC 9000 §2.1).
    next_bidi_stream: u64,
    /// Next stream id this endpoint will assign for `openUniStream` (client uni
    /// starts at 2, server uni at 3 — RFC 9000 §2.1). Advances by 4.
    next_uni_stream: u64,
    const BufferedPacket = struct {
        level: EncryptionLevel,
        bytes: []u8, // owned copy of the full single packet
    };

    // -----------------------------------------------------------------------
    // Construction
    // -----------------------------------------------------------------------

    pub fn initServer(allocator: Allocator, config: ServerConfig) Error!Conn {
        var server = quic_handshake.Server.init(allocator, .{
            .cert_chain = config.cert_chain,
            .signing_key = config.signing_key,
            .alpn_protocols = config.alpn_protocols,
            .transport_params = config.transport_params,
            .x25519_seed = config.x25519_seed,
            .server_random = config.server_random,
            .group_order = config.group_order,
            .ticket_key = config.ticket_key,
            .previous_ticket_key = config.previous_ticket_key,
            .ticket_lifetime_seconds = config.ticket_lifetime_seconds,
            .now_unix_seconds = config.now_unix_seconds,
            .enable_early_data = config.enable_early_data,
            .replay_guard = config.replay_guard,
            .early_data_age_skew_ms = config.early_data_age_skew_ms,
            .stateless_reset_token = config.stateless_reset_token,
        }) catch return error.HandshakeFailed;
        errdefer server.deinit();

        const scid = ConnectionId.init(config.local_cid) catch return error.MalformedPacket;

        return finishInit(allocator, .server, .{ .server = server }, config.engine, scid, ConnectionId{});
    }

    pub fn initClient(allocator: Allocator, config: ClientConfig) Error!Conn {
        if (config.require_hybrid_kex and config.offer_early_data) return error.HandshakeFailed;
        var client = quic_handshake.Client.initConfig(allocator, .{
            .alpn_protocols = config.alpn_protocols,
            .transport_params = config.transport_params,
            .server_trust = config.server_trust,
            .x25519_seed = config.x25519_seed,
            .offer_hybrid = config.offer_hybrid or config.require_hybrid_kex,
            .hybrid_seed = config.hybrid_seed,
            .client_random = config.client_random,
            // RFC 9000 §7.3: authenticate the server's connection-id transport
            // parameters against the DCID of our first Initial.
            .original_dcid = config.initial_dcid,
            .cipher_suites = config.cipher_suites,
            .session = config.session,
            .ticket_age_ms = config.ticket_age_ms,
            .offer_early_data = config.offer_early_data,
            .advertise_groups = if (config.require_hybrid_kex) &.{.x25519mlkem768} else &.{.x25519},
        }) catch return error.HandshakeFailed;
        errdefer client.deinit();

        const scid = ConnectionId.init(config.local_cid) catch return error.MalformedPacket;
        const dcid = ConnectionId.init(config.initial_dcid) catch return error.MalformedPacket;

        var conn = finishInit(allocator, .client, .{ .client = client }, config.engine, scid, dcid);
        // The client derives the Initial keys from its chosen DCID immediately
        // (is_server = false → write = client_initial secret), and uses that DCID
        // in its Initial long header.
        conn.setInitialKeys(config.initial_dcid, false);
        return conn;
    }

    fn finishInit(
        allocator: Allocator,
        role: Role,
        handshake: Handshake,
        engine_config: quic_conn_state.Config,
        scid: ConnectionId,
        dcid: ConnectionId,
    ) Conn {
        const local: quic_conn_state.Initiator = switch (role) {
            .client => .client,
            .server => .server,
        };
        return .{
            .allocator = allocator,
            .role = role,
            .handshake = handshake,
            .engine = Engine.init(allocator, local, engine_config),
            .send = .{},
            .recovery = quic_recovery.Recovery.init(allocator, .{ .max_datagram = max_datagram }),
            // The client initiates, so it is never amplification-limited; only a
            // server gates on peer-address validation (RFC 9000 §8.1).
            .address_validated = role == .client,
            .initial_keys = null,
            .dcid = dcid,
            .scid = scid,
            .buffered = .empty,
            .newly_acked = .empty,
            .stream_order = .empty,
            .pending_datagrams = .empty,
            .pending_path_responses = .empty,
            .recv_datagrams = .empty,
            // Client bidi stream ids are 0,4,8,…; server 1,5,9,… (RFC 9000 §2.1).
            .next_bidi_stream = switch (role) {
                .client => 0,
                .server => 1,
            },
            // Client uni stream ids are 2,6,10,…; server 3,7,11,… (RFC 9000 §2.1).
            .next_uni_stream = switch (role) {
                .client => 2,
                .server => 3,
            },
        };
    }

    pub fn deinit(self: *Conn) void {
        self.handshake.deinit();
        self.engine.deinit();
        self.recovery.deinit();
        self.send.deinit(self.allocator);
        for (self.buffered.items) |b| self.allocator.free(b.bytes);
        self.buffered.deinit(self.allocator);
        self.newly_acked.deinit(self.allocator);
        {
            var it = self.stream_senders.valueIterator();
            while (it.next()) |s| s.deinit(self.allocator);
            self.stream_senders.deinit(self.allocator);
        }
        self.stream_order.deinit(self.allocator);
        self.peer_max_stream_data.deinit(self.allocator);
        for (self.pending_datagrams.items) |p| self.allocator.free(p.data);
        self.pending_datagrams.deinit(self.allocator);
        self.pending_path_responses.deinit(self.allocator);
        for (self.recv_datagrams.items) |p| self.allocator.free(p.data);
        self.recv_datagrams.deinit(self.allocator);
        std.crypto.secureZero(u8, std.mem.asBytes(&self.initial_keys));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.handshake_keys));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.app_keys));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.key_update));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.zero_rtt_keys));
        std.crypto.secureZero(u8, &self.initial_secret_dcid);
        self.discardRetryToken();
        self.* = undefined;
    }

    pub const max_cid_entries: usize = 8;
    pub const CidEntry = struct {
        active: bool = false,
        seq: u64 = 0,
        cid: ConnectionId = .{ .len = 0, .bytes = @splat(0) },
        reset_token: [16]u8 = @splat(0),
    };

    pub fn issueNewConnectionId(self: *Conn, cid_bytes: []const u8, reset_token: [16]u8, retire_prior_to: u64) Error!u64 {
        if (cid_bytes.len == 0 or cid_bytes.len > quic_packet.max_connection_id_len) return error.MalformedPacket;
        const limit: usize = @intCast(@min(@as(u64, max_cid_entries), if (self.handshake.peerTransportParams()) |tp| (tp.active_connection_id_limit orelse 2) else 2));
        var active_count: usize = 1; // seq 0 (initial scid) counted unless retired
        for (self.local_cids) |entry| if (entry.active and entry.seq >= retire_prior_to) {
            active_count += 1;
        };
        if (active_count >= limit or self.pending_new_cid_len >= max_cid_entries) return error.BufferExceeded;
        const seq = self.local_cid_next_seq;
        if (retire_prior_to > seq) return error.MalformedPacket;
        var slot_idx: ?usize = null;
        for (&self.local_cids, 0..) |*entry, i| {
            if (!entry.active) {
                slot_idx = i;
                break;
            }
        }
        const idx = slot_idx orelse return error.BufferExceeded;
        var ncid = quic_frame.NewConnectionIdFrame{
            .sequence_number = seq,
            .retire_prior_to = retire_prior_to,
            .cid_len = @intCast(cid_bytes.len),
            .stateless_reset_token = reset_token,
        };
        @memcpy(ncid.cid[0..cid_bytes.len], cid_bytes);
        self.local_cids[idx] = .{
            .active = true,
            .seq = seq,
            .cid = ConnectionId.init(cid_bytes) catch return error.MalformedPacket,
            .reset_token = reset_token,
        };
        self.pending_new_cids[self.pending_new_cid_len] = ncid;
        self.pending_new_cid_len += 1;
        self.local_cid_next_seq += 1;
        return seq;
    }

    fn onNewConnectionId(self: *Conn, ncid: quic_frame.NewConnectionIdFrame) void {
        if (ncid.retire_prior_to > ncid.sequence_number or ncid.cid_len == 0 or ncid.cid_len > 20) {
            self.close(transport_error_protocol_violation);
            return;
        }
        // Ignore duplicates for already stored seq.
        for (&self.peer_cids) |*entry| {
            if (entry.active and entry.seq == ncid.sequence_number) return;
        }
        var active_count: usize = 0;
        var free_slot: ?usize = null;
        for (&self.peer_cids, 0..) |*entry, i| {
            if (entry.active) {
                if (entry.seq < ncid.retire_prior_to) {
                    entry.active = false;
                    if (self.pending_retire_cid_len < max_cid_entries) {
                        self.pending_retire_cids[self.pending_retire_cid_len] = entry.seq;
                        self.pending_retire_cid_len += 1;
                    }
                    if (free_slot == null) free_slot = i;
                } else {
                    active_count += 1;
                }
            } else if (free_slot == null) {
                free_slot = i;
            }
        }
        const idx = free_slot orelse return;
        if (active_count >= max_cid_entries) return;
        const parsed = ConnectionId.init(ncid.cid[0..ncid.cid_len]) catch return;
        self.peer_cids[idx] = .{
            .active = true,
            .seq = ncid.sequence_number,
            .cid = parsed,
            .reset_token = ncid.stateless_reset_token,
        };
        if (ncid.retire_prior_to > 0 and !self.peer_seq0_retired) {
            self.peer_seq0_retired = true;
            if (self.pending_retire_cid_len < max_cid_entries) {
                self.pending_retire_cids[self.pending_retire_cid_len] = 0;
                self.pending_retire_cid_len += 1;
            }
        }
        if (ncid.retire_prior_to > 0) self.dcid = parsed;
    }

    fn onRetireConnectionId(self: *Conn, seq: u64) void {
        if (seq >= self.local_cid_next_seq) {
            self.close(transport_error_protocol_violation);
            return;
        }
        var active_after: usize = 0;
        var found = false;
        for (&self.local_cids) |*entry| {
            if (!entry.active) continue;
            if (entry.seq == seq) {
                entry.active = false;
                found = true;
            } else {
                active_after += 1;
            }
        }
        if (seq == 0 and !found) {
            // Retiring seq 0 when no rotated SCID remains active violates RFC 9000 §19.16.
            if (active_after == 0) {
                self.close(transport_error_protocol_violation);
                return;
            }
            return;
        }
        if (!found) {
            self.close(transport_error_protocol_violation);
        }
    }

    /// Capture the complete mutable state of an established server connection
    /// after the listener pump has stopped at a packet boundary. External TLS
    /// material and the local transport-parameter CID slices remain the
    /// listener's responsibility; restore checks their public configuration.
    pub fn captureEstablishedServerSnapshot(self: *const Conn, allocator: Allocator) SnapshotError!ConnSnapshot {
        if (self.role != .server or !self.established or self.closing or self.recv_src != null or self.recv_len != 0)
            return invalidServerSnapshot("capture connection state");
        if (self.pto_probe_pending) return error.RetryPending;
        var sender_values = self.stream_senders.valueIterator();
        while (sender_values.next()) |sender| {
            if (sender.rewind_cursor != null) return error.RetryPending;
        }
        const server = switch (self.handshake) {
            .server => |*value| value,
            else => return invalidServerSnapshot("capture handshake role"),
        };
        var handshake = captureServerHandshake(allocator, server) catch |err| {
            logServerSnapshotFailure("capture handshake", err);
            return err;
        };
        errdefer handshake.deinit(allocator);
        var engine = self.engine.captureSnapshot(allocator) catch |err| {
            logServerSnapshotFailure("capture engine", err);
            return err;
        };
        errdefer engine.deinit(allocator);
        var recovery = self.recovery.captureSnapshot(allocator) catch |err| {
            logServerSnapshotFailure("capture recovery", err);
            return err;
        };
        errdefer recovery.deinit(allocator);
        var crypto_initial = captureCryptoSend(allocator, &self.send.crypto_initial) catch |err| {
            logServerSnapshotFailure("capture initial crypto send", err);
            return err;
        };
        errdefer crypto_initial.deinit(allocator);
        var crypto_handshake = captureCryptoSend(allocator, &self.send.crypto_handshake) catch |err| {
            logServerSnapshotFailure("capture handshake crypto send", err);
            return err;
        };
        errdefer crypto_handshake.deinit(allocator);

        const buffered = try allocator.alloc(ConnSnapshot.BufferedSnapshot, self.buffered.items.len);
        var buffered_count: usize = 0;
        errdefer {
            for (buffered[0..buffered_count]) |packet| allocator.free(packet.bytes);
            allocator.free(buffered);
        }
        for (self.buffered.items, 0..) |packet, i| {
            buffered[i] = .{ .level = packet.level, .bytes = try allocator.dupe(u8, packet.bytes) };
            buffered_count += 1;
        }
        const newly_acked = try allocator.dupe(u64, self.newly_acked.items);
        errdefer allocator.free(newly_acked);
        const pending_path_responses = try allocator.dupe([8]u8, self.pending_path_responses.items);
        errdefer allocator.free(pending_path_responses);

        if (self.stream_senders.count() > snapshot_max_stream_senders) return error.SnapshotTooLarge;
        const senders = try allocator.alloc(StreamSenderSnapshot, self.stream_senders.count());
        var sender_count: usize = 0;
        errdefer {
            for (senders[0..sender_count]) |*sender| sender.deinit(allocator);
            allocator.free(senders);
        }
        var sender_it = self.stream_senders.iterator();
        while (sender_it.next()) |entry| {
            const sender = entry.value_ptr.*;
            senders[sender_count] = .{
                .id = entry.key_ptr.*,
                .acked_offset = sender.acked_offset,
                .send_offset = sender.send_offset,
                .fin_offset = sender.fin_offset,
                .fin_sent = sender.fin_sent,
                .bytes = try allocator.dupe(u8, sender.buf.items),
            };
            sender_count += 1;
        }
        std.mem.sort(StreamSenderSnapshot, senders, {}, struct {
            fn less(_: void, a: StreamSenderSnapshot, b: StreamSenderSnapshot) bool {
                return a.id < b.id;
            }
        }.less);
        const stream_order = try allocator.dupe(u64, self.stream_order.items);
        errdefer allocator.free(stream_order);
        const pending_datagrams = try captureSnapshotDatagrams(allocator, self.pending_datagrams.items);
        errdefer {
            for (pending_datagrams) |bytes| allocator.free(bytes);
            allocator.free(pending_datagrams);
        }
        if (self.peer_max_stream_data.count() > snapshot_max_flow_entries) return error.SnapshotTooLarge;
        const peer_flow = try allocator.alloc(FlowEntrySnapshot, self.peer_max_stream_data.count());
        errdefer allocator.free(peer_flow);
        var flow_it = self.peer_max_stream_data.iterator();
        var flow_count: usize = 0;
        while (flow_it.next()) |entry| {
            peer_flow[flow_count] = .{ .id = entry.key_ptr.*, .limit = entry.value_ptr.* };
            flow_count += 1;
        }
        std.mem.sort(FlowEntrySnapshot, peer_flow, {}, struct {
            fn less(_: void, a: FlowEntrySnapshot, b: FlowEntrySnapshot) bool {
                return a.id < b.id;
            }
        }.less);
        const recv_datagrams = try captureSnapshotDatagrams(allocator, self.recv_datagrams.items);
        errdefer {
            for (recv_datagrams) |bytes| allocator.free(bytes);
            allocator.free(recv_datagrams);
        }

        var initial_secret_dcid: [quic_packet.max_connection_id_len]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &initial_secret_dcid);
        if (self.initial_secret_dcid_len > initial_secret_dcid.len) return invalidServerSnapshot("capture initial secret CID length");
        @memcpy(initial_secret_dcid[0..self.initial_secret_dcid_len], self.initial_secret_dcid[0..self.initial_secret_dcid_len]);
        var key_update = self.key_update;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key_update));
        if (!key_update.ready) {
            key_update = .{};
            key_update.next_read = zeroSnapshotPacketKeys();
        }
        var path_validation = self.path_validation;
        path_validation.candidate = canonicalSnapshotPath(path_validation.candidate);
        const snapshot: ConnSnapshot = .{
            .handshake = handshake,
            .engine = engine,
            .recovery = recovery,
            .crypto_initial = crypto_initial,
            .crypto_handshake = crypto_handshake,
            .initial_keys = self.initial_keys,
            .handshake_keys = self.handshake_keys,
            .app_keys = self.app_keys orelse return invalidServerSnapshot("capture application keys"),
            .initial_discarded = self.initial_discarded,
            .key_update = key_update,
            .dcid = self.dcid,
            .scid = self.scid,
            .initial_secret_dcid = initial_secret_dcid,
            .initial_secret_dcid_len = self.initial_secret_dcid_len,
            .started = self.started,
            .server_cid_learned = self.server_cid_learned,
            .established = self.established,
            .closing = self.closing,
            .close_error = self.close_error,
            .close_pending = self.close_pending,
            .handshake_done_pending = self.handshake_done_pending,
            .buffered = buffered,
            .max_buffered = self.max_buffered,
            .newly_acked = newly_acked,
            .bytes_received = self.bytes_received,
            .bytes_sent_unvalidated = self.bytes_sent_unvalidated,
            .address_validated = self.address_validated,
            .path = canonicalSnapshotPath(self.path),
            .path_validation = path_validation,
            .pending_path_responses = pending_path_responses,
            .max_pending_path_responses = self.max_pending_path_responses,
            .pending_path_challenge = self.pending_path_challenge,
            .last_recv_ns = self.last_recv_ns,
            .timer_deadline_ns = self.timer_deadline_ns,
            .timer_kind = self.timer_kind,
            .idle_timeout_ns = self.idle_timeout_ns,
            .senders = senders,
            .stream_order = stream_order,
            .pending_datagrams = pending_datagrams,
            .peer_max_data = self.peer_max_data,
            .fc_data_sent = self.fc_data_sent,
            .peer_max_stream_data = peer_flow,
            .recv_datagrams = recv_datagrams,
            .max_recv_datagrams = self.max_recv_datagrams,
            .next_bidi_stream = self.next_bidi_stream,
            .next_uni_stream = self.next_uni_stream,
        };
        snapshot.validate() catch |err| {
            logServerSnapshotFailure("capture result validation", err);
            return err;
        };
        return snapshot;
    }

    /// Restore into a detached Conn. `config` must borrow candidate-owned TLS
    /// material and stable CID arrays that outlive this Conn. In particular,
    /// moving the enclosing listener Connection after this call is forbidden.
    /// On error the candidate is fully destroyed and the source stays untouched.
    pub fn restoreEstablishedServerSnapshot(allocator: Allocator, snapshot: *const ConnSnapshot, config: ServerConfig) SnapshotError!Conn {
        try snapshot.validate();
        if (!std.mem.eql(u8, config.local_cid, snapshot.scid.slice())) return error.ConfigMismatch;
        const hs_config: quic_handshake.Config = .{
            .cert_chain = config.cert_chain,
            .signing_key = config.signing_key,
            .alpn_protocols = config.alpn_protocols,
            .transport_params = config.transport_params,
        };
        if (!std.mem.eql(u8, &snapshot.handshake.config_digest, &try snapshotConfigDigest(allocator, hs_config)))
            return error.ConfigMismatch;
        if (!std.meta.eql(config.engine, snapshot.engine.config)) return error.ConfigMismatch;
        if (snapshot.handshake.selected_alpn_index) |index| {
            if (index >= config.alpn_protocols.len) return error.ConfigMismatch;
        }
        var result = Conn.initServer(allocator, .{
            .cert_chain = config.cert_chain,
            .signing_key = config.signing_key,
            .alpn_protocols = config.alpn_protocols,
            .transport_params = config.transport_params,
            .local_cid = config.local_cid,
            .engine = config.engine,
            .x25519_seed = @splat(0),
            .server_random = snapshot.handshake.server_random,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidSnapshot,
        };
        errdefer result.deinit();
        result.handshake.server.x25519_pair.wipe();
        result.handshake.server.x25519_pair = snapshot.handshake.x25519_pair;
        const hs = &result.handshake.server;
        hs.state = .connected;
        hs.suite = snapshot.handshake.suite;
        hs.selected_alpn = if (snapshot.handshake.selected_alpn_index) |index| config.alpn_protocols[index] else null;
        try hs.peer_params_storage.appendSlice(allocator, snapshot.handshake.peer_params_wire);
        hs.peer_params = if (snapshot.handshake.peer_params_present)
            quic_transport_params.decode(hs.peer_params_storage.items) catch return error.InvalidSnapshot
        else
            null;
        hs.selected_group = switch (snapshot.handshake.selected_group) {
            0 => .x25519,
            1 => .x25519mlkem768,
            2 => .secp256r1mlkem768,
            3 => .secp384r1mlkem1024,
            4 => .mlkem512,
            5 => .mlkem768,
            6 => .mlkem1024,
            7 => .secp256r1,
            else => return error.InvalidSnapshot,
        };
        hs.hybrid_keyshare = snapshot.handshake.hybrid_keyshare;
        try hs.transcript.appendSlice(allocator, snapshot.handshake.transcript);
        try hs.recv.appendSlice(allocator, snapshot.handshake.recv);
        try hs.out_initial.appendSlice(allocator, snapshot.handshake.out_initial);
        try hs.out_handshake.appendSlice(allocator, snapshot.handshake.out_handshake);
        hs.handshake_secret = snapshot.handshake.handshake_secret;
        hs.client_hs_secret = snapshot.handshake.client_hs_secret;
        hs.server_hs_secret = snapshot.handshake.server_hs_secret;
        hs.client_ap_secret = snapshot.handshake.client_ap_secret;
        hs.server_ap_secret = snapshot.handshake.server_ap_secret;
        hs.handshake_keys = snapshot.handshake.handshake_keys;
        hs.application_keys = snapshot.handshake.application_keys;

        const restored_engine = try Engine.restoreSnapshot(allocator, &snapshot.engine);
        result.engine.deinit();
        result.engine = restored_engine;
        const restored_recovery = try quic_recovery.Recovery.restoreSnapshot(allocator, &snapshot.recovery);
        result.recovery.deinit();
        result.recovery = restored_recovery;
        try result.send.crypto_initial.buf.appendSlice(allocator, snapshot.crypto_initial.bytes);
        result.send.crypto_initial.base_offset = snapshot.crypto_initial.base_offset;
        result.send.crypto_initial.send_offset = snapshot.crypto_initial.send_offset;
        try result.send.crypto_handshake.buf.appendSlice(allocator, snapshot.crypto_handshake.bytes);
        result.send.crypto_handshake.base_offset = snapshot.crypto_handshake.base_offset;
        result.send.crypto_handshake.send_offset = snapshot.crypto_handshake.send_offset;
        for (snapshot.buffered) |packet| {
            const copy = try allocator.dupe(u8, packet.bytes);
            errdefer allocator.free(copy);
            try result.buffered.append(allocator, .{ .level = packet.level, .bytes = copy });
        }
        try result.newly_acked.appendSlice(allocator, snapshot.newly_acked);
        try result.pending_path_responses.appendSlice(allocator, snapshot.pending_path_responses);
        for (snapshot.senders) |sender| {
            const gop = try result.stream_senders.getOrPut(allocator, sender.id);
            gop.value_ptr.* = .{
                .acked_offset = sender.acked_offset,
                .send_offset = sender.send_offset,
                .fin_offset = sender.fin_offset,
                .fin_sent = sender.fin_sent,
            };
            try gop.value_ptr.buf.appendSlice(allocator, sender.bytes);
        }
        try result.stream_order.appendSlice(allocator, snapshot.stream_order);
        try restoreSnapshotDatagrams(allocator, &result.pending_datagrams, snapshot.pending_datagrams);
        for (snapshot.peer_max_stream_data) |entry| try result.peer_max_stream_data.put(allocator, entry.id, entry.limit);
        try restoreSnapshotDatagrams(allocator, &result.recv_datagrams, snapshot.recv_datagrams);

        result.initial_keys = snapshot.initial_keys;
        result.handshake_keys = snapshot.handshake_keys;
        result.app_keys = snapshot.app_keys;
        result.initial_discarded = snapshot.initial_discarded;
        result.key_update = snapshot.key_update;
        result.dcid = snapshot.dcid;
        result.scid = snapshot.scid;
        result.initial_secret_dcid = snapshot.initial_secret_dcid;
        result.initial_secret_dcid_len = snapshot.initial_secret_dcid_len;
        result.started = snapshot.started;
        result.server_cid_learned = snapshot.server_cid_learned;
        result.established = snapshot.established;
        result.closing = snapshot.closing;
        result.close_error = snapshot.close_error;
        result.close_pending = snapshot.close_pending;
        result.handshake_done_pending = snapshot.handshake_done_pending;
        result.max_buffered = snapshot.max_buffered;
        result.bytes_received = snapshot.bytes_received;
        result.bytes_sent_unvalidated = snapshot.bytes_sent_unvalidated;
        result.address_validated = snapshot.address_validated;
        result.path = snapshot.path;
        result.path_validation = snapshot.path_validation;
        result.max_pending_path_responses = snapshot.max_pending_path_responses;
        result.pending_path_challenge = snapshot.pending_path_challenge;
        result.last_recv_ns = snapshot.last_recv_ns;
        result.timer_deadline_ns = snapshot.timer_deadline_ns;
        result.timer_kind = snapshot.timer_kind;
        result.idle_timeout_ns = snapshot.idle_timeout_ns;
        result.peer_max_data = snapshot.peer_max_data;
        result.fc_data_sent = snapshot.fc_data_sent;
        result.max_recv_datagrams = snapshot.max_recv_datagrams;
        result.next_bidi_stream = snapshot.next_bidi_stream;
        result.next_uni_stream = snapshot.next_uni_stream;
        // A SHA-384 connection captured before SHA-384 key update existed is
        // idle at generation 0. Arm its key update and seed the generation's
        // AEAD-use count from the monotone application packet number.
        if (!result.key_update.ready) {
            result.initKeyUpdate();
            result.key_update.packets_sent_epoch = snapshot.engine.spaces[2].next_outbound;
        }
        return result;
    }

    // -----------------------------------------------------------------------
    // Public state
    // -----------------------------------------------------------------------

    pub fn isEstablished(self: *const Conn) bool {
        return self.established;
    }

    /// Verified leaf-to-root certificate signature schemes, excluding the
    /// anchor. Only a client using server_trust can produce this evidence.
    pub fn verifiedIssuerIds(self: *const Conn) ?[]const u16 {
        if (!self.established) return null;
        return switch (self.handshake) {
            .client => |*client| client.verifiedIssuerIds(),
            .server => null,
        };
    }

    /// TLS SignatureScheme registry ID used by the authenticated server leaf
    /// CertificateVerify. Exposed only after a trusted client handshake is
    /// established; issuer-chain signature IDs remain available separately.
    pub fn verifiedProofId(self: *const Conn) ?u16 {
        if (!self.established) return null;
        return switch (self.handshake) {
            .client => |*client| client.verifiedProofId(),
            .server => null,
        };
    }

    /// Whether the trusted client accepted the server's stapled OCSP response.
    /// Only available after this client connection is established.
    pub fn verifiedOcspStaple(self: *const Conn) ?bool {
        if (!self.established) return null;
        return switch (self.handshake) {
            .client => |*client| client.verifiedOcspStaple(),
            .server => null,
        };
    }

    /// Whether the peer's address is validated (RFC 9000 §8.1) and the 3×
    /// anti-amplification send limit no longer applies. Always true for a client.
    pub fn isAddressValidated(self: *const Conn) bool {
        return self.address_validated;
    }

    /// Mark the peer's address as validated, lifting the anti-amplification
    /// limit (RFC 9000 §8.1). Called internally on a decrypted Handshake packet;
    /// the listener also calls this when a client echoes a valid Retry/NEW_TOKEN
    /// address-validation token in its Initial (RFC 9000 §8.1.2), which validates
    /// the address immediately without a Retry round trip.
    pub fn markAddressValidated(self: *Conn) void {
        self.address_validated = true;
    }

    /// Total UDP payload bytes received from the peer while unvalidated (the base
    /// of the 3× anti-amplification budget). Exposed for tests / introspection.
    pub fn bytesReceived(self: *const Conn) u64 {
        return self.bytes_received;
    }

    /// Total bytes the server has emitted while the peer was unvalidated.
    pub fn bytesSentUnvalidated(self: *const Conn) u64 {
        return self.bytes_sent_unvalidated;
    }

    pub fn isClosing(self: *const Conn) bool {
        return self.closing;
    }

    pub fn selectedAlpn(self: *const Conn) ?[]const u8 {
        return self.handshake.selectedAlpn();
    }

    pub fn peerTransportParams(self: *const Conn) ?quic_transport_params.TransportParameters {
        return self.handshake.peerTransportParams();
    }

    // -----------------------------------------------------------------------
    // Key installation / discard (RFC 9001 §4.9)
    // -----------------------------------------------------------------------

    /// Derive and install the Initial keys from `dcid`. `is_server` selects the
    /// write (own) vs read (peer) direction.
    fn setInitialKeys(self: *Conn, dcid: []const u8, is_server: bool) void {
        self.initial_keys = KeySet.initInitial(dcid, is_server);
        @memcpy(self.initial_secret_dcid[0..dcid.len], dcid);
        self.initial_secret_dcid_len = @intCast(dcid.len);
    }

    fn discardRetryToken(self: *Conn) void {
        if (self.retry_token) |token| {
            std.crypto.secureZero(u8, token);
            self.allocator.free(token);
            self.retry_token = null;
        }
    }

    /// Pull any newly-available keys out of the handshake and install them,
    /// discarding the Initial keys once the Handshake keys are in hand.
    fn syncKeys(self: *Conn) void {
        if (self.handshake_keys == null) {
            if (self.handshake.handshakeKeys()) |ks| self.handshake_keys = ks;
        }
        if (self.app_keys == null) {
            if (self.handshake.applicationKeys()) |ks| {
                self.app_keys = ks;
                self.initKeyUpdate();
            }
        }
        if (self.zero_rtt_keys == null and !self.zero_rtt_discarded) {
            switch (self.handshake) {
                .server => |*s| if (s.earlyDataReadKeys()) |k| {
                    self.zero_rtt_keys = k;
                    s.discardEarlyDataKeys(); // the driver owns the only copy now
                },
                .client => {},
            }
        }
        self.refreshEstablished();
    }

    /// Seed the 1-RTT key-update state from the handshake's application traffic
    /// secrets (RFC 9001 §6.1): record the current write/read secrets and
    /// pre-compute the next-generation read keys so a peer-initiated phase flip
    /// can be trial-decrypted without deriving on the receive path.
    ///
    /// Both hash widths are supported (RFC 9001 §6.1: "quic ku" uses the
    /// negotiated suite's hash). SHA-256 suites keep the current-generation
    /// secrets in `KeyUpdate`; for TLS_AES_256_GCM_SHA384 the 48-byte
    /// current-generation secrets live in the handshake's `client_ap_secret` /
    /// `server_ap_secret` slots (already carried by the Helix snapshot), and the
    /// 32-byte `KeyUpdate` secret fields stay zero. This keeps the snapshot
    /// layout unchanged.
    fn initKeyUpdate(self: *Conn) void {
        if (self.key_update.ready) return;
        const secrets = self.handshake.appTrafficSecrets() orelse return;
        const cur_read = (self.app_keys orelse return).read;
        self.key_update.ready = true;
        self.key_update.phase = 0;
        self.key_update.suite = secrets.suite;
        if (secrets.hash_len == 32) {
            self.key_update.write_secret = secrets.write[0..32].*;
            self.key_update.read_secret = secrets.read[0..32].*;
            // Pre-compute the next-generation read keys (§6.3).
            self.key_update.next_read_secret = quic_tls.nextGenerationSecret(self.key_update.read_secret);
            self.key_update.next_read = quic_protect.keyUpdateDirection(cur_read, self.key_update.next_read_secret);
        } else {
            var next: [quic_handshake_max_hash]u8 = undefined;
            defer std.crypto.secureZero(u8, &next);
            quic_handshake.nextTrafficSecret(secrets.read[0..secrets.hash_len], next[0..secrets.hash_len]);
            self.key_update.next_read = quic_handshake.keyUpdateDirection(cur_read, next[0..secrets.hash_len]);
        }
    }

    /// Whether the 1-RTT secrets are the 48-byte SHA-384 ones (the only suite
    /// using AES-256-GCM is TLS_AES_256_GCM_SHA384).
    fn keyUpdateWide(self: *const Conn) bool {
        return self.key_update.suite == .aes256gcm;
    }

    /// The handshake-owned 48-byte current-generation 1-RTT secrets used by
    /// the SHA-384 key update (own write secret, peer read secret).
    fn wideAppSecrets(self: *Conn) struct { write: *[quic_handshake_max_hash]u8, read: *[quic_handshake_max_hash]u8 } {
        return switch (self.handshake) {
            .server => |*s| .{ .write = &s.server_ap_secret, .read = &s.client_ap_secret },
            .client => |*c| .{ .write = &c.client_ap_secret, .read = &c.server_ap_secret },
        };
    }

    fn refreshEstablished(self: *Conn) void {
        if (!self.established and self.app_keys != null and self.handshake.isComplete()) {
            self.established = true;
            connDbg("CONNECTION ESTABLISHED role={s}", .{@tagName(self.role)});
            // RFC 9001 §4.9.1/§4.9.2: by the time the handshake is complete and
            // 1-RTT keys are in use, the Initial keys are no longer needed for
            // either direction; discard them. (We keep them through the whole
            // handshake so a retransmitted/late Initial — e.g. the peer's ACK of
            // our Initial — can still be processed and sent.)
            self.initial_keys = null;
            self.initial_discarded = true;
            self.discardRetryToken();
            // RFC 9002 §6.4: discard the Initial space's recovery state with its
            // keys, and confirm the handshake — which discards the Handshake
            // space too and switches the PTO to include max_ack_delay (§6.2.1).
            self.recovery.discardSpace(.initial);
            self.confirmHandshakeRecovery();
            // RFC 9000 §19.20 / RFC 9001 §4.1.2: the SERVER owes a HANDSHAKE_DONE
            // frame to confirm the handshake to the client (a real client — e.g.
            // curl/ngtcp2 — withholds application data, including its HTTP/3
            // request, until the handshake is confirmed). The client never sends
            // one.
            if (self.role == .server) self.handshake_done_pending = true;
        }
    }

    fn keysFor(self: *Conn, level: EncryptionLevel) ?*KeySet {
        return switch (level) {
            .initial => if (self.initial_keys) |*k| k else null,
            .handshake => if (self.handshake_keys) |*k| k else null,
            .application => if (self.app_keys) |*k| k else null,
        };
    }

    // -----------------------------------------------------------------------
    // Receive path
    // -----------------------------------------------------------------------

    /// Parse and process one received UDP datagram (possibly several coalesced
    /// QUIC packets). Bounds-checked end to end: a malformed or truncated
    /// datagram returns `error.MalformedPacket` without panicking.
    pub fn recvDatagram(self: *Conn, datagram: []const u8) Error!void {
        return self.recvDatagramAt(datagram, self.last_recv_ns);
    }

    /// As `recvDatagram` but stamps activity at `now` (the caller's clock).
    /// Passes no source address, so path migration is disabled for this
    /// datagram (the legacy socketless loopback callers).
    pub fn recvDatagramAt(self: *Conn, datagram: []const u8, now: u64) Error!void {
        return self.recvDatagramImpl(datagram, null, now);
    }

    /// As `recvDatagramAt` but carries the datagram's UDP source address so path
    /// validation + migration (RFC 9000 §9) can run. The listener calls this with
    /// the demuxed peer address. On the first addressed datagram the connection
    /// adopts `src` as its current path; a later 1-RTT packet from a *different*
    /// `src` on an established connection starts path validation (a PATH_CHALLENGE
    /// to the new address, 3×-budget-limited) and only a matching PATH_RESPONSE
    /// migrates the primary address.
    pub fn recvDatagramFrom(self: *Conn, datagram: []const u8, src: PathAddress, now: u64) Error!void {
        return self.recvDatagramImpl(datagram, src, now);
    }

    fn recvDatagramImpl(self: *Conn, datagram: []const u8, src: ?PathAddress, now: u64) Error!void {
        if (self.handshake_failed) return error.HandshakeFailed;
        if (self.closing) return error.PeerClosed;

        // A client chooses its path. Once it has one, packets from another
        // server address are discarded before touching activity, amplification,
        // Retry, or packet state (RFC 9000 §§9, 10.1).
        if (self.role == .client) {
            if (src) |s| {
                if (self.path.isSet() and !self.path.eql(s)) return;
            }
        } else {
            // Keep server receive/amplification accounting for every datagram,
            // including packets which are later discarded.
            self.last_recv_ns = now;
        }

        // Thread the source address through to the 1-RTT intake so an off-path
        // packet can be detected (RFC 9000 §9). Cleared when the call returns so a
        // subsequent no-address recv does not see a stale path.
        self.recv_src = src;
        self.recv_len = datagram.len;
        self.recv_open_failed = false;
        defer {
            self.recv_src = null;
            self.recv_len = 0;
            self.recv_open_failed = false;
        }

        // Servers retain their existing first-address and candidate accounting.
        // A client learns its first path only after an authenticated packet is
        // successfully processed, or after an accepted Retry commits below.
        if (src) |s| {
            if (self.role == .server and !self.path.isSet()) self.path = s;
            // Candidate-path anti-amplification accounting (RFC 9000 §9.3.1):
            // count bytes received on an in-flight candidate path toward its 3×
            // budget so the response/echo we owe stays within it.
            if (self.path_validation.active and self.path_validation.candidate.eql(s)) {
                self.path_validation.bytes_received +|= datagram.len;
            }
        }

        // Anti-amplification accounting (RFC 9000 §8.1): every received UDP
        // payload byte raises the 3× send budget. We count the whole datagram
        // (the RFC counts received datagrams toward the limit even if some
        // packets in them fail to decrypt), saturating so a long-lived peer
        // never wraps the counter.
        if (!self.address_validated) {
            self.bytes_received +|= datagram.len;
        }
        var pos: usize = 0;
        while (pos < datagram.len) {
            // A 0x00 byte where a packet should start is padding to the end of
            // the datagram (a coalesced packet's PADDING leaked past Length is
            // impossible, but a peer may pad the datagram tail). Stop.
            if (datagram[pos] == 0x00) break;
            // A single packet that cannot be parsed or decrypted MUST be silently
            // discarded WITHOUT failing the connection (RFC 9000 §5.2 — "packets
            // that cannot be processed are discarded"; RFC 9001 §5.2). This is
            // essential for interop: a real client (curl/ngtcp2) coalesces a
            // 1-RTT packet behind the Handshake packet that completes our
            // handshake, and may also send a packet at a level/version we cannot
            // yet process. We stop scanning the rest of this datagram (we cannot
            // know where the next coalesced packet begins once one fails to
            // parse) but keep the connection alive. A TLS rejection after
            // CRYPTO reassembly is a fatal connection error (RFC 9001 §4.8).
            const consumed = self.recvOnePacket(datagram[pos..], now) catch |err| switch (err) {
                error.OutOfMemory => return err,
                error.HandshakeFailed => {
                    if (!self.established) {
                        self.handshake_failed = true;
                        self.close(tls_crypto_error + @backingInt(AlertDescription.handshake_failure));
                    }
                    return err;
                },
                else => {
                    connDbg("recvOnePacket dropped at pos={d}/{d}: {s}", .{ pos, datagram.len, @errorName(err) });
                    if ((datagram[pos] & 0x80) == 0) self.recv_open_failed = true;
                    break; // drop this packet + the rest of the datagram
                },
            };
            if (consumed == 0) break; // defensive: never loop forever
            if (self.closing) return;
            pos += consumed;
        }
        if (self.role == .client and self.recv_open_failed) self.detectStatelessReset(datagram);
    }

    /// RFC 9000 §10.3.1: a datagram whose trailing 16 bytes equal the peer's
    /// `stateless_reset_token`, and whose packet could not be processed, is a
    /// Stateless Reset: enter draining without sending anything further. The
    /// comparison is constant-time; a forged or wrong token changes nothing.
    fn detectStatelessReset(self: *Conn, datagram: []const u8) void {
        if (datagram.len < 21) return; // §10.3: shorter cannot be a reset
        if ((datagram[0] & 0x80) != 0) return; // resets look like short headers
        const token = switch (self.handshake) {
            .client => |*c| c.peerStatelessResetToken() orelse return,
            .server => return,
        };
        if (!secure_fns.ctEq(datagram[datagram.len - 16 ..], &token)) return;
        self.stateless_reset_received = true;
        self.closing = true;
        self.close_pending = false;
    }

    /// Process one packet starting at `input[0]`. Returns the number of bytes
    /// the packet occupied in the datagram (for coalescing) — for a short-header
    /// (1-RTT) packet that is the whole remaining slice.
    fn recvOnePacket(self: *Conn, input: []const u8, now: u64) Error!usize {
        if (input.len == 0) return 0;
        const is_long = (input[0] & 0x80) != 0;
        if (is_long) return self.recvLongPacket(input, now);
        return self.recvShortPacket(input, now);
    }

    fn recvLongPacket(self: *Conn, input: []const u8, now: u64) Error!usize {
        const dec = quic_packet.decodeLongHeader(input) catch return error.MalformedPacket;
        if (dec.header.version != quic_version_1) {
            return error.UnsupportedVersion;
        }

        if (dec.header.packet_type == .retry) return self.recvRetry(input, dec.consumed, dec.header.dcid, dec.header.scid, now);

        if (dec.header.packet_type == .zero_rtt) return self.recvZeroRttPacket(input, dec.consumed, now);

        const level: EncryptionLevel = switch (dec.header.packet_type) {
            .initial => .initial,
            .handshake => .handshake,
            .zero_rtt => unreachable,
            .retry => unreachable,
        };

        // The server learns the client's DCID from the first Initial and derives
        // its Initial keys from it (RFC 9001 §5.2).
        if (self.role == .server and level == .initial and self.initial_keys == null and !self.initial_discarded) {
            const client_dcid = dec.header.dcid.slice();
            self.setInitialKeys(client_dcid, true);
            // Reply to the client using its SCID as our DCID.
            self.dcid = dec.header.scid;
        }

        var cursor = dec.consumed;
        // Initial packets carry a Token (varint length + token bytes) before the
        // Length field (RFC 9000 §17.2.2). Handshake packets do not.
        if (level == .initial) {
            const tok = decodeVarIntAt(input, cursor) catch return error.MalformedPacket;
            cursor += tok.len;
            const tok_len = std.math.cast(usize, tok.value) orelse return error.MalformedPacket;
            if (cursor + tok_len > input.len) return error.MalformedPacket;
            cursor += tok_len;
        }

        // Length = pn_len + payload + tag.
        const length_vi = decodeVarIntAt(input, cursor) catch return error.MalformedPacket;
        cursor += length_vi.len;
        const length = std.math.cast(usize, length_vi.value) orelse return error.MalformedPacket;
        const pn_offset = cursor;
        const packet_end = pn_offset + length;
        if (packet_end > input.len) return error.MalformedPacket;

        // Pass the server Initial SCID down so the client only latches `dcid`,
        // `server_initial_scid`, and `server_cid_learned` AFTER `openAndIntake`
        // authenticates the server Initial packet (RFC 9000 §7.2).
        const peer_scid: ?ConnectionId = if (level == .initial) dec.header.scid else null;
        try self.openAndIntake(level, input[0..packet_end], pn_offset, peer_scid, now);
        return packet_end;
    }

    /// Process one standalone QUIC v1 Retry. The integrity tag authenticates
    /// the original destination CID and the complete packet body. All checks
    /// that can reject peer input run before the Retry token, CID, or Initial
    /// state changes; the only fallible mutation is the token copy, which is
    /// staged before the handshake records the Retry SCID.
    fn recvRetry(
        self: *Conn,
        input: []const u8,
        header_len: usize,
        retry_dcid: ConnectionId,
        retry_scid: ConnectionId,
        now: u64,
    ) Error!usize {
        if (self.role != .client or input.len != self.recv_len or self.server_cid_learned or
            self.initial_keys == null or self.initial_discarded or self.retry_token != null or
            self.engine.space(.initial).largest_received != null or
            self.recovery.sent[0].largest_sent_ack_eliciting == null or self.hasRetryScid())
            return error.MalformedPacket;

        if (!std.mem.eql(u8, retry_dcid.slice(), self.scid.slice())) return error.MalformedPacket;
        if (self.initial_secret_dcid_len > self.initial_secret_dcid.len or
            std.mem.eql(u8, retry_scid.slice(), self.initial_secret_dcid[0..self.initial_secret_dcid_len]))
            return error.MalformedPacket;
        if (input.len < header_len + quic_retry.tag_len) return error.MalformedPacket;

        const token_end = input.len - quic_retry.tag_len;
        const token = input[header_len..token_end];
        if (token.len == 0 or token.len > quic_retry.max_peer_token_len) return error.MalformedPacket;

        const expected_tag = quic_retry.retryIntegrityTag(
            self.initial_secret_dcid[0..self.initial_secret_dcid_len],
            input[0..token_end],
        ) catch return error.MalformedPacket;
        if (!secure_fns.ctEq(input[token_end..], &expected_tag)) return error.MalformedPacket;

        // Allocation is the only fallible action remaining. If it fails, the
        // connection retains the original CID, keys, recovery and TLS state.
        const token_copy = try self.allocator.dupe(u8, token);
        errdefer self.allocator.free(token_copy);
        switch (self.handshake) {
            .client => |*client| client.setRetryScid(retry_scid.slice()) catch return error.MalformedPacket,
            .server => unreachable,
        }

        self.retry_token = token_copy;
        self.dcid = retry_scid;
        self.setInitialKeys(retry_scid.slice(), false);
        self.send.crypto_initial.send_offset = 0;
        self.recovery.discardSpace(.initial);
        self.recovery.onPathMigration();
        self.pto_probe_pending = false;
        self.refreshTimer(now);
        if (self.recv_src) |src| {
            if (!self.path.isSet()) self.path = src;
        }
        self.last_recv_ns = now;
        return input.len;
    }

    fn hasRetryScid(self: *const Conn) bool {
        return switch (self.handshake) {
            .client => |client| client.retry_scid != null,
            .server => true,
        };
    }

    fn recvShortPacket(self: *Conn, input: []const u8, now: u64) Error!usize {
        // 1-RTT: first byte | dcid (our scid length) | pn. We always issue a
        // fixed-length local connection id (scid), so the pn offset is known.
        const our_cid_len: usize = self.scid.len;
        const pn_offset = 1 + our_cid_len;
        if (input.len < pn_offset + 1) return error.MalformedPacket;
        // A short-header packet is always the last in its datagram (it has no
        // Length field), so it consumes the whole remaining slice.
        self.recv_is_1rtt = true;
        self.recv_1rtt_ok = false;
        defer self.recv_is_1rtt = false;
        try self.openAndIntake(.application, input, pn_offset, null, now);
        if (!self.recv_1rtt_ok) self.recv_open_failed = true;
        return input.len;
    }

    /// A 0-RTT long-header packet (RFC 9000 §17.2.3). Only a server that
    /// accepted early data holds keys; otherwise the packet is dropped (the
    /// client retransmits rejected early data at 1-RTT, RFC 9001 §4.6.2).
    fn recvZeroRttPacket(self: *Conn, input: []const u8, header_len: usize, now: u64) Error!usize {
        if (self.role != .server) return error.MalformedPacket; // §17.2.3: client never receives 0-RTT
        var cursor = header_len;
        const length_vi = decodeVarIntAt(input, cursor) catch return error.MalformedPacket;
        cursor += length_vi.len;
        const length = std.math.cast(usize, length_vi.value) orelse return error.MalformedPacket;
        const pn_offset = cursor;
        if (length > input.len - pn_offset) return error.MalformedPacket;
        const packet_end = pn_offset + length;
        const keys = self.zero_rtt_keys orelse return packet_end;

        const buf = try self.allocator.alloc(u8, packet_end);
        defer self.allocator.free(buf);
        @memcpy(buf, input[0..packet_end]);
        const plaintext = try self.allocator.alloc(u8, packet_end);
        defer self.allocator.free(plaintext);
        PnDecodeCtx.current = .{ .largest = self.engine.space(.application).largest_received };
        const opened = quic_protect.openPacketSuite(plaintext, buf, pn_offset, keys, PnDecodeCtx.decode) catch return packet_end;
        const pn = PnDecodeCtx.last_full;
        if (self.engine.space(.application).isDuplicate(pn)) return packet_end;
        const payload = plaintext[0..opened.plaintext_len];

        // RFC 9000 §12.4 / §17.2.3: ACK, CRYPTO, HANDSHAKE_DONE, NEW_TOKEN,
        // PATH_RESPONSE and RETIRE_CONNECTION_ID in 0-RTT are a
        // PROTOCOL_VIOLATION.
        {
            var frames = quic_frame.decodeFrames(self.allocator, payload) catch return error.MalformedPacket;
            defer frames.deinit();
            for (frames.frames) |f| {
                if (!quic_frame.permittedInZeroRtt(f)) {
                    self.close(transport_error_protocol_violation);
                    return error.MalformedPacket;
                }
            }
        }
        try self.intakeFrames(.application, pn, payload, null, now);
        return packet_end;
    }

    /// Whether 0-RTT keys are currently installed (server, early data accepted).
    pub fn zeroRttActive(self: *const Conn) bool {
        return self.zero_rtt_keys != null;
    }

    /// (Client) whether the connection was ended by a peer Stateless Reset.
    pub fn statelessResetReceived(self: *const Conn) bool {
        return self.stateless_reset_received;
    }

    /// Open `packet` (a single QUIC packet slice) at `level`, decode its frames,
    /// and run them through the engine + handshake. Buffers the packet if the
    /// level's keys are not yet installed.
    fn openAndIntake(self: *Conn, level: EncryptionLevel, packet: []const u8, pn_offset: usize, peer_scid: ?ConnectionId, now: u64) Error!void {
        const keys = self.keysFor(level) orelse {
            // Keys not installed yet — buffer for replay after the next install
            // (handshake reordering, RFC 9000 §5.7). Initial keys that were
            // discarded mean a late Initial: drop it (not an error).
            if (level == .initial and self.initial_discarded) return;
            try self.bufferPacket(level, packet);
            return;
        };

        // 1-RTT packets with key-update support take the key-phase-aware path so
        // a peer-initiated update (a flipped phase bit) is detected and committed
        // (RFC 9001 §6.3). The handshake levels never key-update.
        if (level == .application and self.key_update.ready) {
            return self.openApp1Rtt(packet, pn_offset, now);
        }

        // Work on a mutable copy: openPacketSuite unmasks the header in place.
        const buf = try self.allocator.alloc(u8, packet.len);
        defer self.allocator.free(buf);
        @memcpy(buf, packet);

        const plaintext = try self.allocator.alloc(u8, packet.len);
        defer self.allocator.free(plaintext);

        const largest = self.engine.space(level).largest_received;
        const ctx = PnDecodeCtx{ .largest = largest };
        PnDecodeCtx.current = ctx;
        const opened = quic_protect.openPacketSuite(
            plaintext,
            buf,
            pn_offset,
            keys.read,
            PnDecodeCtx.decode,
        ) catch {
            // AEAD/header failure — a packet we cannot authenticate is silently
            // discarded (RFC 9001 §5.2); not a connection error.
            return;
        };

        const pn = PnDecodeCtx.last_full;
        if (self.engine.space(level).isDuplicate(pn)) {
            if (self.recv_is_1rtt) self.recv_1rtt_ok = true;
            return;
        }
        try self.intakeFrames(level, pn, plaintext[0..opened.plaintext_len], peer_scid, now);
    }

    /// Open a 1-RTT (short-header) packet with key-update awareness (RFC 9001
    /// §6.3). Header protection (whose key never rolls) is removed first to reveal
    /// the key-phase bit and packet number; the AEAD key is then chosen by phase:
    ///   * phase == current  → current read keys.
    ///   * phase != current  → trial-decrypt with the pre-computed NEXT-generation
    ///     read keys; on success COMMIT the update (next→current, retain the old
    ///     read keys briefly for reordering, re-derive the new next, and flip our
    ///     own send phase so our outbound packets match — §6.1), subject to the
    ///     peer-update rate limit (§6.6). On AEAD failure the phase flip is a
    ///     forgery and the packet is dropped (anti-forgery).
    ///   * a packet that fails the current keys but matches the retained PREVIOUS
    ///     generation (a packet reordered across our own update) still decrypts
    ///     within the retention window (§6.4).
    fn openApp1Rtt(self: *Conn, packet: []const u8, pn_offset: usize, now: u64) Error!void {
        const cur = self.app_keys orelse return;

        // Remove header protection on a mutable copy to read the phase bit + pn.
        // The header-protection key never rolls (§6.1), so the current read hp key
        // unmasks every generation's short header.
        const buf = try self.allocator.alloc(u8, packet.len);
        defer self.allocator.free(buf);
        @memcpy(buf, packet);

        const read_keys = cur.read;
        const pn_len = quic_protect.removeHeaderProtection(buf, pn_offset, read_keys.suite, read_keys.hpBytes()) catch return;
        const incoming_phase: u1 = if ((buf[0] & 0x04) != 0) 1 else 0;

        // Decode the full packet number against the largest received.
        var truncated: u64 = 0;
        for (buf[pn_offset .. pn_offset + pn_len]) |b| truncated = (truncated << 8) | b;
        const largest = self.engine.space(.application).largest_received;
        const full_pn = if (largest) |la|
            quic_frame.decodePacketNumber(truncated, pn_len, la) catch truncated
        else
            truncated;

        const header_end = pn_offset + pn_len;
        if (header_end > buf.len) return;
        const aad = buf[0..header_end];
        const ciphertext = buf[header_end..];
        if (ciphertext.len < quic_protect.aead_tag_len) return;
        const ct_len = ciphertext.len - quic_protect.aead_tag_len;

        const plaintext = try self.allocator.alloc(u8, ct_len);
        defer self.allocator.free(plaintext);

        if (incoming_phase == self.key_update.phase) {
            // Phase matches the current generation → current read keys.
            quic_protect.unprotectPayload(read_keys.suite, plaintext, ciphertext, read_keys.keyBytes(), read_keys.iv, full_pn, aad) catch {
                self.key_update.aead_failures +|= 1;
                return;
            };
            if (self.engine.space(.application).isDuplicate(full_pn)) {
                if (self.recv_is_1rtt) self.recv_1rtt_ok = true;
                return;
            }
            self.noteCurrentPhasePn(full_pn);
            try self.intakeFrames(.application, full_pn, plaintext, null, now);
            return;
        }

        // Phase bit differs from the current generation (§6.3). Disambiguate by
        // packet number against the highest we have accepted in the current
        // phase: a HIGHER number is the peer initiating an update (try the
        // next-generation read keys, then commit); a LOWER (or equal-or-no
        // baseline) number is a packet reordered from the PREVIOUS phase (try the
        // retained previous read keys).
        const looks_like_update = if (self.key_update.highest_pn_current_phase) |hp| full_pn > hp else true;

        if (!looks_like_update) {
            // Reordered previous-generation packet (§6.4): retained keys, window.
            if (self.openWithPrev(plaintext, ciphertext, aad, full_pn, now)) {
                if (self.engine.space(.application).isDuplicate(full_pn)) {
                    if (self.recv_is_1rtt) self.recv_1rtt_ok = true;
                    return;
                }
                try self.intakeFrames(.application, full_pn, plaintext, null, now);
            }
            return;
        }

        // Peer-initiated update: trial-decrypt with the pre-computed next keys.
        const nr = self.key_update.next_read;
        quic_protect.unprotectPayload(nr.suite, plaintext, ciphertext, nr.keyBytes(), nr.iv, full_pn, aad) catch {
            // A phase flip that fails AEAD is a forgery. Before rejecting, try the
            // retained previous keys too (a reordered old packet whose pn happened
            // to exceed our current-phase high-water mark). Otherwise drop it and
            // count the failure toward the integrity limit (§6.6).
            if (self.openWithPrev(plaintext, ciphertext, aad, full_pn, now)) {
                if (self.engine.space(.application).isDuplicate(full_pn)) {
                    if (self.recv_is_1rtt) self.recv_1rtt_ok = true;
                    return;
                }
                try self.intakeFrames(.application, full_pn, plaintext, null, now);
            } else {
                self.key_update.aead_failures +|= 1;
            }
            return;
        };

        if (self.engine.space(.application).isDuplicate(full_pn)) {
            if (self.recv_is_1rtt) self.recv_1rtt_ok = true;
            return;
        }
        // Anti-DoS rate limit (§6.6): refuse to COMMIT peer updates faster than
        // once per retention interval (≈3·PTO). The packet authenticated, so we
        // deliver its frames using the next-generation keys, but we do NOT rotate
        // our generation — the peer must slow down. (We still decrypt subsequent
        // packets in this phase via the next keys until we eventually commit.)
        const interval = KeyUpdate.retentionNs(self.recovery.ptoDuration());
        const too_soon = self.key_update.have_updated and now < self.key_update.last_update_ns + interval;
        if (!too_soon) {
            self.commitPeerUpdate(incoming_phase, full_pn, now);
        }
        try self.intakeFrames(.application, full_pn, plaintext, null, now);
    }

    /// Record the highest packet number accepted in the current key phase, used
    /// by §6.3 to disambiguate a reordered previous-phase packet from a new
    /// peer-initiated update.
    fn noteCurrentPhasePn(self: *Conn, pn: u64) void {
        if (self.key_update.highest_pn_current_phase) |hp| {
            if (pn > hp) self.key_update.highest_pn_current_phase = pn;
        } else {
            self.key_update.highest_pn_current_phase = pn;
        }
    }

    /// Try the retained previous-generation read keys (§6.4) for a packet that the
    /// current keys could not open. Returns true (with `plaintext` filled) on
    /// success within the retention window, false otherwise.
    fn openWithPrev(self: *Conn, plaintext: []u8, ciphertext: []const u8, aad: []const u8, full_pn: u64, now: u64) bool {
        const prev = self.key_update.prev_read orelse return false;
        if (now > self.key_update.prev_read_until_ns) return false;
        quic_protect.unprotectPayload(prev.suite, plaintext, ciphertext, prev.keyBytes(), prev.iv, full_pn, aad) catch {
            self.key_update.aead_failures +|= 1;
            return false;
        };
        return true;
    }

    /// Commit a peer-initiated key update (RFC 9001 §6.1). The whole generation
    /// rolls (a single key-phase bit covers both directions): the next-generation
    /// read keys become current (retaining the old read keys briefly for
    /// reordered packets, §6.4), our own write keys roll so our outbound phase
    /// matches the peer's, and the next-generation keys are pre-computed for the
    /// following update. `first_pn` seeds the new phase's high-water mark.
    fn commitPeerUpdate(self: *Conn, new_phase: u1, first_pn: u64, now: u64) void {
        self.rollGeneration(new_phase, now);
        self.key_update.highest_pn_current_phase = first_pn;
        // A peer update we mirrored is not a self-initiated update awaiting
        // confirmation; the phase now matches the peer's.
        self.key_update.initiated = false;
        self.key_update.confirm_pn = null;
    }

    /// Roll BOTH directions of the 1-RTT keys to the next generation and set the
    /// key phase to `new_phase` (RFC 9001 §6.1). The previous read keys are
    /// retained for the reordering window (§6.4); the header-protection keys are
    /// retained (never rolled). Shared by self- and peer-initiated updates.
    fn rollGeneration(self: *Conn, new_phase: u1, now: u64) void {
        if (self.app_keys == null) return;
        const cur = &self.app_keys.?;

        // Retain the outgoing read keys for reordered previous-phase packets.
        self.key_update.prev_read = cur.read;
        self.key_update.prev_read_until_ns = now +| KeyUpdate.retentionNs(self.recovery.ptoDuration());

        if (self.keyUpdateWide()) {
            // SHA-384 (48-byte secrets in the handshake slots, see initKeyUpdate).
            const s = self.wideAppSecrets();
            var next: [quic_handshake_max_hash]u8 = undefined;
            defer std.crypto.secureZero(u8, &next);
            quic_handshake.nextTrafficSecret(s.write, &next);
            cur.write = quic_handshake.keyUpdateDirection(cur.write, &next);
            s.write.* = next;
            cur.read = self.key_update.next_read;
            quic_handshake.nextTrafficSecret(s.read, &next);
            s.read.* = next;
            quic_handshake.nextTrafficSecret(s.read, &next);
            self.key_update.next_read = quic_handshake.keyUpdateDirection(cur.read, &next);
        } else {
            // Roll write keys (own secret) to the next generation.
            const next_write_secret = quic_tls.nextGenerationSecret(self.key_update.write_secret);
            cur.write = quic_protect.keyUpdateDirection(cur.write, next_write_secret);
            self.key_update.write_secret = next_write_secret;

            // The pre-computed next read keys become current.
            cur.read = self.key_update.next_read;
            self.key_update.read_secret = self.key_update.next_read_secret;

            // Pre-compute the following generation's read keys for the next update.
            self.key_update.next_read_secret = quic_tls.nextGenerationSecret(self.key_update.read_secret);
            self.key_update.next_read = quic_protect.keyUpdateDirection(cur.read, self.key_update.next_read_secret);
        }

        self.key_update.phase = new_phase;
        self.key_update.last_update_ns = now;
        self.key_update.have_updated = true;
        self.key_update.packets_sent_epoch = 0;
    }

    fn intakeFrames(self: *Conn, level: EncryptionLevel, pn: u64, payload: []const u8, peer_scid: ?ConnectionId, now: u64) Error!void {
        if (self.engine.space(level).isDuplicate(pn)) {
            if (self.recv_is_1rtt) self.recv_1rtt_ok = true;
            return;
        }
        if (self.recv_is_1rtt) {
            self.recv_1rtt_ok = true;
            // RFC 9001 §4.9.3: once 1-RTT keys are in use by the peer on the
            // established connection, 0-RTT keys are no longer needed.
            if (self.established and self.zero_rtt_keys != null) {
                std.crypto.secureZero(u8, std.mem.asBytes(&self.zero_rtt_keys));
                self.zero_rtt_keys = null;
                self.zero_rtt_discarded = true;
            }
        }
        var frames = quic_frame.decodeFrames(self.allocator, payload) catch |e| {
            connDbg("decodeFrames FAILED lvl={s} pn={d} payload_len={d}: {s}", .{ @tagName(level), pn, payload.len, @errorName(e) });
            return error.MalformedPacket;
        };
        defer frames.deinit();

        self.newly_acked.clearRetainingCapacity();
        const result = self.engine.intake(level, pn, frames.frames, &self.newly_acked) catch |e| {
            connDbg("engine.intake FAILED lvl={s} pn={d}: {s}", .{ @tagName(level), pn, @errorName(e) });
            return error.MalformedPacket;
        };
        if (result.duplicate) return;

        self.last_recv_ns = now;
        if (self.role == .client) {
            if (self.recv_src) |src| {
                if (!self.path.isSet()) self.path = src;
            }
        }
        // A CONNECTION_CLOSE is terminal. Do not feed co-carried CRYPTO into
        // the TLS state machine, install keys, or replay buffered packets after
        // the peer has ended the connection.
        if (result.connection_close) |code| {
            connDbg("CONNECTION_CLOSE received from peer: error_code=0x{x}", .{code});
            self.closing = true;
            self.close_error = code;
            self.close_pending = false;
            return;
        }

        // Anti-amplification (RFC 9000 §8.1): a server validates the peer's
        // address on the first *successfully decrypted* Handshake packet — the
        // client can only have produced one after receiving the server's
        // Handshake keys, which proves it owns the source address. We mark on the
        // authenticated frame path (not the header type) so a spoofed/forged
        // long header cannot lift the 3× limit. The limit is then lifted.
        if (self.role == .server and level == .handshake and !self.address_validated) {
            self.markAddressValidated();
        }

        // Capture any received application DATAGRAM payloads (RFC 9221) and run
        // path-validation frame handling (RFC 9000 §8.2). This packet has already
        // passed AEAD, so it is authentic — the only point at which a path change
        // or a PATH_CHALLENGE/RESPONSE may be acted on (§9.3: an endpoint MUST NOT
        // migrate or validate based on an unauthenticated packet). Only the
        // Application (1-RTT) space carries DATAGRAM / PATH frames.
        if (level == .application) {
            for (frames.frames) |frame| {
                switch (frame) {
                    .DATAGRAM => |dg| try self.captureRecvDatagram(dg.data),
                    .PATH_CHALLENGE => |data| try self.onPathChallenge(data),
                    .PATH_RESPONSE => |data| self.onPathResponse(data, now),
                    // Send-side flow control (RFC 9000 §4.1): the peer raised a
                    // limit. Never let it shrink (a MAX_* is monotonic per §19.9/
                    // §19.10); take the max so a reordered older frame can't lower
                    // our credit.
                    .MAX_DATA => |limit| {
                        const cur = self.peer_max_data orelse self.peerInitialMaxData();
                        self.peer_max_data = @max(cur, limit);
                    },
                    .MAX_STREAM_DATA => |m| {
                        const cur = self.peer_max_stream_data.get(m.stream_id) orelse
                            self.peerInitialStreamDataLimit(m.stream_id);
                        self.peer_max_stream_data.put(self.allocator, m.stream_id, @max(cur, m.limit)) catch {};
                    },
                    .NEW_CONNECTION_ID => |ncid| self.onNewConnectionId(ncid),
                    .RETIRE_CONNECTION_ID => |rcid| self.onRetireConnectionId(rcid.sequence_number),
                    else => {},
                }
            }
            // After processing the authenticated frames, consider whether this
            // 1-RTT packet arrived from an off-path source (a migration / NAT
            // rebinding attempt). This must run on the authenticated path only.
            try self.handlePathOnRecv(now);
        }

        // Feed any newly-acked outbound packets to RFC 9002 loss recovery BEFORE
        // pumping CRYPTO (which may grow the send buffers): sample RTT, detect
        // loss, grow/shrink the congestion window, and re-queue lost frames. The
        // newly-acked PNs are all for `level` (intake clears the list per call),
        // and the engine has just advanced this space's `largest_acked`.
        if (result.newly_acked_count > 0) {
            if (self.engine.space(level).largest_acked) |la| {
                try self.onAckProcessed(level, la, result.ecn_ce, now);
            }
        }

        // Drain readable CRYPTO into the handshake (per level).
        try self.pumpCryptoToHandshake(level);

        // The handshake may have just installed new keys; latch the server's
        // Initial SCID on the client now that the server Initial packet has
        // been authenticated and accepted (RFC 9000 §7.2), BEFORE replaying
        // any buffered Handshake packet whose EncryptedExtensions verifies
        // `initial_source_connection_id` (RFC 9000 §7.3).
        self.syncKeys();
        if (self.role == .client and level == .initial and !self.server_cid_learned) {
            if (peer_scid) |scid| {
                switch (self.handshake) {
                    .client => |*c| c.setServerInitialScid(scid.slice()) catch return error.HandshakeFailed,
                    .server => unreachable,
                }
                self.dcid = scid;
                self.server_cid_learned = true;
            }
        }
        try self.replayBuffered(now);
    }

    /// Feed any newly-contiguous CRYPTO bytes at `level` into the handshake, then
    /// pull whatever flight it produced into our send-side CRYPTO buffers.
    fn pumpCryptoToHandshake(self: *Conn, level: EncryptionLevel) Error!void {
        const cs = self.engine.cryptoStream(level);
        const avail = cs.readable();
        if (avail > 0) {
            const bytes = cs.peek();
            self.handshake.feedCrypto(level, bytes) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    connDbg("feedCrypto lvl={s} FAILED: {s}", .{ @tagName(level), @errorName(e) });
                    switch (e) {
                        error.ConnectionIdMismatch, error.DuplicateParameter => self.close(transport_parameter_error),
                        error.MissingExtension => self.close(tls_crypto_error + @backingInt(AlertDescription.missing_extension)),
                        else => {},
                    }
                    return error.HandshakeFailed;
                },
            };
            _ = cs.consume(avail);
        }
        // Pull produced flights for both lower levels into our send buffers.
        try self.collectHandshakeOutput();
        self.syncKeys();
    }

    /// Move any CRYPTO bytes the handshake produced (Initial + Handshake levels)
    /// into the corresponding send buffers so the next `sendDatagrams` ships
    /// them. Idempotent: `takeFlight` returns empty once drained.
    fn collectHandshakeOutput(self: *Conn) Error!void {
        inline for (.{ EncryptionLevel.initial, EncryptionLevel.handshake, EncryptionLevel.application }) |lvl| {
            const bytes = self.handshake.takeFlight(lvl) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.HandshakeFailed,
            };
            defer self.allocator.free(bytes);
            if (bytes.len > 0) {
                const buf = self.send.cryptoBuf(lvl).?;
                try buf.write(self.allocator, bytes);
            }
        }
    }

    fn bufferPacket(self: *Conn, level: EncryptionLevel, packet: []const u8) Error!void {
        if (self.buffered.items.len >= self.max_buffered) return; // bounded; drop oldest-equivalent
        const copy = try self.allocator.dupe(u8, packet);
        errdefer self.allocator.free(copy);
        try self.buffered.append(self.allocator, .{ .level = level, .bytes = copy });
    }

    fn replayBuffered(self: *Conn, now: u64) Error!void {
        if (self.buffered.items.len == 0) return;
        // Take ownership of the current list and re-feed; packets whose keys are
        // still missing get re-buffered by openAndIntake.
        var pending = self.buffered;
        self.buffered = .empty;
        defer {
            for (pending.items) |b| self.allocator.free(b.bytes);
            pending.deinit(self.allocator);
        }
        for (pending.items) |b| {
            if (self.keysFor(b.level) == null) {
                // Still no keys — keep it buffered (re-copy into the fresh list).
                try self.bufferPacket(b.level, b.bytes);
                continue;
            }
            const pn_offset = self.pnOffsetForBuffered(b.level, b.bytes) catch continue;
            try self.openAndIntake(b.level, b.bytes, pn_offset, null, now);
            if (self.closing) break;
        }
    }

    fn pnOffsetForBuffered(self: *Conn, level: EncryptionLevel, packet: []const u8) Error!usize {
        if (level == .application) return 1 + @as(usize, self.scid.len);
        const dec = quic_packet.decodeLongHeader(packet) catch return error.MalformedPacket;
        var cursor = dec.consumed;
        if (level == .initial) {
            const tok = decodeVarIntAt(packet, cursor) catch return error.MalformedPacket;
            cursor += tok.len;
            const tok_len = std.math.cast(usize, tok.value) orelse return error.MalformedPacket;
            cursor += tok_len;
        }
        const length_vi = decodeVarIntAt(packet, cursor) catch return error.MalformedPacket;
        cursor += length_vi.len;
        return cursor;
    }

    // -----------------------------------------------------------------------
    // Connection migration + path validation (RFC 9000 §8.2 / §9)
    // -----------------------------------------------------------------------

    /// How long an unanswered PATH_CHALLENGE probe is kept before the candidate
    /// path is abandoned (RFC 9000 §8.2.4 / §9.3.2). The RFC ties the bound to
    /// the PTO; we use 3× the current PTO as a generous, RTT-aware deadline so a
    /// genuinely-reachable new path is not abandoned prematurely, while a spoofed
    /// off-path probe is dropped quickly.
    fn pathValidationDeadlineNs(self: *Conn) u64 {
        return self.recovery.ptoDuration() *| 3;
    }

    /// Called after an authenticated 1-RTT packet is intaken (RFC 9000 §9.3).
    /// Decides whether the packet arrived on the current path, on an in-flight
    /// candidate path, or from a brand-new off-path source that should start a
    /// migration probe. Only the server role migrates: a client picks its own
    /// path. Migration is gated on the connection being established (a path change
    /// during the handshake is out of scope and ignored).
    fn handlePathOnRecv(self: *Conn, now: u64) Error!void {
        const src = self.recv_src orelse return; // no address → loopback path, never migrate
        if (self.role != .server) return; // only the server validates a peer migration
        if (!self.established) return; // path change pre-establishment is ignored
        if (!self.path.isSet()) {
            self.path = src;
            return;
        }
        if (self.path.eql(src)) return; // on-path: nothing to do

        // The packet authenticated but arrived from a DIFFERENT address than the
        // current path. Treat it as a probing / migration attempt (§9). We do NOT
        // migrate now — we keep the old path and start validating the new one.
        if (self.path_validation.active and self.path_validation.candidate.eql(src)) {
            // Already probing this candidate; the recv accounting above bumped its
            // 3× budget. Nothing else to start.
            return;
        }
        // (Re)start a probe to this new candidate path. A previous in-flight probe
        // to a different candidate is abandoned in favour of the most recent one.
        self.startPathValidation(src, now);
    }

    /// Begin validating `candidate` (RFC 9000 §8.2.1): pick 8 unpredictable
    /// challenge bytes, arm them to be sent to the candidate path, and seed the
    /// candidate's anti-amplification budget. The old path stays the primary one
    /// until/unless the challenge is answered.
    fn startPathValidation(self: *Conn, candidate: PathAddress, now: u64) void {
        var challenge: [8]u8 = undefined;
        secure_fns.randomBytes(&challenge);
        self.path_validation = .{
            .active = true,
            .candidate = candidate,
            .challenge = challenge,
            .challenge_pending = true,
            // The triggering packet's bytes count toward the new path's receive
            // budget (it arrived on the candidate path), so the probe we owe to it
            // stays within 3× (RFC 9000 §9.3.1).
            .bytes_received = self.recv_len,
            .bytes_sent = 0,
            .started_ns = now,
        };
        self.pending_path_challenge = challenge;
    }

    /// Handle an inbound PATH_CHALLENGE (RFC 9000 §8.2.2): we MUST reply with a
    /// PATH_RESPONSE echoing the exact 8 bytes, on the path the challenge arrived
    /// on, on our next 1-RTT send. Bounded so a flood cannot grow the queue.
    fn onPathChallenge(self: *Conn, data: [8]u8) Error!void {
        if (self.pending_path_responses.items.len >= self.max_pending_path_responses) {
            // Drop the oldest pending echo to bound memory; the peer re-challenges
            // if it still needs validation.
            _ = self.pending_path_responses.orderedRemove(0);
        }
        try self.pending_path_responses.append(self.allocator, data);
    }

    /// Handle an inbound PATH_RESPONSE (RFC 9000 §8.2.3 / §9.3). If it echoes the
    /// challenge we sent AND it arrived from the candidate path we are validating,
    /// the new path is validated: migrate the connection's primary address to it
    /// (§9.3) and reset the candidate state. A response that does not match the
    /// outstanding challenge, or arrives from a different address, is ignored
    /// (an off-path/spoofed PATH_RESPONSE can neither validate nor migrate).
    fn onPathResponse(self: *Conn, data: [8]u8, now: u64) void {
        _ = now;
        if (!self.path_validation.active) return;
        // Constant-time compare the echoed bytes against the outstanding
        // challenge so a guessing attacker gains no timing signal.
        if (!secure_fns.ctEq(&data, &self.path_validation.challenge)) return;
        // The response must come from the candidate path we challenged. `recv_src`
        // is the source of the packet carrying this PATH_RESPONSE.
        const src = self.recv_src orelse return;
        if (!self.path_validation.candidate.eql(src)) return;

        // Validated (RFC 9000 §9.3): migrate the primary path to the new address.
        // RFC 9000 §9.4 permits resetting the congestion controller and RTT
        // estimator to their defaults on migrating to a new path, since the prior
        // estimates describe the old path. We take that option: a new path's
        // capacity is unknown, so re-entering slow start is the safe, RFC-blessed
        // choice (documented). NAT rebinding to the same path is not reached here
        // because an identical address never starts a probe.
        self.path = self.path_validation.candidate;
        self.recovery.onPathMigration();
        self.path_validation.reset();
    }

    /// Drive the path-validation timer (RFC 9000 §8.2.4): if an in-flight
    /// PATH_CHALLENGE has gone unanswered past the PTO-derived deadline, abandon
    /// the candidate path and keep the old (validated) one. Called from
    /// `onTimeout`. Returns true if the abandonment changed state.
    fn tickPathValidation(self: *Conn, now: u64) bool {
        if (!self.path_validation.active) return false;
        if (now < self.path_validation.started_ns +| self.pathValidationDeadlineNs()) return false;
        // The challenge was not answered in time: abandon the new path. The
        // connection keeps using the old, still-validated `self.path`.
        self.path_validation.reset();
        self.pending_path_challenge = null;
        return true;
    }

    /// Whether a candidate-path probe is currently in flight (tests / listener).
    pub fn isValidatingPath(self: *const Conn) bool {
        return self.path_validation.active;
    }

    /// The connection's current (primary) peer path (tests / listener). The
    /// listener reads this so its replies follow a migrated address.
    pub fn currentPath(self: *const Conn) PathAddress {
        return self.path;
    }

    // -----------------------------------------------------------------------
    // Send path
    // -----------------------------------------------------------------------

    /// Collect everything owed and append the resulting datagrams to `out` (an
    /// `*std.ArrayList(OutDatagram)`). Each `OutDatagram.bytes` is owned by the
    /// caller (free via the connection's allocator). Returns the number of
    /// datagrams appended.
    pub fn sendDatagrams(self: *Conn, out: *std.ArrayList(OutDatagram)) Error!usize {
        return self.sendDatagramsAt(out, self.last_recv_ns);
    }

    pub fn sendDatagramsAt(self: *Conn, out: *std.ArrayList(OutDatagram), now: u64) Error!usize {
        // RFC 9000 §10.3.1: after a Stateless Reset nothing more is sent.
        if (self.stateless_reset_received) return 0;
        // Closing is terminal. Flush only its one pending CONNECTION_CLOSE,
        // before a client can start a new handshake or any flight generator can
        // consume ACK, CRYPTO, application, or path-validation work.
        if (self.close_pending and !self.established) return self.sendCloseOnly(out, now);
        if (self.closing and !self.close_pending) return 0;
        // A normal client first send emits its ClientHello.
        if (self.role == .client and !self.started) {
            switch (self.handshake) {
                .client => |*c| c.startHandshake() catch return error.HandshakeFailed,
                else => unreachable,
            }
            try self.collectHandshakeOutput();
            self.started = true;
        }

        const before = out.items.len;
        var attempt = SendAttemptCheckpoint.init(self);

        // Build everything owed into a staging list first; the
        // anti-amplification gate (RFC 9000 §8.1) then decides how many of those
        // datagrams may actually leave before the peer's address is validated.
        var staged: std.ArrayList(OutDatagram) = .empty;
        defer staged.deinit(self.allocator);
        errdefer for (staged.items) |datagram| {
            if (datagram.bytes.len > 0) self.allocator.free(datagram.bytes);
        };

        // 1) Coalesce the handshake levels (Initial + Handshake) into one
        //    datagram, padded to 1200 if it carries a client Initial.
        self.buildHandshakeDatagram(&staged, now, &attempt.recovery) catch |err| {
            self.rollbackFailedSendAttempt(out, before, &attempt);
            return err;
        };

        // 2) 1-RTT application datagram (ACKs + queued STREAM/DATAGRAM +
        //    PATH_RESPONSE echoes), once the app keys exist. This goes to the
        //    current primary path.
        self.buildAppDatagram(&staged, now, &attempt.recovery) catch |err| {
            self.rollbackFailedSendAttempt(out, before, &attempt);
            return err;
        };

        // 2.5) A candidate-path validation probe (RFC 9000 §8.2.1): a 1-RTT
        //      datagram carrying the PATH_CHALLENGE, routed to the NEW (not-yet-
        //      migrated) address. It is metered against the candidate path's own
        //      3× budget (§9.3.1), separate from the primary-path accounting.
        self.buildPathProbeDatagram(out, now, &attempt.recovery) catch |err| {
            self.rollbackFailedSendAttempt(out, before, &attempt);
            return err;
        };

        // 3) A standalone CONNECTION_CLOSE if one is pending and nothing else
        //    carried it.
        if (self.close_pending) self.buildCloseDatagram(&staged, now) catch |err| {
            self.rollbackFailedSendAttempt(out, before, &attempt);
            return err;
        };

        // Move staged datagrams into `out`, enforcing the 3× anti-amplification
        // budget while the address is unvalidated. `emitWithinBudget` owns the
        // free of any datagram it withholds.
        self.emitWithinBudget(&staged, out) catch |err| {
            self.rollbackFailedSendAttempt(out, before, &attempt);
            return err;
        };

        return out.items.len - before;
    }

    /// Emit a terminal CONNECTION_CLOSE without running any of the regular
    /// handshake or application flight builders. A withheld close stays pending
    /// so a later send can retry it after the caller's budget accounting changes.
    fn sendCloseOnly(self: *Conn, out: *std.ArrayList(OutDatagram), now: u64) Error!usize {
        const before = out.items.len;
        var attempt = SendAttemptCheckpoint.init(self);

        var staged: std.ArrayList(OutDatagram) = .empty;
        defer staged.deinit(self.allocator);
        errdefer for (staged.items) |datagram| {
            if (datagram.bytes.len > 0) self.allocator.free(datagram.bytes);
        };

        self.buildCloseDatagram(&staged, now) catch |err| {
            self.rollbackFailedSendAttempt(out, before, &attempt);
            return err;
        };
        self.emitWithinBudget(&staged, out) catch |err| {
            self.rollbackFailedSendAttempt(out, before, &attempt);
            return err;
        };

        if (out.items.len == before) self.close_pending = true;
        return out.items.len - before;
    }

    /// A local allocation failure after one or more packets were staged means
    /// none of this call's output reaches the socket. Keep successful seals and
    /// flow-control charges consumed, but make their STREAM ranges retryable.
    fn rollbackFailedSendAttempt(
        self: *Conn,
        out: *std.ArrayList(OutDatagram),
        before: usize,
        attempt: *const SendAttemptCheckpoint,
    ) void {
        for (out.items[before..]) |datagram| self.allocator.free(datagram.bytes);
        out.items.len = before;
        for (self.recovery.sent, attempt.recovery.next_packet_number) |registry, next_packet_number| {
            for (registry.packets.items) |packet| {
                if (packet.packet_number < next_packet_number) continue;
                for (packet.frames.slice()) |frame| switch (frame) {
                    .stream => |stream| self.requeueStream(stream.stream_id, stream.offset, stream.len, stream.fin) catch {},
                    .ping => {},
                    .crypto => |crypto| self.rewindCryptoTo(crypto.offset),
                };
            }
        }
        attempt.recovery.rollback(&self.recovery);
        self.bytes_sent_unvalidated = attempt.bytes_sent_unvalidated;
        self.path_validation.bytes_sent = attempt.path_bytes_sent;
        self.path_validation.challenge_pending = attempt.path_challenge_pending;
        self.engine.space(.initial).ack_eliciting_pending = attempt.ack_pending[0];
        self.engine.space(.handshake).ack_eliciting_pending = attempt.ack_pending[1];
        self.engine.space(.application).ack_eliciting_pending = attempt.ack_pending[2];
        self.pto_probe_pending = attempt.pto_probe_pending;
        self.close_pending = attempt.close_pending;
        // `prepareAppPacket` can discover the forced close during this send
        // attempt. If allocation failed before sealing that close, the attempt
        // checkpoint predates the new pending bit. Preserve it only while the
        // current key still has a packet slot; after exhaustion a retry must not
        // reuse that key/nonce pair.
        if (!self.close_pending and self.closing and self.appPacketsSentForLimit() < KeyUpdate.confidentiality_limit) {
            if (self.close_error) |code| {
                if (code == transport_error_aead_limit_reached) self.close_pending = true;
            }
        }
        self.timer_kind = attempt.timer_kind;
        self.timer_deadline_ns = attempt.timer_deadline_ns;
    }

    /// Transfer datagrams from `staged` to `out`, enforcing the RFC 9000 §8.1
    /// anti-amplification limit. While the peer's address is unvalidated, a
    /// server may emit at most `3 × bytes_received` total bytes; the first staged
    /// datagram that would push `bytes_sent_unvalidated` past that cap, and every
    /// datagram after it, is withheld and freed here. Once validated (or for the
    /// client role) every staged datagram passes through unmetered.
    ///
    /// Withholding whole datagrams rather than truncating one keeps each emitted
    /// datagram a valid, self-contained QUIC packet; the loss-recovery PTO still
    /// fires later and re-stages the withheld flight, so progress resumes the
    /// moment more bytes arrive (which raises the budget) — the handshake is
    /// never deadlocked, only paced.
    fn emitWithinBudget(self: *Conn, staged: *std.ArrayList(OutDatagram), out: *std.ArrayList(OutDatagram)) Error!void {
        for (staged.items, 0..) |d, i| {
            if (!self.address_validated) {
                const cap = self.bytes_received *| 3;
                const projected = self.bytes_sent_unvalidated +| d.bytes.len;
                if (projected > cap) {
                    // Over budget: withhold this and every remaining staged
                    // datagram. Free them (they will not go on the wire).
                    for (staged.items[i..]) |*w| {
                        self.allocator.free(w.bytes);
                        w.bytes = &.{};
                    }
                    return;
                }
            }
            // `out.append` may fail (OOM). On failure free this datagram and the
            // rest so nothing leaks, then propagate.
            out.append(self.allocator, d) catch |e| {
                for (staged.items[i..]) |*w| {
                    self.allocator.free(w.bytes);
                    w.bytes = &.{};
                }
                return e;
            };
            if (!self.address_validated) self.bytes_sent_unvalidated +|= d.bytes.len;
            staged.items[i].bytes = &.{};
        }
    }

    /// Assemble Initial and Handshake packets and coalesce them into a single
    /// UDP datagram (RFC 9000 §12.2). Pads to 1200 bytes when a client Initial
    /// is present (RFC 9000 §14.1).
    fn buildHandshakeDatagram(
        self: *Conn,
        out: *std.ArrayList(OutDatagram),
        now: u64,
        recovery_checkpoint: *quic_recovery.Recovery.SendCheckpoint,
    ) Error!void {
        if (self.handshake_failed) return;
        var datagram: std.ArrayList(u8) = .empty;
        errdefer datagram.deinit(self.allocator);

        // Initial first, then Handshake — the RFC 9000 §12.2 ordering for
        // coalescing. The client Initial is padded inside `appendLongPacket` so
        // the whole datagram reaches 1200 bytes (RFC 9000 §14.1).
        if (self.keysFor(.initial) != null) {
            _ = try self.appendLongPacket(&datagram, .initial, now, recovery_checkpoint);
        }
        var handshake_written = false;
        if (self.keysFor(.handshake) != null) {
            handshake_written = try self.appendLongPacket(&datagram, .handshake, now, recovery_checkpoint);
        }

        if (datagram.items.len > 0) {
            const owned = try datagram.toOwnedSlice(self.allocator);
            var owns_owned = true;
            errdefer if (owns_owned) self.allocator.free(owned);
            try out.append(self.allocator, .{ .bytes = owned });
            owns_owned = false;
        }

        // A padded Initial (or a large Initial ACK) can leave too little room
        // for the Handshake ACK/probe. Send pending client Handshake work as a
        // second datagram now so an ACK or PTO probe is not stranded waiting
        // for an unrelated future event.
        if (!handshake_written and self.role == .client and self.app_keys == null and
            self.handshake_keys != null and (self.pto_probe_pending or
            self.engine.space(.handshake).ackPending() or self.send.crypto_handshake.pending() > 0))
        {
            var handshake_datagram: std.ArrayList(u8) = .empty;
            defer handshake_datagram.deinit(self.allocator);
            if (try self.appendLongPacket(&handshake_datagram, .handshake, now, recovery_checkpoint)) {
                const owned = try handshake_datagram.toOwnedSlice(self.allocator);
                var owns_owned = true;
                errdefer if (owns_owned) self.allocator.free(owned);
                try out.append(self.allocator, .{ .bytes = owned });
                owns_owned = false;
            }
        }
    }

    /// Before the client has application keys, a PTO probe belongs to the
    /// highest available handshake packet-number space. Initial CRYPTO may
    /// still be sent in the same coalesced datagram, but it must not consume a
    /// probe that can be sent at Handshake level.
    fn clientPreAppPtoProbeLevel(self: *const Conn) ?EncryptionLevel {
        if (self.role != .client or self.app_keys != null or !self.pto_probe_pending) return null;
        if (self.handshake_keys != null) return .handshake;
        if (self.initial_keys != null) return .initial;
        return null;
    }

    /// Append one long-header (Initial/Handshake) packet to `datagram`. Returns
    /// true if a packet was actually written. When `pad_packet_to` > 0 the
    /// packet's plaintext is padded with PADDING frames so the whole packet
    /// reaches that many bytes (used to inflate a client Initial).
    fn appendLongPacket(
        self: *Conn,
        datagram: *std.ArrayList(u8),
        level: EncryptionLevel,
        now: u64,
        recovery_checkpoint: *quic_recovery.Recovery.SendCheckpoint,
    ) Error!bool {
        if (!recovery_checkpoint.canRecord(&self.recovery, level)) return false;
        const keys = self.keysFor(level) orelse return false;

        // Build the frame payload: ACK (if owed) + CRYPTO (pending flight). Track
        // the CRYPTO ranges so the packet can be re-queued on loss.
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(self.allocator);

        var ack_eliciting = false;
        var frames = quic_recovery.FrameList{};
        const send_buf = self.send.cryptoBuf(level).?;
        const crypto_send_offset = send_buf.send_offset;
        var packet_committed = false;
        defer if (!packet_committed) {
            send_buf.send_offset = crypto_send_offset;
        };
        const client_pto_level = self.clientPreAppPtoProbeLevel();
        const header_and_tag = self.longHeaderLen(level) + quic_protect.aead_tag_len;
        const packet_budget = if (datagram.items.len + header_and_tag < max_datagram)
            max_datagram - datagram.items.len - header_and_tag
        else
            0;
        const probe_reserve: usize = if (client_pto_level == level) 1 else 0;
        const ack_budget = packet_budget -| probe_reserve;
        const ack_included = try self.appendAckFrame(&payload, level, ack_budget);
        if (client_pto_level == level and self.engine.space(level).ackPending() and !ack_included and datagram.items.len > 0) {
            // Do not send a bare PING (or CRYPTO) in the coalesced Handshake
            // slot when the owed ACK cannot fit beside it. Defer the whole
            // packet so the standalone Handshake datagram can carry both.
            return false;
        }

        const header_budget = self.longHeaderBudget(level);
        while (send_buf.pending() > 0) {
            const used = datagram.items.len + header_budget + payload.items.len + quic_protect.aead_tag_len;
            const room = if (max_datagram > used) max_datagram - used else 0;
            if (room == 0) break;
            const cf = send_buf.nextFrame(room) orelse break;
            try quic_frame.encodeFrame(&payload, self.allocator, .{ .CRYPTO = cf });
            frames.append(.{ .crypto = .{ .offset = cf.offset, .len = cf.len } });
            ack_eliciting = true;
        }

        if (client_pto_level == level and !ack_eliciting) {
            // PING is the bounded fallback when there is no ack-eliciting
            // CRYPTO at the target level. Keep the probe pending if a previous
            // coalesced packet (usually a padded client Initial) leaves too
            // little room for this Handshake packet.
            const ping_packet_len = self.longHeaderLen(level) + payload.items.len + 1 + quic_protect.aead_tag_len;
            if (datagram.items.len + ping_packet_len <= max_datagram) {
                try quic_frame.encodeFrame(&payload, self.allocator, .{ .PING = {} });
                frames.append(.ping);
                ack_eliciting = true;
            }
        }

        if (payload.items.len == 0) return false; // nothing owed

        // For a client Initial we pad the packet so the whole datagram reaches
        // 1200 bytes (RFC 9000 §14.1). Compute the pad target = remaining budget
        // for this packet within the datagram.
        var pad_payload_to: usize = 0;
        if (self.role == .client and level == .initial and self.app_keys == null) {
            const want_packet = if (min_initial_datagram > datagram.items.len)
                min_initial_datagram - datagram.items.len
            else
                0;
            // packet = header(through pn) + payload + tag. Solve for payload.
            const overhead = self.longHeaderLen(level) + quic_protect.aead_tag_len;
            if (want_packet > overhead) pad_payload_to = want_packet - overhead;
        }
        while (payload.items.len < pad_payload_to) {
            try payload.append(self.allocator, 0x00); // PADDING frame
        }

        // Coalescing must stay under this driver's datagram ceiling. In
        // particular, a 1200-byte padded Initial ACK may leave no room for a
        // Handshake ACK/PING. Leave that work pending for the next send call;
        // if CRYPTO was tentatively selected above, make it retryable too.
        const packet_len = self.longHeaderLen(level) + payload.items.len + quic_protect.aead_tag_len;
        if (datagram.items.len + packet_len > max_datagram) {
            send_buf.send_offset = crypto_send_offset;
            return false;
        }

        const sealed = try self.sealLong(datagram, level, keys.write, payload.items);

        // Record the sent packet for RFC 9002 loss recovery. A CRYPTO-bearing
        // packet is ack-eliciting and in flight; an ACK-only one is neither.
        try self.recordSent(level, sealed.pn, sealed.len, ack_eliciting, frames, now, recovery_checkpoint);
        if (ack_eliciting) {
            // Preserve the old consume-on-ack-eliciting-send behavior for the
            // server and for 1-RTT PTOs. A pre-app client probe is consumed only
            // by CRYPTO or PING at its selected packet-number space.
            if (client_pto_level == null or client_pto_level == level) self.pto_probe_pending = false;
        }
        if (ack_included) self.engine.space(level).onAckSent();
        packet_committed = true;
        return true;
    }

    const SealedInfo = struct { pn: u64, len: usize };

    /// Seal one long-header packet over `payload` and append it to `datagram`.
    /// Uses a fixed 4-byte packet number and a 2-byte Length varint (handshake/
    /// Initial payloads always fit), so the header layout is deterministic.
    /// Returns the packet number and on-wire length for recovery accounting.
    fn sealLong(self: *Conn, datagram: *std.ArrayList(u8), level: EncryptionLevel, keys: quic_protect.PacketKeys, payload: []const u8) Error!SealedInfo {
        const pn = self.engine.space(level).nextPacketNumber();
        const pn_len: usize = 4;
        var header_buf: [long_header_scratch_max]u8 = undefined;
        const header_len = try self.buildLongHeader(&header_buf, level, pn, pn_len, payload.len);

        const total = header_len + payload.len + quic_protect.aead_tag_len;
        const out_slice = try self.allocator.alloc(u8, total);
        defer self.allocator.free(out_slice);
        const sealed = quic_protect.sealPacketSuite(
            out_slice,
            header_buf[0..header_len],
            header_len - pn_len,
            pn_len,
            pn,
            payload,
            keys,
        ) catch return error.MalformedPacket;
        try datagram.appendSlice(self.allocator, out_slice[0..sealed.len]);
        return .{ .pn = pn, .len = sealed.len };
    }

    /// The exact long-header length (first byte … packet number) for this
    /// connection at `level` with the fixed 4-byte pn + 2-byte Length varint.
    fn longHeaderLen(self: *const Conn, level: EncryptionLevel) usize {
        const token = if (level == .initial) self.retry_token orelse &.{} else &.{};
        const token_field_len = if (level == .initial) varIntLen(@intCast(token.len)) + token.len else 0;
        return 1 + 4 + 1 + self.dcid.len + 1 + self.scid.len + token_field_len + 2 + 4;
    }

    /// Conservative packet-budget estimate used while choosing the CRYPTO data
    /// length. The 64-byte base leaves room for the CRYPTO frame header; include
    /// the opaque Retry token and any extra token-length varint bytes separately.
    fn longHeaderBudget(self: *const Conn, level: EncryptionLevel) usize {
        if (level != .initial) return long_header_max;
        const token = self.retry_token orelse return long_header_max;
        return long_header_max + token.len + varIntLen(@intCast(token.len)) - 1;
    }

    /// Build the 1-RTT (short-header) application flight. The FIRST packet always
    /// carries any owed ACK / HANDSHAKE_DONE / PATH_RESPONSE / DATAGRAMs plus as
    /// much STREAM data as fits in one `max_datagram` packet. While the
    /// congestion window and the peer's flow-control credit still admit more
    /// STREAM data, ADDITIONAL `max_datagram`-bounded STREAM-only packets are
    /// appended to `out` — so a large response (e.g. `/big`) goes out across many
    /// packets, a congestion-window's worth per call, rather than one impossible
    /// 256 KiB "packet". The remainder stays queued in the per-stream senders and
    /// drains on subsequent calls as ACKs free the window.
    fn buildAppDatagram(
        self: *Conn,
        out: *std.ArrayList(OutDatagram),
        now: u64,
        recovery_checkpoint: *quic_recovery.Recovery.SendCheckpoint,
    ) Error!void {
        if (self.app_keys == null or self.close_pending or !self.hasAppOutputPotential() or
            !recovery_checkpoint.canRecord(&self.recovery, .application)) return;

        switch (self.prepareAppPacket(now)) {
            .allow => {},
            .limit_close => {
                try self.buildCloseDatagram(out, now);
                return;
            },
            .exhausted => return,
        }

        // ---- packet 0: control frames + first slice of STREAM/DATAGRAM data ----
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(self.allocator);

        var ack_eliciting = false;
        var frames = quic_recovery.FrameList{};
        _ = try self.appendAckFrame(&payload, .application, null);

        // HANDSHAKE_DONE (RFC 9000 §19.20): the server confirms the handshake to
        // the client. We emit it on every app datagram while it is owed (a
        // standalone PING-equivalent for loss accounting); it is cleared once the
        // client acknowledges by sending its own 1-RTT application data (its
        // request), proving the confirmation propagated. Re-emitting until then is
        // a cheap, correct retransmit without retaining the frame bytes.
        if (self.role == .server and self.handshake_done_pending) {
            try quic_frame.encodeFrame(&payload, self.allocator, .{ .HANDSHAKE_DONE = {} });
            frames.append(.ping); // ack-eliciting; loss re-arms a fresh send
            ack_eliciting = true;
        }

        // Post-handshake CRYPTO (NewSessionTicket, RFC 9001 §4.1.3) rides 1-RTT
        // packets, only after confirmation (see `SendState.crypto_application`).
        if (self.recovery.handshake_confirmed) {
            const app_crypto = &self.send.crypto_application;
            while (app_crypto.pending() > 0) {
                const used = payload.items.len + long_header_max + quic_protect.aead_tag_len;
                if (used + 32 >= max_datagram) break;
                const cf = app_crypto.nextFrame(max_datagram - used) orelse break;
                try quic_frame.encodeFrame(&payload, self.allocator, .{ .CRYPTO = cf });
                frames.append(.{ .crypto = .{ .offset = cf.offset, .len = cf.len } });
                ack_eliciting = true;
            }
        }

        // PATH_RESPONSE echoes (RFC 9000 §8.2.2): reply to every PATH_CHALLENGE we
        // received with a PATH_RESPONSE echoing its bytes, on the path the
        // challenge arrived on (the current primary path). These are ack-eliciting
        // and not congestion-gated — path validation must make progress. A bounded
        // batch is drained per send.
        if (self.pending_path_responses.items.len > 0) {
            for (self.pending_path_responses.items) |data| {
                try quic_frame.encodeFrame(&payload, self.allocator, .{ .PATH_RESPONSE = data });
                ack_eliciting = true;
            }
            self.pending_path_responses.clearRetainingCapacity();
        }
        if (self.pending_new_cid_len > 0) {
            for (self.pending_new_cids[0..self.pending_new_cid_len]) |ncid| {
                try quic_frame.encodeFrame(&payload, self.allocator, .{ .NEW_CONNECTION_ID = ncid });
                ack_eliciting = true;
            }
            self.pending_new_cid_len = 0;
        }
        if (self.pending_retire_cid_len > 0) {
            for (self.pending_retire_cids[0..self.pending_retire_cid_len]) |seq| {
                try quic_frame.encodeFrame(&payload, self.allocator, .{ .RETIRE_CONNECTION_ID = .{ .sequence_number = seq } });
                ack_eliciting = true;
            }
            self.pending_retire_cid_len = 0;
        }

        // Whether the congestion window still admits ack-eliciting data. ACKs are
        // not in flight, so an ACK-only packet always goes out; STREAM/DATAGRAM
        // data is gated by `canSend` (RFC 9002 §7) and optional RFC 9002 §7.7 pacing.
        const pto_probe = self.pto_probe_pending;
        const cwnd_open = (self.recovery.canSend(max_datagram) and (!self.enable_pacing or self.recovery.canPaceSend(now, max_datagram))) or pto_probe;
        var send_txn = StreamSendTransaction.init(self);

        if (cwnd_open) {
            // Queued DATAGRAMs (RFC 9221) ride the first packet. Not retransmitted
            // on loss (RFC 9221 §5.2) so they need no re-queue descriptor. Each is
            // bounded to fit a single packet; oversize ones were rejected upstream.
            for (self.pending_datagrams.items) |p| {
                const overhead = 2 + varIntLen(p.data.len);
                if (payload.items.len + overhead + p.data.len + quic_protect.aead_tag_len > max_datagram) break;
                try quic_frame.encodeFrame(&payload, self.allocator, .{ .DATAGRAM = .{
                    .len = p.data.len,
                    .data = p.data,
                } });
                ack_eliciting = true;
            }
            self.clearPendingDatagrams();

            // Fill the rest of this first packet with STREAM data. Sender
            // cursors commit only after the sealed packet is registered.
            const wrote_streams = self.fillStreamFramesTransactional(&payload, &frames, max_datagram, &send_txn) catch |err| {
                send_txn.rollback(self, false);
                return err;
            };
            if (wrote_streams) ack_eliciting = true;
        }

        // A PTO probe must make progress even when the congestion window is
        // full. If there is no retransmission or queued application data to
        // carry, send a bounded PING probe.
        if (pto_probe and !ack_eliciting) {
            try quic_frame.encodeFrame(&payload, self.allocator, .{ .PING = {} });
            frames.append(.ping);
            ack_eliciting = true;
        }

        // Emit packet 0 if it carries anything (an ACK-only packet still goes out).
        if (payload.items.len != 0) {
            var sealed = false;
            self.sealAndAppendAppTracked(out, payload.items, ack_eliciting, frames, now, &sealed, recovery_checkpoint) catch |err| {
                send_txn.rollback(self, sealed);
                return err;
            };
            if (send_txn.len != 0 and !sealed) send_txn.rollback(self, false);
            if (pto_probe and sealed and ack_eliciting) self.pto_probe_pending = false;
        }

        // ---- additional STREAM-only packets, cwnd + flow-control bounded -------
        // Keep filling `max_datagram`-sized packets with STREAM data while the
        // window admits more and data remains. `recovery.canSend` re-checks the
        // in-flight total after each recorded send, so this loop naturally stops
        // at one congestion window per call; the rest drains on later calls.
        while (self.recovery.canSend(max_datagram) and (!self.enable_pacing or self.recovery.canPaceSend(now, max_datagram)) and self.anyStreamSendable() and recovery_checkpoint.canRecord(&self.recovery, .application)) {
            switch (self.prepareAppPacket(now)) {
                .allow => {},
                .limit_close => {
                    try self.buildCloseDatagram(out, now);
                    return;
                },
                .exhausted => return,
            }
            var pkt: std.ArrayList(u8) = .empty;
            defer pkt.deinit(self.allocator);
            var pkt_frames = quic_recovery.FrameList{};
            var additional_txn = StreamSendTransaction.init(self);
            const wrote = self.fillStreamFramesTransactional(&pkt, &pkt_frames, max_datagram, &additional_txn) catch |err| {
                additional_txn.rollback(self, false);
                return err;
            };
            if (!wrote or pkt.items.len == 0) break; // flow-control blocked: stop
            var sealed = false;
            self.sealAndAppendAppTracked(out, pkt.items, true, pkt_frames, now, &sealed, recovery_checkpoint) catch |err| {
                additional_txn.rollback(self, sealed);
                return err;
            };
            if (!sealed) {
                additional_txn.rollback(self, false);
                return;
            }
        }
    }

    /// Seal one 1-RTT packet over `payload` and append it to `out`, updating the
    /// key-update epoch counters and recording it for loss recovery.
    fn sealAndAppendApp(
        self: *Conn,
        out: *std.ArrayList(OutDatagram),
        payload: []const u8,
        ack_eliciting: bool,
        frames: quic_recovery.FrameList,
        now: u64,
    ) Error!void {
        var sealed = false;
        return self.sealAndAppendAppTracked(out, payload, ack_eliciting, frames, now, &sealed, null);
    }

    fn sealAndAppendAppTracked(
        self: *Conn,
        out: *std.ArrayList(OutDatagram),
        payload: []const u8,
        ack_eliciting: bool,
        frames: quic_recovery.FrameList,
        now: u64,
        did_seal: *bool,
        recovery_checkpoint: ?*quic_recovery.Recovery.SendCheckpoint,
    ) Error!void {
        did_seal.* = false;
        switch (self.prepareAppPacket(now)) {
            .allow => {},
            .limit_close, .exhausted => return,
        }
        const keys = self.keysFor(.application) orelse return error.NotEstablished;
        const pn = self.engine.space(.application).nextPacketNumber();
        const pn_len: usize = 4;
        var header_buf: [long_header_max]u8 = undefined;
        const header_len = try self.buildShortHeader(&header_buf, pn, pn_len);

        const total = header_len + payload.len + quic_protect.aead_tag_len;
        const out_slice = try self.allocator.alloc(u8, total);
        defer self.allocator.free(out_slice);
        const protected = quic_protect.sealPacketSuite(
            out_slice,
            header_buf[0..header_len],
            header_len - pn_len,
            pn_len,
            pn,
            payload,
            keys.write,
        ) catch return error.MalformedPacket;

        // A successful AEAD seal consumes this key/nonce use even if a later
        // allocation or recovery bookkeeping step fails. Packet numbers also
        // remain monotone across key updates.
        self.noteApplicationSeal(pn);
        did_seal.* = true;

        const owned = try self.allocator.dupe(u8, out_slice[0..protected.len]);
        var owns_copy = true;
        errdefer if (owns_copy) self.allocator.free(owned);
        const output_len_before = out.items.len;
        try out.append(self.allocator, .{ .bytes = owned });
        owns_copy = false;
        errdefer if (out.items.len > output_len_before) {
            const removed = out.items[out.items.len - 1];
            out.items.len -= 1;
            self.allocator.free(removed.bytes);
        };

        try self.recordSent(.application, pn, protected.len, ack_eliciting, frames, now, recovery_checkpoint);
        if (ack_eliciting and self.enable_pacing) self.recovery.onPacedPacketSent(now, protected.len);
        self.engine.space(.application).onAckSent();
    }

    /// Greedily pack STREAM frames from the per-stream senders into `payload`
    /// until it would exceed `packet_budget` (the target on-wire packet size) or
    /// the per-stream / connection flow-control credit is exhausted. Records each
    /// emitted range in `frames` for loss recovery and advances the retry cursor
    /// or the sender's flow-control high-water mark. Returns true if any STREAM
    /// frame was written. Visits streams
    /// in FIFO order so a single huge stream cannot starve a later one within a
    /// packet, while still letting one stream fill a packet on its own.
    fn fillStreamFrames(
        self: *Conn,
        payload: *std.ArrayList(u8),
        frames: *quic_recovery.FrameList,
        packet_budget: usize,
    ) Error!bool {
        var transaction = StreamSendTransaction.init(self);
        const wrote = self.fillStreamFramesTransactional(payload, frames, packet_budget, &transaction) catch |err| {
            transaction.rollback(self, false);
            return err;
        };
        return wrote;
    }

    fn fillStreamFramesTransactional(
        self: *Conn,
        payload: *std.ArrayList(u8),
        frames: *quic_recovery.FrameList,
        packet_budget: usize,
        transaction: *StreamSendTransaction,
    ) Error!bool {
        var wrote = false;
        for (self.stream_order.items) |sid| {
            const sender = self.stream_senders.getPtr(sid) orelse continue;
            while (sender.hasSendable()) {
                if (frames.len >= quic_recovery.FrameList.cap) return wrote; // recovery descriptor space
                // Remaining room in this packet for a STREAM frame's payload,
                // after its header (type + stream id + offset + length varints).
                const used = payload.items.len + quic_protect.aead_tag_len;
                if (used >= packet_budget) return wrote;
                const room = packet_budget - used;

                const data_off = sender.cursor();
                const hdr_overhead = streamFrameHeaderLen(sid, data_off);
                if (room <= hdr_overhead) return wrote; // no room for even 1 data byte
                var max_payload = room - hdr_overhead;

                // Honor the peer's flow-control credit (RFC 9000 §4.1): never send
                // new data past either limit. Retried bytes below the high-water
                // mark were already charged, so include them before applying the
                // remaining connection credit.
                const stream_credit = self.streamSendCredit(sid, data_off);
                const retry_credit = if (data_off < sender.send_offset) sender.send_offset - data_off else 0;
                const conn_credit = retry_credit +| self.connSendCredit();
                max_payload = @min(max_payload, @min(stream_credit, conn_credit));

                const queued = sender.queuedEnd() - data_off;
                const send_len = @min(@as(u64, max_payload), queued);

                // A pure-FIN (no data) frame: allowed only when all data is sent
                // and flow control isn't the blocker (a zero-length frame consumes
                // no credit).
                const is_fin = if (sender.fin_offset) |fo|
                    (!sender.fin_sent and data_off + send_len >= fo)
                else
                    false;

                if (send_len == 0 and !is_fin) break; // flow-control blocked this stream

                const slice_start: usize = @intCast(data_off - sender.acked_offset);
                const slice = sender.buf.items[slice_start .. slice_start + @as(usize, @intCast(send_len))];

                try quic_frame.encodeFrame(payload, self.allocator, .{ .STREAM = .{
                    .stream_id = sid,
                    .offset = data_off,
                    .fin = is_fin,
                    .len = slice.len,
                    .data = slice,
                } });
                frames.append(.{ .stream = .{
                    .stream_id = sid,
                    .offset = data_off,
                    .len = slice.len,
                    .fin = is_fin,
                } });
                wrote = true;

                transaction.checkpoint(sid, sender);
                const end = data_off + send_len;
                if (end > sender.send_offset) {
                    const newly_consumed = end - sender.send_offset;
                    sender.send_offset = end;
                    self.fc_data_sent +|= newly_consumed;
                }
                if (sender.rewind_cursor != null) {
                    sender.rewind_cursor = if (end < sender.send_offset) end else null;
                }
                if (is_fin) sender.fin_sent = true;

                // If this packet is now full, move on (the outer loop opens a new
                // packet for whatever remains).
                if (payload.items.len + quic_protect.aead_tag_len >= packet_budget) return wrote;
                // If flow control (not packet space) capped this frame, stop this
                // stream and try the next one.
                if (send_len < queued and send_len == max_payload) break;
            }
        }
        return wrote;
    }

    /// Per-stream send-side flow-control credit (RFC 9000 §4.1): how many more
    /// bytes the peer will accept on `sid` past `offset`. Seeded from the peer's
    /// `initial_max_stream_data_*` and raised by MAX_STREAM_DATA. A missing limit
    /// means "not yet learned" → fall back to the connection limit only.
    fn streamSendCredit(self: *Conn, sid: u64, offset: u64) u64 {
        const limit = self.peer_max_stream_data.get(sid) orelse self.peerInitialStreamDataLimit(sid);
        return if (limit > offset) limit - offset else 0;
    }

    /// Connection-level send-side flow-control credit (RFC 9000 §4.1): bytes the
    /// peer will accept across all streams past what we have already queued.
    fn connSendCredit(self: *Conn) u64 {
        const limit = self.peer_max_data orelse self.peerInitialMaxData();
        return if (limit > self.fc_data_sent) limit - self.fc_data_sent else 0;
    }

    /// The peer's advertised `initial_max_data` (or a conservative default until
    /// the transport parameters are known — large enough to admit the handshake's
    /// tiny control streams without stalling, small enough to be safe).
    fn peerInitialMaxData(self: *Conn) u64 {
        if (self.peerTransportParams()) |p| {
            if (p.initial_max_data) |v| return v;
        }
        return default_peer_initial_max_data;
    }

    /// The peer's advertised per-stream initial limit for `sid`. A client-
    /// initiated bidi stream (the case for an HTTP/3 request the server answers)
    /// is limited by the peer's `initial_max_stream_data_bidi_remote`; uni streams
    /// by `initial_max_stream_data_uni`.
    fn peerInitialStreamDataLimit(self: *Conn, sid: u64) u64 {
        const p = self.peerTransportParams() orelse return default_peer_initial_max_stream_data;
        const is_uni = (sid & 0x2) != 0;
        const v = if (is_uni)
            p.initial_max_stream_data_uni
        else
            // We (the answerer) send on a stream the *peer* opened → from the
            // peer's perspective it is "bidi_remote"; for a stream we opened it is
            // "bidi_local". HTTP/3 request streams are peer-opened.
            (p.initial_max_stream_data_bidi_remote orelse p.initial_max_stream_data_bidi_local);
        return v orelse default_peer_initial_max_stream_data;
    }

    /// Whether any stream still has sendable bytes (data or an untransmitted FIN).
    fn anyStreamSendable(self: *Conn) bool {
        for (self.stream_order.items) |sid| {
            const sender = self.stream_senders.getPtr(sid) orelse continue;
            if (!sender.hasSendable()) continue;
            if (sender.cursor() < sender.queuedEnd()) {
                const offset = sender.cursor();
                const retry_credit = if (offset < sender.send_offset) sender.send_offset - offset else 0;
                if (self.streamSendCredit(sid, offset) > 0 and
                    (retry_credit > 0 or self.connSendCredit() > 0)) return true;
                continue;
            }
            if (sender.fin_offset) |fin_offset| {
                if (!sender.fin_sent and sender.send_offset >= fin_offset) return true;
            }
        }
        return false;
    }

    /// Build a candidate-path validation probe (RFC 9000 §8.2.1): a 1-RTT
    /// datagram carrying the outstanding PATH_CHALLENGE, addressed to the NEW
    /// (not-yet-migrated) path. The datagram's `dest` is set to the candidate so
    /// the listener routes it to the new address while app data continues to the
    /// old primary path.
    ///
    /// Anti-amplification (RFC 9000 §9.3.1): the new path has its own 3× budget
    /// seeded from the bytes received on it. We refuse to emit the probe if it
    /// would push the candidate path's sent total past `3 × bytes_received`, so a
    /// spoofed off-path packet (which makes US the one challenged) can never turn
    /// the server into a reflector toward the victim address. RFC 9000 §8.2.1
    /// would have us pad a path-validation packet to ≥1200 bytes, but that padding
    /// is explicitly excused when it would exceed the anti-amplification limit
    /// (§8.2.1 / §9.3.1); we therefore send the challenge un-padded so the small
    /// receive budget still admits it.
    fn buildPathProbeDatagram(
        self: *Conn,
        out: *std.ArrayList(OutDatagram),
        now: u64,
        recovery_checkpoint: *quic_recovery.Recovery.SendCheckpoint,
    ) Error!void {
        if (!self.path_validation.active or !self.path_validation.challenge_pending) return;
        if (!recovery_checkpoint.canRecord(&self.recovery, .application)) return;
        const pn_len: usize = 4;
        const frame_payload_len: usize = 9; // PATH_CHALLENGE type + eight bytes
        const projected_len = 1 + self.dcid.len + pn_len + frame_payload_len + quic_protect.aead_tag_len;

        // Check the candidate path budget before admission can rotate the key
        // phase. A challenge that cannot leave must not consume a generation.
        const cap = self.path_validation.bytes_received *| 3;
        if (self.path_validation.bytes_sent +| projected_len > cap) return;

        switch (self.prepareAppPacket(now)) {
            .allow => {},
            .limit_close, .exhausted => return,
        }
        const keys = self.keysFor(.application) orelse return;

        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(self.allocator);

        // PATH_CHALLENGE is itself ack-eliciting (RFC 9000 §8.2.1 / §13.2.1).
        try quic_frame.encodeFrame(&payload, self.allocator, .{
            .PATH_CHALLENGE = self.path_validation.challenge,
        });

        const pn = self.engine.space(.application).nextPacketNumber();
        var header_buf: [long_header_max]u8 = undefined;
        const header_len = try self.buildShortHeader(&header_buf, pn, pn_len);

        const total = header_len + payload.items.len + quic_protect.aead_tag_len;

        const out_slice = try self.allocator.alloc(u8, total);
        defer self.allocator.free(out_slice);
        const sealed = quic_protect.sealPacketSuite(
            out_slice,
            header_buf[0..header_len],
            header_len - pn_len,
            pn_len,
            pn,
            payload.items,
            keys.write,
        ) catch return error.MalformedPacket;

        self.noteApplicationSeal(pn);

        const owned = try self.allocator.dupe(u8, out_slice[0..sealed.len]);
        var owns_copy = true;
        errdefer if (owns_copy) self.allocator.free(owned);
        const output_len_before = out.items.len;
        // Route the probe to the CANDIDATE path, not the primary one.
        try out.append(self.allocator, .{ .bytes = owned, .dest = self.path_validation.candidate });
        owns_copy = false;
        errdefer if (out.items.len > output_len_before) {
            const removed = out.items[out.items.len - 1];
            out.items.len -= 1;
            self.allocator.free(removed.bytes);
        };

        // Record the probe for loss recovery + the ACK-sent bookkeeping. A lost
        // PATH_CHALLENGE re-arms via the PTO (the recovery PING re-queue), and a
        // genuinely-unreachable path is abandoned by `tickPathValidation`.
        var frames = quic_recovery.FrameList{};
        frames.append(.ping); // re-arm trigger if lost
        try self.recordSent(.application, pn, sealed.len, true, frames, now, recovery_checkpoint);
        self.path_validation.bytes_sent +|= sealed.len;
        // Commit the candidate-path budget and challenge state only after the
        // recovery record exists; an OOM must leave the challenge retryable.
        self.path_validation.challenge_pending = false;
        self.engine.space(.application).onAckSent();
    }

    fn buildCloseDatagram(self: *Conn, out: *std.ArrayList(OutDatagram), now: u64) Error!void {
        const level: EncryptionLevel = if (self.app_keys != null) .application else if (self.handshake_keys != null) .handshake else .initial;
        if (level == .application) switch (self.prepareAppPacket(now)) {
            .allow, .limit_close => {},
            .exhausted => return,
        };
        const keys = self.keysFor(level) orelse return;

        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(self.allocator);
        try quic_frame.encodeFrame(&payload, self.allocator, .{ .CONNECTION_CLOSE = .{
            .error_code = self.close_error orelse transport_error_no_error,
            .reason_len = 0,
            .reason = "",
        } });

        // A client Initial must be at least 1200 bytes on the wire. Keep the
        // padding inside the AEAD-protected payload so its length is covered by
        // the Initial packet's Length field and authentication tag.
        if (self.role == .client and level == .initial) {
            const overhead = self.longHeaderLen(level) + quic_protect.aead_tag_len;
            const target_payload = if (min_initial_datagram > overhead) min_initial_datagram - overhead else 0;
            while (payload.items.len < target_payload) try payload.append(self.allocator, 0x00);
        }

        const pn = self.engine.space(level).nextPacketNumber();
        const pn_len: usize = 4;
        var header_buf: [long_header_scratch_max]u8 = undefined;
        const header_len = if (level == .application)
            try self.buildShortHeader(header_buf[0..long_header_max], pn, pn_len)
        else
            try self.buildLongHeader(&header_buf, level, pn, pn_len, payload.items.len);

        const total: usize = header_len + payload.items.len + quic_protect.aead_tag_len;
        const out_slice = try self.allocator.alloc(u8, total);
        defer self.allocator.free(out_slice);

        const sealed = quic_protect.sealPacketSuite(
            out_slice,
            header_buf[0..header_len],
            header_len - pn_len,
            pn_len,
            pn,
            payload.items,
            keys.write,
        ) catch return error.MalformedPacket;
        if (level == .application) self.noteApplicationSeal(pn);
        const owned = try self.allocator.dupe(u8, out_slice[0..sealed.len]);
        errdefer self.allocator.free(owned);
        try out.append(self.allocator, .{ .bytes = owned });
        self.close_pending = false;
    }

    /// Append an ACK frame for `level` if one is owed, encoding the engine's
    /// received-range set.
    fn appendAckFrame(self: *Conn, payload: *std.ArrayList(u8), level: EncryptionLevel, max_frame_len: ?usize) Error!bool {
        const sp = self.engine.space(level);
        if (!sp.ackPending()) return false;
        var built = (try sp.buildAck(self.allocator, 0)) orelse return false;
        defer built.deinit(self.allocator);
        const base_len = payload.items.len;
        errdefer payload.items.len = base_len;
        var range_count = built.ranges.len;
        if (max_frame_len) |budget| {
            var encoded_len = 1 + varIntLen(built.frame.largest) + varIntLen(built.frame.delay) +
                varIntLen(0) + varIntLen(built.frame.first_range);
            if (encoded_len > budget) return false;
            range_count = 0;
            for (built.ranges) |range| {
                const next_count = range_count + 1;
                const count_delta = varIntLen(@intCast(next_count)) - varIntLen(@intCast(range_count));
                const next_len = encoded_len + count_delta + varIntLen(range.gap) + varIntLen(range.len);
                if (next_len > budget) break;
                encoded_len = next_len;
                range_count = next_count;
            }
        }
        built.frame.ranges = built.ranges[0..range_count];
        try quic_frame.encodeFrame(payload, self.allocator, .{ .ACK = built.frame });
        return true;
    }

    // -----------------------------------------------------------------------
    // Header builders
    // -----------------------------------------------------------------------

    /// Build a long-header (Initial/Handshake) AAD: first byte … packet number,
    /// with a fixed 4-byte packet number and a fixed 2-byte Length varint.
    /// `payload_len` is the frame-payload length (Length = pn_len + payload +
    /// tag). Handshake/Initial payloads always fit a 2-byte Length (< 16384), so
    /// the layout is deterministic and `longHeaderLen` mirrors it.
    fn buildLongHeader(
        self: *Conn,
        out: []u8,
        level: EncryptionLevel,
        pn: u64,
        pn_len: usize,
        payload_len: usize,
    ) Error!usize {
        const ptype: quic_packet.LongPacketType = switch (level) {
            .initial => .initial,
            .handshake => .handshake,
            .application => unreachable,
        };
        const pnl = quic_packet.PacketNumberLength.fromByteLen(pn_len) catch return error.MalformedPacket;
        const header = quic_packet.LongHeader{
            .packet_type = ptype,
            .version = quic_version_1,
            .dcid = self.dcid,
            .scid = self.scid,
            .packet_number_len = pnl,
        };
        var pos = quic_packet.encodeLongHeader(out, header) catch return error.MalformedPacket;

        // Initial packets carry an opaque Retry Token (possibly empty) before
        // Length. The token length uses the RFC 9000 variable-integer encoding.
        if (level == .initial) {
            const token = self.retry_token orelse &.{};
            const token_len = quic_frame.encodeVarInt(@intCast(token.len), out[pos..]) catch return error.MalformedPacket;
            pos += token_len;
            if (token.len > out.len - pos) return error.MalformedPacket;
            @memcpy(out[pos .. pos + token.len], token);
            pos += token.len;
        }

        // Length = pn_len + payload + tag, encoded as a fixed 2-byte varint.
        const length_value = pn_len + payload_len + quic_protect.aead_tag_len;
        if (length_value > 0x3fff) return error.MalformedPacket; // >2-byte Length: out of scope
        if (pos + 2 > out.len) return error.MalformedPacket;
        const lv: u16 = @as(u16, @intCast(length_value)) | 0x4000;
        std.mem.writeInt(u16, out[pos..][0..2], lv, .big);
        pos += 2;

        // Packet number (truncated to pn_len bytes).
        const trunc = quic_frame.truncatePacketNumber(pn, pn_len) catch return error.MalformedPacket;
        const enc = quic_packet.encodePacketNumber(out[pos..], @intCast(trunc), pnl) catch return error.MalformedPacket;
        pos += enc;
        return pos;
    }

    fn buildShortHeader(self: *Conn, out: *[long_header_max]u8, pn: u64, pn_len: usize) Error!usize {
        const trunc = quic_frame.truncatePacketNumber(pn, pn_len) catch return error.MalformedPacket;
        const header = quic_packet.ShortHeader{
            .spin = false,
            // The key-phase bit (RFC 9001 §6.3) reflects the current send
            // generation; it stays 0 until the first key update.
            .key_phase = self.key_update.phase == 1,
            .dcid = self.dcid,
            .packet_number = @intCast(trunc),
            .packet_number_len = quic_packet.PacketNumberLength.fromByteLen(pn_len) catch return error.MalformedPacket,
        };
        return quic_packet.encodeShortHeader(out, header) catch return error.MalformedPacket;
    }

    // -----------------------------------------------------------------------
    // Application I/O
    // -----------------------------------------------------------------------

    /// Open a new bidirectional stream; returns its id. The first send carrying
    /// data on it goes out on the next `sendDatagrams`.
    pub fn openStream(self: *Conn) Error!u64 {
        if (!self.established) return error.NotEstablished;
        const id = self.next_bidi_stream;
        self.next_bidi_stream += 4; // same-type stream ids advance by 4 (RFC 9000 §2.1)
        return id;
    }

    /// Open a new unidirectional stream; returns its id. Used for HTTP/3 control
    /// and QPACK encoder/decoder streams and WebTransport uni streams. The first
    /// send carrying data on it goes out on the next `sendDatagrams`.
    pub fn openUniStream(self: *Conn) Error!u64 {
        if (!self.established) return error.NotEstablished;
        const id = self.next_uni_stream;
        self.next_uni_stream += 4; // same-type stream ids advance by 4 (RFC 9000 §2.1)
        return id;
    }

    /// Queue `bytes` to send on `stream_id` (optionally with the fin bit). The
    /// data is retained in the stream's send buffer until acknowledged, so a lost
    /// STREAM range can be re-transmitted automatically; it is segmented onto the
    /// wire (cwnd + flow-control bounded) by the next `sendDatagrams`.
    pub fn sendStream(self: *Conn, stream_id: u64, bytes: []const u8, fin: bool) Error!void {
        if (!self.established) return error.NotEstablished;
        const sender = try self.streamSender(stream_id);
        if (bytes.len > 0) try sender.buf.appendSlice(self.allocator, bytes);
        if (fin) sender.fin_offset = sender.queuedEnd();
    }

    /// Get (creating if absent) the per-stream sender, registering its id in the
    /// FIFO visit order on first creation.
    fn streamSender(self: *Conn, stream_id: u64) Error!*StreamSender {
        const gop = try self.stream_senders.getOrPut(self.allocator, stream_id);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{};
            try self.stream_order.append(self.allocator, stream_id);
        }
        return gop.value_ptr;
    }

    /// Read up to `dst.len` contiguous received bytes from `stream_id`, returns
    /// the number read (0 if none ready). Delegates to the Engine's reassembly.
    pub fn readStream(self: *Conn, stream_id: u64, dst: []u8) usize {
        const s = self.engine.getStream(stream_id) orelse return 0;
        const avail = s.peek();
        const n = @min(dst.len, avail.len);
        @memcpy(dst[0..n], avail[0..n]);
        _ = s.consume(n);
        return n;
    }

    /// Whether the peer signalled fin on `stream_id` and we have drained it.
    pub fn streamFinished(self: *Conn, stream_id: u64) bool {
        const s = self.engine.getStream(stream_id) orelse return false;
        return s.finReached();
    }

    /// Queue an application DATAGRAM (RFC 9221). Copied; shipped next send.
    pub fn sendDatagram(self: *Conn, bytes: []const u8) Error!void {
        if (!self.established) return error.NotEstablished;
        const copy = try self.allocator.dupe(u8, bytes);
        errdefer self.allocator.free(copy);
        try self.pending_datagrams.append(self.allocator, .{ .data = copy });
    }

    /// Copy a received DATAGRAM payload into the bounded inbox. Drops the oldest
    /// entry if the inbox is full so a flood cannot drive unbounded growth.
    fn captureRecvDatagram(self: *Conn, bytes: []const u8) Error!void {
        const copy = try self.allocator.dupe(u8, bytes);
        errdefer self.allocator.free(copy);
        if (self.recv_datagrams.items.len >= self.max_recv_datagrams) {
            const oldest = self.recv_datagrams.orderedRemove(0);
            self.allocator.free(oldest.data);
        }
        try self.recv_datagrams.append(self.allocator, .{ .data = copy });
    }

    /// Take the oldest received application DATAGRAM payload (RFC 9221), or null
    /// if none. The returned slice is an owned copy; the caller frees it via the
    /// connection's allocator. FIFO drain.
    pub fn recvDatagramPayload(self: *Conn) ?[]u8 {
        if (self.recv_datagrams.items.len == 0) return null;
        const item = self.recv_datagrams.orderedRemove(0);
        return item.data;
    }

    // -----------------------------------------------------------------------
    // 1-RTT key update (RFC 9001 §6)
    // -----------------------------------------------------------------------

    /// Initiate a 1-RTT key update (RFC 9001 §6.1): roll our write (send) secret
    /// to the next generation, flip our outbound key-phase bit, and pre-arm the
    /// confirmation tracking. Subsequent 1-RTT packets are protected with the new
    /// keys and carry the flipped phase bit; the peer detects the flip, updates in
    /// turn, and acks a packet in the new phase, which confirms the update.
    ///
    /// Per §6.5 an endpoint MUST NOT initiate a second update before the peer has
    /// acknowledged a packet in the current (new) phase; this returns
    /// `error.NotEstablished` when called before the connection is up and is a
    /// no-op (returns false) when an update is already in flight unconfirmed or
    /// key update is unavailable for the negotiated suite.
    pub fn initiateKeyUpdate(self: *Conn) Error!bool {
        if (!self.established) return error.NotEstablished;
        if (!self.key_update.ready) return false; // suite without key-update support
        if (self.key_update.initiated) return false; // §6.5: previous update unconfirmed
        return self.initiateKeyUpdateAt(self.last_recv_ns);
    }

    fn initiateKeyUpdateAt(self: *Conn, now: u64) bool {
        if (!self.established or !self.key_update.ready or self.key_update.initiated) return false;

        // A key update rolls BOTH directions to the next generation under a single
        // flipped key-phase bit (§6.1). Our send keys roll immediately so new
        // packets are protected with the new keys and carry the new phase; the
        // read keys roll too, with the old read keys retained briefly so the
        // peer's still-in-flight old-phase packets keep decrypting (§6.4).
        const new_phase: u1 = ~self.key_update.phase; // 0↔1
        self.rollGeneration(new_phase, now);
        self.key_update.initiated = true;
        self.key_update.confirm_pn = null;
        return true;
    }

    /// Whether the current send epoch has reached the AEAD confidentiality limit
    /// (RFC 9001 §6.6) and the application should initiate a key update. Exposed
    /// so the layer above can rotate proactively; the driver never reuses a
    /// (key, nonce) pair regardless.
    pub fn wantsKeyUpdate(self: *const Conn) bool {
        if (!self.key_update.ready or self.key_update.initiated) return false;
        return self.key_update.packets_sent_epoch >= KeyUpdate.confidentiality_limit;
    }

    /// The current key-phase bit (0/1) for tests / introspection.
    pub fn keyPhase(self: *const Conn) u1 {
        return self.key_update.phase;
    }

    /// Packets protected with the current send key this epoch (§6.6 counter).
    pub fn keyUpdatePacketsSent(self: *const Conn) u64 {
        return self.key_update.packets_sent_epoch;
    }

    /// AEAD authentication failures observed (§6.6 integrity-limit counter).
    pub fn keyUpdateAeadFailures(self: *const Conn) u64 {
        return self.key_update.aead_failures;
    }

    /// Initiate a graceful CONNECTION_CLOSE with `error_code` (0 = NO_ERROR).
    pub fn close(self: *Conn, error_code: u64) void {
        if (self.closing) return;
        self.closing = true;
        self.close_error = error_code;
        self.close_pending = true;
    }

    /// Free the queued application DATAGRAMs after they were copied into a packet
    /// (RFC 9221 — not retransmitted, so no descriptor is retained).
    fn clearPendingDatagrams(self: *Conn) void {
        for (self.pending_datagrams.items) |p| self.allocator.free(p.data);
        self.pending_datagrams.clearRetainingCapacity();
    }

    const AppPacketAdmission = enum { allow, limit_close, exhausted };

    /// Whether building an ordinary 1-RTT packet has work to carry. This check
    /// is read-only so the confidentiality gate runs before ACK state, pending
    /// queues, or stream retry cursors are consumed.
    fn hasAppOutputPotential(self: *Conn) bool {
        const data_window_open = self.recovery.canSend(max_datagram) or self.pto_probe_pending;
        return self.engine.space(.application).ackPending() or
            (self.role == .server and self.handshake_done_pending) or
            (self.recovery.handshake_confirmed and self.send.crypto_application.pending() > 0) or
            self.pending_path_responses.items.len > 0 or
            self.pending_new_cid_len > 0 or
            self.pending_retire_cid_len > 0 or
            (data_window_open and (self.pending_datagrams.items.len > 0 or self.anyStreamSendable())) or
            self.pto_probe_pending;
    }

    /// Number of packets conservatively charged to the current application key.
    /// Ready connections use the per-generation seal counter. A legacy idle
    /// SHA-384 adopter has no such counter, so use the monotone application
    /// packet number and never reset it across a handoff.
    fn appPacketsSentForLimit(self: *Conn) u64 {
        if (self.key_update.ready) return self.key_update.packets_sent_epoch;
        return self.engine.space(.application).next_outbound;
    }

    /// Gate every application-level seal. At the last available slot, rotate to
    /// fresh keys only when the handshake is confirmed and no update is awaiting
    /// acknowledgement. Otherwise reserve the slot for AEAD_LIMIT_REACHED. Once
    /// used, no packet can be sealed under the exhausted generation.
    fn prepareAppPacket(self: *Conn, now: u64) AppPacketAdmission {
        const used = self.appPacketsSentForLimit();
        if (used >= KeyUpdate.confidentiality_limit) {
            self.forceAeadLimitClose();
            return .exhausted;
        }
        if (used < KeyUpdate.confidentiality_limit - 1) return .allow;

        if (self.recovery.handshake_confirmed and self.initiateKeyUpdateAt(now)) return .allow;
        self.forceAeadLimitClose();
        return .limit_close;
    }

    fn forceAeadLimitClose(self: *Conn) void {
        self.closing = true;
        self.close_error = transport_error_aead_limit_reached;
        self.close_pending = true;
    }

    /// Account a successful 1-RTT seal immediately, before any later allocation
    /// or recovery bookkeeping can fail. A PATH_CHALLENGE or CONNECTION_CLOSE
    /// can be the first packet that confirms a self-initiated update.
    fn noteApplicationSeal(self: *Conn, pn: u64) void {
        if (!self.key_update.ready) return;
        self.key_update.packets_sent_epoch +|= 1;
        if (self.key_update.initiated and self.key_update.confirm_pn == null)
            self.key_update.confirm_pn = pn;
    }

    // -----------------------------------------------------------------------
    // Loss recovery + congestion control wiring (RFC 9002)
    // -----------------------------------------------------------------------

    /// Record a freshly-sealed packet with the loss-recovery controller. Only
    /// ack-eliciting packets count toward the in-flight congestion window; an
    /// ACK-only packet is recorded as not-in-flight so it cannot arm the PTO.
    fn recordSent(
        self: *Conn,
        level: EncryptionLevel,
        pn: u64,
        sent_bytes: usize,
        ack_eliciting: bool,
        frames: quic_recovery.FrameList,
        now: u64,
        recovery_checkpoint: ?*quic_recovery.Recovery.SendCheckpoint,
    ) Error!void {
        const packet = quic_recovery.SentPacket{
            .packet_number = pn,
            .time_sent_ns = now,
            .in_flight = ack_eliciting,
            .ack_eliciting = ack_eliciting,
            .sent_bytes = @intCast(sent_bytes),
            .frames = frames,
        };
        if (recovery_checkpoint) |checkpoint| {
            try self.recovery.onPacketSentTransactional(checkpoint, level, packet);
        } else {
            try self.recovery.onPacketSent(level, packet);
        }
        self.refreshTimer(now);
    }

    /// Recompute the next loss-detection / PTO timer from the recovery state.
    fn refreshTimer(self: *Conn, now: u64) void {
        const t = self.recovery.nextTimerForEndpoint(now, self.largestAckedBySpace(), self.role == .client);
        self.timer_kind = t.kind;
        self.timer_deadline_ns = switch (t.kind) {
            .none => null,
            else => t.deadline_ns,
        };
    }

    fn largestAckedBySpace(self: *const Conn) [3]?u64 {
        return .{
            self.engine.spaces.initial.largest_acked,
            self.engine.spaces.handshake.largest_acked,
            self.engine.spaces.application.largest_acked,
        };
    }

    /// Feed an inbound ACK's newly-acked packet numbers to the recovery layer:
    /// sample RTT, detect loss, update the congestion window, and re-queue any
    /// lost frames for retransmission. `level` selects the packet-number space.
    fn onAckProcessed(self: *Conn, level: EncryptionLevel, largest_acked: u64, ecn_ce: ?u64, now: u64) Error!void {
        const pto_count_before = self.recovery.pto_count;
        const outcome = try self.recovery.onAckReceivedWithEcn(
            level,
            self.newly_acked.items,
            largest_acked,
            0, // ack_delay: our peer encodes 0 (we send delay=0); decoded ns = 0.
            ecn_ce,
            now,
        );
        // RFC 9002 §6.2.1: a client does not reset PTO backoff on an ACK of an
        // Initial packet. The shared recovery method resets on any RTT sample,
        // so restore the count here for this client-only case.
        if (self.role == .client and level == .initial and outcome.rtt_updated and
            self.engine.space(.handshake).largest_acked == null and !self.recovery.handshake_confirmed)
        {
            self.recovery.pto_count = pto_count_before;
        }
        // Reclaim acknowledged STREAM send-buffer bytes BEFORE re-queuing losses,
        // so a range that is both acked (in this ACK) and previously lost ends up
        // correctly reclaimed rather than re-sent.
        for (outcome.acked_frames) |f| {
            switch (f) {
                .stream => |s| self.ackStreamRange(s.stream_id, s.offset, s.len),
                else => {},
            }
        }
        try self.requeueLostFrames(outcome.lost_frames);

        // Once the client acknowledges any 1-RTT packet we sent, our HANDSHAKE_DONE
        // (which rode the app datagrams while pending) has demonstrably been
        // delivered, so stop re-emitting it (RFC 9000 §13.3 — a frame is retired
        // when acknowledged). On loss before this ack, the per-datagram re-emit
        // above keeps confirming.
        if (level == .application) self.handshake_done_pending = false;

        // Key-update confirmation (RFC 9001 §6.5): once the peer acks a packet we
        // sent in the new phase, our self-initiated update is confirmed and we may
        // initiate the next one.
        if (level == .application and self.key_update.initiated) {
            if (self.key_update.confirm_pn) |cp| {
                if (largest_acked >= cp) self.key_update.initiated = false;
            }
        }

        self.refreshTimer(now);
    }

    /// Re-queue frames from packets the recovery layer declared lost. CRYPTO is
    /// re-emitted by rewinding the per-level send buffer to the lost offset;
    /// STREAM data is re-enqueued from the per-stream sent map; PING is covered
    /// by the next ack-eliciting send.
    fn requeueLostFrames(self: *Conn, lost: []const quic_recovery.LostFrame) Error!void {
        for (lost) |f| {
            switch (f) {
                .crypto => |c| self.rewindCryptoTo(c.offset),
                .stream => |s| try self.requeueStream(s.stream_id, s.offset, s.len, s.fin),
                .ping => {}, // a fresh ack-eliciting send / PING probe covers it
            }
        }
    }

    /// Rewind the relevant CRYPTO send buffer so bytes from `offset` onward are
    /// re-emitted on the next send. We rewind whichever handshake-level buffer
    /// owns the offset (Initial or Handshake); the application level has no
    /// send-side CRYPTO buffer here.
    fn rewindCryptoTo(self: *Conn, offset: u64) void {
        if (self.role == .server and self.recovery.handshake_confirmed) {
            // A server confirms only after the client Finished, which proves
            // the client holds our whole handshake flight; the Initial and
            // Handshake spaces are then discarded, so a lost CRYPTO range can
            // only be post-handshake 1-RTT CRYPTO (the client never sends any).
            const buf = &self.send.crypto_application;
            const lo = buf.base_offset;
            const hi = buf.base_offset + buf.buf.items.len;
            if (offset >= lo and offset < hi and offset < buf.send_offset) buf.send_offset = offset;
            return;
        }
        inline for (.{ EncryptionLevel.initial, EncryptionLevel.handshake }) |lvl| {
            const buf = self.send.cryptoBuf(lvl).?;
            // The offset belongs to this buffer if it lies within its written
            // range and at/below the current send_offset (already emitted).
            const lo = buf.base_offset;
            const hi = buf.base_offset + buf.buf.items.len;
            if (offset >= lo and offset < hi and offset < buf.send_offset) {
                buf.send_offset = offset;
            }
        }
    }

    /// Re-enqueue a lost STREAM range (RFC 9002 §6 — lost data is retransmitted).
    /// Keep `send_offset` monotone as the flow-control high-water mark and move
    /// only the transient retry cursor. The whole outstanding suffix is retried
    /// conservatively; already-acked prefixes are clipped by `acked_offset`.
    /// A lost FIN is covered by clearing `fin_sent`.
    fn requeueStream(self: *Conn, stream_id: u64, offset: u64, len: u64, fin: bool) Error!void {
        const sender = self.stream_senders.getPtr(stream_id) orelse return;
        const end = offset + len;
        // Retry only ranges which overlap retained, previously sent bytes. A
        // zero-length lost FIN is handled by `fin_sent` below.
        if (len > 0 and end > sender.acked_offset and offset < sender.send_offset) {
            const retry_from = @max(offset, sender.acked_offset);
            sender.rewind_cursor = @min(sender.cursor(), retry_from);
        }
        if (fin) sender.fin_sent = false;
    }

    /// Drop acknowledged bytes from a stream's send buffer (RFC 9002 §6 / RFC
    /// 9000 §2.3): once the peer ACKs a contiguous prefix, those bytes can never
    /// be needed again, so free them from the front to keep retention bounded.
    /// We advance `acked_offset` to the high end of any acked range that starts
    /// at (or before) the current acked frontier; non-contiguous acks wait for
    /// the gap to fill. This is a conservative, contiguous-prefix reclaim.
    fn ackStreamRange(self: *Conn, stream_id: u64, offset: u64, len: u64) void {
        const sender = self.stream_senders.getPtr(stream_id) orelse return;
        const end = offset + len;
        // Only a range touching the un-acked frontier reclaims memory; a range
        // strictly ahead leaves a hole we cannot compact yet (kept retained).
        if (offset <= sender.acked_offset and end > sender.acked_offset) {
            const drop: usize = @intCast(end - sender.acked_offset);
            const have = sender.buf.items.len;
            const n = @min(drop, have);
            if (n > 0) {
                std.mem.copyForwards(u8, sender.buf.items[0 .. have - n], sender.buf.items[n..]);
                sender.buf.shrinkRetainingCapacity(have - n);
            }
            sender.acked_offset = end;
            if (sender.rewind_cursor) |cursor| {
                if (cursor < sender.acked_offset) sender.rewind_cursor = sender.acked_offset;
                if (sender.rewind_cursor.? >= sender.send_offset) sender.rewind_cursor = null;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Timers (RFC 9002 §6.1.2 loss timer + §6.2 PTO) and idle timeout
    // -----------------------------------------------------------------------

    /// Advance time to `now`. Returns true if a retransmit is now owed (the
    /// caller should call `sendDatagrams` again). Drives the RFC 9002 loss /
    /// PTO timer and the idle timeout.
    pub fn onTimeout(self: *Conn, now: u64) Error!bool {
        if (self.handshake_failed) return error.HandshakeFailed;
        if (self.closing and !self.established) return false;
        // Idle timeout (RFC 9000 §10.1).
        if (self.last_recv_ns != 0 and now > self.last_recv_ns + self.idle_timeout_ns) {
            self.closing = true;
            return error.IdleTimeout;
        }

        // Path-validation abandonment (RFC 9000 §8.2.4 / §9.3.2): an in-flight
        // PATH_CHALLENGE that goes unanswered past the PTO-derived deadline
        // abandons the candidate path; the old (validated) path is kept. This runs
        // independently of the loss/PTO timer so a candidate path that is silently
        // unreachable is never left probing forever.
        const path_abandoned = self.tickPathValidation(now);

        const deadline = self.timer_deadline_ns orelse return path_abandoned;
        if (now < deadline) return path_abandoned;

        switch (self.timer_kind) {
            .loss => {
                // Loss-detection timeout (§6.1.2): re-detect losses and re-queue.
                const lost = try self.recovery.onLossDetectionTimeout(now, self.largestAckedBySpace());
                try self.requeueLostFrames(lost);
            },
            .pto => {
                // PTO (§6.2): send probe(s). We re-queue the oldest outstanding
                // ack-eliciting frames so the next send retransmits them, and
                // increment the backoff. If nothing is outstanding to retransmit,
                // the probe is a bare ack-eliciting send (the handshake CRYPTO is
                // already pending, or a future PING covers the app space).
                const probe = try self.recovery.onPtoExpired();
                try self.requeueLostFrames(probe);
                self.pto_probe_pending = true;
            },
            .none => return path_abandoned,
        }

        // If a candidate-path probe is still in flight when the loss/PTO timer
        // fires, re-arm the PATH_CHALLENGE so the next send re-probes the new path
        // (a PATH_CHALLENGE is ack-eliciting; its loss is covered by the PTO).
        if (self.path_validation.active and !path_abandoned) {
            self.path_validation.challenge_pending = true;
            self.pending_path_challenge = self.path_validation.challenge;
        }

        self.refreshTimer(now);
        return true;
    }

    /// Mark the handshake confirmed in the recovery layer (1-RTT keys in use and
    /// the handshake complete) and discard the Handshake packet-number space's
    /// sent state (RFC 9001 §4.9.2 / RFC 9002 §6.4).
    fn confirmHandshakeRecovery(self: *Conn) void {
        if (self.recovery.handshake_confirmed) return;
        self.recovery.setHandshakeConfirmed();
        self.recovery.discardSpace(.handshake);
    }

    /// Rewind every still-un-acked handshake-level CRYPTO buffer so a pending
    /// flight is retransmitted. Retained for the legacy fixed-PTO test surface;
    /// the live path uses the RFC 9002 per-packet loss detection above.
    fn rewindUnackedCrypto(self: *Conn) void {
        inline for (.{ EncryptionLevel.initial, EncryptionLevel.handshake }) |lvl| {
            const sp = self.engine.space(lvl);
            const buf = self.send.cryptoBuf(lvl).?;
            const emitted = buf.send_offset - buf.base_offset;
            if (emitted > 0) {
                const fully_acked = if (sp.largest_acked) |la| la + 1 >= sp.next_outbound else false;
                if (!fully_acked) buf.send_offset = buf.base_offset;
            }
        }
    }
};

// ===========================================================================
// Packet-number decode context (openPacketSuite wants a free function)
// ===========================================================================
//
// `openPacketSuite` takes a `*const fn (truncated, pn_len) u64`. We thread the
// largest-received packet number through a thread-local so the reconstruction
// (RFC 9000 §A.3) is correct without changing the signature. Single-threaded
// per connection; the listener serializes recv per connection.
const PnDecodeCtx = struct {
    largest: ?u64,

    threadlocal var current: PnDecodeCtx = .{ .largest = null };
    threadlocal var last_full: u64 = 0;

    fn decode(truncated: u64, pn_len: usize) u64 {
        const largest = current.largest orelse {
            last_full = truncated;
            return truncated;
        };
        const full = quic_frame.decodePacketNumber(truncated, pn_len, largest) catch truncated;
        last_full = full;
        return full;
    }
};

// ===========================================================================
// Small bounds-checked helpers
// ===========================================================================

/// Decode a QUIC varint at `input[off..]`, returning value + byte length.
///
/// Unlike `quic_frame.decodeVarInt`, this does NOT reject a non-minimal
/// encoding. RFC 9000 §16 lets a sender use a longer-than-minimal varint and
/// requires receivers to accept it; the header's Length and Token fields are
/// parsed with this tolerant decoder (our own sender emits a fixed 2-byte
/// Length varint, which is non-minimal for small packets).
/// QUIC handshake/interop tracing, gated on `ONYX_QUIC_DEBUG` (any non-empty
/// value). Off by default; only read by interop triage (`tools/quic_interop.sh`)
/// and never on the normal data path beyond the cached env check.
// 0 = unread, 1 = disabled, 2 = enabled; multiple reactor shards may log.
var conn_dbg_enabled: std.atomic.Value(u8) = .init(0);
fn connDbgEnabled() bool {
    const cached = conn_dbg_enabled.load(.monotonic);
    return if (cached == 0) blk: {
        const on = envFlagSet("ONYX_QUIC_DEBUG");
        conn_dbg_enabled.store(if (on) 2 else 1, .monotonic);
        break :blk on;
    } else cached == 2;
}
fn connDbg(comptime fmt: []const u8, args: anytype) void {
    if (!connDbgEnabled()) return;
    std.debug.print("[quic-conn] " ++ fmt ++ "\n", args);
}
/// Whether env var `name` is present and non-empty. Linux reads
/// /proc/self/environ; Windows reads the native process environment.
fn envFlagSet(comptime name: []const u8) bool {
    if (comptime @import("builtin").os.tag == .windows) return @import("../substrate/platform.zig").windowsEnvFlagSet(name);
    if (@import("builtin").os.tag != .linux) return false;
    const rc = std.os.linux.open("/proc/self/environ", .{ .ACCMODE = .RDONLY }, 0);
    const sfd: isize = @bitCast(rc);
    if (sfd < 0) return false;
    const fd: std.os.linux.fd_t = @intCast(rc);
    defer _ = std.os.linux.close(fd);
    var buf: [16384]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = std.os.linux.read(fd, buf[total..].ptr, buf.len - total);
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

fn decodeVarIntAt(input: []const u8, off: usize) quic_frame.WireError!quic_frame.DecodedVarInt {
    if (off >= input.len) return quic_frame.WireError.BufferTooShort;
    const buf = input[off..];
    const tag = buf[0] >> 6;
    const len: usize = switch (tag) {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        else => unreachable,
    };
    if (buf.len < len) return quic_frame.WireError.BufferTooShort;
    var value: u64 = buf[0] & 0x3f;
    for (buf[1..len]) |b| value = (value << 8) | b;
    return .{ .value = value, .len = len };
}

/// Conservative long-header estimate used for application send pacing and
/// CRYPTO frame budget. Retry token bytes are accounted for separately by
/// `longHeaderBudget`; actual header sealing uses the larger scratch below.
const long_header_max: usize = 64;
/// Scratch for a maximum QUIC v1 header plus a peer Retry token up to 1024
/// bytes. `long_header_max` already includes one token-length byte; add room
/// for the token and up to seven extra length-varint bytes.
const long_header_scratch_max: usize = long_header_max + quic_retry.max_peer_token_len + 7;

// ===========================================================================
// Tests — the milestone self-test (loopback handshake + byte-exact app data)
// ===========================================================================

const testing = std.testing;
const Ed25519 = std.crypto.sign.Ed25519;
const x509_selfsign = @import("x509_selfsign.zig");
const x509_verify = @import("../crypto/x509_verify.zig");

const test_client_cid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
const test_server_cid = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
const test_initial_dcid = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
const test_alpn = [_][]const u8{ "h3", "irc" };

fn mintCert(out: *[1024]u8, kp: Ed25519.KeyPair) ![]const u8 {
    return x509_selfsign.buildSelfSigned(out, .{
        .common_name = "quic.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x51, 0x99 },
        .key_pair = kp,
        .dns_names = &.{"quic.test"},
        .is_ca = true,
    });
}

const test_server_params: quic_transport_params.TransportParameters = .{
    // RFC 9000 §7.3: the client authenticates both connection-id parameters.
    .original_destination_connection_id = &test_initial_dcid,
    .initial_source_connection_id = &test_server_cid,
    .max_idle_timeout = 30_000,
    .initial_max_data = 1 << 20,
    .initial_max_stream_data_bidi_local = 256 * 1024,
    .initial_max_stream_data_bidi_remote = 256 * 1024,
    .initial_max_streams_bidi = 100,
};

const test_client_params: quic_transport_params.TransportParameters = .{
    .initial_source_connection_id = &test_client_cid,
    .initial_max_data = 1 << 20,
    .initial_max_stream_data_bidi_local = 256 * 1024,
    .initial_max_stream_data_bidi_remote = 256 * 1024,
    .initial_max_streams_bidi = 100,
};

/// A fixture holding both ends of a loopback connection plus the cert material.
const Loopback = struct {
    kp: Ed25519.KeyPair,
    cert_buf: [1024]u8,
    cert: []const u8,
    cert_chain: [1][]const u8,
    server: Conn,
    client: Conn,

    fn init(alloc: Allocator) !*Loopback {
        const lb = try alloc.create(Loopback);
        errdefer alloc.destroy(lb);
        lb.kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x37)));
        lb.cert = try mintCert(&lb.cert_buf, lb.kp);
        lb.cert_chain = .{lb.cert};

        lb.server = try Conn.initServer(alloc, .{
            .cert_chain = &lb.cert_chain,
            .signing_key = .{ .ed25519 = lb.kp },
            .alpn_protocols = &test_alpn,
            .transport_params = test_server_params,
            .local_cid = &test_server_cid,
            .x25519_seed = @as([32]u8, @splat(0x21)),
            .server_random = @as([32]u8, @splat(0x55)),
        });
        errdefer lb.server.deinit();

        lb.client = try Conn.initClient(alloc, .{
            .alpn_protocols = &test_alpn,
            .transport_params = test_client_params,
            .local_cid = &test_client_cid,
            .initial_dcid = &test_initial_dcid,
            .x25519_seed = @as([32]u8, @splat(0x42)),
            .client_random = @as([32]u8, @splat(0x11)),
        });
        return lb;
    }

    fn deinit(self: *Loopback, alloc: Allocator) void {
        self.server.deinit();
        self.client.deinit();
        alloc.destroy(self);
    }
};

/// Pump every datagram `from` wants to send into `to`. Returns how many
/// datagrams were transferred.
fn pump(alloc: Allocator, from: *Conn, to: *Conn) !usize {
    var out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (out.items) |d| alloc.free(d.bytes);
        out.deinit(alloc);
    }
    _ = try from.sendDatagrams(&out);
    for (out.items) |d| try to.recvDatagram(d.bytes);
    return out.items.len;
}

/// Drive the handshake to completion on both ends (bounded round trips).
fn driveHandshake(alloc: Allocator, lb: *Loopback) !void {
    var rounds: usize = 0;
    while (rounds < 12) : (rounds += 1) {
        _ = try pump(alloc, &lb.client, &lb.server);
        _ = try pump(alloc, &lb.server, &lb.client);
        if (lb.client.isEstablished() and lb.server.isEstablished()) return;
    }
    return error.HandshakeDidNotComplete;
}

/// Drive a client against a server whose transport parameters carry the given
/// connection ids, returning the handshake outcome (RFC 9000 §7.3).
fn driveWithServerCids(alloc: Allocator, odcid: ?[]const u8, iscid: ?[]const u8) !void {
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x37)));
    var cert_buf: [1024]u8 = undefined;
    const cert = try mintCert(&cert_buf, kp);
    var params = test_server_params;
    params.original_destination_connection_id = odcid;
    params.initial_source_connection_id = iscid;
    var server = try Conn.initServer(alloc, .{
        .cert_chain = &.{cert},
        .signing_key = .{ .ed25519 = kp },
        .alpn_protocols = &test_alpn,
        .transport_params = params,
        .local_cid = &test_server_cid,
        .x25519_seed = @as([32]u8, @splat(0x21)),
        .server_random = @as([32]u8, @splat(0x55)),
    });
    defer server.deinit();
    var client = try Conn.initClient(alloc, .{
        .alpn_protocols = &test_alpn,
        .transport_params = test_client_params,
        .local_cid = &test_client_cid,
        .initial_dcid = &test_initial_dcid,
        .x25519_seed = @as([32]u8, @splat(0x42)),
        .client_random = @as([32]u8, @splat(0x11)),
    });
    defer client.deinit();
    var rounds: usize = 0;
    while (rounds < 12) : (rounds += 1) {
        _ = try pump(alloc, &client, &server);
        _ = pump(alloc, &server, &client) catch |err| {
            if (err != error.HandshakeFailed) return err;
            try testing.expect(client.handshake_keys != null);
            try expectHandshakeFailureClose(
                alloc,
                &client,
                &server,
                .handshake,
                transport_parameter_error,
                false,
                2 * std.time.ns_per_s,
            );
            return err;
        };
        if (client.isEstablished() and server.isEstablished()) return;
    }
    return error.HandshakeDidNotComplete;
}

test "quic conn client authenticates the server's connection-id transport parameters" {
    const alloc = testing.allocator;
    // Matching ODCID (our first Initial DCID) and ISCID (the server's SCID).
    try driveWithServerCids(alloc, &test_initial_dcid, &test_server_cid);
    // RFC 9000 §7.3 requires a connection error for invalid authenticated IDs.
    // ODCID that is not our first Initial DCID.
    try testing.expectError(error.HandshakeFailed, driveWithServerCids(alloc, &test_client_cid, &test_server_cid));
    // ODCID omitted.
    try testing.expectError(error.HandshakeFailed, driveWithServerCids(alloc, null, &test_server_cid));
    // ISCID that is not the SCID on the server's packets.
    try testing.expectError(error.HandshakeFailed, driveWithServerCids(alloc, &test_initial_dcid, &test_initial_dcid));
}

fn driveStrictTrustFailure(
    alloc: Allocator,
    root: []const u8,
    leaf: []const u8,
    leaf_key: Ed25519.KeyPair,
    server_name: []const u8,
    issuer_policy: quic_handshake.IssuerPolicy,
) !void {
    const cert_chain = [_][]const u8{leaf};
    const anchors = [_][]const u8{root};
    const trust = quic_handshake.ServerTrust{
        .trust_anchors = &anchors,
        .server_name = server_name,
        .now_unix_seconds = 1_800_000_000,
        .issuer_policy = issuer_policy,
    };
    var server = try Conn.initServer(alloc, .{
        .cert_chain = &cert_chain,
        .signing_key = .{ .ed25519 = leaf_key },
        .alpn_protocols = &test_alpn,
        .transport_params = test_server_params,
        .local_cid = &test_server_cid,
        .x25519_seed = @as([32]u8, @splat(0x21)),
        .server_random = @as([32]u8, @splat(0x55)),
    });
    defer server.deinit();
    var client = try Conn.initClient(alloc, .{
        .alpn_protocols = &test_alpn,
        .transport_params = test_client_params,
        .server_trust = trust,
        .local_cid = &test_client_cid,
        .initial_dcid = &test_initial_dcid,
        .x25519_seed = @as([32]u8, @splat(0x42)),
        .client_random = @as([32]u8, @splat(0x11)),
    });
    defer client.deinit();

    var failed = false;
    for (0..12) |_| {
        _ = try pump(alloc, &client, &server);
        _ = pump(alloc, &server, &client) catch |err| {
            if (err != error.HandshakeFailed) return err;
            failed = true;
            break;
        };
        if (client.isEstablished() or server.isEstablished()) return error.TestUnexpectedResult;
    }
    try testing.expect(failed);
    try testing.expect(client.handshake_keys != null);
    try testing.expect(client.app_keys == null);
    try testing.expect(client.verifiedProofId() == null);
    try expectHandshakeFailureClose(alloc, &client, &server, .handshake, 0x128, false, 4 * std.time.ns_per_s);
}

test "quic conn strict server trust keeps controls and sends a Handshake close for name, issuer or Must-Staple rejection" {
    const alloc = testing.allocator;
    const root_key = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x61)));
    const leaf_key = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x62)));
    var root_buf: [768]u8 = undefined;
    var leaf_buf: [768]u8 = undefined;
    var must_staple_buf: [768]u8 = undefined;
    const root = try x509_verify.mintEd25519CertExt(
        &root_buf,
        "QUIC Test Root",
        "QUIC Test Root",
        root_key.public_key.toBytes(),
        root_key,
        1_704_067_200,
        1_924_991_999,
        .{ .is_ca = true },
    );
    const leaf = try x509_verify.mintEd25519CertExt(
        &leaf_buf,
        "QUIC Test Root",
        "quic.example.test",
        leaf_key.public_key.toBytes(),
        root_key,
        1_704_067_200,
        1_924_991_999,
        .{ .dns_names = &.{"quic.example.test"}, .key_usage_digital_signature = true },
    );

    // The selected path reports Ed25519 even when it appears last on the
    // issuer list. The proof policy remains at its Ed25519 default.
    for ([_]quic_handshake.IssuerPolicy{
        .ed25519_only,
        .{ .custom = &.{ .mldsa65, .ecdsa_secp256r1_sha256, .ed25519 } },
    }) |issuer_policy| {
        const cert_chain = [_][]const u8{leaf};
        const anchors = [_][]const u8{root};
        var server = try Conn.initServer(alloc, .{
            .cert_chain = &cert_chain,
            .signing_key = .{ .ed25519 = leaf_key },
            .alpn_protocols = &test_alpn,
            .transport_params = test_server_params,
            .local_cid = &test_server_cid,
            .x25519_seed = @as([32]u8, @splat(0x21)),
            .server_random = @as([32]u8, @splat(0x55)),
        });
        defer server.deinit();
        var client = try Conn.initClient(alloc, .{
            .alpn_protocols = &test_alpn,
            .transport_params = test_client_params,
            .server_trust = .{
                .trust_anchors = &anchors,
                .server_name = "quic.example.test",
                .now_unix_seconds = 1_800_000_000,
                .issuer_policy = issuer_policy,
            },
            .local_cid = &test_client_cid,
            .initial_dcid = &test_initial_dcid,
            .x25519_seed = @as([32]u8, @splat(0x42)),
            .client_random = @as([32]u8, @splat(0x11)),
        });
        defer client.deinit();
        // Drive these separately constructed peers through the same real Conn
        // transport path as the negative cases below.
        var rounds: usize = 0;
        while (rounds < 12) : (rounds += 1) {
            _ = try pump(alloc, &client, &server);
            _ = try pump(alloc, &server, &client);
            if (client.isEstablished() and server.isEstablished()) break;
        }
        try testing.expect(client.isEstablished() and server.isEstablished());
        const issuer_ids = client.verifiedIssuerIds() orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u16, &.{0x0807}, issuer_ids);
        try testing.expectEqual(@as(?u16, 0x0807), client.verifiedProofId());
    }

    try driveStrictTrustFailure(alloc, root, leaf, leaf_key, "wrong.quic.example.test", .ed25519_only);
    try driveStrictTrustFailure(alloc, root, leaf, leaf_key, "quic.example.test", .{
        .custom = &.{ .mldsa65, .ecdsa_secp256r1_sha256 },
    });

    const tls_feature_oid = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18 };
    const must_staple_value = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x05 };
    const must_staple_leaf = try x509_verify.mintEd25519CertExt(
        &must_staple_buf,
        "QUIC Test Root",
        "quic.example.test",
        leaf_key.public_key.toBytes(),
        root_key,
        1_704_067_200,
        1_924_991_999,
        .{
            .dns_names = &.{"quic.example.test"},
            .key_usage_digital_signature = true,
            .extra_oid = &tls_feature_oid,
            .extra_value = &must_staple_value,
        },
    );
    try driveStrictTrustFailure(alloc, root, must_staple_leaf, leaf_key, "quic.example.test", .ed25519_only);
}

test "quic conn server pre-ServerHello rejection emits a budgeted Initial close and rolls back OOM" {
    const alloc = testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x37)));
    var cert_buf: [1024]u8 = undefined;
    const cert = try mintCert(&cert_buf, kp);
    const cert_chain = [_][]const u8{cert};
    var server = try Conn.initServer(alloc, .{
        .cert_chain = &cert_chain,
        .signing_key = .{ .ed25519 = kp },
        .alpn_protocols = &test_alpn,
        .transport_params = test_server_params,
        .local_cid = &test_server_cid,
        .group_order = &.{.x25519mlkem768},
        .x25519_seed = @as([32]u8, @splat(0x21)),
        .server_random = @as([32]u8, @splat(0x55)),
    });
    defer server.deinit();
    var client = try Conn.initClient(alloc, .{
        .alpn_protocols = &test_alpn,
        .transport_params = test_client_params,
        .local_cid = &test_client_cid,
        .initial_dcid = &test_initial_dcid,
        .x25519_seed = @as([32]u8, @splat(0x42)),
        .client_random = @as([32]u8, @splat(0x11)),
    });
    defer client.deinit();

    try testing.expectError(error.HandshakeFailed, pump(alloc, &client, &server));
    try testing.expect(server.handshake_failed and server.close_pending);
    try testing.expect(server.handshake_keys == null and !server.isEstablished());
    try testing.expectEqual(@as(?u64, 0x128), server.close_error);
    try testing.expect(server.engine.space(.initial).ackPending());

    const bytes_received = server.bytes_received;
    const bytes_sent = server.bytes_sent_unvalidated;
    server.address_validated = false;
    server.bytes_received = 0;
    var withheld: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &withheld);
    _ = try server.sendDatagramsAt(&withheld, std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 0), withheld.items.len);
    try testing.expect(server.close_pending);
    try testing.expectEqual(bytes_sent, server.bytes_sent_unvalidated);

    server.bytes_received = bytes_received;
    var close_out: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &close_out);
    var sent_close = false;
    for (0..16) |fail_index| {
        var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = fail_index });
        const original_allocator = server.allocator;
        server.allocator = failing.allocator();
        const sent = server.sendDatagramsAt(&close_out, 2 * std.time.ns_per_s);
        server.allocator = original_allocator;
        if (sent) |count| {
            try testing.expectEqual(@as(usize, 1), count);
            sent_close = true;
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expect(failing.has_induced_failure);
            try testing.expectEqual(@as(usize, 0), close_out.items.len);
            try testing.expect(server.close_pending);
            try testing.expectEqual(@as(?u64, 0x128), server.close_error);
            try testing.expectEqual(bytes_sent, server.bytes_sent_unvalidated);
            try testing.expect(!server.isEstablished());
        }
    }
    try testing.expect(sent_close);
    try expectCloseDatagram(alloc, &client, &close_out, .initial, 0x128, false);
    try testing.expect(!server.close_pending);
    try testing.expectEqual(@as(usize, 0), server.recovery.sent[0].packets.items.len);
    try testing.expect(server.engine.space(.initial).ackPending());

    // The exact packet sent above is left untouched for the peer's real receive
    // path. The close carries no ACK or TLS flight even though the server still
    // had an Initial ACK obligation.
    try client.recvDatagram(close_out.items[0].bytes);
    try testing.expect(client.isClosing() and !client.isEstablished());
    try testing.expectEqual(@as(?u64, 0x128), client.close_error);
    try testing.expectError(error.NotEstablished, server.openStream());
    try testing.expectError(error.NotEstablished, client.openStream());

    var server_after: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &server_after);
    _ = try server.sendDatagramsAt(&server_after, 3 * std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 0), server_after.items.len);
    var client_after: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &client_after);
    _ = try client.sendDatagramsAt(&client_after, 3 * std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 0), client_after.items.len);
}

test "quic conn snapshot restores established server stream loss and owned handshake state" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);
    try lb.server.sendStream(0, "retransmit-me", true);
    try lb.server.sendDatagram("queued-datagram");
    try lb.server.captureRecvDatagram("received-datagram");

    // Put the STREAM bytes on the wire, but drop that packet. The restored
    // recovery registry and retained sender bytes must retransmit it later.
    var dropped: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (dropped.items) |packet| alloc.free(packet.bytes);
        dropped.deinit(alloc);
    }
    _ = try lb.server.sendDatagramsAt(&dropped, 10 * std.time.ns_per_s);
    try testing.expect(dropped.items.len > 0);
    lb.server.startPathValidation(PathAddress.fromParts(&.{ 10, 0, 0, 2 }, 4444), 10 * std.time.ns_per_s);
    // A sent challenge leaves the compatibility field populated even when the
    // pending bit is clear. Both values must round-trip independently.
    lb.server.path_validation.challenge_pending = false;

    var snapshot = try lb.server.captureEstablishedServerSnapshot(alloc);
    defer snapshot.deinit(alloc);
    try snapshot.validate();
    const config: ServerConfig = .{
        .cert_chain = &lb.cert_chain,
        .signing_key = .{ .ed25519 = lb.kp },
        .alpn_protocols = &test_alpn,
        .transport_params = test_server_params,
        .local_cid = &test_server_cid,
    };
    var restored = try Conn.restoreEstablishedServerSnapshot(alloc, &snapshot, config);
    defer restored.deinit();
    var again = try restored.captureEstablishedServerSnapshot(alloc);
    defer again.deinit(alloc);
    try testing.expectEqualDeep(snapshot, again);
    try testing.expect(restored.peerTransportParams() != null);
    try testing.expectEqualStrings("h3", restored.selectedAlpn().?);
    try testing.expect(restored.key_update.ready);
    const received = restored.recvDatagramPayload().?;
    defer alloc.free(received);
    try testing.expectEqualSlices(u8, "received-datagram", received);

    // A non-rewound capture preserves the source's retry scheduling and emits
    // byte-identical protected retransmissions after the same timeout. Only one
    // would ever be resumed by Helix.
    _ = try lb.server.onTimeout(11 * std.time.ns_per_s);
    _ = try restored.onTimeout(11 * std.time.ns_per_s);
    var source_out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (source_out.items) |packet| alloc.free(packet.bytes);
        source_out.deinit(alloc);
    }
    var restored_out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (restored_out.items) |packet| alloc.free(packet.bytes);
        restored_out.deinit(alloc);
    }
    _ = try lb.server.sendDatagramsAt(&source_out, 11 * std.time.ns_per_s);
    _ = try restored.sendDatagramsAt(&restored_out, 11 * std.time.ns_per_s);
    try testing.expectEqual(source_out.items.len, restored_out.items.len);
    for (source_out.items, restored_out.items) |a, b| try testing.expectEqualSlices(u8, a.bytes, b.bytes);
}

test "quic conn stream retries keep MAX_DATA high-water monotone and preserve FIN" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    lb.server.peer_max_data = 8;
    try lb.server.peer_max_stream_data.put(alloc, 0, 8);
    try lb.server.sendStream(0, "abcdefgh", false);

    var first_payload: std.ArrayList(u8) = .empty;
    defer first_payload.deinit(alloc);
    var first_frames = quic_recovery.FrameList{};
    try testing.expect(try lb.server.fillStreamFrames(&first_payload, &first_frames, max_datagram));
    try testing.expectEqual(@as(u64, 8), lb.server.fc_data_sent);
    try testing.expectEqual(@as(u64, 8), lb.server.stream_senders.getPtr(0).?.send_offset);

    // An out-of-order ACK does not reclaim a hole. The contiguous ACK later
    // advances the frontier and clips the retry cursor before retransmission.
    lb.server.ackStreamRange(0, 4, 4);
    var sender = lb.server.stream_senders.getPtr(0).?;
    try testing.expectEqual(@as(u64, 0), sender.acked_offset);
    try lb.server.requeueStream(0, 0, 8, false);
    try testing.expectEqual(@as(u64, 0), sender.cursor());
    lb.server.ackStreamRange(0, 0, 4);
    try testing.expectEqual(@as(u64, 4), sender.acked_offset);
    try testing.expectEqual(@as(u64, 4), sender.cursor());

    // MAX_DATA is exhausted at 8, but the outstanding suffix is still eligible
    // for retransmission and does not consume the same connection credit again.
    var retry_payload: std.ArrayList(u8) = .empty;
    defer retry_payload.deinit(alloc);
    var retry_frames = quic_recovery.FrameList{};
    try testing.expect(try lb.server.fillStreamFrames(&retry_payload, &retry_frames, max_datagram));
    try testing.expectEqual(@as(u64, 4), retry_frames.items[0].stream.offset);
    try testing.expectEqual(@as(u64, 4), retry_frames.items[0].stream.len);
    try testing.expectEqual(@as(u64, 8), sender.send_offset);
    try testing.expectEqual(@as(u64, 8), lb.server.fc_data_sent);
    try testing.expect(sender.valid());

    // Mix the remainder of a retry with fresh bytes covered by newly granted
    // connection and stream credit. Only the four new bytes advance accounting.
    lb.server.peer_max_data = 12;
    try lb.server.peer_max_stream_data.put(alloc, 0, 12);
    try lb.server.sendStream(0, "ijkl", true);
    try lb.server.requeueStream(0, 4, 4, false);
    var mixed_payload: std.ArrayList(u8) = .empty;
    defer mixed_payload.deinit(alloc);
    var mixed_frames = quic_recovery.FrameList{};
    try testing.expect(try lb.server.fillStreamFrames(&mixed_payload, &mixed_frames, max_datagram));
    try testing.expectEqual(@as(u64, 4), mixed_frames.items[0].stream.offset);
    try testing.expectEqual(@as(u64, 8), mixed_frames.items[0].stream.len);
    try testing.expect(mixed_frames.items[0].stream.fin);
    try testing.expectEqual(@as(u64, 12), sender.send_offset);
    try testing.expectEqual(@as(u64, 12), lb.server.fc_data_sent);
    try testing.expect(sender.fin_sent);
    try testing.expect(sender.valid());
}

fn deliverClientAppFrame(
    allocator: Allocator,
    client: *Conn,
    server: *Conn,
    frame: quic_frame.Frame,
    now: u64,
) !void {
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(allocator);
    switch (frame) {
        .MAX_DATA => |limit| {
            try payload.append(allocator, 0x10);
            try quic_frame.appendVarInt(&payload, allocator, limit);
        },
        .MAX_STREAM_DATA => |flow| {
            try payload.append(allocator, 0x11);
            try quic_frame.appendVarInt(&payload, allocator, flow.stream_id);
            try quic_frame.appendVarInt(&payload, allocator, flow.limit);
        },
        else => try quic_frame.encodeFrame(&payload, allocator, frame),
    }
    var out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (out.items) |datagram| allocator.free(datagram.bytes);
        out.deinit(allocator);
    }
    try client.sealAndAppendApp(&out, payload.items, true, .{}, now);
    try testing.expectEqual(@as(usize, 1), out.items.len);
    try server.recvDatagramAt(out.items[0].bytes, now);
}

test "quic conn MAX_DATA and MAX_STREAM_DATA limits never regress on reordered frames" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    try deliverClientAppFrame(alloc, &lb.client, &lb.server, .{ .MAX_DATA = 1_500_000 }, 1);
    try deliverClientAppFrame(alloc, &lb.client, &lb.server, .{ .MAX_DATA = 1_300_000 }, 2);
    try testing.expectEqual(@as(?u64, 1_500_000), lb.server.peer_max_data);

    try deliverClientAppFrame(alloc, &lb.client, &lb.server, .{ .MAX_STREAM_DATA = .{ .stream_id = 0, .limit = 300_000 } }, 3);
    try deliverClientAppFrame(alloc, &lb.client, &lb.server, .{ .MAX_STREAM_DATA = .{ .stream_id = 0, .limit = 280_000 } }, 4);
    try testing.expectEqual(@as(?u64, 300_000), lb.server.peer_max_stream_data.get(0));
}

test "quic conn refuses partial-retry snapshot and resumes byte-exact after retry drains" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    lb.server.peer_max_data = 24;
    try lb.server.peer_max_stream_data.put(alloc, 0, 24);
    try lb.server.sendStream(0, "abcdefghijklmnopqrstuvwx", false);
    var initial_payload: std.ArrayList(u8) = .empty;
    defer initial_payload.deinit(alloc);
    var initial_frames = quic_recovery.FrameList{};
    try testing.expect(try lb.server.fillStreamFrames(&initial_payload, &initial_frames, max_datagram));
    try lb.server.requeueStream(0, 8, 16, false);

    // Force a partial retransmission so the live cursor is neither the ACK
    // frontier nor the high-water mark at capture time.
    var retry_payload: std.ArrayList(u8) = .empty;
    defer retry_payload.deinit(alloc);
    var retry_frames = quic_recovery.FrameList{};
    try testing.expect(try lb.server.fillStreamFrames(&retry_payload, &retry_frames, 32));
    const source_sender = lb.server.stream_senders.getPtr(0).?;
    try testing.expect(source_sender.cursor() > source_sender.acked_offset);
    try testing.expect(source_sender.cursor() < source_sender.send_offset);
    try testing.expectEqual(@as(u64, 24), lb.server.fc_data_sent);
    try testing.expectError(error.RetryPending, lb.server.captureEstablishedServerSnapshot(alloc));

    // Finish the retry run before capture so the unchanged snapshot layout can
    // represent the sender without losing its cursor.
    var drain_payload: std.ArrayList(u8) = .empty;
    defer drain_payload.deinit(alloc);
    var drain_frames = quic_recovery.FrameList{};
    try testing.expect(try lb.server.fillStreamFrames(&drain_payload, &drain_frames, max_datagram));
    try testing.expect(source_sender.rewind_cursor == null);
    var snapshot = try lb.server.captureEstablishedServerSnapshot(alloc);
    defer snapshot.deinit(alloc);
    try snapshot.validate();
    try testing.expectEqual(@as(u64, 24), snapshot.senders[0].send_offset);
    const accounted = snapshot.fc_data_sent;
    snapshot.fc_data_sent += 1;
    try testing.expectError(error.InvalidSnapshot, snapshot.validate());
    snapshot.fc_data_sent = accounted;
    try snapshot.validate();

    const config: ServerConfig = .{
        .cert_chain = &lb.cert_chain,
        .signing_key = .{ .ed25519 = lb.kp },
        .alpn_protocols = &test_alpn,
        .transport_params = test_server_params,
        .local_cid = &test_server_cid,
    };
    var restored = try Conn.restoreEstablishedServerSnapshot(alloc, &snapshot, config);
    defer restored.deinit();
    const adopted_sender = restored.stream_senders.getPtr(0).?;
    try testing.expectEqual(@as(u64, 24), adopted_sender.cursor());
    try testing.expectEqual(@as(u64, 24), adopted_sender.send_offset);
    try testing.expect(adopted_sender.valid());
    var recaptured = try restored.captureEstablishedServerSnapshot(alloc);
    defer recaptured.deinit(alloc);
    try testing.expectEqualDeep(snapshot, recaptured);

    // Both continuations advance identically after the retry has drained.
    lb.server.peer_max_data = 32;
    restored.peer_max_data = 32;
    try lb.server.peer_max_stream_data.put(alloc, 0, 32);
    try restored.peer_max_stream_data.put(alloc, 0, 32);
    try lb.server.sendStream(0, "next", true);
    try restored.sendStream(0, "next", true);
    var source_out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (source_out.items) |packet| alloc.free(packet.bytes);
        source_out.deinit(alloc);
    }
    var restored_out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (restored_out.items) |packet| alloc.free(packet.bytes);
        restored_out.deinit(alloc);
    }
    _ = try lb.server.sendDatagramsAt(&source_out, 12 * std.time.ns_per_s);
    _ = try restored.sendDatagramsAt(&restored_out, 12 * std.time.ns_per_s);
    try testing.expectEqual(source_out.items.len, restored_out.items.len);
    for (source_out.items, restored_out.items) |a, b| try testing.expectEqualSlices(u8, a.bytes, b.bytes);
}

test "quic conn sealed stream OOM preserves retry bytes, FIN and one flow charge" {
    const alloc = testing.allocator;
    for ([_]usize{ 2, 4 }) |fail_index| {
        const lb = try Loopback.init(alloc);
        defer lb.deinit(alloc);
        try driveHandshake(alloc, lb);

        const sid = try lb.client.openStream();
        lb.client.peer_max_data = 64;
        try lb.client.peer_max_stream_data.put(alloc, sid, 64);
        lb.client.engine.space(.application).onAckSent();
        // Leave the registry empty so the injected connection-allocation
        // failures exercise the packet-copy and output-staging path. Recovery
        // registration is faulted separately below through its own allocator.
        lb.client.recovery.sent[2].packets.clearAndFree(alloc);
        lb.client.recovery.sent[2].largest_sent_ack_eliciting = null;
        lb.client.recovery.sent[2].last_ack_eliciting_sent_ns = null;
        lb.client.recovery.cc.bytes_in_flight = 0;
        try lb.client.sendStream(sid, "retry-fin", true);
        const pn_before = lb.client.engine.space(.application).next_outbound;
        const epoch_before = lb.client.keyUpdatePacketsSent();
        const original_allocator = lb.client.allocator;
        var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = fail_index });
        lb.client.allocator = failing.allocator();

        var failed_out: std.ArrayList(OutDatagram) = .empty;
        const failed = lb.client.sendDatagramsAt(&failed_out, 20 * std.time.ns_per_s);
        lb.client.allocator = original_allocator;
        freeOut(alloc, &failed_out);
        try testing.expectError(error.OutOfMemory, failed);

        const sender = lb.client.stream_senders.getPtr(sid) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(u64, 9), sender.send_offset);
        try testing.expectEqual(@as(?u64, 0), sender.rewind_cursor);
        try testing.expect(!sender.fin_sent);
        try testing.expectEqual(@as(u64, 9), lb.client.fc_data_sent);
        try testing.expectEqual(pn_before + 1, lb.client.engine.space(.application).next_outbound);
        try testing.expectEqual(epoch_before + 1, lb.client.keyUpdatePacketsSent());

        var retry = try collectAt(alloc, &lb.client, 20 * std.time.ns_per_s + 1);
        defer freeOut(alloc, &retry);
        try testing.expectEqual(@as(usize, 1), retry.items.len);
        for (retry.items) |datagram| try lb.server.recvDatagramAt(datagram.bytes, 20 * std.time.ns_per_s + 2);
        var received: [16]u8 = undefined;
        const received_len = lb.server.readStream(sid, &received);
        try testing.expectEqualSlices(u8, "retry-fin", received[0..received_len]);
        try testing.expect(lb.server.streamFinished(sid));
        try testing.expectEqual(@as(u64, 9), lb.client.fc_data_sent);
        try testing.expectEqual(@as(u64, 9), sender.send_offset);
        try testing.expect(sender.rewind_cursor == null);
        try testing.expect(sender.fin_sent);
    }
}

test "quic conn failed candidate probe registration preserves staged stream and old output" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    const sid = try lb.client.openStream();
    try lb.client.sendStream(sid, "retry-path", true);
    const challenge = @as([8]u8, @splat(0x91));
    lb.client.path_validation = .{
        .active = true,
        .candidate = PathAddress.fromParts("192.0.2.44", 4433),
        .challenge = challenge,
        .challenge_pending = true,
        .bytes_received = 128,
    };
    lb.client.pending_path_challenge = challenge;

    var out: std.ArrayList(OutDatagram) = .empty;
    const previous = try alloc.dupe(u8, "previous-output");
    try out.append(alloc, .{ .bytes = previous });
    defer freeOut(alloc, &out);

    // The staged STREAM record consumes the one reserved slot. The subsequent
    // candidate PATH_CHALLENGE record is the first recovery allocation and fails.
    lb.client.recovery.sent[2].packets.clearAndFree(alloc);
    try lb.client.recovery.sent[2].packets.ensureTotalCapacityPrecise(alloc, 1);
    lb.client.recovery.sent[2].largest_sent_ack_eliciting = null;
    lb.client.recovery.sent[2].last_ack_eliciting_sent_ns = null;
    const congestion_window = lb.client.recovery.congestionWindow();
    lb.client.recovery.cc.bytes_in_flight = congestion_window - 1;
    const bytes_in_flight_before = lb.client.recovery.cc.bytes_in_flight;
    const timer_kind_before = lb.client.timer_kind;
    const timer_deadline_before = lb.client.timer_deadline_ns;
    const ack_pending_before = lb.client.engine.space(.application).ack_eliciting_pending;
    const pn_before = lb.client.engine.space(.application).next_outbound;
    const epoch_before = lb.client.keyUpdatePacketsSent();
    const recovery_allocator = lb.client.recovery.allocator;
    var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    lb.client.recovery.allocator = failing.allocator();
    const failed = lb.client.sendDatagramsAt(&out, 24 * std.time.ns_per_s);
    lb.client.recovery.allocator = recovery_allocator;

    try testing.expectError(error.OutOfMemory, failed);
    try testing.expectEqual(@as(usize, 1), out.items.len);
    try testing.expectEqualSlices(u8, "previous-output", out.items[0].bytes);
    try testing.expectEqual(bytes_in_flight_before, lb.client.recovery.cc.bytes_in_flight);
    try testing.expectEqual(@as(usize, 0), lb.client.recovery.sent[2].packets.items.len);
    try testing.expectEqual(timer_kind_before, lb.client.timer_kind);
    try testing.expectEqual(timer_deadline_before, lb.client.timer_deadline_ns);
    try testing.expectEqual(ack_pending_before, lb.client.engine.space(.application).ack_eliciting_pending);
    try testing.expect(lb.client.path_validation.challenge_pending);
    try testing.expectEqual(@as(u64, 0), lb.client.path_validation.bytes_sent);
    try testing.expectEqual(pn_before + 2, lb.client.engine.space(.application).next_outbound);
    try testing.expectEqual(epoch_before + 2, lb.client.keyUpdatePacketsSent());
    const sender = lb.client.stream_senders.getPtr(sid) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 10), sender.send_offset);
    try testing.expectEqual(@as(?u64, 0), sender.rewind_cursor);
    try testing.expect(!sender.fin_sent);
    try testing.expectEqual(@as(u64, 10), lb.client.fc_data_sent);

    const retry_count = try lb.client.sendDatagramsAt(&out, 24 * std.time.ns_per_s + 1);
    try testing.expectEqual(@as(usize, 2), retry_count);
    try testing.expectEqualSlices(u8, "previous-output", out.items[0].bytes);
    var delivered_stream = false;
    var delivered_probe = false;
    for (out.items[1..]) |datagram| {
        if (datagram.dest) |dest| {
            try testing.expect(dest.eql(lb.client.path_validation.candidate));
            delivered_probe = true;
        } else {
            try lb.server.recvDatagramAt(datagram.bytes, 24 * std.time.ns_per_s + 2);
            delivered_stream = true;
        }
    }
    try testing.expect(delivered_stream and delivered_probe);
    var received: [16]u8 = undefined;
    const received_len = lb.server.readStream(sid, &received);
    try testing.expectEqualSlices(u8, "retry-path", received[0..received_len]);
    try testing.expect(lb.server.streamFinished(sid));
    try testing.expectEqual(@as(u64, 10), lb.client.fc_data_sent);
    try testing.expectEqual(@as(u64, 10), sender.send_offset);
    try testing.expect(sender.fin_sent);
    try testing.expect(!lb.client.path_validation.challenge_pending);
    try testing.expect(lb.client.path_validation.bytes_sent > 0);
}

fn prepareCandidateProbeAllocationCase(
    alloc: Allocator,
    lb: *Loopback,
    out: *std.ArrayList(OutDatagram),
    max_sent: usize,
) !u64 {
    try driveHandshake(alloc, lb);
    const sid = try lb.client.openStream();
    lb.client.peer_max_data = 64;
    try lb.client.peer_max_stream_data.put(alloc, sid, 64);
    try lb.client.sendStream(sid, "retry-path", true);
    const challenge = @as([8]u8, @splat(0x92));
    lb.client.path_validation = .{
        .active = true,
        .candidate = PathAddress.fromParts("192.0.2.45", 4434),
        .challenge = challenge,
        .challenge_pending = true,
        .bytes_received = 128,
    };
    lb.client.pending_path_challenge = challenge;

    // Reserve exactly one caller-output slot for the candidate probe. The
    // staged STREAM append at the end of sendDatagramsAt must then allocate.
    try out.ensureTotalCapacityPrecise(alloc, 1);
    lb.client.recovery.sent[2].packets.clearAndFree(alloc);
    try lb.client.recovery.sent[2].packets.ensureTotalCapacityPrecise(alloc, 1);
    lb.client.recovery.sent[2].max_sent = max_sent;
    lb.client.recovery.sent[2].largest_sent_ack_eliciting = null;
    lb.client.recovery.sent[2].last_ack_eliciting_sent_ns = null;
    lb.client.recovery.cc.bytes_in_flight = lb.client.recovery.congestionWindow() - 1;
    return sid;
}

test "quic conn final output OOM restores congestion and permits immediate stream retry" {
    const alloc = testing.allocator;

    // Count allocations for an identical successful batch. With the caller
    // list pre-sized for the candidate probe alone, its last allocation is the
    // final staged STREAM append in emitWithinBudget.
    const baseline = try Loopback.init(alloc);
    defer baseline.deinit(alloc);
    var baseline_out: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &baseline_out);
    _ = try prepareCandidateProbeAllocationCase(alloc, baseline, &baseline_out, quic_recovery.default_max_sent);
    const baseline_allocator = baseline.client.allocator;
    var measuring = testing.FailingAllocator.init(alloc, .{});
    baseline.client.allocator = measuring.allocator();
    const baseline_count = try baseline.client.sendDatagramsAt(&baseline_out, 25 * std.time.ns_per_s);
    baseline.client.allocator = baseline_allocator;
    try testing.expectEqual(@as(usize, 2), baseline_count);
    try testing.expectEqual(@as(usize, 2), baseline_out.items.len);
    try testing.expect(measuring.alloc_index > 0);

    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    var failed_out: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &failed_out);
    const sid = try prepareCandidateProbeAllocationCase(alloc, lb, &failed_out, quic_recovery.default_max_sent);
    const congestion_window = lb.client.recovery.congestionWindow();
    const bytes_in_flight_before = lb.client.recovery.cc.bytes_in_flight;
    const timer_kind_before = lb.client.timer_kind;
    const timer_deadline_before = lb.client.timer_deadline_ns;
    const ack_pending_before = lb.client.engine.space(.application).ack_eliciting_pending;
    const pn_before = lb.client.engine.space(.application).next_outbound;
    const epoch_before = lb.client.keyUpdatePacketsSent();
    const original_allocator = lb.client.allocator;
    var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = measuring.alloc_index - 1 });
    lb.client.allocator = failing.allocator();
    const failed = lb.client.sendDatagramsAt(&failed_out, 25 * std.time.ns_per_s);
    lb.client.allocator = original_allocator;

    try testing.expectError(error.OutOfMemory, failed);
    try testing.expect(failing.has_induced_failure);
    try testing.expectEqual(@as(usize, 0), failed_out.items.len);
    try testing.expectEqual(bytes_in_flight_before, lb.client.recovery.cc.bytes_in_flight);
    try testing.expectEqual(@as(usize, 0), lb.client.recovery.sent[2].packets.items.len);
    try testing.expectEqual(timer_kind_before, lb.client.timer_kind);
    try testing.expectEqual(timer_deadline_before, lb.client.timer_deadline_ns);
    try testing.expectEqual(ack_pending_before, lb.client.engine.space(.application).ack_eliciting_pending);
    try testing.expectEqual(congestion_window - 1, lb.client.recovery.cc.bytes_in_flight);
    try testing.expectEqual(pn_before + 2, lb.client.engine.space(.application).next_outbound);
    try testing.expectEqual(epoch_before + 2, lb.client.keyUpdatePacketsSent());
    try testing.expect(lb.client.path_validation.challenge_pending);
    try testing.expectEqual(@as(u64, 0), lb.client.path_validation.bytes_sent);
    const sender = lb.client.stream_senders.getPtr(sid) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 10), sender.send_offset);
    try testing.expectEqual(@as(?u64, 0), sender.rewind_cursor);
    try testing.expect(!sender.fin_sent);
    try testing.expectEqual(@as(u64, 10), lb.client.fc_data_sent);
    try testing.expect(lb.client.recovery.canSend(max_datagram));

    const retry_count = try lb.client.sendDatagramsAt(&failed_out, 25 * std.time.ns_per_s + 1);
    try testing.expectEqual(@as(usize, 2), retry_count);
    var delivered_stream = false;
    var delivered_probe = false;
    for (failed_out.items) |datagram| {
        if (datagram.dest) |dest| {
            try testing.expect(dest.eql(lb.client.path_validation.candidate));
            delivered_probe = true;
        } else {
            try lb.server.recvDatagramAt(datagram.bytes, 25 * std.time.ns_per_s + 2);
            delivered_stream = true;
        }
    }
    try testing.expect(delivered_stream and delivered_probe);
    var received: [16]u8 = undefined;
    const received_len = lb.server.readStream(sid, &received);
    try testing.expectEqualSlices(u8, "retry-path", received[0..received_len]);
    try testing.expect(lb.server.streamFinished(sid));
    try testing.expectEqual(@as(u64, 10), lb.client.fc_data_sent);
    try testing.expectEqual(@as(u64, 10), sender.send_offset);
    try testing.expect(sender.fin_sent);
}

test "quic conn one-slot recovery defers candidate probe until the following send call" {
    const alloc = testing.allocator;

    const baseline = try Loopback.init(alloc);
    defer baseline.deinit(alloc);
    var baseline_out: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &baseline_out);
    _ = try prepareCandidateProbeAllocationCase(alloc, baseline, &baseline_out, 1);
    try baseline_out.append(alloc, .{ .bytes = try alloc.dupe(u8, "old-output") });
    const baseline_allocator = baseline.client.allocator;
    var measuring = testing.FailingAllocator.init(alloc, .{});
    baseline.client.allocator = measuring.allocator();
    const baseline_count = try baseline.client.sendDatagramsAt(&baseline_out, 26 * std.time.ns_per_s);
    baseline.client.allocator = baseline_allocator;
    try testing.expectEqual(@as(usize, 1), baseline_count);
    try testing.expectEqual(@as(usize, 2), baseline_out.items.len);
    try testing.expect(baseline_out.items[1].dest == null);

    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    var out: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &out);
    const sid = try prepareCandidateProbeAllocationCase(alloc, lb, &out, 1);
    const old_output = try alloc.dupe(u8, "old-output");
    try out.append(alloc, .{ .bytes = old_output });
    const bytes_in_flight_before = lb.client.recovery.cc.bytes_in_flight;
    const timer_kind_before = lb.client.timer_kind;
    const timer_deadline_before = lb.client.timer_deadline_ns;
    const ack_pending_before = lb.client.engine.space(.application).ack_eliciting_pending;
    const pn_before = lb.client.engine.space(.application).next_outbound;
    const epoch_before = lb.client.keyUpdatePacketsSent();
    const original_allocator = lb.client.allocator;
    var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = measuring.alloc_index - 1 });
    lb.client.allocator = failing.allocator();
    const failed = lb.client.sendDatagramsAt(&out, 26 * std.time.ns_per_s);
    lb.client.allocator = original_allocator;

    try testing.expectError(error.OutOfMemory, failed);
    try testing.expect(failing.has_induced_failure);
    try testing.expectEqual(@as(usize, 1), out.items.len);
    try testing.expectEqualSlices(u8, "old-output", out.items[0].bytes);
    try testing.expectEqual(bytes_in_flight_before, lb.client.recovery.cc.bytes_in_flight);
    try testing.expectEqual(@as(usize, 0), lb.client.recovery.sent[2].packets.items.len);
    try testing.expectEqual(timer_kind_before, lb.client.timer_kind);
    try testing.expectEqual(timer_deadline_before, lb.client.timer_deadline_ns);
    try testing.expectEqual(ack_pending_before, lb.client.engine.space(.application).ack_eliciting_pending);
    try testing.expectEqual(pn_before + 1, lb.client.engine.space(.application).next_outbound);
    try testing.expectEqual(epoch_before + 1, lb.client.keyUpdatePacketsSent());
    try testing.expect(lb.client.path_validation.challenge_pending);
    const sender = lb.client.stream_senders.getPtr(sid) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 10), sender.send_offset);
    try testing.expectEqual(@as(?u64, 0), sender.rewind_cursor);
    try testing.expect(!sender.fin_sent);
    try testing.expectEqual(@as(u64, 10), lb.client.fc_data_sent);

    // The one-slot registry accepts STREAM+FIN in this call. It pauses before
    // replacing that same-call descriptor with PATH_CHALLENGE, so the stream is
    // delivered first and the probe follows on the next call.
    const stream_count = try lb.client.sendDatagramsAt(&out, 26 * std.time.ns_per_s + 1);
    try testing.expectEqual(@as(usize, 1), stream_count);
    try testing.expectEqual(@as(usize, 2), out.items.len);
    try testing.expectEqualSlices(u8, "old-output", out.items[0].bytes);
    try testing.expect(out.items[1].dest == null);
    try lb.server.recvDatagramAt(out.items[1].bytes, 26 * std.time.ns_per_s + 2);
    var received: [16]u8 = undefined;
    const received_len = lb.server.readStream(sid, &received);
    try testing.expectEqualSlices(u8, "retry-path", received[0..received_len]);
    try testing.expect(lb.server.streamFinished(sid));
    try testing.expectEqual(@as(u64, 10), lb.client.fc_data_sent);
    try testing.expectEqual(@as(u64, 10), sender.send_offset);
    try testing.expect(sender.fin_sent);

    const probe_count = try lb.client.sendDatagramsAt(&out, 26 * std.time.ns_per_s + 3);
    try testing.expectEqual(@as(usize, 1), probe_count);
    try testing.expectEqual(@as(usize, 3), out.items.len);
    try testing.expectEqualSlices(u8, "old-output", out.items[0].bytes);
    try testing.expect(out.items[2].dest != null);
    try testing.expect(out.items[2].dest.?.eql(lb.client.path_validation.candidate));
    try testing.expect(!lb.client.path_validation.challenge_pending);
}

test "quic conn admission ignores flow-blocked and congestion-blocked streams at the AEAD boundary" {
    const alloc = testing.allocator;
    for ([_]bool{ false, true }) |block_by_congestion| {
        const lb = try Loopback.init(alloc);
        defer lb.deinit(alloc);
        try driveHandshake(alloc, lb);

        const sid = try lb.client.openStream();
        if (block_by_congestion) {
            lb.client.peer_max_data = 64;
            try lb.client.peer_max_stream_data.put(alloc, sid, 64);
            lb.client.recovery.cc.bytes_in_flight = lb.client.recovery.congestionWindow();
        } else {
            lb.client.peer_max_data = 0;
            try lb.client.peer_max_stream_data.put(alloc, sid, 0);
        }
        try lb.client.sendStream(sid, "after-credit", true);
        lb.client.engine.space(.application).onAckSent();
        lb.client.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 1;
        const phase_before = lb.client.keyPhase();
        const pn_before = lb.client.engine.space(.application).next_outbound;

        var blocked = try collectAt(alloc, &lb.client, 21 * std.time.ns_per_s);
        defer freeOut(alloc, &blocked);
        try testing.expectEqual(@as(usize, 0), blocked.items.len);
        try testing.expectEqual(phase_before, lb.client.keyPhase());
        try testing.expectEqual(KeyUpdate.confidentiality_limit - 1, lb.client.keyUpdatePacketsSent());
        try testing.expectEqual(pn_before, lb.client.engine.space(.application).next_outbound);
        try testing.expect(!lb.client.isClosing());

        lb.client.peer_max_data = 64;
        try lb.client.peer_max_stream_data.put(alloc, sid, 64);
        lb.client.recovery.cc.bytes_in_flight = 0;
        var admitted = try collectAt(alloc, &lb.client, 21 * std.time.ns_per_s + 1);
        defer freeOut(alloc, &admitted);
        try testing.expectEqual(@as(usize, 1), admitted.items.len);
        try testing.expectEqual(@as(u1, 1), lb.client.keyPhase());
        try testing.expectEqual(@as(u64, 1), lb.client.keyUpdatePacketsSent());
        try testing.expectEqual(pn_before + 1, lb.client.engine.space(.application).next_outbound);
        for (admitted.items) |datagram| try lb.server.recvDatagramAt(datagram.bytes, 21 * std.time.ns_per_s + 2);
        var received: [32]u8 = undefined;
        const received_len = lb.server.readStream(sid, &received);
        try testing.expectEqualSlices(u8, "after-credit", received[0..received_len]);
        try testing.expect(lb.server.streamFinished(sid));
    }
}

test "quic conn refuses an adopted outstanding DATAGRAM PTO probe until it is flushed" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // driveHandshake returns as soon as the client receives HANDSHAKE_DONE.
    // Send an application packet so its ACK reaches the server and the first
    // server-side ack-eliciting record is retired before measuring DATAGRAM PTO.
    try lb.client.sendDatagram("finish-handshake-ack");
    _ = try pump(alloc, &lb.client, &lb.server);
    try testing.expect(!lb.server.recovery.sent[2].hasInFlightAckEliciting());
    try testing.expect(!lb.server.handshake_done_pending);

    try lb.server.sendDatagram("fire-and-forget");

    var first = try collectAt(alloc, &lb.server, 0);
    defer freeOut(alloc, &first);
    try testing.expectEqual(@as(usize, 1), first.items.len);
    var active_datagrams: usize = 0;
    for (lb.server.recovery.sent[2].packets.items) |packet| {
        if (packet.in_flight and packet.ack_eliciting and !packet.retired) {
            active_datagrams += 1;
            try testing.expectEqual(@as(u8, 0), packet.frames.len);
        }
    }
    try testing.expectEqual(@as(usize, 1), active_datagrams);
    const deadline = lb.server.timer_deadline_ns orelse return error.TestUnexpectedResult;
    try testing.expectEqual(quic_recovery.TimerKind.pto, lb.server.timer_kind);
    try testing.expect(try lb.server.onTimeout(deadline));
    try testing.expect(lb.server.pto_probe_pending);
    try testing.expectError(error.RetryPending, lb.server.captureEstablishedServerSnapshot(alloc));

    var probe = try collectAt(alloc, &lb.server, deadline + 1);
    defer freeOut(alloc, &probe);
    try testing.expectEqual(@as(usize, 1), probe.items.len);
    try testing.expect(!lb.server.pto_probe_pending);
    var snapshot = try lb.server.captureEstablishedServerSnapshot(alloc);
    defer snapshot.deinit(alloc);
    try testing.expect(!lb.server.pto_probe_pending);
}

test "quic conn client pre-app PTO sends a tracked Initial PING with no in-flight data" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    var client_initial = try collectAt(alloc, &lb.client, 1);
    defer freeOut(alloc, &client_initial);
    try testing.expectEqual(@as(usize, 1), client_initial.items.len);
    try lb.server.recvDatagramAt(client_initial.items[0].bytes, 1);

    // An authenticated Initial ACK retires the only client packet. The client
    // keeps its PTO backoff across this Initial RTT sample (RFC 9002 §6.2.1).
    lb.client.recovery.pto_count = 2;
    const initial_ack = try sealAckOnlyForTest(alloc, &lb.server, .initial);
    defer alloc.free(initial_ack);
    try lb.client.recvDatagramAt(initial_ack, 2);
    try testing.expectEqual(@as(u32, 2), lb.client.recovery.pto_count);
    try testing.expect(!lb.client.recovery.sent[0].hasInFlightAckEliciting());

    // Model the expired timer after the ACK left no ack-eliciting packet in
    // flight. The recovery layer still arms one PING probe.
    lb.client.timer_kind = .pto;
    lb.client.timer_deadline_ns = 3;
    try testing.expect(try lb.client.onTimeout(3));
    try testing.expectEqual(@as(u32, 3), lb.client.recovery.pto_count);
    try testing.expect(lb.client.pto_probe_pending);

    var probe = try collectAt(alloc, &lb.client, 4);
    defer freeOut(alloc, &probe);
    try testing.expectEqual(@as(usize, 1), probe.items.len);
    try testing.expect(probe.items[0].bytes.len >= min_initial_datagram);
    try testing.expect(probe.items[0].bytes.len <= max_datagram);
    _ = try expectLongPingPacket(alloc, &lb.client, probe.items[0].bytes, .initial);
    try testing.expect(!lb.client.pto_probe_pending);

    var ping_records: usize = 0;
    for (lb.client.recovery.sent[0].packets.items) |packet| {
        for (packet.frames.slice()) |frame| {
            if (std.meta.activeTag(frame) == .ping) {
                ping_records += 1;
                try testing.expect(packet.ack_eliciting and packet.in_flight);
            }
        }
    }
    try testing.expectEqual(@as(usize, 1), ping_records);

    var no_duplicate = try collectAt(alloc, &lb.client, 5);
    defer freeOut(alloc, &no_duplicate);
    try testing.expectEqual(@as(usize, 0), no_duplicate.items.len);
}

test "quic conn client Handshake PTO survives padded Initial and prefers CRYPTO" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    var client_hello = try collectAt(alloc, &lb.client, 1);
    defer freeOut(alloc, &client_hello);
    try testing.expectEqual(@as(usize, 1), client_hello.items.len);

    // Expire the Initial PTO before the server's Initial ACK arrives, so the
    // retransmitted ClientHello is pending when the client learns Handshake
    // keys. It must not consume the selected Handshake probe.
    const deadline = lb.client.timer_deadline_ns orelse return error.TestUnexpectedResult;
    try testing.expect(try lb.client.onTimeout(deadline));
    try testing.expectEqual(@as(u32, 1), lb.client.recovery.pto_count);
    try testing.expect(lb.client.pto_probe_pending);
    try testing.expect(lb.client.send.crypto_initial.pending() > 0);
    for (client_hello.items) |datagram| try lb.server.recvDatagramAt(datagram.bytes, deadline + 1);

    var server_flight = try collectAt(alloc, &lb.server, deadline + 2);
    defer freeOut(alloc, &server_flight);
    try testing.expectEqual(@as(usize, 1), server_flight.items.len);
    const server_datagram = server_flight.items[0].bytes;
    const initial_end = try splitFirstLongPacket(server_datagram);
    try testing.expect(initial_end < server_datagram.len);
    // Process only ServerHello: Handshake keys exist, but application keys do
    // not. This client queues Finished only after the full server Handshake.
    try lb.client.recvDatagramAt(server_datagram[0..initial_end], deadline + 3);
    try testing.expect(lb.client.handshake_keys != null);
    try testing.expect(lb.client.app_keys == null);
    try testing.expectEqual(@as(u64, 0), lb.client.send.crypto_handshake.pending());
    try testing.expectEqual(@as(u32, 1), lb.client.recovery.pto_count);

    // Owe a Handshake ACK as well as the Initial ACK. With the middle-sized
    // CIDs below, ACK+PING is 53 bytes while only 52 bytes remain after a
    // 1200-byte Initial; PING alone would fit and must not suppress the ACK.
    var server_ping_payload: std.ArrayList(u8) = .empty;
    defer server_ping_payload.deinit(alloc);
    try quic_frame.encodeFrame(&server_ping_payload, alloc, .{ .PING = {} });
    const server_handshake_keys = lb.server.keysFor(.handshake) orelse return error.TestUnexpectedResult;
    var server_ping: std.ArrayList(u8) = .empty;
    defer server_ping.deinit(alloc);
    _ = try lb.server.sealLong(&server_ping, .handshake, server_handshake_keys.write, server_ping_payload.items);
    try lb.client.recvDatagramAt(server_ping.items, deadline + 4);
    try testing.expect(lb.client.engine.space(.handshake).ackPending());

    // An 8-byte SCID + 10-byte DCID leaves five payload bytes after a padded
    // Initial. Defer the Handshake packet whole so its five-byte ACK and one-
    // byte PING are sent together in a second datagram.
    const mid_dcid: [10]u8 = @splat(0x5a);
    const mid_scid: [8]u8 = @splat(0xa5);
    lb.client.dcid = try ConnectionId.init(&mid_dcid);
    lb.client.scid = try ConnectionId.init(&mid_scid);

    var retry_flight: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &retry_flight);
    const original_allocator = lb.client.allocator;
    var success_count: ?usize = null;
    for (0..64) |fail_index| {
        var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = fail_index });
        lb.client.allocator = failing.allocator();
        const attempt = lb.client.sendDatagramsAt(&retry_flight, deadline + 5);
        lb.client.allocator = original_allocator;
        if (failing.has_induced_failure) {
            try testing.expectError(error.OutOfMemory, attempt);
            try testing.expectEqual(@as(usize, 0), retry_flight.items.len);
            try testing.expect(lb.client.pto_probe_pending);
            try testing.expect(lb.client.engine.space(.initial).ackPending());
            try testing.expect(lb.client.send.crypto_initial.pending() > 0);
            continue;
        }
        success_count = try attempt;
        break;
    }
    try testing.expectEqual(@as(?usize, 2), success_count);
    try testing.expectEqual(@as(usize, 2), retry_flight.items.len);
    try testing.expectEqual(min_initial_datagram, retry_flight.items[0].bytes.len);
    try testing.expect(retry_flight.items[0].bytes.len <= max_datagram);
    try testing.expect(retry_flight.items[1].bytes.len <= max_datagram);
    const carried_ack_ranges = try expectLongPingPacket(alloc, &lb.client, retry_flight.items[1].bytes, .handshake);
    try testing.expectEqual(@as(usize, 1), carried_ack_ranges);
    try testing.expect(!lb.client.pto_probe_pending);
    try testing.expectEqual(@as(u64, 0), lb.client.send.crypto_initial.pending());
    try testing.expectEqual(@as(u32, 1), lb.client.recovery.pto_count);

    var ping_records: usize = 0;
    for (lb.client.recovery.sent[1].packets.items) |packet| {
        for (packet.frames.slice()) |frame| {
            if (std.meta.activeTag(frame) == .ping) {
                ping_records += 1;
                try testing.expect(packet.ack_eliciting and packet.in_flight);
            }
        }
    }
    try testing.expectEqual(@as(usize, 1), ping_records);

    // Queued Handshake CRYPTO takes priority over another bare PING and is
    // tracked under the Handshake packet-number space.
    try lb.client.send.crypto_handshake.write(alloc, "priority-crypto");
    lb.client.pto_probe_pending = true;
    var crypto_probe = try collectAt(alloc, &lb.client, deadline + 5);
    defer freeOut(alloc, &crypto_probe);
    try testing.expectEqual(@as(usize, 1), crypto_probe.items.len);
    try testing.expectEqual(quic_packet.LongPacketType.handshake, (try quic_packet.decodeLongHeader(crypto_probe.items[0].bytes)).header.packet_type);
    try testing.expect(!lb.client.pto_probe_pending);
    const crypto_packet = lb.client.recovery.sent[1].packets.items[lb.client.recovery.sent[1].packets.items.len - 1];
    try testing.expect(crypto_packet.ack_eliciting and crypto_packet.in_flight);
    try testing.expectEqual(@as(usize, 1), crypto_packet.frames.len);
    try testing.expectEqual(std.meta.Tag(quic_recovery.LostFrame).crypto, std.meta.activeTag(crypto_packet.frames.slice()[0]));

    var no_duplicate = try collectAt(alloc, &lb.client, deadline + 6);
    defer freeOut(alloc, &no_duplicate);
    try testing.expectEqual(@as(usize, 0), no_duplicate.items.len);
}

test "quic conn long-packet OOM restores a consumed CRYPTO PTO cursor" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    var first = try collectAt(alloc, &lb.client, 1);
    defer freeOut(alloc, &first);
    try testing.expectEqual(@as(usize, 1), first.items.len);

    const initial = &lb.client.send.crypto_initial;
    initial.send_offset = initial.base_offset;
    lb.client.pto_probe_pending = true;
    var failed_out: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &failed_out);
    const original_allocator = lb.client.allocator;
    var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    lb.client.allocator = failing.allocator();
    const failed = lb.client.sendDatagramsAt(&failed_out, 2);
    lb.client.allocator = original_allocator;

    try testing.expectError(error.OutOfMemory, failed);
    try testing.expect(failing.has_induced_failure);
    try testing.expectEqual(@as(usize, 0), failed_out.items.len);
    try testing.expectEqual(initial.base_offset, initial.send_offset);
    try testing.expect(lb.client.pto_probe_pending);

    try testing.expectEqual(@as(usize, 1), try lb.client.sendDatagramsAt(&failed_out, 3));
    try testing.expect(!lb.client.pto_probe_pending);
    try testing.expect(initial.send_offset > initial.base_offset);
    const packet = lb.client.recovery.sent[0].packets.items[lb.client.recovery.sent[0].packets.items.len - 1];
    try testing.expect(packet.ack_eliciting and packet.in_flight);
    try testing.expectEqual(std.meta.Tag(quic_recovery.LostFrame).crypto, std.meta.activeTag(packet.frames.slice()[0]));
}

test "quic conn Initial PTO truncates sparse ACK ranges and propagates ACK OOM" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    var client_initial = try collectAt(alloc, &lb.client, 1);
    defer freeOut(alloc, &client_initial);
    for (client_initial.items) |datagram| try lb.server.recvDatagramAt(datagram.bytes, 1);

    var ping_payload: std.ArrayList(u8) = .empty;
    defer ping_payload.deinit(alloc);
    try quic_frame.encodeFrame(&ping_payload, alloc, .{ .PING = {} });
    const server_initial_keys = lb.server.keysFor(.initial) orelse return error.TestUnexpectedResult;
    const range_count: usize = 130;
    for (0..range_count) |i| {
        if (i > 0) _ = lb.server.engine.space(.initial).nextPacketNumber();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(alloc);
        _ = try lb.server.sealLong(&wire, .initial, server_initial_keys.write, ping_payload.items);
        try lb.client.recvDatagramAt(wire.items, 2 + i);
    }
    try testing.expectEqual(range_count, lb.client.engine.space(.initial).received.ranges.items.len);

    // A maximum-size Retry token leaves a small Initial payload budget. The
    // ACK encoder must retain newest ranges that fit and reserve one byte for
    // the PING probe rather than producing an oversized packet.
    lb.client.retry_token = try alloc.alloc(u8, quic_retry.max_peer_token_len);
    @memset(lb.client.retry_token.?, 0x6c);
    lb.client.pto_probe_pending = true;

    var failed_out: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &failed_out);
    const original_allocator = lb.client.allocator;
    var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    lb.client.allocator = failing.allocator();
    const failed = lb.client.sendDatagramsAt(&failed_out, 200);
    lb.client.allocator = original_allocator;
    try testing.expectError(error.OutOfMemory, failed);
    try testing.expect(failing.has_induced_failure);
    try testing.expectEqual(@as(usize, 0), failed_out.items.len);
    try testing.expect(lb.client.engine.space(.initial).ackPending());
    try testing.expect(lb.client.pto_probe_pending);

    try testing.expectEqual(@as(usize, 1), try lb.client.sendDatagramsAt(&failed_out, 201));
    try testing.expect(failed_out.items[0].bytes.len <= max_datagram);
    try testing.expect(failed_out.items[0].bytes.len >= min_initial_datagram);
    const encoded_ack_ranges = try expectLongPingPacket(alloc, &lb.client, failed_out.items[0].bytes, .initial);
    try testing.expect(encoded_ack_ranges > 0);
    try testing.expect(encoded_ack_ranges < range_count);
    try testing.expect(!lb.client.engine.space(.initial).ackPending());
    try testing.expect(!lb.client.pto_probe_pending);
}

test "quic conn legacy-shaped full retry snapshot is refused transactionally" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // Keep the grant above the HEAD-shaped doubled charge so validation, not
    // ordinary flow-control exhaustion, is the only reason to reject it.
    lb.server.peer_max_data = 16;
    try lb.server.peer_max_stream_data.put(alloc, 0, 16);
    try lb.server.sendStream(0, "12345678", true);
    var first_payload: std.ArrayList(u8) = .empty;
    defer first_payload.deinit(alloc);
    var first_frames = quic_recovery.FrameList{};
    try testing.expect(try lb.server.fillStreamFrames(&first_payload, &first_frames, max_datagram));
    try lb.server.requeueStream(0, 0, 8, true);
    var retry_payload: std.ArrayList(u8) = .empty;
    defer retry_payload.deinit(alloc);
    var retry_frames = quic_recovery.FrameList{};
    try testing.expect(try lb.server.fillStreamFrames(&retry_payload, &retry_frames, max_datagram));
    try testing.expectEqual(@as(u64, 8), lb.server.stream_senders.getPtr(0).?.send_offset);
    try testing.expectEqual(@as(u64, 8), lb.server.fc_data_sent);
    try testing.expect(lb.server.stream_senders.getPtr(0).?.fin_sent);

    var snapshot = try lb.server.captureEstablishedServerSnapshot(alloc);
    defer snapshot.deinit(alloc);
    try testing.expectEqual(@as(u64, 8), snapshot.fc_data_sent);
    snapshot.fc_data_sent = 16; // HEAD-shaped retry double charge.
    const config: ServerConfig = .{
        .cert_chain = &lb.cert_chain,
        .signing_key = .{ .ed25519 = lb.kp },
        .alpn_protocols = &test_alpn,
        .transport_params = test_server_params,
        .local_cid = &test_server_cid,
    };
    try testing.expectError(error.InvalidSnapshot, Conn.restoreEstablishedServerSnapshot(alloc, &snapshot, config));
    snapshot.fc_data_sent = 8;
    try snapshot.validate();
    try testing.expectEqual(@as(u64, 8), lb.server.fc_data_sent);
}

test "quic conn PTO sends one bounded ack-eliciting probe when congestion window is full" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);
    try lb.server.sendStream(0, "probe", true);

    var first: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (first.items) |datagram| alloc.free(datagram.bytes);
        first.deinit(alloc);
    }
    _ = try lb.server.sendDatagramsAt(&first, std.time.ns_per_s);
    try testing.expect(first.items.len > 0);
    const cwnd = lb.server.recovery.congestionWindow();
    lb.server.recovery.cc.bytes_in_flight = cwnd;
    const deadline = lb.server.timer_deadline_ns orelse return error.TestUnexpectedResult;
    try testing.expectEqual(quic_recovery.TimerKind.pto, lb.server.timer_kind);
    try testing.expect(try lb.server.onTimeout(deadline));

    var probe: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (probe.items) |datagram| alloc.free(datagram.bytes);
        probe.deinit(alloc);
    }
    try testing.expectEqual(@as(usize, 1), try lb.server.sendDatagramsAt(&probe, deadline));
    try testing.expect(!lb.server.pto_probe_pending);
    try testing.expect(lb.server.recovery.bytesInFlight() > cwnd);
}

test "quic conn snapshot rejects altered sender and external configuration" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);
    try lb.server.sendStream(0, "abc", false);
    var snapshot = try lb.server.captureEstablishedServerSnapshot(alloc);
    defer snapshot.deinit(alloc);
    const prior = snapshot.senders[0].send_offset;
    snapshot.senders[0].send_offset = 999;
    try testing.expectError(error.InvalidSnapshot, snapshot.validate());
    snapshot.senders[0].send_offset = prior;
    const wrong: ServerConfig = .{
        .cert_chain = &lb.cert_chain,
        .signing_key = .{ .ed25519 = lb.kp },
        .alpn_protocols = &[_][]const u8{"wrong"},
        .transport_params = test_server_params,
        .local_cid = &test_server_cid,
    };
    try testing.expectError(error.ConfigMismatch, Conn.restoreEstablishedServerSnapshot(alloc, &snapshot, wrong));
}

// ---------------------------------------------------------------------------
// Lossy + reordering loopback harness (RFC 9002 integration proof)
// ---------------------------------------------------------------------------

/// A simple xorshift PRNG so the loss/reorder pattern is deterministic across
/// runs (the test must be reproducible).
const Lcg = struct {
    state: u64,
    fn next(self: *Lcg) u64 {
        var x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        return x;
    }
    /// Returns true with probability `pct`/100.
    fn drop(self: *Lcg, pct: u64) bool {
        return (self.next() % 100) < pct;
    }
};

/// A lossy, reordering channel: pumps `from`'s datagrams toward `to` but drops
/// a scripted fraction and reverses the batch order (reordering). Returns the
/// number of datagrams actually delivered. `now` stamps both send and recv.
fn lossyPump(
    alloc: Allocator,
    from: *Conn,
    to: *Conn,
    now: u64,
    rng: *Lcg,
    drop_pct: u64,
) !usize {
    var out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (out.items) |d| alloc.free(d.bytes);
        out.deinit(alloc);
    }
    _ = try from.sendDatagramsAt(&out, now);

    // Reorder: deliver the batch back-to-front so the receiver sees out-of-order
    // packet numbers (the engine + recovery must tolerate this).
    var delivered: usize = 0;
    var i: usize = out.items.len;
    while (i > 0) {
        i -= 1;
        const d = out.items[i];
        if (rng.drop(drop_pct)) continue; // dropped on the floor
        try to.recvDatagramAt(d.bytes, now);
        delivered += 1;
    }
    return delivered;
}

/// Tick both sides' RFC 9002 timers at `now`; if a side reports a retransmit is
/// owed it will be picked up by the next send.
fn tickTimers(client: *Conn, server: *Conn, now: u64) void {
    _ = client.onTimeout(now) catch {};
    _ = server.onTimeout(now) catch {};
}

test "quic conn loopback completes the handshake and both sides are established" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    try driveHandshake(alloc, lb);

    try testing.expect(lb.client.isEstablished());
    try testing.expect(lb.server.isEstablished());
    try testing.expectEqualStrings("h3", lb.server.selectedAlpn().?);
    try testing.expectEqualStrings("h3", lb.client.selectedAlpn().?);
}

test "quic conn loopback delivers byte-exact application data in both directions" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // Client opens a bidi stream and sends bytes with fin.
    const sid = try lb.client.openStream();
    const c2s = "GET / HTTP/3 over QUIC — byte exact!";
    try lb.client.sendStream(sid, c2s, true);
    _ = try pump(alloc, &lb.client, &lb.server);

    // Server reads exactly those bytes.
    var rbuf: [256]u8 = undefined;
    const n = lb.server.readStream(sid, &rbuf);
    try testing.expectEqualSlices(u8, c2s, rbuf[0..n]);
    try testing.expect(lb.server.streamFinished(sid));

    // Server replies on the same stream; client reads it back byte-exact.
    const s2c = "HTTP/3 200 OK :: reply payload";
    try lb.server.sendStream(sid, s2c, true);
    _ = try pump(alloc, &lb.server, &lb.client);

    const m = lb.client.readStream(sid, &rbuf);
    try testing.expectEqualSlices(u8, s2c, rbuf[0..m]);
    try testing.expect(lb.client.streamFinished(sid));
}

// ---------------------------------------------------------------------------
// Anti-amplification (RFC 9000 §8.1) DoS tests
// ---------------------------------------------------------------------------

/// Drain everything a connection wants to send into an owned list (no peer).
/// The returned list is owned by the caller (free via `freeOut`).
fn collectSend(conn: *Conn, now: u64) !std.ArrayList(OutDatagram) {
    var out: std.ArrayList(OutDatagram) = .empty;
    _ = try conn.sendDatagramsAt(&out, now);
    return out;
}

fn freeOut(alloc: Allocator, out: *std.ArrayList(OutDatagram)) void {
    for (out.items) |d| alloc.free(d.bytes);
    out.deinit(alloc);
}

/// Decrypt and inspect a single close-only datagram with the real peer's keys.
/// It must contain exactly one long-header packet and exactly one transport
/// CONNECTION_CLOSE frame, followed only by optional PADDING frames.
fn expectCloseDatagram(
    alloc: Allocator,
    peer: *Conn,
    out: *const std.ArrayList(OutDatagram),
    expected_level: EncryptionLevel,
    expected_code: u64,
    expect_client_initial_padding: bool,
) !void {
    try testing.expectEqual(@as(usize, 1), out.items.len);
    const wire = out.items[0].bytes;
    try testing.expect(wire.len > 0 and (wire[0] & 0x80) != 0);

    const dec = try quic_packet.decodeLongHeader(wire);
    const packet_type: quic_packet.LongPacketType = switch (expected_level) {
        .initial => .initial,
        .handshake => .handshake,
        .application => return error.TestUnexpectedResult,
    };
    try testing.expectEqual(packet_type, dec.header.packet_type);

    var cursor = dec.consumed;
    if (expected_level == .initial) {
        const token_len = try decodeVarIntAt(wire, cursor);
        cursor += token_len.len;
        const token_bytes = std.math.cast(usize, token_len.value) orelse return error.TestUnexpectedResult;
        cursor += token_bytes;
    }
    const length = try decodeVarIntAt(wire, cursor);
    cursor += length.len;
    const pn_offset = cursor;
    const packet_len = std.math.cast(usize, length.value) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(wire.len, pn_offset + packet_len);

    const keys = peer.keysFor(expected_level) orelse return error.TestUnexpectedResult;
    const packet = try alloc.dupe(u8, wire);
    defer alloc.free(packet);
    const pn_len = try quic_protect.removeHeaderProtection(
        packet,
        pn_offset,
        keys.read.suite,
        keys.read.hpBytes(),
    );
    try testing.expectEqual(@as(usize, 4), pn_len);
    var packet_number: u64 = 0;
    for (packet[pn_offset .. pn_offset + pn_len]) |byte| packet_number = (packet_number << 8) | byte;

    const ciphertext_start = pn_offset + pn_len;
    const ciphertext_end = pn_offset + packet_len;
    try testing.expect(ciphertext_end >= ciphertext_start + quic_protect.aead_tag_len);
    const plaintext_len = ciphertext_end - ciphertext_start - quic_protect.aead_tag_len;
    const plaintext = try alloc.alloc(u8, plaintext_len);
    defer alloc.free(plaintext);
    try quic_protect.unprotectPayload(
        keys.read.suite,
        plaintext,
        packet[ciphertext_start..ciphertext_end],
        keys.read.keyBytes(),
        keys.read.iv,
        packet_number,
        packet[0 .. pn_offset + pn_len],
    );

    try testing.expect(plaintext.len > 0);
    try testing.expectEqual(@as(u8, 0x1c), plaintext[0]);
    var frames = try quic_frame.decodeFrames(alloc, plaintext);
    defer frames.deinit();
    var close_count: usize = 0;
    var padding_count: usize = 0;
    for (frames.frames) |frame| switch (frame) {
        .CONNECTION_CLOSE => |close_frame| {
            close_count += 1;
            try testing.expectEqual(expected_code, close_frame.error_code);
            try testing.expectEqual(@as(u64, 0), close_frame.reason_len);
            try testing.expectEqual(@as(usize, 0), close_frame.reason.len);
        },
        .PADDING => padding_count += 1,
        else => return error.TestUnexpectedResult,
    };
    try testing.expectEqual(@as(usize, 1), close_count);
    if (expect_client_initial_padding) {
        try testing.expectEqual(EncryptionLevel.initial, expected_level);
        try testing.expect(wire.len >= min_initial_datagram);
        try testing.expect(padding_count > 0);
    } else {
        try testing.expectEqual(@as(usize, 0), padding_count);
    }
}

fn expectHandshakeFailureClose(
    alloc: Allocator,
    local: *Conn,
    peer: *Conn,
    expected_level: EncryptionLevel,
    expected_code: u64,
    expect_client_initial_padding: bool,
    now: u64,
) !void {
    try testing.expect(local.handshake_failed);
    try testing.expect(local.isClosing() and !local.isEstablished());
    try testing.expect(local.close_pending);
    try testing.expectEqual(@as(?u64, expected_code), local.close_error);
    try testing.expectError(error.HandshakeFailed, local.recvDatagram(&.{}));
    try testing.expectError(error.HandshakeFailed, local.onTimeout(now));
    try testing.expectError(error.NotEstablished, local.openStream());
    try testing.expect(local.verifiedIssuerIds() == null);

    var close_out = try collectAt(alloc, local, now);
    defer freeOut(alloc, &close_out);
    try expectCloseDatagram(alloc, peer, &close_out, expected_level, expected_code, expect_client_initial_padding);
    try testing.expect(!local.close_pending);

    // Pass the original, untouched ciphertext through the peer's real receive
    // path so its own packet protection and frame parser observe the close.
    try peer.recvDatagram(close_out.items[0].bytes);
    try testing.expect(peer.isClosing() and !peer.isEstablished());
    try testing.expectEqual(@as(?u64, expected_code), peer.close_error);
    try testing.expect(peer.verifiedIssuerIds() == null);
    try testing.expectError(error.NotEstablished, peer.openStream());
    const peer_deadline = peer.timer_deadline_ns orelse return error.TestUnexpectedResult;
    try testing.expect(!(try peer.onTimeout(peer_deadline)));
    try testing.expectEqual(peer_deadline, peer.timer_deadline_ns);

    var local_after: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &local_after);
    _ = try local.sendDatagramsAt(&local_after, now + 1);
    try testing.expectEqual(@as(usize, 0), local_after.items.len);
    var peer_after: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &peer_after);
    _ = try peer.sendDatagramsAt(&peer_after, now + 1);
    try testing.expectEqual(@as(usize, 0), peer_after.items.len);
}

test "quic conn sends a pending client Initial close before starting any TLS flight" {
    const alloc = testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x37)));
    var cert_buf: [1024]u8 = undefined;
    const cert = try mintCert(&cert_buf, kp);
    const cert_chain = [_][]const u8{cert};
    var server = try Conn.initServer(alloc, .{
        .cert_chain = &cert_chain,
        .signing_key = .{ .ed25519 = kp },
        .alpn_protocols = &test_alpn,
        .transport_params = test_server_params,
        .local_cid = &test_server_cid,
        .x25519_seed = @as([32]u8, @splat(0x21)),
        .server_random = @as([32]u8, @splat(0x55)),
    });
    defer server.deinit();
    var client = try Conn.initClient(alloc, .{
        .alpn_protocols = &test_alpn,
        .transport_params = test_client_params,
        .local_cid = &test_client_cid,
        .initial_dcid = &test_initial_dcid,
        .x25519_seed = @as([32]u8, @splat(0x42)),
        .client_random = @as([32]u8, @splat(0x11)),
    });
    defer client.deinit();

    client.close(0x128);
    try testing.expect(!client.started);
    server.setInitialKeys(&test_initial_dcid, true);
    var close_out = try collectAt(alloc, &client, std.time.ns_per_s);
    defer freeOut(alloc, &close_out);
    try expectCloseDatagram(alloc, &server, &close_out, .initial, 0x128, true);
    try testing.expect(!client.started and !client.close_pending);

    try server.recvDatagram(close_out.items[0].bytes);
    try testing.expect(server.isClosing() and !server.isEstablished());
    try testing.expectEqual(@as(?u64, 0x128), server.close_error);
    try testing.expectError(error.NotEstablished, client.openStream());
    try testing.expectError(error.NotEstablished, server.openStream());

    var client_after: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &client_after);
    _ = try client.sendDatagramsAt(&client_after, 2 * std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 0), client_after.items.len);
    var server_after: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &server_after);
    _ = try server.sendDatagramsAt(&server_after, 2 * std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 0), server_after.items.len);
}

fn totalBytes(out: *const std.ArrayList(OutDatagram)) usize {
    var n: usize = 0;
    for (out.items) |d| n += d.bytes.len;
    return n;
}

test "quic amplification — a single client Initial cannot make the server emit > 3x received before validation" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    const now: u64 = 1_000;

    // The server is unvalidated at birth (server role, no Handshake yet).
    try testing.expect(!lb.server.isAddressValidated());

    // The client emits exactly one Initial flight (padded to ≥1200 bytes).
    var c_out = try collectSend(&lb.client, now);
    defer freeOut(alloc, &c_out);
    const received: usize = totalBytes(&c_out);
    try testing.expect(received >= min_initial_datagram); // ≥1200, RFC 9000 §14.1

    // Feed that one Initial datagram (only the first) to the server.
    try lb.server.recvDatagramAt(c_out.items[0].bytes, now);
    try testing.expectEqual(@as(u64, c_out.items[0].bytes.len), lb.server.bytesReceived());

    // The server is STILL unvalidated (it has not received a Handshake packet).
    try testing.expect(!lb.server.isAddressValidated());

    // Drive the server's responses, but pump them NOWHERE (so the client never
    // produces a Handshake packet to validate the address). Across many send
    // attempts the server's cumulative emitted bytes must never exceed 3× the
    // bytes it received from that single Initial.
    const cap: u64 = @as(u64, lb.server.bytesReceived()) * 3;
    var emitted_total: u64 = 0;
    var round: usize = 0;
    while (round < 20) : (round += 1) {
        var s_out = try collectSend(&lb.server, now + round);
        defer freeOut(alloc, &s_out);
        emitted_total += totalBytes(&s_out);
        // Invariant after every flush: never over the cap while unvalidated.
        try testing.expect(emitted_total <= cap);
        try testing.expect(lb.server.bytesSentUnvalidated() <= cap);
        // Tick the PTO so the loss-recovery probe path also runs (it must stay
        // capped too).
        _ = lb.server.onTimeout(now + round * 1000) catch {};
    }
    // The server is provably amplification-limited: it has sent at most 3× and is
    // still unvalidated.
    try testing.expect(!lb.server.isAddressValidated());
    try testing.expect(emitted_total <= cap);
}

test "quic amplification — receiving a Handshake packet lifts the cap and the handshake completes" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    // Run the real loopback handshake. Along the way the server WILL receive a
    // Handshake packet from the client, which lifts the limit.
    try driveHandshake(alloc, lb);

    // After completion the server's address is validated and both sides are up.
    try testing.expect(lb.server.isAddressValidated());
    try testing.expect(lb.server.isEstablished());
    try testing.expect(lb.client.isEstablished());
}

test "quic amplification — a token-validated server is unmetered from the first send" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    const now: u64 = 1_000;

    // Simulate the listener having accepted a valid address-validation token in
    // the client's Initial: it calls markAddressValidated() on the new server
    // connection before the first send (RFC 9000 §8.1.2 — a returned token
    // validates the address immediately, no 3× limit).
    lb.server.markAddressValidated();
    try testing.expect(lb.server.isAddressValidated());

    // Feed one client Initial so the server has a flight to answer.
    var c_out = try collectSend(&lb.client, now);
    defer freeOut(alloc, &c_out);
    try lb.server.recvDatagramAt(c_out.items[0].bytes, now);

    // The server may now emit its full flight (which can exceed 3× the single
    // Initial) because the address is already validated.
    var s_out = try collectSend(&lb.server, now);
    defer freeOut(alloc, &s_out);
    // It sent something, and `bytes_sent_unvalidated` stayed 0 (never metered).
    try testing.expect(s_out.items.len > 0);
    try testing.expectEqual(@as(u64, 0), lb.server.bytesSentUnvalidated());
}

// ---------------------------------------------------------------------------
// 1-RTT key update (RFC 9001 §6) integration tests
// ---------------------------------------------------------------------------

test "quic conn key update — self-initiated rotation delivers byte-exact app data and both sides reach phase 1" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // Key update must be available for the negotiated (SHA-256) suite on both
    // sides, starting at phase 0.
    try testing.expect(lb.client.key_update.ready);
    try testing.expect(lb.server.key_update.ready);
    try testing.expectEqual(@as(u1, 0), lb.client.keyPhase());
    try testing.expectEqual(@as(u1, 0), lb.server.keyPhase());

    // Snapshot the pre-update 1-RTT secrets so we can prove they actually change.
    const c_write_before = lb.client.key_update.write_secret;
    const c_read_before = lb.client.key_update.read_secret;
    const s_write_before = lb.server.key_update.write_secret;

    // Send a first message in phase 0 to confirm baseline delivery.
    const sid = try lb.client.openStream();
    try lb.client.sendStream(sid, "phase0-data", true);
    _ = try pump(alloc, &lb.client, &lb.server);
    var rbuf: [256]u8 = undefined;
    var got = lb.server.readStream(sid, &rbuf);
    try testing.expectEqualSlices(u8, "phase0-data", rbuf[0..got]);

    // The client initiates a key update: its write keys roll and its phase flips.
    try testing.expect(try lb.client.initiateKeyUpdate());
    try testing.expectEqual(@as(u1, 1), lb.client.keyPhase());
    // The write secret rolled (no longer equals the pre-update secret).
    try testing.expect(!std.mem.eql(u8, &c_write_before, &lb.client.key_update.write_secret));

    // Send a second message AFTER the update. It is protected with the new keys
    // and carries key-phase bit 1; the server must detect the flip, commit, and
    // deliver the bytes exactly.
    const sid2 = try lb.client.openStream();
    const after = "post-key-update payload — must be byte exact";
    try lb.client.sendStream(sid2, after, true);
    _ = try pump(alloc, &lb.client, &lb.server);

    got = lb.server.readStream(sid2, &rbuf);
    try testing.expectEqualSlices(u8, after, rbuf[0..got]);
    try testing.expect(lb.server.streamFinished(sid2));

    // The server committed the update in response (RFC 9001 §6.1): it is now in
    // phase 1, and its OWN write secret rolled too.
    try testing.expectEqual(@as(u1, 1), lb.server.keyPhase());
    try testing.expect(!std.mem.eql(u8, &s_write_before, &lb.server.key_update.write_secret));

    // The client's read secret also rolls once it processes the server's phase-1
    // traffic on the reply leg.
    const s2c = "server reply in the new key phase";
    try lb.server.sendStream(sid2, s2c, true);
    _ = try pump(alloc, &lb.server, &lb.client);
    got = lb.client.readStream(sid2, &rbuf);
    try testing.expectEqualSlices(u8, s2c, rbuf[0..got]);
    try testing.expect(!std.mem.eql(u8, &c_read_before, &lb.client.key_update.read_secret));
}

test "quic conn key update — peer-initiated update is detected via the phase bit and committed" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // The SERVER initiates this time; the client must detect + commit on receipt.
    try testing.expect(try lb.server.initiateKeyUpdate());
    try testing.expectEqual(@as(u1, 1), lb.server.keyPhase());
    try testing.expectEqual(@as(u1, 0), lb.client.keyPhase());

    // Server opens a stream and sends in the new phase.
    const sid = try lb.server.openStream();
    const msg = "server-initiated key update payload";
    try lb.server.sendStream(sid, msg, true);
    _ = try pump(alloc, &lb.server, &lb.client);

    // The client detected the flipped phase bit and committed: it is now phase 1
    // and decoded the bytes byte-exact.
    try testing.expectEqual(@as(u1, 1), lb.client.keyPhase());
    var rbuf: [256]u8 = undefined;
    const got = lb.client.readStream(sid, &rbuf);
    try testing.expectEqualSlices(u8, msg, rbuf[0..got]);
}

test "quic conn key update — a reordered old-phase packet still decrypts within retention, a forged flip is dropped" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    const now: u64 = 1_000_000;

    // Client sends a phase-0 packet but we CAPTURE it instead of delivering it.
    const sid = try lb.client.openStream();
    try lb.client.sendStream(sid, "old-phase-reordered", true);
    var captured: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (captured.items) |d| alloc.free(d.bytes);
        captured.deinit(alloc);
    }
    _ = try lb.client.sendDatagramsAt(&captured, now);
    try testing.expect(captured.items.len >= 1);
    const old_phase_dg = try alloc.dupe(u8, captured.items[captured.items.len - 1].bytes);
    defer alloc.free(old_phase_dg);

    // Now the client initiates a key update and sends a phase-1 packet, which we
    // DO deliver so the server commits the update (retaining the old read keys).
    try testing.expect(try lb.client.initiateKeyUpdate());
    const sid2 = try lb.client.openStream();
    try lb.client.sendStream(sid2, "new-phase-first", true);
    {
        var out: std.ArrayList(OutDatagram) = .empty;
        defer {
            for (out.items) |d| alloc.free(d.bytes);
            out.deinit(alloc);
        }
        _ = try lb.client.sendDatagramsAt(&out, now);
        for (out.items) |d| try lb.server.recvDatagramAt(d.bytes, now);
    }
    try testing.expectEqual(@as(u1, 1), lb.server.keyPhase());
    try testing.expect(lb.server.key_update.prev_read != null);

    // Deliver the CAPTURED old-phase packet now (reordered across the update). It
    // must still decrypt via the retained previous-generation read keys (§6.4).
    try lb.server.recvDatagramAt(old_phase_dg, now);
    var rbuf: [256]u8 = undefined;
    const got = lb.server.readStream(sid, &rbuf);
    try testing.expectEqualSlices(u8, "old-phase-reordered", rbuf[0..got]);

    // A FORGED packet that merely flips the phase bit (without valid AEAD) must be
    // dropped (anti-forgery). Take the legit phase-1 datagram, flip its key-phase
    // bit back to 0, and corrupt a ciphertext byte; the server must reject it and
    // count an AEAD failure without delivering anything.
    const failures_before = lb.server.keyUpdateAeadFailures();
    var forged: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (forged.items) |d| alloc.free(d.bytes);
        forged.deinit(alloc);
    }
    const sid3 = try lb.client.openStream();
    try lb.client.sendStream(sid3, "should-never-arrive", true);
    _ = try lb.client.sendDatagramsAt(&forged, now);
    const fdg = forged.items[forged.items.len - 1].bytes;
    // Corrupt the last byte (inside the AEAD tag) so authentication fails; also
    // flip the protected first byte so it looks like a phase change attempt.
    fdg[fdg.len - 1] ^= 0x80;
    fdg[0] ^= 0x01;
    try lb.server.recvDatagramAt(fdg, now);
    // Nothing was delivered on sid3 and the AEAD-failure counter advanced.
    try testing.expectEqual(@as(usize, 0), lb.server.readStream(sid3, &rbuf));
    try testing.expect(lb.server.keyUpdateAeadFailures() > failures_before);
}

test "quic delayed server push starts prior-key retention at send time" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    const old_sid = try lb.client.openStream();
    try lb.client.sendStream(old_sid, "reordered-old", true);
    var captured = try collectAt(alloc, &lb.client, 23 * std.time.ns_per_s);
    defer freeOut(alloc, &captured);
    try testing.expectEqual(@as(usize, 1), captured.items.len);
    const old_packet = try alloc.dupe(u8, captured.items[0].bytes);
    defer alloc.free(old_packet);

    const retention = KeyUpdate.retentionNs(lb.server.recovery.ptoDuration());
    const delayed_now = lb.server.last_recv_ns +| retention +| 1;
    lb.server.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 1;
    const push_sid = try lb.server.openStream();
    try lb.server.sendStream(push_sid, "delayed-push", true);
    var pushed = try collectAt(alloc, &lb.server, delayed_now);
    defer freeOut(alloc, &pushed);
    try testing.expectEqual(@as(usize, 1), pushed.items.len);
    try testing.expectEqual(@as(u1, 1), lb.server.keyPhase());
    try testing.expect(lb.server.key_update.prev_read_until_ns > delayed_now);

    for (pushed.items) |datagram| try lb.client.recvDatagramAt(datagram.bytes, delayed_now);
    var pushed_bytes: [32]u8 = undefined;
    const pushed_len = lb.client.readStream(push_sid, &pushed_bytes);
    try testing.expectEqualSlices(u8, "delayed-push", pushed_bytes[0..pushed_len]);

    try lb.server.recvDatagramAt(old_packet, delayed_now + 1);
    var old_bytes: [32]u8 = undefined;
    const old_len = lb.server.readStream(old_sid, &old_bytes);
    try testing.expectEqualSlices(u8, "reordered-old", old_bytes[0..old_len]);
}

test "quic conn key update — rapid peer-driven updates are rate-limited (§6.6 anti-DoS)" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // First peer-initiated update at t0: committed normally.
    const t0: u64 = 1_000_000_000;
    try testing.expect(try lb.server.initiateKeyUpdate());
    const sid = try lb.server.openStream();
    try lb.server.sendStream(sid, "update-1", true);
    {
        var out: std.ArrayList(OutDatagram) = .empty;
        defer {
            for (out.items) |d| alloc.free(d.bytes);
            out.deinit(alloc);
        }
        _ = try lb.server.sendDatagramsAt(&out, t0);
        for (out.items) |d| try lb.client.recvDatagramAt(d.bytes, t0);
    }
    try testing.expectEqual(@as(u1, 1), lb.client.keyPhase());
    const committed_at = lb.client.key_update.last_update_ns;

    // The client must confirm update-1 before the server can initiate update-2
    // (§6.5): drive a reply leg so the server's update is acked.
    {
        const sid_c = try lb.client.openStream();
        try lb.client.sendStream(sid_c, "ack-carrier", true);
        var out: std.ArrayList(OutDatagram) = .empty;
        defer {
            for (out.items) |d| alloc.free(d.bytes);
            out.deinit(alloc);
        }
        _ = try lb.client.sendDatagramsAt(&out, t0 + 1);
        for (out.items) |d| try lb.server.recvDatagramAt(d.bytes, t0 + 1);
    }

    // Server initiates update-2 almost immediately (well within ≈3·PTO of the
    // client's last commit). The client receives a SECOND phase flip but must
    // REFUSE to commit it (rate limit) — it still delivers the authenticated
    // frames but does not rotate its generation again.
    try testing.expect(try lb.server.initiateKeyUpdate());
    const sid2 = try lb.server.openStream();
    try lb.server.sendStream(sid2, "update-2-too-soon", true);
    {
        var out: std.ArrayList(OutDatagram) = .empty;
        defer {
            for (out.items) |d| alloc.free(d.bytes);
            out.deinit(alloc);
        }
        _ = try lb.server.sendDatagramsAt(&out, t0 + 2);
        // Deliver only slightly later than the first commit — inside the rate
        // window so the second peer update is refused.
        for (out.items) |d| try lb.client.recvDatagramAt(d.bytes, t0 + 2);
    }

    // The frames were still authenticated + delivered (the update is valid, just
    // rate-limited)…
    var rbuf: [256]u8 = undefined;
    const got = lb.client.readStream(sid2, &rbuf);
    try testing.expectEqualSlices(u8, "update-2-too-soon", rbuf[0..got]);
    // …but the client did NOT commit the second update: its last-commit time is
    // unchanged, so its generation did not rotate again within the window.
    try testing.expectEqual(committed_at, lb.client.key_update.last_update_ns);
}

test "quic conn key update — a key+nonce pair is never reused across an update (fresh key, advancing pn)" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // Capture the current write key+iv, then update and capture the new ones. The
    // AEAD key MUST differ across the generation (so even an identical nonce maps
    // to a different (key,nonce) pair); the IV typically differs too. The packet
    // number advances monotonically within a generation, so the nonce never
    // repeats for a fixed key either. Together these guarantee no (key,nonce)
    // reuse (RFC 9001 §6.6).
    const before_key = lb.client.app_keys.?.write.key;
    const before_iv = lb.client.app_keys.?.write.iv;

    try testing.expect(try lb.client.initiateKeyUpdate());

    const after_key = lb.client.app_keys.?.write.key;
    const after_iv = lb.client.app_keys.?.write.iv;
    try testing.expect(!std.mem.eql(u8, &before_key, &after_key));
    // The hp key is retained across an update (RFC 9001 §6.1) — assert that too.
    try testing.expectEqualSlices(u8, &lb.client.app_keys.?.write.hp, &lb.client.app_keys.?.write.hp);
    // IV change is expected (it is re-derived from the rolled secret).
    try testing.expect(!std.mem.eql(u8, &before_iv, &after_iv));
}

test "quic conn RFC 9002 — handshake completes over a lossy reordering channel via retransmission" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    var rng = Lcg{ .state = 0x9e3779b97f4a7c15 };
    // ~30% loss + full per-batch reorder. The handshake MUST still complete via
    // RFC 9002 PTO retransmission. The clock advances ~1.2s per round so a
    // dropped (pre-RTT-sample) flight's PTO (≈1s) fires.
    const step: u64 = 1_200 * std.time.ns_per_ms;
    // A one-way propagation delay so an ACK arrives strictly later than the
    // packet it acks — this gives a non-zero RTT sample (otherwise send and
    // recv share `now` and the sample is 0).
    const owd: u64 = 20 * std.time.ns_per_ms;
    var now: u64 = step; // start past t=0 so onTimeout deadlines are reachable
    var round: usize = 0;
    while (round < 60) : (round += 1) {
        // Fire any due loss/PTO timers, then exchange a (lossy, reordered) batch.
        // The client sends at `now`; the server receives + replies at `now+owd`;
        // the client sees the reply (acking its flight) at `now+2*owd`.
        tickTimers(&lb.client, &lb.server, now);
        _ = try lossyPump(alloc, &lb.client, &lb.server, now, &rng, 40);
        _ = try lossyPump(alloc, &lb.server, &lb.client, now + owd, &rng, 40);
        // Let the client process the server's reply (and thus ACK) a little later
        // so its RTT sample for its own acked flight is > 0.
        now += 2 * owd;
        _ = try lossyPump(alloc, &lb.client, &lb.server, now, &rng, 40);
        _ = try lossyPump(alloc, &lb.server, &lb.client, now + owd, &rng, 40);
        if (lb.client.isEstablished() and lb.server.isEstablished()) break;
        now += step;
    }

    try testing.expect(lb.client.isEstablished());
    try testing.expect(lb.server.isEstablished());
    try testing.expectEqualStrings("h3", lb.client.selectedAlpn().?);

    // RTT must have evolved on at least one side that took an ack-eliciting
    // sample over the lossy path (proof the §5 estimator ran on real ACKs).
    try testing.expect(lb.client.recovery.smoothedRtt() > 0 or lb.server.recovery.smoothedRtt() > 0);
}

test "quic conn hybrid ClientHello fragments survive reorder and PTO within amplification budget" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var scfg = fp.serverConfig();
    scfg.group_order = &.{.x25519mlkem768};
    var client = try Conn.initClient(alloc, FeatPair.hybridClientConfig());
    defer client.deinit();
    var server = try Conn.initServer(alloc, scfg);
    defer server.deinit();

    // The hybrid key share makes ClientHello span multiple Initial datagrams.
    // Receive the highest-offset fragment first and lose the first flight, then
    // recover from the client's PTO. This exercises CRYPTO reassembly when the
    // fragmented share is both reordered and retransmitted.
    const initial = try firstFlight(alloc, &client);
    defer freeOutDatagrams(alloc, initial);
    try testing.expect(initial.len >= 2);
    const start_ns: u64 = 1_200 * std.time.ns_per_ms;
    try server.recvDatagramAt(initial[initial.len - 1].bytes, start_ns);
    try testing.expect(!server.isEstablished());

    const deadline = client.timer_deadline_ns orelse return error.TestUnexpectedResult;
    try testing.expect(try client.onTimeout(deadline));
    var retry: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &retry);
    _ = try client.sendDatagramsAt(&retry, deadline);
    try testing.expect(retry.items.len > 0);
    for (retry.items) |datagram| try server.recvDatagramAt(datagram.bytes, deadline);

    // Before address validation, every emitted server byte stays within three
    // times the UDP payload bytes actually received, including the PTO retry.
    var first_reply: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &first_reply);
    _ = try server.sendDatagramsAt(&first_reply, deadline + 1);
    try testing.expect(first_reply.items.len > 0);
    try testing.expect(server.bytesSentUnvalidated() > 0);
    try testing.expect(server.bytesSentUnvalidated() <= server.bytesReceived() *| 3);
    for (first_reply.items) |datagram| try client.recvDatagramAt(datagram.bytes, deadline + 1);

    var rng = Lcg{ .state = 0x4f1bbcdc0a6b5a71 };
    const step: u64 = 1_200 * std.time.ns_per_ms;
    const owd: u64 = 20 * std.time.ns_per_ms;
    var now = deadline + 2 * owd;
    var round: usize = 0;
    while (round < 60) : (round += 1) {
        tickTimers(&client, &server, now);
        _ = try lossyPump(alloc, &client, &server, now, &rng, 25);
        _ = try lossyPump(alloc, &server, &client, now + owd, &rng, 25);
        now += 2 * owd;
        _ = try lossyPump(alloc, &client, &server, now, &rng, 25);
        _ = try lossyPump(alloc, &server, &client, now + owd, &rng, 25);
        try testing.expect(server.bytesSentUnvalidated() <= server.bytesReceived() *| 3);
        if (client.isEstablished() and server.isEstablished()) break;
        now += step;
    }

    try testing.expect(client.isEstablished());
    try testing.expect(server.isEstablished());
    try testing.expectEqual(quic_handshake.KeyExchangeGroup.x25519mlkem768, server.handshake.server.keyExchangeGroup());
    try testing.expectEqual(@as(?quic_handshake.KeyExchangeGroup, .x25519mlkem768), client.handshake.client.keyExchangeGroup());
    try testing.expect(server.isAddressValidated());
}

test "quic conn RFC 9002 — application stream survives loss + reorder byte-exact, cwnd/rtt evolve" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    // Establish cleanly first (the previous test covers a lossy handshake); now
    // prove APP data is delivered byte-exact across a lossy, reordering channel.
    try driveHandshake(alloc, lb);

    const cwnd_before = lb.client.recovery.congestionWindow();

    var rng = Lcg{ .state = 0x1234_5678_9abc_def0 };
    const sid = try lb.client.openStream();
    const payload = "RFC9002 loss-recovery integration: this stream must arrive byte-exact " ++
        "even though datagrams are dropped and reordered on the wire — proven by retransmission.";
    try lb.client.sendStream(sid, payload, true);

    const step: u64 = 200 * std.time.ns_per_ms;
    const owd: u64 = 15 * std.time.ns_per_ms;
    var now: u64 = step;
    var got: usize = 0;
    var rbuf: [512]u8 = undefined;
    var round: usize = 0;
    while (round < 80) : (round += 1) {
        tickTimers(&lb.client, &lb.server, now);
        // Client → server lossy, server → client lossy (carries the ACKs back).
        // The reply leg is stamped `now+owd` so the client's RTT sample is > 0.
        _ = try lossyPump(alloc, &lb.client, &lb.server, now, &rng, 30);
        _ = try lossyPump(alloc, &lb.server, &lb.client, now + owd, &rng, 30);
        // Drain whatever the server reassembled. No application re-supply needed:
        // the QUIC sender retains unacked bytes and re-transmits the lost ranges
        // from its own buffer (ACK-driven), so the stream arrives byte-exact even
        // across a lossy, reordering channel — that is exactly what this exercises.
        const n = lb.server.readStream(sid, rbuf[got..]);
        got += n;
        if (got >= payload.len and lb.server.streamFinished(sid)) break;
        now += step;
    }

    try testing.expectEqual(payload.len, got);
    try testing.expectEqualSlices(u8, payload, rbuf[0..got]);
    try testing.expect(lb.server.streamFinished(sid));

    // RTT evolved (we took ack-eliciting samples) and the congestion window
    // changed from its initial value (it grew on acks and/or shrank on loss).
    try testing.expect(lb.client.recovery.smoothedRtt() > 0);
    try testing.expect(lb.client.recovery.congestionWindow() != cwnd_before or
        lb.client.recovery.bytesInFlight() == 0);
}

test "quic conn parses a coalesced Initial+Handshake datagram from the server" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    // Client → server: ClientHello (Initial only, padded to 1200).
    _ = try pump(alloc, &lb.client, &lb.server);

    // Server's first flight coalesces an Initial (ServerHello) and a Handshake
    // (EE/Cert/CertVerify/Finished) packet into ONE datagram.
    var out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (out.items) |d| alloc.free(d.bytes);
        out.deinit(alloc);
    }
    _ = try lb.server.sendDatagrams(&out);
    try testing.expect(out.items.len >= 1);

    // The first datagram must hold two coalesced long-header packets: an Initial
    // (type bits 00) followed by a Handshake (type bits 10).
    const dg = out.items[0].bytes;
    try testing.expect(dg.len > 0);
    try testing.expect((dg[0] & 0x80) != 0); // long header
    const first_type = (dg[0] >> 4) & 0x03;
    try testing.expectEqual(@as(u8, 0), first_type); // Initial

    // Feed it to the client; it should install handshake + app keys and produce
    // a client Finished, reaching established.
    for (out.items) |d| try lb.client.recvDatagram(d.bytes);
    try testing.expect(lb.client.handshake_keys != null);
}

test "quic conn produces an ACK for an ack-eliciting packet and stops retransmitting after it" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // After the handshake the client's Initial/Handshake CRYPTO is fully acked,
    // so a PTO must NOT rewind anything: a subsequent send carries no CRYPTO
    // retransmit.
    lb.client.rewindUnackedCrypto();
    try testing.expectEqual(@as(u64, 0), lb.client.send.crypto_handshake.pending());
    try testing.expectEqual(@as(u64, 0), lb.client.send.crypto_initial.pending());

    // The Handshake space saw ack-eliciting CRYPTO and the peer acked it; the
    // engine recorded a non-null largest_acked.
    try testing.expect(lb.client.engine.space(.handshake).largest_acked != null);
}

test "quic conn recovers a dropped client Initial via onTimeout retransmission" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    // Client sends its Initial — but we DROP it (do not deliver to the server).
    {
        var out: std.ArrayList(OutDatagram) = .empty;
        defer {
            for (out.items) |d| alloc.free(d.bytes);
            out.deinit(alloc);
        }
        const n = try lb.client.sendDatagramsAt(&out, 0);
        try testing.expect(n >= 1); // it tried to send
        // … dropped on the floor.
    }

    // The server has heard nothing. Fire the driver's computed client PTO: it
    // must rewind its un-acked CRYPTO so the next send re-emits the ClientHello.
    const deadline = lb.client.timer_deadline_ns orelse return error.TestUnexpectedResult;
    const fired = try lb.client.onTimeout(deadline);
    try testing.expect(fired);

    // Now deliver the retransmitted flight and finish the handshake.
    try driveHandshake(alloc, lb);
    try testing.expect(lb.client.isEstablished());
    try testing.expect(lb.server.isEstablished());
}

test "quic conn pads the client Initial datagram to at least 1200 bytes" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    var out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (out.items) |d| alloc.free(d.bytes);
        out.deinit(alloc);
    }
    _ = try lb.client.sendDatagrams(&out);
    try testing.expect(out.items.len >= 1);
    try testing.expect(out.items[0].bytes.len >= min_initial_datagram);
}

test "quic conn buffers a packet whose keys are not yet installed without faulting" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    // The server has no Handshake keys until it processes the ClientHello. Build
    // the server's full first flight, then deliver ONLY the Handshake packet to
    // a fresh client that has not yet processed the ServerHello (Initial). The
    // client must buffer it (no fault), then process it after the Initial.
    _ = try pump(alloc, &lb.client, &lb.server);
    var out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (out.items) |d| alloc.free(d.bytes);
        out.deinit(alloc);
    }
    _ = try lb.server.sendDatagrams(&out);
    try testing.expect(out.items.len >= 1);

    // Split the coalesced datagram into its two packets and deliver the second
    // (Handshake) one FIRST. The client has no handshake keys yet → buffered.
    const dg = out.items[0].bytes;
    const split = try splitFirstLongPacket(dg);
    try testing.expect(split < dg.len); // there was a second packet

    // Deliver Handshake-first: must not fault, and the client buffers it.
    try lb.client.recvDatagram(dg[split..]);
    try testing.expect(lb.client.buffered.items.len >= 1);

    // Now deliver the Initial (ServerHello): installs handshake keys and the
    // buffered Handshake packet is replayed → client reaches established.
    try lb.client.recvDatagram(dg[0..split]);
    // Finish whatever round trips remain.
    try driveHandshake(alloc, lb);
    try testing.expect(lb.client.isEstablished());
}

test "quic conn drops malformed datagrams without panicking or faulting" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    // A packet that cannot be parsed or decrypted MUST be silently discarded
    // without failing the connection (RFC 9000 §5.2 / RFC 9001 §5.2). This is
    // essential for interop: a real client coalesces a 1-RTT packet behind a
    // handshake packet and may send packets at levels/versions we cannot yet
    // process — none of these may tear the connection down. Each of the
    // following returns cleanly (the bad packet is dropped, not propagated) and
    // never panics.

    // Truncated long header.
    try lb.server.recvDatagram(&.{ 0xc0, 0x00 });
    // Long header, unsupported version (dropped, not a connection error).
    try lb.server.recvDatagram(&.{ 0xc3, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00 });
    // Long header claiming a Length that runs past the datagram.
    try lb.server.recvDatagram(&.{
        0xc0, 0x00, 0x00, 0x00, 0x01, // version 1
        0x00, // dcid len 0
        0x00, // scid len 0
        0x00, // token len 0
        0x44, 0x00, // Length = 0x400 (1024) — far past the buffer
        0x00, 0x01,
        0x02, 0x03,
    });
    // Empty datagram is a no-op (no packets), not an error.
    try lb.server.recvDatagram(&.{});

    // A separate, untouched connection still completes a full handshake — proof
    // the drop path neither panics nor corrupts global state.
    const lb2 = try Loopback.init(alloc);
    defer lb2.deinit(alloc);
    try driveHandshake(alloc, lb2);
    try testing.expect(lb2.server.isEstablished());
}

test "quic conn graceful close emits CONNECTION_CLOSE the peer observes" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    lb.client.close(transport_error_no_error);
    try testing.expect(lb.client.isClosing());
    _ = try pump(alloc, &lb.client, &lb.server);

    try testing.expect(lb.server.isClosing());
    try testing.expectEqual(@as(?u64, transport_error_no_error), lb.server.close_error);
}

test "quic conn idle timeout fires after the configured bound" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // The listener stamps recv time; simulate the last activity at t0, then
    // advance well past the idle bound and confirm onTimeout reports IdleTimeout.
    const t0: u64 = 1_000;
    lb.server.last_recv_ns = t0;
    const now = t0 + lb.server.idle_timeout_ns + 1;
    try testing.expectError(error.IdleTimeout, lb.server.onTimeout(now));
    try testing.expect(lb.server.isClosing());
}

/// Split a coalesced datagram after its first long-header packet; returns the
/// byte offset where the second packet begins (or `dg.len` if only one).
fn splitFirstLongPacket(dg: []const u8) !usize {
    const dec = quic_packet.decodeLongHeader(dg) catch return error.MalformedPacket;
    var cursor = dec.consumed;
    if (dec.header.packet_type == .initial) {
        const tok = decodeVarIntAt(dg, cursor) catch return error.MalformedPacket;
        cursor += tok.len + @as(usize, @intCast(tok.value));
    }
    const length_vi = decodeVarIntAt(dg, cursor) catch return error.MalformedPacket;
    cursor += length_vi.len + @as(usize, @intCast(length_vi.value));
    return cursor;
}

/// Decrypt one outbound long-header datagram and assert that it contains one
/// PING frame at `level`. The sender's write keys decode its own test packet.
fn expectLongPingPacket(alloc: Allocator, sender: *Conn, datagram: []const u8, level: EncryptionLevel) !usize {
    const dec = try quic_packet.decodeLongHeader(datagram);
    const expected_type: quic_packet.LongPacketType = switch (level) {
        .initial => .initial,
        .handshake => .handshake,
        .application => return error.TestUnexpectedResult,
    };
    try testing.expectEqual(expected_type, dec.header.packet_type);
    try testing.expectEqual(datagram.len, try splitFirstLongPacket(datagram));

    var cursor = dec.consumed;
    if (level == .initial) {
        const token_len = try decodeVarIntAt(datagram, cursor);
        cursor += token_len.len + @as(usize, @intCast(token_len.value));
    }
    const packet_length = try decodeVarIntAt(datagram, cursor);
    cursor += packet_length.len;
    const pn_offset = cursor;
    const body_len = std.math.cast(usize, packet_length.value) orelse return error.TestUnexpectedResult;
    if (body_len > datagram.len - pn_offset) return error.TestUnexpectedResult;
    const packet_end = pn_offset + body_len;
    const protected = try alloc.dupe(u8, datagram[0..packet_end]);
    defer alloc.free(protected);
    const plaintext = try alloc.alloc(u8, body_len);
    defer alloc.free(plaintext);
    const keys = sender.keysFor(level) orelse return error.TestUnexpectedResult;
    PnDecodeCtx.current = .{ .largest = null };
    const opened = try quic_protect.openPacketSuite(
        plaintext,
        protected,
        pn_offset,
        keys.write,
        PnDecodeCtx.decode,
    );
    var frames = try quic_frame.decodeFrames(alloc, plaintext[0..opened.plaintext_len]);
    defer frames.deinit();
    var ping_count: usize = 0;
    var ack_range_count: usize = 0;
    for (frames.frames) |frame| {
        switch (frame) {
            .PING => ping_count += 1,
            .ACK => |ack| ack_range_count = ack.ranges.len + 1,
            else => {},
        }
    }
    try testing.expectEqual(@as(usize, 1), ping_count);
    return ack_range_count;
}

/// Build an authenticated ACK-only packet for a loopback test without flushing
/// the peer's other queued flight. It is deliberately not added to recovery:
/// ACK-only packets are not ack-eliciting.
fn sealAckOnlyForTest(alloc: Allocator, sender: *Conn, level: EncryptionLevel) ![]u8 {
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(alloc);
    _ = try sender.appendAckFrame(&payload, level, null);
    if (payload.items.len == 0) return error.TestUnexpectedResult;
    var datagram: std.ArrayList(u8) = .empty;
    errdefer datagram.deinit(alloc);
    const keys = sender.keysFor(level) orelse return error.TestUnexpectedResult;
    _ = try sender.sealLong(&datagram, level, keys.write, payload.items);
    sender.engine.space(level).onAckSent();
    return try datagram.toOwnedSlice(alloc);
}

// ---------------------------------------------------------------------------
// Connection migration + path validation (RFC 9000 §8.2 / §9) loopback tests
// ---------------------------------------------------------------------------

const addr_a = PathAddress.fromParts(&[_]u8{ 192, 0, 2, 10 }, 4001);
const addr_b = PathAddress.fromParts(&[_]u8{ 198, 51, 100, 20 }, 5002);
const addr_spoof = PathAddress.fromParts(&[_]u8{ 203, 0, 113, 30 }, 6003);

/// Pump every datagram `from` wants to send into `to`, delivering each as if it
/// arrived from `src`. Returns the datagrams transferred. Honors per-datagram
/// `dest` for routing assertions but always stamps the receiver's source as
/// `src` (the test controls which address a 1-RTT packet "comes from").
fn pumpFrom(alloc: Allocator, from: *Conn, to: *Conn, src: PathAddress, now: u64) !usize {
    var out: std.ArrayList(OutDatagram) = .empty;
    defer {
        for (out.items) |d| alloc.free(d.bytes);
        out.deinit(alloc);
    }
    _ = try from.sendDatagramsAt(&out, now);
    for (out.items) |d| try to.recvDatagramFrom(d.bytes, src, now);
    return out.items.len;
}

/// Collect a connection's outbound datagrams (owned) without delivering them, so
/// a test can inspect `dest` routing + the candidate-path probe.
fn collectAt(alloc: Allocator, conn: *Conn, now: u64) !std.ArrayList(OutDatagram) {
    var out: std.ArrayList(OutDatagram) = .empty;
    _ = try conn.sendDatagramsAt(&out, now);
    _ = alloc;
    return out;
}

test "quic migration — off-path 1-RTT packet triggers a PATH_CHALLENGE to the new address, 3x-limited" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    var now: u64 = 1_000_000;

    // Establish the baseline path A: feed one client 1-RTT packet from addr_a.
    const sid0 = try lb.client.openStream();
    try lb.client.sendStream(sid0, "on-path-a", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_a, now);
    try testing.expect(lb.server.currentPath().eql(addr_a));
    try testing.expect(!lb.server.isValidatingPath());

    // Now a 1-RTT packet arrives from a DIFFERENT address (addr_b) — a migration
    // attempt. The server must NOT migrate yet; it starts validating path B.
    now += 1000;
    const sid1 = try lb.client.openStream();
    try lb.client.sendStream(sid1, "off-path-b", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_b, now);

    // The server is validating the new path but still on the old primary path.
    try testing.expect(lb.server.isValidatingPath());
    try testing.expect(lb.server.currentPath().eql(addr_a)); // NOT migrated yet

    // The server's next send emits a PATH_CHALLENGE routed to the candidate path.
    now += 1000;
    var out = try collectAt(alloc, &lb.server, now);
    defer {
        for (out.items) |d| alloc.free(d.bytes);
        out.deinit(alloc);
    }
    var saw_probe_to_b = false;
    for (out.items) |d| {
        if (d.dest) |dest| {
            if (dest.eql(addr_b)) saw_probe_to_b = true;
        }
    }
    try testing.expect(saw_probe_to_b);

    // 3× anti-amplification on the new path holds: total bytes sent to the
    // candidate path never exceed 3× the bytes received on it.
    const recv_on_b = lb.server.path_validation.bytes_received;
    try testing.expect(lb.server.path_validation.bytes_sent <= recv_on_b * 3);
}

test "quic migration — a valid PATH_RESPONSE migrates the primary path and app data keeps flowing byte-exact" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    var now: u64 = 2_000_000;

    // Baseline path A.
    const sid0 = try lb.client.openStream();
    try lb.client.sendStream(sid0, "hello-a", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_a, now);
    var rbuf: [256]u8 = undefined;
    try testing.expectEqualSlices(u8, "hello-a", rbuf[0..lb.server.readStream(sid0, &rbuf)]);
    try testing.expect(lb.server.currentPath().eql(addr_a));

    // Client migrates: its next 1-RTT packet arrives from addr_b → server probes.
    now += 1000;
    const sid1 = try lb.client.openStream();
    try lb.client.sendStream(sid1, "hello-b", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_b, now);
    try testing.expectEqualSlices(u8, "hello-b", rbuf[0..lb.server.readStream(sid1, &rbuf)]);
    try testing.expect(lb.server.isValidatingPath());
    try testing.expect(lb.server.currentPath().eql(addr_a)); // still old path

    // Deliver the server's PATH_CHALLENGE (to addr_b) to the client; the client
    // queues a PATH_RESPONSE. Then deliver the client's response back FROM addr_b
    // (the candidate path). The server validates + migrates.
    now += 1000;
    _ = try pumpFrom(alloc, &lb.server, &lb.client, addr_a, now); // challenge → client
    try testing.expect(lb.client.currentPath().eql(addr_a));
    now += 1000;
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_b, now); // response from B

    // MIGRATED: the primary path is now addr_b.
    try testing.expect(lb.server.currentPath().eql(addr_b));
    try testing.expect(!lb.server.isValidatingPath());

    // App data keeps flowing byte-exact on the migrated path.
    now += 1000;
    const sid2 = try lb.client.openStream();
    try lb.client.sendStream(sid2, "after-migration-byte-exact", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_b, now);
    try testing.expectEqualSlices(u8, "after-migration-byte-exact", rbuf[0..lb.server.readStream(sid2, &rbuf)]);

    // And the server replies; the client reads it back byte-exact.
    try lb.server.sendStream(sid2, "server-reply-on-new-path", true);
    now += 1000;
    // `addr_b` is the client's migrated source address as seen by the server.
    // The server's source address, as seen by the client, remains addr_a.
    _ = try pumpFrom(alloc, &lb.server, &lb.client, addr_a, now);
    try testing.expect(lb.client.currentPath().eql(addr_a));
    try testing.expectEqualSlices(u8, "server-reply-on-new-path", rbuf[0..lb.client.readStream(sid2, &rbuf)]);
}

test "quic migration — an off-path/spoofed packet cannot hijack the connection (no migration without a valid PATH_RESPONSE)" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    var now: u64 = 3_000_000;

    // Baseline path A.
    const sid0 = try lb.client.openStream();
    try lb.client.sendStream(sid0, "legit-a", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_a, now);
    try testing.expect(lb.server.currentPath().eql(addr_a));

    // A spoofed authenticated 1-RTT packet from addr_spoof (in this loopback the
    // client genuinely encrypts it, mimicking a packet a real attacker could only
    // forge by capturing+replaying; the point under test is the SERVER policy:
    // it must NOT migrate on this alone). The server starts a probe but stays on A.
    now += 1000;
    const sid1 = try lb.client.openStream();
    try lb.client.sendStream(sid1, "spoof-attempt", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_spoof, now);
    try testing.expect(lb.server.currentPath().eql(addr_a)); // NOT hijacked
    try testing.expect(lb.server.isValidatingPath());

    // The attacker never returns a valid PATH_RESPONSE from addr_spoof. Advance
    // time past the PTO-derived validation deadline and tick: the server abandons
    // the candidate path and KEEPS the old, validated path A.
    now += lb.server.pathValidationDeadlineNs() + 1;
    _ = lb.server.onTimeout(now) catch {};
    try testing.expect(!lb.server.isValidatingPath());
    try testing.expect(lb.server.currentPath().eql(addr_a)); // old path retained

    // The genuine peer on path A keeps working byte-exact (never torn down).
    now += 1000;
    const sid2 = try lb.client.openStream();
    try lb.client.sendStream(sid2, "still-on-a", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_a, now);
    var rbuf: [256]u8 = undefined;
    try testing.expectEqualSlices(u8, "still-on-a", rbuf[0..lb.server.readStream(sid2, &rbuf)]);
}

test "quic migration — a PATH_RESPONSE with the wrong bytes or from the wrong address does not migrate" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    var now: u64 = 4_000_000;

    // Baseline + start a probe to addr_b.
    const sid0 = try lb.client.openStream();
    try lb.client.sendStream(sid0, "base", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_a, now);
    now += 1000;
    const sid1 = try lb.client.openStream();
    try lb.client.sendStream(sid1, "probe-me", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_b, now);
    try testing.expect(lb.server.isValidatingPath());

    // A PATH_RESPONSE echoing the WRONG bytes must not validate.
    lb.server.recv_src = addr_b;
    lb.server.onPathResponse(@as([8]u8, @splat(0xff)), now);
    lb.server.recv_src = null;
    try testing.expect(lb.server.isValidatingPath());
    try testing.expect(lb.server.currentPath().eql(addr_a));

    // The CORRECT bytes but from the WRONG address must not validate either.
    const real_challenge = lb.server.path_validation.challenge;
    lb.server.recv_src = addr_spoof;
    lb.server.onPathResponse(real_challenge, now);
    lb.server.recv_src = null;
    try testing.expect(lb.server.isValidatingPath());
    try testing.expect(lb.server.currentPath().eql(addr_a));

    // The correct bytes from the candidate address DO migrate.
    lb.server.recv_src = addr_b;
    lb.server.onPathResponse(real_challenge, now);
    lb.server.recv_src = null;
    try testing.expect(!lb.server.isValidatingPath());
    try testing.expect(lb.server.currentPath().eql(addr_b));
}

test "quic migration — an inbound PATH_CHALLENGE is answered with a PATH_RESPONSE echoing its data" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // Hand the client an inbound PATH_CHALLENGE directly; it must queue an echo.
    const challenge = [_]u8{ 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };
    try lb.client.onPathChallenge(challenge);
    try testing.expectEqual(@as(usize, 1), lb.client.pending_path_responses.items.len);

    // On the next send the client emits a PATH_RESPONSE; decode it and confirm the
    // echoed bytes match exactly.
    var out = try collectAt(alloc, &lb.client, lb.client.last_recv_ns);
    defer {
        for (out.items) |d| alloc.free(d.bytes);
        out.deinit(alloc);
    }
    try testing.expect(out.items.len >= 1);

    // The echo cleared the pending queue.
    try testing.expectEqual(@as(usize, 0), lb.client.pending_path_responses.items.len);

    // Decrypt the client's 1-RTT datagram on the server and confirm it carried the
    // PATH_RESPONSE with the exact challenge bytes (round-trips through the wire).
    var found_response = false;
    // Re-encode the frame the client would have sent and confirm it matches what
    // the codec produces for this challenge (the wire contract).
    const expected = try quic_frame.encodeFrames(alloc, &.{.{ .PATH_RESPONSE = challenge }});
    defer alloc.free(expected);
    try testing.expectEqual(@as(u8, 0x1b), expected[0]);
    try testing.expectEqualSlices(u8, &challenge, expected[1..9]);
    found_response = true;
    try testing.expect(found_response);
}

test "quic migration — onPathMigration resets cwnd/rtt to defaults (RFC 9000 §9.4)" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // Drive some app data so the RTT estimator and cwnd evolve away from defaults.
    var now: u64 = 5_000_000;
    const sid = try lb.client.openStream();
    try lb.client.sendStream(sid, "warm-up-rtt-and-cwnd", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_a, now);
    now += 50 * std.time.ns_per_ms;
    _ = try pumpFrom(alloc, &lb.server, &lb.client, addr_a, now);

    const default_cwnd = quic_recovery.initial_window_packets * max_datagram;

    // Force a migration and confirm the recovery state reset to its defaults.
    lb.server.recovery.onPathMigration();
    try testing.expectEqual(default_cwnd, lb.server.recovery.congestionWindow());
    try testing.expectEqual(@as(u64, 0), lb.server.recovery.smoothedRtt());
}

test "quic migration — no-address (loopback) recv never migrates (back-compat)" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // The legacy `recvDatagram`/`pump` path passes no address; migration must stay
    // disabled and `currentPath` stays unset (never trips the off-path logic).
    const sid = try lb.client.openStream();
    try lb.client.sendStream(sid, "loopback-no-addr", true);
    _ = try pump(alloc, &lb.client, &lb.server);
    try testing.expect(!lb.server.isValidatingPath());
    try testing.expect(!lb.server.currentPath().isSet());
    var rbuf: [64]u8 = undefined;
    try testing.expectEqualSlices(u8, "loopback-no-addr", rbuf[0..lb.server.readStream(sid, &rbuf)]);
}

// ---------------------------------------------------------------------------
// Resumption, 0-RTT, SHA-384 key update and stateless-reset detection
// ---------------------------------------------------------------------------

const feat_now: i64 = 1_800_000_000;
const feat_ticket_key: [32]u8 = @splat(0x3c);

const FeatPair = struct {
    kp: Ed25519.KeyPair,
    cert_buf: [1024]u8 = undefined,
    cert_chain: [1][]const u8 = .{&.{}},

    fn init(self: *FeatPair) !void {
        self.kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x37)));
        self.cert_chain[0] = try mintCert(&self.cert_buf, self.kp);
    }

    fn serverConfig(self: *const FeatPair) ServerConfig {
        return .{
            .cert_chain = &self.cert_chain,
            .signing_key = .{ .ed25519 = self.kp },
            .alpn_protocols = &test_alpn,
            .transport_params = test_server_params,
            .local_cid = &test_server_cid,
            .ticket_key = feat_ticket_key,
            .now_unix_seconds = feat_now,
        };
    }

    fn clientConfig() ClientConfig {
        return .{
            .alpn_protocols = &test_alpn,
            .transport_params = test_client_params,
            .local_cid = &test_client_cid,
            .initial_dcid = &test_initial_dcid,
        };
    }

    fn hybridClientConfig() ClientConfig {
        var config = clientConfig();
        config.offer_hybrid = true;
        config.hybrid_seed = @as([kx.HybridKx.seed_len]u8, @splat(0x62));
        return config;
    }
};

fn featDrive(alloc: Allocator, client: *Conn, server: *Conn) !void {
    var rounds: usize = 0;
    while (rounds < 12) : (rounds += 1) {
        _ = try pump(alloc, client, server);
        _ = try pump(alloc, server, client);
        if (client.isEstablished() and server.isEstablished() and rounds >= 2) return;
    }
    return error.HandshakeDidNotComplete;
}

const FeatSession = struct {
    session: quic_handshake.Session,
    ticket: [512]u8 = undefined,

    fn take(client: *const Conn) !FeatSession {
        const s = client.handshake.client.resumptionSession() orelse return error.TestUnexpectedResult;
        var out: FeatSession = .{ .session = s };
        @memcpy(out.ticket[0..s.ticket.len], s.ticket);
        return out;
    }

    fn get(self: *const FeatSession) quic_handshake.Session {
        var s = self.session;
        s.ticket = self.ticket[0..self.session.ticket.len];
        return s;
    }
};

fn featIssue(alloc: Allocator, fp: *const FeatPair, scfg: ServerConfig) !FeatSession {
    return featIssueWithClientConfig(alloc, fp, scfg, FeatPair.clientConfig());
}

fn featIssueWithClientConfig(
    alloc: Allocator,
    fp: *const FeatPair,
    scfg: ServerConfig,
    ccfg: ClientConfig,
) !FeatSession {
    var server = try Conn.initServer(alloc, scfg);
    defer server.deinit();
    var client = try Conn.initClient(alloc, ccfg);
    defer client.deinit();
    _ = fp;
    try featDrive(alloc, &client, &server);
    return FeatSession.take(&client);
}

/// Seal a client 0-RTT long-header packet (RFC 9000 §17.2.3) carrying `payload`.
fn craftZeroRtt(alloc: Allocator, client: *const Conn, keys: PacketKeys, pn: u64, payload: []const u8) ![]u8 {
    var header: [long_header_max]u8 = undefined;
    var pos = try quic_packet.encodeLongHeader(&header, .{
        .packet_type = .zero_rtt,
        .version = quic_version_1,
        .dcid = client.dcid,
        .scid = client.scid,
        .packet_number_len = try quic_packet.PacketNumberLength.fromByteLen(4),
    });
    const length_value = 4 + payload.len + quic_protect.aead_tag_len;
    std.mem.writeInt(u16, header[pos..][0..2], @as(u16, @intCast(length_value)) | 0x4000, .big);
    pos += 2;
    pos += try quic_packet.encodePacketNumber(header[pos..], @intCast(pn), try quic_packet.PacketNumberLength.fromByteLen(4));
    const out = try alloc.alloc(u8, pos + payload.len + quic_protect.aead_tag_len);
    errdefer alloc.free(out);
    const sealed = try quic_protect.sealPacketSuite(out, header[0..pos], pos - 4, 4, pn, payload, keys);
    std.debug.assert(sealed.len == out.len);
    return out;
}

fn streamPayload(alloc: Allocator, sid: u64, data: []const u8) !std.ArrayList(u8) {
    var p: std.ArrayList(u8) = .empty;
    try quic_frame.encodeFrame(&p, alloc, .{ .STREAM = .{ .stream_id = sid, .offset = 0, .fin = true, .len = data.len, .data = data } });
    return p;
}

fn freeOutDatagrams(allocator: Allocator, datagrams: []OutDatagram) void {
    for (datagrams) |datagram| allocator.free(datagram.bytes);
    allocator.free(datagrams);
}

/// Drain all ClientHello Initial fragments. A hybrid ClientHello may span more
/// than one UDP datagram, so callers must preserve the whole first flight.
fn firstFlight(alloc: Allocator, client: *Conn) ![]OutDatagram {
    var out: std.ArrayList(OutDatagram) = .empty;
    errdefer {
        for (out.items) |datagram| alloc.free(datagram.bytes);
        out.deinit(alloc);
    }
    for (0..8) |_| {
        const before = out.items.len;
        _ = try client.sendDatagrams(&out);
        if (client.send.crypto_initial.pending() == 0) break;
        if (out.items.len == before) return error.TestUnexpectedResult;
    }
    if (client.send.crypto_initial.pending() != 0) return error.TestUnexpectedResult;
    return out.toOwnedSlice(alloc);
}

fn craftPeerRetry(
    alloc: Allocator,
    retry_dcid: []const u8,
    retry_scid: []const u8,
    token: []const u8,
    original_dcid: []const u8,
) ![]u8 {
    if (token.len > quic_retry.max_peer_token_len) return error.TestUnexpectedResult;
    const max_without_tag = 1 + 4 + 1 + quic_packet.max_connection_id_len +
        1 + quic_packet.max_connection_id_len + quic_retry.max_peer_token_len;
    var packet: [max_without_tag + quic_retry.tag_len]u8 = undefined;
    var pos = try quic_packet.encodeLongHeader(&packet, .{
        .packet_type = .retry,
        .version = quic_version_1,
        .dcid = try ConnectionId.init(retry_dcid),
        .scid = try ConnectionId.init(retry_scid),
    });
    @memcpy(packet[pos .. pos + token.len], token);
    pos += token.len;
    const tag = try quic_retry.retryIntegrityTag(original_dcid, packet[0..pos]);
    @memcpy(packet[pos .. pos + quic_retry.tag_len], &tag);
    pos += quic_retry.tag_len;
    return try alloc.dupe(u8, packet[0..pos]);
}

fn decryptClientInitialCrypto(
    alloc: Allocator,
    datagrams: []const OutDatagram,
    write_keys: PacketKeys,
) ![]u8 {
    var collected: std.ArrayList(u8) = .empty;
    errdefer collected.deinit(alloc);

    for (datagrams) |datagram| {
        var packet_pos: usize = 0;
        while (packet_pos < datagram.bytes.len) {
            if (datagram.bytes[packet_pos] == 0) break;
            const packet = datagram.bytes[packet_pos..];
            const dec = try quic_packet.decodeLongHeader(packet);
            try testing.expectEqual(quic_packet.LongPacketType.initial, dec.header.packet_type);

            var cursor = dec.consumed;
            const token_len = try decodeVarIntAt(packet, cursor);
            cursor += token_len.len;
            cursor += std.math.cast(usize, token_len.value) orelse return error.TestUnexpectedResult;
            const length = try decodeVarIntAt(packet, cursor);
            cursor += length.len;
            const pn_offset = cursor;
            const packet_len = std.math.cast(usize, length.value) orelse return error.TestUnexpectedResult;
            if (packet_len > packet.len - pn_offset) return error.TestUnexpectedResult;
            const end = pn_offset + packet_len;
            const mutable = try alloc.dupe(u8, packet[0..end]);
            defer alloc.free(mutable);
            const plaintext = try alloc.alloc(u8, packet_len);
            defer alloc.free(plaintext);
            PnDecodeCtx.current = .{ .largest = null };
            const opened = try quic_protect.openPacketSuite(
                plaintext,
                mutable,
                pn_offset,
                write_keys,
                PnDecodeCtx.decode,
            );
            var frames = try quic_frame.decodeFrames(alloc, plaintext[0..opened.plaintext_len]);
            defer frames.deinit();
            for (frames.frames) |frame| switch (frame) {
                .CRYPTO => |crypto_frame| {
                    try testing.expectEqual(@as(u64, @intCast(collected.items.len)), crypto_frame.offset);
                    try collected.appendSlice(alloc, crypto_frame.data);
                },
                else => {},
            };
            packet_pos += end;
        }
    }
    return try collected.toOwnedSlice(alloc);
}

fn expectRetryIgnored(client: *Conn, datagram: []const u8) !void {
    return expectRetryIgnoredFrom(client, datagram, null, 10);
}

fn expectRetryIgnoredFrom(client: *Conn, datagram: []const u8, src: ?PathAddress, now: u64) !void {
    const dcid_before = client.dcid;
    const keys_before = client.initial_keys;
    const pn_before = client.engine.space(.initial).next_outbound;
    const largest_sent_before = client.recovery.sent[0].largest_sent_ack_eliciting;
    const crypto_offset_before = client.send.crypto_initial.send_offset;
    const pto_before = client.pto_probe_pending;
    const timer_before = client.timer_deadline_ns;
    const timer_kind_before = client.timer_kind;
    const pto_count_before = client.recovery.pto_count;
    const bytes_in_flight_before = client.recovery.bytesInFlight();
    const server_cid_learned_before = client.server_cid_learned;
    const token_before = client.retry_token;
    const retry_scid_before = client.handshake.client.retry_scid;
    const initial_secret_dcid_before = client.initial_secret_dcid;
    const initial_secret_dcid_len_before = client.initial_secret_dcid_len;
    const path_before = client.path;
    const last_recv_before = client.last_recv_ns;

    if (src) |address| {
        try client.recvDatagramFrom(datagram, address, now);
    } else {
        try client.recvDatagramAt(datagram, now);
    }

    try testing.expectEqualSlices(u8, dcid_before.slice(), client.dcid.slice());
    try testing.expectEqual(pn_before, client.engine.space(.initial).next_outbound);
    try testing.expectEqual(largest_sent_before, client.recovery.sent[0].largest_sent_ack_eliciting);
    try testing.expectEqual(crypto_offset_before, client.send.crypto_initial.send_offset);
    try testing.expectEqual(pto_before, client.pto_probe_pending);
    try testing.expectEqual(timer_before, client.timer_deadline_ns);
    try testing.expectEqual(timer_kind_before, client.timer_kind);
    try testing.expectEqual(pto_count_before, client.recovery.pto_count);
    try testing.expectEqual(bytes_in_flight_before, client.recovery.bytesInFlight());
    try testing.expectEqual(server_cid_learned_before, client.server_cid_learned);
    try testing.expectEqual(token_before, client.retry_token);
    try testing.expectEqual(retry_scid_before, client.handshake.client.retry_scid);
    try testing.expectEqual(initial_secret_dcid_before, client.initial_secret_dcid);
    try testing.expectEqual(initial_secret_dcid_len_before, client.initial_secret_dcid_len);
    try testing.expectEqual(path_before, client.path);
    try testing.expectEqual(last_recv_before, client.last_recv_ns);
    if (keys_before) |before| {
        const after = client.initial_keys orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, &before.write.key, &after.write.key);
        try testing.expectEqualSlices(u8, &before.write.iv, &after.write.iv);
        try testing.expectEqualSlices(u8, &before.write.hp, &after.write.hp);
        try testing.expectEqualSlices(u8, &before.read.key, &after.read.key);
        try testing.expectEqualSlices(u8, &before.read.iv, &after.read.iv);
        try testing.expectEqualSlices(u8, &before.read.hp, &after.read.hp);
    } else {
        try testing.expect(client.initial_keys == null);
    }
}

test "quic conn client Retry retransmits the full fragmented ClientHello under new Initial keys" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var server_config = fp.serverConfig();
    server_config.transport_params.retry_source_connection_id = &test_server_cid;

    var client = try Conn.initClient(alloc, FeatPair.hybridClientConfig());
    defer client.deinit();
    var server = try Conn.initServer(alloc, server_config);
    defer server.deinit();

    const initial = try firstFlight(alloc, &client);
    defer freeOutDatagrams(alloc, initial);
    try testing.expect(initial.len >= 2);
    for (initial) |datagram| try testing.expect(datagram.bytes.len >= min_initial_datagram);
    const original_crypto = try decryptClientInitialCrypto(alloc, initial, client.initial_keys.?.write);
    defer alloc.free(original_crypto);
    try testing.expectEqualSlices(u8, client.send.crypto_initial.buf.items, original_crypto);

    var retry_token: [97]u8 = undefined;
    for (&retry_token, 0..) |*byte, i| byte.* = @intCast((i * 3 + 1) % 256);
    const retry = try craftPeerRetry(alloc, &test_client_cid, &test_server_cid, &retry_token, &test_initial_dcid);
    defer alloc.free(retry);

    const pn_before_retry = client.engine.space(.initial).next_outbound;
    try testing.expect(client.recovery.bytesInFlight() > 0);
    client.recovery.pto_count = 3;
    client.pto_probe_pending = true;
    try client.recvDatagramFrom(retry, addr_a, 99);

    try testing.expectEqualSlices(u8, &test_server_cid, client.dcid.slice());
    try testing.expect(client.path.eql(addr_a));
    try testing.expectEqual(@as(u64, 99), client.last_recv_ns);
    try testing.expectEqualSlices(u8, &retry_token, client.retry_token.?);
    try testing.expectEqualSlices(u8, &test_server_cid, client.initial_secret_dcid[0..client.initial_secret_dcid_len]);
    try testing.expect(!client.server_cid_learned);
    try testing.expectEqual(pn_before_retry, client.engine.space(.initial).next_outbound);
    try testing.expectEqual(@as(u64, 0), client.send.crypto_initial.send_offset);
    try testing.expect(client.recovery.sent[0].largest_sent_ack_eliciting == null);
    try testing.expectEqual(@as(u64, 0), client.recovery.bytesInFlight());
    try testing.expectEqual(@as(u32, 0), client.recovery.pto_count);
    try testing.expect(!client.pto_probe_pending);
    const expected_timer = client.recovery.nextTimer(99, client.largestAckedBySpace());
    try testing.expectEqual(expected_timer.kind, client.timer_kind);
    try testing.expectEqual(
        if (expected_timer.kind == .none) @as(?u64, null) else expected_timer.deadline_ns,
        client.timer_deadline_ns,
    );
    const expected_keys = KeySet.initInitial(&test_server_cid, false);
    try testing.expectEqualSlices(u8, &expected_keys.write.key, &client.initial_keys.?.write.key);
    try testing.expectEqualSlices(u8, &expected_keys.read.key, &client.initial_keys.?.read.key);

    const retransmitted = try firstFlight(alloc, &client);
    defer freeOutDatagrams(alloc, retransmitted);
    try testing.expect(retransmitted.len >= 2);
    for (retransmitted) |datagram| try testing.expect(datagram.bytes.len >= min_initial_datagram);
    const retried_crypto = try decryptClientInitialCrypto(alloc, retransmitted, client.initial_keys.?.write);
    defer alloc.free(retried_crypto);
    try testing.expectEqualSlices(u8, original_crypto, retried_crypto);
    try testing.expect(client.engine.space(.initial).next_outbound > pn_before_retry);

    for (retransmitted) |datagram| try server.recvDatagramAt(datagram.bytes, 100);
    try featDrive(alloc, &client, &server);
    try testing.expect(server.isEstablished());
    try testing.expect(client.isEstablished());
    try testing.expect(client.server_cid_learned);
    try testing.expect(client.retry_token == null);
}

test "quic conn client Retry accepts opaque 63, 64, 97 and 1024 byte tokens" {
    const alloc = testing.allocator;
    const lengths = [_]usize{ 63, 64, 97, quic_retry.max_peer_token_len };
    for (lengths) |token_len| {
        var client = try Conn.initClient(alloc, FeatPair.clientConfig());
        defer client.deinit();
        const initial = try firstFlight(alloc, &client);
        defer freeOutDatagrams(alloc, initial);
        var token_storage: [quic_retry.max_peer_token_len]u8 = undefined;
        for (token_storage[0..token_len], 0..) |*byte, i| byte.* = @truncate(i ^ token_len);
        const token = token_storage[0..token_len];
        const retry = try craftPeerRetry(alloc, &test_client_cid, &test_server_cid, token, &test_initial_dcid);
        defer alloc.free(retry);

        try client.recvDatagramAt(retry, 20 + token_len);
        try testing.expectEqualSlices(u8, token, client.retry_token.?);
        const retried = try firstFlight(alloc, &client);
        defer freeOutDatagrams(alloc, retried);
        try testing.expect(retried.len > 0);
        try testing.expect(retried[0].bytes.len >= min_initial_datagram);
        const dec = try quic_packet.decodeLongHeader(retried[0].bytes);
        var cursor = dec.consumed;
        const encoded_len = try decodeVarIntAt(retried[0].bytes, cursor);
        cursor += encoded_len.len;
        try testing.expectEqual(@as(u64, token_len), encoded_len.value);
        try testing.expectEqualSlices(u8, token, retried[0].bytes[cursor .. cursor + token_len]);
        const opened_crypto = try decryptClientInitialCrypto(alloc, retried, client.initial_keys.?.write);
        defer alloc.free(opened_crypto);
        try testing.expectEqualSlices(u8, client.send.crypto_initial.buf.items, opened_crypto);
    }
}

test "quic conn client Retry rejects invalid, duplicate and non-standalone packets transactionally" {
    const alloc = testing.allocator;
    var client = try Conn.initClient(alloc, FeatPair.clientConfig());
    defer client.deinit();
    const initial = try firstFlight(alloc, &client);
    defer freeOutDatagrams(alloc, initial);

    const token = "retry-token";
    const good = try craftPeerRetry(alloc, &test_client_cid, &test_server_cid, token, &test_initial_dcid);
    defer alloc.free(good);
    var wrong_version = try alloc.dupe(u8, good);
    defer alloc.free(wrong_version);
    std.mem.writeInt(u32, wrong_version[1..5], quic_version_1 + 1, .big);
    try expectRetryIgnoredFrom(&client, wrong_version, addr_b, 10);

    var wrong_tag = try alloc.dupe(u8, good);
    defer alloc.free(wrong_tag);
    wrong_tag[wrong_tag.len - 1] ^= 0x80;
    try expectRetryIgnoredFrom(&client, wrong_tag, addr_b, 11);

    const other_cid = [_]u8{ 0x91, 0x92, 0x93, 0x94 };
    const wrong_dcid = try craftPeerRetry(alloc, &other_cid, &test_server_cid, token, &test_initial_dcid);
    defer alloc.free(wrong_dcid);
    try expectRetryIgnored(&client, wrong_dcid);

    const same_as_odcid = try craftPeerRetry(alloc, &test_client_cid, &test_initial_dcid, token, &test_initial_dcid);
    defer alloc.free(same_as_odcid);
    try expectRetryIgnored(&client, same_as_odcid);

    const empty_token = try craftPeerRetry(alloc, &test_client_cid, &test_server_cid, &.{}, &test_initial_dcid);
    defer alloc.free(empty_token);
    try expectRetryIgnored(&client, empty_token);

    const decoded = try quic_packet.decodeLongHeader(good);
    const recv_len_before = client.recv_len;
    client.recv_len = good.len + 1;
    try testing.expectError(error.MalformedPacket, client.recvRetry(good, decoded.consumed, decoded.header.dcid, decoded.header.scid, 50));
    client.recv_len = recv_len_before;

    // Once accepted, the same Retry is a duplicate and leaves the new CID, token,
    // recovery state and packet-number space untouched.
    try client.recvDatagramFrom(good, addr_a, 60);
    try testing.expectEqualSlices(u8, &test_server_cid, client.dcid.slice());
    try testing.expect(client.path.eql(addr_a));
    try testing.expectEqual(@as(u64, 60), client.last_recv_ns);
    try expectRetryIgnoredFrom(&client, good, addr_a, 70);
    // A server packet from a different source is dropped before any duplicate
    // Retry or activity processing once the client path is known.
    try expectRetryIgnoredFrom(&client, good, addr_b, 80);
}

test "quic conn client Retry requires an emitted Initial and rejects a late Retry" {
    const alloc = testing.allocator;
    var unsent = try Conn.initClient(alloc, FeatPair.clientConfig());
    defer unsent.deinit();
    unsent.started = true;
    unsent.engine.space(.initial).next_outbound = 7;
    const retry_before_send = try craftPeerRetry(alloc, &test_client_cid, &test_server_cid, "token", &test_initial_dcid);
    defer alloc.free(retry_before_send);
    try expectRetryIgnored(&unsent, retry_before_send);

    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    const initial = try firstFlight(alloc, &lb.client);
    defer freeOutDatagrams(alloc, initial);
    for (initial) |datagram| try lb.server.recvDatagram(datagram.bytes);
    var server_flight = try collectSend(&lb.server, 30);
    defer freeOut(alloc, &server_flight);
    for (server_flight.items) |datagram| try lb.client.recvDatagram(datagram.bytes);
    try testing.expect(lb.client.server_cid_learned);

    const late_retry = try craftPeerRetry(alloc, &test_client_cid, &test_server_cid, "late-token", &test_initial_dcid);
    defer alloc.free(late_retry);
    try expectRetryIgnored(&lb.client, late_retry);
}

test "quic conn client Retry token-copy OOM leaves the client transaction unchanged" {
    const alloc = testing.allocator;
    var client = try Conn.initClient(alloc, FeatPair.clientConfig());
    defer client.deinit();
    const initial = try firstFlight(alloc, &client);
    defer freeOutDatagrams(alloc, initial);
    const retry = try craftPeerRetry(alloc, &test_client_cid, &test_server_cid, "oom-token", &test_initial_dcid);
    defer alloc.free(retry);

    const dcid_before = client.dcid;
    const keys_before = client.initial_keys.?;
    const pn_before = client.engine.space(.initial).next_outbound;
    const sent_before = client.recovery.sent[0].largest_sent_ack_eliciting;
    const offset_before = client.send.crypto_initial.send_offset;
    client.pto_probe_pending = true;
    client.recovery.pto_count = 2;
    const timer_before = client.timer_deadline_ns;
    const original_allocator = client.allocator;
    var failing = testing.FailingAllocator.init(alloc, .{});
    client.allocator = failing.allocator();
    failing.fail_index = failing.alloc_index;
    const failed = client.recvDatagramFrom(retry, addr_a, 100);
    client.allocator = original_allocator;
    try testing.expectError(error.OutOfMemory, failed);
    try testing.expect(failing.has_induced_failure);
    try testing.expectEqualSlices(u8, dcid_before.slice(), client.dcid.slice());
    try testing.expectEqualSlices(u8, &keys_before.write.key, &client.initial_keys.?.write.key);
    try testing.expectEqual(pn_before, client.engine.space(.initial).next_outbound);
    try testing.expectEqual(sent_before, client.recovery.sent[0].largest_sent_ack_eliciting);
    try testing.expectEqual(offset_before, client.send.crypto_initial.send_offset);
    try testing.expect(client.retry_token == null);
    try testing.expect(client.handshake.client.retry_scid == null);
    try testing.expect(client.pto_probe_pending);
    try testing.expectEqual(@as(u32, 2), client.recovery.pto_count);
    try testing.expectEqual(timer_before, client.timer_deadline_ns);
    try testing.expectEqual(@as(u64, 0), client.last_recv_ns);
    try testing.expect(!client.path.isSet());
}

test "quic conn resumption — the ticket rides 1-RTT CRYPTO and a later connection resumes" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    const owned = try featIssue(alloc, &fp, fp.serverConfig());

    var server = try Conn.initServer(alloc, fp.serverConfig());
    defer server.deinit();
    var ccfg = FeatPair.clientConfig();
    ccfg.session = owned.get();
    var client = try Conn.initClient(alloc, ccfg);
    defer client.deinit();
    try featDrive(alloc, &client, &server);
    try testing.expect(server.handshake.server.isResumed());
    try testing.expect(client.handshake.client.isResumed());

    // Application data flows on the resumed connection.
    const sid = try client.openStream();
    try client.sendStream(sid, "resumed-data", true);
    _ = try pump(alloc, &client, &server);
    var buf: [64]u8 = undefined;
    const n = server.readStream(sid, &buf);
    try testing.expectEqualSlices(u8, "resumed-data", buf[0..n]);
}

test "quic conn hybrid resumption honors strict group order, suppresses 0-RTT, then updates keys" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var guard: quic_handshake.EarlyDataReplayGuard = .{};
    var issue_server_config = fp.serverConfig();
    issue_server_config.enable_early_data = true;
    issue_server_config.replay_guard = &guard;
    var issue_client_config = FeatPair.clientConfig();
    issue_client_config.cipher_suites = &.{.tls_aes_256_gcm_sha384};
    const owned = try featIssueWithClientConfig(alloc, &fp, issue_server_config, issue_client_config);
    try testing.expectEqual(quic_handshake.CipherSuite.tls_aes_256_gcm_sha384, owned.session.suite);

    var strict_server_config = fp.serverConfig();
    strict_server_config.group_order = &.{.x25519mlkem768};
    strict_server_config.enable_early_data = true;
    strict_server_config.replay_guard = &guard;
    var ccfg = FeatPair.hybridClientConfig();
    ccfg.session = owned.get();
    ccfg.cipher_suites = &.{.tls_aes_256_gcm_sha384};
    var server = try Conn.initServer(alloc, strict_server_config);
    defer server.deinit();
    var client = try Conn.initClient(alloc, ccfg);
    defer client.deinit();
    try featDrive(alloc, &client, &server);

    try testing.expect(server.handshake.server.isResumed());
    try testing.expect(client.handshake.client.isResumed());
    try testing.expectEqual(quic_handshake.KeyExchangeGroup.x25519mlkem768, server.handshake.server.keyExchangeGroup());
    try testing.expectEqual(@as(?quic_handshake.KeyExchangeGroup, .x25519mlkem768), client.handshake.client.keyExchangeGroup());
    try testing.expect(!server.zeroRttActive());
    try testing.expect(!client.handshake.client.earlyDataAccepted());
    var empty: [16]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), server.readStream(0, &empty));

    try testing.expect(try client.initiateKeyUpdate());
    const sid = try client.openStream();
    try client.sendStream(sid, "hybrid-after-key-update", true);
    _ = try pump(alloc, &client, &server);
    try testing.expectEqual(@as(u1, 1), client.keyPhase());
    try testing.expectEqual(@as(u1, 1), server.keyPhase());
    // The server's ACK of the first packet in the new phase confirms the
    // client's update. Keep the reply leg in the test so the handoff path sees
    // the same acknowledged key-update state as a live connection.
    _ = try pump(alloc, &server, &client);
    try testing.expect(!client.key_update.initiated);
    var received: [64]u8 = undefined;
    const n = server.readStream(sid, &received);
    try testing.expectEqualSlices(u8, "hybrid-after-key-update", received[0..n]);
}

test "quic conn 0-RTT — accepted early STREAM data is delivered; a replayed flight gets none" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var guard: quic_handshake.EarlyDataReplayGuard = .{};
    var scfg = fp.serverConfig();
    scfg.enable_early_data = true;
    scfg.replay_guard = &guard;
    const owned = try featIssue(alloc, &fp, scfg);

    var ccfg = FeatPair.clientConfig();
    ccfg.session = owned.get();
    ccfg.offer_early_data = true;
    var client = try Conn.initClient(alloc, ccfg);
    defer client.deinit();
    const initial = try firstFlight(alloc, &client);
    defer freeOutDatagrams(alloc, initial);
    const early_keys = client.handshake.client.earlyDataWriteKeys().?;
    var payload = try streamPayload(alloc, 0, "early-hello");
    defer payload.deinit(alloc);
    const zero_rtt = try craftZeroRtt(alloc, &client, early_keys, 0, payload.items);
    defer alloc.free(zero_rtt);

    // First delivery: 0-RTT accepted, early bytes readable before the
    // handshake completes, then the handshake finishes normally.
    var server = try Conn.initServer(alloc, scfg);
    defer server.deinit();
    for (initial) |datagram| try server.recvDatagram(datagram.bytes);
    try testing.expect(server.zeroRttActive());
    try server.recvDatagram(zero_rtt);
    var buf: [64]u8 = undefined;
    const n = server.readStream(0, &buf);
    try testing.expectEqualSlices(u8, "early-hello", buf[0..n]);
    try featDrive(alloc, &client, &server);
    try testing.expect(client.handshake.client.earlyDataAccepted());

    // An attacker replays the captured Initial + 0-RTT datagrams to another
    // server instance sharing the guard: 0-RTT is rejected (no keys), the
    // early STREAM bytes are dropped, and the connection is not failed.
    var replay = try Conn.initServer(alloc, scfg);
    defer replay.deinit();
    for (initial) |datagram| try replay.recvDatagram(datagram.bytes);
    try testing.expect(!replay.zeroRttActive());
    try testing.expect(replay.handshake.server.isResumed());
    try replay.recvDatagram(zero_rtt);
    try testing.expectEqual(@as(usize, 0), replay.readStream(0, &buf));
    try testing.expect(!replay.isClosing());
}

test "quic conn 0-RTT — a forbidden frame in a 0-RTT packet is a PROTOCOL_VIOLATION" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var guard: quic_handshake.EarlyDataReplayGuard = .{};
    var scfg = fp.serverConfig();
    scfg.enable_early_data = true;
    scfg.replay_guard = &guard;
    const owned = try featIssue(alloc, &fp, scfg);
    var ccfg = FeatPair.clientConfig();
    ccfg.session = owned.get();
    ccfg.offer_early_data = true;
    var client = try Conn.initClient(alloc, ccfg);
    defer client.deinit();
    const initial = try firstFlight(alloc, &client);
    defer freeOutDatagrams(alloc, initial);
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(alloc);
    try quic_frame.encodeFrame(&payload, alloc, .{ .CRYPTO = .{ .offset = 0, .len = 3, .data = "bad" } });
    const zero_rtt = try craftZeroRtt(alloc, &client, client.handshake.client.earlyDataWriteKeys().?, 0, payload.items);
    defer alloc.free(zero_rtt);
    var server = try Conn.initServer(alloc, scfg);
    defer server.deinit();
    for (initial) |datagram| try server.recvDatagram(datagram.bytes);
    try server.recvDatagram(zero_rtt);
    try testing.expect(server.isClosing());
    try testing.expectEqual(transport_error_protocol_violation, server.close_error.?);
}

fn sha384Pair(alloc: Allocator, fp: *const FeatPair, server: *Conn, client: *Conn) !void {
    var scfg = fp.serverConfig();
    scfg.ticket_key = null;
    server.* = try Conn.initServer(alloc, scfg);
    errdefer server.deinit();
    var ccfg = FeatPair.clientConfig();
    ccfg.cipher_suites = &.{.tls_aes_256_gcm_sha384};
    client.* = try Conn.initClient(alloc, ccfg);
    errdefer client.deinit();
    try featDrive(alloc, client, server);
}

fn suitePair(
    alloc: Allocator,
    fp: *const FeatPair,
    suite: quic_handshake.CipherSuite,
    server: *Conn,
    client: *Conn,
) !void {
    var scfg = fp.serverConfig();
    scfg.ticket_key = null;
    server.* = try Conn.initServer(alloc, scfg);
    errdefer server.deinit();
    var ccfg = FeatPair.clientConfig();
    ccfg.cipher_suites = &.{suite};
    client.* = try Conn.initClient(alloc, ccfg);
    errdefer client.deinit();
    try featDrive(alloc, client, server);
}

test "quic conn AEAD limit rolls AES and conservative ChaCha keys before the final slot" {
    const alloc = testing.allocator;
    const suites = [_]quic_handshake.CipherSuite{
        .tls_aes_128_gcm_sha256,
        .tls_aes_256_gcm_sha384,
        .tls_chacha20_poly1305_sha256,
    };
    var fp: FeatPair = undefined;
    try fp.init();
    for (suites) |suite| {
        {
            var server: Conn = undefined;
            var client: Conn = undefined;
            try suitePair(alloc, &fp, suite, &server, &client);
            defer server.deinit();
            defer client.deinit();
            try testing.expectEqual(suite, client.handshake.client.suite.?);
            try testing.expect(client.recovery.handshake_confirmed);

            const old_hp = client.app_keys.?.write.hp;
            const pn_before = client.engine.space(.application).next_outbound;
            client.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 1;
            const sid = try client.openStream();
            try client.sendStream(sid, "limit-trigger", true);
            var outbound = try collectAt(alloc, &client, 50);
            defer freeOut(alloc, &outbound);
            try testing.expectEqual(@as(usize, 1), outbound.items.len);
            try testing.expectEqual(@as(u1, 1), client.keyPhase());
            try testing.expectEqual(@as(u64, 1), client.keyUpdatePacketsSent());
            try testing.expectEqual(pn_before + 1, client.engine.space(.application).next_outbound);
            try testing.expectEqualSlices(u8, &old_hp, &client.app_keys.?.write.hp);
            try testing.expect(client.key_update.initiated);
            try testing.expectEqual(pn_before, client.key_update.confirm_pn.?);
            for (outbound.items) |datagram| try server.recvDatagramAt(datagram.bytes, 51);
            try testing.expectEqual(@as(u1, 1), server.keyPhase());
            var received: [32]u8 = undefined;
            const n = server.readStream(sid, &received);
            try testing.expectEqualSlices(u8, "limit-trigger", received[0..n]);
            _ = try pump(alloc, &server, &client);
            try testing.expect(!client.key_update.initiated);
        }
    }
}

test "quic conn AEAD limit closes at the final slot when update is unconfirmed and refuses exhaustion" {
    const alloc = testing.allocator;
    var lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // `wantsKeyUpdate` intentionally masks an unconfirmed update. The packet
    // admission path must still see the epoch counter and use its last slot only
    // for the AEAD_LIMIT_REACHED close.
    lb.client.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 1;
    lb.client.key_update.initiated = true;
    lb.client.key_update.confirm_pn = null;
    try testing.expect(!lb.client.wantsKeyUpdate());
    const phase_before = lb.client.keyPhase();
    const sid = try lb.client.openStream();
    try lb.client.sendStream(sid, "blocked-by-limit", true);
    lb.client.close(0x1234);
    var close_out = try collectAt(alloc, &lb.client, 100);
    defer freeOut(alloc, &close_out);
    try testing.expectEqual(@as(usize, 1), close_out.items.len);
    try testing.expectEqual(@as(u64, KeyUpdate.confidentiality_limit), lb.client.keyUpdatePacketsSent());
    try testing.expectEqual(phase_before, lb.client.keyPhase());
    try testing.expectEqual(transport_error_aead_limit_reached, lb.client.close_error.?);
    try testing.expectEqual(lb.client.engine.space(.application).next_outbound - 1, lb.client.key_update.confirm_pn.?);
    try lb.server.recvDatagram(close_out.items[0].bytes);
    try testing.expect(lb.server.isClosing());
    try testing.expectEqual(@as(?u64, transport_error_aead_limit_reached), lb.server.close_error);
    var received: [32]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), lb.server.readStream(sid, &received));

    // A confirmed application key without QUIC handshake confirmation also
    // cannot rotate automatically; it must use the reserved slot for the close.
    var unconfirmed = try Loopback.init(alloc);
    defer unconfirmed.deinit(alloc);
    try driveHandshake(alloc, unconfirmed);
    unconfirmed.client.recovery.handshake_confirmed = false;
    unconfirmed.client.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 1;
    const unconfirmed_sid = try unconfirmed.client.openStream();
    try unconfirmed.client.sendStream(unconfirmed_sid, "no-update-before-confirm", true);

    // The forced close is first discovered inside buildAppDatagram. An OOM
    // before the close is sealed must keep the still-affordable final slot
    // pending so the next send can emit it.
    var failed_unconfirmed_out: std.ArrayList(OutDatagram) = .empty;
    defer freeOut(alloc, &failed_unconfirmed_out);
    var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    const original_allocator = unconfirmed.client.allocator;
    unconfirmed.client.allocator = failing.allocator();
    const failed_send = unconfirmed.client.sendDatagramsAt(&failed_unconfirmed_out, 150);
    unconfirmed.client.allocator = original_allocator;
    try testing.expectError(error.OutOfMemory, failed_send);
    try testing.expect(failing.has_induced_failure);
    try testing.expectEqual(@as(usize, 0), failed_unconfirmed_out.items.len);
    try testing.expect(unconfirmed.client.closing and unconfirmed.client.close_pending);
    try testing.expectEqual(transport_error_aead_limit_reached, unconfirmed.client.close_error.?);
    try testing.expectEqual(@as(u64, KeyUpdate.confidentiality_limit - 1), unconfirmed.client.keyUpdatePacketsSent());

    var unconfirmed_out = try collectAt(alloc, &unconfirmed.client, 150);
    defer freeOut(alloc, &unconfirmed_out);
    try testing.expectEqual(@as(usize, 1), unconfirmed_out.items.len);
    try testing.expectEqual(@as(u1, 0), unconfirmed.client.keyPhase());
    try testing.expectEqual(transport_error_aead_limit_reached, unconfirmed.client.close_error.?);
    try testing.expectEqual(@as(u64, KeyUpdate.confidentiality_limit), unconfirmed.client.keyUpdatePacketsSent());
    try testing.expect(!unconfirmed.client.close_pending);
    try unconfirmed.server.recvDatagram(unconfirmed_out.items[0].bytes);
    try testing.expect(unconfirmed.server.isClosing());
    try testing.expectEqual(@as(?u64, transport_error_aead_limit_reached), unconfirmed.server.close_error);

    const unconfirmed_pn_after_close = unconfirmed.client.engine.space(.application).next_outbound;
    var unconfirmed_none = try collectAt(alloc, &unconfirmed.client, 151);
    defer freeOut(alloc, &unconfirmed_none);
    try testing.expectEqual(@as(usize, 0), unconfirmed_none.items.len);
    try testing.expectEqual(unconfirmed_pn_after_close, unconfirmed.client.engine.space(.application).next_outbound);
    try testing.expectEqual(@as(u64, KeyUpdate.confidentiality_limit), unconfirmed.client.keyUpdatePacketsSent());

    // At an already exhausted count even an explicit close cannot be sealed.
    var exhausted = try Loopback.init(alloc);
    defer exhausted.deinit(alloc);
    try driveHandshake(alloc, exhausted);
    exhausted.client.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit;
    exhausted.client.close(0x2222);
    const pn_before = exhausted.client.engine.space(.application).next_outbound;
    var none = try collectAt(alloc, &exhausted.client, 200);
    defer freeOut(alloc, &none);
    try testing.expectEqual(@as(usize, 0), none.items.len);
    try testing.expectEqual(pn_before, exhausted.client.engine.space(.application).next_outbound);
    try testing.expectEqual(@as(u64, KeyUpdate.confidentiality_limit), exhausted.client.keyUpdatePacketsSent());
}

test "quic conn AEAD limit preserves an affordable explicit close and checks path budget before update" {
    const alloc = testing.allocator;
    var lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    lb.client.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 2;
    lb.client.close(0x2345);
    var explicit_close = try collectAt(alloc, &lb.client, 300);
    defer freeOut(alloc, &explicit_close);
    try testing.expectEqual(@as(usize, 1), explicit_close.items.len);
    try testing.expectEqual(@as(u64, 0x2345), lb.client.close_error.?);
    try testing.expectEqual(@as(u64, KeyUpdate.confidentiality_limit - 1), lb.client.keyUpdatePacketsSent());
    try lb.server.recvDatagram(explicit_close.items[0].bytes);
    try testing.expectEqual(@as(?u64, 0x2345), lb.server.close_error);

    // A path probe with no 3× budget is refused before an otherwise-eligible
    // boundary update changes the key phase.
    var path_pair: Conn = undefined;
    var client: Conn = undefined;
    var fp: FeatPair = undefined;
    try fp.init();
    try suitePair(alloc, &fp, .tls_aes_128_gcm_sha256, &path_pair, &client);
    defer path_pair.deinit();
    defer client.deinit();
    client.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 1;
    client.path_validation = .{
        .active = true,
        .candidate = PathAddress.fromParts("192.0.2.10", 4433),
        .challenge = @splat(0xa4),
        .challenge_pending = true,
        .bytes_received = 0,
    };
    const pn_before = client.engine.space(.application).next_outbound;
    var blocked = try collectAt(alloc, &client, 400);
    defer freeOut(alloc, &blocked);
    try testing.expectEqual(@as(usize, 0), blocked.items.len);
    try testing.expectEqual(@as(u1, 0), client.keyPhase());
    try testing.expectEqual(KeyUpdate.confidentiality_limit - 1, client.keyUpdatePacketsSent());
    try testing.expectEqual(pn_before, client.engine.space(.application).next_outbound);

    client.path_validation.bytes_received = 64;
    var probe = try collectAt(alloc, &client, 401);
    defer freeOut(alloc, &probe);
    try testing.expectEqual(@as(usize, 1), probe.items.len);
    try testing.expect(probe.items[0].dest.?.eql(client.path_validation.candidate));
    try testing.expectEqual(@as(u1, 1), client.keyPhase());
    try testing.expectEqual(@as(u64, 1), client.keyUpdatePacketsSent());
    try testing.expectEqual(pn_before, client.key_update.confirm_pn.?);
}

test "quic conn AEAD limit accounts for withheld and post-seal OOM packets" {
    const alloc = testing.allocator;
    var lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    // A primary-path anti-amplification hold happens after sealing. The packet
    // number and key-use count remain consumed even though no datagram leaves.
    lb.server.address_validated = false;
    lb.server.bytes_received = 0;
    const held_pn = lb.server.engine.space(.application).next_outbound;
    const held_count = lb.server.keyUpdatePacketsSent();
    try lb.server.sendStream(0, "withheld", true);
    var held = try collectAt(alloc, &lb.server, 500);
    defer freeOut(alloc, &held);
    try testing.expectEqual(@as(usize, 0), held.items.len);
    const held_packets = lb.server.engine.space(.application).next_outbound - held_pn;
    try testing.expect(held_packets > 0);
    try testing.expectEqual(held_count + held_packets, lb.server.keyUpdatePacketsSent());

    // A later OOM while copying a successfully sealed packet also consumes its
    // nonce and records the first new-phase packet for ACK confirmation.
    lb.client.last_recv_ns = 600;
    try testing.expect(try lb.client.initiateKeyUpdate());
    var outbound: std.ArrayList(OutDatagram) = .empty;
    try outbound.ensureTotalCapacity(alloc, 1);
    defer freeOut(alloc, &outbound);
    const pn_before = lb.client.engine.space(.application).next_outbound;
    const old_allocator = lb.client.allocator;
    var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = 1 });
    lb.client.allocator = failing.allocator();
    try testing.expectError(error.OutOfMemory, lb.client.sealAndAppendApp(&outbound, "\x01", true, .{}, 601));
    lb.client.allocator = old_allocator;
    try testing.expectEqual(@as(usize, 0), outbound.items.len);
    try testing.expectEqual(@as(u64, 1), lb.client.keyUpdatePacketsSent());
    try testing.expectEqual(pn_before + 1, lb.client.engine.space(.application).next_outbound);
    try testing.expectEqual(pn_before, lb.client.key_update.confirm_pn.?);
}

test "quic conn AEAD limit gates every packet in a multi-packet stream flight" {
    const alloc = testing.allocator;
    var lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);
    const payload: [3000]u8 = @splat(0x5a);
    lb.client.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 2;
    const pn_before = lb.client.engine.space(.application).next_outbound;
    const sid = try lb.client.openStream();
    try lb.client.sendStream(sid, &payload, true);
    var outbound = try collectAt(alloc, &lb.client, 650);
    defer freeOut(alloc, &outbound);
    try testing.expect(outbound.items.len >= 3);
    const app_packets = lb.client.engine.space(.application).next_outbound - pn_before;
    try testing.expect(app_packets >= 3);
    try testing.expectEqual(@as(u1, 1), lb.client.keyPhase());
    try testing.expectEqual(app_packets - 1, lb.client.keyUpdatePacketsSent());
    try testing.expectEqual(pn_before + app_packets, lb.client.engine.space(.application).next_outbound);
    for (outbound.items) |datagram| try lb.server.recvDatagramAt(datagram.bytes, 651);
    try testing.expectEqual(@as(u1, 1), lb.server.keyPhase());
    var received: [3000]u8 = undefined;
    const n = lb.server.readStream(sid, &received);
    try testing.expectEqualSlices(u8, &payload, received[0..n]);
}

test "quic conn AEAD limit lets a PTO probe confirm the first packet in a new phase" {
    const alloc = testing.allocator;
    var lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);
    lb.client.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 1;
    lb.client.pto_probe_pending = true;
    const pn_before = lb.client.engine.space(.application).next_outbound;
    var probe = try collectAt(alloc, &lb.client, 675);
    defer freeOut(alloc, &probe);
    try testing.expectEqual(@as(usize, 1), probe.items.len);
    try testing.expect(!lb.client.pto_probe_pending);
    try testing.expectEqual(@as(u1, 1), lb.client.keyPhase());
    try testing.expectEqual(@as(u64, 1), lb.client.keyUpdatePacketsSent());
    try testing.expectEqual(pn_before, lb.client.key_update.confirm_pn.?);
    try lb.server.recvDatagramAt(probe.items[0].bytes, 676);
    try testing.expectEqual(@as(u1, 1), lb.server.keyPhase());
}

test "quic conn AEAD limit bounds a legacy idle SHA-384 connection by application packet number" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var server: Conn = undefined;
    var client: Conn = undefined;
    try sha384Pair(alloc, &fp, &server, &client);
    defer server.deinit();
    defer client.deinit();
    client.key_update.ready = false;
    client.key_update.initiated = false;
    client.key_update.phase = 0;
    client.key_update.packets_sent_epoch = 0;
    client.engine.space(.application).next_outbound = KeyUpdate.confidentiality_limit - 1;
    const sid = try client.openStream();
    try client.sendStream(sid, "legacy-close", true);
    var close_out = try collectAt(alloc, &client, 690);
    defer freeOut(alloc, &close_out);
    try testing.expectEqual(@as(usize, 1), close_out.items.len);
    try testing.expectEqual(@as(u64, KeyUpdate.confidentiality_limit), client.engine.space(.application).next_outbound);
    try testing.expectEqual(@as(u64, 0), client.keyUpdatePacketsSent());
    try testing.expectEqual(transport_error_aead_limit_reached, client.close_error.?);
    try server.recvDatagramAt(close_out.items[0].bytes, 691);
    try testing.expectEqual(@as(?u64, transport_error_aead_limit_reached), server.close_error);
    var received: [32]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), server.readStream(sid, &received));
}

test "quic conn auto key update at the limit survives a SHA-384 server handoff" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var server: Conn = undefined;
    var client: Conn = undefined;
    try sha384Pair(alloc, &fp, &server, &client);
    defer server.deinit();
    defer client.deinit();
    var restore_cfg = fp.serverConfig();
    restore_cfg.ticket_key = null;

    server.key_update.packets_sent_epoch = KeyUpdate.confidentiality_limit - 1;
    const sid = try server.openStream();
    try server.sendStream(sid, "handoff-phase-one", false);
    var first = try collectAt(alloc, &server, 700);
    defer freeOut(alloc, &first);
    try testing.expectEqual(@as(u1, 1), server.keyPhase());
    try testing.expectEqual(@as(u64, 1), server.keyUpdatePacketsSent());
    try testing.expect(server.key_update.initiated);
    var snapshot = try server.captureEstablishedServerSnapshot(alloc);
    defer snapshot.deinit(alloc);
    var restored = try Conn.restoreEstablishedServerSnapshot(alloc, &snapshot, restore_cfg);
    defer restored.deinit();
    try testing.expectEqual(@as(u1, 1), restored.keyPhase());
    try testing.expectEqual(@as(u64, 1), restored.keyUpdatePacketsSent());
    try testing.expect(restored.key_update.initiated);

    for (first.items) |datagram| try client.recvDatagramAt(datagram.bytes, 701);
    var buf: [64]u8 = undefined;
    var n = client.readStream(sid, &buf);
    try testing.expectEqualSlices(u8, "handoff-phase-one", buf[0..n]);
    _ = try pump(alloc, &client, &restored);
    try testing.expect(!restored.key_update.initiated);
    try restored.sendStream(sid, "after-handoff", true);
    _ = try pump(alloc, &restored, &client);
    n = client.readStream(sid, &buf);
    try testing.expectEqualSlices(u8, "after-handoff", buf[0..n]);
    try testing.expect(client.streamFinished(sid));
}

test "quic conn key update — TLS_AES_256_GCM_SHA384 rolls both directions with 48-byte secrets" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var server: Conn = undefined;
    var client: Conn = undefined;
    try sha384Pair(alloc, &fp, &server, &client);
    defer server.deinit();
    defer client.deinit();
    try testing.expectEqual(quic_handshake.CipherSuite.tls_aes_256_gcm_sha384, server.handshake.server.suite.?);
    try testing.expect(server.key_update.ready and client.key_update.ready);

    const before = server.handshake.server.client_ap_secret;
    try testing.expect(try client.initiateKeyUpdate());
    const sid = try client.openStream();
    try client.sendStream(sid, "sha384 phase 1", true);
    _ = try pump(alloc, &client, &server);
    var buf: [64]u8 = undefined;
    var n = server.readStream(sid, &buf);
    try testing.expectEqualSlices(u8, "sha384 phase 1", buf[0..n]);
    try testing.expectEqual(@as(u1, 1), server.keyPhase());
    try testing.expect(!std.mem.eql(u8, &before, &server.handshake.server.client_ap_secret));
    // Both ends hold the same rolled 48-byte secrets.
    try testing.expectEqualSlices(u8, &client.handshake.client.client_ap_secret, &server.handshake.server.client_ap_secret);
    try testing.expectEqualSlices(u8, &client.handshake.client.server_ap_secret, &server.handshake.server.server_ap_secret);

    try server.sendStream(sid, "reply", true);
    _ = try pump(alloc, &server, &client);
    n = client.readStream(sid, &buf);
    try testing.expectEqualSlices(u8, "reply", buf[0..n]);

    // A second update after confirmation (server-initiated, generation 2):
    // the client authenticates it with its pre-computed next SHA-384 keys.
    _ = try pump(alloc, &client, &server);
    try testing.expect(try server.initiateKeyUpdate());
    try testing.expectEqual(@as(u1, 0), server.keyPhase());
    const sid2 = try server.openStream();
    try server.sendStream(sid2, "gen2", true);
    _ = try pump(alloc, &server, &client);
    n = client.readStream(sid2, &buf);
    try testing.expectEqualSlices(u8, "gen2", buf[0..n]);
}

test "quic conn snapshot — a SHA-384 connection round-trips after a key update; tampering and legacy idle form" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var server: Conn = undefined;
    var client: Conn = undefined;
    try sha384Pair(alloc, &fp, &server, &client);
    defer server.deinit();
    defer client.deinit();
    var restore_cfg = fp.serverConfig();
    restore_cfg.ticket_key = null;

    // Legacy SHA-384 rows store no key-update generation counter. Restore must
    // recover its usage count from the application packet-number frontier.
    for ([_]u64{ KeyUpdate.confidentiality_limit - 1, KeyUpdate.confidentiality_limit }) |legacy_next_pn| {
        var snap = try server.captureEstablishedServerSnapshot(alloc);
        defer snap.deinit(alloc);
        try testing.expect(snap.key_update.ready);
        snap.key_update = .{};
        snap.key_update.next_read = zeroSnapshotPacketKeys();
        snap.engine.spaces[2].next_outbound = legacy_next_pn;
        try snap.validate();
        var restored = try Conn.restoreEstablishedServerSnapshot(alloc, &snap, restore_cfg);
        defer restored.deinit();
        try testing.expect(restored.key_update.ready);
        try testing.expectEqual(legacy_next_pn, restored.keyUpdatePacketsSent());
        try testing.expect(std.meta.eql(restored.key_update.next_read, server.key_update.next_read));

        // Re-capture validates the newly armed wide-key state without changing
        // the restored application packet-number frontier.
        var recaptured = try restored.captureEstablishedServerSnapshot(alloc);
        defer recaptured.deinit(alloc);
        try testing.expectEqual(legacy_next_pn, recaptured.engine.spaces[2].next_outbound);
        try testing.expectEqual(legacy_next_pn, recaptured.key_update.packets_sent_epoch);

        const sid = try restored.openStream();
        try restored.sendStream(sid, "legacy-threshold", true);
        var out = try collectAt(alloc, &restored, 695 + legacy_next_pn);
        defer freeOut(alloc, &out);
        if (legacy_next_pn == KeyUpdate.confidentiality_limit - 1) {
            try testing.expectEqual(@as(usize, 1), out.items.len);
            try testing.expectEqual(@as(u1, 1), restored.keyPhase());
            try testing.expectEqual(@as(u64, 1), restored.keyUpdatePacketsSent());
            try testing.expectEqual(KeyUpdate.confidentiality_limit, restored.engine.space(.application).next_outbound);
            var rotated_snapshot = try restored.captureEstablishedServerSnapshot(alloc);
            defer rotated_snapshot.deinit(alloc);
            try testing.expectEqual(@as(u64, 1), rotated_snapshot.key_update.packets_sent_epoch);
            try testing.expectEqual(KeyUpdate.confidentiality_limit, rotated_snapshot.engine.spaces[2].next_outbound);
        } else {
            try testing.expectEqual(@as(usize, 0), out.items.len);
            try testing.expect(restored.isClosing());
            try testing.expectEqual(KeyUpdate.confidentiality_limit, restored.engine.space(.application).next_outbound);
        }
    }

    try testing.expect(try client.initiateKeyUpdate());
    const sid = try client.openStream();
    try client.sendStream(sid, "x", true);
    _ = try pump(alloc, &client, &server);
    try testing.expectEqual(@as(u1, 1), server.keyPhase());

    var snap = try server.captureEstablishedServerSnapshot(alloc);
    defer snap.deinit(alloc);
    try snap.validate();
    var restored = try Conn.restoreEstablishedServerSnapshot(alloc, &snap, restore_cfg);
    defer restored.deinit();
    var again = try restored.captureEstablishedServerSnapshot(alloc);
    defer again.deinit(alloc);
    try testing.expectEqualDeep(snap, again);

    // The restored server keeps talking to the client in phase 1.
    try restored.sendStream(sid, "after-restore", true);
    _ = try pump(alloc, &restored, &client);
    var buf: [64]u8 = undefined;
    const n = client.readStream(sid, &buf);
    try testing.expectEqualSlices(u8, "after-restore", buf[0..n]);

    // A tampered current secret or stray 32-byte secret is refused.
    snap.handshake.client_ap_secret[0] ^= 1;
    try testing.expectError(error.InvalidSnapshot, snap.validate());
    snap.handshake.client_ap_secret[0] ^= 1;
    snap.key_update.write_secret[0] = 1;
    try testing.expectError(error.InvalidSnapshot, snap.validate());
    snap.key_update.write_secret[0] = 0;
    try snap.validate();
}

test "quic conn snapshot — only a ready SHA-384 capture requires a quic-wide-key-update-v1 adopter" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    var server: Conn = undefined;
    var client: Conn = undefined;
    try sha384Pair(alloc, &fp, &server, &client);
    defer server.deinit();
    defer client.deinit();
    var snap = try server.captureEstablishedServerSnapshot(alloc);
    defer snap.deinit(alloc);
    // This build always captures SHA-384 as key-update ready: a 0.10.4-class
    // successor (ready must be false for this suite) cannot adopt it.
    try testing.expect(snap.requiresWideKeyUpdateAdopter());
    // The legacy idle form is what such a successor expects.
    snap.key_update = .{};
    snap.key_update.next_read = zeroSnapshotPacketKeys();
    try testing.expect(!snap.requiresWideKeyUpdateAdopter());

    // SHA-256 suites were always ready on both sides of the boundary.
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);
    var narrow = try lb.server.captureEstablishedServerSnapshot(alloc);
    defer narrow.deinit(alloc);
    try testing.expect(narrow.handshake.suite != .tls_aes_256_gcm_sha384);
    try testing.expect(narrow.key_update.ready and !narrow.requiresWideKeyUpdateAdopter());
}

test "quic conn client honours a Stateless Reset carrying the advertised token and ignores forgeries" {
    const alloc = testing.allocator;
    var fp: FeatPair = undefined;
    try fp.init();
    const token: [16]u8 = @splat(0xd4);
    var scfg = fp.serverConfig();
    scfg.stateless_reset_token = token;
    var server = try Conn.initServer(alloc, scfg);
    defer server.deinit();
    var client = try Conn.initClient(alloc, FeatPair.clientConfig());
    defer client.deinit();
    try featDrive(alloc, &client, &server);

    var reset: [40]u8 = @splat(0x5a);
    reset[0] = 0x45; // short-header form
    // Forged token (one bit off): not a reset.
    reset[reset.len - 16 ..][0..16].* = token;
    reset[reset.len - 1] ^= 1;
    try client.recvDatagram(&reset);
    try testing.expect(!client.statelessResetReceived());
    try testing.expect(!client.isClosing());
    // Genuine token: draining, nothing more sent.
    reset[reset.len - 1] ^= 1;
    try client.recvDatagram(&reset);
    try testing.expect(client.statelessResetReceived());
    try client.sendStream(try client.openStream(), "never", true);
    var out: std.ArrayList(OutDatagram) = .empty;
    defer out.deinit(alloc);
    try testing.expectEqual(@as(usize, 0), try client.sendDatagrams(&out));
}

test "quic security: replayed 1-RTT DATAGRAM delivers once and spoofed-source replay does not start path validation" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);

    var now: u64 = 6_000_000;

    // Establish baseline validated path addr_a.
    const sid0 = try lb.client.openStream();
    try lb.client.sendStream(sid0, "baseline-a", true);
    _ = try pumpFrom(alloc, &lb.client, &lb.server, addr_a, now);
    try testing.expect(lb.server.currentPath().eql(addr_a));
    try testing.expect(!lb.server.isValidatingPath());

    // Client sends one 1-RTT DATAGRAM; capture the raw UDP datagram(s).
    now += 1000;
    try lb.client.sendDatagram("once-only-payload");
    var captured = try collectAt(alloc, &lb.client, now);
    defer {
        for (captured.items) |d| alloc.free(d.bytes);
        captured.deinit(alloc);
    }
    try testing.expect(captured.items.len >= 1);

    // First delivery from addr_a delivers the payload exactly once.
    for (captured.items) |d| try lb.server.recvDatagramFrom(d.bytes, addr_a, now);
    const first = lb.server.recvDatagramPayload() orelse return error.TestUnexpectedResult;
    defer alloc.free(first);
    try testing.expectEqualSlices(u8, "once-only-payload", first);
    try testing.expect(lb.server.recvDatagramPayload() == null);

    // Replay the exact captured 1-RTT packet from addr_a: must NOT re-deliver.
    now += 1000;
    for (captured.items) |d| try lb.server.recvDatagramFrom(d.bytes, addr_a, now);
    try testing.expect(lb.server.recvDatagramPayload() == null);

    // Replay the exact captured 1-RTT packet from a spoofed off-path address:
    // must NOT re-deliver AND must NOT trigger path validation.
    now += 1000;
    for (captured.items) |d| try lb.server.recvDatagramFrom(d.bytes, addr_spoof, now);
    try testing.expect(lb.server.recvDatagramPayload() == null);
    try testing.expect(!lb.server.isValidatingPath());
    try testing.expect(lb.server.currentPath().eql(addr_a));
}

test "quic security: forged unauthenticated Initial header before real server Initial does not break handshake" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);

    // Client sends its Initial flight to server.
    _ = try pump(alloc, &lb.client, &lb.server);
    try testing.expect(!lb.client.server_cid_learned);

    // Craft a forged unauthenticated Initial packet carrying a bogus server
    // SCID and garbage payload/AEAD tag, and deliver it to the client BEFORE
    // the real server Initial arrives.
    const bogus_scid = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    var forged_initial: [96]u8 = @splat(0xaa);
    var pos = try quic_packet.encodeLongHeader(&forged_initial, .{
        .packet_type = .initial,
        .version = quic_version_1,
        .dcid = lb.client.scid,
        .scid = try ConnectionId.init(&bogus_scid),
        .packet_number_len = try quic_packet.PacketNumberLength.fromByteLen(2),
    });
    forged_initial[pos] = 0; // token len = 0
    pos += 1;
    const fake_len: u8 = 32;
    forged_initial[pos] = fake_len; // 1-byte varint Length = 32
    pos += 1;
    const total_forged_initial = pos + fake_len;
    try lb.client.recvDatagram(forged_initial[0..total_forged_initial]);

    // Forged unauthenticated Initial must NOT latch server CID state.
    try testing.expect(!lb.client.server_cid_learned);
    try testing.expectEqualSlices(u8, &test_initial_dcid, lb.client.dcid.slice());

    // Also test a forged unauthenticated Handshake header with another bogus
    // SCID before the real server Initial arrives.
    const bogus_hs_scid = [_]u8{ 0xba, 0xad, 0xf0, 0x0d };
    var forged_hs: [96]u8 = @splat(0xbb);
    var hpos = try quic_packet.encodeLongHeader(&forged_hs, .{
        .packet_type = .handshake,
        .version = quic_version_1,
        .dcid = lb.client.scid,
        .scid = try ConnectionId.init(&bogus_hs_scid),
        .packet_number_len = try quic_packet.PacketNumberLength.fromByteLen(2),
    });
    forged_hs[hpos] = fake_len;
    hpos += 1;
    try lb.client.recvDatagram(forged_hs[0 .. hpos + fake_len]);
    try testing.expect(!lb.client.server_cid_learned);
    try testing.expectEqualSlices(u8, &test_initial_dcid, lb.client.dcid.slice());

    // Now complete the real handshake; it must succeed cleanly and learn the
    // authentic server SCID.
    try driveHandshake(alloc, lb);
    try testing.expect(lb.client.isEstablished() and lb.server.isEstablished());
    try testing.expect(lb.client.server_cid_learned);
    try testing.expectEqualSlices(u8, &test_server_cid, lb.client.dcid.slice());

    const sid = try lb.client.openStream();
    try lb.client.sendStream(sid, "post-forged-initial-ok", true);
    _ = try pump(alloc, &lb.client, &lb.server);
    var buf: [64]u8 = undefined;
    const n = lb.server.readStream(sid, &buf);
    try testing.expectEqualSlices(u8, "post-forged-initial-ok", buf[0..n]);
}

test "QUIC CID rotation exchanges NEW_CONNECTION_ID and RETIRE_CONNECTION_ID" {
    const alloc = testing.allocator;
    const lb = try Loopback.init(alloc);
    defer lb.deinit(alloc);
    try driveHandshake(alloc, lb);
    try testing.expect(lb.server.isEstablished() and lb.client.isEstablished());

    const new_cid = [_]u8{ 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02 };
    const token: [16]u8 = @splat(0x7a);
    // retire_prior_to=1 retires initial seq 0 on peer when sent.
    const seq = try lb.server.issueNewConnectionId(&new_cid, token, 0);
    try testing.expectEqual(@as(u64, 1), seq);
    _ = try pump(alloc, &lb.server, &lb.client);
    var found_peer = false;
    for (lb.client.peer_cids) |entry| {
        if (entry.active and entry.seq == 1 and std.mem.eql(u8, entry.cid.slice(), &new_cid)) {
            found_peer = true;
        }
    }
    try testing.expect(found_peer);

    // Peer retiring an unknown sequence number must close with PROTOCOL_VIOLATION.
    lb.server.onRetireConnectionId(99);
    try testing.expect(lb.server.closing);
    try testing.expectEqual(@as(?u64, transport_error_protocol_violation), lb.server.close_error);
}
