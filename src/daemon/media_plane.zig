// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Daemon-owned media transport plane: ties the SFU endpoint registry
//! (MediaTransport) to a live UDP MediaSocket and a background pump thread.
//!
//! The pump waits on media and a private producer/control wake, services bounded
//! FIFO turns, demultiplexes each datagram, and answers STUN
//! connectivity checks under a mutex. The daemon's main thread allocates and
//! removes endpoints (on MEDIA OFFER / LEAVE) through the same mutex, so the two
//! threads share the registry safely. Media STUN traffic is low-rate (a call
//! handshake), so a single coarse mutex is more than adequate.
const std = @import("std");
const stun = @import("../proto/stun.zig");
const sdp = @import("../proto/sdp.zig");
const cadence_frame = @import("../substrate/cadence_frame.zig");
const routing = @import("../substrate/media_routing.zig");
const media_rooms = @import("media_room.zig");
const runtime_pause = @import("runtime_pause.zig");
const PumpWake = @import("media_pump_wake.zig").Wake;
const routing_send_turn_rows: usize = 16;
const PumpBoundaryObserverTest = struct {
    reached: std.atomic.Value(bool) = .init(false),
    released: std.atomic.Value(bool) = .init(false),
};
pub const dormant_spawn_options: std.Thread.SpawnConfig = .{};
const ecdsa = @import("../crypto/ecdsa_p256.zig");
const x509 = @import("../crypto/x509.zig");
const x509_verify = @import("../crypto/x509_verify.zig");
const linux = std.os.linux;
const posix = std.posix;
const media_transport = @import("../substrate/media_transport.zig");
const media_socket = @import("../substrate/media_socket.zig");
const windows_udp = @import("helix/native_windows_udp_socket.zig");
const rtp_profile = @import("../proto/rtp_profile.zig");
const rtp_nack = @import("../substrate/rtp_nack.zig");
const native_feedback = @import("../substrate/native_feedback.zig");
const rtcp_translate = @import("../proto/rtcp_translate.zig");
const media_bridge = @import("media_bridge.zig");
const dtls_server = @import("../proto/dtls12_server.zig");
const dtls13_server = @import("../proto/dtls13_server.zig");
const dtls_fingerprint = @import("../proto/dtls_fingerprint.zig");
const peer_verify = @import("../proto/dtls_peer_verify.zig");
const platform = @import("../substrate/platform.zig");
const media_pacer = @import("../substrate/media_pacer.zig");
const PriorityPacer = media_pacer.PriorityPacer;
const sfu_srtp = @import("sfu_srtp.zig");
const native_link = @import("native_media_link.zig");

/// Shared forwarded-packet tap vocabulary (see `native_media_link.MediaTap`
/// for the non-blocking, borrowed-slice callback contract).
pub const MediaTap = native_link.MediaTap;
pub const TapEvent = native_link.TapEvent;
pub const TapTransport = native_link.TapTransport;
pub const TapCodec = native_link.TapCodec;
pub const TapKind = native_link.TapKind;

/// Best-effort RTP codec identity from the payload type alone. Gateway
/// codecs (Opus PT 111, VP8 PT 96) win via SDP; otherwise the bridge PT map
/// resolves native cadence PTs. Native and gateway codecs share those
/// dynamic PTs, so on a mixed call this is the gateway reading — exact only
/// where the negotiated profile is gateway-only.
fn tapCodecForPayloadType(pt: u7) TapCodec {
    if (sdp.CodecTag.fromPayloadType(pt)) |gateway| return switch (gateway) {
        .opus => .opus,
        .vp8 => .vp8,
        .cadencevox => .cadencevox,
        .cadencevis => .cadencevis,
        .raw => .raw,
    };
    var map = bridgePtMap();
    if (map.codecForPt(pt)) |codec| return switch (codec) {
        .cadencevox => .cadencevox,
        .cadencevis => .cadencevis,
        .raw => .raw,
        _ => .unknown,
    };
    return .unknown;
}

fn tapKindForCodec(codec: TapCodec) TapKind {
    return switch (codec) {
        .cadencevox, .opus => .voice,
        .cadencevis, .vp8 => .video,
        .raw, .unknown => .unknown,
    };
}

/// Playout budget for cached-retransmit recovery. No playout/jitter budget
/// is configured at the retransmit serving sites, so the deadline is capped
/// at the existing `rtp_nack.retransmit_max_age_ms` freshness bound.
const retransmit_playout_budget_ms: i64 = rtp_nack.retransmit_max_age_ms;

pub const MediaTransport = media_transport.MediaTransport;
pub const MediaSocket = media_socket.MediaSocket;
pub const TransportAddress = media_transport.TransportAddress;
pub const loopback_be = media_socket.loopback_be;
pub const any_be = media_socket.any_be;
pub const max_datagram = media_socket.max_datagram;
const rtcp_egress_queue_cap: usize = 64;
const rtcp_egress_max_bytes: usize = 2048;

const QueuedRtcp = struct {
    dest: TransportAddress = .{},
    len: usize = 0,
    bytes: [rtcp_egress_max_bytes]u8 = undefined,
};

/// Blocking acquire on the tryLock-only `std.atomic.Mutex`. Contention is
/// near-zero (rare allocate/remove vs. low-rate STUN handshakes), so yielding.
fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.Thread.yield() catch {};
}

/// Whether byte 1 of a version-2 packet marks it as RTCP rather than RTP.
/// RFC 5761 reserves RTP payload types 64–95 so RTCP packet types (200–204,
/// i.e. byte 1 in 192–223) are unambiguous on a muxed RTP/RTCP socket.
fn isRtcp(b1: u8) bool {
    return b1 >= 192 and b1 <= 223;
}

/// Fill `buf` with OS entropy (getrandom).
fn osEntropy(buf: []u8) !void {
    if (comptime @import("builtin").os.tag != .linux) {
        return platform.fillOsEntropy(buf) catch return error.EntropyUnavailable;
    }
    var filled: usize = 0;
    while (filled < buf.len) {
        const rc = linux.getrandom(buf.ptr + filled, buf.len - filled, 0);
        switch (posix.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.EntropyUnavailable,
        }
        if (rc == 0) return error.EntropyUnavailable;
        filled += @intCast(rc);
    }
}

/// ICE credentials handed back to the signaling layer to advertise to a client.
pub const Creds = struct {
    ufrag: [media_transport.ufrag_len]u8,
    pwd: [media_transport.pwd_len]u8,

    pub fn ufragSlice(self: *const Creds) []const u8 {
        return self.ufrag[0..];
    }
    pub fn pwdSlice(self: *const Creds) []const u8 {
        return self.pwd[0..];
    }
};

pub const RoutingDisposition = enum { sent, stale, denied, unbound, would_block, socket_error, source_error };
fn routingSendDisposition(result: media_socket.SendDisposition) RoutingDisposition {
    return switch (result) {
        .sent => .sent,
        .would_block => .would_block,
        .socket_error, .invalid_destination => .socket_error,
    };
}
fn routingPayloadDigest(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}
fn profileHasCodec(profile: media_rooms.CallProfile, tag: sdp.CodecTag) bool {
    if (profile.codec_count == 0 or profile.codec_count > media_rooms.max_profile_codecs) return false;
    for (profile.slice()) |codec| if (codec.tag == tag) return true;
    return false;
}

comptime {
    // Bridge codec identity is backing-int equality with sdp.CodecTag;
    // fail compilation instead of silently mislabeling if either renumbers.
    for ([_]sdp.CodecTag{ .cadencevox, .cadencevis, .raw, .opus, .vp8 }) |tag| {
        const bridged: media_bridge.Codec = @fromBackingInt(@backingInt(tag));
        if (@backingInt(bridged) != @backingInt(tag)) @compileError("bridge codec ordinal drift");
    }
}

/// Bridge codec identity shares `sdp.CodecTag` ordinals (see causeway.Codec).
fn bridgeCodec(tag: sdp.CodecTag) media_bridge.Codec {
    return @fromBackingInt(@intCast(@backingInt(tag)));
}

/// Default bridge PT map extended with the SDP gateway codecs: Opus (111)
/// and VP8 (96) are recognized alongside the native cadence codecs that
/// already occupied those dynamic PTs. Cadence entries stay first, so a PT
/// alone still resolves to the native codec for native-leg rewrap, while
/// `ptForCodec` also resolves the gateway codecs to the same PTs.
fn bridgePtMap() media_bridge.PtMap {
    var map = media_bridge.defaultPtMap();
    if (sdp.CodecTag.opus.payloadType()) |pt| map.add(pt, bridgeCodec(.opus));
    if (sdp.CodecTag.vp8.payloadType()) |pt| map.add(pt, bridgeCodec(.vp8));
    return map;
}

/// Whether an RTP payload type is admitted for `profile`: the SDP gateway
/// codec for the PT (Opus/VP8) or its native cadence counterpart must be
/// advertised, and the media kind must be enabled in `kind_bits`. Unknown
/// PTs are refused.
fn profileAcceptsPayloadType(profile: media_rooms.CallProfile, kind_bits: u8, pt: u7) bool {
    const gateway = sdp.CodecTag.fromPayloadType(pt) orelse return false;
    const legacy: sdp.CodecTag = switch (gateway) {
        .opus => .cadencevox,
        .vp8 => .cadencevis,
        else => return false,
    };
    if (!profileHasCodec(profile, gateway) and !profileHasCodec(profile, legacy)) return false;
    return switch (gateway.mediaKind() orelse return false) {
        .audio => kind_bits & 1 != 0,
        .video => kind_bits & 6 != 0,
    };
}
/// RTP-to-native rewrap for a negotiated profile. PT 111/96 payload is only
/// rewrapped when the profile advertises the native cadence counterpart;
/// a gateway-only Opus/VP8 profile has no common codec with the native leg,
/// so forwarding is refused instead of mislabelling the untouched payload.
fn rtpToNativeForProfile(profile: media_rooms.CallProfile, rtp: []const u8, map: *media_bridge.PtMap, stream_id: u32, out: []u8) !usize {
    const header = try rtp_profile.decodeHeader(rtp);
    if (sdp.CodecTag.fromPayloadType(header.header.payload_type)) |gateway| {
        const legacy: sdp.CodecTag = switch (gateway) {
            .opus => .cadencevox,
            .vp8 => .cadencevis,
            else => unreachable,
        };
        if (!profileHasCodec(profile, legacy)) return error.ProfileDenied;
    }
    return media_bridge.rtpToNativeDatagram(rtp, map, cadence_frame.MEDIA_BAND_FLOOR, stream_id, false, out);
}
fn validRoutingRemote(addr: TransportAddress) bool {
    return (addr.ip_len == 4 or addr.ip_len == 16) and addr.port != 0;
}
fn routingAddressEqual(a: TransportAddress, b: TransportAddress) bool {
    return (a.ip_len == 4 or a.ip_len == 16) and a.ip_len == b.ip_len and a.port == b.port and std.mem.eql(u8, a.ip[0..a.ip_len], b.ip[0..b.ip_len]);
}
const RoutingCryptoAssociation = struct { live: bool = false, endpoint: routing.EndpointId = undefined, binding_revision: u64 = 0, addr: TransportAddress = .{} };
const RoutingInboundKind = enum { stun, dtls, media };
const RoutingInbound = struct { ordinal: u64, source: routing.EndpointStamp, key: routing.EndpointKey, from: TransportAddress, bytes: [media_socket.max_datagram]u8, len: usize, digest: [32]u8, kind: RoutingInboundKind, canonical: [media_socket.max_datagram]u8 = undefined, canonical_len: usize = 0, canonical_kind: routing.PacketKind = .rtp, canonical_digest: [32]u8 = @splat(0), authenticated: bool = false };
const RoutingStunCapture = struct {
    key: routing.EndpointKey,
    identity: routing.EndpointObservation,
    ufrag: [media_transport.ufrag_len]u8,
    pwd: [media_transport.pwd_len]u8,
    revision: u64,
    fn wipe(self: *@This()) void {
        std.crypto.secureZero(u8, &self.pwd);
    }
};
pub const AuthenticatedWebrtcFrame = struct { source: routing.EndpointStamp, stream_id: u32, profile: media_rooms.CallProfile, kind_bits: u8, bytes: []const u8, kind: routing.PacketKind };
const PhysicalSsrc = struct { live: bool = false, ssrc: u32 = 0, key: routing.EndpointKey = undefined, endpoint: routing.EndpointId = undefined };
pub const RoutingAccepted = struct { ordinal: u64 };
pub const RoutingProducerFence = enum(u128) { _ };
pub const RoutingEgressState = struct { queued: usize, inflight: bool, fenced: bool, capacity: usize, payload_limit: usize, next_ordinal: u64 };
pub const RoutingAttemptObservation = struct { source: routing.EndpointStamp, target: routing.EndpointStamp };
const RoutingWireKind = enum { canonical, native_frame, native_feedback };

/// Reserve bounded headroom for feedback and audio before video can fill the
/// shared queue. This is admission control, not a playout/pacing guarantee;
/// accepted rows retain FIFO order and all current lifecycle/ordinal rules.
fn routingIsAudioRtp(wire: RoutingWireKind, bytes: []const u8) bool {
    return switch (wire) {
        .native_frame => if (cadence_frame.decode(bytes)) |frame| frame.codec == .cadencevox_audio else |_| false,
        .canonical => blk: {
            const map = bridgePtMap();
            break :blk if (rtp_profile.decodeHeader(bytes)) |decoded|
                map.codecForPt(decoded.header.payload_type) == .cadencevox
            else |_|
                false;
        },
        .native_feedback => false,
    };
}

/// Existing kind information at the egress admission site: RTCP is
/// control, RTP classified audio by `routingIsAudioRtp` is audio, and
/// every other RTP packet is video.
fn routingEgressClass(kind: routing.PacketKind, wire: RoutingWireKind, bytes: []const u8) PriorityPacer.Class {
    if (kind == .rtcp) return .control;
    return if (routingIsAudioRtp(wire, bytes)) .audio else .video;
}

const routing_pacer_audio_bps: u64 = 800_000;
const routing_pacer_control_bps: u64 = 800_000;
const routing_pacer_video_bps: u64 = 8_000_000;
const routing_pacer_min_video_bps: u64 = 150_000;
const routing_pacer_burst_bytes: u32 = 256 * 1024;
const routing_pacer_video_debt_bytes: u32 = 256 * 1024;
const routing_pacer_audio_quantum_bytes: u32 = 200;

fn defaultRoutingPacer(now_us: i64) PriorityPacer {
    return PriorityPacer.init(routing_pacer_audio_bps, routing_pacer_control_bps, routing_pacer_video_bps, routing_pacer_burst_bytes, routing_pacer_burst_bytes, routing_pacer_burst_bytes, routing_pacer_video_debt_bytes, routing_pacer_audio_quantum_bytes, now_us);
}

fn routingPacerNowUs() i64 {
    const ms = platform.monotonicMillisChecked() orelse return 0;
    return ms * 1_000;
}

fn routingAdmissionLimit(capacity: usize, kind: routing.PacketKind, wire: RoutingWireKind, bytes: []const u8) usize {
    if (kind == .rtcp or capacity <= 1) return capacity;
    const audio = routingIsAudioRtp(wire, bytes);
    // Capacity two retains one data slot and one feedback slot. Larger queues
    // additionally reserve one audio slot. Unknown data uses the video limit.
    return capacity - @min(capacity - 1, if (audio) @as(usize, 1) else 2);
}

const RoutingEgressRow = struct { wire: RoutingWireKind = .canonical, source: routing.EndpointStamp, target: routing.EndpointStamp, kind: routing.PacketKind, source_stream: u32, ordinal: u64, len: usize, digest: [32]u8, retransmit_sent_ms: ?i64 = null };
const RoutingEgressQueue = struct {
    rows: []RoutingEgressRow,
    payloads: []u8,
    payload_limit: usize,
    mutex: std.atomic.Mutex = .unlocked,
    head: usize = 0,
    len: usize = 0,
    next_ordinal: u64 = 1,
    pump_id: ?std.Thread.Id = null,
    completed: u64 = 0,
    last_disposition: ?RoutingDisposition = null,
    inflight: ?u64 = null,
    poisoned: bool = false,
    next_fence: u64 = 1,
    fence: ?RoutingProducerFence = null,
    pacer: PriorityPacer = defaultRoutingPacer(0),

    /// Peek-then-debit pacing under `mutex`: a grant is checked with
    /// `delayUntilUs` before publication and debited with the same
    /// timestamp only after the wake signal succeeds, so a refused or
    /// unpublished packet never spends tokens.
    fn pacerGrantable(self: *const RoutingEgressQueue, class: PriorityPacer.Class, size: u32, now_us: i64) bool {
        return self.pacer.delayUntilUs(class, size, now_us) == 0;
    }
    fn pacerDebit(self: *RoutingEgressQueue, class: PriorityPacer.Class, size: u32, now_us: i64) void {
        std.debug.assert(self.pacer.tryConsume(class, size, now_us));
    }
};

pub const MediaPlane = struct {
    allocator: std.mem.Allocator,
    routing_domain: ?*routing.Domain = null,
    routing_closed: bool = false,
    routing_binding: ?*routing.WebrtcBinding = null,
    physical_revision: u64 = 1,
    routing_egress: ?*RoutingEgressQueue = null,
    retired_routing_egress: ?*RoutingEgressQueue = null,
    physical_ssrcs: [sfu_srtp.max_owners]PhysicalSsrc = @splat(.{}),
    routing_inbound: ?RoutingInbound = null,
    next_routing_inbound: u64 = 1,
    routing_ingress_refused: u64 = 0,
    routing_ingress_completed: u64 = 0,
    routing_last_ingress_error: ?anyerror = null,
    fir_pli_ssrc_budget: FirPliSsrcBudget = .{},
    /// Joint recovery policy gating cached-retransmit serves; counts every
    /// serve dropped at/past the retransmit deadline in `dropped_late`.
    retransmit_recovery: rtp_nack.RecoveryPolicy = .{ .playout_budget_ms = retransmit_playout_budget_ms },
    routing_crypto: [sfu_srtp.max_peers]RoutingCryptoAssociation = @splat(.{}),
    physical_restored: bool = false,
    physical_socket_snapshot: ?media_socket.Snapshot = null,
    physical_pending: usize = 0,
    physical_rows: PhysicalRtcMap = .empty,
    physical_ufrags: PhysicalUfragMap = .empty,
    physical_groups: PhysicalGroupMap = .empty,
    transport: MediaTransport,
    socket: ?MediaSocket = null,
    pump_wake: ?PumpWake = null,
    // Process-local terminal failure: failed workers cannot restart/checkpoint.
    pump_failed: std.atomic.Value(bool) = .init(false),
    // Observation only: fixtures cannot alter worker scheduling or authority.
    test_retransmit_now: if (@import("builtin").is_test) std.atomic.Value(i64) else void = if (@import("builtin").is_test) .init(0) else {},
    test_retransmit_next: if (@import("builtin").is_test) std.atomic.Value(i64) else void = if (@import("builtin").is_test) .init(0) else {},
    test_waits: if (@import("builtin").is_test) std.atomic.Value(u64) else void = if (@import("builtin").is_test) .init(0) else {},
    test_readiness_failures: if (@import("builtin").is_test) std.atomic.Value(u64) else void = if (@import("builtin").is_test) .init(0) else {},
    test_max_send_turn: if (@import("builtin").is_test) std.atomic.Value(usize) else void = if (@import("builtin").is_test) .init(0) else {},
    test_boundary_observer: if (@import("builtin").is_test) ?*PumpBoundaryObserverTest else void = if (@import("builtin").is_test) null else {},
    mutex: std.atomic.Mutex = .unlocked,
    thread: ?std.Thread = null,
    legacy_joining: bool = false,
    worker_id: ?std.Thread.Id = null,
    runtime: runtime_pause.WorkerState = .{},
    stop_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// The bound local UDP port (0 until started); advertised to clients.
    port: u16 = 0,
    /// Optional STUN server to query at boot for the reflexive candidate. Set
    /// before `start`.
    stun_server: ?TransportAddress = null,
    /// The discovered server-reflexive address (null if discovery is off/failed).
    discovered: ?TransportAddress = null,
    /// Runtime cap for accepted RTP/RTCP datagrams.
    max_frame_bytes: usize = media_socket.max_datagram,
    /// Runtime cap reserved for upload-bearing media operations.
    max_upload_bytes: u64 = 16 * 1024 * 1024,
    /// CSPRNG for ICE credential generation, seeded from the OS at init.
    /// Accessed only under `mutex` (in allocate).
    csprng: std.Random.DefaultCsprng,
    /// Optional cross-leg sink: after relaying an RTP frame to WebRTC peers, the
    /// pump hands it here to also reach the channel's native members (rewrapped to
    /// cadence). Null = no native members / no bridging.
    cross: ?media_bridge.RtpCrossSink = null,
    /// Optional forwarded-packet tap; null (the default) is byte-identical
    /// to no tap and costs one null check per forwarded RTP packet. Guarded
    /// by `mutex` (set via `setMediaTap`); invoked on the pump thread with
    /// `mutex` NOT held. Process-local: never snapshotted, always null
    /// after a Helix restore (see `MediaTap`).
    media_tap: ?MediaTap = null,
    /// Opt-in DTLS-SRTP termination (RFC 5764). Set before `start`; when false
    /// the pump has no DTLS demux branch and is byte-identical to today.
    dtls_enabled: bool = false,
    dtls_requested: bool = false,
    /// Per-peer DTLS server terminator, allocated in `start` when `dtls_enabled`
    /// and freed in `shutdown`. Pump-thread-owned (not internally synchronised).
    dtls: ?*dtls_server.Terminator = null,
    /// Backing session table for `dtls` (owned; freed alongside it).
    dtls_sessions: []dtls_server.Session = &.{},
    /// Inline snapshot of the DTLS `a=fingerprint` line, taken once at `start`
    /// from the immutable cert. Read by the signaling layer from any thread
    /// WITHOUT dereferencing the mutable terminator pointer (never a UAF, and
    /// the buffer is inline so it is never freed). `len` 0 = DTLS off/down.
    dtls_fingerprint_buf: [128]u8 = undefined,
    dtls_fingerprint_len: usize = 0,
    /// Independent opt-in for the DTLS 1.3 engine (default OFF). Set before
    /// `start`. When false, enabling `dtls_enabled` gives exactly Increment 1's
    /// DTLS 1.2-only behavior — the 1.3 engine is never stood up and 1.3-offering
    /// peers fall through to the 1.2 path. Kept separate because the RFC 9147
    /// transcript interop points are not yet browser-validated (see
    /// `dtls13_server.zig`).
    dtls13_enabled: bool = false,
    dtls13_requested: bool = false,
    /// Opt-in DTLS 1.3 engine (RFC 9147), sharing the 1.2 terminator's cert +
    /// `a=fingerprint`. A peer offering DTLS 1.3 (supported_versions) routes here;
    /// 1.2 stays on `dtls`. Pump-thread-owned; null when 1.3 is off/unavailable.
    dtls13: ?*dtls13_server.Terminator = null,
    /// Backing session table for `dtls13` (owned; freed alongside it).
    dtls13_sessions: []dtls13_server.Session = &.{},
    /// Per-peer SRTP/SRTCP crypto contexts for the DTLS-SRTP SFU leg. Built
    /// lazily from the terminator's exported keys, keyed by transport address.
    /// Pump-thread-owned (the sole thread that drives DTLS + relays media); never
    /// touched from another thread, so no synchronisation is needed. Set in
    /// `init` (its peer table is allocated lazily on the first established peer).
    srtp_hub: sfu_srtp.SfuSrtp,
    /// RFC 8122 offered peer fingerprints, keyed by the transport's composite
    /// "channel\x00participant" key. Written by the signaling layer (MEDIA OFFER /
    /// ANSWER, reactor threads) and read by the pump thread, so guarded by
    /// `fp_mutex`. The pump binds an entry into the DTLS terminator (by resolved
    /// peer address) when that peer's DTLS records arrive.
    offered_fps: std.StringHashMapUnmanaged([peer_verify.digest_len]u8) = .empty,
    fp_mutex: std.atomic.Mutex = .unlocked,
    /// Canonical RTCP packets produced off the media pump thread, usually by the
    /// native-media bridge. The pump drains this queue so DTLS-SRTP recipients
    /// receive SRTCP protected under the pump-owned crypto hub.
    rtcp_out: [rtcp_egress_queue_cap]QueuedRtcp = undefined,
    rtcp_out_head: usize = 0,
    rtcp_out_len: usize = 0,
    rtcp_out_mutex: std.atomic.Mutex = .unlocked,

    /// Maximum distinct RTP SSRCs a single WebRTC endpoint may claim in
    /// `physical_ssrcs`, `physical_cache`, and `sfu_srtp.owners` (covers audio,
    /// simulcast video layers, screen share, and RTX without letting one peer
    /// exhaust server-wide SSRC ownership or recipients' outbound SRTP tables).
    pub const max_ssrcs_per_endpoint: usize = 8;

    /// Install (or clear, with null) the forwarded-packet tap. Mutex-guarded
    /// so it is safe from any thread, but the intended use is once, before
    /// `start`. The callback then runs on the media pump thread and must
    /// never block (see `MediaTap`).
    pub fn setMediaTap(self: *MediaPlane, tap: ?MediaTap) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.media_tap = tap;
    }

    /// Emit one WebRTC RTP tap event for an already-accepted canonical
    /// (post-SRTP-decrypt) packet that was forwarded to at least one
    /// recipient. Callers fetch the tap first (one null check on the
    /// no-tap path) so header decoding only happens when a tap exists.
    /// `keyframe` is not derivable from the RTP header and stays null;
    /// `payload` follows `rtp_profile`'s fixed 12-byte header convention.
    fn emitTapRtp(tap: MediaTap, channel: []const u8, participant: []const u8, canonical: []const u8) void {
        const decoded = rtp_profile.decodePacket(canonical) catch return;
        const codec = tapCodecForPayloadType(decoded.packet.header.payload_type);
        tap.on_packet(tap.ctx, .{
            .transport = .webrtc_rtp,
            .channel = channel,
            .participant = participant,
            .stream_id = decoded.packet.header.ssrc,
            .codec = codec,
            .kind = tapKindForCodec(codec),
            .timestamp = decoded.packet.header.timestamp,
            .sequence = decoded.packet.header.sequence,
            .keyframe = null,
            .payload = decoded.packet.payload,
        });
    }

    pub fn init(allocator: std.mem.Allocator) MediaPlane {
        return initFallible(allocator) catch @panic("media CSPRNG entropy unavailable");
    }

    pub fn initFallible(allocator: std.mem.Allocator) !MediaPlane {
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        try osEntropy(&seed);
        return .{
            .allocator = allocator,
            .transport = MediaTransport.init(allocator),
            .csprng = std.Random.DefaultCsprng.init(seed),
            .srtp_hub = sfu_srtp.SfuSrtp.init(allocator),
        };
    }

    /// Private worker registration: only the actual pump body enters it. An
    /// empty FIFO, a passed boolean or an arbitrary thread is not this owner.
    fn enterRoutingPump(self: *MediaPlane) !void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        if (queue.pump_id != null) return error.Busy;
        queue.pump_id = std.Thread.getCurrentId();
    }
    fn leaveRoutingPump(self: *MediaPlane) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const queue = self.routing_egress.?;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        std.debug.assert(queue.pump_id == std.Thread.getCurrentId() and (queue.inflight == null or queue.poisoned));
        queue.pump_id = null;
    }

    /// Current-pump-only terminal attempt, with owned payload held until the
    /// actual disposition. Would-block/socket failure consume this attempt;
    /// there is no re-protect/retry that could reset nonce or replay authority.
    fn drainOneRoutingEgress(self: *MediaPlane, sock: *MediaSocket) !?RoutingDisposition {
        const domain = self.routing_domain orelse return error.NotRoutingBound;
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        if (queue.pump_id != std.Thread.getCurrentId() or queue.inflight != null or queue.poisoned) {
            queue.mutex.unlock();
            return error.NotRoutingPump;
        }
        if (queue.len == 0) {
            queue.mutex.unlock();
            return null;
        }
        const row = queue.rows[queue.head];
        const canonical = queue.payloads[queue.head * queue.payload_limit ..][0..row.len];
        queue.inflight = row.ordinal;
        queue.mutex.unlock();
        if (row.retransmit_sent_ms) |sent_ms| {
            if (!self.retransmitAllowedByRecovery(sent_ms)) {
                self.finishRoutingEgressAttempt(queue, row.ordinal, .stale);
                return .stale;
            }
        }
        const Process = struct {
            owner: *MediaPlane,
            domain: *routing.Domain,
            row: RoutingEgressRow,
            bytes: []const u8,
            const Prepared = union(enum) { held, disposed: RoutingDisposition };
            fn run(scope: *routing.Locked, ctx: @This()) !Prepared {
                _ = ctx.domain.requireCurrentLocked(scope, ctx.row.source) catch return .{ .disposed = .stale };
                const target = ctx.domain.requireCurrentLocked(scope, ctx.row.target) catch return .{ .disposed = .stale };
                try ctx.domain.requireWebrtcBindingLocked(scope, ctx.owner.routing_binding orelse return error.NotRoutingBound, ctx.owner);
                if (target.stamp.endpoint.leg == .native) {
                    const bytes = try ctx.owner.borrowNativeRoutingAttempt(ctx.row.ordinal);
                    switch (bytes.kind) {
                        .frame => ctx.domain.requireNativeTargetLocked(scope, target.stamp, bytes.bytes) catch return .{ .disposed = .denied },
                        .feedback => ctx.domain.requireNativeFeedbackTargetLocked(scope, target.stamp, bytes.bytes) catch return .{ .disposed = .denied },
                    }
                    try ctx.domain.holdWebrtcEgressLocked(scope, ctx.owner, ctx.row.ordinal);
                    return .held;
                }
                lockSpin(&ctx.owner.mutex);
                defer ctx.owner.mutex.unlock();
                if (ctx.owner.routing_closed or ctx.owner.stop_flag.load(.acquire)) return .{ .disposed = .denied };
                const key: routing.EndpointKey = .{ .call = target.stamp.endpoint.call, .client = target.stamp.offering_client, .leg = .webrtc };
                const actual = ctx.owner.physical_rows.get(key) orelse return .{ .disposed = .stale };
                if (!std.meta.eql(actual.identity, target) or !std.meta.eql(ctx.row.source.endpoint.call, target.stamp.endpoint.call)) return .{ .disposed = .stale };
                if (actual.endpoint.remote == null) return .{ .disposed = .unbound };
                try ctx.domain.requireBridgeNegotiationLocked(scope, actual.identity.reference, actual.profile, actual.kind_bits);
                if (ctx.row.kind == .rtp) requirePhysicalRtpPacketPolicy(actual, ctx.bytes) catch return .{ .disposed = .denied };
                try ctx.domain.holdWebrtcEgressLocked(scope, ctx.owner, ctx.row.ordinal);
                return .held;
            }
        };
        const preparation = domain.withLocked(Process{ .owner = self, .domain = domain, .row = row, .bytes = canonical }, Process.run) catch |err| {
            self.finishRoutingEgressAttempt(queue, row.ordinal, .source_error);
            return err;
        };
        switch (preparation) {
            .held => {},
            .disposed => |disposition| {
                self.finishRoutingEgressAttempt(queue, row.ordinal, disposition);
                return disposition;
            },
        }
        // The genuine Domain pin now retains all source/target authority and
        // blocks publication/retirement. Actual pump crypto/syscalls run here,
        // outside Domain, Plane and FIFO gates. No source callback/backend is
        // invoked by the authority cut above.
        const disposition = self.sendPinnedRoutingAttempt(sock, row, canonical);
        // Canonical source-issued completion uses the scope serial retained
        // by the actual pin, not a fresh ordinary admission at next_scope.
        // A finish refusal retains pin+inflight bytes, fails closed and stops.
        domain.completeWebrtcEgress(self, row.ordinal) catch |err| {
            lockSpin(&queue.mutex);
            queue.poisoned = true;
            queue.last_disposition = .source_error;
            queue.mutex.unlock();
            self.stop_flag.store(true, .release);
            return err;
        };
        self.finishRoutingEgressAttempt(queue, row.ordinal, disposition);
        return disposition;
    }

    pub fn inspectRoutingEgressAttemptLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64) !RoutingAttemptObservation {
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        if (queue.pump_id != std.Thread.getCurrentId() or queue.inflight != ordinal or queue.len == 0) return error.NotRoutingPump;
        const row = queue.rows[queue.head];
        if (row.ordinal != ordinal or row.len > queue.payload_limit) return error.InvalidAttempt;
        const bytes = queue.payloads[queue.head * queue.payload_limit ..][0..row.len];
        const digest = routingPayloadDigest(bytes);
        if (!std.mem.eql(u8, &digest, &row.digest)) return error.InvalidAttempt;
        return .{ .source = row.source, .target = row.target };
    }

    pub const NativeAttemptKind = enum { frame, feedback };
    pub const NativeRoutingAttempt = struct { kind: NativeAttemptKind, bytes: []const u8, source_stream: u32 };
    /// Borrow expires on actual private queue finish. Copied ordinal alone
    /// cannot access it from a producer, foreign worker or later queue reuse.
    pub fn borrowNativeRoutingAttempt(self: *MediaPlane, ordinal: u64) !NativeRoutingAttempt {
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        if (queue.pump_id != std.Thread.getCurrentId() or queue.inflight != ordinal or queue.len == 0) return error.NotRoutingPump;
        const row = queue.rows[queue.head];
        if (row.ordinal != ordinal or row.target.endpoint.leg != .native or row.wire == .canonical or row.len > queue.payload_limit) return error.InvalidAttempt;
        const bytes = queue.payloads[queue.head * queue.payload_limit ..][0..row.len];
        if (!std.mem.eql(u8, &row.digest, &routingPayloadDigest(bytes))) return error.InvalidAttempt;
        return .{ .kind = if (row.wire == .native_frame) .frame else .feedback, .bytes = bytes, .source_stream = row.source_stream };
    }

    fn sendPinnedRoutingAttempt(self: *MediaPlane, socket: *MediaSocket, row: RoutingEgressRow, canonical: []const u8) RoutingDisposition {
        if (row.retransmit_sent_ms) |sent_ms| if (!rtp_nack.retransmitFresh(sent_ms, self.retransmitNow())) return .stale;
        if (row.target.endpoint.leg == .native) {
            if (row.wire == .canonical) return .denied;
            const outcome = self.routing_domain.?.sendNativeRoutingEgress(self, row.ordinal) catch return .denied;
            return routingSendDisposition(outcome);
        }
        if (row.wire != .canonical) return .denied;
        const key: routing.EndpointKey = .{ .call = row.target.endpoint.call, .client = row.target.offering_client, .leg = .webrtc };
        // Current source rows are immutable under the issued Domain attempt pin.
        const actual = self.physical_rows.get(key) orelse return .stale;
        const addr = actual.endpoint.remote orelse return .unbound;
        if (actual.identity.mode == .dtls_required) {
            var association: ?RoutingCryptoAssociation = null;
            for (self.routing_crypto) |candidate| if (candidate.live and routingAddressEqual(candidate.addr, addr)) {
                association = candidate;
                break;
            };
            const joined = association orelse return .denied;
            if (!std.meta.eql(joined.endpoint, row.target.endpoint) or joined.binding_revision != row.target.binding_revision) return .denied;
            if (actual.expected_fp) |expected| {
                if (self.dtls) |term| term.bindExpectedFingerprint(addr, expected);
                if (self.dtls13) |term| term.bindExpectedFingerprint(addr, expected);
            }
            if (self.srtp_hub.peers.len == 0) return .denied;
            var keys: ?sfu_srtp.ExportedKeys = null;
            if (self.dtls13) |term| if (term.owns(addr)) {
                const profile = term.srtpProfile(addr) orelse return .denied;
                if (!@import("../proto/dtls_srtp.zig").isSupportedProfile(profile)) return .denied;
                keys = term.exportedKeys(addr) orelse return .denied;
            };
            if (keys == null) if (self.dtls) |term| if (term.owns(addr)) {
                const profile = term.srtpProfile(addr) orelse return .denied;
                if (!@import("../proto/dtls_srtp.zig").isSupportedProfile(profile)) return .denied;
                keys = term.exportedKeys(addr) orelse return .denied;
            };
            if (keys == null or !self.srtp_hub.peerMaterialMatches(addr, keys.?)) return .denied;
            var protected: [media_socket.max_datagram + sfu_srtp.rtcp_overhead]u8 = undefined;
            const wire = switch (row.kind) {
                .rtp => self.srtp_hub.protectRtp(addr, canonical, &protected),
                .rtcp => self.srtp_hub.protectRtcp(addr, canonical, &protected),
            } orelse return .denied;
            if (row.retransmit_sent_ms) |sent_ms| if (!rtp_nack.retransmitFresh(sent_ms, self.retransmitNow())) return .stale;
            return routingSendDisposition(socket.trySendTo(addr, wire));
        }
        if (row.retransmit_sent_ms) |sent_ms| if (!rtp_nack.retransmitFresh(sent_ms, self.retransmitNow())) return .stale;
        return routingSendDisposition(socket.trySendTo(addr, canonical));
    }

    fn finishRoutingEgressAttempt(self: *MediaPlane, queue: *RoutingEgressQueue, ordinal: u64, disposition: RoutingDisposition) void {
        _ = self;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        std.debug.assert(queue.pump_id == std.Thread.getCurrentId() and queue.inflight == ordinal and queue.len != 0 and queue.rows[queue.head].ordinal == ordinal);
        std.crypto.secureZero(u8, queue.payloads[queue.head * queue.payload_limit ..][0..queue.payload_limit]);
        queue.head = (queue.head + 1) % queue.rows.len;
        queue.len -= 1;
        queue.inflight = null;
        queue.completed += 1; // Each completion consumes one checked ordinal.
        queue.last_disposition = disposition;
    }

    /// Preallocate bounded owned egress storage outside the routing cut. This is
    /// source construction, not readiness or admission of a transport graph.
    pub fn prepareRoutingEgress(self: *MediaPlane, domain: *routing.Domain, capacity: usize, payload_limit: usize) !void {
        if (capacity == 0 or capacity > std.math.maxInt(u16) or payload_limit < 12 or payload_limit > media_socket.max_datagram) return error.InvalidRequest;
        const bytes = std.math.mul(usize, capacity, payload_limit) catch return error.InvalidRequest;
        const Capture = struct {
            owner: *MediaPlane,
            domain: *routing.Domain,
            fn run(scope: *routing.Locked, ctx: @This()) !u64 {
                try ctx.domain.requireWebrtcBindingLocked(scope, ctx.owner.routing_binding orelse return error.NotRoutingBound, ctx.owner);
                lockSpin(&ctx.owner.mutex);
                defer ctx.owner.mutex.unlock();
                if (ctx.owner.routing_closed or ctx.owner.routing_egress != null or ctx.owner.physical_pending != 0 or ctx.owner.legacy_joining or ctx.owner.thread != null or ctx.owner.runtime.view != null) return error.Busy;
                ctx.owner.physical_pending = 1;
                return ctx.owner.physical_revision;
            }
        };
        const revision = try domain.withLocked(Capture{ .owner = self, .domain = domain }, Capture.run);
        defer self.finishPhysicalPlan();
        const queue = try self.allocator.create(RoutingEgressQueue);
        errdefer self.allocator.destroy(queue);
        const rows = try self.allocator.alloc(RoutingEgressRow, capacity);
        errdefer self.allocator.free(rows);
        const payloads = try self.allocator.alloc(u8, bytes);
        errdefer self.allocator.free(payloads);
        @memset(payloads, 0);
        queue.* = .{ .rows = rows, .payloads = payloads, .payload_limit = payload_limit, .pacer = defaultRoutingPacer(routingPacerNowUs()) };
        const Install = struct {
            owner: *MediaPlane,
            domain: *routing.Domain,
            queue: *RoutingEgressQueue,
            revision: u64,
            fn run(scope: *routing.Locked, ctx: @This()) !void {
                try ctx.domain.requireWebrtcBindingLocked(scope, ctx.owner.routing_binding orelse return error.NotRoutingBound, ctx.owner);
                lockSpin(&ctx.owner.mutex);
                defer ctx.owner.mutex.unlock();
                if (ctx.owner.routing_closed or ctx.owner.routing_egress != null or ctx.owner.physical_pending != 1 or ctx.owner.physical_revision != ctx.revision or ctx.owner.legacy_joining or ctx.owner.thread != null or ctx.owner.runtime.view != null) return error.StaleCandidate;
                ctx.owner.routing_egress = ctx.queue;
            }
        };
        try domain.withLocked(Install{ .owner = self, .domain = domain, .queue = queue, .revision = revision }, Install.run);
    }

    /// Authenticated source bytes are obtained from the canonical native owner.
    /// The caller supplies only the exact current target stamp. Rewrap and copy
    /// finish before publishing the ordinal; no borrowed producer buffer escapes.
    pub fn requirePhysicalSelectionLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, expected: routing.EndpointObservation) !void {
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.routing_closed or self.physical_revision == std.math.maxInt(u64)) return error.Busy;
        const row = self.physical_rows.get(.{ .call = expected.stamp.endpoint.call, .client = expected.stamp.offering_client, .leg = .webrtc }) orelse return error.EndpointUnavailable;
        if (!std.meta.eql(row.identity, expected)) return error.StaleCandidate;
    }
    pub fn commitPhysicalSelectionLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, next: routing.EndpointObservation, selection: @import("native_media_transport.zig").Selection) void {
        domain.requireWebrtcBindingLocked(scope, self.routing_binding.?, self) catch @panic("foreign selection publication");
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const row = self.physical_rows.getPtr(.{ .call = next.stamp.endpoint.call, .client = next.stamp.offering_client, .leg = .webrtc }).?;
        row.identity = next;
        row.endpoint.max_spatial = selection.max_spatial;
        row.max_temporal = selection.max_temporal;
        self.physical_revision += 1;
    }

    pub fn enqueueNativeFrameLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, handle: routing.IngressHandle, target: routing.EndpointStamp) !RoutingAccepted {
        const frame = try domain.resolveNativeIngressLocked(scope, handle);
        if (frame.content != .frame) return error.InvalidIngress;
        const destination = try domain.requireCurrentLocked(scope, target);
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        if (!std.meta.eql(target.endpoint.call, frame.source.endpoint.call) or std.meta.eql(target.offering_client, frame.source.offering_client)) return error.RouteDenied;
        if (target.endpoint.leg == .native) {
            try domain.requireNativeTargetLocked(scope, target, frame.bytes);
            lockSpin(&self.mutex);
            defer self.mutex.unlock();
            return self.enqueueWireBytesLocked(frame.source, target, .rtp, frame.stream_id, frame.bytes, .native_frame);
        }
        const decoded = try cadence_frame.decode(frame.bytes);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.routing_closed or self.stop_flag.load(.acquire)) return error.Closing;
        const key: routing.EndpointKey = .{ .call = target.endpoint.call, .client = target.offering_client, .leg = .webrtc };
        const row = self.physical_rows.get(key) orelse return error.EndpointUnavailable;
        if (!std.meta.eql(row.identity, destination)) return error.StaleCandidate;
        try domain.requireBridgeNegotiationLocked(scope, destination.reference, row.profile, row.kind_bits);
        var accepted_codec = false;
        const codec_tag: @TypeOf(row.profile.codecs[0].tag) = switch (decoded.codec) {
            .cadencevox_audio => .cadencevox,
            .cadencevis_video => .cadencevis,
            .raw => .raw,
        };
        for (row.profile.slice()) |codec| if (codec.tag == codec_tag) {
            accepted_codec = true;
            break;
        };
        if (decoded.band_id - cadence_frame.MEDIA_BAND_FLOOR > row.endpoint.max_spatial or (row.max_temporal == 0 and !decoded.keyframe)) return error.LayerDenied;
        if (!accepted_codec or (decoded.codec == .cadencevox_audio and row.kind_bits & 1 == 0) or (decoded.codec == .cadencevis_video and row.kind_bits & 6 == 0)) return error.ProfileDenied;
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        if (queue.fence != null) return error.ProducerFenced;
        if (queue.len >= routingAdmissionLimit(queue.rows.len, .rtp, .native_frame, frame.bytes)) return error.QueueFull;
        if (queue.next_ordinal == 0 or queue.next_ordinal == std.math.maxInt(u64)) return error.SequenceExhausted;
        const index = (queue.head + queue.len) % queue.rows.len;
        const storage = queue.payloads[index * queue.payload_limit ..][0..queue.payload_limit];
        var map = bridgePtMap();
        // Publisher stream is source-issued and unique, never inferred from a
        // nickname, address, recipient stream or an absent bridge mapping.
        const canonical = media_bridge.nativeDatagramToRtp(frame.bytes, &map, frame.stream_id, storage) catch |err| {
            std.crypto.secureZero(u8, storage);
            return err;
        };
        const pacer_class = routingEgressClass(.rtp, .native_frame, frame.bytes);
        const pacer_now_us = routingPacerNowUs();
        const pacer_size: u32 = @intCast(canonical.len);
        if (!queue.pacerGrantable(pacer_class, pacer_size, pacer_now_us)) {
            std.crypto.secureZero(u8, storage);
            return error.QueueFull;
        }
        const ordinal = queue.next_ordinal;
        queue.rows[index] = .{ .source = frame.source, .target = target, .kind = .rtp, .source_stream = frame.stream_id, .ordinal = ordinal, .len = canonical.len, .digest = routingPayloadDigest(canonical) };
        // Exception for process-local nonblocking wake notification only:
        // Plane+queue gates prevent signal consumption before publication.
        // Media crypto and network sends remain outside the Domain cut.
        // A failed wake cannot strand an accepted ordinal.
        if (self.pump_wake) |*wake| wake.signal() catch |err| {
            std.crypto.secureZero(u8, storage);
            queue.rows[index] = undefined;
            return err;
        };
        queue.pacerDebit(pacer_class, pacer_size, pacer_now_us);
        queue.len += 1;
        queue.next_ordinal += 1;
        return .{ .ordinal = ordinal };
    }

    pub fn enqueueNativeFeedbackLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, handle: routing.IngressHandle, target: routing.EndpointStamp) !RoutingAccepted {
        const source = try domain.resolveNativeIngressLocked(scope, handle);
        if (source.content != .feedback) return error.InvalidIngress;
        const destination = try domain.requireCurrentLocked(scope, target);
        if (!std.meta.eql(source.source.endpoint.call, target.endpoint.call) or source.source.offering_client.eql(target.offering_client) or try @import("native_media_transport.zig").NativeMediaTransport.feedbackTargetStream(source.bytes) != destination.stream_id) return error.RouteDenied;
        if (target.endpoint.leg == .native) {
            try domain.requireNativeFeedbackTargetLocked(scope, target, source.bytes);
            lockSpin(&self.mutex);
            defer self.mutex.unlock();
            return self.enqueueWireBytesLocked(source.source, target, .rtcp, source.stream_id, source.bytes, .native_feedback);
        }
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const row = self.physical_rows.get(.{ .call = target.endpoint.call, .client = target.offering_client, .leg = .webrtc }) orelse return error.EndpointUnavailable;
        if (!std.meta.eql(row.identity, destination) or row.endpoint.ssrc == 0) return error.RouteDenied;
        try domain.requireBridgeNegotiationLocked(scope, row.identity.reference, row.profile, row.kind_bits);
        var seqs32: [64]u32 = undefined;
        const request = try native_feedback.parse(source.bytes, &seqs32);
        var storage: [12 + 64 * 4]u8 = undefined;
        const rtcp = switch (request) {
            .keyframe_request => try rtcp_translate.buildKeyframeRequest(source.stream_id, row.endpoint.ssrc, &storage),
            .nack => |nack| nack: {
                var seqs16: [64]u16 = undefined;
                for (nack.seqs, 0..) |seq, i| {
                    if (seq > std.math.maxInt(u16)) return error.InvalidIngress;
                    seqs16[i] = @intCast(seq);
                }
                break :nack try rtcp_translate.buildNack(source.stream_id, row.endpoint.ssrc, seqs16[0..nack.seqs.len], &storage);
            },
            .receiver_report => return error.FeedbackUnavailable,
        };
        return self.enqueueCanonicalBytesLocked(source.source, target, .rtcp, source.stream_id, rtcp);
    }

    pub fn requireRoutingProducerAdmissionLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked) routing.Error!void {
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.InvalidIdentity, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.routing_closed or self.stop_flag.load(.acquire)) return error.Closing;
        const queue = self.routing_egress orelse return error.Busy;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        if (queue.fence != null or queue.poisoned) return error.Busy;
    }

    /// The fence is source-issued under the same routing/producer gate. It
    /// closes admission without asserting that accepted jobs are settled.
    pub fn fenceRoutingProducersLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked) !RoutingProducerFence {
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        if (queue.fence != null) return error.Busy;
        if (queue.next_fence == 0 or queue.next_fence == std.math.maxInt(u64)) return error.SequenceExhausted;
        const context = try domain.webrtcSourceContextLocked(scope, self.routing_binding.?, self);
        const fence: RoutingProducerFence = @fromBackingInt(@intCast(@as(u128, context.registration) | (@as(u128, queue.next_fence) << 64)));
        queue.next_fence += 1;
        queue.fence = fence;
        return fence;
    }

    pub fn resumeRoutingProducersLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, fence: RoutingProducerFence) !void {
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        try self.requireRoutingFence(domain, scope, queue, fence);
        queue.fence = null;
    }

    pub fn requireRoutingEgressSettledLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, fence: RoutingProducerFence) !void {
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        try self.requireRoutingFence(domain, scope, queue, fence);
        if (queue.len != 0 or queue.inflight != null) return error.Busy;
    }

    fn requireRoutingFence(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, queue: *RoutingEgressQueue, fence: RoutingProducerFence) !void {
        const context = try domain.webrtcSourceContextLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        if (queue.fence != fence or @as(u64, @truncate(@backingInt(fence))) != context.registration) return error.InvalidFence;
    }

    pub fn routingEgressStateLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked) !RoutingEgressState {
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        return .{ .queued = queue.len, .inflight = queue.inflight != null, .fenced = queue.fence != null, .capacity = queue.rows.len, .payload_limit = queue.payload_limit, .next_ordinal = queue.next_ordinal };
    }

    /// Source teardown refuses accepted custody. Actual worker join and detach
    /// are mandatory before storage retirement; an empty queue is not a join.
    pub fn disposeRoutingEgress(self: *MediaPlane, domain: *routing.Domain) !void {
        const Take = struct {
            owner: *MediaPlane,
            domain: *routing.Domain,
            fn run(scope: *routing.Locked, ctx: @This()) !*RoutingEgressQueue {
                try ctx.domain.requireWebrtcBindingLocked(scope, ctx.owner.routing_binding orelse return error.NotRoutingBound, ctx.owner);
                lockSpin(&ctx.owner.mutex);
                defer ctx.owner.mutex.unlock();
                if (ctx.owner.legacy_joining or ctx.owner.thread != null or ctx.owner.runtime.view != null or ctx.owner.physical_pending != 0) return error.Busy;
                const queue = ctx.owner.routing_egress orelse return error.QueueUnavailable;
                lockSpin(&queue.mutex);
                defer queue.mutex.unlock();
                if (queue.len != 0 or queue.inflight != null or queue.pump_id != null or queue.poisoned) return error.Busy;
                ctx.owner.routing_egress = null;
                return queue;
            }
        };
        const queue = try domain.withLocked(Take{ .owner = self, .domain = domain }, Take.run);
        std.crypto.secureZero(u8, queue.payloads);
        self.allocator.free(queue.payloads);
        self.allocator.free(queue.rows);
        self.allocator.destroy(queue);
    }

    /// Candidate workers may be attached only while their Gate row is parked
    /// and no worker has entered the owner pump.
    fn requireRoutingWorkerQuiescent(self: *MediaPlane) routing.Error!void {
        if (self.runtime.view != null) {
            if (self.runtime.slot == null or self.runtime.entered.load(.acquire) or self.runtime.exited.load(.acquire)) return error.Busy;
            self.runtime.requireParked() catch return error.Busy;
        } else if (self.runtime.slot != null) return error.Busy;
    }

    pub fn requireRoutingAttachable(self: *MediaPlane) routing.Error!void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();
        if (self.retired_routing_egress != null or self.routing_egress != null or self.legacy_joining or self.physical_pending != 0 or self.physical_rows.count() != 0 or self.physical_ufrags.count() != 0 or self.physical_groups.count() != 0 or self.routing_domain != null or self.routing_binding != null or self.thread != null or self.transport.endpoints.count() != 0 or self.transport.by_ufrag.count() != 0 or self.transport.by_addr.count() != 0 or self.transport.by_ssrc.count() != 0 or self.transport.group_keys.count() != 0 or self.offered_fps.count() != 0 or self.rtcp_out_len != 0) return error.Busy;
        try self.requireRoutingWorkerQuiescent();
    }
    pub fn attachRoutingLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, binding: *routing.WebrtcBinding) routing.Error!void {
        try domain.requireWebrtcBindingLocked(scope, binding, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();
        try self.requireRoutingWorkerQuiescent();
        self.routing_domain = domain;
        self.routing_binding = binding;
    }
    pub fn requireRoutingTerminal(self: *MediaPlane) routing.Error!void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();
        if (self.routing_inbound != null or self.worker_id != null or self.legacy_joining or self.thread != null or self.runtime.view != null or self.physical_pending != 0 or self.rtcp_out_len != 0 or self.retired_routing_egress != null) return error.Busy;
        if (self.routing_egress) |queue| {
            lockSpin(&queue.mutex);
            defer queue.mutex.unlock();
            if (queue.len != 0 or queue.inflight != null or queue.pump_id != null or queue.poisoned) return error.Busy;
        }
    }
    pub fn latchRoutingTerminal(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, binding: *routing.WebrtcBinding) void {
        domain.requireTerminalLocked(scope) catch @panic("terminal routing source is not closed");
        domain.requireWebrtcBindingLocked(scope, binding, self) catch @panic("unissued terminal source binding");
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        std.debug.assert(self.thread == null and self.runtime.view == null);
        // Domain has already refused every active operation/candidate and
        // checked actual worker join/View detach for BOTH bound source owners.
        // Its irreversible closed admission now prevents new queue producers.
        if (self.routing_egress) |queue| {
            lockSpin(&queue.mutex);
            defer queue.mutex.unlock();
            std.debug.assert(queue.len == 0 and queue.inflight == null and queue.pump_id == null and !queue.poisoned and self.retired_routing_egress == null);
            self.retired_routing_egress = queue;
            self.routing_egress = null;
        }
        self.routing_closed = true;
    }

    /// Counter-free AFTER the genuine irreversible Domain terminal cut. The
    /// actual source queue was detached by latchRoutingTerminal, never by a
    /// caller quiescence bit, exhausted ordinary issuer or epoch reset.
    /// All original allocator callbacks execute after terminal exclusion ends.
    pub fn finishRoutingTerminalCleanup(self: *MediaPlane, domain: *routing.Domain) !void {
        const Take = struct {
            owner: *MediaPlane,
            domain: *routing.Domain,
            fn run(scope: *routing.Locked, ctx: @This()) !?*RoutingEgressQueue {
                try ctx.domain.requireTerminalLocked(scope);
                try ctx.domain.requireWebrtcBindingLocked(scope, ctx.owner.routing_binding orelse return error.NotRoutingBound, ctx.owner);
                lockSpin(&ctx.owner.mutex);
                defer ctx.owner.mutex.unlock();
                if (!ctx.owner.routing_closed or ctx.owner.legacy_joining or ctx.owner.thread != null or ctx.owner.worker_id != null or ctx.owner.runtime.view != null or ctx.owner.physical_pending != 0 or ctx.owner.routing_egress != null) return error.Busy;
                const queue = ctx.owner.retired_routing_egress orelse return null;
                lockSpin(&queue.mutex);
                defer queue.mutex.unlock();
                if (queue.len != 0 or queue.inflight != null or queue.pump_id != null or queue.poisoned) return error.Busy;
                ctx.owner.retired_routing_egress = null;
                return queue;
            }
        };
        const queue = (try domain.withTerminalLocked(Take{ .owner = self, .domain = domain }, Take.run)) orelse return;
        std.crypto.secureZero(u8, queue.payloads);
        self.allocator.free(queue.payloads);
        self.allocator.free(queue.rows);
        self.allocator.destroy(queue);
    }
    pub fn requireRoutingReleasable(self: *MediaPlane) routing.Error!void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();
        if (self.routing_inbound != null or self.routing_egress != null or self.retired_routing_egress != null or self.physical_pending != 0 or self.physical_rows.count() != 0 or self.physical_ufrags.count() != 0 or self.physical_groups.count() != 0 or self.thread != null or self.transport.endpoints.count() != 0 or self.transport.by_ufrag.count() != 0 or self.transport.by_addr.count() != 0 or self.transport.by_ssrc.count() != 0 or self.transport.group_keys.count() != 0 or self.offered_fps.count() != 0 or self.rtcp_out_len != 0) return error.Busy;
        try self.requireRoutingWorkerQuiescent();
        for (self.srtp_hub.peers) |peer| if (peer.active) return error.Busy;
        for (self.srtp_hub.owners) |owner| if (owner.active) return error.Busy;
    }
    pub fn detachRoutingLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, binding: *routing.WebrtcBinding) void {
        domain.requireWebrtcBindingLocked(scope, binding, self) catch @panic("unissued WebRTC routing release");
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        std.debug.assert(self.routing_domain == domain and self.routing_binding == binding);
        self.routing_domain = null;
        self.routing_binding = null;
    }

    pub fn deinit(self: *MediaPlane) void {
        if (self.routing_binding != null or self.routing_egress != null) @panic("routing owner must quiesce and release before deinit");
        self.runtime.requireDetached() catch @panic("managed worker must join and detach before deinit");
        self.shutdown();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.csprng));
        self.disposePhysicalState();
        self.* = undefined;
    }

    fn disposePhysicalState(self: *MediaPlane) void {
        if (self.routing_egress) |queue| {
            std.debug.assert(queue.pump_id == null and queue.inflight == null and queue.len == 0);
            std.crypto.secureZero(u8, queue.payloads);
            self.allocator.free(queue.rows);
            self.allocator.free(queue.payloads);
            self.allocator.destroy(queue);
            self.routing_egress = null;
        }
        self.stopDtls();
        std.debug.assert(self.physical_pending == 0);
        var physical = self.physical_rows.valueIterator();
        while (physical.next()) |row| {
            row.endpoint.rtx.deinit();
            row.physical_cache.deinit();
            row.wipe();
        }
        self.physical_rows.deinit(self.allocator);
        self.physical_rows = .empty;
        self.physical_ufrags.deinit(self.allocator);
        self.physical_ufrags = .empty;
        var groups = self.physical_groups.valueIterator();
        while (groups.next()) |group| std.crypto.secureZero(u8, &group.key);
        self.physical_groups.deinit(self.allocator);
        self.physical_groups = .empty;
        self.transport.deinit();
        self.transport = MediaTransport.init(self.allocator);
        var it = self.offered_fps.keyIterator();
        while (it.next()) |k| self.allocator.free(k.*);
        self.offered_fps.deinit(self.allocator);
        self.offered_fps = .empty;
        self.physical_ssrcs = @splat(.{});
        self.routing_crypto = @splat(.{});
        self.rtcp_out_head = 0;
        self.rtcp_out_len = 0;
        self.physical_revision = 1;
        self.next_routing_inbound = 1;
        self.routing_ingress_refused = 0;
        self.routing_ingress_completed = 0;
        self.routing_last_ingress_error = null;
        self.physical_socket_snapshot = null;
        self.physical_restored = false;
    }

    /// Whether no live WebRTC transport state would be lost by an in-place
    /// exec. This is an allocation-free, cross-thread-safe snapshot: take the
    /// three registry/egress locks together so an endpoint, fingerprint, or
    /// queued control packet cannot move between independently observed states.
    ///
    /// Merely having a bound socket, a configured cross-leg sink, or allocated
    /// but idle DTLS engines is not active continuity state. Legitimate DTLS/SRTP
    /// peers are admitted through an endpoint, so the endpoint/index gate covers
    /// their continuity without racing the pump-owned crypto tables.
    pub fn upgradeContinuityReady(self: *MediaPlane) bool {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.pump_failed.load(.acquire)) return false;
        // Queued or in-flight routed egress is the only process-owned state a
        // routing binding adds. Lock order matches `latchRoutingTerminal`.
        if (self.routing_egress) |queue| {
            lockSpin(&queue.mutex);
            const egress_idle = queue.len == 0 and queue.inflight == null and !queue.poisoned;
            queue.mutex.unlock();
            if (!egress_idle) return false;
        }
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();

        // The server installs a routing binding whenever media is configured.
        // With an idle egress queue (checked above) that binding, the bound
        // socket and a configured cross-leg sink are process configuration:
        // the socket is CLOEXEC, so exec releases its port, and the successor
        // rebinds from config. Clients learn media host/port per call, so an
        // idle plane on a fresh ephemeral port strands no carried client.
        if (self.routing_inbound != null or self.physical_pending != 0 or
            self.physical_rows.count() != 0 or self.physical_ufrags.count() != 0 or
            self.physical_groups.count() != 0) return false;
        for (self.physical_ssrcs) |entry| if (entry.live) return false;
        for (self.routing_crypto) |entry| if (entry.live) return false;
        // Same SRTP association test as `requireRoutingReleasable`: a live
        // per-address context is call state even before its endpoint rows.
        for (self.srtp_hub.peers) |peer| if (peer.active) return false;
        for (self.srtp_hub.owners) |owner| if (owner.active) return false;
        return self.transport.endpoints.count() == 0 and
            self.transport.by_ufrag.count() == 0 and
            self.transport.by_addr.count() == 0 and
            self.transport.by_ssrc.count() == 0 and
            self.transport.group_keys.count() == 0 and
            self.offered_fps.count() == 0 and
            self.rtcp_out_len == 0;
    }

    /// Prepare physical ICE/fingerprint/profile custody outside Domain. Current
    /// mode is captured, not guessed from failed export. Actual activation waits
    /// for the physical pump/index/crypto integration and its strict DTO joins.
    pub fn prepareOffer(self: *MediaPlane, domain: *routing.Domain, offers: *routing.PreparedOffers, channel: []const u8, profile: media_rooms.CallProfile, kind_bits: u8, expected_fp: ?[peer_verify.digest_len]u8) !*PreparedWebrtcOffer {
        if (self.pump_failed.load(.acquire)) return error.Stopped;
        if (channel.len == 0 or channel.len > 128 or kind_bits == 0 or kind_bits & ~@as(u8, 7) != 0 or profile.codec_count == 0 or profile.codec_count > media_rooms.max_profile_codecs) return error.InvalidProfile;
        const preview = offers.preview();
        var proposed: ?routing.EndpointObservation = null;
        for (preview.endpoints[0..preview.count]) |row| if (row.reference.endpoint.leg == .webrtc) {
            proposed = row;
            break;
        };
        const identity = proposed orelse return error.EndpointUnavailable;
        const key = routing.EndpointKey{ .call = identity.reference.endpoint.call, .client = identity.reference.offering_client, .leg = .webrtc };
        lockSpin(&self.mutex);
        if (self.pump_failed.load(.acquire) or self.routing_closed or self.routing_domain != domain or self.routing_binding == null) {
            self.mutex.unlock();
            return error.NotRoutingBound;
        }
        if (self.physical_revision == std.math.maxInt(u64)) {
            self.mutex.unlock();
            return error.SequenceExhausted;
        }
        if (identity.mode == .dtls_required and (expected_fp == null or (!self.dtls_enabled and !self.dtls13_enabled) or (self.dtls == null and self.dtls13 == null))) {
            self.mutex.unlock();
            return error.DtlsUnavailable;
        }
        var old = self.physical_rows.get(key);
        defer if (old) |*row| row.wipe();
        const old_digest = if (old) |row| rtcDigest(row) else @as(?[32]u8, null);
        var old_group = self.physical_groups.get(key.call);
        defer if (old_group) |*row| std.crypto.secureZero(u8, &row.key);
        const next_group = identity.mode == .legacy_group;
        const prior_group = if (old) |row| row.identity.mode == .legacy_group else false;
        var group = old_group;
        defer if (group) |*row| std.crypto.secureZero(u8, &row.key);
        if ((prior_group and old_group == null) or (old_group != null and old_group.?.count == 0)) {
            self.mutex.unlock();
            return error.InvalidSnapshot;
        }
        if (next_group and group == null) group = .{ .key = @splat(0), .count = 0 };
        if (next_group and !prior_group) group.?.count = std.math.add(u32, group.?.count, 1) catch {
            self.mutex.unlock();
            return error.SequenceExhausted;
        };
        if (prior_group and !next_group) {
            if (group == null or group.?.count == 0) {
                self.mutex.unlock();
                return error.InvalidSnapshot;
            }
            group.?.count -= 1;
            if (group.?.count == 0) {
                std.crypto.secureZero(u8, &group.?.key);
                group = null;
            }
        }
        const rows_state = rtcMapState(self.physical_rows);
        const ufrags_state = rtcMapState(self.physical_ufrags);
        const groups_state = rtcMapState(self.physical_groups);
        const rows_required = std.math.add(u32, self.physical_rows.count(), if (old == null) 1 else 0) catch {
            self.mutex.unlock();
            return error.SequenceExhausted;
        };
        const ufrags_required = std.math.add(u32, self.physical_ufrags.count(), 1) catch {
            self.mutex.unlock();
            return error.SequenceExhausted;
        };
        const groups_required = std.math.add(u32, self.physical_groups.count(), if (group != null and old_group == null) 1 else 0) catch {
            self.mutex.unlock();
            return error.SequenceExhausted;
        };
        const grow_rows = rows_required - self.physical_rows.count() > self.physical_rows.available;
        const grow_ufrags = self.physical_ufrags.available == 0;
        const grow_groups = groups_required - self.physical_groups.count() > self.physical_groups.available;
        const revision = self.physical_revision;
        const dtls_mode = self.dtls_enabled;
        const dtls13_mode = self.dtls13_enabled;
        self.physical_pending = std.math.add(usize, self.physical_pending, 1) catch {
            self.mutex.unlock();
            return error.SequenceExhausted;
        };
        self.mutex.unlock();
        errdefer self.finishPhysicalPlan();
        const plan = try self.allocator.create(WebrtcOfferPlan);
        plan.* = .{ .owner = self, .domain = domain, .revision = revision, .key = key, .old = old, .old_digest = old_digest, .old_group = old_group, .group = group, .rows_state = rows_state, .ufrags_state = ufrags_state, .groups_state = groups_state, .dtls_enabled = dtls_mode, .dtls13_enabled = dtls13_mode, .next = .{ .identity = identity, .profile = profile, .kind_bits = kind_bits, .expected_fp = expected_fp, .physical_cache = rtp_nack.PerSsrcRetransmitBuffer.init(self.allocator, media_transport.rtx_capacity, sfu_srtp.max_owners), .endpoint = .{ .ufrag = @splat(0), .pwd = @splat(0), .rtx = rtp_nack.RetransmitBuffer.init(self.allocator, media_transport.rtx_capacity) } } };
        errdefer {
            if (plan.rows) |*map| map.deinit(self.allocator);
            if (plan.ufrags) |*map| map.deinit(self.allocator);
            if (plan.groups) |*map| map.deinit(self.allocator);
            plan.wipe();
            self.allocator.destroy(plan);
        }
        plan.channel = try self.allocator.dupe(u8, channel);
        errdefer self.allocator.free(plan.channel);
        var entropy: [media_transport.ufrag_len + media_transport.pwd_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &entropy);
        try osEntropy(&entropy);
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (plan.next.endpoint.ufrag, 0..) |_, n| plan.next.endpoint.ufrag[n] = alphabet[entropy[n] & 63];
        for (plan.next.endpoint.pwd, 0..) |_, n| plan.next.endpoint.pwd[n] = alphabet[entropy[media_transport.ufrag_len + n] & 63];
        if (next_group and old_group == null) try osEntropy(&plan.group.?.key);
        if (grow_rows) {
            plan.rows = .empty;
            try plan.rows.?.ensureTotalCapacity(self.allocator, rows_required);
        }
        if (grow_ufrags) {
            plan.ufrags = .empty;
            try plan.ufrags.?.ensureTotalCapacity(self.allocator, ufrags_required);
        }
        if (grow_groups) {
            plan.groups = .empty;
            try plan.groups.?.ensureTotalCapacity(self.allocator, groups_required);
        }
        return @ptrCast(plan);
    }
    /// Exact physical retirement. The old retransmission graph stays owned by
    /// this source until joined void publication transfers it into the plan.
    pub fn prepareDeparture(self: *MediaPlane, domain: *routing.Domain, departure: *routing.PreparedDeparture) !*PreparedWebrtcDeparture {
        const key = departure.ownerKey(.webrtc);
        lockSpin(&self.mutex);
        if (self.routing_domain != domain or self.routing_binding == null or self.routing_closed != departure.isTerminal()) {
            self.mutex.unlock();
            return error.NotRoutingBound;
        }
        var old = self.physical_rows.get(key);
        defer if (old) |*row| row.wipe();
        if (old != null and !self.routing_closed and self.physical_revision == std.math.maxInt(u64)) {
            self.mutex.unlock();
            return error.SequenceExhausted;
        }
        if (!std.meta.eql(if (old) |row| @as(?routing.EndpointObservation, row.identity) else null, departure.expectedOffer(.webrtc))) {
            self.mutex.unlock();
            return error.StaleCandidate;
        }
        const old_digest = if (old) |row| rtcDigest(row) else @as(?[32]u8, null);
        var old_group = self.physical_groups.get(key.call);
        defer if (old_group) |*group| std.crypto.secureZero(u8, &group.key);
        var group = old_group;
        defer if (group) |*row| std.crypto.secureZero(u8, &row.key);
        if (old) |row| {
            if (!std.meta.eql(self.physical_ufrags.get(row.endpoint.ufrag), @as(?routing.EndpointKey, key))) {
                self.mutex.unlock();
                return error.StaleCandidate;
            }
            if (row.identity.mode == .legacy_group) {
                if (group == null or group.?.count == 0) {
                    self.mutex.unlock();
                    return error.InvalidSnapshot;
                }
                group.?.count -= 1;
                if (group.?.count == 0) {
                    std.crypto.secureZero(u8, &group.?.key);
                    group = null;
                }
            }
        }
        const revision = self.physical_revision;
        const terminal = self.routing_closed;
        self.physical_pending = std.math.add(usize, self.physical_pending, 1) catch {
            self.mutex.unlock();
            return error.SequenceExhausted;
        };
        self.mutex.unlock();
        errdefer self.finishPhysicalPlan();
        const plan = try self.allocator.create(WebrtcDeparturePlan);
        plan.* = .{ .owner = self, .domain = domain, .key = key, .old = old, .old_digest = old_digest, .old_group = old_group, .group = group, .revision = revision, .terminal = terminal, .batch_part = departure.isBatchPart() };
        return @ptrCast(plan);
    }

    pub fn prepareClientDeparture(self: *MediaPlane, domain: *routing.Domain, departure: *routing.PreparedClientDeparture) !*PreparedWebrtcClientDeparture {
        lockSpin(&self.mutex);
        if (self.routing_domain != domain or self.routing_binding == null or self.routing_closed != departure.isTerminal()) {
            self.mutex.unlock();
            return error.NotRoutingBound;
        }
        const revision = self.physical_revision;
        self.physical_pending = std.math.add(usize, self.physical_pending, 1) catch {
            self.mutex.unlock();
            return error.SequenceExhausted;
        };
        self.mutex.unlock();
        errdefer self.finishPhysicalPlan();
        const plan = try self.allocator.create(WebrtcClientDeparturePlan);
        errdefer self.allocator.destroy(plan);
        const parts = try self.allocator.alloc(*PreparedWebrtcDeparture, departure.count());
        errdefer self.allocator.free(parts);
        var initialized: usize = 0;
        errdefer for (parts[0..initialized]) |part| part.deinit();
        for (parts, 0..) |*part, n| {
            part.* = try self.prepareDeparture(domain, departure.part(n));
            initialized += 1;
        }
        plan.* = .{ .owner = self, .domain = domain, .departure = departure, .parts = parts, .revision = revision };
        return @ptrCast(plan);
    }
    /// Captures signaling host provenance even when only a native leg is offered.
    /// It creates no RTC credentials or readiness authority. The frozen fallback
    /// comes from the caller's independently retained configured policy.
    pub fn prepareAdvertisementHost(self: *MediaPlane, domain: *routing.Domain, offers: *routing.PreparedOffers, channel: []const u8, fallback_host: []const u8) !*PreparedAdvertisementHost {
        try validateAdvertisementHost(fallback_host);
        const offered = offers.preview();
        var native: ?routing.EndpointObservation = null;
        for (offered.endpoints[0..offered.count]) |endpoint| if (endpoint.reference.endpoint.leg == .native) {
            native = endpoint;
        };
        const actual_native = native orelse return error.InvalidProfile;
        lockSpin(&self.mutex);
        if (self.routing_domain != domain or self.routing_binding == null or self.routing_closed or self.stop_flag.load(.acquire)) {
            self.mutex.unlock();
            return error.NotRoutingBound;
        }
        self.physical_pending = std.math.add(usize, self.physical_pending, 1) catch {
            self.mutex.unlock();
            return error.SequenceExhausted;
        };
        self.mutex.unlock();
        errdefer self.finishPhysicalPlan();
        const plan = try self.allocator.create(AdvertisementHostPlan);
        errdefer self.allocator.destroy(plan);
        const owned_channel = try self.allocator.dupe(u8, channel);
        errdefer self.allocator.free(owned_channel);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.routing_domain != domain or self.routing_closed or self.stop_flag.load(.acquire)) return error.StaleCandidate;
        const preview = try selectAdvertisementHost(self.discovered, fallback_host);
        var fallback: HostAdvertisement = .{};
        @memcpy(fallback.host[0..fallback_host.len], fallback_host);
        fallback.host_len = @intCast(fallback_host.len);
        const socket: ?HostSocketObservation = if (self.socket) |*held| .{ .fd = held.fd, .snapshot = try held.capture() } else null;
        // Discovery derives from a real prepared socket, never a copied host scalar.
        if (self.discovered != null and socket == null) return error.NotPrepared;
        plan.* = .{ .owner = self, .domain = domain, .channel = owned_channel, .native = actual_native, .revision = self.physical_revision, .preview = preview, .fallback = fallback, .discovered = self.discovered, .stun_server = self.stun_server, .socket = socket, .port = self.port };
        return @ptrCast(plan);
    }

    fn finishPhysicalPlan(self: *MediaPlane) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        std.debug.assert(self.physical_pending != 0);
        self.physical_pending -= 1;
    }

    /// Install the cross-leg sink (call before `start`, or while stopped).
    pub fn setCrossLegSink(self: *MediaPlane, sink: media_bridge.RtpCrossSink) void {
        self.cross = sink;
    }

    /// Bind the media socket on `bind_be`:`port` (port 0 = ephemeral) and spawn
    /// the pump thread. No-op if already started.
    pub fn start(self: *MediaPlane, bind_be: u32, port: u16) !void {
        if (self.pump_failed.load(.acquire)) return error.Stopped;
        if (self.routing_closed) return error.Closing;
        if (self.runtime.view != null) return error.SharedGateOwned;
        if (self.socket != null) return;
        try self.prepareBoundResources(bind_be, port);
        self.stop_flag.store(false, .release);
        self.thread = std.Thread.spawn(.{}, pumpLoop, .{self}) catch |err| {
            self.stopDtls();
            self.socket.?.deinit();
            self.socket = null;
            self.pump_wake.?.deinit();
            self.pump_wake = null;
            self.port = 0;
            return err;
        };
    }

    fn prepareBoundResources(self: *MediaPlane, bind_be: u32, port: u16) !void {
        if (self.pump_failed.load(.acquire)) return error.Stopped;
        if (self.physical_pending != 0 or self.routing_binding != null) return error.Busy;
        if (self.socket != null or self.thread != null or self.runtime.view != null) return error.AlreadyStarted;
        if (self.max_frame_bytes == 0 or self.max_frame_bytes > max_datagram or self.max_upload_bytes == 0) return error.InvalidConfig;
        var sock = try MediaSocket.bind(bind_be, port);
        errdefer sock.deinit();
        var wake = try PumpWake.init();
        errdefer wake.deinit();
        const actual_port = try sock.localPort();
        // STUN discovery is explicit cold preparation, never inherited restore.
        if (self.stun_server) |srv| {
            sock.setRecvTimeoutMs(1500);
            var txid: [12]u8 = undefined;
            self.csprng.random().bytes(&txid);
            self.discovered = sock.queryReflexive(srv, txid, self.allocator);
        }
        sock.setRecvTimeoutMs(250);
        _ = try sock.capture();
        self.dtls_requested = self.dtls_enabled;
        self.dtls13_requested = self.dtls13_enabled;
        // Preserve the existing explicit optional cold DTLS policy. Failure to
        // spawn a required worker never changes configuration to disabled.
        if (self.dtls_enabled) self.startDtls() catch |err| {
            self.dtls_enabled = false;
            std.log.warn("onyx-server: DTLS-SRTP terminator disabled ({s})", .{@errorName(err)});
        };
        self.socket = sock;
        self.pump_wake = wake;
        self.port = actual_port;
    }

    pub fn prepareColdResources(self: *MediaPlane, io: std.Io, bind_be: u32, port: u16) !void {
        if (self.routing_closed) return error.Closing;
        try self.runtime.pause.bindIo(io);
        try self.prepareBoundResources(bind_be, port);
    }
    pub fn prepareInheritedResources(self: *MediaPlane, io: std.Io) !void {
        if (self.thread != null or self.runtime.view != null) return error.AlreadyStarted;
        const socket = if (self.socket) |*sock| sock else return error.NotPrepared;
        _ = try socket.capture();
        try self.runtime.pause.bindIo(io);
        try self.preparePumpWake();
    }
    fn preparePumpWake(self: *MediaPlane) !void {
        if (self.pump_failed.load(.acquire)) return error.Stopped;
        if (self.pump_wake == null) self.pump_wake = try PumpWake.init();
    }
    pub fn validateDormantRegistration(self: *MediaPlane, control: *runtime_pause.start_gate.Control, view: *const runtime_pause.start_gate.View, slot: runtime_pause.start_gate.Slot) !void {
        try self.runtime.validateRegistration(control, view, slot, .media_plane, 0, self, dormant_spawn_options);
    }
    pub fn prepareDormantWorker(self: *MediaPlane, control: *runtime_pause.start_gate.Control, view: *const runtime_pause.start_gate.View, slot: runtime_pause.start_gate.Slot) !void {
        if (self.routing_closed) return error.Closing;
        try self.runtime.validatePreparation(control, view, slot, .media_plane, 0, self, dormant_spawn_options);
        if (self.legacy_joining or self.thread != null) return error.AlreadyStarted;
        const socket = if (self.socket) |*sock| sock else return error.NotPrepared;
        _ = try socket.capture();
        try self.preparePumpWake();
        self.stop_flag.store(false, .release);
        try self.runtime.prepare(control, view, slot, .media_plane, 0, MediaPlane, self, pumpLoop, dormant_spawn_options);
    }
    /// Signals this owner only. Runtime Control owns all actual joins.
    /// Move the actual legacy handle once, then join outside the metadata gate.
    /// Resources remain owned; terminal release cannot race the joining latch.
    /// Configured View ownership is exclusively joined by its private Control.
    /// Start only the actual already-prepared owner resource. A temporary
    /// source latch pins it through spawn; failure retains the socket/engine
    /// for the caller's complete source-owned unwind. No Control/View join.
    pub fn startPreparedLegacyWorker(self: *MediaPlane) !void {
        lockSpin(&self.mutex);
        if (self.routing_closed or self.runtime.view != null or self.legacy_joining or self.thread != null or self.worker_id != null or self.physical_pending != 0) {
            self.mutex.unlock();
            return error.Busy;
        }
        if (self.socket == null or (self.routing_binding != null and self.routing_egress == null)) {
            self.mutex.unlock();
            return error.NotPrepared;
        }
        self.preparePumpWake() catch |err| {
            self.mutex.unlock();
            return err;
        };
        self.legacy_joining = true;
        self.stop_flag.store(false, .release);
        self.mutex.unlock();
        const thread = std.Thread.spawn(dormant_spawn_options, pumpLoop, .{self}) catch |err| {
            lockSpin(&self.mutex);
            self.stop_flag.store(true, .release);
            self.legacy_joining = false;
            self.mutex.unlock();
            return err;
        };
        lockSpin(&self.mutex);
        std.debug.assert(self.legacy_joining and self.thread == null);
        self.thread = thread;
        self.legacy_joining = false;
        self.mutex.unlock();
    }

    pub fn joinLegacyAfterStop(self: *MediaPlane) !void {
        lockSpin(&self.mutex);
        if (self.runtime.view != null or self.legacy_joining or !self.stop_flag.load(.acquire) or self.worker_id == std.Thread.getCurrentId()) {
            self.mutex.unlock();
            return error.Busy;
        }
        const thread = self.thread orelse {
            self.mutex.unlock();
            return;
        };
        self.thread = null;
        self.legacy_joining = true;
        self.mutex.unlock();
        thread.join();
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        std.debug.assert(self.legacy_joining and self.thread == null and self.worker_id == null);
        self.legacy_joining = false;
    }

    pub fn requestStopAndWake(self: *MediaPlane) void {
        self.stop_flag.store(true, .release);
        self.runtime.wakeForStop();
        self.wakePump();
    }
    fn wakePump(self: *MediaPlane) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        // Control requests retain their original finite watchdog if an OS
        // failure prevents signaling; accepted FIFO rows were signaled before
        // publication and never lose custody on a wake failure.
        if (self.pump_wake) |*wake| wake.signal() catch {};
    }
    pub fn detachAfterJoined(self: *MediaPlane) !void {
        try self.runtime.detachAfterJoined();
    }
    pub fn requireParked(self: *MediaPlane) !void {
        try self.runtime.requireParked();
    }
    pub fn requireActivated(self: *MediaPlane) !void {
        if (self.stop_flag.load(.acquire)) return error.Stopped;
        try self.runtime.requireActivated();
    }
    pub fn requestPause(self: *MediaPlane, epoch: u64) !runtime_pause.Token {
        const token = blk: {
            lockSpin(&self.mutex);
            defer self.mutex.unlock();
            if (self.pump_failed.load(.acquire)) return error.Stopped;
            break :blk try self.runtime.pause.request(epoch);
        };
        self.wakePump();
        return token;
    }
    pub fn awaitPaused(self: *MediaPlane, token: runtime_pause.Token, deadline: std.Io.Clock.Timestamp) !void {
        try self.runtime.pause.awaitPaused(token, deadline);
    }
    pub fn resumePaused(self: *MediaPlane, token: runtime_pause.Token) !void {
        try self.runtime.pause.resumePaused(token);
    }
    pub fn capturePaused(self: *MediaPlane, token: runtime_pause.Token) !Snapshot {
        if (self.thread == null and self.runtime.view == null) return error.NotRunning;
        try self.runtime.pause.requirePaused(token);
        return self.captureIdle(.paused, null);
    }
    /// Called only inside the original Domain's paused configured-media cut.
    /// The source's owner and funded FIFO remain locked through the snapshot.
    pub fn capturePausedPristineRoutingLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, native: *@import("native_media_transport.zig").NativeMediaTransport, token: runtime_pause.Token) !Snapshot {
        if (self.thread == null and self.runtime.view == null) return error.NotRunning;
        try self.runtime.pause.requirePaused(token);
        try domain.requirePristineConfiguredMediaLocked(scope, native, self);
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.RoutingContinuityUnsupported, self);
        return self.captureIdle(.paused, domain);
    }
    /// Active physical rows may be described only after actual pump pause and
    /// the source-issued producer fence has settled every accepted egress job.
    /// This is a detached DTO, never independent permission to adopt a graph.
    pub fn capturePausedPhysicalRoutingLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, token: runtime_pause.Token, allocator: std.mem.Allocator, limits: PhysicalSnapshot.Limits) !PhysicalSnapshot {
        if (self.thread == null and self.runtime.view == null) return error.NotRunning;
        try self.runtime.pause.requirePaused(token);
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        if (self.routing_domain != domain or self.routing_closed or self.legacy_joining or
            self.stop_flag.load(.acquire) or self.retired_routing_egress != null or
            self.routing_inbound != null or self.physical_pending != 0 or self.rtcp_out_len != 0 or
            queue.fence == null or queue.len != 0 or queue.inflight != null or queue.poisoned)
            return error.Busy;
        return PhysicalSnapshot.captureLocked(self, allocator, limits);
    }
    pub fn captureUnstarted(self: *MediaPlane) !Snapshot {
        if (self.thread != null or self.runtime.view != null) return error.NotQuiescent;
        return self.captureIdle(.unstarted, null);
    }
    // Caller freezes all signaling/bridge producers across this complete cut.
    // Pump-owned crypto is read only after actual source arrival or before spawn.
    fn captureIdle(self: *MediaPlane, execution: Execution, pristine_domain: ?*routing.Domain) !Snapshot {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.pump_failed.load(.acquire)) return error.Stopped;
        if (pristine_domain == null and self.routing_binding != null) return error.RoutingContinuityUnsupported;
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();
        const queue: ?*RoutingEgressQueue = if (pristine_domain != null) (self.routing_egress orelse return error.ActiveMediaContinuityUnsupported) else null;
        if (queue) |q| lockSpin(&q.mutex);
        defer if (queue) |q| q.mutex.unlock();
        if (pristine_domain) |domain| {
            if (self.routing_domain != domain or self.routing_binding == null or self.routing_closed or
                self.legacy_joining or self.stop_flag.load(.acquire) or self.retired_routing_egress != null or
                self.physical_revision != 1 or self.next_routing_inbound != 1 or
                self.routing_inbound != null or self.routing_ingress_refused != 0 or
                self.routing_ingress_completed != 0 or self.routing_last_ingress_error != null or
                self.physical_pending != 0 or self.physical_rows.count() != 0 or
                self.physical_ufrags.count() != 0 or self.physical_groups.count() != 0 or
                self.rtcp_out_head != 0 or self.srtp_hub.clock != 0 or self.srtp_hub.ingress_source != 0 or
                self.srtp_hub.next_ingress != 1 or self.srtp_hub.pending_ingress != null or
                self.srtp_hub.peers.len != 0)
                return error.ActiveMediaContinuityUnsupported;
            for (self.physical_ssrcs) |entry| if (entry.live) return error.ActiveMediaContinuityUnsupported;
            for (self.routing_crypto) |entry| if (entry.live) return error.ActiveMediaContinuityUnsupported;
            if (self.dtls) |term| {
                if (term.verify_bindings.tick != 0 or term.verify_bindings.exhausted) return error.ActiveMediaContinuityUnsupported;
            }
            if (self.dtls13) |term| {
                if (term.verify_bindings.tick != 0 or term.verify_bindings.exhausted) return error.ActiveMediaContinuityUnsupported;
            }
            const q = queue.?;
            if (q.head != 0 or q.len != 0 or q.next_ordinal != 1 or q.completed != 0 or
                q.last_disposition != null or q.inflight != null or q.poisoned or
                q.next_fence != 1 or q.fence != null)
                return error.ActiveMediaContinuityUnsupported;
        }
        if (self.transport.endpoints.count() != 0 or self.transport.by_ufrag.count() != 0 or self.transport.by_addr.count() != 0 or self.transport.by_ssrc.count() != 0 or self.transport.group_keys.count() != 0 or self.offered_fps.count() != 0 or self.rtcp_out_len != 0) return error.ActiveMediaContinuityUnsupported;
        for (self.srtp_hub.peers) |peer| if (peer.active) return error.ActiveMediaContinuityUnsupported;
        for (self.srtp_hub.owners) |owner| if (owner.active) return error.ActiveMediaContinuityUnsupported;
        const socket = if (self.socket) |*sock| sock else return error.NotPrepared;
        var carry: Snapshot = .{ .socket = try socket.capture(), .csprng = RngState.capture(&self.csprng), .stun_server = self.stun_server, .discovered = self.discovered, .max_frame_bytes = self.max_frame_bytes, .max_upload_bytes = self.max_upload_bytes, .dtls_enabled = self.dtls_enabled, .dtls_requested = self.dtls_requested, .dtls13_enabled = self.dtls13_enabled, .dtls13_requested = self.dtls13_requested, .dtls12 = null, .dtls13 = null, .srtp_clock = self.srtp_hub.clock, .cross_configured = self.cross != null, .execution = execution };
        errdefer carry.deinit();
        if (self.dtls) |term| carry.dtls12 = try IdleDtls.capture(term);
        if (self.dtls13) |term| carry.dtls13 = try IdleDtls.capture(term);
        try carry.validate();
        return carry;
    }

    /// Owns only the received UDP reference; restoring idle identity does not
    /// mint certificates/cookies or consume OS entropy/STUN/network traffic.
    pub fn initInherited(allocator: std.mem.Allocator, fd: std.posix.fd_t, carry: *const Snapshot, cross: ?media_bridge.RtpCrossSink) !MediaPlane {
        carry.validate() catch |err| {
            _ = std.posix.system.close(fd);
            return err;
        };
        const socket = try MediaSocket.initInherited(fd, &carry.socket);
        return initRestored(allocator, socket, carry, cross);
    }

    /// Consume an authenticated Windows UDP duplicate into the exact idle
    /// media owner. DTLS identity is restored from the snapshot; no cold bind,
    /// entropy, STUN discovery, or worker start occurs here.
    pub fn initTransferred(allocator: std.mem.Allocator, transfer: *windows_udp.Transfer, carry: *const Snapshot, cross: ?media_bridge.RtpCrossSink) !MediaPlane {
        const socket = try MediaSocket.initTransferred(transfer, &carry.socket);
        return initRestored(allocator, socket, carry, cross);
    }

    /// Import the exact active WebRTC UDP socket against the authenticated
    /// physical body. DTLS/SRTP and route maps remain detached preparations
    /// until the aggregate has built its closed Domain and joined every row.
    pub fn initTransferredPhysical(allocator: std.mem.Allocator, transfer: *windows_udp.Transfer, carry: *const PhysicalSnapshot, expected: Policy, limits: PhysicalSnapshot.Limits, cross: ?media_bridge.RtpCrossSink) !MediaPlane {
        try carry.validateConfiguration(expected, limits);
        if (carry.cross_configured != (cross != null)) return error.ConfigMismatch;
        const socket = try MediaSocket.initTransferred(transfer, &carry.socket);
        var owner: MediaPlane = .{
            .allocator = allocator,
            .transport = MediaTransport.init(allocator),
            .csprng = carry.csprng.restore(),
            .srtp_hub = sfu_srtp.SfuSrtp.init(allocator),
        };
        owner.socket = socket;
        owner.port = carry.socket.port;
        owner.physical_socket_snapshot = carry.socket;
        owner.max_frame_bytes = carry.max_frame_bytes;
        owner.max_upload_bytes = carry.max_upload_bytes;
        owner.stun_server = carry.stun_server;
        owner.discovered = carry.discovered;
        owner.dtls_enabled = carry.dtls_enabled;
        owner.dtls_requested = carry.dtls_requested;
        owner.dtls13_enabled = carry.dtls13_enabled;
        owner.dtls13_requested = carry.dtls13_requested;
        owner.dtls_fingerprint_buf = carry.dtls_fingerprint_buf;
        owner.dtls_fingerprint_len = carry.dtls_fingerprint_len;
        owner.cross = cross;
        return owner;
    }

    fn requirePendingPhysicalRestore(self: *MediaPlane, prepared: *const routing.PreparedGraphRestore) void {
        if (prepared.published or prepared.webrtc != self)
            @panic("WebRTC physical restore requires its closed candidate Domain");
        prepared.domain().requirePendingRestoreOwner(prepared.native, prepared.webrtc) catch
            @panic("WebRTC physical restore Domain authority lost");
    }

    /// Move the complete prepared physical state with no allocation, entropy,
    /// socket operation, or worker publication. The closed Domain was prepared
    /// against this same owner, so no route can observe a partial installation.
    pub fn installPreparedPhysicalState(self: *MediaPlane, state: *PhysicalState, prepared: *const routing.PreparedGraphRestore) void {
        self.requirePendingPhysicalRestore(prepared);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.requireRoutingWorkerQuiescent() catch @panic("WebRTC physical restore worker is not parked");
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();
        if (self.routing_domain != prepared.domain() or self.routing_binding == null or self.routing_closed or
            self.thread != null or self.physical_restored or state.moved or
            !std.meta.eql(self.allocator, state.allocator) or
            self.physical_socket_snapshot == null or !std.meta.eql(self.physical_socket_snapshot.?, state.socket) or
            self.physical_pending != 0 or self.routing_inbound != null or self.routing_egress != null or
            self.retired_routing_egress != null or self.physical_rows.count() != 0 or
            self.physical_ufrags.count() != 0 or self.physical_groups.count() != 0 or
            self.transport.endpoints.count() != 0 or self.offered_fps.count() != 0 or
            self.dtls != null or self.dtls13 != null or self.rtcp_out_len != 0 or
            self.max_frame_bytes != state.max_frame_bytes or self.max_upload_bytes != state.max_upload_bytes or
            (self.cross != null) != state.cross_configured or self.dtls_requested != state.dtls_requested or
            self.dtls13_requested != state.dtls13_requested or !std.meta.eql(self.stun_server, state.stun_server))
            @panic("WebRTC physical restore owner is not blank or policy mismatched");
        self.transport.deinit();
        self.srtp_hub.wipe();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.csprng));
        self.csprng = state.csprng.restore();
        self.stun_server = state.stun_server;
        self.discovered = state.discovered;
        self.dtls_enabled = state.dtls_enabled;
        self.dtls_requested = state.dtls_requested;
        self.dtls13_enabled = state.dtls13_enabled;
        self.dtls13_requested = state.dtls13_requested;
        self.dtls_fingerprint_buf = state.dtls_fingerprint_buf;
        self.dtls_fingerprint_len = state.dtls_fingerprint_len;
        self.transport = state.transport;
        self.srtp_hub = state.srtp;
        self.dtls = state.dtls12;
        self.dtls_sessions = if (state.dtls12) |term| term.sessions else &.{};
        self.dtls13 = state.dtls13;
        self.dtls13_sessions = if (state.dtls13) |term| term.sessions else &.{};
        self.physical_rows = state.rows;
        self.physical_ufrags = state.ufrags;
        self.physical_groups = state.groups;
        self.physical_ssrcs = state.ssrcs;
        self.routing_crypto = state.crypto;
        self.offered_fps = state.offered_fps;
        self.routing_egress = state.queue;
        self.rtcp_out_head = state.rtcp_out_head;
        self.physical_revision = state.physical_revision;
        self.next_routing_inbound = state.next_routing_inbound;
        self.routing_ingress_refused = state.routing_ingress_refused;
        self.routing_ingress_completed = state.routing_ingress_completed;
        self.routing_last_ingress_error = state.routing_last_ingress_error;
        self.physical_restored = true;
        std.crypto.secureZero(u8, &state.csprng.state);
        state.moved = true;
    }

    /// Drop the moved state before an aborted candidate Domain is detached.
    /// The transferred UDP reference remains owned by the inert owner and is
    /// closed by its ordinary teardown after the Domain rollback.
    pub fn discardPreparedPhysicalState(self: *MediaPlane, prepared: *const routing.PreparedGraphRestore) void {
        self.requirePendingPhysicalRestore(prepared);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.requireRoutingWorkerQuiescent() catch @panic("WebRTC physical restore worker is not parked");
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();
        if (self.routing_domain != prepared.domain() or self.routing_binding == null or self.routing_closed or
            self.thread != null or !self.physical_restored or
            self.physical_pending != 0 or self.routing_inbound != null)
            @panic("WebRTC physical restore was not installed");
        self.disposePhysicalState();
    }

    fn initRestored(allocator: std.mem.Allocator, socket: MediaSocket, carry: *const Snapshot, cross: ?media_bridge.RtpCrossSink) !MediaPlane {
        var held = socket;
        errdefer held.deinit();
        try carry.validate();
        if (carry.cross_configured != (cross != null)) return error.ConfigMismatch;
        var owner: MediaPlane = .{ .allocator = allocator, .transport = MediaTransport.init(allocator), .csprng = carry.csprng.restore(), .srtp_hub = sfu_srtp.SfuSrtp.init(allocator) };
        errdefer owner.deinit();
        owner.max_frame_bytes = carry.max_frame_bytes;
        owner.max_upload_bytes = carry.max_upload_bytes;
        owner.stun_server = carry.stun_server;
        owner.discovered = carry.discovered;
        owner.dtls_enabled = carry.dtls_enabled;
        owner.dtls_requested = carry.dtls_requested;
        owner.dtls13_enabled = carry.dtls13_enabled;
        owner.dtls13_requested = carry.dtls13_requested;
        owner.cross = cross;
        owner.srtp_hub.clock = carry.srtp_clock;
        if (carry.dtls12) |*idle| {
            const sessions = try allocator.alloc(dtls_server.Session, dtls_server.default_max_sessions);
            errdefer allocator.free(sessions);
            const term = try allocator.create(dtls_server.Terminator);
            idle.restore(term, sessions);
            owner.dtls_sessions = sessions;
            owner.dtls = term;
            const fp = term.fingerprintLine(&owner.dtls_fingerprint_buf) catch unreachable;
            owner.dtls_fingerprint_len = fp.len;
        }
        if (carry.dtls13) |*idle| {
            const sessions = try allocator.alloc(dtls13_server.Session, dtls13_server.default_max_sessions);
            errdefer allocator.free(sessions);
            const term = try allocator.create(dtls13_server.Terminator);
            idle.restore(term, sessions);
            owner.dtls13_sessions = sessions;
            owner.dtls13 = term;
        }
        owner.socket = held;
        owner.port = carry.socket.port;
        return owner;
    }

    /// Allocate + initialise the DTLS terminator and its session table.
    fn startDtls(self: *MediaPlane) !void {
        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed); // don't leave the seed on the stack
        try platform.fillOsEntropy(&seed);
        const sessions = try self.allocator.alloc(dtls_server.Session, dtls_server.default_max_sessions);
        errdefer self.allocator.free(sessions);
        const now_s = @divTrunc(platform.realtimeMillis(), 1000);
        const term = try self.allocator.create(dtls_server.Terminator);
        errdefer self.allocator.destroy(term);
        term.* = try dtls_server.Terminator.init(seed, sessions, now_s - 86_400, now_s + 10 * 365 * 86_400);
        // Mutual DTLS auth (#64): with DTLS-SRTP enabled, request + possession-
        // verify the browser's client certificate for any peer that signaled an
        // RFC 8122 fingerprint. Peers without a bound fingerprint stay
        // server-authenticated (byte-identical).
        term.request_client_cert = true;
        // Snapshot the immutable fingerprint for lock-free cross-thread reads.
        if (term.fingerprintLine(&self.dtls_fingerprint_buf)) |fp| {
            self.dtls_fingerprint_len = fp.len;
        } else |_| {
            self.dtls_fingerprint_len = 0;
        }
        self.dtls_sessions = sessions;
        self.dtls = term;

        // Stand up the DTLS 1.3 engine (opt-in, sharing the same certificate +
        // fingerprint). Best-effort: a 1.3 failure leaves the 1.2 path serving.
        if (self.dtls13_enabled) self.startDtls13(term) catch |e| {
            self.stopDtls13();
            std.log.warn("onyx-server: DTLS 1.3 engine disabled ({s})", .{@errorName(e)});
        };
    }

    /// Allocate + initialise the DTLS 1.3 terminator, sharing the 1.2
    /// terminator's certificate + key so both version engines present ONE
    /// `a=fingerprint`. The DER is copied into the 1.3 terminator (no borrow).
    fn startDtls13(self: *MediaPlane, term12: *const dtls_server.Terminator) !void {
        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        try platform.fillOsEntropy(&seed);
        const sessions = try self.allocator.alloc(dtls13_server.Session, dtls13_server.default_max_sessions);
        errdefer self.allocator.free(sessions);
        const term = try self.allocator.create(dtls13_server.Terminator);
        errdefer self.allocator.destroy(term);
        term.* = try dtls13_server.Terminator.init(seed, sessions, term12.certDer(), term12.certKeyPair());
        term.request_client_cert = true; // mutual DTLS auth (#64), mirrors the 1.2 engine
        self.dtls13_sessions = sessions;
        self.dtls13 = term;
    }

    /// Tear down the DTLS 1.3 terminator (secure-zeroing key material) and free it.
    fn stopDtls13(self: *MediaPlane) void {
        if (self.dtls13) |term| {
            term.deinit();
            self.allocator.destroy(term);
            self.dtls13 = null;
        }
        if (self.dtls13_sessions.len != 0) {
            self.allocator.free(self.dtls13_sessions);
            self.dtls13_sessions = &.{};
        }
    }

    /// Tear down the DTLS terminators (secure-zeroing key material) and free them.
    fn stopDtls(self: *MediaPlane) void {
        self.dtls_fingerprint_len = 0;
        self.srtp_hub.wipe(); // secure-zero any cached per-peer SRTP session keys
        self.stopDtls13(); // LIFO: 1.3 was stood up after 1.2
        if (self.dtls) |term| {
            term.deinit();
            self.allocator.destroy(term);
            self.dtls = null;
        }
        if (self.dtls_sessions.len != 0) {
            self.allocator.free(self.dtls_sessions);
            self.dtls_sessions = &.{};
        }
    }

    /// Signal the pump thread to stop, join it, and close the socket.
    pub fn shutdown(self: *MediaPlane) void {
        lockSpin(&self.mutex);
        const held = self.legacy_joining or self.physical_pending != 0 or self.routing_binding != null;
        self.mutex.unlock();
        if (held) @panic("WebRTC resource retirement requires actual candidate disposal");
        self.runtime.requireDetached() catch @panic("managed stop requires Runtime Control join and source detach");
        self.stop_flag.store(true, .release);
        self.runtime.wakeForStop();
        self.wakePump();
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        // The worker has joined; foreign producers cannot race wake close.
        lockSpin(&self.mutex);
        if (self.pump_wake) |*wake| wake.deinit();
        self.pump_wake = null;
        self.mutex.unlock();
        // Only safe to free after the pump (sole DTLS driver) has joined.
        self.stopDtls();
        if (self.socket) |*s| {
            s.deinit();
            self.socket = null;
        }
    }

    pub fn inspectRoutingInboundLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64) !routing.EndpointStamp {
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const actual = if (self.routing_inbound) |*value| value else return error.InvalidIngress;
        if (self.worker_id != std.Thread.getCurrentId() or actual.ordinal != ordinal or self.routing_domain != domain) return error.NotRoutingPump;
        if (!std.mem.eql(u8, &actual.digest, &routingPayloadDigest(actual.bytes[0..actual.len]))) return error.InvalidIngress;
        const row = self.physical_rows.get(actual.key) orelse return error.EndpointUnavailable;
        if (!std.meta.eql(row.identity.stamp, actual.source)) return error.StaleCandidate;
        if (actual.kind == .stun and !(stun.verifyMessageIntegrity(actual.bytes[0..actual.len], row.endpoint.pwdSlice()) catch false)) return error.InvalidIngress;
        return actual.source;
    }

    fn installRoutingInboundLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, expected: routing.EndpointObservation, from: TransportAddress, bytes: []const u8, kind: RoutingInboundKind) !u64 {
        _ = try domain.requireCurrentLocked(scope, expected.stamp);
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.NotRoutingBound, self);
        lockSpin(&self.mutex);
        if (self.routing_closed or self.routing_inbound != null or self.stop_flag.load(.acquire) or self.worker_id != std.Thread.getCurrentId()) {
            self.mutex.unlock();
            return error.NotRoutingPump;
        }
        if (self.next_routing_inbound == 0 or self.next_routing_inbound == std.math.maxInt(u64)) {
            self.mutex.unlock();
            return error.SequenceExhausted;
        }
        const queue = self.routing_egress orelse {
            self.mutex.unlock();
            return error.QueueUnavailable;
        };
        lockSpin(&queue.mutex);
        const accepting = queue.pump_id == std.Thread.getCurrentId() and queue.fence == null and !queue.poisoned;
        queue.mutex.unlock();
        if (!accepting) {
            self.mutex.unlock();
            return error.ProducerFenced;
        }
        const key = routing.EndpointKey{ .call = expected.stamp.endpoint.call, .client = expected.stamp.offering_client, .leg = .webrtc };
        const row = self.physical_rows.get(key) orelse {
            self.mutex.unlock();
            return error.EndpointUnavailable;
        };
        if (!std.meta.eql(row.identity, expected)) {
            self.mutex.unlock();
            return error.StaleCandidate;
        }
        const ordinal = self.next_routing_inbound;
        if (bytes.len > media_socket.max_datagram) {
            self.mutex.unlock();
            return error.InvalidIngress;
        }
        self.routing_inbound = .{ .ordinal = ordinal, .source = expected.stamp, .key = key, .from = from, .bytes = undefined, .len = bytes.len, .digest = routingPayloadDigest(bytes), .kind = kind };
        @memcpy(self.routing_inbound.?.bytes[0..bytes.len], bytes);
        self.mutex.unlock();
        domain.holdWebrtcInboundLocked(scope, self, ordinal) catch |err| {
            lockSpin(&self.mutex);
            std.crypto.secureZero(u8, &self.routing_inbound.?.bytes);
            self.routing_inbound = null;
            self.mutex.unlock();
            return err;
        };
        lockSpin(&self.mutex);
        self.next_routing_inbound += 1;
        self.mutex.unlock();
        return ordinal;
    }

    fn finishRoutingInbound(self: *MediaPlane, domain: *routing.Domain, ordinal: u64) !void {
        domain.completeWebrtcInbound(self, ordinal) catch |err| {
            self.stop_flag.store(true, .release);
            return err; // retain actual pin+original buffer custody, fail closed
        };
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        std.debug.assert(self.routing_inbound.?.ordinal == ordinal and self.worker_id == std.Thread.getCurrentId());
        std.crypto.secureZero(u8, &self.routing_inbound.?.bytes);
        std.crypto.secureZero(u8, &self.routing_inbound.?.canonical);
        self.routing_inbound = null;
    }

    pub fn validateRoutingStunBindingLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64) !bool {
        _ = try self.inspectRoutingInboundLocked(domain, scope, ordinal);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const actual = &self.routing_inbound.?;
        if (actual.kind != .stun or !validRoutingRemote(actual.from)) return error.InvalidIngress;
        const row = self.physical_rows.get(actual.key).?;
        if (row.endpoint.remote) |remote| {
            if (!routingAddressEqual(remote, actual.from)) return error.AddressDenied;
            return false; // authenticated repeated request never migrates a binding
        }
        if (self.physical_revision == std.math.maxInt(u64)) return error.SequenceExhausted;
        var rows = self.physical_rows.iterator();
        while (rows.next()) |entry| if (!std.meta.eql(entry.key_ptr.*, actual.key)) {
            if (entry.value_ptr.endpoint.remote) |remote| if (routingAddressEqual(remote, actual.from)) return error.AddressOwned;
        };
        return true;
    }
    pub fn commitRoutingStunBindingLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64, next: routing.EndpointObservation) void {
        domain.requireWebrtcBindingLocked(scope, self.routing_binding.?, self) catch @panic("foreign ICE publication");
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const actual = &self.routing_inbound.?;
        std.debug.assert(actual.ordinal == ordinal and actual.kind == .stun);
        const row = self.physical_rows.getPtr(actual.key).?;
        std.debug.assert(row.endpoint.remote == null);
        row.endpoint.remote = actual.from;
        row.identity = next;
        actual.source = next.stamp;
        self.physical_revision += 1;
    }

    fn handleRoutingStun(self: *MediaPlane, socket: *MediaSocket, from: TransportAddress, bytes: []const u8) !void {
        if (!validRoutingRemote(from)) return error.AddressDenied;
        var msg = try stun.decode(self.allocator, bytes);
        defer msg.deinit(self.allocator);
        if (msg.typ != .binding_request) return error.InvalidIngress;
        var username: ?[]const u8 = null;
        var integrity = false;
        for (msg.attributes) |attribute| switch (attribute) {
            .username => |value| {
                if (username != null or integrity) return error.InvalidIngress;
                username = value;
            },
            .message_integrity => {
                if (integrity) return error.InvalidIngress;
                integrity = true;
            },
            .fingerprint => {
                if (!(try stun.verifyFingerprint(bytes))) return error.InvalidIngress;
            },
            else => {
                if (integrity) return error.InvalidIngress;
            },
        };
        if (!integrity) return error.InvalidIngress;
        const user = username orelse return error.InvalidIngress;
        const colon = std.mem.indexOfScalar(u8, user, ':') orelse user.len;
        if (colon != media_transport.ufrag_len) return error.InvalidIngress;
        var ufrag: [media_transport.ufrag_len]u8 = undefined;
        @memcpy(&ufrag, user[0..colon]);
        const domain = self.routing_domain orelse return error.NotRoutingBound;
        const Capture = struct {
            owner: *MediaPlane,
            domain: *routing.Domain,
            ufrag: [media_transport.ufrag_len]u8,
            fn run(scope: *routing.Locked, ctx: @This()) !RoutingStunCapture {
                try ctx.domain.requireWebrtcBindingLocked(scope, ctx.owner.routing_binding.?, ctx.owner);
                lockSpin(&ctx.owner.mutex);
                defer ctx.owner.mutex.unlock();
                const key = ctx.owner.physical_ufrags.get(ctx.ufrag) orelse return error.EndpointUnavailable;
                const row = ctx.owner.physical_rows.get(key) orelse return error.EndpointUnavailable;
                _ = try ctx.domain.requireCurrentLocked(scope, row.identity.stamp);
                return .{ .key = key, .identity = row.identity, .ufrag = row.endpoint.ufrag, .pwd = row.endpoint.pwd, .revision = ctx.owner.physical_revision };
            }
        };
        var captured = try domain.withLocked(Capture{ .owner = self, .domain = domain, .ufrag = ufrag }, Capture.run);
        defer captured.wipe();
        if (!(try stun.verifyMessageIntegrity(bytes, &captured.pwd))) return error.InvalidIngress;
        const mapped: stun.Address = switch (from.ip_len) {
            4 => .{ .ipv4 = .{ .ip = from.ip[0..4].*, .port = from.port } },
            16 => .{ .ipv6 = .{ .ip = from.ip, .port = from.port } },
            else => return error.AddressDenied,
        };
        const response = try stun.buildBindingSuccessResponse(self.allocator, msg.transaction_id, .{ .xor_mapped_address = mapped, .integrity_key = &captured.pwd, .fingerprint = true });
        defer {
            std.crypto.secureZero(u8, response);
            self.allocator.free(response);
        }
        const Admit = struct {
            owner: *MediaPlane,
            domain: *routing.Domain,
            captured: RoutingStunCapture,
            from: TransportAddress,
            bytes: []const u8,
            fn run(scope: *routing.Locked, ctx: @This()) !u64 {
                lockSpin(&ctx.owner.mutex);
                const current = ctx.owner.physical_rows.get(ctx.captured.key);
                const valid = current != null and ctx.owner.physical_revision == ctx.captured.revision and std.meta.eql(current.?.identity, ctx.captured.identity) and std.mem.eql(u8, &current.?.endpoint.pwd, &ctx.captured.pwd) and std.mem.eql(u8, &current.?.endpoint.ufrag, &ctx.captured.ufrag);
                ctx.owner.mutex.unlock();
                if (!valid) return error.StaleCandidate;
                const ordinal = try ctx.owner.installRoutingInboundLocked(ctx.domain, scope, ctx.captured.identity, ctx.from, ctx.bytes, .stun);
                ctx.domain.publishWebrtcBindingLocked(scope, ctx.owner, ordinal) catch |err| {
                    // Failed final admission still owns an actual attempt. Its
                    // reserved finish executes after leaving this Domain cut.
                    return err;
                };
                return ordinal;
            }
        };
        const ordinal = domain.withLocked(Admit{ .owner = self, .domain = domain, .captured = captured, .from = from, .bytes = bytes }, Admit.run) catch |err| {
            if (self.routing_inbound) |active| try self.finishRoutingInbound(domain, active.ordinal);
            return err;
        };
        _ = socket.trySendTo(from, response); // actual I/O outside all source gates
        try self.finishRoutingInbound(domain, ordinal);
    }

    fn handleRoutingDtls(self: *MediaPlane, socket: *MediaSocket, from: TransportAddress, bytes: []const u8) !void {
        const domain = self.routing_domain orelse return error.NotRoutingBound;
        const Admit = struct {
            owner: *MediaPlane,
            domain: *routing.Domain,
            from: TransportAddress,
            bytes: []const u8,
            const Result = struct { ordinal: u64, row: PhysicalRtcEndpoint, association: usize };
            fn run(scope: *routing.Locked, ctx: @This()) !Result {
                lockSpin(&ctx.owner.mutex);
                var found: ?PhysicalRtcEndpoint = null;
                var rows = ctx.owner.physical_rows.valueIterator();
                while (rows.next()) |row| if (row.endpoint.remote) |remote| if (routingAddressEqual(remote, ctx.from)) {
                    found = row.*;
                    break;
                };
                const row = found orelse {
                    ctx.owner.mutex.unlock();
                    return error.EndpointUnavailable;
                };
                if (row.identity.mode != .dtls_required or row.expected_fp == null) {
                    ctx.owner.mutex.unlock();
                    return error.ProfileDenied;
                }
                var association: ?usize = null;
                for (ctx.owner.routing_crypto, 0..) |entry, i| if (entry.live and std.meta.eql(entry.endpoint, row.identity.stamp.endpoint)) {
                    association = i;
                    break;
                };
                if (association == null) for (ctx.owner.routing_crypto, 0..) |entry, i| if (!entry.live) {
                    association = i;
                    break;
                };
                ctx.owner.mutex.unlock();
                const index = association orelse return error.CryptoCapacity;
                const ordinal = try ctx.owner.installRoutingInboundLocked(ctx.domain, scope, row.identity, ctx.from, ctx.bytes, .dtls);
                return .{ .ordinal = ordinal, .row = row, .association = index };
            }
        };
        const actual = try domain.withLocked(Admit{ .owner = self, .domain = domain, .from = from, .bytes = bytes }, Admit.run);
        // The canonical operation pin retains this endpoint/session lineage;
        // neither publication nor retirement can reset it while crypto runs.
        var out: [dtls13_server.flight_cap]u8 = undefined;
        const now = platform.monotonicMillis();
        if (self.dtls) |term| term.bindExpectedFingerprint(from, actual.row.expected_fp.?);
        if (self.dtls13) |term| term.bindExpectedFingerprint(from, actual.row.expected_fp.?);
        if (self.dtls13) |term| {
            if (term.owns(from) or dtls13_server.offersDtls13(bytes)) {
                if (term.handleDatagram(from, bytes, now, &out)) |response| _ = socket.trySendTo(from, response);
                if (term.srtpProfile(from)) |p13| if (@import("../proto/dtls_srtp.zig").isSupportedProfile(p13)) if (term.exportedKeys(from)) |keys| {
                    lockSpin(&self.mutex);
                    if (self.srtp_hub.noteEstablished(from, keys)) self.routing_crypto[actual.association] = .{ .live = true, .endpoint = actual.row.identity.stamp.endpoint, .binding_revision = actual.row.identity.stamp.binding_revision, .addr = from };
                    self.mutex.unlock();
                };
                try self.finishRoutingInbound(domain, actual.ordinal);
                return;
            }
        }
        if (self.dtls) |term| {
            if (term.handleDatagram(from, bytes, now, &out)) |response| _ = socket.trySendTo(from, response);
            if (term.srtpProfile(from)) |p12| if (@import("../proto/dtls_srtp.zig").isSupportedProfile(p12)) if (term.exportedKeys(from)) |keys| {
                lockSpin(&self.mutex);
                if (self.srtp_hub.noteEstablished(from, keys)) self.routing_crypto[actual.association] = .{ .live = true, .endpoint = actual.row.identity.stamp.endpoint, .binding_revision = actual.row.identity.stamp.binding_revision, .addr = from };
                self.mutex.unlock();
            };
        }
        try self.finishRoutingInbound(domain, actual.ordinal);
    }

    fn retireRoutingCryptoLocked(self: *MediaPlane, endpoint: routing.EndpointId, remote: ?TransportAddress) void {
        if (remote) |addr| {
            if (self.dtls) |term| term.retirePeer(addr);
            if (self.dtls13) |term| term.retirePeer(addr);
            self.srtp_hub.evict(addr);
        }
        for (&self.physical_ssrcs) |*entry| if (entry.live and std.meta.eql(entry.endpoint, endpoint)) {
            entry.* = .{};
        };
        for (&self.routing_crypto) |*entry| if (entry.live and std.meta.eql(entry.endpoint, endpoint)) {
            if (self.dtls) |term| term.retirePeer(entry.addr);
            if (self.dtls13) |term| term.retirePeer(entry.addr);
            self.srtp_hub.evict(entry.addr);
            entry.* = .{};
        };
    }

    fn routingMediaKeys(self: *MediaPlane, row: PhysicalRtcEndpoint, addr: TransportAddress) ?sfu_srtp.ExportedKeys {
        if (row.identity.mode != .dtls_required or row.expected_fp == null) return null;
        var associated = false;
        for (self.routing_crypto) |entry| if (entry.live and std.meta.eql(entry.endpoint, row.identity.stamp.endpoint) and entry.binding_revision == row.identity.stamp.binding_revision and routingAddressEqual(entry.addr, addr)) {
            associated = true;
            break;
        };
        if (!associated) return null;
        if (self.dtls) |term| term.bindExpectedFingerprint(addr, row.expected_fp.?);
        if (self.dtls13) |term| term.bindExpectedFingerprint(addr, row.expected_fp.?);
        if (self.dtls13) |term| if (term.owns(addr)) {
            const p13 = term.srtpProfile(addr) orelse return null;
            if (!@import("../proto/dtls_srtp.zig").isSupportedProfile(p13)) return null;
            const material = term.exportedKeys(addr) orelse return null;
            return if (self.srtp_hub.peerMaterialMatches(addr, material)) material else null;
        };
        if (self.dtls) |term| if (term.owns(addr)) {
            const p12 = term.srtpProfile(addr) orelse return null;
            if (!@import("../proto/dtls_srtp.zig").isSupportedProfile(p12)) return null;
            const material = term.exportedKeys(addr) orelse return null;
            return if (self.srtp_hub.peerMaterialMatches(addr, material)) material else null;
        };
        return null;
    }

    fn handleRoutingMedia(self: *MediaPlane, from: TransportAddress, bytes: []const u8) !routing.FanoutResult {
        if (bytes.len < rtp_profile.header_len or bytes[0] & 0xc0 != 0x80) return error.InvalidIngress;
        const kind: routing.PacketKind = if (isRtcp(bytes[1])) .rtcp else .rtp;
        const domain = self.routing_domain orelse return error.NotRoutingBound;
        const Admit = struct {
            owner: *MediaPlane,
            domain: *routing.Domain,
            from: TransportAddress,
            bytes: []const u8,
            kind: routing.PacketKind,
            const Result = struct { ordinal: u64, row: PhysicalRtcEndpoint, ssrc_slot: ?usize };
            fn run(scope: *routing.Locked, ctx: @This()) !Result {
                lockSpin(&ctx.owner.mutex);
                var found: ?PhysicalRtcEndpoint = null;
                var rows = ctx.owner.physical_rows.valueIterator();
                while (rows.next()) |row| if (row.endpoint.remote) |remote| if (routingAddressEqual(remote, ctx.from)) {
                    found = row.*;
                    break;
                };
                const row = found orelse {
                    ctx.owner.mutex.unlock();
                    return error.EndpointUnavailable;
                };
                var slot: ?usize = null;
                if (ctx.kind == .rtp) {
                    const header = rtp_profile.decodeHeader(ctx.bytes) catch |err| {
                        ctx.owner.mutex.unlock();
                        return err;
                    };
                    if (!profileAcceptsPayloadType(row.profile, row.kind_bits, header.header.payload_type)) {
                        ctx.owner.mutex.unlock();
                        return error.ProfileDenied;
                    }
                    ctx.domain.requireWebrtcSsrcAvailableLocked(scope, header.header.ssrc) catch |err| {
                        ctx.owner.mutex.unlock();
                        return err;
                    };
                    var owned_count: usize = 0;
                    for (ctx.owner.physical_ssrcs, 0..) |entry, i| if (entry.live) {
                        if (entry.ssrc == header.header.ssrc) {
                            if (!std.meta.eql(entry.endpoint, row.identity.stamp.endpoint)) {
                                ctx.owner.mutex.unlock();
                                return error.ForeignSsrc;
                            }
                            slot = i;
                            break;
                        }
                        if (std.meta.eql(entry.endpoint, row.identity.stamp.endpoint)) owned_count += 1;
                    };
                    if (slot == null) {
                        if (owned_count >= max_ssrcs_per_endpoint) {
                            ctx.owner.mutex.unlock();
                            return error.SsrcCapacity;
                        }
                        for (ctx.owner.physical_ssrcs, 0..) |entry, i| if (!entry.live) {
                            slot = i;
                            break;
                        };
                    }
                    if (slot == null) {
                        ctx.owner.mutex.unlock();
                        return error.SsrcCapacity;
                    }
                }
                ctx.owner.mutex.unlock();
                const ordinal = try ctx.owner.installRoutingInboundLocked(ctx.domain, scope, row.identity, ctx.from, ctx.bytes, .media);
                return .{ .ordinal = ordinal, .row = row, .ssrc_slot = slot };
            }
        };
        const actual = try domain.withLocked(Admit{ .owner = self, .domain = domain, .from = from, .bytes = bytes, .kind = kind }, Admit.run);
        const result = self.routeHeldMedia(domain, actual.ordinal, actual.row, actual.ssrc_slot, kind) catch |err| {
            try self.finishRoutingInbound(domain, actual.ordinal);
            return err;
        };
        try self.finishRoutingInbound(domain, actual.ordinal);
        return result;
    }

    fn routeHeldMedia(self: *MediaPlane, domain: *routing.Domain, ordinal: u64, row: PhysicalRtcEndpoint, ssrc_slot: ?usize, kind: routing.PacketKind) !routing.FanoutResult {
        const active = &self.routing_inbound.?;
        std.debug.assert(active.ordinal == ordinal and active.kind == .media and self.worker_id == std.Thread.getCurrentId());
        const original = active.bytes[0..active.len];
        var canonical: []const u8 = undefined;
        var crypto: ?sfu_srtp.PreparedIngress = null;
        defer if (crypto) |prepared| self.srtp_hub.abortIngress(prepared.receipt) catch @panic("lost actual tentative ingress");
        if (row.identity.mode == .dtls_required) {
            _ = self.routingMediaKeys(row, active.from) orelse return error.DtlsUnavailable;
            crypto = switch (kind) {
                .rtp => self.srtp_hub.prepareIngressRtp(active.from, original, &active.canonical),
                .rtcp => self.srtp_hub.prepareIngressRtcp(active.from, original, &active.canonical),
            } orelse return error.AuthenticationDenied;
            canonical = crypto.?.plain;
        } else {
            @memcpy(active.canonical[0..original.len], original);
            canonical = active.canonical[0..original.len];
        }
        var header: ?rtp_profile.DecodedHeader = null;
        if (kind == .rtcp) {
            _ = try parseRoutingActions(canonical);
        } else {
            _ = try validatePhysicalRtpPacket(row, canonical);
            header = try rtp_profile.decodeHeader(canonical);
        }
        const key = routing.EndpointKey{ .call = row.identity.stamp.endpoint.call, .client = row.identity.stamp.offering_client, .leg = .webrtc };
        var cache: ?*rtp_nack.PreparedPerSsrcSent = null;
        defer if (cache) |candidate| candidate.deinit();
        if (kind == .rtp) {
            const actual_header = header.?;
            // Root's actual inbound pin retains this source row while NEW
            // per-SSRC storage is prepared outside every exclusion gate.
            cache = try self.physical_rows.getPtr(key).?.physical_cache.prepareSentAt(actual_header.header.ssrc, actual_header.header.sequence, canonical, self.retransmitNow());
        }
        lockSpin(&self.mutex);
        var locked = true;
        defer if (locked) self.mutex.unlock();
        if (cache) |candidate| try candidate.validate();
        if (crypto) |prepared| try self.srtp_hub.validateIngress(prepared.receipt);
        // Every fallible cache/decode/current-key check has finished. No
        // allocator, crypto transform, syscall or callback runs in this cut.
        if (crypto) |prepared| {
            self.srtp_hub.commitIngress(prepared.receipt);
            crypto = null;
        }
        if (cache) |candidate| {
            const actual_header = header.?;
            candidate.commitRetainingMetadata();
            self.physical_ssrcs[ssrc_slot.?] = .{ .live = true, .ssrc = actual_header.header.ssrc, .key = key, .endpoint = row.identity.stamp.endpoint };
            self.physical_rows.getPtr(key).?.endpoint.ssrc = actual_header.header.ssrc;
        }
        self.mutex.unlock();
        locked = false;
        lockSpin(&self.mutex);
        active.canonical_len = canonical.len;
        active.canonical_kind = kind;
        active.canonical_digest = routingPayloadDigest(canonical);
        active.authenticated = true; // issued only after actual source processing
        const tap = self.media_tap;
        self.mutex.unlock();
        const result = try domain.publishWebrtcMedia(self, ordinal);
        // Single post-authentication tap point for the routed WebRTC leg:
        // SRTP prepare/validate/commit and profile validation already
        // passed, and the domain fanout accepted the packet for at least
        // one recipient (per-target enqueues inside publish are NOT tapped
        // individually). Runs on this pump thread after publish returned,
        // so no Domain or plane lock is held. The routed graph carries
        // CallId/ClientId stamps, not channel/nick text, so those fields
        // stay empty here; `stream_id` is the RTP SSRC. RTCP and cached
        // NACK retransmits are not media frames and are never tapped.
        if (kind == .rtp and result.accepted != 0) {
            if (tap) |active_tap| emitTapRtp(active_tap, "", "", canonical);
        }
        return result;
    }

    pub fn inspectRoutingCanonicalLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64) !AuthenticatedWebrtcFrame {
        _ = try self.inspectRoutingInboundLocked(domain, scope, ordinal);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const active = &self.routing_inbound.?;
        if (active.kind != .media or !active.authenticated or active.canonical_len == 0 or !std.mem.eql(u8, &active.canonical_digest, &routingPayloadDigest(active.canonical[0..active.canonical_len]))) return error.InvalidIngress;
        const row = self.physical_rows.get(active.key).?;
        return .{ .source = active.source, .stream_id = row.identity.stream_id, .profile = row.profile, .kind_bits = row.kind_bits, .bytes = active.canonical[0..active.canonical_len], .kind = active.canonical_kind };
    }

    pub fn enqueueWebrtcCanonicalLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64, target: routing.EndpointStamp) !RoutingAccepted {
        const source = try domain.resolveWebrtcCanonicalLocked(scope, self, ordinal);
        const destination = try domain.requireCurrentLocked(scope, target);
        if (!std.meta.eql(source.source.endpoint.call, target.endpoint.call) or source.source.offering_client.eql(target.offering_client)) return error.RouteDenied;
        if (target.endpoint.leg == .native) {
            if (source.kind != .rtp) return error.FeedbackUnavailable;
            var storage: [media_socket.max_datagram]u8 = undefined;
            var map = bridgePtMap();
            const length = try rtpToNativeForProfile(source.profile, source.bytes, &map, source.stream_id, &storage);
            const bytes = storage[0..length];
            try domain.requireNativeTargetLocked(scope, target, bytes);
            lockSpin(&self.mutex);
            defer self.mutex.unlock();
            return self.enqueueWireBytesLocked(source.source, target, .rtp, source.stream_id, bytes, .native_frame);
        }
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const row = self.physical_rows.get(.{ .call = target.endpoint.call, .client = target.offering_client, .leg = .webrtc }) orelse return error.EndpointUnavailable;
        if (!std.meta.eql(row.identity, destination)) return error.StaleCandidate;
        try domain.requireBridgeNegotiationLocked(scope, row.identity.reference, row.profile, row.kind_bits);
        if (source.kind == .rtp) try requirePhysicalRtpPacketPolicy(row, source.bytes);
        return self.enqueueCanonicalBytesLocked(source.source, target, source.kind, source.stream_id, source.bytes);
    }

    fn enqueueCanonicalBytesLocked(self: *MediaPlane, source: routing.EndpointStamp, target: routing.EndpointStamp, kind: routing.PacketKind, stream_id: u32, bytes: []const u8) !RoutingAccepted {
        return self.enqueueWireBytesLocked(source, target, kind, stream_id, bytes, .canonical);
    }
    fn enqueueWireBytesLocked(self: *MediaPlane, source: routing.EndpointStamp, target: routing.EndpointStamp, kind: routing.PacketKind, stream_id: u32, bytes: []const u8, wire: RoutingWireKind) !RoutingAccepted {
        return self.enqueueWireBytesWithDeadlineLocked(source, target, kind, stream_id, bytes, wire, null);
    }
    fn enqueueWireBytesWithDeadlineLocked(self: *MediaPlane, source: routing.EndpointStamp, target: routing.EndpointStamp, kind: routing.PacketKind, stream_id: u32, bytes: []const u8, wire: RoutingWireKind, sent_ms: ?i64) !RoutingAccepted {
        const queue = self.routing_egress orelse return error.QueueUnavailable;
        lockSpin(&queue.mutex);
        defer queue.mutex.unlock();
        if (self.routing_closed or self.stop_flag.load(.acquire) or queue.fence != null) return error.ProducerFenced;
        if (queue.len >= routingAdmissionLimit(queue.rows.len, kind, wire, bytes)) return error.QueueFull;
        if (queue.next_ordinal == 0 or queue.next_ordinal == std.math.maxInt(u64)) return error.SequenceExhausted;
        if (bytes.len > queue.payload_limit) return error.PayloadTooLarge;
        const pacer_class = routingEgressClass(kind, wire, bytes);
        const pacer_now_us = routingPacerNowUs();
        const pacer_size: u32 = @intCast(bytes.len);
        if (!queue.pacerGrantable(pacer_class, pacer_size, pacer_now_us)) return error.QueueFull;
        const index = (queue.head + queue.len) % queue.rows.len;
        @memcpy(queue.payloads[index * queue.payload_limit ..][0..bytes.len], bytes);
        const ordinal = queue.next_ordinal;
        queue.rows[index] = .{ .wire = wire, .source = source, .target = target, .kind = kind, .source_stream = stream_id, .ordinal = ordinal, .len = bytes.len, .digest = routingPayloadDigest(bytes), .retransmit_sent_ms = sent_ms };
        // Only this coalesced process-local nonblocking notification runs
        // under admission gates; media crypto/network sends remain outside.
        if (self.pump_wake) |*wake| wake.signal() catch |err| {
            std.crypto.secureZero(u8, queue.payloads[index * queue.payload_limit ..][0..queue.payload_limit]);
            queue.rows[index] = undefined;
            return err;
        };
        queue.pacerDebit(pacer_class, pacer_size, pacer_now_us);
        queue.len += 1;
        queue.next_ordinal += 1;
        return .{ .ordinal = ordinal };
    }

    pub fn requireUnclaimedRoutingSsrcLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, stream: u32) routing.Error!void {
        try domain.requireWebrtcBindingLocked(scope, self.routing_binding orelse return error.InvalidIdentity, self);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        for (self.physical_ssrcs) |entry| if (entry.live and entry.ssrc == stream) return error.PublisherCollision;
    }

    // These values own their sequence lists: no slice may escape the ingress
    // pin or be supplied by an external caller as evidence of authority.
    pub const RoutingAction = struct {
        kind: enum { keyframe, nack },
        ssrc: u32,
        sender: u32,
        fir: bool = false,
        fir_sequence: u8 = 0,
        seqs: [64]u16 = undefined,
        count: usize = 0,
    };
    pub const RoutingActions = struct {
        actions: [8]RoutingAction = undefined,
        count: usize = 0,
        // Non-action members are borrowed offsets into the held datagram.
        plain: [16]struct { offset: usize, len: usize } = undefined,
        plain_count: usize = 0,
        fn keyframe(self: *@This(), ssrc: u32, sender: u32, fir: bool, sequence: u8) !void {
            for (self.actions[0..self.count]) |action| if (action.kind == .keyframe and action.ssrc == ssrc) return;
            if (self.count == self.actions.len) return error.InvalidIngress;
            self.actions[self.count] = .{ .kind = .keyframe, .ssrc = ssrc, .sender = sender, .fir = fir, .fir_sequence = sequence };
            self.count += 1;
        }
        fn nack(self: *@This(), ssrc: u32, sender: u32, sequences: []const u16) !void {
            var index: usize = 0;
            while (index < self.count) : (index += 1) if (self.actions[index].kind == .nack and self.actions[index].ssrc == ssrc) break;
            if (index == self.count) {
                if (self.count == self.actions.len) return error.InvalidIngress;
                self.actions[index] = .{ .kind = .nack, .ssrc = ssrc, .sender = sender };
                self.count += 1;
            }
            const action = &self.actions[index];
            for (sequences) |seq| {
                if (std.mem.indexOfScalar(u16, action.seqs[0..action.count], seq) != null) continue;
                if (action.count == action.seqs.len) return error.InvalidIngress;
                action.seqs[action.count] = seq;
                action.count += 1;
            }
        }
    };
    /// Per-SSRC FIR/PLI bound, in the fixed-window style of the routing
    /// feedback budgets. Endpoint budgets alone cannot cap one media SSRC
    /// driven through many requesters, so keyframe work for a single SSRC
    /// gets its own window before any keyframe request is enqueued.
    pub const FirPliSsrcBudget = struct {
        pub const window_ms: i64 = 1000;
        pub const limit: u16 = 4;
        pub const max_tracked: usize = sfu_srtp.max_owners;
        pub const max_tracked_per_call: usize = 32;
        const Slot = struct { call_serial: u64 = 0, ssrc: u32 = 0, started_ms: i64 = 0, used: u16 = 0 };
        slots: [max_tracked]Slot = @splat(.{}),
        dropped: u64 = 0,

        pub fn allow(self: *FirPliSsrcBudget, ssrc: u32, now_ms: i64) bool {
            return self.allowForCall(0, ssrc, now_ms);
        }

        pub fn allowForCall(self: *FirPliSsrcBudget, call_serial: u64, ssrc: u32, now_ms: i64) bool {
            if (now_ms <= 0) {
                self.dropped +|= 1;
                return false;
            }
            var free: ?*Slot = null;
            var call_live: usize = 0;
            for (&self.slots) |*slot| {
                const expired = slot.used == 0 or (now_ms >= slot.started_ms and now_ms - slot.started_ms >= window_ms);
                if (slot.used != 0 and slot.ssrc == ssrc and slot.call_serial == call_serial) {
                    if (now_ms < slot.started_ms) {
                        self.dropped +|= 1;
                        return false;
                    }
                    if (now_ms - slot.started_ms >= window_ms) slot.* = .{ .call_serial = call_serial, .ssrc = ssrc, .started_ms = now_ms };
                    if (slot.used >= limit) {
                        self.dropped +|= 1;
                        return false;
                    }
                    slot.used += 1;
                    return true;
                }
                if (!expired and call_serial != 0 and slot.call_serial == call_serial) call_live += 1;
                if (free == null and expired) free = slot;
            }
            if (call_serial != 0 and call_live >= max_tracked_per_call) {
                self.dropped +|= 1;
                return false;
            }
            const slot = free orelse {
                self.dropped +|= 1;
                return false;
            };
            slot.* = .{ .call_serial = call_serial, .ssrc = ssrc, .started_ms = now_ms, .used = 1 };
            return true;
        }
    };
    pub fn parseRoutingActions(bytes: []const u8) !RoutingActions {
        if (bytes.len < 4 or bytes.len % 4 != 0) return error.InvalidIngress;
        var compound = @import("../proto/rtcp_compound.zig").parse(bytes);
        while (try compound.next()) |_| {}
        var result: RoutingActions = .{};
        var offset: usize = 0;
        while (offset < bytes.len) {
            const length = (@as(usize, std.mem.readInt(u16, bytes[offset + 2 ..][0..2], .big)) + 1) * 4;
            const packet = bytes[offset..][0..length];
            var effective = length;
            if (packet[0] & 0x20 != 0) {
                if (offset + length != bytes.len) return error.InvalidIngress;
                const padding = packet[length - 1];
                if (padding == 0 or padding > length - 4) return error.InvalidIngress;
                effective -= padding;
            }
            const body = packet[0..effective];
            const fmt = packet[0] & 0x1f;
            var actionable = false;
            if (packet[1] == 205 or packet[1] == 206) {
                if (effective < 12 or effective % 4 != 0) return error.InvalidIngress;
                const sender = std.mem.readInt(u32, body[4..8], .big);
                if (packet[1] == 206 and fmt == 1) {
                    if (effective != 12) return error.InvalidIngress;
                    try result.keyframe(std.mem.readInt(u32, body[8..12], .big), sender, false, 0);
                    actionable = true;
                } else if (packet[1] == 206 and fmt == 4) {
                    if (effective < 20 or (effective - 12) % 8 != 0 or std.mem.readInt(u32, body[8..12], .big) != 0) return error.InvalidIngress;
                    var entry: usize = 12;
                    while (entry < effective) : (entry += 8) {
                        for (body[entry + 5 ..][0..3]) |reserved| if (reserved != 0) return error.InvalidIngress;
                        try result.keyframe(std.mem.readInt(u32, body[entry..][0..4], .big), sender, true, body[entry + 4]);
                    }
                    actionable = true;
                } else if (packet[1] == 205 and fmt == 1) {
                    if (effective < 16 or (effective - 12) % 4 != 0) return error.InvalidIngress;
                    var scratch: [64]u16 = undefined;
                    const feedback = try rtcp_translate.parse(body, &scratch);
                    const nack = feedback.nack;
                    try result.nack(nack.media_ssrc, sender, nack.seqs);
                    actionable = true;
                }
            } else if (packet[1] == 204) {
                if (effective < 12) return error.InvalidIngress;
            } else if (packet[1] == 207) {
                if (effective < 8) return error.InvalidIngress;
                var blocks: @import("../proto/rtcp_xr.zig").BlockIterator = .{ .bytes = body[8..] };
                while (try blocks.next()) |_| {}
            }
            if (!actionable) {
                if (result.plain_count == result.plain.len) return error.InvalidIngress;
                result.plain[result.plain_count] = .{ .offset = offset, .len = length };
                result.plain_count += 1;
            }
            offset += length;
        }
        return result;
    }

    pub fn routingPublisherForFeedbackLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64, ssrc: u32) !routing.EndpointStamp {
        const requester = try domain.resolveWebrtcCanonicalLocked(scope, self, ordinal);
        if (requester.kind != .rtcp) return error.InvalidIngress;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        for (self.physical_ssrcs) |entry| if (entry.live and entry.ssrc == ssrc) {
            const row = self.physical_rows.get(entry.key) orelse return error.RouteDenied;
            _ = try domain.requireCurrentLocked(scope, row.identity.stamp);
            if (!std.meta.eql(entry.endpoint, row.identity.stamp.endpoint) or !std.meta.eql(row.identity.stamp.endpoint.call, requester.source.endpoint.call) or row.identity.stamp.offering_client.eql(requester.source.offering_client)) return error.RouteDenied;
            try domain.requireBridgeNegotiationLocked(scope, row.identity.reference, row.profile, row.kind_bits);
            return row.identity.stamp;
        };
        return error.RouteDenied;
    }

    fn routingActionLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64, index: usize) !RoutingAction {
        const source = try domain.resolveWebrtcCanonicalLocked(scope, self, ordinal);
        if (source.kind != .rtcp) return error.InvalidIngress;
        const parsed = try parseRoutingActions(source.bytes);
        if (index >= parsed.count) return error.InvalidIngress;
        return parsed.actions[index];
    }
    fn encodeNativeAction(action: *const RoutingAction, stream: u32, storage: []u8) ![]const u8 {
        return switch (action.kind) {
            .keyframe => try native_feedback.encodeKeyframeRequest(stream, storage),
            .nack => nack: {
                var seqs: [64]u32 = undefined;
                for (action.seqs[0..action.count], 0..) |seq, i| seqs[i] = seq;
                break :nack try native_feedback.encodeNack(stream, seqs[0..action.count], storage);
            },
        };
    }
    pub fn validateRoutingActionTargetLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64, index: usize, target: routing.EndpointStamp) !void {
        const source = try domain.resolveWebrtcCanonicalLocked(scope, self, ordinal);
        const action = try self.routingActionLocked(domain, scope, ordinal, index);
        const destination = try domain.requireCurrentLocked(scope, target);
        if (!std.meta.eql(target.endpoint.call, source.source.endpoint.call) or target.offering_client.eql(source.source.offering_client)) return error.RouteDenied;
        if (target.endpoint.leg == .native) {
            if (destination.stream_id != action.ssrc) return error.RouteDenied;
            var storage: [7 + 64 * 4]u8 = undefined;
            try domain.requireNativeFeedbackTargetLocked(scope, target, try encodeNativeAction(&action, destination.stream_id, &storage));
        } else {
            const actual = try self.routingPublisherForFeedbackLocked(domain, scope, ordinal, action.ssrc);
            if (!std.meta.eql(actual, target)) return error.RouteDenied;
        }
    }
    pub fn enqueueWebrtcFeedbackLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64, index: usize, target: routing.EndpointStamp) !RoutingAccepted {
        try self.validateRoutingActionTargetLocked(domain, scope, ordinal, index, target);
        const source = try domain.resolveWebrtcCanonicalLocked(scope, self, ordinal);
        const action = try self.routingActionLocked(domain, scope, ordinal, index);
        const destination = try domain.requireCurrentLocked(scope, target);
        if (target.endpoint.leg == .native) {
            var storage: [7 + 64 * 4]u8 = undefined;
            const feedback = try encodeNativeAction(&action, destination.stream_id, &storage);
            lockSpin(&self.mutex);
            defer self.mutex.unlock();
            if (action.kind == .keyframe and !self.fir_pli_ssrc_budget.allowForCall(source.source.endpoint.call.serial, action.ssrc, self.retransmitNow())) return error.FeedbackRateLimited;
            return self.enqueueWireBytesLocked(source.source, target, .rtcp, source.stream_id, feedback, .native_feedback);
        }
        var storage: [12 + 64 * 4]u8 = undefined;
        const wire = if (action.fir) wire: {
            @memset(storage[0..20], 0);
            storage[0] = 0x84;
            storage[1] = 206;
            std.mem.writeInt(u16, storage[2..4], 4, .big);
            std.mem.writeInt(u32, storage[4..8], action.sender, .big);
            std.mem.writeInt(u32, storage[12..16], action.ssrc, .big);
            storage[16] = action.fir_sequence;
            break :wire storage[0..20];
        } else switch (action.kind) {
            .keyframe => try rtcp_translate.buildKeyframeRequest(action.sender, action.ssrc, &storage),
            .nack => try rtcp_translate.buildNack(action.sender, action.ssrc, action.seqs[0..action.count], &storage),
        };
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (action.kind == .keyframe and !self.fir_pli_ssrc_budget.allowForCall(source.source.endpoint.call.serial, action.ssrc, self.retransmitNow())) return error.FeedbackRateLimited;
        return self.enqueueCanonicalBytesLocked(source.source, target, .rtcp, source.stream_id, wire);
    }
    fn retransmitNow(self: *MediaPlane) i64 {
        if (comptime @import("builtin").is_test) {
            const selected = self.test_retransmit_now.load(.acquire);
            if (selected > 0) {
                const next = self.test_retransmit_next.swap(0, .acq_rel);
                if (next > 0) self.test_retransmit_now.store(next, .release);
                return selected;
            }
        }
        return platform.monotonicMillisChecked() orelse 0;
    }
    /// Serve a cached retransmit only strictly before the recovery deadline
    /// (playout budget minus jitter); at/past it, drop and count it late.
    fn retransmitAllowedByRecovery(self: *MediaPlane, sent_ms: i64) bool {
        const age_ms = self.retransmitNow() -| sent_ms;
        return self.retransmit_recovery.decide(age_ms, 1) == .retransmit;
    }
    pub fn enqueueRoutingNackLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64, index: usize, publisher: routing.EndpointStamp) !routing.FanoutResult {
        try self.validateRoutingActionTargetLocked(domain, scope, ordinal, index, publisher);
        const requester = try domain.resolveWebrtcCanonicalLocked(scope, self, ordinal);
        const action = try self.routingActionLocked(domain, scope, ordinal, index);
        if (action.kind != .nack or publisher.endpoint.leg != .webrtc) return error.InvalidIngress;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const row = self.physical_rows.get(.{ .call = publisher.endpoint.call, .client = publisher.offering_client, .leg = .webrtc }).?;
        const target = self.physical_rows.get(.{ .call = requester.source.endpoint.call, .client = requester.source.offering_client, .leg = .webrtc }) orelse return error.EndpointUnavailable;
        _ = try domain.requireCurrentLocked(scope, target.identity.stamp);
        try domain.requireBridgeNegotiationLocked(scope, target.identity.reference, target.profile, target.kind_bits);
        var result = routing.FanoutResult{ .recognized = true };
        const nack_now = self.retransmitNow();
        for (action.seqs[0..action.count]) |seq| {
            const retained = row.physical_cache.lookupFreshPacket(action.ssrc, seq, nack_now) orelse {
                result.refused += 1;
                continue;
            };
            requirePhysicalRtpPacketPolicy(target, retained.bytes) catch |err| {
                result.refused += 1;
                result.last_refusal = err;
                continue;
            };
            _ = self.enqueueWireBytesWithDeadlineLocked(row.identity.stamp, requester.source, .rtp, row.identity.stream_id, retained.bytes, .canonical, retained.sent_ms) catch |err| {
                result.refused += 1;
                result.last_refusal = err;
                continue;
            };
            result.accepted += 1;
        }
        return result;
    }
    pub fn enqueueRoutingPlainLocked(self: *MediaPlane, domain: *routing.Domain, scope: *const routing.Locked, ordinal: u64, index: usize, target: routing.EndpointStamp) !RoutingAccepted {
        const source = try domain.resolveWebrtcCanonicalLocked(scope, self, ordinal);
        const parsed = try parseRoutingActions(source.bytes);
        if (index >= parsed.plain_count) return error.InvalidIngress;
        const destination = try domain.requireCurrentLocked(scope, target);
        if (target.endpoint.leg != .webrtc or !std.meta.eql(source.source.endpoint.call, target.endpoint.call) or source.source.offering_client.eql(target.offering_client)) return error.RouteDenied;
        const piece = parsed.plain[index];
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const row = self.physical_rows.get(.{ .call = target.endpoint.call, .client = target.offering_client, .leg = .webrtc }) orelse return error.EndpointUnavailable;
        if (!std.meta.eql(row.identity, destination)) return error.StaleCandidate;
        try domain.requireBridgeNegotiationLocked(scope, row.identity.reference, row.profile, row.kind_bits);
        return self.enqueueCanonicalBytesLocked(source.source, target, .rtcp, source.stream_id, source.bytes[piece.offset..][0..piece.len]);
    }

    fn noteRoutingIngressError(self: *MediaPlane, err: anyerror) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.routing_ingress_refused +|= 1;
        self.routing_last_ingress_error = err; // local diagnostic; never wire ordinal
    }
    fn noteRoutingIngressComplete(self: *MediaPlane) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.routing_ingress_completed +|= 1;
    }

    fn pumpLoop(self: *MediaPlane) void {
        lockSpin(&self.mutex);
        self.worker_id = std.Thread.getCurrentId();
        self.mutex.unlock();
        defer {
            lockSpin(&self.mutex);
            self.worker_id = null;
            self.mutex.unlock();
        }
        const physically_routed = self.routing_domain != null;
        if (physically_routed) self.enterRoutingPump() catch return;
        defer if (physically_routed) self.leaveRoutingPump();
        self.runtime.markEntered();
        defer self.runtime.markExited();
        var buf: [media_socket.max_datagram]u8 = undefined;
        while (!self.stop_flag.load(.acquire)) {
            // Drain BEFORE the pause boundary: a request arriving after the
            // boundary must retain its signal until the following wait. A
            // request arriving before it is observed by boundary itself.
            lockSpin(&self.mutex);
            if (self.pump_wake) |*wake| wake.drain();
            self.mutex.unlock();
            self.runtime.pause.boundary();
            if (self.stop_flag.load(.acquire)) break;
            if (@import("builtin").is_test) {
                // Test-only scheduling interleaving, outside every source gate;
                // this observer cannot publish, consume or authorize a row.
                lockSpin(&self.mutex);
                const observer = self.test_boundary_observer;
                self.mutex.unlock();
                if (observer) |actual| {
                    actual.reached.store(true, .release);
                    while (!actual.released.load(.acquire) and !self.stop_flag.load(.acquire)) std.Thread.yield() catch {};
                }
            }
            const sock = &(self.socket orelse return);
            var sent_rows: usize = 0;
            if (physically_routed) {
                while (sent_rows < routing_send_turn_rows and !self.stop_flag.load(.acquire)) {
                    _ = (self.drainOneRoutingEgress(sock) catch break) orelse break;
                    sent_rows += 1;
                }
            } else self.drainQueuedRtcp(sock);
            if (@import("builtin").is_test) {
                const previous = self.test_max_send_turn.load(.monotonic);
                if (sent_rows > previous) self.test_max_send_turn.store(sent_rows, .release);
            }
            if (self.stop_flag.load(.acquire)) break;
            // Full turns revisit the pause boundary even if producers continue.
            // Check UDP readiness without sleeping while FIFO work remains.
            lockSpin(&self.mutex);
            var pending = false;
            if (self.routing_egress) |queue| {
                lockSpin(&queue.mutex);
                pending = queue.len != 0;
                queue.mutex.unlock();
            }
            self.mutex.unlock();
            const wait_ms: u32 = if (pending) 0 else sock.recv_timeout_ms;
            if (@import("builtin").is_test and wait_ms != 0) _ = self.test_waits.fetchAdd(1, .release);
            const ready = self.pump_wake.?.wait(sock.fd, wait_ms) catch {
                if (@import("builtin").is_test) _ = self.test_readiness_failures.fetchAdd(1, .release);
                self.failPumpReadiness();
                break;
            };
            if (!ready.media) continue;
            // Local poll policy only: the inherited socket and DTO stay exact.
            var receive_view = sock.*;
            receive_view.recv_timeout_ms = 0;
            const got = receive_view.recvFrom(&buf) orelse {
                if (!physically_routed) self.drainQueuedRtcp(sock);
                continue;
            }; // timeout/idle
            if (physically_routed) {
                if (got.data.len == 0 or got.data.len > self.max_frame_bytes) continue;
                // DTLS content types also satisfy the broad STUN top-bit test.
                // Route them first so a real Finished record reaches its terminator.
                if (got.data[0] >= 20 and got.data[0] <= 63) {
                    self.handleRoutingDtls(sock, got.from, got.data) catch |err| {
                        self.noteRoutingIngressError(err);
                        continue;
                    };
                    self.noteRoutingIngressComplete();
                } else if (MediaSocket.isStun(got.data[0])) {
                    self.handleRoutingStun(sock, got.from, got.data) catch |err| {
                        self.noteRoutingIngressError(err);
                        continue;
                    };
                    self.noteRoutingIngressComplete();
                } else {
                    _ = self.handleRoutingMedia(got.from, got.data) catch |err| {
                        self.noteRoutingIngressError(err);
                        continue;
                    };
                    self.noteRoutingIngressComplete();
                }
                continue;
            }
            if (got.data.len == 0) continue;
            if (got.data.len > self.max_frame_bytes) continue;
            // RFC 7983 demultiplexing: DTLS records carry a content-type byte in
            // 20..=63. Only taken when DTLS-SRTP is enabled, so the STUN/RTP
            // paths below are byte-identical when off.
            if (self.dtls_enabled and got.data[0] >= 20 and got.data[0] <= 63) {
                self.handleDtls(sock, got.from, got.data);
                continue;
            }
            if (MediaSocket.isStun(got.data[0])) {
                lockSpin(&self.mutex);
                const resp = self.transport.handleStunBinding(self.allocator, got.data, got.from) catch null;
                self.mutex.unlock();
                if (resp) |r| {
                    defer self.allocator.free(r);
                    sock.sendTo(got.from, r);
                }
            } else {
                // Media: require RTP/RTCP framing (version 2 in the top two bits,
                // min header) so the port is not an open UDP reflector.
                if (got.data.len < rtp_profile.header_len or (got.data[0] & 0xC0) != 0x80) continue;
                const b1 = got.data[1];
                if (isRtcp(b1)) {
                    // RTCP: decrypt from a DTLS peer FIRST, then terminate a NACK
                    // or relay. The Generic-NACK media SSRC + FCI live past the
                    // clear SRTCP header (byte 8+), so they are ciphertext until
                    // decrypted — reading them raw only works for a plaintext peer.
                    self.handleRtcp(sock, got.from, got.data);
                } else {
                    var ssrc: u32 = 0;
                    var seq: ?u16 = null;
                    if (rtp_profile.decodeHeader(got.data)) |dh| {
                        ssrc = dh.header.ssrc;
                        seq = dh.header.sequence;
                    } else |_| {}
                    self.relay(&sock.*, got.from, got.data, ssrc, seq);
                }
            }
        }
    }

    /// Readiness failed after every preceding operation released its pins.
    /// Fence admission atomically with the source gate, then settle accepted
    /// unattempted rows without crypto, network I/O or new Domain authority.
    /// The actual worker exits normally; its lifecycle owner still owns join.
    fn failPumpReadiness(self: *MediaPlane) void {
        if (self.routing_domain) |domain| {
            const Cut = struct {
                fn run(_: *routing.Locked, owner: *MediaPlane) error{}!void {
                    owner.failPumpReadinessSource();
                }
            };
            // Readiness-only boundary: this worker already released every
            // ingress/egress pin. Join aggregate offer validate/commit exclusion.
            domain.withLocked(self, Cut.run) catch {
                // Closing/exhaustion is reported only after the Domain mutex
                // barrier. Earlier cuts have finished and future ordinary
                // publication is forbidden; failure still fences/settles when
                // no new scope serial is available. Not a general fallback.
                self.failPumpReadinessSource();
            };
        } else self.failPumpReadinessSource();
        // Cancel racing pause only AFTER Domain and Plane exclusion release.
        self.runtime.wakeForStop();
    }
    fn failPumpReadinessSource(self: *MediaPlane) void {
        lockSpin(&self.mutex);
        std.debug.assert(self.worker_id == std.Thread.getCurrentId() and self.routing_inbound == null);
        self.pump_failed.store(true, .release);
        self.stop_flag.store(true, .release);
        if (self.routing_egress) |queue| {
            while (true) {
                lockSpin(&queue.mutex);
                std.debug.assert(queue.pump_id == std.Thread.getCurrentId() and queue.inflight == null and !queue.poisoned);
                if (queue.len == 0) {
                    queue.mutex.unlock();
                    break;
                }
                const ordinal = queue.rows[queue.head].ordinal;
                queue.inflight = ordinal;
                queue.mutex.unlock();
                self.finishRoutingEgressAttempt(queue, ordinal, .source_error);
            }
        }
        lockSpin(&self.rtcp_out_mutex);
        while (self.rtcp_out_len != 0) {
            std.crypto.secureZero(u8, &self.rtcp_out[self.rtcp_out_head].bytes);
            self.rtcp_out[self.rtcp_out_head].len = 0;
            self.rtcp_out_head = (self.rtcp_out_head + 1) % rtcp_egress_queue_cap;
            self.rtcp_out_len -= 1;
        }
        self.rtcp_out_mutex.unlock();
        self.mutex.unlock();
    }

    /// Drain off-thread RTCP egress on the pump thread. This is the only place
    /// queued RTCP may touch the DTLS-SRTP crypto hub.
    fn drainQueuedRtcp(self: *MediaPlane, sock: *MediaSocket) void {
        while (true) {
            var item: QueuedRtcp = undefined;
            lockSpin(&self.rtcp_out_mutex);
            if (self.rtcp_out_len == 0) {
                self.rtcp_out_mutex.unlock();
                return;
            }
            item = self.rtcp_out[self.rtcp_out_head];
            self.rtcp_out_head = (self.rtcp_out_head + 1) % rtcp_egress_queue_cap;
            self.rtcp_out_len -= 1;
            self.rtcp_out_mutex.unlock();

            self.sendCanonicalRtcpTo(sock, item.dest, item.bytes[0..item.len]);
        }
    }

    /// Pump-thread-only send of canonical RTCP to one destination. DTLS peers are
    /// protected as SRTCP; group-key/plain peers receive the canonical packet.
    fn sendCanonicalRtcpTo(self: *MediaPlane, sock: *MediaSocket, dest: TransportAddress, canonical: []const u8) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.sendCanonicalRtcpToLocked(sock, dest, canonical);
    }

    fn sendCanonicalRtcpToLocked(self: *MediaPlane, sock: *MediaSocket, dest: TransportAddress, canonical: []const u8) void {
        var enc_buf: [media_socket.max_datagram + sfu_srtp.rtcp_overhead]u8 = undefined;
        switch (self.dtlsStateLocked(dest)) {
            .not_dtls => sock.sendTo(dest, canonical),
            .unavailable => {},
            .ready => if (self.srtp_hub.protectRtcp(dest, canonical, &enc_buf)) |wire| {
                sock.sendTo(dest, wire);
            },
        }
    }

    /// Drive one DTLS record datagram through the per-peer terminator and send
    /// any response flight back to `from`. Terminator state is touched only by
    /// this (pump) thread. Sized for DTLS 1.3 PQ hybrid handshake flights.
    fn handleDtls(self: *MediaPlane, sock: *MediaSocket, from: TransportAddress, data: []const u8) void {
        var out: [dtls13_server.flight_cap]u8 = undefined;
        const now = platform.monotonicMillis();
        // RFC 8122: bind this peer's signaled fingerprint (if any) into the
        // terminator before the handshake can complete, so an unverified
        // certificate fails closed. Idempotent; no-op until ICE binds the peer.
        self.bindDtlsFingerprintFor(from);
        // Version dispatch: a peer the 1.3 engine already owns, or a fresh
        // ClientHello offering DTLS 1.3 (supported_versions), routes to the 1.3
        // engine; everything else stays on Increment 1's DTLS 1.2 path.
        if (self.dtls13) |t13| {
            if (t13.owns(from) or dtls13_server.offersDtls13(data)) {
                if (t13.handleDatagram(from, data, now, &out)) |resp| sock.sendTo(from, resp);
                return;
            }
        }
        const term = self.dtls orelse return;
        if (term.handleDatagram(from, data, now, &out)) |resp| {
            sock.sendTo(from, resp);
        }
    }

    /// The daemon's DTLS `a=fingerprint` line (SHA-256), copied into `out`, for
    /// the signaling layer to advertise (Increment 3). Null when DTLS-SRTP is
    /// disabled/down. Reads the inline snapshot taken at `start` — never
    /// dereferences the mutable terminator pointer, so it is UAF-safe from any
    /// thread even racing teardown (worst case: a stale-but-valid line or null).
    pub fn dtlsFingerprint(self: *const MediaPlane, out: []u8) ?[]const u8 {
        const n = self.dtls_fingerprint_len;
        if (n == 0 or out.len < n) return null;
        @memcpy(out[0..n], self.dtls_fingerprint_buf[0..n]);
        return out[0..n];
    }

    /// A transport address's DTLS-SRTP status for the SFU crypto path.
    const DtlsState = enum {
        /// Not a DTLS-SRTP peer (DTLS off, or not an established DTLS session):
        /// the group-key/native plaintext path applies (byte-identical off).
        not_dtls,
        /// An established DTLS-SRTP peer with a live crypto context.
        ready,
        /// A DTLS-SRTP peer whose context could not be installed (table full):
        /// its media must be DROPPED, never forwarded in the clear.
        unavailable,
    };

    /// Resolve `addr`'s DTLS-SRTP crypto status, reconciling the hub against the
    /// terminator each call (pump-thread-only): a departed/rekeyed session is
    /// evicted, a live one is (re)installed. Always re-reading the terminator is
    /// what re-keys a re-handshake at the same address and keeps a stale key from
    /// silently blackholing a peer.
    fn dtlsState(self: *MediaPlane, addr: TransportAddress) DtlsState {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.dtlsStateLocked(addr);
    }

    /// Registry lock precedes fingerprint lock. A denied export never destroys
    /// accepted replay authority: reapproval with the same key must retain it.
    fn dtlsStateLocked(self: *MediaPlane, addr: TransportAddress) DtlsState {
        const expected = self.bindDtlsFingerprintForLocked(addr);
        if (self.dtls13) |term| {
            if (term.owns(addr)) {
                const profile = term.srtpProfile(addr) orelse return .unavailable;
                if (!@import("../proto/dtls_srtp.zig").isSupportedProfile(profile)) return .unavailable;
                const keys = term.exportedKeys(addr) orelse return .unavailable;
                return if (self.srtp_hub.noteEstablished(addr, keys)) .ready else .unavailable;
            }
        }
        if (self.dtls) |term| {
            if (term.owns(addr)) {
                const profile = term.srtpProfile(addr) orelse return .unavailable;
                if (!@import("../proto/dtls_srtp.zig").isSupportedProfile(profile)) return .unavailable;
                const keys = term.exportedKeys(addr) orelse return .unavailable;
                return if (self.srtp_hub.noteEstablished(addr, keys)) .ready else .unavailable;
            }
            if (term.verify_bindings.exhausted or term.verify_bindings.expectedFor(addr) != null) return .unavailable;
        }
        if (self.dtls13) |term| if (term.verify_bindings.exhausted or term.verify_bindings.expectedFor(addr) != null) return .unavailable;
        return if (expected) .unavailable else .not_dtls;
    }

    /// Actual routing selector exposed ONLY to in-module crypto fixture callers.
    /// Production cannot manufacture a routing verdict through this test seam.
    pub fn testOnlyDtlsDisposition(self: *MediaPlane, addr: TransportAddress) DtlsState {
        if (!@import("builtin").is_test) @compileError("test-only media dispatch fixture");
        return self.dtlsState(addr);
    }

    /// Fixture invokes the actual relay/feedback paths; it cannot set a
    /// production verdict. The supplied material only constructs/authenticates
    /// packet bytes; the independently owned terminator still decides routing.
    /// A genuine mutual-DTLS test driver lends its already-established actual
    /// terminator for this lexical worker lifetime. The real clientFinished
    /// datagram must install the association through handleRoutingDtls; neither
    /// the supplied material nor this fixture can set a verification verdict.
    pub fn testOnlyPhysicalCacheOom(term: *dtls_server.Terminator, peer: *MediaSocket, expected_fp: [peer_verify.digest_len]u8, client_finished: []const u8, material: sfu_srtp.ExportedKeys) !void {
        return testOnlyPhysicalCacheOomIndex(term, peer, expected_fp, client_finished, material, 0);
    }
    pub fn testOnlyPhysicalCacheOomIndex(term: *dtls_server.Terminator, peer: *MediaSocket, expected_fp: [peer_verify.digest_len]u8, client_finished: []const u8, material: sfu_srtp.ExportedKeys, fault_index: usize) !void {
        if (!@import("builtin").is_test) @compileError("test-only authentic physical SRTP cache OOM fixture");
        const address = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try peer.localPort());
        const authentic = term.exportedKeys(address) orelse return error.TestUnexpectedResult;
        try testing.expectEqualDeep(material, authentic);
        try testing.expect(term.peerVerified(address));
        var fail = testing.FailingAllocator.init(testing.allocator, .{});
        var fixture = try PhysicalIceFixture.init(&fail);
        fixture.owner.dtls_enabled = true;
        fixture.owner.dtls = term;
        defer {
            // The borrowed terminator remains alive until actual thread join.
            fixture.owner.requestStopAndWake();
            fixture.owner.joinLegacyAfterStop() catch unreachable;
            fixture.owner.dtls = null;
            fixture.deinit();
        }
        const channel = "#cache-oom-proof";
        var source: PhysicalOfferedPeerTest = undefined;
        {
            const offers = try fixture.domain.prepareOffers(channel, .{ .shard = 0, .slot = 0, .gen = 0 }, &.{.{ .leg = .webrtc, .mode = .dtls_required }});
            defer offers.deinit();
            const candidate = try fixture.owner.prepareOffer(fixture.domain, offers, channel, webrtcCandidateTestProfile(), 1, expected_fp);
            defer candidate.deinit();
            const bridge = try fixture.domain.preparePhysicalBridge(offers, channel, null, candidate);
            defer bridge.deinit();
            const preview = candidate.preview();
            source = .{ .key = .{ .call = preview.identity.stamp.endpoint.call, .client = preview.identity.stamp.offering_client, .leg = .webrtc }, .creds = .{ .ufrag = preview.ufrag.*, .pwd = preview.pwd.* } };
            const Publish = struct {
                fixture: *PhysicalIceFixture,
                offers: *routing.PreparedOffers,
                candidate: *PreparedWebrtcOffer,
                bridge: *routing.PreparedPhysicalBridge,
                fn run(scope: *routing.Locked, ctx: @This()) !void {
                    try ctx.offers.validateLocked(ctx.fixture.domain, scope);
                    try ctx.candidate.validateLocked(ctx.fixture.domain, scope, ctx.offers);
                    try ctx.bridge.validateLocked(ctx.fixture.domain, scope, ctx.offers, null, ctx.candidate);
                    ctx.candidate.commitLocked(ctx.fixture.domain, scope);
                    ctx.bridge.commitLocked(ctx.fixture.domain, scope);
                    ctx.offers.commitLocked(ctx.fixture.domain, scope);
                }
            };
            try fixture.domain.withLocked(Publish{ .fixture = &fixture, .offers = offers, .candidate = candidate, .bridge = bridge }, Publish.run);
        }
        defer std.crypto.secureZero(u8, &source.creds.pwd);
        var target = try offerPhysicalGroupBridgeTest(&fixture, channel, .{ .shard = 0, .slot = 1, .gen = 0 });
        defer std.crypto.secureZero(u8, &target.creds.pwd);
        var receiver = try MediaSocket.bind(loopback_be, 0);
        defer receiver.deinit();
        receiver.setRecvTimeoutMs(900);
        peer.setRecvTimeoutMs(900);
        const destination = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, fixture.owner.port);
        try fixture.owner.startPreparedLegacyWorker();
        try bindPhysicalGroupPeerTest(peer, destination, &source.creds, 0xa1);
        try bindPhysicalGroupPeerTest(&receiver, destination, &target.creds, 0xa2);
        peer.sendTo(destination, client_finished);
        var response_buf: [2048]u8 = undefined;
        _ = peer.recvFrom(&response_buf) orelse return error.TestUnexpectedResult;
        const first_pause = try fixture.paused(1);
        var first_paused = true;
        defer if (first_paused) fixture.owner.resumePaused(first_pause) catch unreachable;
        try testing.expect(fixture.owner.srtp_hub.peerMaterialMatches(address, material));
        const clock_before = fixture.owner.srtp_hub.clock;
        var clear_storage: [128]u8 = undefined;
        const canonical = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 59, .timestamp = 480, .ssrc = 10001 }, .payload = "actual-mutual-SRTP-cache-retry" }, &clear_storage);
        var encrypted_storage: [256]u8 = undefined;
        const keys = @import("../proto/srtp.zig").deriveSessionKeys(material.clientMaster(), material.clientSalt());
        const encrypted = try @import("../proto/srtp.zig").protect(keys, 0, canonical, &encrypted_storage);
        fail.fail_index = fail.alloc_index + fault_index; // exact NEW cache allocation boundary
        peer.sendTo(destination, encrypted);
        try fixture.owner.resumePaused(first_pause);
        first_paused = false;
        try testing.expect(receiver.recvFrom(&response_buf) == null);
        const second_pause = try fixture.paused(2);
        var second_paused = true;
        defer if (second_paused) fixture.owner.resumePaused(second_pause) catch unreachable;
        fail.fail_index = std.math.maxInt(usize);
        // Independent grounding precedes the intended replay/custody oracle.
        try testing.expect(fail.has_induced_failure);
        try testing.expectEqual(error.OutOfMemory, fixture.owner.routing_last_ingress_error.?);
        try testing.expect(fixture.owner.routing_inbound == null);
        try testing.expectEqual(@as(usize, 0), fixture.owner.routing_egress.?.len);
        const clock_after_failed_cache = fixture.owner.srtp_hub.clock;
        try fixture.owner.resumePaused(second_pause);
        second_paused = false;
        peer.sendTo(destination, encrypted); // identical authentic packet, no reset
        const retried = receiver.recvFrom(&response_buf) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, canonical, retried.data);
        try testing.expectEqual(clock_before, clock_after_failed_cache);
        peer.sendTo(destination, encrypted);
        try testing.expect(receiver.recvFrom(&response_buf) == null); // accepted retry now consumes replay once
    }
    pub fn testOnlyPacketPath(self: *MediaPlane, addr: TransportAddress, material: sfu_srtp.ExportedKeys, rtcp: bool, sequence: u16, expect_delivery: bool) !void {
        if (!@import("builtin").is_test) @compileError("test-only actual media packet fixture");
        var socket = try MediaSocket.bind(loopback_be, 0);
        defer socket.deinit();
        var receiver = try MediaSocket.bind(loopback_be, 0);
        defer receiver.deinit();
        receiver.setRecvTimeoutMs(1000);
        const dest = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try receiver.localPort());
        var prng = std.Random.DefaultPrng.init(0xACE);
        _ = try self.transport.allocate("#packet-proof", "source", prng.random());
        defer self.transport.remove("#packet-proof", "source");
        _ = try self.transport.allocate("#packet-proof", "recipient", prng.random());
        defer self.transport.remove("#packet-proof", "recipient");
        try testing.expect(self.transport.bindRemote("#packet-proof", "source", addr));
        try testing.expect(self.transport.bindRemote("#packet-proof", "recipient", dest));
        const Probe = struct {
            calls: usize = 0,
            fn rtp(ctx: *anyopaque, _: []const u8, _: []const u8, _: bool) void {
                const p: *@This() = @ptrCast(@alignCast(ctx));
                p.calls += 1;
            }
            fn feedback(ctx: *anyopaque, _: []const u8, _: []const u8) bool {
                const p: *@This() = @ptrCast(@alignCast(ctx));
                p.calls += 1;
                return false;
            }
        };
        var probe: Probe = .{};
        const prior_cross = self.cross;
        self.cross = .{ .ctx = &probe, .on_rtp_frame = Probe.rtp, .on_rtcp_feedback = Probe.feedback };
        defer self.cross = prior_cross;
        var packet: [28]u8 = @splat(0);
        packet[0] = 0x80;
        packet[1] = if (rtcp) 200 else 96;
        std.mem.writeInt(u16, packet[2..4], if (rtcp) 6 else sequence, .big);
        if (rtcp) std.mem.writeInt(u32, packet[4..8], 991, .big) else std.mem.writeInt(u32, packet[8..12], 991, .big);
        const canonical: []const u8 = if (rtcp) &packet else packet[0..16];
        const inbound = srtp.deriveSessionKeys(material.clientMaster(), material.clientSalt());
        var protected: [128]u8 = undefined;
        const wire = if (rtcp) try srtcp.protect(inbound, sequence, canonical, &protected) else try srtp.protect(inbound, 0, canonical, &protected);
        if (rtcp) self.handleRtcp(&socket, addr, wire) else self.relay(&socket, addr, wire, 991, sequence);
        var received: [128]u8 = undefined;
        if (expect_delivery) {
            const got = receiver.recvFrom(&received) orelse return error.TestUnexpectedResult;
            try testing.expectEqualSlices(u8, canonical, got.data);
            try testing.expectEqual(@as(usize, 1), probe.calls);
        } else {
            try testing.expect(!try receiver.testOnlyReadableNow());
            try testing.expectEqual(@as(usize, 0), probe.calls);
            // Also exercise attempted cleartext ingress after the same denial.
            if (rtcp) self.handleRtcp(&socket, addr, canonical) else self.relay(&socket, addr, canonical, 991, sequence);
            try testing.expect(!try receiver.testOnlyReadableNow());
            try testing.expectEqual(@as(usize, 0), probe.calls);
        }
    }

    pub fn testOnlyEncryptedEgressPaths(self: *MediaPlane, peer: *MediaSocket, material: sfu_srtp.ExportedKeys, sequence: u16, expect_delivery: bool) !void {
        if (!@import("builtin").is_test) @compileError("test-only actual media egress fixture");
        var socket = try MediaSocket.bind(loopback_be, 0);
        defer socket.deinit();
        const addr = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try peer.localPort());
        const source = try TransportAddress.fromBytes(&.{ 127, 0, 0, 2 }, 9911);
        var prng = std.Random.DefaultPrng.init(0xEC);
        _ = try self.transport.allocate("#egress-proof", "source", prng.random());
        defer self.transport.remove("#egress-proof", "source");
        _ = try self.transport.allocate("#egress-proof", "recipient", prng.random());
        defer self.transport.remove("#egress-proof", "recipient");
        try testing.expect(self.transport.bindRemote("#egress-proof", "source", source));
        try testing.expect(self.transport.bindRemote("#egress-proof", "recipient", addr));
        var rtp: [16]u8 = @splat(0);
        rtp[0] = 0x80;
        rtp[1] = 96;
        std.mem.writeInt(u16, rtp[2..4], sequence, .big);
        std.mem.writeInt(u32, rtp[8..12], 991, .big);
        var report: [28]u8 = @splat(0);
        report[0] = 0x80;
        report[1] = 200;
        std.mem.writeInt(u16, report[2..4], 6, .big);
        std.mem.writeInt(u32, report[4..8], 991, .big);
        const outbound = srtp.deriveSessionKeys(material.serverMaster(), material.serverSalt());
        const Oracle = struct {
            fn receive(client: *MediaSocket, keys: @import("../proto/srtp.zig").SessionKeys, canonical: []const u8, rtcp: bool, delivery: bool) !void {
                if (!delivery) {
                    try testing.expect(!try client.testOnlyReadableNow());
                    return;
                }
                var wire: [128]u8 = undefined;
                var plain: [128]u8 = undefined;
                const got = client.recvFrom(&wire) orelse return error.TestUnexpectedResult;
                try testing.expect(got.data.len > canonical.len);
                const recovered = if (rtcp) try @import("../proto/srtcp.zig").unprotect(keys, got.data, &plain) else try @import("../proto/srtp.zig").unprotect(keys, 0, got.data, &plain);
                try testing.expectEqualSlices(u8, canonical, recovered);
            }
        };
        peer.setRecvTimeoutMs(1000);
        self.relay(&socket, source, &rtp, 991, sequence);
        try Oracle.receive(peer, outbound, &rtp, false, expect_delivery);
        self.forwardRtcp(&socket, source, &report);
        try Oracle.receive(peer, outbound, &report, true, expect_delivery);
        // A not-yet-forwarded packet in the actual source cache is requested by
        // canonical NACK. A previously emitted nonce must not be reused.
        const nack_sequence = try std.math.add(u16, sequence, 1);
        std.mem.writeInt(u16, rtp[2..4], nack_sequence, .big);
        var ignored: [0]TransportAddress = .{};
        _ = self.transport.forwardFromSource(source, &rtp, 991, nack_sequence, &ignored);
        var fci: [4]u8 = @splat(0);
        std.mem.writeInt(u16, fci[0..2], nack_sequence, .big);
        self.handleNack(&socket, addr, 991, &fci);
        try Oracle.receive(peer, outbound, &rtp, false, expect_delivery);
        if (expect_delivery) {
            self.handleNack(&socket, addr, 991, &fci);
            try Oracle.receive(peer, outbound, &rtp, false, false);
        }
        // Queue through the real off-pump interface, then drain on this sole
        // fixture pump owner; the shared queue lock is dropped before registry.
        const old_socket = self.socket;
        self.socket = socket;
        defer self.socket = old_socket;
        self.sendRtcpTo(addr, &report);
        try testing.expectEqual(@as(usize, 1), self.rtcp_out_len);
        self.drainQueuedRtcp(&socket);
        try Oracle.receive(peer, outbound, &report, true, expect_delivery);
        try testing.expectEqual(@as(usize, 0), self.rtcp_out_len);
    }

    /// Composite "channel\x00participant" key for the offered-fingerprint map,
    /// written into `buf`. Returns null when it overflows `buf`.
    fn fpKey(buf: []u8, channel: []const u8, participant: []const u8) ?[]const u8 {
        if (channel.len + 1 + participant.len > buf.len) return null;
        @memcpy(buf[0..channel.len], channel);
        buf[channel.len] = 0;
        @memcpy(buf[channel.len + 1 ..][0..participant.len], participant);
        return buf[0 .. channel.len + 1 + participant.len];
    }

    /// Store the RFC 8122 fingerprint a participant signaled in its MEDIA OFFER /
    /// ANSWER (SHA-256 of the certificate it will present). The pump binds this
    /// into the DTLS terminator by resolved peer address once the peer's DTLS
    /// records arrive, so the handshake fails closed on a mismatch. Idempotent.
    pub fn bindOfferedFingerprint(self: *MediaPlane, channel: []const u8, participant: []const u8, digest: [peer_verify.digest_len]u8) !void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.pump_failed.load(.acquire)) return error.Stopped;
        var kb: [256]u8 = undefined;
        const k = fpKey(&kb, channel, participant) orelse return error.NameTooLong;
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        const gop = try self.offered_fps.getOrPut(self.allocator, k);
        if (!gop.found_existing) {
            gop.key_ptr.* = self.allocator.dupe(u8, k) catch |e| {
                _ = self.offered_fps.remove(k);
                return e;
            };
        }
        gop.value_ptr.* = digest;
    }

    /// Drop a participant's offered fingerprint (MEDIA LEAVE / disconnect).
    pub fn dropOfferedFingerprint(self: *MediaPlane, channel: []const u8, participant: []const u8) void {
        var kb: [256]u8 = undefined;
        const k = fpKey(&kb, channel, participant) orelse return;
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        if (self.offered_fps.fetchRemove(k)) |kv| self.allocator.free(kv.key);
    }

    /// Test/introspection: whether a fingerprint is currently bound for a
    /// participant (does not touch the terminator).
    pub fn hasOfferedFingerprint(self: *MediaPlane, channel: []const u8, participant: []const u8) bool {
        var kb: [256]u8 = undefined;
        const k = fpKey(&kb, channel, participant) orelse return false;
        lockSpin(&self.fp_mutex);
        defer self.fp_mutex.unlock();
        return self.offered_fps.contains(k);
    }

    /// Bind the offered fingerprint for the peer at `from` (if any) into the DTLS
    /// terminator(s) by address, so the handshake-completion path can fail closed
    /// on a certificate mismatch. Runs on the pump thread (sole terminator owner)
    /// and resolves `from`→participant via the ICE-bound transport index, so it is
    /// a no-op until the peer's ICE check has bound its address. Idempotent.
    fn bindDtlsFingerprintFor(self: *MediaPlane, from: TransportAddress) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        _ = self.bindDtlsFingerprintForLocked(from);
    }

    fn bindDtlsFingerprintForLocked(self: *MediaPlane, from: TransportAddress) bool {
        const key = self.transport.compositeForSource(from) orelse return false;
        lockSpin(&self.fp_mutex);
        const digest = self.offered_fps.get(key);
        self.fp_mutex.unlock();
        if (digest) |d| {
            if (self.dtls13) |term| term.bindExpectedFingerprint(from, d);
            if (self.dtls) |term| term.bindExpectedFingerprint(from, d);
            return true;
        }
        return false;
    }

    /// Selectively forward an RTP `packet` (from `source`) to the other call
    /// participants; meter + cache it for NACK; bridge to native members.
    ///
    /// DTLS-SRTP is layered on top: a packet from a DTLS peer is decrypted once
    /// under that peer's inbound key (auth-fail/replay ⇒ dropped, never
    /// forwarded), and the plaintext "canonical" packet is what feeds the forward
    /// decision, the NACK cache, the native bridge, and each group-key recipient.
    /// A recipient that is itself a DTLS peer gets the canonical packet
    /// re-encrypted under its OWN outbound key. When DTLS-SRTP is off (or no
    /// address on the call is a DTLS peer) the canonical packet IS the input, so
    /// this path is byte-identical to the pre-DTLS relay.
    fn relay(self: *MediaPlane, sock: *MediaSocket, source: TransportAddress, packet: []const u8, ssrc: u32, seq: ?u16) void {
        var plain_buf: [media_socket.max_datagram]u8 = undefined;
        var canonical: []const u8 = packet;
        var targets: [media_transport.max_forward]TransportAddress = undefined;
        var chanbuf: [256]u8 = undefined;
        var chanlen: usize = 0;
        var partbuf: [64]u8 = undefined;
        var partlen: usize = 0;
        lockSpin(&self.mutex);
        switch (self.dtlsStateLocked(source)) {
            .not_dtls => {}, // plaintext source: canonical IS the input packet
            .unavailable => {
                self.mutex.unlock();
                return; // DTLS source with no context ⇒ drop (fail-closed)
            },
            // Inbound is SRTP under the source's key (the hub reads ssrc/seq from
            // the packet's own header). Drop on auth/replay/ownership failure.
            .ready => canonical = self.srtp_hub.unprotectRtp(source, packet, &plain_buf) orelse {
                self.mutex.unlock();
                return;
            },
        }
        var cursor = self.transport.beginForwardFromSource(source, canonical, ssrc, seq);
        // Copy the source's channel out under the lock so the cross-leg sink can
        // use it after we unlock (the composite key may be freed).
        if (self.transport.channelForSource(source)) |chan| {
            if (chan.len <= chanbuf.len) {
                @memcpy(chanbuf[0..chan.len], chan);
                chanlen = chan.len;
            }
        }
        // Tap identity, copied only when a tap is installed (null-tap path
        // pays one null check under this already-held lock).
        const tap = self.media_tap;
        if (tap != null) {
            if (self.transport.compositeForSource(source)) |composite| {
                if (std.mem.indexOfScalar(u8, composite, 0)) |sep| {
                    const part = composite[sep + 1 ..];
                    partlen = @min(part.len, partbuf.len);
                    @memcpy(partbuf[0..partlen], part[0..partlen]);
                }
            }
        }
        var sent_any = false;
        var enc_buf: [media_socket.max_datagram + sfu_srtp.rtp_overhead]u8 = undefined;
        if (cursor) |*traversal| {
            while (true) {
                const n = traversal.nextChunk(&targets);
                if (n == 0) break;
                for (targets[0..n]) |dst| {
                    switch (self.dtlsStateLocked(dst)) {
                        .not_dtls => {
                            sock.sendTo(dst, canonical);
                            sent_any = true;
                        },
                        .unavailable => {},
                        .ready => if (self.srtp_hub.protectRtp(dst, canonical, &enc_buf)) |wire| {
                            sock.sendTo(dst, wire);
                            sent_any = true;
                        },
                    }
                }
            }
        }
        self.mutex.unlock();

        // Bridge the same (plaintext) RTP frame to any native members.
        var bridged = false;
        if (chanlen != 0) {
            if (self.cross) |sink| {
                sink.onRtpFrame(chanbuf[0..chanlen], canonical, false);
                bridged = true;
            }
        }

        // Single post-authentication tap point for the legacy WebRTC leg:
        // SRTP auth/replay already passed above (or the source is a plain
        // group-key peer), the source was admitted by
        // `beginForwardFromSource`, and at least one recipient (WebRTC or
        // bridged-native) actually got the packet. Fires once per inbound
        // packet, on this pump thread, with `mutex` released.
        if (tap) |active_tap| {
            if (sent_any or bridged) emitTapRtp(active_tap, chanbuf[0..chanlen], partbuf[0..partlen], canonical);
        }
    }

    /// Handle one inbound RTCP `packet` (from `source`): decrypt it if the source
    /// is a DTLS-SRTP peer (drop on auth failure), then either terminate a
    /// Generic NACK locally from the retransmit cache or relay it to the other
    /// participants, or translate it to native feedback for a native publisher.
    /// Decrypting FIRST is what makes feedback work for DTLS peers (the media
    /// SSRC + FCI are SRTCP-encrypted on the wire).
    fn handleRtcp(self: *MediaPlane, sock: *MediaSocket, source: TransportAddress, packet: []const u8) void {
        var plain_buf: [media_socket.max_datagram]u8 = undefined;
        var canonical: []const u8 = packet;
        var chanbuf: [256]u8 = undefined;
        var chanlen: usize = 0;
        lockSpin(&self.mutex);
        switch (self.dtlsStateLocked(source)) {
            .not_dtls => {},
            .unavailable => {
                self.mutex.unlock();
                return; // DTLS source with no context ⇒ drop
            },
            .ready => canonical = self.srtp_hub.unprotectRtcp(source, packet, &plain_buf) orelse {
                self.mutex.unlock();
                return;
            },
        }
        if (self.transport.channelForSource(source)) |chan| {
            if (chan.len <= chanbuf.len) {
                @memcpy(chanbuf[0..chan.len], chan);
                chanlen = chan.len;
            }
        }
        self.mutex.unlock();
        if (chanlen != 0) {
            if (self.cross) |sink| {
                if (sink.onRtcpFeedback(chanbuf[0..chanlen], canonical)) return;
            }
        }

        // Terminate a Generic NACK (RTPFB PT=205, FMT=1) from the retransmit
        // cache using the DECRYPTED media SSRC + FCI. Not relayed onward.
        if (canonical.len >= 12 and (canonical[0] & 0xC0) == 0x80 and
            canonical[1] == 205 and (canonical[0] & 0x1f) == 1)
        {
            const media_ssrc = std.mem.readInt(u32, canonical[8..12], .big);
            self.handleNack(sock, source, media_ssrc, canonical[12..]);
            return;
        }
        self.forwardRtcp(sock, source, canonical);
    }

    /// Relay an already-decrypted (canonical) RTCP `packet` to the other call
    /// participants: re-encrypt per DTLS recipient (SRTCP), plain-forward to
    /// group-key peers. Not cached for NACK.
    fn forwardRtcp(self: *MediaPlane, sock: *MediaSocket, source: TransportAddress, canonical: []const u8) void {
        var targets: [media_transport.max_forward]TransportAddress = undefined;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        var cursor = self.transport.beginForwardFromSource(source, canonical, 0, null) orelse return;
        while (true) {
            const n = cursor.nextChunk(&targets);
            if (n == 0) break;
            for (targets[0..n]) |dst| self.sendCanonicalRtcpToLocked(sock, dst, canonical);
        }
    }

    /// Answer a Generic NACK from `requester` for `media_ssrc`: resend each
    /// requested-and-still-cached packet from the publisher's retransmit buffer.
    fn handleNack(self: *MediaPlane, sock: *MediaSocket, requester: TransportAddress, media_ssrc: u32, fci: []const u8) void {
        const missing = rtp_nack.parseNackFci(self.allocator, fci) catch return;
        defer self.allocator.free(missing);
        var scratch: [media_socket.max_datagram]u8 = undefined;
        var enc_buf: [media_socket.max_datagram + sfu_srtp.rtp_overhead]u8 = undefined;
        // Require `requester` to be bound in `self.transport` on the SAME
        // channel as `media_ssrc` before serving any cached packet. Prevents
        // unbound UDP amplification and cross-channel plaintext RTP disclosure.
        //
        // The retransmit cache holds the canonical (plaintext, for a DTLS source)
        // packet. The requester's leg decides the on-wire form: a group-key peer
        // gets the cached bytes verbatim (byte-identical when DTLS-SRTP is off); a
        // DTLS peer gets it re-protected under ITS OWN outbound key.
        //
        // DTLS caveat (by design): `protectRtp`'s per-recipient replay window
        // refuses to re-encrypt an index it already sent to this recipient — so a
        // retransmit of a packet the recipient RECEIVED-then-lost is fail-closed
        // (returns null, nothing sent), since re-using an SRTP nonce is forbidden.
        // A packet never forwarded to the recipient (e.g. a mid-join gap) still
        // retransmits. The product recovery path is that cache
        // (`media_transport.rtx_capacity` packets per publisher). A distinct
        // RFC 4588 RTX SSRC is not the product: re-protecting an index already
        // sent to this recipient would reuse an SRTP nonce.
        for (missing) |seq| {
            lockSpin(&self.mutex);
            const req_chan = self.transport.channelForSource(requester);
            const pub_composite = self.transport.by_ssrc.get(media_ssrc);
            const same_channel = if (req_chan != null and pub_composite != null) blk: {
                const nul = std.mem.indexOfScalar(u8, pub_composite.?, 0) orelse pub_composite.?.len;
                break :blk std.ascii.eqlIgnoreCase(req_chan.?, pub_composite.?[0..nul]);
            } else false;
            if (!same_channel) {
                self.mutex.unlock();
                return;
            }
            const req_state = self.dtlsStateLocked(requester);
            if (req_state == .unavailable) {
                self.mutex.unlock();
                return;
            }
            const got = self.transport.copyRetransmitFreshAt(media_ssrc, seq, &scratch, self.retransmitNow());
            if (got) |retained| {
                const canonical = scratch[0..retained.len];
                var wire_to_send: []const u8 = canonical;
                var can_send = false;
                switch (req_state) {
                    // Re-protect under the requester's own key. The hub derives
                    // the SRTP nonce from `canonical`'s header, and copyRetransmit
                    // guarantees that header carries `media_ssrc` — so the replay
                    // window and the nonce can never diverge on the NACK path.
                    .ready => if (self.srtp_hub.protectRtp(requester, canonical, &enc_buf)) |wire| {
                        wire_to_send = wire;
                        can_send = true;
                    },
                    .not_dtls => can_send = true,
                    .unavailable => {},
                }
                self.mutex.unlock();
                if (can_send and self.retransmitAllowedByRecovery(retained.sent_ms)) sock.sendTo(requester, wire_to_send);
            } else {
                self.mutex.unlock();
            }
        }
    }

    /// Highest spatial layer this RTP receiver accepts, or null when the
    /// endpoint has not been allocated.
    pub fn receiverSpatial(self: *MediaPlane, channel: []const u8, participant: []const u8) ?u8 {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const ep = self.transport.get(channel, participant) orelse return null;
        return ep.max_spatial;
    }

    /// Record a receiver's spatial ceiling on its RTP endpoint. False when
    /// that endpoint does not exist yet.
    pub fn setReceiverSpatial(self: *MediaPlane, channel: []const u8, participant: []const u8, max_spatial: u8) bool {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.pump_failed.load(.acquire)) return false;
        return self.transport.setReceiverSpatial(channel, participant, max_spatial);
    }

    /// Adapt the routing egress video pacing rate using ABR feedback while
    /// leaving audio and control buckets untouched. Returns the clamped video
    /// rate in bps.
    pub fn adaptEgressPacing(self: *MediaPlane, target_video_kbps: u32, loss_pct: u8, rtt_ms: u16) u64 {
        var target_bps: u64 = @as(u64, target_video_kbps) *| 1_000;
        if (loss_pct >= 10) {
            target_bps = (target_bps * 3) / 4;
        } else if (loss_pct >= 5 or rtt_ms >= 250) {
            target_bps = (target_bps * 17) / 20;
        }
        const clamped = std.math.clamp(target_bps, routing_pacer_min_video_bps, routing_pacer_video_bps);
        lockSpin(&self.mutex);
        const maybe_q = self.routing_egress;
        self.mutex.unlock();
        if (maybe_q) |q| {
            lockSpin(&q.mutex);
            defer q.mutex.unlock();
            q.pacer.setVideoRateBps(clamped, routingPacerNowUs());
        }
        return clamped;
    }

    /// Allocate (or rotate) the ICE credentials for a call participant and return
    /// them for the signaling layer to advertise. Null on allocation failure.
    pub fn allocate(self: *MediaPlane, channel: []const u8, participant: []const u8) ?Creds {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.pump_failed.load(.acquire)) return null;
        const ep = self.transport.allocate(channel, participant, self.csprng.random()) catch return null;
        return .{ .ufrag = ep.ufrag, .pwd = ep.pwd };
    }

    /// Format the discovered server-reflexive IPv4 into `buf` for advertising as
    /// the media candidate, or null when discovery is off/failed (caller uses
    /// its configured fallback host).
    pub fn candidateIp(self: *const MediaPlane, buf: []u8) ?[]const u8 {
        const a = self.discovered orelse return null;
        if (a.ip_len != 4) return null;
        return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ a.ip[0], a.ip[1], a.ip[2], a.ip[3] }) catch null;
    }

    /// The per-call SRTP group key (SDES) for `channel`, generated on first use.
    pub fn groupKey(self: *MediaPlane, channel: []const u8) ?[media_transport.group_key_len]u8 {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.pump_failed.load(.acquire)) return null;
        return self.transport.ensureGroupKey(channel, self.csprng.random());
    }

    /// Drop a participant's endpoint (MEDIA LEAVE / disconnect), including any
    /// stored RFC 8122 offered fingerprint.
    pub fn remove(self: *MediaPlane, channel: []const u8, participant: []const u8) void {
        {
            lockSpin(&self.mutex);
            defer self.mutex.unlock();
            self.transport.remove(channel, participant);
        }
        self.dropOfferedFingerprint(channel, participant);
    }

    /// Snapshot per-participant transport stats for `channel` into `out`.
    pub fn statsForChannel(self: *MediaPlane, channel: []const u8, out: []MediaTransport.ParticipantStat) usize {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.transport.statsForChannel(channel, out);
    }

    /// Send `bytes` to `dest` on the media socket. Used by the native pump's
    /// cross-leg sink to deliver RTP-rewrapped frames to WebRTC peers. UDP
    /// sendto on a shared fd is safe to call from another thread.
    pub fn sendTo(self: *MediaPlane, dest: TransportAddress, bytes: []const u8) void {
        if (self.pump_failed.load(.acquire)) return;
        if (self.socket) |*s| s.sendTo(dest, bytes);
    }

    /// Send canonical RTCP to a WebRTC peer from outside the media pump. When
    /// DTLS-SRTP is enabled, this enqueues the packet for pump-thread egress so
    /// the pump-owned SRTCP crypto hub can protect DTLS recipients.
    pub fn sendRtcpTo(self: *MediaPlane, dest: TransportAddress, bytes: []const u8) void {
        if (self.pump_failed.load(.acquire)) return;
        if (!self.dtls_enabled) {
            self.sendTo(dest, bytes);
            return;
        }
        if (self.socket == null or bytes.len > rtcp_egress_max_bytes) return;
        lockSpin(&self.rtcp_out_mutex);
        defer self.rtcp_out_mutex.unlock();
        if (self.stop_flag.load(.acquire) or self.rtcp_out_len >= rtcp_egress_queue_cap) return;
        const idx = (self.rtcp_out_head + self.rtcp_out_len) % rtcp_egress_queue_cap;
        self.rtcp_out[idx].dest = dest;
        self.rtcp_out[idx].len = bytes.len;
        @memcpy(self.rtcp_out[idx].bytes[0..bytes.len], bytes);
        self.rtcp_out_len += 1;
    }

    /// The bound remote address of a WebRTC participant (learned via STUN), or
    /// null if unknown/unbound. Lets the cross-leg sink resolve a live target
    /// address rather than a stale one.
    pub fn remoteFor(self: *MediaPlane, channel: []const u8, participant: []const u8) ?TransportAddress {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const ep = self.transport.get(channel, participant) orelse return null;
        if (!ep.connected()) return null;
        return ep.remote;
    }

    /// Whether a participant's ICE check has bound a peer address (test/introspection).
    pub fn isConnected(self: *MediaPlane, channel: []const u8, participant: []const u8) bool {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const ep = self.transport.get(channel, participant) orelse return false;
        return ep.connected();
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;
const dtls_messages = @import("../proto/dtls12_messages.zig");
const dtls_record = @import("../proto/dtls12_record.zig");
const dtls_handshake = @import("../proto/dtls_handshake.zig");
const dtls_srtp = @import("../proto/dtls_srtp.zig");
const dtls13_messages = @import("../proto/dtls13_messages.zig");
const dtls_kx = @import("../proto/dtls_keyexchange.zig");
const srtp = @import("../proto/srtp.zig");
const srtcp = @import("../proto/srtcp.zig");

const TapProbeTest = struct {
    calls: std.atomic.Value(usize) = .init(0),
    transport: TapTransport = .native_cadence,
    channel_buf: [32]u8 = undefined,
    channel_len: usize = 0,
    participant_buf: [32]u8 = undefined,
    participant_len: usize = 0,
    stream_id: u32 = 0,
    codec: TapCodec = .unknown,
    kind: TapKind = .unknown,
    timestamp: ?u64 = null,
    sequence: ?u32 = null,
    keyframe: ?bool = true,
    payload_buf: [32]u8 = undefined,
    payload_len: usize = 0,

    fn onPacket(ctx: *anyopaque, event: TapEvent) void {
        const self: *TapProbeTest = @ptrCast(@alignCast(ctx));
        self.transport = event.transport;
        self.channel_len = @min(event.channel.len, self.channel_buf.len);
        @memcpy(self.channel_buf[0..self.channel_len], event.channel[0..self.channel_len]);
        self.participant_len = @min(event.participant.len, self.participant_buf.len);
        @memcpy(self.participant_buf[0..self.participant_len], event.participant[0..self.participant_len]);
        self.stream_id = event.stream_id;
        self.codec = event.codec;
        self.kind = event.kind;
        self.timestamp = event.timestamp;
        self.sequence = event.sequence;
        self.keyframe = event.keyframe;
        self.payload_len = @min(event.payload.len, self.payload_buf.len);
        @memcpy(self.payload_buf[0..self.payload_len], event.payload[0..self.payload_len]);
        _ = self.calls.fetchAdd(1, .release);
    }

    fn tap(self: *TapProbeTest) MediaTap {
        return .{ .ctx = self, .on_packet = onPacket };
    }

    fn waitCalls(self: *TapProbeTest, expected: usize) !void {
        const deadline = platform.monotonicMillis() + 2000;
        while (self.calls.load(.acquire) < expected) {
            if (platform.monotonicMillis() >= deadline) return error.TestUnexpectedResult;
            std.Thread.yield() catch {};
        }
    }
};

test "media tap fires exactly once per forwarded WebRTC RTP packet and not for an unbound source" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    var probe: TapProbeTest = .{};
    plane.setMediaTap(probe.tap());
    try plane.start(loopback_be, 0);
    const server_addr = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, plane.port);

    var alice = try MediaSocket.bind(loopback_be, 0);
    defer alice.deinit();
    alice.setRecvTimeoutMs(2000);
    var bob = try MediaSocket.bind(loopback_be, 0);
    defer bob.deinit();
    bob.setRecvTimeoutMs(2000);
    var carol = try MediaSocket.bind(loopback_be, 0);
    defer carol.deinit();
    carol.setRecvTimeoutMs(2000);
    try stunBindPeer(&alice, server_addr, plane.allocate("#tap", "alice") orelse return error.TestUnexpectedResult);
    try stunBindPeer(&bob, server_addr, plane.allocate("#tap", "bob") orelse return error.TestUnexpectedResult);
    try stunBindPeer(&carol, server_addr, plane.allocate("#tap", "carol") orelse return error.TestUnexpectedResult);

    var pkt_buf: [64]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 96, .sequence = 7, .timestamp = 12345, .ssrc = 0xFA700001 }, .payload = "tap-payload" }, &pkt_buf);

    // Rejected first: a source that never completed an ICE binding. The
    // single pump thread processes it before alice's valid packet below, so
    // observing exactly one tap call afterwards proves it never fired.
    var stranger = try MediaSocket.bind(loopback_be, 0);
    defer stranger.deinit();
    stranger.sendTo(server_addr, packet);

    alice.sendTo(server_addr, packet);
    var recv_buf: [media_socket.max_datagram]u8 = undefined;
    const got_bob = bob.recvFrom(&recv_buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, packet, got_bob.data);
    const got_carol = carol.recvFrom(&recv_buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, packet, got_carol.data);

    // Two recipients, exactly one tap call, with full identity/payload.
    try probe.waitCalls(1);
    try testing.expectEqual(@as(usize, 1), probe.calls.load(.acquire));
    try testing.expectEqual(TapTransport.webrtc_rtp, probe.transport);
    try testing.expectEqualStrings("#tap", probe.channel_buf[0..probe.channel_len]);
    try testing.expectEqualStrings("alice", probe.participant_buf[0..probe.participant_len]);
    try testing.expectEqual(@as(u32, 0xFA700001), probe.stream_id);
    try testing.expectEqual(TapCodec.vp8, probe.codec);
    try testing.expectEqual(TapKind.video, probe.kind);
    try testing.expectEqual(@as(?u64, 12345), probe.timestamp);
    try testing.expectEqual(@as(?u32, 7), probe.sequence);
    try testing.expectEqual(@as(?bool, null), probe.keyframe);
    try testing.expectEqualSlices(u8, "tap-payload", probe.payload_buf[0..probe.payload_len]);
}

test "default null media tap forwards WebRTC RTP byte-identically" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    try testing.expect(plane.media_tap == null);
    try plane.start(loopback_be, 0);
    const server_addr = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, plane.port);

    var alice = try MediaSocket.bind(loopback_be, 0);
    defer alice.deinit();
    alice.setRecvTimeoutMs(2000);
    var bob = try MediaSocket.bind(loopback_be, 0);
    defer bob.deinit();
    bob.setRecvTimeoutMs(2000);
    try stunBindPeer(&alice, server_addr, plane.allocate("#notap", "alice") orelse return error.TestUnexpectedResult);
    try stunBindPeer(&bob, server_addr, plane.allocate("#notap", "bob") orelse return error.TestUnexpectedResult);

    var pkt_buf: [64]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 3, .timestamp = 960, .ssrc = 7001 }, .payload = "plain-forward" }, &pkt_buf);
    alice.sendTo(server_addr, packet);
    var recv_buf: [media_socket.max_datagram]u8 = undefined;
    const got = bob.recvFrom(&recv_buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, packet, got.data);
}

test "media tap RTP event decodes header fields and payload (shared routed/legacy emitter)" {
    var probe: TapProbeTest = .{};
    var pkt_buf: [64]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 42, .timestamp = 8000, .ssrc = 99 }, .payload = "opus-bytes" }, &pkt_buf);
    MediaPlane.emitTapRtp(probe.tap(), "#c", "alice", packet);
    try testing.expectEqual(@as(usize, 1), probe.calls.load(.acquire));
    try testing.expectEqualStrings("#c", probe.channel_buf[0..probe.channel_len]);
    try testing.expectEqualStrings("alice", probe.participant_buf[0..probe.participant_len]);
    try testing.expectEqual(@as(u32, 99), probe.stream_id);
    try testing.expectEqual(TapCodec.opus, probe.codec);
    try testing.expectEqual(TapKind.voice, probe.kind);
    try testing.expectEqual(@as(?u64, 8000), probe.timestamp);
    try testing.expectEqual(@as(?u32, 42), probe.sequence);
    try testing.expectEqualSlices(u8, "opus-bytes", probe.payload_buf[0..probe.payload_len]);
    // A truncated packet decodes to no event rather than a partial one.
    MediaPlane.emitTapRtp(probe.tap(), "#c", "alice", packet[0..4]);
    try testing.expectEqual(@as(usize, 1), probe.calls.load(.acquire));
}

test "MediaPlane: threaded pump answers a STUN check and binds the peer" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    try plane.start(loopback_be, 0);

    const creds = plane.allocate("#c", "alice") orelse return error.TestUnexpectedResult;

    var client = try MediaSocket.bind(loopback_be, 0);
    defer client.deinit();
    client.setRecvTimeoutMs(2000);

    var user_buf: [media_transport.ufrag_len + 6]u8 = undefined;
    const user = std.fmt.bufPrint(&user_buf, "{s}:peer", .{creds.ufragSlice()}) catch unreachable;
    const tx: stun.TransactionId = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    const req = try stun.buildBindingRequest(testing.allocator, tx, .{
        .username = user,
        .integrity_key = creds.pwdSlice(),
        .fingerprint = true,
    });
    defer testing.allocator.free(req);

    const server_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, plane.port);
    client.sendTo(server_addr, req);

    // The pump thread answers; receiving the response proves it was processed.
    var cbuf: [media_socket.max_datagram]u8 = undefined;
    const got = client.recvFrom(&cbuf) orelse return error.TestUnexpectedResult;
    var decoded = try stun.decode(testing.allocator, got.data);
    defer decoded.deinit(testing.allocator);
    try testing.expectEqual(stun.MessageType.binding_success_response, decoded.typ);
    try testing.expect(plane.isConnected("#c", "alice"));
}

test "upgrade continuity: MediaPlane ignores idle socket and gates live transport state" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();

    try testing.expect(plane.upgradeContinuityReady());
    try plane.start(loopback_be, 0);
    try testing.expect(plane.upgradeContinuityReady());

    _ = plane.allocate("#c", "alice") orelse return error.TestUnexpectedResult;
    try testing.expect(!plane.upgradeContinuityReady());
    plane.remove("#c", "alice");
    try testing.expect(plane.upgradeContinuityReady());

    const digest: [peer_verify.digest_len]u8 = @splat(0xA5);
    try plane.bindOfferedFingerprint("#c", "alice", digest);
    try testing.expect(!plane.upgradeContinuityReady());
    plane.dropOfferedFingerprint("#c", "alice");
    try testing.expect(plane.upgradeContinuityReady());

    _ = plane.groupKey("#orphan");
    try testing.expect(!plane.upgradeContinuityReady());
    plane.remove("#orphan", "nobody");
    try testing.expect(plane.upgradeContinuityReady());
}

test "MediaPlane: start/shutdown is clean and re-startable port is reported" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    try plane.start(loopback_be, 0);
    try testing.expect(plane.port != 0);
    plane.shutdown();
    // After shutdown the socket is closed; re-start binds a fresh ephemeral port.
    try plane.start(loopback_be, 0);
    try testing.expect(plane.port != 0);
}

test "MediaPlane: offered-fingerprint registry stores, reports, and drops (no leak)" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();

    const d1 = peer_verify.certDigest("alice presented cert");
    const d2 = peer_verify.certDigest("bob presented cert");

    try testing.expect(!plane.hasOfferedFingerprint("#c", "alice"));
    try plane.bindOfferedFingerprint("#c", "alice", d1);
    try plane.bindOfferedFingerprint("#c", "bob", d2);
    try testing.expect(plane.hasOfferedFingerprint("#c", "alice"));
    try testing.expect(plane.hasOfferedFingerprint("#c", "bob"));

    // Re-binding the same participant updates in place (no duplicate key leak).
    try plane.bindOfferedFingerprint("#c", "alice", d2);
    try testing.expect(plane.hasOfferedFingerprint("#c", "alice"));

    // remove() drops the participant's endpoint AND its fingerprint.
    plane.remove("#c", "alice");
    try testing.expect(!plane.hasOfferedFingerprint("#c", "alice"));
    try testing.expect(plane.hasOfferedFingerprint("#c", "bob"));

    plane.dropOfferedFingerprint("#c", "bob");
    try testing.expect(!plane.hasOfferedFingerprint("#c", "bob"));
    // deinit frees any remainder (testing allocator would flag a leak).
}

test "MediaPlane: DTLS off leaves the pump with no terminator and no fingerprint" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    try plane.start(loopback_be, 0);
    try testing.expect(plane.dtls == null);
    var fp_buf: [128]u8 = undefined;
    try testing.expect(plane.dtlsFingerprint(&fp_buf) == null);
}

test "MediaPlane: DTLS-enabled pump demultiplexes a ClientHello into a HelloVerifyRequest" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    plane.dtls_enabled = true;
    try plane.start(loopback_be, 0);
    // Terminator stood up and exposes a well-formed SHA-256 fingerprint.
    try testing.expect(plane.dtls != null);
    var fp_buf: [128]u8 = undefined;
    const fp = plane.dtlsFingerprint(&fp_buf) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.startsWith(u8, fp, "sha-256 "));

    var client = try MediaSocket.bind(loopback_be, 0);
    defer client.deinit();
    client.setRecvTimeoutMs(2000);

    // Send a bare ClientHello (RFC 7983 DTLS range → content-type byte 22).
    var rnd: [32]u8 = undefined;
    for (&rnd, 0..) |*b, i| b.* = @intCast(i +% 1);
    var ch_body: [512]u8 = undefined;
    const chb = try dtls_messages.buildClientHello(&ch_body, .{
        .random = rnd,
        .srtp_profiles = &.{dtls_srtp.profile_aes128_cm_sha1_80},
    });
    var dgram: [700]u8 = undefined;
    const dlen = try dtls_server.framePlaintextHandshake(&dgram, .client_hello, 0, 0, 0, chb);
    const server_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, plane.port);
    client.sendTo(server_addr, dgram[0..dlen]);

    // The pump demuxes to DTLS and replies with a HelloVerifyRequest.
    var cbuf: [media_socket.max_datagram]u8 = undefined;
    const got = client.recvFrom(&cbuf) orelse return error.TestUnexpectedResult;
    const rdec = try dtls_record.RecordHeader.decode(got.data);
    try testing.expectEqual(dtls_record.ContentType.handshake, rdec.hdr.content_type);
    const hh = try dtls_handshake.Header.decode(rdec.fragment);
    try testing.expectEqual(dtls_handshake.HandshakeType.hello_verify_request, hh.hdr.msg_type);
}

test "MediaPlane: DTLS-SRTP on but dtls13 off leaves the 1.3 engine down (1.2-only)" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    plane.dtls_enabled = true; // dtls13_enabled defaults false
    try plane.start(loopback_be, 0);
    try testing.expect(plane.dtls != null); // 1.2 up
    try testing.expect(plane.dtls13 == null); // 1.3 stays down by default
}

test "DTLS-SRTP GAP-V1 hold-off: dtls13 off still answers a DTLS 1.2 ClientHello" {
    try testing.expect(dtls13_server.browser_interop_caveat_held);
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    plane.dtls_enabled = true;
    try testing.expect(!plane.dtls13_enabled);
    try plane.start(loopback_be, 0);
    try testing.expect(plane.dtls != null);
    try testing.expect(plane.dtls13 == null);

    var client = try MediaSocket.bind(loopback_be, 0);
    defer client.deinit();
    client.setRecvTimeoutMs(2000);

    var rnd: [32]u8 = undefined;
    for (&rnd, 0..) |*b, i| b.* = @intCast(i +% 1);
    var ch_body: [512]u8 = undefined;
    const chb = try dtls_messages.buildClientHello(&ch_body, .{
        .random = rnd,
        .srtp_profiles = &.{dtls_srtp.profile_aes128_cm_sha1_80},
    });
    var dgram: [700]u8 = undefined;
    const dlen = try dtls_server.framePlaintextHandshake(&dgram, .client_hello, 0, 0, 0, chb);
    const server_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, plane.port);
    client.sendTo(server_addr, dgram[0..dlen]);

    var cbuf: [media_socket.max_datagram]u8 = undefined;
    const got = client.recvFrom(&cbuf) orelse return error.TestUnexpectedResult;
    const rdec = try dtls_record.RecordHeader.decode(got.data);
    try testing.expectEqual(dtls_record.ContentType.handshake, rdec.hdr.content_type);
    const hh = try dtls_handshake.Header.decode(rdec.fragment);
    try testing.expectEqual(dtls_handshake.HandshakeType.hello_verify_request, hh.hdr.msg_type);
    std.debug.print("GAP-V1 branch=hold-off dtls13=off caveat=kept dtls12=HelloVerifyRequest\n", .{});
}

test "MediaPlane: version seam routes a DTLS 1.3 ClientHello to the 1.3 engine (HRR)" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    plane.dtls_enabled = true;
    plane.dtls13_enabled = true;
    try plane.start(loopback_be, 0);
    // Both engines stood up sharing one certificate → one fingerprint.
    try testing.expect(plane.dtls != null);
    try testing.expect(plane.dtls13 != null);

    var client = try MediaSocket.bind(loopback_be, 0);
    defer client.deinit();
    client.setRecvTimeoutMs(2000);

    // A DTLS 1.3 ClientHello (supported_versions offers 0xfefc) → the pump routes
    // to the 1.3 engine, which replies with a HelloRetryRequest.
    var ch_body: [512]u8 = undefined;
    const chb = try dtls13_messages.buildClientHello13(&ch_body, .{
        .random = @splat(0x33),
        .key_share_point = dtls_kx.generateKeyPair(@splat(0x5c)).public,
        .srtp_profiles = &.{dtls_srtp.profile_aes128_cm_sha1_80},
    });
    var dgram: [700]u8 = undefined;
    const dlen = try dtls13_server.framePlaintext13(&dgram, .client_hello, 0, 0, chb);
    const server_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, plane.port);
    client.sendTo(server_addr, dgram[0..dlen]);

    var cbuf: [media_socket.max_datagram]u8 = undefined;
    const got = client.recvFrom(&cbuf) orelse return error.TestUnexpectedResult;
    const rdec = try dtls_record.RecordHeader.decode(got.data);
    try testing.expectEqual(dtls_record.ContentType.handshake, rdec.hdr.content_type);
    const hh = try dtls_handshake.Header.decode(rdec.fragment);
    const shv = try dtls13_messages.parseServerHello13(rdec.fragment[dtls_handshake.handshake_header_len..][0..hh.hdr.length]);
    try testing.expect(shv.isHelloRetryRequest());
    try testing.expectEqual(@as(usize, dtls13_server.cookie_len), shv.cookie.len);
}

// ---------------------------------------------------------------------------
// End-to-end: two DTLS-SRTP peers handshake through the LIVE pump, then a
// forwarded SRTP frame from A is decrypted under A's key, re-encrypted under
// B's OWN key, and recovered by B — proving the decrypt -> forward -> per-peer
// re-encrypt path over real UDP.
// ---------------------------------------------------------------------------

const Sha256 = std.crypto.hash.sha2.Sha256;

/// Complete a short-term-credential STUN binding so the SFU learns the peer's
/// media address (required before it will forward the peer's RTP).
fn stunBindPeer(client: *MediaSocket, server_addr: TransportAddress, creds: Creds) !void {
    var user_buf: [media_transport.ufrag_len + 6]u8 = undefined;
    const user = try std.fmt.bufPrint(&user_buf, "{s}:peer", .{creds.ufragSlice()});
    const tx: stun.TransactionId = .{ 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24 };
    const req = try stun.buildBindingRequest(testing.allocator, tx, .{
        .username = user,
        .integrity_key = creds.pwdSlice(),
        .fingerprint = true,
    });
    defer testing.allocator.free(req);
    client.sendTo(server_addr, req);
    var buf: [media_socket.max_datagram]u8 = undefined;
    const got = client.recvFrom(&buf) orelse return error.TestUnexpectedResult;
    var decoded = try stun.decode(testing.allocator, got.data);
    defer decoded.deinit(testing.allocator);
    try testing.expectEqual(stun.MessageType.binding_success_response, decoded.typ);
}

/// Real loopback endpoints authenticate their ICE bindings before one media
/// packet enters the actual pump. The deadline bounds missing datagrams; it is
/// not a sleep used to infer that the worker reached an operation boundary.
fn completeFanoutCausal(rtcp: bool) !void {
    const FdBudget = if (@import("builtin").os.tag == .windows) struct {
        fn begin() !@This() {
            return .{};
        }
        fn end(_: *@This()) void {}
    } else struct {
        previous: posix.rlimit,
        fn begin() !@This() {
            const previous = try posix.getrlimit(.NOFILE);
            if (previous.max < 512) return error.FdBudgetPrecondition;
            var selected = previous;
            selected.cur = @max(previous.cur, 512);
            try posix.setrlimit(.NOFILE, selected);
            errdefer {
                posix.setrlimit(.NOFILE, previous) catch @panic("media fanout fixture FD limit restore");
                const restored = posix.getrlimit(.NOFILE) catch @panic("media fanout fixture FD limit observation");
                if (!std.meta.eql(previous, restored)) @panic("media fanout fixture FD limit mismatch");
            }
            const observed = try posix.getrlimit(.NOFILE);
            try testing.expectEqualDeep(selected, observed);
            std.debug.print("complete fanout fixture NOFILE old={d}/{d} selected={d}/{d}\n", .{ previous.cur, previous.max, observed.cur, observed.max });
            return .{ .previous = previous };
        }
        fn end(self: *@This()) void {
            posix.setrlimit(.NOFILE, self.previous) catch @panic("media fanout fixture FD limit restore");
            const restored = posix.getrlimit(.NOFILE) catch @panic("media fanout fixture FD limit observation");
            if (!std.meta.eql(self.previous, restored)) @panic("media fanout fixture FD limit mismatch");
        }
    };
    var budget = try FdBudget.begin();
    defer budget.end();
    const receivers = 130;
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    try plane.start(loopback_be, 0);
    const server_addr = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, plane.port);
    var sender = try MediaSocket.bind(loopback_be, 0);
    defer sender.deinit();
    sender.setRecvTimeoutMs(2000);
    const source_creds = plane.allocate("#complete", "source") orelse return error.TestUnexpectedResult;
    try stunBindPeer(&sender, server_addr, source_creds);
    try testing.expect(plane.isConnected("#complete", "source"));

    var clients: [receivers]MediaSocket = undefined;
    var initialized: usize = 0;
    defer for (clients[0..initialized]) |*client| client.deinit();
    for (&clients, 0..) |*client, i| {
        client.* = try MediaSocket.bind(loopback_be, 0);
        initialized += 1;
        client.setRecvTimeoutMs(2000);
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "peer-{d}", .{i});
        const creds = plane.allocate("#complete", name) orelse return error.TestUnexpectedResult;
        try stunBindPeer(client, server_addr, creds);
        try testing.expect(plane.isConnected("#complete", name));
        client.setRecvTimeoutMs(1);
    }
    // Bound foreign and unbound same-channel endpoints are real exclusion
    // controls, not guessed limits on the eligible endpoint population.
    var foreign = try MediaSocket.bind(loopback_be, 0);
    defer foreign.deinit();
    foreign.setRecvTimeoutMs(2000);
    const foreign_creds = plane.allocate("#foreign", "foreign") orelse return error.TestUnexpectedResult;
    try stunBindPeer(&foreign, server_addr, foreign_creds);
    _ = plane.allocate("#complete", "unbound") orelse return error.TestUnexpectedResult;

    const rtp_packet = [_]u8{ 0x80, 96, 0, 7, 0, 0, 0, 1, 0xFA, 0x70, 0, 1, 0xA5, 0x5A };
    // A complete RFC 3550 sender report (no report blocks), rather than a
    // short packet rejected by the pump's common media framing admission.
    const rtcp_packet = [_]u8{ 0x80, 200, 0, 6, 0xFA, 0x70, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2 };
    const packet: []const u8 = if (rtcp) &rtcp_packet else &rtp_packet;
    sender.sendTo(server_addr, packet);
    var received: [receivers]bool = @splat(false);
    const deadline = platform.monotonicMillis() + 2000;
    var count: usize = 0;
    var buf: [2048]u8 = undefined;
    if (comptime @import("builtin").os.tag == .windows) {
        while (count < receivers and platform.monotonicMillis() < deadline) {
            for (&clients, 0..) |*client, i| {
                if (received[i] or !try client.testOnlyReadableNow()) continue;
                const got = client.recvFrom(&buf) orelse return error.TestUnexpectedResult;
                try testing.expectEqualSlices(u8, packet, got.data);
                received[i] = true;
                count += 1;
            }
            if (count < receivers) std.Thread.yield() catch {};
        }
        for (&clients) |*client| try testing.expect(!try client.testOnlyReadableNow());
        try testing.expect(!try sender.testOnlyReadableNow());
        try testing.expect(!try foreign.testOnlyReadableNow());
    } else {
        var polls: [receivers]posix.pollfd = undefined;
        for (&polls, &clients) |*pfd, *client| pfd.* = .{ .fd = client.fd, .events = posix.POLL.IN, .revents = 0 };
        while (count < receivers) {
            const now = platform.monotonicMillis();
            if (now >= deadline) break;
            const ready = posix.system.poll(&polls, polls.len, @intCast(deadline - now));
            switch (posix.errno(ready)) {
                .SUCCESS => {},
                .INTR => continue,
                else => return error.TestUnexpectedResult,
            }
            if (ready == 0) break;
            for (&polls, &clients, 0..) |*pfd, *client, i| {
                if (pfd.revents & posix.POLL.IN == 0) continue;
                const got = client.recvFrom(&buf) orelse return error.TestUnexpectedResult;
                try testing.expectEqualSlices(u8, packet, got.data);
                try testing.expect(!received[i]);
                received[i] = true;
                count += 1;
                pfd.events = 0;
            }
        }
        // Probe all eligible sockets again: one source packet may produce at most
        // one datagram at each recipient, including across a chunk boundary.
        for (&polls) |*pfd| pfd.events = posix.POLL.IN;
        try testing.expect(posix.system.poll(&polls, polls.len, 0) == 0);
        var excluded = [_]posix.pollfd{
            .{ .fd = sender.fd, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = foreign.fd, .events = posix.POLL.IN, .revents = 0 },
        };
        try testing.expect(posix.system.poll(&excluded, excluded.len, 0) == 0);
    }
    std.debug.print("complete fanout causal rtcp={any} authenticated_receivers={d} actual_datagrams={d}\n", .{ rtcp, receivers, count });
    try testing.expectEqual(@as(usize, receivers), count);
}

test "active media dispatch causal complete RTP fanout reaches all 130 authenticated endpoints" {
    try completeFanoutCausal(false);
}

test "active media dispatch causal complete RTCP fanout reaches all 130 authenticated endpoints" {
    try completeFanoutCausal(true);
}

const RtcpCaptureSink = struct {
    sock: *MediaSocket,
    dest: TransportAddress,

    fn onRtp(_: *anyopaque, _: []const u8, _: []const u8, _: bool) void {}

    fn onRtcp(ctx: *anyopaque, channel: []const u8, rtcp: []const u8) bool {
        if (!std.mem.eql(u8, channel, "#call")) return false;
        const self: *RtcpCaptureSink = @ptrCast(@alignCast(ctx));
        self.sock.sendTo(self.dest, rtcp);
        return true;
    }
};

test "MediaPlane: RTCP feedback sink receives canonical feedback for a bound WebRTC peer" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    try plane.start(loopback_be, 0);
    const server_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, plane.port);

    const creds = plane.allocate("#call", "mob") orelse return error.TestUnexpectedResult;
    var client = try MediaSocket.bind(loopback_be, 0);
    defer client.deinit();
    client.setRecvTimeoutMs(2000);
    try stunBindPeer(&client, server_addr, creds);

    var capture = try MediaSocket.bind(loopback_be, 0);
    defer capture.deinit();
    capture.setRecvTimeoutMs(2000);
    const capture_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, try capture.localPort());
    var sink = RtcpCaptureSink{ .sock = &client, .dest = capture_addr };
    plane.setCrossLegSink(.{ .ctx = &sink, .on_rtp_frame = RtcpCaptureSink.onRtp, .on_rtcp_feedback = RtcpCaptureSink.onRtcp });

    var rtcp_buf: [64]u8 = undefined;
    const pli = try rtcp_translate.buildKeyframeRequest(0xABCD, 0xA100, &rtcp_buf);
    client.sendTo(server_addr, pli);

    var got_buf: [media_socket.max_datagram]u8 = undefined;
    const got = capture.recvFrom(&got_buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, pli, got.data);
}

test "MediaPlane: cross-thread RTCP egress is direct when DTLS is off and queued when on" {
    var capture = try MediaSocket.bind(loopback_be, 0);
    defer capture.deinit();
    capture.setRecvTimeoutMs(2000);
    const capture_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, try capture.localPort());
    const rtcp = [_]u8{ 0x81, 206, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2 };

    {
        var plane = MediaPlane.init(testing.allocator);
        defer plane.deinit();
        try plane.start(loopback_be, 0);
        plane.sendRtcpTo(capture_addr, &rtcp);
        var got_buf: [media_socket.max_datagram]u8 = undefined;
        const got = capture.recvFrom(&got_buf) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, &rtcp, got.data);
    }

    {
        var plane = MediaPlane.init(testing.allocator);
        defer plane.deinit();
        plane.dtls_enabled = true;
        try plane.start(loopback_be, 0);
        plane.sendRtcpTo(capture_addr, &rtcp);
        var got_buf: [media_socket.max_datagram]u8 = undefined;
        const got = capture.recvFrom(&got_buf) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, &rtcp, got.data);
    }
}

/// Drive a DTLS 1.2 client handshake to completion against the live pump and
/// return the exported SRTP keying material for the leg.
fn dtlsHandshakeClient(client: *MediaSocket, server_addr: TransportAddress, seed: u8, client_random: [32]u8) !dtls_srtp.ExportedKeys {
    const ecdhe_seed: [32]u8 = @splat(seed);
    const ecdhe = dtls_kx.generateKeyPair(ecdhe_seed);
    var out: [2048]u8 = undefined;
    var rbuf: [media_socket.max_datagram]u8 = undefined;

    // 1) ClientHello (no cookie) -> HelloVerifyRequest(cookie).
    var ch1_body: [512]u8 = undefined;
    const ch1b = try dtls_messages.buildClientHello(&ch1_body, .{ .random = client_random, .srtp_profiles = &.{dtls_srtp.profile_aes128_cm_sha1_80} });
    const ch1_len = try dtls_server.framePlaintextHandshake(&out, .client_hello, 0, 0, 0, ch1b);
    client.sendTo(server_addr, out[0..ch1_len]);
    var cookie: [64]u8 = undefined;
    var cookie_len: usize = 0;
    {
        const got = client.recvFrom(&rbuf) orelse return error.TestUnexpectedResult;
        const rdec = try dtls_record.RecordHeader.decode(got.data);
        const hh = try dtls_handshake.Header.decode(rdec.fragment);
        if (hh.hdr.msg_type != .hello_verify_request) return error.TestUnexpectedResult;
        const c = try dtls_handshake.parseHelloVerifyRequest(rdec.fragment[dtls_handshake.handshake_header_len..][0..hh.hdr.length]);
        @memcpy(cookie[0..c.len], c);
        cookie_len = c.len;
    }

    // 2) ClientHello (cookie) -> flight 4. Begin the client transcript with CH2.
    var transcript = Sha256.init(.{});
    var ch2_body: [600]u8 = undefined;
    const ch2b = try dtls_messages.buildClientHello(&ch2_body, .{ .random = client_random, .cookie = cookie[0..cookie_len], .srtp_profiles = &.{dtls_srtp.profile_aes128_cm_sha1_80} });
    dtls_server.feedTranscript(&transcript, .client_hello, 1, ch2b);
    const ch2_len = try dtls_server.framePlaintextHandshake(&out, .client_hello, 1, 0, 1, ch2b);
    client.sendTo(server_addr, out[0..ch2_len]);

    var server_random: [32]u8 = @splat(0);
    var server_point: [dtls_messages.p256_point_len]u8 = @splat(0);
    {
        const got = client.recvFrom(&rbuf) orelse return error.TestUnexpectedResult;
        var off: usize = 0;
        while (off < got.data.len) {
            const rdec = try dtls_record.RecordHeader.decode(got.data[off..]);
            off += rdec.consumed;
            const hh = try dtls_handshake.Header.decode(rdec.fragment);
            const mbody = rdec.fragment[dtls_handshake.handshake_header_len..][0..hh.hdr.length];
            switch (hh.hdr.msg_type) {
                .server_hello => {
                    const sh = try dtls_messages.parseServerHello(mbody);
                    server_random = sh.random;
                },
                .server_key_exchange => {
                    const ske = try dtls_messages.parseServerKeyExchange(mbody);
                    server_point = ske.point;
                },
                else => {},
            }
            dtls_server.feedTranscript(&transcript, hh.hdr.msg_type, hh.hdr.message_seq, mbody);
        }
    }

    // 3) Derive the shared secret, master secret, and key block.
    const pre_master = try dtls_kx.computeSharedSecret(ecdhe.secret, server_point);
    const master_secret = dtls_kx.masterSecret(&pre_master, client_random, server_random);
    const key_block = dtls_messages.deriveKeyBlock(&master_secret, client_random, server_random);

    // 4) flight 5: ClientKeyExchange + ChangeCipherSpec + Finished (all in one).
    var flight5: [512]u8 = undefined;
    var f5: usize = 0;
    var cke_body: [80]u8 = undefined;
    const cke = try dtls_messages.buildClientKeyExchange(&cke_body, ecdhe.public);
    dtls_server.feedTranscript(&transcript, .client_key_exchange, 2, cke);
    f5 += try dtls_server.framePlaintextHandshake(flight5[f5..], .client_key_exchange, 2, 0, 2, cke);
    f5 += (try dtls_record.writePlaintext(.change_cipher_spec, 0, 3, &.{0x01}, flight5[f5..])).len;
    const client_hash = transcript.peek();
    const client_vd = dtls_kx.verifyData(&master_secret, "client finished", client_hash);
    f5 += try dtls_server.frameEncryptedHandshake(flight5[f5..], key_block.client_write_key, key_block.client_write_iv, 1, 0, .finished, 3, &client_vd);
    client.sendTo(server_addr, flight5[0..f5]);
    // Drain flight 6 (server ChangeCipherSpec + Finished): the session is now
    // established and the SFU can key the leg on the peer's first media packet.
    _ = client.recvFrom(&rbuf) orelse return error.TestUnexpectedResult;

    return dtls_srtp.exportSrtpKeys(&master_secret, client_random, server_random);
}

test "MediaPlane e2e: DTLS-SRTP media forwards A->B, decrypted then re-encrypted per peer" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    plane.dtls_enabled = true;
    try plane.start(loopback_be, 0);
    const server_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, plane.port);

    const credsA = plane.allocate("#call", "alice") orelse return error.TestUnexpectedResult;
    const credsB = plane.allocate("#call", "bob") orelse return error.TestUnexpectedResult;

    var a = try MediaSocket.bind(loopback_be, 0);
    defer a.deinit();
    a.setRecvTimeoutMs(3000);
    var b = try MediaSocket.bind(loopback_be, 0);
    defer b.deinit();
    b.setRecvTimeoutMs(3000);

    var ar: [32]u8 = undefined;
    for (&ar, 0..) |*x, i| x.* = @intCast((i *% 3) +% 1);
    var br: [32]u8 = undefined;
    for (&br, 0..) |*x, i| x.* = @intCast((i *% 5) +% 2);

    // Both peers bind (STUN) and complete a DTLS-SRTP handshake with the SFU.
    try stunBindPeer(&a, server_addr, credsA);
    try stunBindPeer(&b, server_addr, credsB);
    const keysA = try dtlsHandshakeClient(&a, server_addr, 0xA5, ar);
    const keysB = try dtlsHandshakeClient(&b, server_addr, 0x5A, br);
    // Distinct handshakes ⇒ distinct SRTP keying material per leg.
    try testing.expect(!std.mem.eql(u8, &keysA.client, &keysB.server));

    // A publishes an SRTP frame protected with A's client-write context.
    const a_out = srtp.deriveSessionKeys(keysA.clientMaster(), keysA.clientSalt());
    const rtp = [_]u8{ 0x80, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0xA1, 0xA1, 0xA1, 0xA1 } ++ "cadencevox-voice".*;
    var wire_buf: [rtp.len + srtp.auth_tag_len]u8 = undefined;
    const wireA = try srtp.protect(a_out, 0, &rtp, &wire_buf);
    a.sendTo(server_addr, wireA);

    // B receives the frame re-encrypted under ITS OWN server-write context.
    var rcv: [media_socket.max_datagram]u8 = undefined;
    const got = b.recvFrom(&rcv) orelse return error.TestUnexpectedResult;
    // Per-recipient key ⇒ the bytes B sees are NOT the bytes A sent.
    try testing.expect(!std.mem.eql(u8, got.data, wireA));
    const b_in = srtp.deriveSessionKeys(keysB.serverMaster(), keysB.serverSalt());
    var plain: [rtp.len]u8 = undefined;
    const recovered = try srtp.unprotect(b_in, 0, got.data, &plain);
    try testing.expectEqualSlices(u8, &rtp, recovered);
}

test "MediaPlane e2e: queued RTCP egress is SRTCP protected for DTLS recipient" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();
    plane.dtls_enabled = true;
    try plane.start(loopback_be, 0);
    const server_addr = try TransportAddress.fromBytes(&[_]u8{ 127, 0, 0, 1 }, plane.port);

    const creds = plane.allocate("#call", "bob") orelse return error.TestUnexpectedResult;
    var b = try MediaSocket.bind(loopback_be, 0);
    defer b.deinit();
    b.setRecvTimeoutMs(3000);

    var br: [32]u8 = undefined;
    for (&br, 0..) |*x, i| x.* = @intCast((i *% 7) +% 3);

    try stunBindPeer(&b, server_addr, creds);
    const keys = try dtlsHandshakeClient(&b, server_addr, 0x6B, br);
    const dest = plane.remoteFor("#call", "bob") orelse return error.TestUnexpectedResult;

    var rtcp_buf: [64]u8 = undefined;
    const pli = try rtcp_translate.buildKeyframeRequest(0xABCD0001, 0xA1000001, &rtcp_buf);
    plane.sendRtcpTo(dest, pli);

    var got_buf: [media_socket.max_datagram]u8 = undefined;
    const got = b.recvFrom(&got_buf) orelse return error.TestUnexpectedResult;
    try testing.expect(!std.mem.eql(u8, got.data, pli));
    const inbound = srtp.deriveSessionKeys(keys.serverMaster(), keys.serverSalt());
    var recovered_buf: [64]u8 = undefined;
    const recovered = try srtcp.unprotect(inbound, got.data, &recovered_buf);
    try testing.expectEqualSlices(u8, pli, recovered);
}

pub const Execution = enum(u8) { unstarted = 0, paused = 1 };
/// Typed ChaCha8 state; bytes consumed from the current block are canonically
/// zero. No std.Random callback/pointer or structure padding crosses the cut.
pub const RngState = struct {
    state: [512]u8,
    offset: u16,
    pub fn capture(rng: *const std.Random.DefaultCsprng) RngState {
        return .{ .state = rng.state, .offset = @intCast(rng.offset) };
    }
    pub fn validate(self: *const RngState) !void {
        if (self.offset > self.state.len - std.Random.DefaultCsprng.secret_seed_length) return error.InvalidSnapshot;
        for (self.state[std.Random.DefaultCsprng.secret_seed_length..][0..self.offset]) |byte| if (byte != 0) return error.InvalidSnapshot;
    }
    fn restore(self: *const RngState) std.Random.DefaultCsprng {
        return .{ .state = self.state, .offset = self.offset };
    }
};

/// Only fully idle engines are representable here. Certificate ownership,
/// cookie key, future random stream and fingerprint-binding recency survive.
/// Handshake sessions, peer bindings and SRTP replay/nonce state require the
/// separate active continuity schema; none is replaced with an empty witness.
pub const IdleDtls = struct {
    cert_der: [dtls_server.cert_der_cap]u8,
    cert_len: u16,
    secret_key: [32]u8,
    public_key: [65]u8,
    cookie_secret: [32]u8,
    csprng: RngState,
    binding_tick: u64,
    binding_exhausted: bool,
    request_client_cert: bool,

    fn capture(term: anytype) !IdleDtls {
        for (term.sessions) |session| if (session.active) return error.ActiveMediaContinuityUnsupported;
        for (term.verify_bindings.slots) |binding| if (binding.active) return error.ActiveMediaContinuityUnsupported;
        if (term.cert_len == 0 or term.cert_len > dtls_server.cert_der_cap) return error.InvalidSnapshot;
        var idle: IdleDtls = .{ .cert_der = @splat(0), .cert_len = @intCast(term.cert_len), .secret_key = term.cert_key.secret_key.toBytes(), .public_key = term.cert_key.public_key.toUncompressedSec1(), .cookie_secret = term.cookie_secret, .csprng = RngState.capture(&term.csprng), .binding_tick = term.verify_bindings.tick, .binding_exhausted = term.verify_bindings.exhausted, .request_client_cert = term.request_client_cert };
        errdefer idle.wipe();
        @memcpy(idle.cert_der[0..term.cert_len], term.certDer());
        try idle.validate();
        return idle;
    }
    pub fn validate(self: *const IdleDtls) !void {
        if (self.binding_exhausted and self.binding_tick != std.math.maxInt(u64)) return error.InvalidSnapshot;
        if (self.cert_len == 0 or self.cert_len > self.cert_der.len) return error.InvalidSnapshot;
        for (self.cert_der[self.cert_len..]) |byte| if (byte != 0) return error.InvalidSnapshot;
        try self.csprng.validate();
        var key = try ecdsa.keyPairFromSecretKey(try ecdsa.SecretKey.fromBytes(self.secret_key));
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
        if (!std.crypto.timing_safe.eql([65]u8, key.public_key.toUncompressedSec1(), self.public_key)) return error.InvalidSnapshot;
        const der = self.cert_der[0..self.cert_len];
        const cert = try x509.parse(der);
        if (!std.mem.eql(u8, cert.der, der) or !std.mem.eql(u8, cert.subject_der, cert.issuer_der) or !std.mem.eql(u8, cert.subject_public_key, &self.public_key)) return error.InvalidSnapshot;
        const link = try x509_verify.linkInfo(der);
        try x509_verify.verifyCertSignature(link.tbs_der, link.signature_der, link.sig_alg_oid, link.sig_alg_params, link.spki_der);
    }
    fn restore(self: *const IdleDtls, term: anytype, sessions: anytype) void {
        for (sessions) |*session| session.* = .{};
        term.* = .{ .sessions = sessions, .cert_der = self.cert_der, .cert_len = self.cert_len, .cert_key = ecdsa.keyPairFromSecretKey(ecdsa.SecretKey.fromBytes(self.secret_key) catch unreachable) catch unreachable, .cookie_secret = self.cookie_secret, .csprng = self.csprng.restore(), .request_client_cert = self.request_client_cert };
        term.verify_bindings.tick = self.binding_tick;
        term.verify_bindings.exhausted = self.binding_exhausted;
    }
    pub fn wipe(self: *IdleDtls) void {
        std.crypto.secureZero(u8, &self.secret_key);
        std.crypto.secureZero(u8, &self.cookie_secret);
        std.crypto.secureZero(u8, &self.csprng.state);
    }
};

pub const Snapshot = struct {
    socket: media_socket.Snapshot,
    csprng: RngState,
    stun_server: ?TransportAddress,
    discovered: ?TransportAddress,
    max_frame_bytes: usize,
    max_upload_bytes: u64,
    dtls_enabled: bool,
    dtls_requested: bool,
    dtls13_enabled: bool,
    dtls13_requested: bool,
    dtls12: ?IdleDtls,
    dtls13: ?IdleDtls,
    srtp_clock: u64,
    cross_configured: bool,
    execution: Execution,
    pub fn deinit(self: *Snapshot) void {
        std.crypto.secureZero(u8, &self.csprng.state);
        if (self.dtls12) |*idle| idle.wipe();
        if (self.dtls13) |*idle| idle.wipe();
        self.* = undefined;
    }
    /// Expected policy must come from the independently validated configured
    /// owner, not a reconstruction of these snapshot fields.
    pub fn validateConfiguration(self: *const Snapshot, expected: Policy) !void {
        try self.validate();
        const actual: Policy = .{ .max_frame_bytes = self.max_frame_bytes, .max_upload_bytes = self.max_upload_bytes, .stun_server = self.stun_server, .dtls_requested = self.dtls_requested, .dtls13_requested = self.dtls13_requested, .cross_configured = self.cross_configured };
        if (!std.meta.eql(actual, expected)) return error.ConfigMismatch;
    }
    pub fn validate(self: *const Snapshot) !void {
        try self.socket.validate();
        try self.csprng.validate();
        if (self.stun_server) |address| try validateCarryAddress(address);
        if (self.discovered) |address| try validateCarryAddress(address);
        if (self.max_frame_bytes == 0 or self.max_frame_bytes > max_datagram or self.max_upload_bytes == 0 or (self.dtls_enabled and !self.dtls_requested) or (self.dtls13_enabled != self.dtls13_requested) or self.dtls_enabled != (self.dtls12 != null) or (self.dtls13 != null and (!self.dtls13_enabled or self.dtls12 == null))) return error.InvalidSnapshot;
        if (self.dtls12) |*idle| try idle.validate();
        if (self.dtls13) |*idle| {
            try idle.validate();
            const old = &self.dtls12.?;
            if (old.cert_len != idle.cert_len or !std.mem.eql(u8, old.cert_der[0..old.cert_len], idle.cert_der[0..idle.cert_len]) or !std.crypto.timing_safe.eql([32]u8, old.secret_key, idle.secret_key) or old.request_client_cert != idle.request_client_cert) return error.InvalidSnapshot;
        }
    }
};

/// Detached active WebRTC/UDP owner state at a settled, producer-fenced cut.
/// The Domain, MediaRooms, bridge and native owner must still be joined by the
/// aggregate before any restored map becomes visible to a worker.
pub const PhysicalSnapshot = struct {
    pub const Limits = struct {
        max_rows: usize,
        max_offered: usize,
        max_bytes: usize,
        transport: MediaTransport.SnapshotLimits,
    };
    pub const Row = struct {
        key: routing.EndpointKey,
        identity: routing.EndpointObservation,
        profile: media_rooms.CallProfile,
        kind_bits: u8,
        expected_fp: ?[peer_verify.digest_len]u8,
        max_temporal: u3,
        ufrag: [media_transport.ufrag_len]u8,
        pwd: [media_transport.pwd_len]u8,
        remote: ?TransportAddress,
        max_spatial: u8,
        ssrc: u32,
        rx_packets: u64,
        rx_bytes: u64,
        rtx: rtp_nack.RetransmitBuffer.Snapshot,
        cache: rtp_nack.PerSsrcRetransmitBuffer.Snapshot,
        fn deinit(self: *Row) void {
            self.rtx.deinit();
            self.cache.deinit();
            std.crypto.secureZero(u8, &self.ufrag);
            std.crypto.secureZero(u8, &self.pwd);
        }
        fn fromLive(key: routing.EndpointKey, live: *const PhysicalRtcEndpoint, allocator: std.mem.Allocator, remaining: *usize) !Row {
            var rtx = try live.endpoint.rtx.capture(allocator, remaining.*);
            errdefer rtx.deinit();
            try consumeSnapshotBytes(remaining, rtx.packets.len, @sizeOf(rtp_nack.RetransmitBuffer.Snapshot.Packet));
            for (rtx.packets) |packet| try consumeSnapshotBytes(remaining, packet.bytes.len, 1);
            const cache_budget = std.math.add(usize, remaining.*, @sizeOf(rtp_nack.PerSsrcRetransmitBuffer.Snapshot)) catch return error.Capacity;
            var cache = try live.physical_cache.capture(allocator, cache_budget);
            errdefer cache.deinit();
            try consumeSnapshotBytes(remaining, cache.streams.len, @sizeOf(rtp_nack.PerSsrcRetransmitBuffer.Snapshot.Stream));
            for (cache.streams) |stream| {
                try consumeSnapshotBytes(remaining, stream.cache.packets.len, @sizeOf(rtp_nack.RetransmitBuffer.Snapshot.Packet));
                for (stream.cache.packets) |packet| try consumeSnapshotBytes(remaining, packet.bytes.len, 1);
            }
            var profile: media_rooms.CallProfile = .{ .codecs = @splat(.{ .tag = .raw, .clock_rate = 0, .params = 0 }), .codec_count = live.profile.codec_count, .fec = live.profile.fec };
            if (profile.codec_count <= media_rooms.max_profile_codecs) @memcpy(profile.codecs[0..profile.codec_count], live.profile.codecs[0..profile.codec_count]);
            return .{ .key = key, .identity = live.identity, .profile = profile, .kind_bits = live.kind_bits, .expected_fp = live.expected_fp, .max_temporal = live.max_temporal, .ufrag = live.endpoint.ufrag, .pwd = live.endpoint.pwd, .remote = live.endpoint.remote, .max_spatial = live.endpoint.max_spatial, .ssrc = live.endpoint.ssrc, .rx_packets = live.endpoint.rx_packets, .rx_bytes = live.endpoint.rx_bytes, .rtx = rtx, .cache = cache };
        }
        fn validate(self: *const Row, max_bytes: usize) !void {
            if (self.key.leg != .webrtc or self.identity.reference.endpoint.leg != .webrtc or
                !std.meta.eql(self.identity.reference.endpoint, self.identity.stamp.endpoint) or
                !std.meta.eql(self.identity.reference.offering_client, self.identity.stamp.offering_client) or
                !std.meta.eql(self.key.call, self.identity.reference.endpoint.call) or
                !std.meta.eql(self.key.client, self.identity.reference.offering_client) or
                self.profile.codec_count == 0 or self.profile.codec_count > media_rooms.max_profile_codecs or
                self.kind_bits == 0 or self.kind_bits & ~@as(u8, 7) != 0)
                return error.InvalidSnapshot;
            for (self.profile.codecs[self.profile.codec_count..]) |codec| if (codec.tag != .raw or codec.clock_rate != 0 or codec.params != 0) return error.InvalidSnapshot;
            if (self.identity.mode == .dtls_required and self.expected_fp == null) return error.InvalidSnapshot;
            if (self.remote) |addr| try validateCarryAddress(addr);
            try self.rtx.validate(media_transport.rtx_capacity, max_bytes);
            try self.cache.validate(media_transport.rtx_capacity, sfu_srtp.max_owners, max_bytes);
        }
    };
    pub const Ufrag = struct { value: [media_transport.ufrag_len]u8, key: routing.EndpointKey };
    pub const Group = struct { call: routing.CallId, key: [media_transport.group_key_len]u8, count: u32 };
    pub const SsrcSlot = struct { live: bool = false, ssrc: u32 = 0, key: ?routing.EndpointKey = null, endpoint: ?routing.EndpointId = null };
    pub const CryptoSlot = struct { live: bool = false, endpoint: ?routing.EndpointId = null, binding_revision: u64 = 0, addr: TransportAddress = .{} };
    pub const Fingerprint = struct { key: []u8, digest: [peer_verify.digest_len]u8 };
    pub const Queue = struct { capacity: usize, payload_limit: usize, head: usize, next_ordinal: u64, completed: u64, last_disposition: ?RoutingDisposition, next_fence: u64 };

    allocator: std.mem.Allocator,
    socket: media_socket.Snapshot,
    csprng: RngState,
    stun_server: ?TransportAddress,
    discovered: ?TransportAddress,
    max_frame_bytes: usize,
    max_upload_bytes: u64,
    cross_configured: bool,
    dtls_enabled: bool,
    dtls_requested: bool,
    dtls13_enabled: bool,
    dtls13_requested: bool,
    dtls_fingerprint_buf: [128]u8,
    dtls_fingerprint_len: usize,
    dtls12: ?dtls_server.Terminator.Snapshot,
    dtls13: ?dtls13_server.Terminator.Snapshot,
    srtp: sfu_srtp.SfuSrtp.Snapshot,
    transport: MediaTransport.Snapshot,
    rows: []Row,
    ufrags: []Ufrag,
    groups: []Group,
    ssrcs: [sfu_srtp.max_owners]SsrcSlot,
    crypto: [sfu_srtp.max_peers]CryptoSlot,
    offered_fps: []Fingerprint,
    queue: Queue,
    rtcp_out_head: usize,
    physical_revision: u64,
    next_routing_inbound: u64,
    routing_ingress_refused: u64,
    routing_ingress_completed: u64,
    routing_last_ingress_error: ?anyerror,

    pub fn deinit(self: *PhysicalSnapshot) void {
        for (self.rows) |*row| row.deinit();
        for (self.groups) |*group| std.crypto.secureZero(u8, &group.key);
        for (self.offered_fps) |row| self.allocator.free(row.key);
        self.allocator.free(self.rows);
        self.allocator.free(self.ufrags);
        self.allocator.free(self.groups);
        self.allocator.free(self.offered_fps);
        self.transport.deinit();
        self.srtp.deinit();
        if (self.dtls12) |*term| term.deinit();
        if (self.dtls13) |*term| term.deinit();
        std.crypto.secureZero(u8, &self.csprng.state);
        self.* = undefined;
    }
    fn keyLess(a: routing.EndpointKey, b: routing.EndpointKey) bool {
        if (a.call.domain.serial != b.call.domain.serial) return a.call.domain.serial < b.call.domain.serial;
        if (a.call.serial != b.call.serial) return a.call.serial < b.call.serial;
        if (a.client.shard != b.client.shard) return a.client.shard < b.client.shard;
        if (a.client.slot != b.client.slot) return a.client.slot < b.client.slot;
        if (a.client.gen != b.client.gen) return a.client.gen < b.client.gen;
        return @backingInt(a.leg) < @backingInt(b.leg);
    }
    fn callLess(a: routing.CallId, b: routing.CallId) bool {
        if (a.domain.serial != b.domain.serial) return a.domain.serial < b.domain.serial;
        return a.serial < b.serial;
    }
    fn rowIndex(self: *const PhysicalSnapshot, key: routing.EndpointKey) !usize {
        var lo: usize = 0;
        var hi = self.rows.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (std.meta.eql(self.rows[mid].key, key)) return mid;
            if (keyLess(self.rows[mid].key, key)) lo = mid + 1 else hi = mid;
        }
        return error.InvalidSnapshot;
    }
    fn remappedClient(remaps: []const routing.ClientRemap, old: routing.ClientId) !routing.ClientId {
        for (remaps) |entry| if (entry.source.eql(old)) return entry.target;
        return error.IncompleteRemap;
    }
    fn remappedKey(remaps: []const routing.ClientRemap, source: routing.EndpointKey) !routing.EndpointKey {
        var key = source;
        key.client = try remappedClient(remaps, source.client);
        return key;
    }
    fn validateRemaps(self: *const PhysicalSnapshot, remaps: []const routing.ClientRemap) !void {
        if (remaps.len > routing.max_graph_rows * 2) return error.InvalidSnapshot;
        for (remaps, 0..) |entry, i| {
            if (entry.source.isNone() or entry.target.isNone()) return error.InvalidSnapshot;
            for (remaps[0..i]) |prior| {
                if (prior.source.eql(entry.source) or prior.target.eql(entry.target)) return error.InvalidSnapshot;
            }
        }
        for (self.rows) |row| _ = try remappedClient(remaps, row.key.client);
    }
    fn snapshotBytes(self: *const PhysicalSnapshot) !usize {
        var bytes: usize = @sizeOf(PhysicalSnapshot);
        inline for (.{ .{ self.rows.len, @sizeOf(Row) }, .{ self.ufrags.len, @sizeOf(Ufrag) }, .{ self.groups.len, @sizeOf(Group) }, .{ self.offered_fps.len, @sizeOf(Fingerprint) } }) |part| {
            try addSnapshotBytes(&bytes, part[0], part[1]);
        }
        for (self.rows) |row| {
            try addSnapshotBytes(&bytes, row.rtx.packets.len, @sizeOf(rtp_nack.RetransmitBuffer.Snapshot.Packet));
            for (row.rtx.packets) |packet| bytes = std.math.add(usize, bytes, packet.bytes.len) catch return error.Capacity;
            try addSnapshotBytes(&bytes, row.cache.streams.len, @sizeOf(rtp_nack.PerSsrcRetransmitBuffer.Snapshot.Stream));
            for (row.cache.streams) |stream| {
                try addSnapshotBytes(&bytes, stream.cache.packets.len, @sizeOf(rtp_nack.RetransmitBuffer.Snapshot.Packet));
                for (stream.cache.packets) |packet| bytes = std.math.add(usize, bytes, packet.bytes.len) catch return error.Capacity;
            }
        }
        try addSnapshotBytes(&bytes, self.transport.endpoints.len, @sizeOf(MediaTransport.SnapshotEndpoint));
        try addSnapshotBytes(&bytes, self.transport.ufrags.len, @sizeOf(MediaTransport.UfragIndex));
        try addSnapshotBytes(&bytes, self.transport.addresses.len, @sizeOf(MediaTransport.AddressIndex));
        try addSnapshotBytes(&bytes, self.transport.ssrcs.len, @sizeOf(MediaTransport.SsrcIndex));
        try addSnapshotBytes(&bytes, self.transport.groups.len, @sizeOf(MediaTransport.SnapshotGroup));
        for (self.transport.endpoints) |row| {
            bytes = std.math.add(usize, bytes, row.key.len) catch return error.Capacity;
            try addSnapshotBytes(&bytes, row.rtx.packets.len, @sizeOf(rtp_nack.RetransmitBuffer.Snapshot.Packet));
            for (row.rtx.packets) |packet| bytes = std.math.add(usize, bytes, packet.bytes.len) catch return error.Capacity;
        }
        for (self.transport.groups) |row| bytes = std.math.add(usize, bytes, row.channel.len) catch return error.Capacity;
        for (self.offered_fps) |row| bytes = std.math.add(usize, bytes, row.key.len) catch return error.Capacity;
        try addSnapshotBytes(&bytes, self.srtp.peers.len, @sizeOf(sfu_srtp.SfuSrtp.Snapshot.Peer));
        if (self.dtls12) |term| try addSnapshotBytes(&bytes, term.sessions.len, @sizeOf(@TypeOf(term.sessions[0])));
        if (self.dtls13) |term| try addSnapshotBytes(&bytes, term.sessions.len, @sizeOf(@TypeOf(term.sessions[0])));
        // Restoration allocates the same funded empty queue before publication.
        try addSnapshotBytes(&bytes, self.queue.capacity, @sizeOf(RoutingEgressRow));
        try addSnapshotBytes(&bytes, self.queue.capacity, self.queue.payload_limit);
        return bytes;
    }

    fn addSnapshotBytes(bytes: *usize, count: usize, item_size: usize) !void {
        const part = std.math.mul(usize, count, item_size) catch return error.Capacity;
        bytes.* = std.math.add(usize, bytes.*, part) catch return error.Capacity;
    }
    fn consumeSnapshotBytes(remaining: *usize, count: usize, item_size: usize) !void {
        const part = std.math.mul(usize, count, item_size) catch return error.Capacity;
        remaining.* = std.math.sub(usize, remaining.*, part) catch return error.Capacity;
    }
    fn consumeTransportBytes(remaining: *usize, transport: *const MediaTransport.Snapshot) !void {
        try consumeSnapshotBytes(remaining, transport.endpoints.len, @sizeOf(MediaTransport.SnapshotEndpoint));
        try consumeSnapshotBytes(remaining, transport.ufrags.len, @sizeOf(MediaTransport.UfragIndex));
        try consumeSnapshotBytes(remaining, transport.addresses.len, @sizeOf(MediaTransport.AddressIndex));
        try consumeSnapshotBytes(remaining, transport.ssrcs.len, @sizeOf(MediaTransport.SsrcIndex));
        try consumeSnapshotBytes(remaining, transport.groups.len, @sizeOf(MediaTransport.SnapshotGroup));
        for (transport.endpoints) |row| {
            try consumeSnapshotBytes(remaining, row.key.len, 1);
            try consumeSnapshotBytes(remaining, row.rtx.packets.len, @sizeOf(rtp_nack.RetransmitBuffer.Snapshot.Packet));
            for (row.rtx.packets) |packet| try consumeSnapshotBytes(remaining, packet.bytes.len, 1);
        }
        for (transport.groups) |row| try consumeSnapshotBytes(remaining, row.channel.len, 1);
    }

    pub fn validateConfiguration(self: *const PhysicalSnapshot, expected: Policy, limits: Limits) !void {
        try self.validate(limits);
        const actual: Policy = .{ .max_frame_bytes = self.max_frame_bytes, .max_upload_bytes = self.max_upload_bytes, .stun_server = self.stun_server, .dtls_requested = self.dtls_requested, .dtls13_requested = self.dtls13_requested, .cross_configured = self.cross_configured };
        if (!std.meta.eql(actual, expected)) return error.ConfigMismatch;
    }
    pub fn validate(self: *const PhysicalSnapshot, limits: Limits) !void {
        try self.socket.validate();
        try self.csprng.validate();
        if (self.stun_server) |addr| try validateCarryAddress(addr);
        if (self.discovered) |addr| try validateCarryAddress(addr);
        if (self.max_frame_bytes == 0 or self.max_frame_bytes > max_datagram or self.max_upload_bytes == 0 or
            self.physical_revision == 0 or self.next_routing_inbound == 0 or
            (self.dtls_enabled and !self.dtls_requested) or self.dtls13_enabled != self.dtls13_requested or
            self.dtls_enabled != (self.dtls12 != null) or (self.dtls13 != null and (!self.dtls13_enabled or self.dtls12 == null)) or
            self.rows.len > limits.max_rows or self.offered_fps.len > limits.max_offered or
            self.groups.len > self.rows.len or self.ufrags.len > self.rows.len or self.rtcp_out_head >= rtcp_egress_queue_cap)
            return error.InvalidSnapshot;
        if (self.dtls12) |*term| {
            if (term.identity.cert_len > term.identity.cert_der.len) return error.InvalidSnapshot;
            try term.validate(.{ .cert_digest = peer_verify.certDigest(term.identity.cert_der[0..term.identity.cert_len]), .session_capacity = dtls_server.default_max_sessions, .request_client_cert = true });
        }
        if (self.dtls13) |*term| {
            if (term.identity.cert_len > term.identity.cert_der.len) return error.InvalidSnapshot;
            try term.validate(.{ .cert_digest = peer_verify.certDigest(term.identity.cert_der[0..term.identity.cert_len]), .session_capacity = dtls13_server.default_max_sessions, .request_client_cert = true });
        }
        if (self.dtls12 != null and self.dtls13 != null) {
            const a = &self.dtls12.?.identity;
            const b = &self.dtls13.?.identity;
            if (a.cert_len != b.cert_len or !std.mem.eql(u8, a.cert_der[0..a.cert_len], b.cert_der[0..b.cert_len]) or !std.crypto.timing_safe.eql([32]u8, a.secret_key, b.secret_key) or self.dtls12.?.request_client_cert != self.dtls13.?.request_client_cert) return error.InvalidSnapshot;
        }
        if (self.dtls_fingerprint_len > self.dtls_fingerprint_buf.len or (self.dtls12 == null and self.dtls_fingerprint_len != 0) or (self.dtls12 != null and self.dtls_fingerprint_len == 0)) return error.InvalidSnapshot;
        for (self.dtls_fingerprint_buf[self.dtls_fingerprint_len..]) |byte| if (byte != 0) return error.InvalidSnapshot;
        if (self.dtls12) |term| {
            var expected_line: [128]u8 = undefined;
            const actual = dtls_fingerprint.format(.sha256, term.identity.cert_der[0..term.identity.cert_len], &expected_line) catch return error.InvalidSnapshot;
            if (actual.len != self.dtls_fingerprint_len or !std.mem.eql(u8, actual, self.dtls_fingerprint_buf[0..self.dtls_fingerprint_len])) return error.InvalidSnapshot;
        }
        try self.transport.validate(limits.transport);
        try self.srtp.validate();
        var call_participants: usize = 0;
        for (self.rows, 0..) |*row, i| {
            if (i != 0 and !keyLess(self.rows[i - 1].key, row.key)) return error.InvalidSnapshot;
            if (i == 0 or !std.meta.eql(self.rows[i - 1].key.call, row.key.call)) call_participants = 0;
            call_participants += 1;
            if (call_participants > sfu_srtp.max_owners) return error.InvalidSnapshot;
            try row.validate(limits.max_bytes);
        }
        for (self.ufrags, 0..) |index, i| {
            if (i != 0 and std.mem.order(u8, &self.ufrags[i - 1].value, &index.value) != .lt) return error.InvalidSnapshot;
            const row = self.rows[try self.rowIndex(index.key)];
            if (!std.mem.eql(u8, &row.ufrag, &index.value)) return error.InvalidSnapshot;
        }
        for (self.groups, 0..) |group, i| {
            if (group.count == 0 or (i != 0 and !callLess(self.groups[i - 1].call, group.call))) return error.InvalidSnapshot;
            var count: u32 = 0;
            for (self.rows) |row| if (std.meta.eql(row.key.call, group.call) and row.identity.mode == .legacy_group) {
                count += 1;
            };
            if (count != group.count) return error.InvalidSnapshot;
        }
        for (self.ssrcs, 0..) |slot, i| {
            if (!slot.live) {
                if (!std.meta.eql(slot, SsrcSlot{})) return error.InvalidSnapshot;
                continue;
            }
            const key = slot.key orelse return error.InvalidSnapshot;
            const endpoint = slot.endpoint orelse return error.InvalidSnapshot;
            const row = self.rows[try self.rowIndex(key)];
            if (slot.ssrc == 0 or row.ssrc != slot.ssrc or !std.meta.eql(row.identity.stamp.endpoint, endpoint)) return error.InvalidSnapshot;
            for (self.ssrcs[0..i]) |prior| if (prior.live and prior.ssrc == slot.ssrc) return error.InvalidSnapshot;
        }
        for (self.crypto, 0..) |slot, i| {
            if (!slot.live) {
                if (!std.meta.eql(slot, CryptoSlot{})) return error.InvalidSnapshot;
                continue;
            }
            if (slot.endpoint == null or !validRoutingRemote(slot.addr)) return error.InvalidSnapshot;
            for (slot.addr.ip[slot.addr.ip_len..]) |byte| if (byte != 0) return error.InvalidSnapshot;
            var found = false;
            for (self.rows) |row| if (std.meta.eql(row.identity.stamp.endpoint, slot.endpoint.?)) {
                found = true;
                break;
            };
            if (!found) return error.InvalidSnapshot;
            for (self.crypto[0..i]) |prior| if (prior.live and routingAddressEqual(prior.addr, slot.addr)) return error.InvalidSnapshot;
        }
        for (self.offered_fps, 0..) |row, i| {
            if (row.key.len == 0 or row.key.len > 256 or std.mem.indexOfScalar(u8, row.key, 0) == null or
                (i != 0 and std.mem.order(u8, self.offered_fps[i - 1].key, row.key) != .lt)) return error.InvalidSnapshot;
        }
        if (self.queue.capacity == 0 or self.queue.capacity > std.math.maxInt(u16) or self.queue.payload_limit < 12 or self.queue.payload_limit > media_socket.max_datagram or self.queue.head >= self.queue.capacity or self.queue.next_ordinal == 0 or self.queue.next_fence == 0 or self.queue.completed != self.queue.next_ordinal - 1 or self.queue.head != self.queue.completed % self.queue.capacity or (self.queue.last_disposition != null) != (self.queue.completed != 0)) return error.InvalidSnapshot;
        if (try self.snapshotBytes() > limits.max_bytes) return error.Capacity;
    }

    fn captureLocked(owner: *MediaPlane, allocator: std.mem.Allocator, limits: Limits) !PhysicalSnapshot {
        if (owner.physical_rows.count() > limits.max_rows or owner.offered_fps.count() > limits.max_offered) return error.Capacity;
        const queue = owner.routing_egress orelse return error.QueueUnavailable;
        var remaining = limits.max_bytes;
        try consumeSnapshotBytes(&remaining, 1, @sizeOf(PhysicalSnapshot));
        try consumeSnapshotBytes(&remaining, owner.physical_rows.count(), @sizeOf(Row));
        try consumeSnapshotBytes(&remaining, owner.physical_ufrags.count(), @sizeOf(Ufrag));
        try consumeSnapshotBytes(&remaining, owner.physical_groups.count(), @sizeOf(Group));
        try consumeSnapshotBytes(&remaining, owner.offered_fps.count(), @sizeOf(Fingerprint));
        try consumeSnapshotBytes(&remaining, queue.rows.len, @sizeOf(RoutingEgressRow));
        try consumeSnapshotBytes(&remaining, queue.rows.len, queue.payload_limit);
        var offered_preflight = owner.offered_fps.keyIterator();
        while (offered_preflight.next()) |key| try consumeSnapshotBytes(&remaining, key.*.len, 1);
        const socket = if (owner.socket) |*held| try held.capture() else return error.NotPrepared;
        var transport_limits = limits.transport;
        const transport_budget = std.math.add(usize, remaining, @sizeOf(MediaTransport.Snapshot)) catch return error.Capacity;
        transport_limits.max_bytes = @min(transport_limits.max_bytes, transport_budget);
        var transport = try owner.transport.capture(allocator, transport_limits);
        errdefer transport.deinit();
        try consumeTransportBytes(&remaining, &transport);
        try consumeSnapshotBytes(&remaining, owner.srtp_hub.peers.len, @sizeOf(sfu_srtp.SfuSrtp.Snapshot.Peer));
        var srtp_snapshot = try owner.srtp_hub.capture(allocator);
        errdefer srtp_snapshot.deinit();
        var dtls12: ?dtls_server.Terminator.Snapshot = null;
        errdefer if (dtls12) |*term| term.deinit();
        if (owner.dtls) |term| {
            try consumeSnapshotBytes(&remaining, term.sessions.len, @sizeOf(?dtls_server.Terminator.SessionSnapshot));
            dtls12 = try term.capture(allocator);
        }
        var dtls13: ?dtls13_server.Terminator.Snapshot = null;
        errdefer if (dtls13) |*term| term.deinit();
        if (owner.dtls13) |term| {
            try consumeSnapshotBytes(&remaining, term.sessions.len, @sizeOf(?dtls13_server.Terminator.SessionSnapshot));
            dtls13 = try term.capture(allocator);
        }

        const keys = try allocator.alloc(routing.EndpointKey, owner.physical_rows.count());
        defer allocator.free(keys);
        var ki = owner.physical_rows.keyIterator();
        var n: usize = 0;
        while (ki.next()) |key| : (n += 1) keys[n] = key.*;
        std.mem.sort(routing.EndpointKey, keys, {}, struct {
            fn less(_: void, a: routing.EndpointKey, b: routing.EndpointKey) bool {
                return keyLess(a, b);
            }
        }.less);
        const rows = try allocator.alloc(Row, keys.len);
        var row_count: usize = 0;
        errdefer {
            for (rows[0..row_count]) |*row| row.deinit();
            allocator.free(rows);
        }
        for (keys) |key| {
            rows[row_count] = try Row.fromLive(key, owner.physical_rows.getPtr(key).?, allocator, &remaining);
            row_count += 1;
        }
        const ufrags = try allocator.alloc(Ufrag, owner.physical_ufrags.count());
        errdefer allocator.free(ufrags);
        var ui = owner.physical_ufrags.iterator();
        n = 0;
        while (ui.next()) |entry| : (n += 1) ufrags[n] = .{ .value = entry.key_ptr.*, .key = entry.value_ptr.* };
        std.mem.sort(Ufrag, ufrags, {}, struct {
            fn less(_: void, a: Ufrag, b: Ufrag) bool {
                return std.mem.order(u8, &a.value, &b.value) == .lt;
            }
        }.less);

        const calls = try allocator.alloc(routing.CallId, owner.physical_groups.count());
        defer allocator.free(calls);
        var gi = owner.physical_groups.keyIterator();
        n = 0;
        while (gi.next()) |call| : (n += 1) calls[n] = call.*;
        std.mem.sort(routing.CallId, calls, {}, struct {
            fn less(_: void, a: routing.CallId, b: routing.CallId) bool {
                return callLess(a, b);
            }
        }.less);
        const groups = try allocator.alloc(Group, calls.len);
        var group_count: usize = 0;
        errdefer {
            for (groups[0..group_count]) |*group| std.crypto.secureZero(u8, &group.key);
            allocator.free(groups);
        }
        for (calls) |call| {
            const source = owner.physical_groups.getPtr(call).?;
            groups[group_count] = .{ .call = call, .key = source.key, .count = source.count };
            group_count += 1;
        }

        const offered_fps = try allocator.alloc(Fingerprint, owner.offered_fps.count());
        var offered_count: usize = 0;
        errdefer {
            for (offered_fps[0..offered_count]) |row| allocator.free(row.key);
            allocator.free(offered_fps);
        }
        var fi = owner.offered_fps.iterator();
        while (fi.next()) |entry| {
            offered_fps[offered_count] = .{ .key = try allocator.dupe(u8, entry.key_ptr.*), .digest = entry.value_ptr.* };
            offered_count += 1;
        }
        std.mem.sort(Fingerprint, offered_fps, {}, struct {
            fn less(_: void, a: Fingerprint, b: Fingerprint) bool {
                return std.mem.order(u8, a.key, b.key) == .lt;
            }
        }.less);
        var ssrcs: [sfu_srtp.max_owners]SsrcSlot = @splat(.{});
        for (owner.physical_ssrcs, &ssrcs) |source, *target| {
            if (source.live) target.* = .{ .live = true, .ssrc = source.ssrc, .key = source.key, .endpoint = source.endpoint };
        }
        var crypto: [sfu_srtp.max_peers]CryptoSlot = @splat(.{});
        for (owner.routing_crypto, &crypto) |source, *target| {
            if (source.live) target.* = .{ .live = true, .endpoint = source.endpoint, .binding_revision = source.binding_revision, .addr = source.addr };
        }
        var fingerprint_buf: [128]u8 = @splat(0);
        if (owner.dtls_fingerprint_len > fingerprint_buf.len) return error.InvalidSnapshot;
        @memcpy(fingerprint_buf[0..owner.dtls_fingerprint_len], owner.dtls_fingerprint_buf[0..owner.dtls_fingerprint_len]);
        const snapshot: PhysicalSnapshot = .{ .allocator = allocator, .socket = socket, .csprng = RngState.capture(&owner.csprng), .stun_server = owner.stun_server, .discovered = owner.discovered, .max_frame_bytes = owner.max_frame_bytes, .max_upload_bytes = owner.max_upload_bytes, .cross_configured = owner.cross != null, .dtls_enabled = owner.dtls_enabled, .dtls_requested = owner.dtls_requested, .dtls13_enabled = owner.dtls13_enabled, .dtls13_requested = owner.dtls13_requested, .dtls_fingerprint_buf = fingerprint_buf, .dtls_fingerprint_len = owner.dtls_fingerprint_len, .dtls12 = dtls12, .dtls13 = dtls13, .srtp = srtp_snapshot, .transport = transport, .rows = rows, .ufrags = ufrags, .groups = groups, .ssrcs = ssrcs, .crypto = crypto, .offered_fps = offered_fps, .queue = .{ .capacity = queue.rows.len, .payload_limit = queue.payload_limit, .head = queue.head, .next_ordinal = queue.next_ordinal, .completed = queue.completed, .last_disposition = queue.last_disposition, .next_fence = queue.next_fence }, .rtcp_out_head = owner.rtcp_out_head, .physical_revision = owner.physical_revision, .next_routing_inbound = owner.next_routing_inbound, .routing_ingress_refused = owner.routing_ingress_refused, .routing_ingress_completed = owner.routing_ingress_completed, .routing_last_ingress_error = owner.routing_last_ingress_error };
        try snapshot.validate(limits);
        return snapshot;
    }

    /// All allocations and key reconstruction happen off-owner using the same
    /// complete physical ClientId remap as Domain. Publication requires a
    /// separate authenticated graph join and a no-fail owner swap.
    pub fn prepareRemappedRestore(self: *const PhysicalSnapshot, allocator: std.mem.Allocator, remaps: []const routing.ClientRemap, limits: Limits) !PhysicalState {
        try self.validate(limits);
        try self.validateRemaps(remaps);
        var candidate = PhysicalState{ .allocator = allocator, .csprng = self.csprng, .socket = self.socket, .stun_server = self.stun_server, .discovered = self.discovered, .max_frame_bytes = self.max_frame_bytes, .max_upload_bytes = self.max_upload_bytes, .cross_configured = self.cross_configured, .dtls_enabled = self.dtls_enabled, .dtls_requested = self.dtls_requested, .dtls13_enabled = self.dtls13_enabled, .dtls13_requested = self.dtls13_requested, .dtls_fingerprint_buf = self.dtls_fingerprint_buf, .dtls_fingerprint_len = self.dtls_fingerprint_len, .transport = MediaTransport.init(allocator), .srtp = sfu_srtp.SfuSrtp.init(allocator), .ssrcs = @splat(.{}), .crypto = @splat(.{}), .queue = null, .rtcp_out_head = self.rtcp_out_head, .physical_revision = self.physical_revision, .next_routing_inbound = self.next_routing_inbound, .routing_ingress_refused = self.routing_ingress_refused, .routing_ingress_completed = self.routing_ingress_completed, .routing_last_ingress_error = self.routing_last_ingress_error };
        errdefer candidate.deinit();
        try candidate.rows.ensureTotalCapacity(allocator, @intCast(self.rows.len));
        try candidate.ufrags.ensureTotalCapacity(allocator, @intCast(self.ufrags.len));
        try candidate.groups.ensureTotalCapacity(allocator, @intCast(self.groups.len));
        try candidate.offered_fps.ensureTotalCapacity(allocator, @intCast(self.offered_fps.len));
        for (self.rows) |row| {
            var rtx = try rtp_nack.RetransmitBuffer.prepareRestore(allocator, &row.rtx, media_transport.rtx_capacity, limits.max_bytes);
            errdefer rtx.deinit();
            var cache = try rtp_nack.PerSsrcRetransmitBuffer.prepareRestore(allocator, &row.cache, media_transport.rtx_capacity, sfu_srtp.max_owners, limits.max_bytes);
            errdefer cache.deinit();
            const key = try remappedKey(remaps, row.key);
            var identity = row.identity;
            identity.reference.offering_client = key.client;
            identity.stamp.offering_client = key.client;
            candidate.rows.putAssumeCapacity(key, .{ .identity = identity, .profile = row.profile, .kind_bits = row.kind_bits, .expected_fp = row.expected_fp, .max_temporal = row.max_temporal, .physical_cache = cache, .endpoint = .{ .ufrag = row.ufrag, .pwd = row.pwd, .remote = row.remote, .max_spatial = row.max_spatial, .ssrc = row.ssrc, .rx_packets = row.rx_packets, .rx_bytes = row.rx_bytes, .rtx = rtx } });
        }
        for (self.ufrags) |row| candidate.ufrags.putAssumeCapacity(row.value, try remappedKey(remaps, row.key));
        for (self.groups) |row| candidate.groups.putAssumeCapacity(row.call, .{ .key = row.key, .count = row.count });
        for (self.ssrcs, &candidate.ssrcs) |source, *target| {
            if (source.live) target.* = .{ .live = true, .ssrc = source.ssrc, .key = try remappedKey(remaps, source.key.?), .endpoint = source.endpoint.? };
        }
        for (self.crypto, &candidate.crypto) |source, *target| {
            if (source.live) target.* = .{ .live = true, .endpoint = source.endpoint.?, .binding_revision = source.binding_revision, .addr = source.addr };
        }
        candidate.transport = try MediaTransport.prepareRestore(allocator, &self.transport, limits.transport);
        candidate.srtp = try sfu_srtp.SfuSrtp.prepareRestore(allocator, &self.srtp);
        if (self.dtls12) |*term| {
            var restored = try dtls_server.Terminator.prepareRestore(allocator, term, .{ .cert_digest = peer_verify.certDigest(term.identity.cert_der[0..term.identity.cert_len]), .session_capacity = dtls_server.default_max_sessions, .request_client_cert = true });
            const boxed = allocator.create(dtls_server.Terminator) catch |err| {
                restored.deinit();
                return err;
            };
            boxed.* = restored.term;
            std.crypto.secureZero(u8, std.mem.asBytes(&restored.term));
            candidate.dtls12 = boxed;
        }
        if (self.dtls13) |*term| {
            var restored = try dtls13_server.Terminator.prepareRestore(allocator, term, .{ .cert_digest = peer_verify.certDigest(term.identity.cert_der[0..term.identity.cert_len]), .session_capacity = dtls13_server.default_max_sessions, .request_client_cert = true });
            const boxed = allocator.create(dtls13_server.Terminator) catch |err| {
                restored.deinit();
                return err;
            };
            boxed.* = restored.term;
            std.crypto.secureZero(u8, std.mem.asBytes(&restored.term));
            candidate.dtls13 = boxed;
        }
        for (self.offered_fps) |row| {
            const key = try allocator.dupe(u8, row.key);
            errdefer allocator.free(key);
            candidate.offered_fps.putAssumeCapacity(key, row.digest);
        }
        const queue = try allocator.create(RoutingEgressQueue);
        errdefer allocator.destroy(queue);
        const rows = try allocator.alloc(RoutingEgressRow, self.queue.capacity);
        errdefer allocator.free(rows);
        const payloads = try allocator.alloc(u8, try std.math.mul(usize, self.queue.capacity, self.queue.payload_limit));
        @memset(payloads, 0);
        queue.* = .{ .rows = rows, .payloads = payloads, .payload_limit = self.queue.payload_limit, .head = self.queue.head, .next_ordinal = self.queue.next_ordinal, .completed = self.queue.completed, .last_disposition = self.queue.last_disposition, .next_fence = self.queue.next_fence, .pacer = defaultRoutingPacer(routingPacerNowUs()) };
        candidate.queue = queue;
        return candidate;
    }
};

pub const PhysicalState = struct {
    allocator: std.mem.Allocator,
    socket: media_socket.Snapshot,
    csprng: RngState,
    stun_server: ?TransportAddress,
    discovered: ?TransportAddress,
    max_frame_bytes: usize,
    max_upload_bytes: u64,
    cross_configured: bool,
    dtls_enabled: bool,
    dtls_requested: bool,
    dtls13_enabled: bool,
    dtls13_requested: bool,
    dtls_fingerprint_buf: [128]u8,
    dtls_fingerprint_len: usize,
    dtls12: ?*dtls_server.Terminator = null,
    dtls13: ?*dtls13_server.Terminator = null,
    srtp: sfu_srtp.SfuSrtp,
    transport: MediaTransport,
    rows: PhysicalRtcMap = .empty,
    ufrags: PhysicalUfragMap = .empty,
    groups: PhysicalGroupMap = .empty,
    ssrcs: [sfu_srtp.max_owners]PhysicalSsrc,
    crypto: [sfu_srtp.max_peers]RoutingCryptoAssociation,
    offered_fps: std.StringHashMapUnmanaged([peer_verify.digest_len]u8) = .empty,
    queue: ?*RoutingEgressQueue,
    rtcp_out_head: usize,
    physical_revision: u64,
    next_routing_inbound: u64,
    routing_ingress_refused: u64,
    routing_ingress_completed: u64,
    routing_last_ingress_error: ?anyerror,
    moved: bool = false,
    pub fn deinit(self: *PhysicalState) void {
        if (self.moved) {
            self.* = undefined;
            return;
        }
        var rows = self.rows.valueIterator();
        while (rows.next()) |row| {
            row.endpoint.rtx.deinit();
            row.physical_cache.deinit();
            row.wipe();
        }
        self.rows.deinit(self.allocator);
        self.ufrags.deinit(self.allocator);
        var groups = self.groups.valueIterator();
        while (groups.next()) |group| std.crypto.secureZero(u8, &group.key);
        self.groups.deinit(self.allocator);
        var offered = self.offered_fps.keyIterator();
        while (offered.next()) |key| self.allocator.free(key.*);
        self.offered_fps.deinit(self.allocator);
        self.transport.deinit();
        self.srtp.wipe();
        if (self.dtls13) |term| {
            const sessions = term.sessions;
            term.deinit();
            self.allocator.free(sessions);
            self.allocator.destroy(term);
        }
        if (self.dtls12) |term| {
            const sessions = term.sessions;
            term.deinit();
            self.allocator.free(sessions);
            self.allocator.destroy(term);
        }
        if (self.queue) |queue| {
            std.crypto.secureZero(u8, queue.payloads);
            self.allocator.free(queue.rows);
            self.allocator.free(queue.payloads);
            self.allocator.destroy(queue);
        }
        std.crypto.secureZero(u8, &self.csprng.state);
        self.* = undefined;
    }
};

test "Windows active WebRTC owner imports one socket and rolls back prepared physical state" {
    if (comptime @import("builtin").os.tag != .windows) return error.SkipZigTest;
    const source_domain = try routing.Domain.create(testing.allocator);
    var source_domain_live = true;
    defer if (source_domain_live) source_domain.destroyQuiesced() catch @panic("source Domain retained WebRTC binding");
    var source = try MediaPlane.initFallible(testing.allocator);
    defer source.deinit();
    source.dtls_enabled = true;
    source.dtls13_enabled = true;
    try source.prepareColdResources(testing.io, loopback_be, 0);
    const source_binding = try source_domain.bindWebrtc(&source);
    var source_binding_live = true;
    defer if (source_binding_live) source_domain.releaseWebrtc(source_binding) catch @panic("source WebRTC binding retained");
    try source.prepareRoutingEgress(source_domain, 2, 512);
    var source_queue_live = true;
    defer if (source_queue_live) source.disposeRoutingEgress(source_domain) catch @panic("source WebRTC queue retained");
    const limits: PhysicalSnapshot.Limits = .{ .max_rows = 8, .max_offered = 8, .max_bytes = 8 * 1024 * 1024, .transport = .{ .max_endpoints = 8, .max_groups = 8, .max_bytes = 8 * 1024 * 1024 } };
    var carry = try PhysicalSnapshot.captureLocked(&source, testing.allocator, limits);
    defer carry.deinit();
    try source.disposeRoutingEgress(source_domain);
    source_queue_live = false;
    try source_domain.releaseWebrtc(source_binding);
    source_binding_live = false;
    try source_domain.destroyQuiesced();
    source_domain_live = false;
    const expected: Policy = .{ .max_frame_bytes = source.max_frame_bytes, .max_upload_bytes = source.max_upload_bytes, .stun_server = source.stun_server, .dtls_requested = source.dtls_requested, .dtls13_requested = source.dtls13_requested, .cross_configured = false };
    var transfer = try windows_udp.duplicateForProcess(source.socket.?.fd, std.os.windows.GetCurrentProcessId());
    var candidate = try MediaPlane.initTransferredPhysical(testing.allocator, &transfer, &carry, expected, limits, null);
    defer candidate.deinit();
    try testing.expect(transfer.consumed);
    try testing.expect(candidate.socket.?.fd != source.socket.?.fd);
    try testing.expectEqual(carry.socket.port, candidate.port);
    try testing.expect(candidate.dtls == null and candidate.dtls13 == null and candidate.routing_egress == null);
    try candidate.prepareInheritedResources(testing.io);
    const specs = [_]runtime_pause.start_gate.ParticipantSpec{.{ .kind = .media_plane, .instance = 0, .owner_identity = &candidate }};
    const gate = try runtime_pause.start_gate.create(testing.allocator, testing.io, &specs);
    defer {
        candidate.requestStopAndWake();
        if (gate.view.inspect().phase == .preparing) gate.control.cancelAllAndJoin() else gate.control.joinAll();
        candidate.detachAfterJoined() catch unreachable;
        gate.control.destroyJoined();
    }
    try candidate.prepareDormantWorker(gate.control, gate.view, try gate.view.slot(.media_plane, 0, &candidate));
    try gate.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try candidate.requireParked();
    var state = try carry.prepareRemappedRestore(testing.allocator, &.{}, limits);
    defer state.deinit();
    var native = @import("native_media_transport.zig").NativeMediaTransport.init(testing.allocator);
    defer native.deinit();
    var calls: [0]routing.GraphCall = .{};
    var endpoints: [0]routing.GraphEndpoint = .{};
    var memberships: [0]routing.GraphMembership = .{};
    var policies: [0]routing.GraphBridgePolicy = .{};
    const graph: routing.GraphSnapshot = .{ .allocator = testing.allocator, .id = .{ .serial = 80_000_001 }, .revision = 2, .next_call = 1, .next_endpoint = 1, .next_stream = 1, .next_scope = 1, .next_binding = 3, .native_binding_serial = 1, .webrtc_binding_serial = 2, .calls = &calls, .endpoints = &endpoints, .memberships = &memberships, .bridge_policy = &policies };
    var prepared = try routing.prepareGraphRestore(testing.allocator, &graph, &native, &candidate);
    defer prepared.deinit();
    defer if (candidate.physical_restored) candidate.discardPreparedPhysicalState(&prepared);
    candidate.installPreparedPhysicalState(&state, &prepared);
    try testing.expect(state.moved and candidate.physical_restored);
    try testing.expect(candidate.routing_egress != null and candidate.routing_egress.?.rows.len == carry.queue.capacity);
    try testing.expectEqual(carry.dtls12 != null, candidate.dtls != null);
    try testing.expectEqual(carry.dtls13 != null, candidate.dtls13 != null);
    try testing.expectEqualDeep(carry.csprng, RngState.capture(&candidate.csprng));
    candidate.discardPreparedPhysicalState(&prepared);
    try candidate.requireRoutingReleasable();
    try testing.expect(candidate.socket != null and candidate.routing_egress == null and candidate.dtls == null and !candidate.physical_restored);
}

test "Windows Helix media plane imports idle DTLS owner and parks inherited worker" {
    if (comptime @import("builtin").os.tag != .windows) return error.SkipZigTest;
    var source = try MediaPlane.initFallible(testing.allocator);
    defer source.deinit();
    source.dtls_enabled = true;
    source.dtls13_enabled = true;
    try source.prepareColdResources(testing.io, loopback_be, 0);
    var consumed: [19]u8 = undefined;
    source.csprng.random().bytes(&consumed);
    source.srtp_hub.clock = 123;
    var carry = try source.captureUnstarted();
    defer carry.deinit();
    try testing.expect(carry.dtls12 != null);
    const source_fd = source.socket.?.fd;

    var transfer = try windows_udp.duplicateForProcess(source_fd, std.os.windows.GetCurrentProcessId());
    var successor = try MediaPlane.initTransferred(testing.allocator, &transfer, &carry, null);
    defer successor.deinit();
    try testing.expect(transfer.consumed);
    try testing.expect(successor.socket.?.fd != source_fd);
    try testing.expectEqual(carry.socket.port, successor.port);
    var restored = try successor.captureUnstarted();
    defer restored.deinit();
    try testing.expectEqualDeep(carry.csprng, restored.csprng);
    try testing.expectEqualDeep(carry.dtls12, restored.dtls12);
    try testing.expectEqualDeep(carry.dtls13, restored.dtls13);
    try testing.expectEqual(carry.srtp_clock, restored.srtp_clock);
    try testing.expectEqualDeep(carry.socket, try source.socket.?.capture());

    try successor.prepareInheritedResources(testing.io);
    const specs = [_]runtime_pause.start_gate.ParticipantSpec{.{ .kind = .media_plane, .instance = 0, .owner_identity = &successor }};
    const gate = try runtime_pause.start_gate.create(testing.allocator, testing.io, &specs);
    defer {
        successor.requestStopAndWake();
        if (gate.view.inspect().phase == .preparing) gate.control.cancelAllAndJoin() else gate.control.joinAll();
        successor.detachAfterJoined() catch unreachable;
        gate.control.destroyJoined();
    }
    try successor.prepareDormantWorker(gate.control, gate.view, try gate.view.slot(.media_plane, 0, &successor));
    try gate.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try successor.requireParked();
    try testing.expect(!successor.runtime.entered.load(.acquire));
    try successor.requireRoutingAttachable();
    const candidate_domain = try routing.Domain.create(testing.allocator);
    const candidate_binding = try candidate_domain.bindWebrtc(&successor);
    try successor.requireRoutingReleasable();
    try candidate_domain.releaseWebrtc(candidate_binding);
    try candidate_domain.destroyQuiesced();

    gate.control.releaseAll();
    try testing.expectError(error.Busy, successor.requireRoutingAttachable());
    try testing.expectError(error.Busy, successor.requireRoutingReleasable());

    var invalid = carry;
    defer invalid.deinit();
    invalid.max_frame_bytes = 0;
    var rejected = try windows_udp.duplicateForProcess(source_fd, std.os.windows.GetCurrentProcessId());
    try testing.expectError(error.InvalidSnapshot, MediaPlane.initTransferred(testing.allocator, &rejected, &invalid, null));
    try testing.expect(rejected.consumed);
    try testing.expectEqualDeep(carry.socket, try source.socket.?.capture());
}

test "companion runtime media plane actual pause idle DTLS identity random stream and rollback" {
    // Raw-fd fcntl has no libc-free Windows mapping yet.
    if (comptime @import("builtin").os.tag == .windows) return error.SkipZigTest;
    var owner = try MediaPlane.initFallible(testing.allocator);
    var owner_live = true;
    defer if (owner_live) owner.deinit();
    owner.dtls_enabled = true;
    owner.dtls13_enabled = true;
    try owner.prepareColdResources(testing.io, loopback_be, 0);
    try testing.expect(owner.dtls != null and owner.dtls13 != null);
    // Consume a non-block-aligned amount of future ICE randomness, and retain
    // binding recency even with no current peer. Both are actual engine state.
    var consumed: [19]u8 = undefined;
    owner.csprng.random().bytes(&consumed);
    owner.dtls.?.verify_bindings.tick = 54;
    owner.dtls13.?.verify_bindings.tick = 91;
    owner.srtp_hub.clock = 123;
    const specs = [_]runtime_pause.start_gate.ParticipantSpec{.{ .kind = .media_plane, .instance = 0, .owner_identity = &owner }};
    const gate = try runtime_pause.start_gate.create(testing.allocator, testing.io, &specs);
    defer {
        owner.requestStopAndWake();
        if (gate.view.inspect().phase == .preparing) gate.control.cancelAllAndJoin() else gate.control.joinAll();
        owner.detachAfterJoined() catch unreachable;
        owner_live = false;
        owner.deinit();
        gate.control.destroyJoined();
    }
    const token = try owner.requestPause(1);
    try owner.prepareDormantWorker(gate.control, gate.view, try gate.view.slot(.media_plane, 0, &owner));
    try gate.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    gate.control.releaseAll();
    try owner.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try owner.requireActivated();
    var carry = try owner.capturePaused(token);
    defer carry.deinit();
    var configured: Policy = .{ .max_frame_bytes = max_datagram, .max_upload_bytes = 16 * 1024 * 1024, .stun_server = null, .dtls_requested = true, .dtls13_requested = true, .cross_configured = false };
    try carry.validateConfiguration(configured);
    configured.max_upload_bytes -= 1;
    try testing.expectError(error.ConfigMismatch, carry.validateConfiguration(configured));
    const sys = std.posix.system;
    const arg: if (@import("builtin").os.tag == .linux) usize else c_int = 0;
    for (0..5) |fail_index| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        const fd = sys.fcntl(owner.socket.?.fd, (if (@import("builtin").os.tag == .openbsd) @as(c_int, 10) else std.posix.F.DUPFD_CLOEXEC), arg);
        try testing.expect(std.posix.errno(fd) == .SUCCESS);
        if (fail_index < 4) {
            try testing.expectError(error.OutOfMemory, MediaPlane.initInherited(failing.allocator(), @intCast(fd), &carry, null));
            try testing.expect(std.posix.errno(sys.fcntl(@intCast(fd), std.posix.F.GETFD, arg)) != .SUCCESS);
        } else {
            var successor = try MediaPlane.initInherited(failing.allocator(), @intCast(fd), &carry, null);
            defer successor.deinit();
            var same = try successor.captureUnstarted();
            defer same.deinit();
            try testing.expectEqualDeep(carry.dtls12, same.dtls12);
            try testing.expectEqualDeep(carry.dtls13, same.dtls13);
            try testing.expectEqualDeep(carry.csprng, same.csprng);
            try testing.expectEqual(carry.srtp_clock, same.srtp_clock);
            try testing.expectEqualSlices(u8, owner.dtls_fingerprint_buf[0..owner.dtls_fingerprint_len], successor.dtls_fingerprint_buf[0..successor.dtls_fingerprint_len]);
            var old_random = owner.csprng;
            var new_random = successor.csprng;
            var old_bytes: [600]u8 = undefined;
            var new_bytes: [600]u8 = undefined;
            old_random.random().bytes(&old_bytes);
            new_random.random().bytes(&new_bytes);
            try testing.expectEqualSlices(u8, &old_bytes, &new_bytes);
            var cookie_old = owner.dtls.?.csprng;
            var cookie_new = successor.dtls.?.csprng;
            cookie_old.random().bytes(&old_bytes);
            cookie_new.random().bytes(&new_bytes);
            try testing.expectEqualSlices(u8, &old_bytes, &new_bytes);
            std.crypto.secureZero(u8, std.mem.asBytes(&old_random));
            std.crypto.secureZero(u8, std.mem.asBytes(&new_random));
            std.crypto.secureZero(u8, std.mem.asBytes(&cookie_old));
            std.crypto.secureZero(u8, std.mem.asBytes(&cookie_new));
        }
        var unchanged = try owner.capturePaused(token);
        defer unchanged.deinit();
        try testing.expectEqualDeep(carry, unchanged);
    }
    carry.dtls12.?.secret_key[1] ^= 1;
    if (carry.validate()) |_| return error.TestExpectedError else |_| {}
    carry.dtls12.?.secret_key[1] ^= 1;
    carry.dtls12.?.cert_der[carry.dtls12.?.cert_len - 1] ^= 1;
    try testing.expectError(error.BadSignature, carry.validate());
    carry.dtls12.?.cert_der[carry.dtls12.?.cert_len - 1] ^= 1;
    carry.csprng.offset = 481;
    try testing.expectError(error.InvalidSnapshot, carry.validate());
    carry.csprng = RngState.capture(&owner.csprng);
    owner.dtls.?.sessions[0].active = true;
    try testing.expectError(error.ActiveMediaContinuityUnsupported, owner.capturePaused(token));
    owner.dtls.?.sessions[0].active = false;
    _ = owner.dtls.?.verify_bindings.bind(.{}, @splat(3));
    try testing.expectError(error.ActiveMediaContinuityUnsupported, owner.capturePaused(token));
    owner.dtls.?.verify_bindings.clear(.{});
    _ = owner.allocate("#active", "alice") orelse return error.TestUnexpectedResult;
    try testing.expectError(error.ActiveMediaContinuityUnsupported, owner.capturePaused(token));
    owner.remove("#active", "alice");
    try owner.resumePaused(token);
    const depart_deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    const second = while (true) {
        const next = owner.requestPause(2) catch |err| {
            if (err != error.Busy) return err;
            if (std.Io.Clock.awake.now(testing.io).nanoseconds >= depart_deadline.raw.nanoseconds) return error.TestUnexpectedResult;
            std.Thread.yield() catch {};
            continue;
        };
        break next;
    };
    try owner.awaitPaused(second, std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try testing.expectEqual(@as(usize, 1), gate.view.inspect().spawned);
    try owner.resumePaused(second);
}

pub const Policy = struct {
    max_frame_bytes: usize,
    max_upload_bytes: u64,
    stun_server: ?TransportAddress,
    dtls_requested: bool,
    dtls13_requested: bool,
    cross_configured: bool,
};
fn validateCarryAddress(address: TransportAddress) !void {
    if (address.port == 0 or (address.ip_len != 4 and address.ip_len != 16)) return error.InvalidSnapshot;
    for (address.ip[address.ip_len..]) |byte| if (byte != 0) return error.InvalidSnapshot;
}

test "active media DTO idle DTLS exhausted negative fingerprint authority survives owned restore" {
    // Raw-fd fcntl has no libc-free Windows mapping yet.
    if (comptime @import("builtin").os.tag == .windows) return error.SkipZigTest;
    var owner = try MediaPlane.initFallible(testing.allocator);
    defer owner.deinit();
    owner.dtls_enabled = true;
    owner.dtls13_enabled = true;
    try owner.prepareColdResources(testing.io, loopback_be, 0);
    owner.dtls.?.verify_bindings.tick = std.math.maxInt(u64);
    owner.dtls13.?.verify_bindings.tick = std.math.maxInt(u64);
    // Actual void bind call paths discard the failed bool; the negative latch
    // must survive even though no fingerprint slot was ever installed.
    const addr = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, 41234);
    owner.dtls.?.bindExpectedFingerprint(addr, @splat(9));
    owner.dtls13.?.bindExpectedFingerprint(addr, @splat(9));
    var carry = try owner.captureUnstarted();
    defer carry.deinit();
    try testing.expect(carry.dtls12.?.binding_exhausted and carry.dtls13.?.binding_exhausted);
    const sys = std.posix.system;
    const arg: if (@import("builtin").os.tag == .linux) usize else c_int = 0;
    const duplicate = sys.fcntl(owner.socket.?.fd, (if (@import("builtin").os.tag == .openbsd) @as(c_int, 10) else std.posix.F.DUPFD_CLOEXEC), arg);
    try testing.expect(std.posix.errno(duplicate) == .SUCCESS);
    var restored = try MediaPlane.initInherited(testing.allocator, @intCast(duplicate), &carry, null);
    defer restored.deinit();
    try testing.expect(restored.dtls.?.verify_bindings.exhausted and restored.dtls13.?.verify_bindings.exhausted);
    restored.dtls.?.bindExpectedFingerprint(addr, @splat(10));
    restored.dtls13.?.bindExpectedFingerprint(addr, @splat(10));
    try testing.expect(restored.dtls.?.exportedKeys(addr) == null);
    try testing.expect(restored.dtls13.?.exportedKeys(addr) == null);
    carry.dtls12.?.binding_tick -= 1;
    try testing.expectError(error.InvalidSnapshot, carry.validate());
    carry.dtls12.?.binding_tick += 1;
    try carry.validate();
}

const PhysicalRtcEndpoint = struct {
    max_temporal: u3 = 7,
    identity: routing.EndpointObservation,
    profile: media_rooms.CallProfile,
    kind_bits: u8,
    expected_fp: ?[peer_verify.digest_len]u8,
    physical_cache: rtp_nack.PerSsrcRetransmitBuffer,
    endpoint: media_transport.Endpoint,
    fn wipe(self: *@This()) void {
        std.crypto.secureZero(u8, &self.endpoint.ufrag);
        std.crypto.secureZero(u8, &self.endpoint.pwd);
    }
};
fn validatePhysicalRtpPacket(row: PhysicalRtcEndpoint, bytes: []const u8) !u8 {
    const header = try rtp_profile.decodeHeader(bytes);
    if (!profileAcceptsPayloadType(row.profile, row.kind_bits, header.header.payload_type)) return error.ProfileDenied;
    const extension = try @import("../proto/rtp_ext.zig").find(bytes, @import("../proto/rtp_ext.zig").spatial_layer_id);
    if (extension) |layer| {
        if (layer.len != 1) return error.InvalidIngress;
        return layer[0];
    }
    return 0;
}
fn requirePhysicalRtpPacketPolicy(row: PhysicalRtcEndpoint, bytes: []const u8) !void {
    const spatial = try validatePhysicalRtpPacket(row, bytes);
    if (spatial > row.endpoint.max_spatial) return error.ProfileDenied;
}
const PhysicalRtcMap = std.AutoHashMapUnmanaged(routing.EndpointKey, PhysicalRtcEndpoint);
const PhysicalUfragMap = std.AutoHashMapUnmanaged([media_transport.ufrag_len]u8, routing.EndpointKey);
const PhysicalGroup = struct { key: [media_transport.group_key_len]u8, count: u32 };
const PhysicalGroupMap = std.AutoHashMapUnmanaged(routing.CallId, PhysicalGroup);
const RtcMapState = struct { metadata: usize, count: u32, capacity: u32 };
fn rtcMapState(map: anytype) RtcMapState {
    return .{ .metadata = if (map.metadata) |ptr| @intFromPtr(ptr) else 0, .count = map.count(), .capacity = map.capacity() };
}
fn rtcDigest(row: PhysicalRtcEndpoint) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    std.hash.autoHash(&hash, row.identity);
    std.hash.autoHash(&hash, row.kind_bits);
    std.hash.autoHash(&hash, row.expected_fp);
    std.hash.autoHash(&hash, row.profile.codec_count);
    std.hash.autoHash(&hash, row.profile.fec);
    for (row.profile.slice()) |codec| std.hash.autoHash(&hash, codec);
    hash.update(&row.endpoint.ufrag);
    hash.update(&row.endpoint.pwd);
    std.hash.autoHash(&hash, row.endpoint.remote);
    std.hash.autoHash(&hash, row.endpoint.max_spatial);
    std.hash.autoHash(&hash, row.max_temporal);
    std.hash.autoHash(&hash, row.endpoint.ssrc);
    std.hash.autoHash(&hash, row.endpoint.rx_packets);
    std.hash.autoHash(&hash, row.endpoint.rx_bytes);
    hash.update(&row.physical_cache.observationDigest());
    std.hash.autoHash(&hash, @intFromPtr(row.physical_cache.allocator.ptr));
    std.hash.autoHash(&hash, @intFromPtr(row.physical_cache.allocator.vtable));
    const rtx = row.endpoint.rtx;
    std.hash.autoHash(&hash, @intFromPtr(rtx.packets.items.ptr));
    std.hash.autoHash(&hash, rtx.packets.items.len);
    std.hash.autoHash(&hash, rtx.packets.capacity);
    std.hash.autoHash(&hash, rtx.capacity);
    std.hash.autoHash(&hash, rtx.newest_ext_seq);
    std.hash.autoHash(&hash, @intFromPtr(rtx.allocator.ptr));
    std.hash.autoHash(&hash, @intFromPtr(rtx.allocator.vtable));
    // OLD retransmission custody includes the actual bytes and original spans.
    for (rtx.packets.items) |packet| {
        std.hash.autoHash(&hash, packet.seq);
        std.hash.autoHash(&hash, packet.ext_seq);
        std.hash.autoHash(&hash, packet.sent_ms);
        std.hash.autoHash(&hash, @intFromPtr(packet.bytes.ptr));
        std.hash.autoHash(&hash, packet.bytes.len);
        hash.update(packet.bytes);
    }
    return hash.finalResult();
}
pub const HostAdvertisement = struct {
    host: [255]u8 = @splat(0),
    host_len: u8 = 0,
    pub fn hostSlice(self: *const HostAdvertisement) []const u8 {
        return self.host[0..self.host_len];
    }
};
fn validateAdvertisementHost(host: []const u8) !void {
    if (host.len == 0 or host.len > 255 or std.mem.indexOfAny(u8, host, "\r\n\x00") != null) return error.InvalidHost;
}
fn selectAdvertisementHost(discovered: ?TransportAddress, fallback: []const u8) !HostAdvertisement {
    try validateAdvertisementHost(fallback);
    var result: HostAdvertisement = .{};
    const selected = if (discovered) |address| blk: {
        if (address.ip_len != 4 or address.port == 0) return error.InvalidHost;
        break :blk try std.fmt.bufPrint(&result.host, "{d}.{d}.{d}.{d}", .{ address.ip[0], address.ip[1], address.ip[2], address.ip[3] });
    } else fallback;
    if (discovered == null) @memcpy(result.host[0..selected.len], selected);
    result.host_len = @intCast(selected.len);
    return result;
}
const HostSocketObservation = struct { fd: media_socket.SocketHandle, snapshot: media_socket.Snapshot };
const AdvertisementHostPlan = struct {
    owner: *MediaPlane,
    domain: *routing.Domain,
    channel: []u8,
    native: routing.EndpointObservation,
    revision: u64,
    preview: HostAdvertisement,
    fallback: HostAdvertisement,
    discovered: ?TransportAddress,
    stun_server: ?TransportAddress,
    socket: ?HostSocketObservation,
    port: u16,
};
fn hostPlan(candidate: *PreparedAdvertisementHost) *AdvertisementHostPlan {
    return @ptrCast(@alignCast(candidate));
}
/// Lifetime is the source-owned candidate's lexical lifetime, not a copied
/// value proof. No independent admission/ready/credential constructor exists.
pub const PreparedAdvertisementHost = opaque {
    pub fn preview(self: *PreparedAdvertisementHost) HostAdvertisement {
        return hostPlan(self).preview;
    }
    pub fn validateLocked(self: *PreparedAdvertisementHost, domain: *routing.Domain, scope: *const routing.Locked, offers: *routing.PreparedOffers, expected_fallback: []const u8) !void {
        const plan = hostPlan(self);
        if (plan.domain != domain or !std.mem.eql(u8, plan.fallback.hostSlice(), expected_fallback)) return error.StaleCandidate;
        try offers.requireEndpointLocked(domain, scope, plan.channel, plan.native);
        const owner = plan.owner;
        try domain.requireWebrtcBindingLocked(scope, owner.routing_binding orelse return error.NotRoutingBound, owner);
        lockSpin(&owner.mutex);
        defer owner.mutex.unlock();
        if (owner.routing_closed or owner.physical_revision != plan.revision or owner.stop_flag.load(.acquire) or owner.port != plan.port or
            !std.meta.eql(owner.discovered, plan.discovered) or !std.meta.eql(owner.stun_server, plan.stun_server) or
            (owner.socket == null) != (plan.socket == null)) return error.StaleCandidate;
        if (plan.socket) |socket| if (owner.socket.?.fd != socket.fd or owner.socket.?.recv_timeout_ms != socket.snapshot.recv_timeout_ms) return error.StaleCandidate;
    }
    pub fn deinit(self: *PreparedAdvertisementHost) void {
        const plan = hostPlan(self);
        const owner = plan.owner;
        owner.allocator.free(plan.channel);
        owner.allocator.destroy(plan);
        owner.finishPhysicalPlan();
    }
};

pub const WebrtcAdvertisement = struct {
    host: [255]u8 = @splat(0),
    host_len: u8 = 0,
    port: u16,
    fingerprint: [128]u8 = @splat(0),
    fingerprint_len: u8 = 0,
    pub fn hostSlice(self: *const WebrtcAdvertisement) []const u8 {
        return self.host[0..self.host_len];
    }
    pub fn fingerprintSlice(self: *const WebrtcAdvertisement) []const u8 {
        return self.fingerprint[0..self.fingerprint_len];
    }
};
const WebrtcOfferAdvertisement = struct {
    preview: WebrtcAdvertisement,
    socket_fd: media_socket.SocketHandle,
    socket: media_socket.Snapshot,
    discovered: ?TransportAddress,
    stun_server: ?TransportAddress,
    max_frame_bytes: usize,
    max_upload_bytes: u64,
    dtls_requested: bool,
    dtls13_requested: bool,
    dtls_enabled: bool,
    dtls13_enabled: bool,
    term12: ?*dtls_server.Terminator,
    term13: ?*dtls13_server.Terminator,
    mutual12: ?bool,
    mutual13: ?bool,
};
fn copyCurrentDtlsAdvertisement(owner: *const MediaPlane, out: *[128]u8) !u8 {
    var length: usize = 0;
    if (owner.dtls) |term| {
        if (term.cert_len == 0 or term.cert_len > term.cert_der.len) return error.DtlsUnavailable;
        const line = try term.fingerprintLine(out);
        length = line.len;
    }
    if (owner.dtls13) |term| {
        if (term.cert_len == 0 or term.cert_len > term.cert_der.len) return error.DtlsUnavailable;
        var other: [128]u8 = undefined;
        const line = try term.fingerprintLine(&other);
        if (length != 0 and !std.mem.eql(u8, out[0..length], line)) return error.DtlsCertificateMismatch;
        if (length == 0) {
            @memcpy(out[0..line.len], line);
            length = line.len;
        }
    }
    if (owner.dtls_fingerprint_len > owner.dtls_fingerprint_buf.len or owner.dtls_fingerprint_len != length or
        !std.mem.eql(u8, owner.dtls_fingerprint_buf[0..length], out[0..length])) return error.DtlsCertificateMismatch;
    return @intCast(length);
}
fn webrtcAdvertisementMatches(owner: *const MediaPlane, observation: *const WebrtcOfferAdvertisement) bool {
    const socket = owner.socket orelse return false;
    if (socket.fd != observation.socket_fd or socket.recv_timeout_ms != observation.socket.recv_timeout_ms or owner.port != observation.socket.port or
        !std.meta.eql(owner.discovered, observation.discovered) or !std.meta.eql(owner.stun_server, observation.stun_server) or
        owner.max_frame_bytes != observation.max_frame_bytes or owner.max_upload_bytes != observation.max_upload_bytes or
        owner.dtls_requested != observation.dtls_requested or owner.dtls13_requested != observation.dtls13_requested or
        owner.dtls_enabled != observation.dtls_enabled or owner.dtls13_enabled != observation.dtls13_enabled or
        owner.dtls != observation.term12 or owner.dtls13 != observation.term13 or
        !std.meta.eql(if (owner.dtls) |term| @as(?bool, term.request_client_cert) else null, observation.mutual12) or
        !std.meta.eql(if (owner.dtls13) |term| @as(?bool, term.request_client_cert) else null, observation.mutual13) or owner.stop_flag.load(.acquire)) return false;
    // Certificates are immutable for these source-pinned engine lifetimes. This
    // reads no session/cookie/crypto mutable state and makes no allocator/syscall.
    var actual: [128]u8 = undefined;
    const length = copyCurrentDtlsAdvertisement(owner, &actual) catch return false;
    return length == observation.preview.fingerprint_len and std.mem.eql(u8, actual[0..length], observation.preview.fingerprint[0..length]);
}

const WebrtcOfferPlan = struct {
    owner: *MediaPlane,
    domain: *routing.Domain,
    revision: u64,
    key: routing.EndpointKey,
    channel: []u8 = &.{},
    old: ?PhysicalRtcEndpoint,
    old_digest: ?[32]u8,
    next: PhysicalRtcEndpoint,
    old_group: ?PhysicalGroup,
    group: ?PhysicalGroup,
    rows_state: RtcMapState,
    ufrags_state: RtcMapState,
    groups_state: RtcMapState,
    dtls_enabled: bool,
    dtls13_enabled: bool,
    advertisement: ?WebrtcOfferAdvertisement = null,
    rows: ?PhysicalRtcMap = null,
    ufrags: ?PhysicalUfragMap = null,
    groups: ?PhysicalGroupMap = null,
    validated_scope: u64 = 0,
    committed: bool = false,
    fn wipe(self: *@This()) void {
        self.next.wipe();
        if (self.old) |*row| row.wipe();
        if (self.old_group) |*row| std.crypto.secureZero(u8, &row.key);
        if (self.group) |*row| std.crypto.secureZero(u8, &row.key);
    }
};
fn webrtcPlan(candidate: *PreparedWebrtcOffer) *WebrtcOfferPlan {
    return @ptrCast(@alignCast(candidate));
}
pub const WebrtcCredentialPreview = struct {
    identity: routing.EndpointObservation,
    ufrag: *const [media_transport.ufrag_len]u8,
    pwd: *const [media_transport.pwd_len]u8,
    group_key: ?*const [media_transport.group_key_len]u8,
};
pub const PreparedWebrtcOffer = opaque {
    pub fn negotiation(self: *PreparedWebrtcOffer) routing.TransportNegotiation {
        const row = webrtcPlan(self).next;
        return .{ .profile = row.profile, .kind_bits = row.kind_bits };
    }
    pub fn expectedFingerprint(self: *PreparedWebrtcOffer) ?[peer_verify.digest_len]u8 {
        return webrtcPlan(self).next.expected_fp;
    }
    pub fn preview(self: *PreparedWebrtcOffer) WebrtcCredentialPreview {
        const plan = webrtcPlan(self);
        return .{ .identity = plan.next.identity, .ufrag = &plan.next.endpoint.ufrag, .pwd = &plan.next.endpoint.pwd, .group_key = if (plan.next.identity.mode == .legacy_group) &plan.group.?.key else null };
    }
    /// Actual resource/certificate capture occurs before reply rendering and
    /// outside Domain. The configured fallback is copied, never a mutable borrow.
    pub fn captureAdvertisement(self: *PreparedWebrtcOffer, fallback_host: []const u8) !void {
        try validateAdvertisementHost(fallback_host);
        const plan = webrtcPlan(self);
        const owner = plan.owner;
        lockSpin(&owner.mutex);
        defer owner.mutex.unlock();
        if (plan.committed or plan.advertisement != null or owner.routing_closed or owner.physical_revision != plan.revision or owner.stop_flag.load(.acquire)) return error.StaleCandidate;
        const socket = if (owner.socket) |*held| held else return error.NotPrepared;
        const observed = try socket.capture();
        if (owner.port == 0 or owner.port != observed.port) return error.SocketMismatch;
        var advertised: WebrtcAdvertisement = .{ .port = observed.port };
        const host = try selectAdvertisementHost(owner.discovered, fallback_host);
        advertised.host = host.host;
        advertised.host_len = host.host_len;
        advertised.fingerprint_len = try copyCurrentDtlsAdvertisement(owner, &advertised.fingerprint);
        if (plan.next.identity.mode == .dtls_required) {
            if (advertised.fingerprint_len == 0) return error.DtlsUnavailable;
            if (owner.dtls) |term| if (!term.request_client_cert) return error.DtlsUnavailable;
            if (owner.dtls13) |term| if (!term.request_client_cert) return error.DtlsUnavailable;
        }
        plan.advertisement = .{ .preview = advertised, .socket_fd = socket.fd, .socket = observed, .discovered = owner.discovered, .stun_server = owner.stun_server, .max_frame_bytes = owner.max_frame_bytes, .max_upload_bytes = owner.max_upload_bytes, .dtls_requested = owner.dtls_requested, .dtls13_requested = owner.dtls13_requested, .dtls_enabled = owner.dtls_enabled, .dtls13_enabled = owner.dtls13_enabled, .term12 = owner.dtls, .term13 = owner.dtls13, .mutual12 = if (owner.dtls) |term| term.request_client_cert else null, .mutual13 = if (owner.dtls13) |term| term.request_client_cert else null };
    }
    pub fn advertisement(self: *PreparedWebrtcOffer) !WebrtcAdvertisement {
        return (webrtcPlan(self).advertisement orelse return error.NotPrepared).preview;
    }
    pub fn requireAdvertisementLocked(self: *PreparedWebrtcOffer, domain: *routing.Domain, scope: *const routing.Locked, offers: *routing.PreparedOffers) !void {
        try self.validateLocked(domain, scope, offers);
        if (webrtcPlan(self).advertisement == null) return error.NotPrepared;
    }
    /// expected is the AGREED transport codec/FEC profile; offered capability
    /// rows belong to MediaRooms and are independently joined by the caller.
    pub fn requireNegotiationLocked(self: *PreparedWebrtcOffer, domain: *routing.Domain, scope: *const routing.Locked, offers: *routing.PreparedOffers, expected: media_rooms.CallProfile, kind_bits: u8, expected_fp: ?[peer_verify.digest_len]u8) !void {
        try self.validateLocked(domain, scope, offers);
        const row = webrtcPlan(self).next;
        if (row.kind_bits != kind_bits or !row.profile.eql(expected) or !std.meta.eql(row.expected_fp, expected_fp)) return error.InvalidProfile;
    }
    pub fn validateLocked(self: *PreparedWebrtcOffer, domain: *routing.Domain, scope: *const routing.Locked, offers: *routing.PreparedOffers) !void {
        const serial = try domain.scopeSerial(scope);
        const plan = webrtcPlan(self);
        if (plan.domain != domain or plan.committed) return error.StaleCandidate;
        try offers.requireEndpointLocked(domain, scope, plan.channel, plan.next.identity);
        const owner = plan.owner;
        try domain.requireWebrtcBindingLocked(scope, owner.routing_binding orelse return error.NotRoutingBound, owner);
        lockSpin(&owner.mutex);
        defer owner.mutex.unlock();
        if (owner.pump_failed.load(.acquire) or owner.routing_closed or owner.physical_revision != plan.revision or !std.meta.eql(rtcMapState(owner.physical_rows), plan.rows_state) or !std.meta.eql(rtcMapState(owner.physical_ufrags), plan.ufrags_state) or !std.meta.eql(rtcMapState(owner.physical_groups), plan.groups_state) or !std.meta.eql(owner.physical_groups.get(plan.key.call), plan.old_group) or owner.dtls_enabled != plan.dtls_enabled or owner.dtls13_enabled != plan.dtls13_enabled) return error.StaleCandidate;
        const current = owner.physical_rows.get(plan.key);
        if ((current == null) != (plan.old == null)) return error.StaleCandidate;
        if (current) |row| {
            if (!std.meta.eql(row.identity, plan.old.?.identity) or !std.mem.eql(u8, &rtcDigest(row), &plan.old_digest.?)) return error.StaleCandidate;
            if (!std.meta.eql(owner.physical_ufrags.get(row.endpoint.ufrag), @as(?routing.EndpointKey, plan.key))) return error.StaleCandidate;
        }
        if (owner.physical_ufrags.contains(plan.next.endpoint.ufrag)) return error.CredentialCollision;
        if (plan.advertisement) |*observation| if (!webrtcAdvertisementMatches(owner, observation)) return error.StaleCandidate;
        plan.validated_scope = serial;
    }
    pub fn commitLocked(self: *PreparedWebrtcOffer, domain: *routing.Domain, scope: *const routing.Locked) void {
        const serial = domain.scopeSerial(scope) catch @panic("invalid physical WebRTC publication cut");
        const plan = webrtcPlan(self);
        const owner = plan.owner;
        lockSpin(&owner.mutex);
        defer owner.mutex.unlock();
        std.debug.assert(!plan.committed and plan.domain == domain and plan.validated_scope == serial and owner.physical_revision == plan.revision);
        if (plan.rows) |*map| {
            var it = owner.physical_rows.iterator();
            while (it.next()) |entry| map.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
            std.mem.swap(PhysicalRtcMap, &owner.physical_rows, map);
        }
        if (plan.ufrags) |*map| {
            var it = owner.physical_ufrags.iterator();
            while (it.next()) |entry| map.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
            std.mem.swap(PhysicalUfragMap, &owner.physical_ufrags, map);
        }
        if (plan.groups) |*map| {
            var it = owner.physical_groups.iterator();
            while (it.next()) |entry| map.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
            std.mem.swap(PhysicalGroupMap, &owner.physical_groups, map);
        }
        owner.physical_ufrags.putAssumeCapacity(plan.next.endpoint.ufrag, plan.key);
        if (plan.old) |old| {
            _ = owner.physical_ufrags.remove(old.endpoint.ufrag);
            owner.retireRoutingCryptoLocked(old.identity.stamp.endpoint, old.endpoint.remote);
            owner.physical_rows.getPtr(plan.key).?.wipe();
        }
        owner.physical_rows.putAssumeCapacity(plan.key, plan.next);
        if (plan.group) |group| owner.physical_groups.putAssumeCapacity(plan.key.call, group) else if (plan.old_group != null) {
            std.crypto.secureZero(u8, &owner.physical_groups.getPtr(plan.key.call).?.key);
            _ = owner.physical_groups.remove(plan.key.call);
        }
        owner.physical_revision += 1;
        plan.committed = true;
    }
    pub fn deinit(self: *PreparedWebrtcOffer) void {
        const plan = webrtcPlan(self);
        const owner = plan.owner;
        if (plan.rows) |*map| {
            var it = map.valueIterator();
            while (it.next()) |row| row.wipe();
            map.deinit(owner.allocator);
        }
        if (plan.ufrags) |*map| map.deinit(owner.allocator);
        if (plan.groups) |*map| {
            var it = map.valueIterator();
            while (it.next()) |row| std.crypto.secureZero(u8, &row.key);
            map.deinit(owner.allocator);
        }
        if (plan.committed) {
            if (plan.old) |*row| {
                for (row.endpoint.rtx.packets.items) |packet| std.crypto.secureZero(u8, packet.bytes);
                row.endpoint.rtx.deinit();
                row.physical_cache.deinit();
            }
        } else {
            plan.next.endpoint.rtx.deinit();
            plan.next.physical_cache.deinit();
        }
        plan.wipe();
        owner.allocator.free(plan.channel);
        owner.allocator.destroy(plan);
        owner.finishPhysicalPlan();
    }
};

const WebrtcDeparturePlan = struct {
    owner: *MediaPlane,
    domain: *routing.Domain,
    key: routing.EndpointKey,
    old: ?PhysicalRtcEndpoint,
    old_digest: ?[32]u8,
    old_group: ?PhysicalGroup,
    group: ?PhysicalGroup,
    revision: u64,
    terminal: bool,
    batch_part: bool,
    validated_scope: u64 = 0,
    committed: bool = false,
};
fn webrtcDeparture(candidate: *PreparedWebrtcDeparture) *WebrtcDeparturePlan {
    return @ptrCast(@alignCast(candidate));
}
pub const PreparedWebrtcDeparture = opaque {
    pub fn validateLocked(self: *PreparedWebrtcDeparture, domain: *routing.Domain, scope: *const routing.Locked, departure: *routing.PreparedDeparture) !void {
        const serial = try domain.scopeSerial(scope);
        const plan = webrtcDeparture(self);
        if (plan.domain != domain or plan.committed) return error.StaleCandidate;
        try departure.requireOwnerLocked(domain, scope, plan.key);
        if (plan.terminal) try domain.requireTerminalLocked(scope);
        const owner = plan.owner;
        try domain.requireWebrtcBindingLocked(scope, owner.routing_binding orelse return error.NotRoutingBound, owner);
        lockSpin(&owner.mutex);
        defer owner.mutex.unlock();
        if (owner.routing_closed != plan.terminal or owner.physical_revision != plan.revision or
            !std.meta.eql(owner.physical_groups.get(plan.key.call), plan.old_group)) return error.StaleCandidate;
        const current = owner.physical_rows.get(plan.key);
        if ((current == null) != (plan.old == null)) return error.StaleCandidate;
        if (!std.meta.eql(if (current) |row| @as(?routing.EndpointObservation, row.identity) else null, departure.expectedOffer(.webrtc))) return error.StaleCandidate;
        if (current) |row| {
            const digest = rtcDigest(row);
            if (!std.mem.eql(u8, &digest, &plan.old_digest.?)) return error.StaleCandidate;
            if (!std.meta.eql(owner.physical_ufrags.get(row.endpoint.ufrag), @as(?routing.EndpointKey, plan.key))) return error.StaleCandidate;
        }
        plan.validated_scope = serial;
    }
    pub fn commitLocked(self: *PreparedWebrtcDeparture, domain: *routing.Domain, scope: *const routing.Locked) void {
        const serial = domain.scopeSerial(scope) catch @panic("invalid WebRTC departure scope");
        const plan = webrtcDeparture(self);
        const owner = plan.owner;
        lockSpin(&owner.mutex);
        defer owner.mutex.unlock();
        std.debug.assert(!plan.committed and plan.domain == domain and plan.validated_scope == serial and owner.physical_revision == plan.revision);
        std.debug.assert(!plan.batch_part);
        applyWebrtcDeparturePlan(plan);
        if (plan.old != null and !plan.terminal) owner.physical_revision += 1;
    }
    pub fn deinit(self: *PreparedWebrtcDeparture) void {
        const plan = webrtcDeparture(self);
        const owner = plan.owner;
        if (plan.old) |*old| {
            if (plan.committed) {
                for (old.endpoint.rtx.packets.items) |packet| std.crypto.secureZero(u8, packet.bytes);
                old.endpoint.rtx.deinit();
                old.physical_cache.deinit();
            }
            old.wipe();
        }
        if (plan.old_group) |*group| std.crypto.secureZero(u8, &group.key);
        if (plan.group) |*group| std.crypto.secureZero(u8, &group.key);
        owner.allocator.destroy(plan);
        owner.finishPhysicalPlan();
    }
};

fn webrtcCandidateTestProfile() media_rooms.CallProfile {
    var profile = media_rooms.CallProfile{};
    profile.codecs[0] = .{ .tag = .cadencevox, .clock_rate = 48000, .params = 0 };
    profile.codec_count = 1;
    return profile;
}
const PublishWebrtcTest = struct {
    domain: *routing.Domain,
    offers: *routing.PreparedOffers,
    candidate: *PreparedWebrtcOffer,
    fn run(scope: *routing.Locked, ctx: @This()) !void {
        try ctx.offers.validateLocked(ctx.domain, scope);
        try ctx.candidate.validateLocked(ctx.domain, scope, ctx.offers);
        ctx.candidate.commitLocked(ctx.domain, scope);
        ctx.offers.commitLocked(ctx.domain, scope);
    }
};
fn retireWebrtcTest(domain: *routing.Domain, owner: *MediaPlane, call: routing.CallId, id: routing.ClientId) !void {
    const departure = try domain.prepareDeparture(call, id);
    defer departure.deinit();
    const candidate = try owner.prepareDeparture(domain, departure);
    defer candidate.deinit();
    const Cut = struct {
        domain: *routing.Domain,
        departure: *routing.PreparedDeparture,
        candidate: *PreparedWebrtcDeparture,
        fn run(scope: *routing.Locked, ctx: @This()) !void {
            try ctx.departure.validateLocked(ctx.domain, scope);
            try ctx.candidate.validateLocked(ctx.domain, scope, ctx.departure);
            ctx.candidate.commitLocked(ctx.domain, scope);
            ctx.departure.commitLocked(ctx.domain, scope);
        }
    };
    const cut = Cut{ .domain = domain, .departure = departure, .candidate = candidate };
    if (owner.routing_closed) try domain.withTerminalLocked(cut, Cut.run) else try domain.withLocked(cut, Cut.run);
}
fn cleanupWebrtcTest(domain: *routing.Domain, owner: *MediaPlane, binding: *routing.WebrtcBinding) void {
    domain.closeForTerminal() catch @panic("WebRTC fixture did not join source custody");
    while (owner.physical_rows.count() != 0) {
        var it = owner.physical_rows.keyIterator();
        const key = it.next().?.*;
        retireWebrtcTest(domain, owner, key.call, key.client) catch @panic("WebRTC fixture lost exact departure");
    }
    domain.releaseWebrtc(binding) catch @panic("WebRTC fixture retained source binding");
}

test "physical WebRTC candidates preserve sibling ICE group and retransmission custody on reoffer and departure" {
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("WebRTC fixture retained Domain rows");
    var owner = try MediaPlane.initFallible(testing.allocator);
    defer owner.deinit();
    const binding = try domain.bindWebrtc(&owner);
    defer cleanupWebrtcTest(domain, &owner, binding);
    const a = routing.ClientId{ .shard = 0, .slot = 0, .gen = 0 };
    const b = routing.ClientId{ .shard = 1, .slot = 0, .gen = 0 };
    var call: routing.CallId = undefined;
    for ([_]routing.ClientId{ a, b, a }) |id| {
        const offers = try domain.prepareOffers("#physical-rtc", id, &.{.{ .leg = .webrtc, .mode = .legacy_group }});
        defer offers.deinit();
        call = offers.preview().call;
        const key = routing.EndpointKey{ .call = call, .client = id, .leg = .webrtc };
        var previous = owner.physical_rows.get(key);
        defer if (previous) |*row| row.wipe();
        const sibling_key = routing.EndpointKey{ .call = call, .client = b, .leg = .webrtc };
        const sibling_digest = if (owner.physical_rows.get(sibling_key)) |row| @as(?[32]u8, rtcDigest(row)) else null;
        var prior_group = owner.physical_groups.get(call);
        defer if (prior_group) |*group| std.crypto.secureZero(u8, &group.key);
        const candidate = try owner.prepareOffer(domain, offers, "#physical-rtc", webrtcCandidateTestProfile(), 1, null);
        defer candidate.deinit();
        // Credential rendering precedes publication, and borrows only the plan.
        const preview = candidate.preview();
        try testing.expectEqualDeep(offers.preview().endpoints[0], preview.identity);
        if (prior_group) |group| try testing.expectEqualSlices(u8, &group.key, preview.group_key.?);
        try domain.withLocked(PublishWebrtcTest{ .domain = domain, .offers = offers, .candidate = candidate }, PublishWebrtcTest.run);
        if (previous) |row| {
            try testing.expect(!owner.physical_ufrags.contains(row.endpoint.ufrag));
            try testing.expect(!std.mem.eql(u8, &row.endpoint.pwd, preview.pwd));
            try testing.expectEqual(@as(usize, 0), owner.physical_rows.get(key).?.endpoint.rtx.len());
        }
        if (std.meta.eql(id, a) and sibling_digest != null) {
            const current = rtcDigest(owner.physical_rows.get(sibling_key).?);
            try testing.expectEqualSlices(u8, &sibling_digest.?, &current);
        }
        if (std.meta.eql(id, b)) {
            // Actual retained packet storage stays owned by the sibling and must
            // not be copied into the reoffered endpoint or freed with old maps.
            try owner.physical_rows.getPtr(sibling_key).?.endpoint.rtx.onSent(27, "sibling packet");
        }
    }
    try testing.expectEqual(@as(u32, 2), owner.physical_rows.count());
    try testing.expectEqual(@as(u32, 2), owner.physical_groups.get(call).?.count);
    const sibling_key = routing.EndpointKey{ .call = call, .client = b, .leg = .webrtc };
    const saved = rtcDigest(owner.physical_rows.get(sibling_key).?);
    try retireWebrtcTest(domain, &owner, call, a);
    try testing.expectEqual(@as(u32, 1), owner.physical_groups.get(call).?.count);
    const after = rtcDigest(owner.physical_rows.get(sibling_key).?);
    try testing.expectEqualSlices(u8, &saved, &after);
    try testing.expectEqualStrings("sibling packet", owner.physical_rows.get(sibling_key).?.endpoint.rtx.lookup(27).?);
    owner.physical_revision = std.math.maxInt(u64);
    try domain.closeForTerminal();
    try retireWebrtcTest(domain, &owner, call, b);
    try testing.expectEqual(std.math.maxInt(u64), owner.physical_revision);
    try testing.expectEqual(@as(u32, 0), owner.physical_rows.count());
    try testing.expectEqual(@as(u32, 0), owner.physical_groups.count());
    try testing.expectEqual(@as(u32, 0), owner.physical_ufrags.count());
}
fn webrtcCandidateOom(allocator: std.mem.Allocator) !void {
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("WebRTC OOM Domain custody");
    var owner = try MediaPlane.initFallible(allocator);
    defer owner.deinit();
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("WebRTC OOM binding custody");
    const offers = try domain.prepareOffers("#oom-rtc", .{ .shard = 0, .slot = 0, .gen = 0 }, &.{.{ .leg = .webrtc, .mode = .legacy_group }});
    defer offers.deinit();
    const candidate = owner.prepareOffer(domain, offers, "#oom-rtc", webrtcCandidateTestProfile(), 1, null) catch |err| {
        try testing.expectEqual(@as(u64, 1), owner.physical_revision);
        try testing.expectEqual(@as(usize, 0), owner.physical_pending);
        try testing.expectEqualDeep(RtcMapState{ .metadata = 0, .count = 0, .capacity = 0 }, rtcMapState(owner.physical_rows));
        try testing.expectEqualDeep(RtcMapState{ .metadata = 0, .count = 0, .capacity = 0 }, rtcMapState(owner.physical_ufrags));
        try testing.expectEqualDeep(RtcMapState{ .metadata = 0, .count = 0, .capacity = 0 }, rtcMapState(owner.physical_groups));
        return err;
    };
    candidate.deinit();
    try testing.expectEqual(@as(u64, 1), owner.physical_revision);
    try testing.expectEqual(@as(usize, 0), owner.physical_pending);
    try testing.expectEqual(@as(u32, 0), owner.physical_rows.capacity());
    try testing.expectEqual(@as(u32, 0), owner.physical_ufrags.capacity());
    try testing.expectEqual(@as(u32, 0), owner.physical_groups.capacity());
}
test "physical WebRTC preparation every OOM preserves exact OLD backing and shared group custody" {
    try testing.checkAllAllocationFailures(testing.allocator, webrtcCandidateOom, .{});
}

test "physical WebRTC DTLS mode refuses an unavailable real engine before candidate allocation" {
    var fail = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch unreachable;
    var owner = try MediaPlane.initFallible(fail.allocator());
    defer owner.deinit();
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch unreachable;
    const offers = try domain.prepareOffers("#dtls-rtc", .{ .shard = 0, .slot = 0, .gen = 0 }, &.{.{ .leg = .webrtc, .mode = .dtls_required }});
    defer offers.deinit();
    try testing.expectError(error.DtlsUnavailable, owner.prepareOffer(domain, offers, "#dtls-rtc", webrtcCandidateTestProfile(), 1, @splat(9)));
    try testing.expectEqual(@as(usize, 0), fail.alloc_index);
    try testing.expectEqual(@as(usize, 0), owner.physical_pending);
}

fn applyWebrtcDeparturePlan(plan: *WebrtcDeparturePlan) void {
    const owner = plan.owner;
    if (plan.old) |old| {
        owner.retireRoutingCryptoLocked(old.identity.stamp.endpoint, old.endpoint.remote);
        _ = owner.physical_ufrags.remove(old.endpoint.ufrag);
        owner.physical_rows.getPtr(plan.key).?.wipe();
        _ = owner.physical_rows.remove(plan.key);
        if (plan.group) |group| owner.physical_groups.getPtr(plan.key.call).?.* = group else if (plan.old_group != null) {
            std.crypto.secureZero(u8, &owner.physical_groups.getPtr(plan.key.call).?.key);
            _ = owner.physical_groups.remove(plan.key.call);
        }
    }
    plan.committed = true;
}
const WebrtcClientDeparturePlan = struct {
    owner: *MediaPlane,
    domain: *routing.Domain,
    departure: *routing.PreparedClientDeparture,
    parts: []*PreparedWebrtcDeparture,
    revision: u64,
    validated_scope: u64 = 0,
    committed: bool = false,
};
fn planPreparedWebrtcClientDeparture(candidate: *PreparedWebrtcClientDeparture) *WebrtcClientDeparturePlan {
    return @ptrCast(@alignCast(candidate));
}
pub const PreparedWebrtcClientDeparture = opaque {
    pub fn validateLocked(self: *PreparedWebrtcClientDeparture, domain: *routing.Domain, scope: *const routing.Locked, departure: *routing.PreparedClientDeparture) !void {
        const plan = planPreparedWebrtcClientDeparture(self);
        const serial = try domain.scopeSerial(scope);
        if (plan.domain != domain or plan.departure != departure or plan.committed or plan.parts.len != departure.count()) return error.StaleCandidate;
        try departure.validateLocked(domain, scope);
        for (plan.parts, 0..) |part, n| {
            try departure.requirePartLocked(domain, scope, n, departure.part(n));
            if (webrtcDeparture(part).revision != plan.revision or !webrtcDeparture(part).batch_part) return error.StaleCandidate;
            try part.validateLocked(domain, scope, departure.part(n));
        }
        lockSpin(&plan.owner.mutex);
        defer plan.owner.mutex.unlock();
        if (plan.owner.physical_revision != plan.revision) return error.StaleCandidate;
        plan.validated_scope = serial;
    }
    pub fn commitLocked(self: *PreparedWebrtcClientDeparture, domain: *routing.Domain, scope: *const routing.Locked) void {
        const serial = domain.scopeSerial(scope) catch @panic("invalid complete source departure cut");
        const plan = planPreparedWebrtcClientDeparture(self);
        const owner = plan.owner;
        lockSpin(&owner.mutex);
        defer owner.mutex.unlock();
        std.debug.assert(!plan.committed and plan.domain == domain and plan.validated_scope == serial and owner.physical_revision == plan.revision);
        var changed = false;
        for (plan.parts) |part| {
            const row = webrtcDeparture(part);
            std.debug.assert(!row.committed and row.validated_scope == serial and row.batch_part);
            changed = changed or (row.old != null);
            applyWebrtcDeparturePlan(row);
        }
        if (changed and !plan.departure.isTerminal()) owner.physical_revision += 1;
        plan.committed = true;
    }
    pub fn deinit(self: *PreparedWebrtcClientDeparture) void {
        const plan = planPreparedWebrtcClientDeparture(self);
        const owner = plan.owner;
        for (plan.parts) |part| part.deinit();
        owner.allocator.free(plan.parts);
        owner.allocator.destroy(plan);
        owner.finishPhysicalPlan();
    }
};

const FullPhysicalOfferTest = struct {
    domain: *routing.Domain,
    offers: *routing.PreparedOffers,
    native: *@import("native_media_transport.zig").PreparedNativeOffer,
    webrtc: *PreparedWebrtcOffer,
    profiles: *media_rooms.PreparedProfiles,
    fn run(scope: *routing.Locked, ctx: @This()) !void {
        try ctx.offers.validateLocked(ctx.domain, scope);
        try ctx.native.validateLocked(ctx.domain, scope, ctx.offers);
        try ctx.webrtc.validateLocked(ctx.domain, scope, ctx.offers);
        try ctx.profiles.validateLocked(ctx.domain, scope, ctx.offers);
        ctx.native.commitLocked(ctx.domain, scope);
        ctx.webrtc.commitLocked(ctx.domain, scope);
        ctx.profiles.commitLocked(ctx.domain, scope);
        ctx.offers.commitLocked(ctx.domain, scope);
    }
};
const FullPhysicalJoinTest = struct {
    domain: *routing.Domain,
    membership: *routing.PreparedMembership,
    room: *media_rooms.PreparedJoin,
    fn run(scope: *routing.Locked, ctx: @This()) !void {
        try ctx.membership.validateLocked(ctx.domain, scope);
        try ctx.room.validateLocked(ctx.domain, scope, ctx.membership);
        ctx.room.commitLocked(ctx.domain, scope);
        ctx.membership.commitLocked(ctx.domain, scope);
    }
};
const FullPhysicalDepartureTest = struct {
    domain: *routing.Domain,
    departure: *routing.PreparedClientDeparture,
    native: *@import("native_media_transport.zig").PreparedNativeClientDeparture,
    webrtc: *PreparedWebrtcClientDeparture,
    rooms: *media_rooms.PreparedRoomClientDeparture,
    fn run(scope: *routing.Locked, ctx: @This()) !void {
        // Deliberately validate Room LAST. No earlier component may publish on
        // a late family refusal. All pure commits follow the complete validator.
        try ctx.departure.validateLocked(ctx.domain, scope);
        try ctx.native.validateLocked(ctx.domain, scope, ctx.departure);
        try ctx.webrtc.validateLocked(ctx.domain, scope, ctx.departure);
        try ctx.rooms.validateLocked(ctx.domain, scope, ctx.departure);
        ctx.native.commitLocked(ctx.domain, scope);
        ctx.webrtc.commitLocked(ctx.domain, scope);
        ctx.rooms.commitLocked(ctx.domain, scope);
        ctx.departure.commitLocked(ctx.domain, scope);
    }
};
fn provisionPhysicalClientTest(domain: *routing.Domain, native: *@import("native_media_transport.zig").NativeMediaTransport, webrtc: *MediaPlane, rooms: *media_rooms.MediaRooms, channel: []const u8, id: routing.ClientId, display: []const u8) !routing.CallId {
    const offers = try domain.prepareOffers(channel, id, &.{ .{ .leg = .native, .mode = .legacy_group }, .{ .leg = .webrtc, .mode = .legacy_group } });
    defer offers.deinit();
    const profile = webrtcCandidateTestProfile();
    const native_plan = try native.prepareOffer(domain, offers, channel, display, profile, 1);
    defer native_plan.deinit();
    const webrtc_plan = try webrtc.prepareOffer(domain, offers, channel, profile, 1, null);
    defer webrtc_plan.deinit();
    const preview = offers.preview();
    var keys: [2]routing.EndpointKey = undefined;
    for (preview.endpoints[0..preview.count], 0..) |endpoint, n| keys[n] = .{ .call = preview.call, .client = id, .leg = endpoint.reference.endpoint.leg };
    const profiles = try rooms.prepareTransportProfiles(&keys, channel, display, profile, profile);
    defer profiles.deinit();
    try domain.withLocked(FullPhysicalOfferTest{ .domain = domain, .offers = offers, .native = native_plan, .webrtc = webrtc_plan, .profiles = profiles }, FullPhysicalOfferTest.run);
    const membership = try domain.prepareMembership(channel, id, 1);
    defer membership.deinit();
    const joined = try rooms.prepareJoin(membership.preview(), channel, display, .voice);
    defer joined.deinit();
    try domain.withLocked(FullPhysicalJoinTest{ .domain = domain, .membership = membership, .room = joined }, FullPhysicalJoinTest.run);
    return preview.call;
}
const PtMatrixCase = struct { tag: sdp.CodecTag, pt: u7, kind_bits: u8, native_codec: cadence_frame.CodecTag, clock: u32 };
const pt_matrix_cases = [_]PtMatrixCase{
    .{ .tag = .cadencevox, .pt = 111, .kind_bits = 1, .native_codec = .cadencevox_audio, .clock = 48_000 },
    .{ .tag = .opus, .pt = 111, .kind_bits = 1, .native_codec = .cadencevox_audio, .clock = 48_000 },
    .{ .tag = .cadencevis, .pt = 96, .kind_bits = 6, .native_codec = .cadencevis_video, .clock = 90_000 },
    .{ .tag = .vp8, .pt = 96, .kind_bits = 6, .native_codec = .cadencevis_video, .clock = 90_000 },
};
const pt_matrix_payload = "pt-matrix-payload-0123456789";

test "payload type matrix advertised codec PT and leg payload bytes pass unchanged" {
    const native_mod = @import("native_media_transport.zig");
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("pt matrix fixture retained Domain");
    var native = native_mod.NativeMediaTransport.init(testing.allocator);
    defer native.deinit();
    var webrtc = try MediaPlane.initFallible(testing.allocator);
    defer webrtc.deinit();
    var rooms = media_rooms.MediaRooms.init(testing.allocator);
    defer rooms.deinit();
    const native_binding = try domain.bindNative(&native);
    const webrtc_binding = domain.bindWebrtc(&webrtc) catch |err| {
        try domain.releaseNative(native_binding);
        return err;
    };
    const a = routing.ClientId{ .shard = 0, .slot = 0, .gen = 0 };
    defer {
        domain.closeForTerminal() catch @panic("pt matrix fixture retained custody");
        retirePhysicalClientTest(domain, &native, &webrtc, &rooms, a) catch @panic("pt matrix retirement");
        domain.releaseWebrtc(webrtc_binding) catch @panic("pt matrix WebRTC binding");
        domain.releaseNative(native_binding) catch @panic("pt matrix native binding");
    }
    const call = try provisionPhysicalClientTest(domain, &native, &webrtc, &rooms, "#pt-matrix", a, "owner");
    const key = routing.EndpointKey{ .call = call, .client = a, .leg = .webrtc };
    var map = bridgePtMap();
    for (pt_matrix_cases) |case| {
        var row = webrtc.physical_rows.get(key).?;
        var profile = media_rooms.CallProfile{};
        profile.codecs[0] = .{ .tag = case.tag, .clock_rate = case.clock, .params = 0 };
        profile.codec_count = 1;
        row.profile = profile;
        row.kind_bits = case.kind_bits;
        // WebRTC leg: advertised PT is admitted and its payload is unchanged
        // after rewrap onto the native leg.
        var packet_buf: [256]u8 = undefined;
        const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = case.pt, .sequence = 7, .timestamp = 960, .ssrc = 4242 }, .payload = pt_matrix_payload }, &packet_buf);
        _ = try validatePhysicalRtpPacket(row, packet);
        if (case.tag == .opus or case.tag == .vp8) {
            // Gateway-only profile: no cadence counterpart was negotiated, so
            // the native leg must refuse instead of mislabelling the payload.
            var denied_out: [256]u8 = undefined;
            try testing.expectError(error.ProfileDenied, rtpToNativeForProfile(row.profile, packet, &map, 77, &denied_out));
            // WebRTC leg: canonical forwarding keeps PT and payload identical.
            const webrtc_header = try rtp_profile.decodeHeader(packet);
            try testing.expectEqual(case.pt, webrtc_header.header.payload_type);
            try testing.expectEqualStrings(pt_matrix_payload, packet[rtp_profile.header_len..]);
            continue;
        }
        var native_out: [256]u8 = undefined;
        const native_len = try rtpToNativeForProfile(row.profile, packet, &map, 77, &native_out);
        const native_frame = try cadence_frame.decode(native_out[0..native_len]);
        try testing.expectEqual(case.native_codec, native_frame.codec);
        try testing.expectEqualStrings(pt_matrix_payload, native_frame.payload);
        // Native leg: the same payload emitted as RTP carries the advertised
        // PT and the identical payload bytes after the 12-byte RTP header.
        var frame_buf: [256]u8 = undefined;
        const frame_len = try cadence_frame.encode(.{ .band_id = cadence_frame.MEDIA_BAND_FLOOR, .stream_id = 77, .sequence = 7, .timestamp = 960, .codec = case.native_codec, .keyframe = true, .payload = pt_matrix_payload }, &frame_buf);
        var rtp_buf: [256]u8 = undefined;
        const rtp = try media_bridge.nativeDatagramToRtp(frame_buf[0..frame_len], &map, 4242, &rtp_buf);
        const header = try rtp_profile.decodeHeader(rtp);
        try testing.expectEqual(case.pt, header.header.payload_type);
        try testing.expectEqualStrings(pt_matrix_payload, rtp[rtp_profile.header_len..]);
    }
}

test "payload type matrix PT mapping round-trips and unsupported PT is refused" {
    var map = bridgePtMap();
    for (pt_matrix_cases) |case| {
        const bridge_codec: media_bridge.Codec = @fromBackingInt(@intCast(@backingInt(case.tag)));
        try testing.expectEqual(@as(?u7, case.pt), map.ptForCodec(bridge_codec));
        try testing.expect(map.codecForPt(case.pt) != null);
        if (case.tag.payloadType()) |pt| {
            try testing.expectEqual(case.pt, pt);
            try testing.expectEqual(@as(?sdp.CodecTag, case.tag), sdp.CodecTag.fromPayloadType(pt));
        }
    }
    try testing.expectEqual(@as(?u7, null), map.ptForCodec(@fromBackingInt(@intCast(@backingInt(sdp.CodecTag.raw)))));
    try testing.expect(map.codecForPt(127) == null);
    try testing.expectEqual(@as(?sdp.CodecTag, null), sdp.CodecTag.fromPayloadType(127));
    var packet_buf: [256]u8 = undefined;
    const unsupported = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 127, .sequence = 1, .timestamp = 1, .ssrc = 4242 }, .payload = pt_matrix_payload }, &packet_buf);
    var out: [256]u8 = undefined;
    try testing.expectError(error.UnknownPayloadType, media_bridge.rtpToNativeDatagram(unsupported, &map, cadence_frame.MEDIA_BAND_FLOOR, 77, false, &out));
    // A known PT whose codec was not advertised is refused at ingress policy,
    // as is an entirely unknown PT, reusing the physical client fixture.
    const native_mod = @import("native_media_transport.zig");
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("pt matrix refusal retained Domain");
    var native = native_mod.NativeMediaTransport.init(testing.allocator);
    defer native.deinit();
    var webrtc = try MediaPlane.initFallible(testing.allocator);
    defer webrtc.deinit();
    var rooms = media_rooms.MediaRooms.init(testing.allocator);
    defer rooms.deinit();
    const native_binding = try domain.bindNative(&native);
    const webrtc_binding = domain.bindWebrtc(&webrtc) catch |err| {
        try domain.releaseNative(native_binding);
        return err;
    };
    const a = routing.ClientId{ .shard = 0, .slot = 0, .gen = 0 };
    defer {
        domain.closeForTerminal() catch @panic("pt matrix refusal retained custody");
        retirePhysicalClientTest(domain, &native, &webrtc, &rooms, a) catch @panic("pt matrix refusal retirement");
        domain.releaseWebrtc(webrtc_binding) catch @panic("pt matrix refusal WebRTC binding");
        domain.releaseNative(native_binding) catch @panic("pt matrix refusal native binding");
    }
    const call = try provisionPhysicalClientTest(domain, &native, &webrtc, &rooms, "#pt-matrix-refuse", a, "owner");
    var row = webrtc.physical_rows.get(.{ .call = call, .client = a, .leg = .webrtc }).?;
    row.profile.codecs[0] = .{ .tag = .vp8, .clock_rate = 90_000, .params = 0 };
    row.profile.codec_count = 1;
    row.kind_bits = 6;
    var packet111_buf: [256]u8 = undefined;
    const audio_packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 1, .timestamp = 1, .ssrc = 4242 }, .payload = pt_matrix_payload }, &packet111_buf);
    try testing.expectError(error.ProfileDenied, validatePhysicalRtpPacket(row, audio_packet));
    try testing.expectError(error.ProfileDenied, validatePhysicalRtpPacket(row, unsupported));
}

fn retirePhysicalClientTest(domain: *routing.Domain, native: *@import("native_media_transport.zig").NativeMediaTransport, webrtc: *MediaPlane, rooms: *media_rooms.MediaRooms, id: routing.ClientId) !void {
    const departure = try domain.prepareClientDeparture(id);
    defer departure.deinit();
    const native_plan = try native.prepareClientDeparture(domain, departure);
    defer native_plan.deinit();
    const webrtc_plan = try webrtc.prepareClientDeparture(domain, departure);
    defer webrtc_plan.deinit();
    const room_plan = try rooms.prepareClientDeparture(departure);
    defer room_plan.deinit();
    const cut = FullPhysicalDepartureTest{ .domain = domain, .departure = departure, .native = native_plan, .webrtc = webrtc_plan, .rooms = room_plan };
    if (departure.isTerminal()) try domain.withTerminalLocked(cut, FullPhysicalDepartureTest.run) else try domain.withLocked(cut, FullPhysicalDepartureTest.run);
}
test "complete physical client departure two calls late Room refusal retains all credentials and retries atomically" {
    const native_mod = @import("native_media_transport.zig");
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("complete-client fixture retained Domain");
    var native = native_mod.NativeMediaTransport.init(testing.allocator);
    defer native.deinit();
    var webrtc = try MediaPlane.initFallible(testing.allocator);
    defer webrtc.deinit();
    var rooms = media_rooms.MediaRooms.init(testing.allocator);
    defer rooms.deinit();
    const native_binding = try domain.bindNative(&native);
    const webrtc_binding = domain.bindWebrtc(&webrtc) catch |err| {
        try domain.releaseNative(native_binding);
        return err;
    };
    const a = routing.ClientId{ .shard = 0, .slot = 0, .gen = 0 };
    const b = routing.ClientId{ .shard = 0, .slot = 1, .gen = 0 };
    defer {
        domain.closeForTerminal() catch @panic("complete-client fixture retained live custody");
        retirePhysicalClientTest(domain, &native, &webrtc, &rooms, a) catch @panic("complete-client A retirement");
        retirePhysicalClientTest(domain, &native, &webrtc, &rooms, b) catch @panic("complete-client B retirement");
        domain.releaseWebrtc(webrtc_binding) catch @panic("complete-client WebRTC binding");
        domain.releaseNative(native_binding) catch @panic("complete-client native binding");
    }
    const call_a = try provisionPhysicalClientTest(domain, &native, &webrtc, &rooms, "#batch-a", a, "owner");
    const call_b = try provisionPhysicalClientTest(domain, &native, &webrtc, &rooms, "#batch-b", a, "owner");
    _ = try provisionPhysicalClientTest(domain, &native, &webrtc, &rooms, "#batch-a", b, "sibling");
    try testing.expect(try rooms.setQuality("#batch-b", "owner", .{ .loss_pct = 3, .rtt_ms = 4, .spatial = 1, .bitrate_kbps = 500 }));
    const saved_a = rtcDigest(webrtc.physical_rows.get(.{ .call = call_a, .client = a, .leg = .webrtc }).?);
    const saved_b = rtcDigest(webrtc.physical_rows.get(.{ .call = call_b, .client = a, .leg = .webrtc }).?);
    const saved_sibling = rtcDigest(webrtc.physical_rows.get(.{ .call = call_a, .client = b, .leg = .webrtc }).?);
    const native_revision = native.physical_revision;
    const webrtc_revision = webrtc.physical_revision;
    const room_revision = rooms.transport_revision;
    const departure = try domain.prepareClientDeparture(a);
    defer departure.deinit();
    try testing.expectEqual(@as(usize, 2), departure.count());
    try testing.expectEqualStrings("#batch-a", departure.part(0).channel());
    try testing.expectEqualStrings("#batch-b", departure.part(1).channel());
    const native_plan = try native.prepareClientDeparture(domain, departure);
    defer native_plan.deinit();
    const webrtc_plan = try webrtc.prepareClientDeparture(domain, departure);
    defer webrtc_plan.deinit();
    const room_plan = try rooms.prepareClientDeparture(departure);
    defer room_plan.deinit();
    try testing.expect(try rooms.setQuality("#batch-b", "owner", .{ .loss_pct = 9, .rtt_ms = 4, .spatial = 1, .bitrate_kbps = 500 }));
    const cut = FullPhysicalDepartureTest{ .domain = domain, .departure = departure, .native = native_plan, .webrtc = webrtc_plan, .rooms = room_plan };
    try testing.expectError(error.StaleCandidate, domain.withLocked(cut, FullPhysicalDepartureTest.run));
    const unchanged_a = rtcDigest(webrtc.physical_rows.get(.{ .call = call_a, .client = a, .leg = .webrtc }).?);
    const unchanged_b = rtcDigest(webrtc.physical_rows.get(.{ .call = call_b, .client = a, .leg = .webrtc }).?);
    try testing.expectEqualSlices(u8, &saved_a, &unchanged_a);
    try testing.expectEqualSlices(u8, &saved_b, &unchanged_b);
    try testing.expectEqual(@as(u32, 3), native.physical_endpoints.count());
    try testing.expectEqual(native_revision, native.physical_revision);
    try testing.expectEqual(webrtc_revision, webrtc.physical_revision);
    try testing.expectEqual(room_revision, rooms.transport_revision);
    try testing.expectEqual(@as(u32, 3), rooms.physical_members.count());
    // Retry the same immutable plans only after the exact original source value
    // returns. No identities, secrets or old locator facts are rebound.
    try testing.expect(try rooms.setQuality("#batch-b", "owner", .{ .loss_pct = 3, .rtt_ms = 4, .spatial = 1, .bitrate_kbps = 500 }));
    try domain.withLocked(cut, FullPhysicalDepartureTest.run);
    try testing.expectEqual(native_revision + 1, native.physical_revision);
    try testing.expectEqual(webrtc_revision + 1, webrtc.physical_revision);
    try testing.expectEqual(room_revision + 1, rooms.transport_revision);
    try testing.expectEqual(@as(u32, 1), native.physical_endpoints.count());
    try testing.expectEqual(@as(u32, 1), webrtc.physical_rows.count());
    try testing.expectEqual(@as(u32, 1), rooms.physical_members.count());
    const sibling_after = rtcDigest(webrtc.physical_rows.get(.{ .call = call_a, .client = b, .leg = .webrtc }).?);
    try testing.expectEqualSlices(u8, &saved_sibling, &sibling_after);
    try testing.expect(rooms.isParticipant("#batch-a", "sibling"));
    try testing.expect(rooms.room("#batch-b") == null);
}

test "physical WebRTC every detached growth failure has same owner retry and original allocation custody" {
    var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const domain = try routing.Domain.create(std.testing.allocator);
    defer domain.destroyQuiesced() catch @panic("growth retry source custody");
    var owner = try MediaPlane.initFallible(fail.allocator());
    defer owner.deinit();
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("growth retry binding custody");
    const offers = try domain.prepareOffers("#retry", .{ .shard = 0, .slot = 0, .gen = 0 }, &.{.{ .leg = .webrtc, .mode = .legacy_group }});
    defer offers.deinit();
    const old_0 = rtcMapState(owner.physical_rows);
    const old_1 = rtcMapState(owner.physical_ufrags);
    const old_2 = rtcMapState(owner.physical_groups);
    const old_allocated = fail.allocated_bytes - fail.freed_bytes;
    var failures: usize = 0;
    var succeeded = false;
    for (0..32) |n| {
        fail.fail_index = fail.alloc_index + n;
        const candidate = owner.prepareOffer(domain, offers, "#retry", webrtcCandidateTestProfile(), 1, null) catch |err| {
            fail.fail_index = std.math.maxInt(usize);
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(old_allocated, fail.allocated_bytes - fail.freed_bytes);
            try std.testing.expectEqual(@as(usize, 0), owner.physical_pending);
            try std.testing.expectEqual(@as(u64, 1), owner.physical_revision);
            try std.testing.expectEqualDeep(old_0, rtcMapState(owner.physical_rows));
            try std.testing.expectEqualDeep(old_1, rtcMapState(owner.physical_ufrags));
            try std.testing.expectEqualDeep(old_2, rtcMapState(owner.physical_groups));
            const retry = try owner.prepareOffer(domain, offers, "#retry", webrtcCandidateTestProfile(), 1, null);
            retry.deinit();
            try std.testing.expectEqual(old_allocated, fail.allocated_bytes - fail.freed_bytes);
            failures += 1;
            continue;
        };
        fail.fail_index = std.math.maxInt(usize);
        candidate.deinit();
        succeeded = true;
        break;
    }
    try std.testing.expectEqual(old_allocated, fail.allocated_bytes - fail.freed_bytes);
    try std.testing.expect(succeeded and failures >= 5);
    try std.testing.expectEqual(@as(usize, 0), owner.physical_pending);
    try std.testing.expectEqual(@as(u64, 1), owner.physical_revision);
    try std.testing.expectEqualDeep(old_0, rtcMapState(owner.physical_rows));
    try std.testing.expectEqualDeep(old_1, rtcMapState(owner.physical_ufrags));
    try std.testing.expectEqualDeep(old_2, rtcMapState(owner.physical_groups));
}

test "physical WebRTC advertisement binds actual socket discovery certificate and full agreed policy" {
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("WebRTC advertisement source custody");
    var owner = try MediaPlane.initFallible(testing.allocator);
    defer owner.deinit();
    owner.dtls_enabled = true;
    try owner.prepareColdResources(testing.io, media_socket.loopback_be, 0);
    // This is an actual generated source certificate, not a verdict setter.
    try testing.expect(owner.dtls != null and owner.dtls_fingerprint_len != 0);
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("WebRTC advertisement binding custody");
    const offers = try domain.prepareOffers("#advertisement", .{ .shard = 0, .slot = 0, .gen = 0 }, &.{.{ .leg = .webrtc, .mode = .dtls_required }});
    defer offers.deinit();
    const profile = webrtcCandidateTestProfile();
    const expected_fp: [peer_verify.digest_len]u8 = @splat(7);
    const candidate = try owner.prepareOffer(domain, offers, "#advertisement", profile, 1, expected_fp);
    defer candidate.deinit();
    try testing.expectError(error.NotPrepared, candidate.advertisement());
    try testing.expectError(error.InvalidHost, candidate.captureAdvertisement("bad\r\nhost"));
    try candidate.captureAdvertisement("media.example.test");
    const advertised = try candidate.advertisement();
    try testing.expectEqual(try owner.socket.?.localPort(), advertised.port);
    try testing.expectEqualStrings("media.example.test", advertised.hostSlice());
    var actual_fp: [128]u8 = undefined;
    try testing.expectEqualStrings(try owner.dtls.?.fingerprintLine(&actual_fp), advertised.fingerprintSlice());
    const Cut = struct {
        domain: *routing.Domain,
        offers: *routing.PreparedOffers,
        candidate: *PreparedWebrtcOffer,
        expected: media_rooms.CallProfile,
        expected_fp: ?[peer_verify.digest_len]u8,
        fn run(scope: *routing.Locked, ctx: @This()) !void {
            try ctx.candidate.requireNegotiationLocked(ctx.domain, scope, ctx.offers, ctx.expected, 1, ctx.expected_fp);
            try ctx.candidate.requireAdvertisementLocked(ctx.domain, scope, ctx.offers);
        }
    };
    const good = Cut{ .domain = domain, .offers = offers, .candidate = candidate, .expected = profile, .expected_fp = expected_fp };
    try domain.withLocked(good, Cut.run);
    var equal_tail = profile;
    for (equal_tail.codecs[equal_tail.codec_count..]) |*codec| codec.* = .{ .tag = .raw, .clock_rate = 913, .params = 21 };
    try domain.withLocked(Cut{ .domain = domain, .offers = offers, .candidate = candidate, .expected = equal_tail, .expected_fp = expected_fp }, Cut.run);
    {
        defer owner.dtls_fingerprint_buf[0] ^= 1;
        owner.dtls_fingerprint_buf[0] ^= 1;
        try testing.expectError(error.StaleCandidate, domain.withLocked(good, Cut.run));
    }
    {
        owner.dtls.?.request_client_cert = false;
        defer owner.dtls.?.request_client_cert = true;
        try testing.expectError(error.StaleCandidate, domain.withLocked(good, Cut.run));
    }
    {
        const before = owner.discovered;
        defer owner.discovered = before;
        owner.discovered = .{ .ip = .{ 203, 0, 113, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, .ip_len = 4, .port = advertised.port };
        try testing.expectError(error.StaleCandidate, domain.withLocked(good, Cut.run));
    }
    var foreign = profile;
    foreign.fec.redundancy += 1;
    try testing.expectError(error.InvalidProfile, domain.withLocked(Cut{ .domain = domain, .offers = offers, .candidate = candidate, .expected = foreign, .expected_fp = expected_fp }, Cut.run));
    try testing.expectError(error.InvalidProfile, domain.withLocked(Cut{ .domain = domain, .offers = offers, .candidate = candidate, .expected = profile, .expected_fp = @as([peer_verify.digest_len]u8, @splat(8)) }, Cut.run));
    try domain.withLocked(good, Cut.run);
    try testing.expectEqual(@as(u32, 0), owner.physical_rows.count());
    try testing.expectEqual(@as(u64, 1), owner.physical_revision);
}

const NativeHostCutTest = struct {
    domain: *routing.Domain,
    offers: *routing.PreparedOffers,
    host: *PreparedAdvertisementHost,
    fallback: []const u8,
    fn run(scope: *routing.Locked, ctx: @This()) !void {
        try ctx.host.validateLocked(ctx.domain, scope, ctx.offers, ctx.fallback);
    }
};
test "physical native-only host observation owns no RTC credentials and refuses stale discovery policy" {
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("host observation Domain custody");
    var owner = try MediaPlane.initFallible(testing.allocator);
    defer owner.deinit();
    // Actual inline configured owner, deliberately no RTC socket/endpoint.
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("host observation binding custody");
    const offers = try domain.prepareOffers("#native-only", .{ .shard = 0, .slot = 0, .gen = 0 }, &.{.{ .leg = .native, .mode = .legacy_group }});
    defer offers.deinit();
    const host = try owner.prepareAdvertisementHost(domain, offers, "#native-only", "native.example.test");
    defer host.deinit();
    const preview = host.preview();
    try testing.expectEqualStrings("native.example.test", preview.hostSlice());
    const cut = NativeHostCutTest{ .domain = domain, .offers = offers, .host = host, .fallback = "native.example.test" };
    try domain.withLocked(cut, NativeHostCutTest.run);
    try testing.expectError(error.StaleCandidate, domain.withLocked(NativeHostCutTest{ .domain = domain, .offers = offers, .host = host, .fallback = "foreign.example.test" }, NativeHostCutTest.run));
    {
        owner.discovered = .{ .ip = .{ 203, 0, 113, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, .ip_len = 4, .port = 9000 };
        defer owner.discovered = null;
        try testing.expectError(error.StaleCandidate, domain.withLocked(cut, NativeHostCutTest.run));
    }
    {
        owner.stop_flag.store(true, .release);
        defer owner.stop_flag.store(false, .release);
        try testing.expectError(error.StaleCandidate, domain.withLocked(cut, NativeHostCutTest.run));
    }
    try testing.expectError(error.Busy, domain.releaseWebrtc(binding));
    try testing.expectError(error.Busy, owner.prepareColdResources(testing.io, loopback_be, 0));
    try domain.withLocked(cut, NativeHostCutTest.run);
    try testing.expect(owner.socket == null);
    try testing.expectEqual(@as(u32, 0), owner.physical_rows.count());
    try testing.expectEqual(@as(u32, 0), owner.physical_ufrags.count());
    try testing.expectEqual(@as(u32, 0), owner.physical_groups.count());
    try testing.expectEqual(@as(u64, 1), owner.physical_revision);
}
test "physical host observation every allocation failure preserves original owner and same candidate retry" {
    var fail = testing.FailingAllocator.init(testing.allocator, .{});
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("host OOM Domain custody");
    var owner = try MediaPlane.initFallible(fail.allocator());
    defer owner.deinit();
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("host OOM binding custody");
    const offers = try domain.prepareOffers("#host-oom", .{ .shard = 0, .slot = 0, .gen = 0 }, &.{.{ .leg = .native, .mode = .legacy_group }});
    defer offers.deinit();
    const old_bytes = fail.allocated_bytes - fail.freed_bytes;
    var failures: usize = 0;
    var succeeded = false;
    for (0..8) |index| {
        fail.fail_index = fail.alloc_index + index;
        const candidate = owner.prepareAdvertisementHost(domain, offers, "#host-oom", "host.example.test") catch |err| {
            fail.fail_index = std.math.maxInt(usize);
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(old_bytes, fail.allocated_bytes - fail.freed_bytes);
            try testing.expectEqual(@as(usize, 0), owner.physical_pending);
            {
                const retry = try owner.prepareAdvertisementHost(domain, offers, "#host-oom", "host.example.test");
                defer retry.deinit();
                try domain.withLocked(NativeHostCutTest{ .domain = domain, .offers = offers, .host = retry, .fallback = "host.example.test" }, NativeHostCutTest.run);
            }
            try testing.expectEqual(old_bytes, fail.allocated_bytes - fail.freed_bytes);
            failures += 1;
            continue;
        };
        fail.fail_index = std.math.maxInt(usize);
        {
            defer candidate.deinit();
            try domain.withLocked(NativeHostCutTest{ .domain = domain, .offers = offers, .host = candidate, .fallback = "host.example.test" }, NativeHostCutTest.run);
        }
        succeeded = true;
        break;
    }
    try testing.expect(succeeded and failures == 2);
    try testing.expectEqual(old_bytes, fail.allocated_bytes - fail.freed_bytes);
    try testing.expectEqual(@as(usize, 0), owner.physical_pending);
    try testing.expect(owner.socket == null and owner.discovered == null);
    try testing.expectEqual(@as(u64, 1), owner.physical_revision);
}

test "physical routing owned FIFO all allocation failures preserve actual source and retry" {
    var failures: usize = 0;
    var succeeded = false;
    for (0..8) |index| {
        const domain = try routing.Domain.create(testing.allocator);
        defer domain.destroyQuiesced() catch @panic("queue OOM retained Domain");
        var fail = testing.FailingAllocator.init(testing.allocator, .{});
        var owner = try MediaPlane.initFallible(fail.allocator());
        defer owner.deinit();
        const binding = try domain.bindWebrtc(&owner);
        defer domain.releaseWebrtc(binding) catch @panic("queue OOM retained binding");
        defer if (owner.routing_egress != null) owner.disposeRoutingEgress(domain) catch @panic("queue OOM retained owned slots");
        const old = fail.allocated_bytes - fail.freed_bytes;
        fail.fail_index = fail.alloc_index + index;
        owner.prepareRoutingEgress(domain, 3, 256) catch |err| {
            fail.fail_index = std.math.maxInt(usize);
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(old, fail.allocated_bytes - fail.freed_bytes);
            try testing.expectEqual(@as(usize, 0), owner.physical_pending);
            try testing.expectEqual(@as(u64, 1), owner.physical_revision);
            try testing.expect(owner.routing_egress == null);
            try owner.prepareRoutingEgress(domain, 3, 256);
            try owner.disposeRoutingEgress(domain);
            try testing.expectEqual(old, fail.allocated_bytes - fail.freed_bytes);
            failures += 1;
            continue;
        };
        fail.fail_index = std.math.maxInt(usize);
        try testing.expectEqual(@as(usize, 0), owner.physical_pending);
        try testing.expectEqual(@as(u64, 1), owner.physical_revision);
        try testing.expectEqual(@as(usize, 3), owner.routing_egress.?.rows.len);
        for (owner.routing_egress.?.payloads) |byte| try testing.expectEqual(@as(u8, 0), byte);
        try owner.disposeRoutingEgress(domain);
        try testing.expectEqual(old, fail.allocated_bytes - fail.freed_bytes);
        succeeded = true;
        break;
    }
    try testing.expect(succeeded and failures == 3);
}

test "physical routing producer fence copied old epoch cannot clear current source" {
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("queue fence retained Domain");
    var owner = try MediaPlane.initFallible(testing.allocator);
    defer owner.deinit();
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("queue fence retained binding");
    try owner.prepareRoutingEgress(domain, 2, 256);
    defer owner.disposeRoutingEgress(domain) catch @panic("queue fence retained owned slots");
    const Cut = struct {
        domain: *routing.Domain,
        owner: *MediaPlane,
        fn run(scope: *routing.Locked, ctx: @This()) !void {
            const first = try ctx.owner.fenceRoutingProducersLocked(ctx.domain, scope);
            const copy = first;
            try ctx.owner.requireRoutingEgressSettledLocked(ctx.domain, scope, first);
            try ctx.owner.resumeRoutingProducersLocked(ctx.domain, scope, first);
            const second = try ctx.owner.fenceRoutingProducersLocked(ctx.domain, scope);
            try testing.expect(second != copy);
            try testing.expectError(error.InvalidFence, ctx.owner.resumeRoutingProducersLocked(ctx.domain, scope, copy));
            try testing.expect((try ctx.owner.routingEgressStateLocked(ctx.domain, scope)).fenced);
            try ctx.owner.requireRoutingEgressSettledLocked(ctx.domain, scope, second);
            try ctx.owner.resumeRoutingProducersLocked(ctx.domain, scope, second);
            const queue = ctx.owner.routing_egress.?;
            const original = queue.next_fence;
            defer queue.next_fence = original;
            queue.next_fence = std.math.maxInt(u64);
            try testing.expectError(error.SequenceExhausted, ctx.owner.fenceRoutingProducersLocked(ctx.domain, scope));
            try testing.expect(!(try ctx.owner.routingEgressStateLocked(ctx.domain, scope)).fenced);
        }
    };
    try domain.withLocked(Cut{ .domain = domain, .owner = &owner }, Cut.run);
}

test "physical prepared legacy Plane worker actual join retains exact bound socket and owned queue" {
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("legacy worker retained Domain");
    var owner = try MediaPlane.initFallible(testing.allocator);
    defer owner.deinit();
    try owner.prepareColdResources(testing.io, loopback_be, 0);
    const socket_before = try owner.socket.?.capture();
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("legacy worker retained binding");
    try owner.prepareRoutingEgress(domain, 2, 256);
    defer owner.disposeRoutingEgress(domain) catch @panic("legacy worker retained queue");
    try owner.startPreparedLegacyWorker();
    defer {
        owner.requestStopAndWake();
        owner.joinLegacyAfterStop() catch @panic("legacy worker real join");
    }
    try testing.expectError(error.Busy, owner.startPreparedLegacyWorker());
    try testing.expectError(error.Busy, owner.requireRoutingTerminal());
    owner.requestStopAndWake();
    try owner.joinLegacyAfterStop();
    try testing.expect(owner.thread == null and owner.worker_id == null and !owner.legacy_joining);
    try testing.expectEqualDeep(socket_before, try owner.socket.?.capture());
    try testing.expect(owner.routing_egress.?.pump_id == null);
    try testing.expectEqual(@as(usize, 0), owner.routing_egress.?.len);
}

const PhysicalOfferedPeerTest = struct { key: routing.EndpointKey, creds: Creds };

test "routing media admission retains audio and feedback headroom without consuming refused ordinals" {
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("admission retained Domain");
    var failing = testing.FailingAllocator.init(testing.allocator, .{});
    var owner = try MediaPlane.initFallible(failing.allocator());
    defer owner.deinit();
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("admission retained binding");
    try owner.prepareRoutingEgress(domain, 4, 256);
    defer owner.disposeRoutingEgress(domain) catch @panic("admission retained queue");
    const stamp: routing.EndpointStamp = .{
        .endpoint = .{ .call = .{ .domain = .{ .serial = 1 }, .serial = 1 }, .serial = 1, .leg = .webrtc },
        .binding_revision = 1,
        .security_revision = 1,
        .offering_client = .{ .shard = 0, .slot = 0, .gen = 1 },
    };
    var video: [13]u8 = @splat(0);
    _ = try rtp_profile.encodeHeader(.{ .payload_type = 96, .sequence = 1, .timestamp = 1, .ssrc = 1 }, &video);
    video[12] = 'v';
    var audio = video;
    audio[1] = 111;
    audio[12] = 'a';
    const feedback = [_]u8{ 0x80, 206, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2 };
    // Admission itself never allocates. Queue rows remain in existing FIFO
    // custody; this test does not claim codec, socket or playout acceptance.
    failing.fail_index = failing.alloc_index;
    defer failing.fail_index = std.math.maxInt(usize);
    const first = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &video);
    const second = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &video);
    const queue = owner.routing_egress.?;
    const before = routingPayloadDigest(queue.payloads);
    const ordinal = queue.next_ordinal;
    try testing.expectError(error.QueueFull, owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &video));
    try testing.expectEqual(ordinal, queue.next_ordinal);
    try testing.expectEqualDeep(before, routingPayloadDigest(queue.payloads));
    const third = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &audio);
    try testing.expectError(error.QueueFull, owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &audio));
    const fourth = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtcp, 1, &feedback);
    try testing.expectError(error.QueueFull, owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtcp, 1, &feedback));
    try testing.expect(!failing.has_induced_failure);
    try testing.expectEqual(@as(usize, 4), queue.len);
    for ([_]RoutingAccepted{ first, second, third, fourth }, 0..) |accepted, index| {
        try testing.expectEqual(@as(u64, @intCast(index + 1)), accepted.ordinal);
        try testing.expectEqual(accepted.ordinal, queue.rows[index].ordinal);
    }
    queue.pump_id = std.Thread.getCurrentId();
    defer queue.pump_id = null;
    for ([_]RoutingAccepted{ first, second, third, fourth }) |accepted| {
        queue.inflight = accepted.ordinal;
        owner.finishRoutingEgressAttempt(queue, accepted.ordinal, .sent);
    }
    try testing.expectEqual(@as(usize, 0), queue.len);
    try testing.expect(std.mem.allEqual(u8, queue.payloads, 0));
    // Once the pump has released accepted custody, a previously refused video
    // can retry without a new source identity or allocation.
    const retry = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &video);
    try testing.expectEqual(@as(u64, 5), retry.ordinal);
    queue.inflight = retry.ordinal;
    owner.finishRoutingEgressAttempt(queue, retry.ordinal, .sent);
}

test "pacer admission: video burst does not delay audio grant" {
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("pacer retained Domain");
    var owner = try MediaPlane.initFallible(testing.allocator);
    defer owner.deinit();
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("pacer retained binding");
    try owner.prepareRoutingEgress(domain, 8, 256);
    defer owner.disposeRoutingEgress(domain) catch @panic("pacer retained queue");
    const stamp: routing.EndpointStamp = .{
        .endpoint = .{ .call = .{ .domain = .{ .serial = 1 }, .serial = 1 }, .serial = 1, .leg = .webrtc },
        .binding_revision = 1,
        .security_revision = 1,
        .offering_client = .{ .shard = 0, .slot = 0, .gen = 1 },
    };
    const queue = owner.routing_egress.?;
    // Tight video bucket only; audio/control keep their own buckets. Video
    // rate is zero so the burst budget can never refill mid-test: denial of
    // the fourth packet is deterministic under any scheduler load.
    queue.pacer = PriorityPacer.init(800_000, 800_000, 0, 1_000, 1_000, 600, 600, 200, routingPacerNowUs());
    var video: [200]u8 = @splat(0);
    _ = try rtp_profile.encodeHeader(.{ .payload_type = 96, .sequence = 1, .timestamp = 1, .ssrc = 1 }, video[0..13]);
    var audio = video;
    audio[1] = 111;
    const feedback = [_]u8{ 0x80, 206, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2 };
    _ = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &video);
    _ = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &video);
    _ = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &video);
    const ordinal = queue.next_ordinal;
    // Video bucket exhausted at len 3, well below the FIFO admission limit.
    try testing.expectError(error.QueueFull, owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &video));
    try testing.expectEqual(ordinal, queue.next_ordinal);
    try testing.expectEqual(@as(usize, 3), queue.len);
    // Audio and control grants are not delayed by the video burst.
    _ = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &audio);
    _ = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtcp, 1, &feedback);
    queue.pump_id = std.Thread.getCurrentId();
    defer queue.pump_id = null;
    while (queue.len != 0) {
        const head = queue.rows[queue.head];
        queue.inflight = head.ordinal;
        owner.finishRoutingEgressAttempt(queue, head.ordinal, .sent);
    }
}

test "routing admission classifies native audio and bounds every small queue" {
    var storage: [64]u8 = undefined;
    const length = try cadence_frame.encode(.{ .band_id = cadence_frame.MEDIA_BAND_FLOOR, .stream_id = 1, .sequence = 1, .timestamp = 1, .codec = .cadencevox_audio, .keyframe = false, .payload = "a" }, &storage);
    for (0..66) |capacity| {
        const audio = routingAdmissionLimit(capacity, .rtp, .native_frame, storage[0..length]);
        const video = routingAdmissionLimit(capacity, .rtp, .canonical, "invalid");
        const feedback = routingAdmissionLimit(capacity, .rtcp, .native_feedback, "");
        try testing.expect(video <= audio and audio <= feedback and feedback == capacity);
        if (capacity != 0) try testing.expect(video != 0);
        if (capacity > 1) try testing.expect(audio < feedback);
        if (capacity > 2) try testing.expect(video < audio);
    }
}

const PhysicalIceFixture = struct {
    domain: *routing.Domain,
    owner: *MediaPlane,
    binding: *routing.WebrtcBinding,
    fail: *testing.FailingAllocator,
    fn init(fail: *testing.FailingAllocator) !@This() {
        return initWithDtls(fail, false);
    }
    fn initWithDtls(fail: *testing.FailingAllocator, enabled: bool) !@This() {
        return initWithCapacity(fail, enabled, 4);
    }
    fn initWithCapacity(fail: *testing.FailingAllocator, enabled: bool, capacity: usize) !@This() {
        const domain = try routing.Domain.create(testing.allocator);
        errdefer domain.destroyQuiesced() catch unreachable;
        const owner = try testing.allocator.create(MediaPlane);
        errdefer testing.allocator.destroy(owner);
        owner.* = try MediaPlane.initFallible(fail.allocator());
        errdefer owner.deinit();
        owner.dtls_enabled = enabled;
        try owner.prepareColdResources(testing.io, loopback_be, 0);
        const binding = try domain.bindWebrtc(owner);
        errdefer domain.releaseWebrtc(binding) catch unreachable;
        try owner.prepareRoutingEgress(domain, capacity, 1024);
        return .{ .domain = domain, .owner = owner, .binding = binding, .fail = fail };
    }
    fn deinit(self: *@This()) void {
        self.fail.fail_index = std.math.maxInt(usize);
        self.owner.requestStopAndWake();
        self.owner.joinLegacyAfterStop() catch @panic("ICE fixture worker did not join");
        self.domain.closeForTerminal() catch @panic("ICE fixture retained operation");
        self.owner.finishRoutingTerminalCleanup(self.domain) catch unreachable;
        cleanupWebrtcTest(self.domain, self.owner, self.binding);
        self.owner.deinit();
        testing.allocator.destroy(self.owner);
        self.domain.destroyQuiesced() catch unreachable;
    }
    fn offer(self: *@This(), owner: routing.ClientId) !PhysicalOfferedPeerTest {
        const offers = try self.domain.prepareOffers("#physical-ice", owner, &.{.{ .leg = .webrtc, .mode = .legacy_group }});
        defer offers.deinit();
        const candidate = try self.owner.prepareOffer(self.domain, offers, "#physical-ice", webrtcCandidateTestProfile(), 1, null);
        defer candidate.deinit();
        const preview = candidate.preview();
        const answer: PhysicalOfferedPeerTest = .{ .key = routing.EndpointKey{ .call = preview.identity.stamp.endpoint.call, .client = owner, .leg = .webrtc }, .creds = Creds{ .ufrag = preview.ufrag.*, .pwd = preview.pwd.* } };
        try self.domain.withLocked(PublishWebrtcTest{ .domain = self.domain, .offers = offers, .candidate = candidate }, PublishWebrtcTest.run);
        return answer;
    }
    fn request(creds: *const Creds, transaction: u8) ![]u8 {
        var username: [media_transport.ufrag_len + 5]u8 = undefined;
        @memcpy(username[0..media_transport.ufrag_len], &creds.ufrag);
        @memcpy(username[media_transport.ufrag_len..], ":peer");
        return stun.buildBindingRequest(testing.allocator, @splat(transaction), .{ .username = &username, .integrity_key = &creds.pwd, .fingerprint = true });
    }
    fn paused(self: *@This(), epoch: u64) !runtime_pause.Token {
        const token = try self.owner.requestPause(epoch);
        errdefer self.owner.resumePaused(token) catch {};
        try self.owner.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
        return token;
    }
};

test "media physical DTO preserves retransmit state and refuses in-flight egress" {
    var fail = testing.FailingAllocator.init(testing.allocator, .{});
    var fixture = try PhysicalIceFixture.init(&fail);
    defer fixture.deinit();
    var offer = try fixture.offer(.{ .shard = 0, .slot = 7, .gen = 1 });
    defer std.crypto.secureZero(u8, &offer.creds.pwd);
    const packet = [13]u8{ 0x80, 111, 0, 9, 0, 0, 0, 1, 0, 0, 1, 145, 'x' };
    const row = fixture.owner.physical_rows.getPtr(offer.key).?;
    const rtx = try row.endpoint.rtx.prepareSent(9, &packet);
    defer rtx.deinit();
    try rtx.validate();
    rtx.commitRetainingMetadata();
    const cache = try row.physical_cache.prepareSent(401, 9, &packet);
    defer cache.deinit();
    try cache.validate();
    cache.commitRetainingMetadata();
    try fixture.owner.startPreparedLegacyWorker();
    const token = try fixture.paused(1);
    defer fixture.owner.resumePaused(token) catch unreachable;
    const limits: PhysicalSnapshot.Limits = .{ .max_rows = 8, .max_offered = 8, .max_bytes = 8 * 1024 * 1024, .transport = .{ .max_endpoints = 8, .max_groups = 8, .max_bytes = 8 * 1024 * 1024 } };
    const Cut = struct {
        fixture: *PhysicalIceFixture,
        token: runtime_pause.Token,
        limits: PhysicalSnapshot.Limits,
        fn run(scope: *routing.Locked, ctx: @This()) !PhysicalSnapshot {
            const fence = try ctx.fixture.owner.fenceRoutingProducersLocked(ctx.fixture.domain, scope);
            defer ctx.fixture.owner.resumeRoutingProducersLocked(ctx.fixture.domain, scope, fence) catch unreachable;
            const queue = ctx.fixture.owner.routing_egress.?;
            queue.inflight = 1;
            try testing.expectError(error.Busy, ctx.fixture.owner.capturePausedPhysicalRoutingLocked(ctx.fixture.domain, scope, ctx.token, testing.allocator, ctx.limits));
            queue.inflight = null;
            try ctx.fixture.owner.requireRoutingEgressSettledLocked(ctx.fixture.domain, scope, fence);
            return ctx.fixture.owner.capturePausedPhysicalRoutingLocked(ctx.fixture.domain, scope, ctx.token, testing.allocator, ctx.limits);
        }
    };
    var carry = try fixture.domain.withLocked(Cut{ .fixture = &fixture, .token = token, .limits = limits }, Cut.run);
    defer carry.deinit();
    try testing.expectEqual(@as(usize, 1), carry.rows.len);
    const new_client = routing.ClientId{ .shard = 7, .slot = 8, .gen = 9 };
    var new_key = offer.key;
    new_key.client = new_client;
    var restored = try carry.prepareRemappedRestore(testing.allocator, &.{.{ .source = offer.key.client, .target = new_client }}, limits);
    defer restored.deinit();
    try testing.expect(restored.rows.getPtr(offer.key) == null);
    const adopted = restored.rows.getPtr(new_key).?;
    try testing.expectEqualDeep(new_client, adopted.identity.reference.offering_client);
    try testing.expectEqualDeep(new_client, adopted.identity.stamp.offering_client);
    try testing.expectEqualDeep(new_key, restored.ufrags.get(offer.creds.ufrag).?);
    try testing.expectEqualSlices(u8, &packet, adopted.endpoint.rtx.lookup(9).?);
    try testing.expectEqualSlices(u8, &packet, adopted.physical_cache.lookup(401, 9).?);
    try testing.expectEqual(carry.queue.next_ordinal, restored.queue.?.next_ordinal);
    const saved = carry.rows[0].ufrag;
    carry.rows[0].ufrag = @splat(0);
    try testing.expectError(error.InvalidSnapshot, carry.validate(limits));
    carry.rows[0].ufrag = saved;
    carry.queue.completed += 1;
    try testing.expectError(error.InvalidSnapshot, carry.validate(limits));
    carry.queue.completed -= 1;
    var too_small = limits;
    too_small.max_bytes = (try carry.snapshotBytes()) - 1;
    try testing.expectError(error.Capacity, carry.validate(too_small));
}

test "media physical DTO remaps every client join and leaves allocation failures retryable" {
    var fixture_allocator = testing.FailingAllocator.init(testing.allocator, .{});
    var fixture = try PhysicalIceFixture.init(&fixture_allocator);
    defer fixture.deinit();
    const old_a = routing.ClientId{ .shard = 0, .slot = 7, .gen = 1 };
    const old_b = routing.ClientId{ .shard = 0, .slot = 8, .gen = 1 };
    const new_a = routing.ClientId{ .shard = 4, .slot = 5, .gen = 6 };
    const new_b = routing.ClientId{ .shard = 4, .slot = 6, .gen = 6 };
    var offer_a = try fixture.offer(old_a);
    defer std.crypto.secureZero(u8, &offer_a.creds.pwd);
    var offer_b = try fixture.offer(old_b);
    defer std.crypto.secureZero(u8, &offer_b.creds.pwd);
    try fixture.owner.startPreparedLegacyWorker();
    const token = try fixture.paused(1);
    defer fixture.owner.resumePaused(token) catch unreachable;
    const limits: PhysicalSnapshot.Limits = .{ .max_rows = 8, .max_offered = 8, .max_bytes = 8 * 1024 * 1024, .transport = .{ .max_endpoints = 8, .max_groups = 8, .max_bytes = 8 * 1024 * 1024 } };
    const Cut = struct {
        fixture: *PhysicalIceFixture,
        token: runtime_pause.Token,
        limits: PhysicalSnapshot.Limits,
        fn run(scope: *routing.Locked, ctx: @This()) !PhysicalSnapshot {
            const fence = try ctx.fixture.owner.fenceRoutingProducersLocked(ctx.fixture.domain, scope);
            defer ctx.fixture.owner.resumeRoutingProducersLocked(ctx.fixture.domain, scope, fence) catch unreachable;
            return ctx.fixture.owner.capturePausedPhysicalRoutingLocked(ctx.fixture.domain, scope, ctx.token, testing.allocator, ctx.limits);
        }
    };
    var carry = try fixture.domain.withLocked(Cut{ .fixture = &fixture, .token = token, .limits = limits }, Cut.run);
    defer carry.deinit();
    try testing.expectEqual(@as(usize, 2), carry.rows.len);
    // Exercise the fixed SSRC index as well as the ufrag map. The snapshot
    // validator confirms this synthetic slot joins the same captured row.
    carry.rows[0].ssrc = 7001;
    carry.ssrcs[0] = .{ .live = true, .ssrc = 7001, .key = carry.rows[0].key, .endpoint = carry.rows[0].identity.stamp.endpoint };
    try carry.validate(limits);
    const remaps = [_]routing.ClientRemap{ .{ .source = old_a, .target = new_a }, .{ .source = old_b, .target = new_b } };
    try testing.expectError(error.IncompleteRemap, carry.prepareRemappedRestore(testing.allocator, remaps[0..1], limits));
    try testing.expectError(error.IncompleteRemap, carry.prepareRemappedRestore(testing.allocator, &.{ .{ .source = old_a, .target = new_a }, .{ .source = .{ .shard = 9, .slot = 9, .gen = 9 }, .target = new_b } }, limits));
    try testing.expectError(error.InvalidSnapshot, carry.prepareRemappedRestore(testing.allocator, &.{ .{ .source = old_a, .target = new_a }, .{ .source = old_b, .target = new_a } }, limits));
    try testing.expectError(error.InvalidSnapshot, carry.prepareRemappedRestore(testing.allocator, &.{ .{ .source = old_a, .target = new_a }, .{ .source = old_a, .target = new_b } }, limits));
    var restored = try carry.prepareRemappedRestore(testing.allocator, &remaps, limits);
    defer restored.deinit();
    var key_a = offer_a.key;
    key_a.client = new_a;
    var key_b = offer_b.key;
    key_b.client = new_b;
    try testing.expect(restored.rows.get(offer_a.key) == null and restored.rows.get(offer_b.key) == null);
    try testing.expectEqualDeep(new_a, restored.rows.get(key_a).?.identity.reference.offering_client);
    try testing.expectEqualDeep(new_a, restored.rows.get(key_a).?.identity.stamp.offering_client);
    try testing.expectEqualDeep(new_b, restored.rows.get(key_b).?.identity.reference.offering_client);
    try testing.expectEqualDeep(key_a, restored.ufrags.get(offer_a.creds.ufrag).?);
    try testing.expectEqualDeep(key_b, restored.ufrags.get(offer_b.creds.ufrag).?);
    var indexed = carry.ssrcs[0].key.?;
    indexed.client = if (indexed.client.eql(old_a)) new_a else new_b;
    try testing.expectEqualDeep(indexed, restored.ssrcs[0].key);
    try testing.expectEqualDeep(old_a, offer_a.key.client);
    try testing.expectEqualDeep(old_b, offer_b.key.client);

    var fail = testing.FailingAllocator.init(testing.allocator, .{});
    const baseline = fail.allocated_bytes - fail.freed_bytes;
    var failures: usize = 0;
    var succeeded = false;
    for (0..128) |n| {
        fail.fail_index = fail.alloc_index + n;
        var candidate = carry.prepareRemappedRestore(fail.allocator(), &remaps, limits) catch |err| {
            fail.fail_index = std.math.maxInt(usize);
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(baseline, fail.allocated_bytes - fail.freed_bytes);
            try carry.validate(limits);
            try testing.expect(fixture.owner.physical_rows.contains(offer_a.key));
            failures += 1;
            continue;
        };
        fail.fail_index = std.math.maxInt(usize);
        candidate.deinit();
        try testing.expectEqual(baseline, fail.allocated_bytes - fail.freed_bytes);
        succeeded = true;
        break;
    }
    try testing.expect(failures > 0 and succeeded);
}

test "media physical DTO DTLS fingerprint and configured session capacity are joined" {
    var fail = testing.FailingAllocator.init(testing.allocator, .{});
    var fixture = try PhysicalIceFixture.initWithDtls(&fail, true);
    defer fixture.deinit();
    try testing.expect(fixture.owner.dtls != null);
    try fixture.owner.startPreparedLegacyWorker();
    const token = try fixture.paused(1);
    defer fixture.owner.resumePaused(token) catch unreachable;
    const limits: PhysicalSnapshot.Limits = .{ .max_rows = 8, .max_offered = 8, .max_bytes = 32 * 1024 * 1024, .transport = .{ .max_endpoints = 8, .max_groups = 8, .max_bytes = 32 * 1024 * 1024 } };
    const Cut = struct {
        fixture: *PhysicalIceFixture,
        token: runtime_pause.Token,
        limits: PhysicalSnapshot.Limits,
        fn run(scope: *routing.Locked, ctx: @This()) !PhysicalSnapshot {
            const fence = try ctx.fixture.owner.fenceRoutingProducersLocked(ctx.fixture.domain, scope);
            defer ctx.fixture.owner.resumeRoutingProducersLocked(ctx.fixture.domain, scope, fence) catch unreachable;
            return ctx.fixture.owner.capturePausedPhysicalRoutingLocked(ctx.fixture.domain, scope, ctx.token, testing.allocator, ctx.limits);
        }
    };
    var carry = try fixture.domain.withLocked(Cut{ .fixture = &fixture, .token = token, .limits = limits }, Cut.run);
    defer carry.deinit();
    try carry.validate(limits);
    carry.dtls_fingerprint_buf[0] ^= 1;
    try testing.expectError(error.InvalidSnapshot, carry.validate(limits));
    carry.dtls_fingerprint_buf[0] ^= 1;
    const sessions = carry.dtls12.?.sessions;
    carry.dtls12.?.sessions = sessions[0 .. sessions.len - 1];
    try testing.expectError(error.ConfigMismatch, carry.validate(limits));
    carry.dtls12.?.sessions = sessions;
    carry.dtls12.?.request_client_cert = false;
    try testing.expectError(error.ConfigMismatch, carry.validate(limits));
    carry.dtls12.?.request_client_cert = true;
    var restored = try carry.prepareRemappedRestore(testing.allocator, &.{}, limits);
    defer restored.deinit();
    try testing.expect(restored.dtls12 != null);
    try testing.expectEqualSlices(u8, carry.dtls_fingerprint_buf[0..carry.dtls_fingerprint_len], restored.dtls_fingerprint_buf[0..restored.dtls_fingerprint_len]);
}

test "physical ICE actual bound worker authenticates first binding and refuses migration collision and retired credentials" {
    var fail = testing.FailingAllocator.init(testing.allocator, .{});
    var fixture = try PhysicalIceFixture.init(&fail);
    defer fixture.deinit();
    const a = routing.ClientId{ .shard = 0, .slot = 0, .gen = 0 };
    const b = routing.ClientId{ .shard = 1, .slot = 0, .gen = 0 };
    var first = try fixture.offer(a);
    defer std.crypto.secureZero(u8, &first.creds.pwd);
    var sibling = try fixture.offer(b);
    defer std.crypto.secureZero(u8, &sibling.creds.pwd);
    var peer = try MediaSocket.bind(loopback_be, 0);
    defer peer.deinit();
    peer.setRecvTimeoutMs(500);
    var foreign = try MediaSocket.bind(loopback_be, 0);
    defer foreign.deinit();
    foreign.setRecvTimeoutMs(500);
    const destination = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, fixture.owner.port);
    const peer_address = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try peer.localPort());
    try fixture.owner.startPreparedLegacyWorker();
    var bad_creds = first.creds;
    defer std.crypto.secureZero(u8, &bad_creds.pwd);
    bad_creds.pwd[0] ^= 1;
    const bad_request = try PhysicalIceFixture.request(&bad_creds, 0x50);
    defer testing.allocator.free(bad_request);
    peer.sendTo(destination, bad_request);
    var invalid_response: [1024]u8 = undefined;
    try testing.expect(peer.recvFrom(&invalid_response) == null);
    {
        const pause = try fixture.paused(1);
        defer fixture.owner.resumePaused(pause) catch unreachable;
        try testing.expect(fixture.owner.physical_rows.get(first.key).?.endpoint.remote == null);
        try testing.expectEqual(@as(u64, 1), fixture.owner.next_routing_inbound);
        try testing.expectEqual(error.InvalidIngress, fixture.owner.routing_last_ingress_error.?);
    }
    const request = try PhysicalIceFixture.request(&first.creds, 0x51);
    defer testing.allocator.free(request);
    peer.sendTo(destination, request);
    var bytes: [1024]u8 = undefined;
    const response = peer.recvFrom(&bytes) orelse return error.TestUnexpectedResult;
    try testing.expect(try stun.verifyMessageIntegrity(response.data, &first.creds.pwd));
    try testing.expect(try stun.verifyFingerprint(response.data));
    var decoded = try stun.decode(testing.allocator, response.data);
    defer decoded.deinit(testing.allocator);
    try testing.expectEqual(stun.MessageType.binding_success_response, decoded.typ);
    {
        const pause = try fixture.paused(2);
        defer fixture.owner.resumePaused(pause) catch unreachable;
        try testing.expectEqualDeep(@as(?TransportAddress, peer_address), fixture.owner.physical_rows.get(first.key).?.endpoint.remote);
        try testing.expectEqual(@as(u64, 2), fixture.owner.physical_rows.get(first.key).?.identity.stamp.binding_revision);
        try testing.expect(fixture.owner.routing_inbound == null);
    }
    peer.sendTo(destination, request); // legitimate repeat: binding revision stays 2
    _ = peer.recvFrom(&bytes) orelse return error.TestUnexpectedResult;
    foreign.sendTo(destination, request); // same password does not migrate an existing address
    try testing.expect(foreign.recvFrom(&bytes) == null);
    const collision = try PhysicalIceFixture.request(&sibling.creds, 0x52);
    defer testing.allocator.free(collision);
    peer.sendTo(destination, collision); // another physical owner cannot claim this exact address
    try testing.expect(peer.recvFrom(&bytes) == null);
    {
        const pause = try fixture.paused(3);
        defer fixture.owner.resumePaused(pause) catch unreachable;
        try testing.expectEqualDeep(@as(?TransportAddress, peer_address), fixture.owner.physical_rows.get(first.key).?.endpoint.remote);
        try testing.expectEqual(@as(u64, 2), fixture.owner.physical_rows.get(first.key).?.identity.stamp.binding_revision);
        try testing.expect(fixture.owner.physical_rows.get(sibling.key).?.endpoint.remote == null);
        var replacement = try fixture.offer(a);
        defer std.crypto.secureZero(u8, &replacement.creds.pwd);
        try testing.expect(!std.mem.eql(u8, &first.creds.ufrag, &replacement.creds.ufrag));
    }
    peer.sendTo(destination, request); // exact retired ICE authority never comes back
    try testing.expect(peer.recvFrom(&bytes) == null);
}

test "physical ICE response OOM leaves actual binding unchanged and same request succeeds on retry" {
    var fail = testing.FailingAllocator.init(testing.allocator, .{});
    var fixture = try PhysicalIceFixture.init(&fail);
    defer fixture.deinit();
    var initial = try fixture.offer(.{ .shard = 0, .slot = 0, .gen = 0 });
    defer std.crypto.secureZero(u8, &initial.creds.pwd);
    var peer = try MediaSocket.bind(loopback_be, 0);
    defer peer.deinit();
    peer.setRecvTimeoutMs(1000);
    const destination = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, fixture.owner.port);
    try fixture.owner.startPreparedLegacyWorker();
    const request = try PhysicalIceFixture.request(&initial.creds, 0x63);
    defer testing.allocator.free(request);
    const first_pause = try fixture.paused(1);
    const old = rtcDigest(fixture.owner.physical_rows.get(initial.key).?);
    const old_revision = fixture.owner.physical_revision;
    // Decode consumes one attribute backing allocation. Refuse the following
    // complete response buffer, before any accepted slot/binding publication.
    fail.fail_index = fail.alloc_index + 1;
    peer.sendTo(destination, request);
    try fixture.owner.resumePaused(first_pause);
    var bytes: [1024]u8 = undefined;
    try testing.expect(peer.recvFrom(&bytes) == null);
    const second_pause = try fixture.paused(2);
    fail.fail_index = std.math.maxInt(usize);
    try testing.expect(fail.has_induced_failure);
    try testing.expectEqual(error.OutOfMemory, fixture.owner.routing_last_ingress_error.?);
    try testing.expectEqual(old_revision, fixture.owner.physical_revision);
    try testing.expectEqualSlices(u8, &old, &rtcDigest(fixture.owner.physical_rows.get(initial.key).?));
    try testing.expect(fixture.owner.routing_inbound == null);
    try testing.expectEqual(@as(u64, 1), fixture.owner.next_routing_inbound);
    try fixture.owner.resumePaused(second_pause);
    peer.sendTo(destination, request);
    const response = peer.recvFrom(&bytes) orelse return error.TestUnexpectedResult;
    try testing.expect(try stun.verifyMessageIntegrity(response.data, &initial.creds.pwd));
}

fn offerPhysicalGroupBridgeTest(fixture: *PhysicalIceFixture, channel: []const u8, id: routing.ClientId) !PhysicalOfferedPeerTest {
    const offers = try fixture.domain.prepareOffers(channel, id, &.{.{ .leg = .webrtc, .mode = .legacy_group }});
    defer offers.deinit();
    const candidate = try fixture.owner.prepareOffer(fixture.domain, offers, channel, webrtcCandidateTestProfile(), 1, null);
    defer candidate.deinit();
    const bridge = try fixture.domain.preparePhysicalBridge(offers, channel, null, candidate);
    defer bridge.deinit();
    const preview = candidate.preview();
    const answer: PhysicalOfferedPeerTest = .{ .key = routing.EndpointKey{ .call = preview.identity.stamp.endpoint.call, .client = id, .leg = .webrtc }, .creds = Creds{ .ufrag = preview.ufrag.*, .pwd = preview.pwd.* } };
    const Cut = struct {
        fixture: *PhysicalIceFixture,
        offers: *routing.PreparedOffers,
        candidate: *PreparedWebrtcOffer,
        bridge: *routing.PreparedPhysicalBridge,
        fn run(scope: *routing.Locked, ctx: @This()) !void {
            try ctx.offers.validateLocked(ctx.fixture.domain, scope);
            try ctx.candidate.validateLocked(ctx.fixture.domain, scope, ctx.offers);
            try ctx.bridge.validateLocked(ctx.fixture.domain, scope, ctx.offers, null, ctx.candidate);
            ctx.candidate.commitLocked(ctx.fixture.domain, scope);
            ctx.bridge.commitLocked(ctx.fixture.domain, scope);
            ctx.offers.commitLocked(ctx.fixture.domain, scope);
        }
    };
    try fixture.domain.withLocked(Cut{ .fixture = fixture, .offers = offers, .candidate = candidate, .bridge = bridge }, Cut.run);
    return answer;
}
fn bindPhysicalGroupPeerTest(peer: *MediaSocket, destination: TransportAddress, creds: *const Creds, transaction: u8) !void {
    const request = try PhysicalIceFixture.request(creds, transaction);
    defer testing.allocator.free(request);
    peer.sendTo(destination, request);
    var response_buf: [1024]u8 = undefined;
    const response = peer.recvFrom(&response_buf) orelse return error.TestUnexpectedResult;
    try testing.expect(try stun.verifyMessageIntegrity(response.data, &creds.pwd));
    try testing.expect(try stun.verifyFingerprint(response.data));
}
test "physical WebRTC actual group worker relays and refuses foreign or unbound NACK cache access" {
    var fail = testing.FailingAllocator.init(testing.allocator, .{});
    var fixture = try PhysicalIceFixture.init(&fail);
    defer fixture.deinit();
    // Negative endpoint receive deadlines test authority, not cache age.
    fixture.owner.test_retransmit_now.store(100, .release);
    var first = try offerPhysicalGroupBridgeTest(&fixture, "#group-worker", .{ .shard = 0, .slot = 0, .gen = 0 });
    defer std.crypto.secureZero(u8, &first.creds.pwd);
    var second = try offerPhysicalGroupBridgeTest(&fixture, "#group-worker", .{ .shard = 0, .slot = 1, .gen = 0 });
    defer std.crypto.secureZero(u8, &second.creds.pwd);
    var outsider = try offerPhysicalGroupBridgeTest(&fixture, "#foreign-worker", .{ .shard = 1, .slot = 0, .gen = 0 });
    defer std.crypto.secureZero(u8, &outsider.creds.pwd);
    var unbound = try offerPhysicalGroupBridgeTest(&fixture, "#group-worker", .{ .shard = 1, .slot = 1, .gen = 0 });
    defer std.crypto.secureZero(u8, &unbound.creds.pwd);
    var a = try MediaSocket.bind(loopback_be, 0);
    defer a.deinit();
    a.setRecvTimeoutMs(500);
    var b = try MediaSocket.bind(loopback_be, 0);
    defer b.deinit();
    b.setRecvTimeoutMs(500);
    var foreign = try MediaSocket.bind(loopback_be, 0);
    defer foreign.deinit();
    foreign.setRecvTimeoutMs(500);
    var unknown = try MediaSocket.bind(loopback_be, 0);
    defer unknown.deinit();
    unknown.setRecvTimeoutMs(500);
    const destination = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, fixture.owner.port);
    try fixture.owner.startPreparedLegacyWorker();
    try bindPhysicalGroupPeerTest(&b, destination, &second.creds, 0x71);
    try bindPhysicalGroupPeerTest(&a, destination, &first.creds, 0x72);
    try bindPhysicalGroupPeerTest(&foreign, destination, &outsider.creds, 0x73);
    var packet_buf: [128]u8 = undefined;
    const initial = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 1, .timestamp = 480, .ssrc = 991 }, .payload = "actual-physical-group" }, &packet_buf);
    a.sendTo(destination, initial);
    var response_buf: [1024]u8 = undefined;
    const delivered = b.recvFrom(&response_buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, initial, delivered.data);
    try testing.expect(foreign.recvFrom(&response_buf) == null);
    var nack_buf: [128]u8 = undefined;
    const request = try rtcp_translate.buildNack(77, 991, &.{1}, &nack_buf);
    foreign.sendTo(destination, request);
    try testing.expect(foreign.recvFrom(&response_buf) == null);
    unknown.sendTo(destination, request);
    try testing.expect(unknown.recvFrom(&response_buf) == null);
    // A current same-call requester receives only the exact accepted publisher
    // cache. This declared group leg is a plaintext-positive transport control,
    // not a claim of DTLS/SRTP authentication or media consent.
    b.sendTo(destination, request);
    const retransmitted = b.recvFrom(&response_buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, initial, retransmitted.data);
    const pause = try fixture.paused(1);
    {
        defer fixture.owner.resumePaused(pause) catch unreachable;
        try testing.expect(fixture.owner.routing_ingress_refused >= 2);
        try testing.expect(fixture.owner.routing_inbound == null);
        try testing.expect(fixture.owner.physical_rows.get(unbound.key).?.endpoint.remote == null);
        try testing.expectEqual(@as(usize, 1), fixture.owner.physical_rows.get(first.key).?.physical_cache.len(991));
    }
    // Reusing another call's accepted SSRC cannot change its source/cache join.
    const stolen = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 2, .timestamp = 960, .ssrc = 991 }, .payload = "foreign-owner" }, &packet_buf);
    foreign.sendTo(destination, stolen);
    try testing.expect(b.recvFrom(&response_buf) == null);
    const next = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 2, .timestamp = 960, .ssrc = 991 }, .payload = "original-owner-retry" }, &packet_buf);
    a.sendTo(destination, next);
    const resumed = b.recvFrom(&response_buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, next, resumed.data);
    // b's receipt can precede processing the queued copy for the unbound peer.
    try waitPumpDrainedTest(fixture.owner);
}

fn fiveBlockerOfferTest(fixture: *PhysicalIceFixture, id: routing.ClientId, video: bool) !PhysicalOfferedPeerTest {
    const channel = "#five-blocker";
    const offers = try fixture.domain.prepareOffers(channel, id, &.{.{ .leg = .webrtc, .mode = .legacy_group }});
    defer offers.deinit();
    var profile = webrtcCandidateTestProfile();
    if (video) {
        profile.codecs[1] = .{ .tag = .cadencevis, .clock_rate = 90000, .params = 0 };
        profile.codec_count = 2;
    }
    const candidate = try fixture.owner.prepareOffer(fixture.domain, offers, channel, profile, if (video) 7 else 1, null);
    defer candidate.deinit();
    const bridge = try fixture.domain.preparePhysicalBridge(offers, channel, null, candidate);
    defer bridge.deinit();
    const preview = candidate.preview();
    const result: PhysicalOfferedPeerTest = .{ .key = .{ .call = preview.identity.stamp.endpoint.call, .client = id, .leg = .webrtc }, .creds = .{ .ufrag = preview.ufrag.*, .pwd = preview.pwd.* } };
    const Publish = struct {
        fixture: *PhysicalIceFixture,
        offers: *routing.PreparedOffers,
        candidate: *PreparedWebrtcOffer,
        bridge: *routing.PreparedPhysicalBridge,
        fn run(scope: *routing.Locked, ctx: @This()) !void {
            try ctx.offers.validateLocked(ctx.fixture.domain, scope);
            try ctx.candidate.validateLocked(ctx.fixture.domain, scope, ctx.offers);
            try ctx.bridge.validateLocked(ctx.fixture.domain, scope, ctx.offers, null, ctx.candidate);
            ctx.candidate.commitLocked(ctx.fixture.domain, scope);
            ctx.bridge.commitLocked(ctx.fixture.domain, scope);
            ctx.offers.commitLocked(ctx.fixture.domain, scope);
        }
    };
    try fixture.domain.withLocked(Publish{ .fixture = fixture, .offers = offers, .candidate = candidate, .bridge = bridge }, Publish.run);
    return result;
}
const FiveBlockerGroupFixture = struct {
    fail: testing.FailingAllocator,
    physical: PhysicalIceFixture,
    peers: [3]MediaSocket,
    credentials: [3]PhysicalOfferedPeerTest,
    destination: TransportAddress,
    fn create(video_recipient: bool) !*@This() {
        return createWithCapacity(video_recipient, 4);
    }
    fn createWithCapacity(video_recipient: bool, capacity: usize) !*@This() {
        const fixture = try testing.allocator.create(@This());
        errdefer testing.allocator.destroy(fixture);
        fixture.fail = testing.FailingAllocator.init(testing.allocator, .{});
        fixture.physical = try PhysicalIceFixture.initWithCapacity(&fixture.fail, false, capacity);
        errdefer fixture.physical.deinit();
        var opened: usize = 0;
        errdefer for (fixture.peers[0..opened]) |*peer| peer.deinit();
        var issued: usize = 0;
        errdefer for (fixture.credentials[0..issued]) |*peer| std.crypto.secureZero(u8, &peer.creds.pwd);
        for (&fixture.peers, &fixture.credentials, 0..) |*peer, *credential, n| {
            credential.* = try fiveBlockerOfferTest(&fixture.physical, .{ .shard = 0, .slot = @intCast(n), .gen = 0 }, n == 0 or (n == 1 and video_recipient) or n == 2);
            issued += 1;
            peer.* = try MediaSocket.bind(loopback_be, 0);
            opened += 1;
            peer.setRecvTimeoutMs(700);
        }
        fixture.destination = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, fixture.physical.owner.port);
        try fixture.physical.owner.startPreparedLegacyWorker();
        for (&fixture.peers, &fixture.credentials, 0..) |*peer, *credential, n| try bindPhysicalGroupPeerTest(peer, fixture.destination, &credential.creds, @intCast(0x81 + n));
        return fixture;
    }
    fn destroy(self: *@This()) void {
        self.physical.deinit();
        for (&self.peers, &self.credentials) |*peer, *credential| {
            peer.deinit();
            std.crypto.secureZero(u8, &credential.creds.pwd);
        }
        testing.allocator.destroy(self);
    }
};
const PressureAggregateFixture = struct {
    fail: testing.FailingAllocator,
    physical: PhysicalIceFixture,
    peers: [6]MediaSocket,
    credentials: [6]PhysicalOfferedPeerTest,
    destination: TransportAddress,
    fn create(video_recipient: bool) !*@This() {
        return createWithCapacity(video_recipient, 4);
    }
    fn createWithCapacity(video_recipient: bool, capacity: usize) !*@This() {
        const fixture = try testing.allocator.create(@This());
        errdefer testing.allocator.destroy(fixture);
        fixture.fail = testing.FailingAllocator.init(testing.allocator, .{});
        fixture.physical = try PhysicalIceFixture.initWithCapacity(&fixture.fail, false, capacity);
        errdefer fixture.physical.deinit();
        var opened: usize = 0;
        errdefer for (fixture.peers[0..opened]) |*peer| peer.deinit();
        var issued: usize = 0;
        errdefer for (fixture.credentials[0..issued]) |*peer| std.crypto.secureZero(u8, &peer.creds.pwd);
        for (&fixture.peers, &fixture.credentials, 0..) |*peer, *credential, n| {
            credential.* = try fiveBlockerOfferTest(&fixture.physical, .{ .shard = 0, .slot = @intCast(n), .gen = 0 }, video_recipient);
            issued += 1;
            peer.* = try MediaSocket.bind(loopback_be, 0);
            opened += 1;
            peer.setRecvTimeoutMs(700);
        }
        fixture.destination = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, fixture.physical.owner.port);
        try fixture.physical.owner.startPreparedLegacyWorker();
        for (&fixture.peers, &fixture.credentials, 0..) |*peer, *credential, n| try bindPhysicalGroupPeerTest(peer, fixture.destination, &credential.creds, @intCast(0x81 + n));
        return fixture;
    }
    fn destroy(self: *@This()) void {
        self.physical.deinit();
        for (&self.peers, &self.credentials) |*peer, *credential| {
            peer.deinit();
            std.crypto.secureZero(u8, &credential.creds.pwd);
        }
        testing.allocator.destroy(self);
    }
};

test "physical media five-blocker causal distinct accepted SSRCs retain independent equal sequence cache" {
    const fixture = try FiveBlockerGroupFixture.create(true);
    defer fixture.destroy();
    var buffers: [2][128]u8 = undefined;
    const one = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 17, .timestamp = 480, .ssrc = 7001 }, .payload = "SSRC-one" }, &buffers[0]);
    const two = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 17, .timestamp = 960, .ssrc = 7002 }, .payload = "SSRC-two" }, &buffers[1]);
    var got_buf: [1024]u8 = undefined;
    for ([_][]const u8{ one, two }) |packet| {
        fixture.peers[0].sendTo(fixture.destination, packet);
        for (fixture.peers[1..]) |*peer| {
            const got = peer.recvFrom(&got_buf) orelse return error.TestUnexpectedResult;
            try testing.expectEqualSlices(u8, packet, got.data);
        }
    }
    var nack_buf: [64]u8 = undefined;
    const request = try rtcp_translate.buildNack(77, 7001, &.{17}, &nack_buf);
    fixture.peers[1].sendTo(fixture.destination, request);
    const retry = fixture.peers[1].recvFrom(&got_buf) orelse return error.TestUnexpectedResult;
    // Both original authenticated-by-declared-group source packets were actually
    // delivered above. Equal sequence may not replace another SSRC's history.
    try testing.expectEqualSlices(u8, one, retry.data);
}
test "physical media five-blocker causal voice recipient cannot retrieve accepted video through NACK" {
    const fixture = try FiveBlockerGroupFixture.create(false);
    defer fixture.destroy();
    var packet_buf: [128]u8 = undefined;
    const video = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 96, .sequence = 23, .timestamp = 900, .ssrc = 8001 }, .payload = "actual-video-cache" }, &packet_buf);
    fixture.peers[0].sendTo(fixture.destination, video);
    var got_buf: [1024]u8 = undefined;
    const accepted = fixture.peers[2].recvFrom(&got_buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, video, accepted.data);
    try testing.expect(fixture.peers[1].recvFrom(&got_buf) == null);
    var nack_buf: [64]u8 = undefined;
    const request = try rtcp_translate.buildNack(77, 8001, &.{23}, &nack_buf);
    fixture.peers[1].sendTo(fixture.destination, request);
    // Sequence23 has never been emitted to this recipient; outbound replay or
    // duplicate-nonce denial cannot make this policy refusal vacuously pass.
    try testing.expect(fixture.peers[1].recvFrom(&got_buf) == null);
}
test "physical media five-blocker causal strict PLI rejects extra FCI before routing any compound member" {
    const fixture = try FiveBlockerGroupFixture.create(true);
    defer fixture.destroy();
    var packet_buf: [128]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 96, .sequence = 29, .timestamp = 900, .ssrc = 9001 }, .payload = "actual-PLI-publisher" }, &packet_buf);
    fixture.peers[0].sendTo(fixture.destination, packet);
    var got_buf: [1024]u8 = undefined;
    for (fixture.peers[1..]) |*peer| {
        const got = peer.recvFrom(&got_buf) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, packet, got.data);
    }
    var feedback_buf: [64]u8 = undefined;
    const good = try rtcp_translate.buildKeyframeRequest(77, 9001, &feedback_buf);
    fixture.peers[1].sendTo(fixture.destination, good);
    const positive = fixture.peers[0].recvFrom(&got_buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, good, positive.data);
    @memset(feedback_buf[12..16], 0);
    std.mem.writeInt(u16, feedback_buf[2..4], 3, .big);
    fixture.peers[1].sendTo(fixture.destination, feedback_buf[0..16]);
    try testing.expect(fixture.peers[0].recvFrom(&got_buf) == null);
}

test "physical media strict compound validates later feedback padding FIR and NACK count before selection" {
    const pli: [12]u8 = .{ 0x81, 206, 0, 2, 0, 0, 0, 77, 0, 0, 0, 9 };
    const positive = try MediaPlane.parseRoutingActions(&pli);
    try testing.expectEqual(@as(usize, 1), positive.count);
    try testing.expectEqual(@as(u32, 9), positive.actions[0].ssrc);
    var padded: [16]u8 = @splat(0);
    @memcpy(padded[0..12], &pli);
    padded[0] |= 0x20;
    padded[3] = 3;
    padded[15] = 4;
    try testing.expectEqual(@as(u32, 9), (try MediaPlane.parseRoutingActions(&padded)).actions[0].ssrc);
    padded[15] = 0;
    try testing.expectError(error.BadLength, MediaPlane.parseRoutingActions(&padded));
    padded[15] = 4;
    var compound: [28]u8 = undefined;
    @memcpy(compound[0..16], &padded);
    @memcpy(compound[16..], &pli);
    try testing.expectError(error.InvalidIngress, MediaPlane.parseRoutingActions(&compound));
    // A valid first feedback must not hide a malformed later member.
    @memcpy(compound[0..12], &pli);
    @memcpy(compound[12..24], &pli);
    @memset(compound[24..], 0);
    compound[15] = 3;
    try testing.expectError(error.InvalidIngress, MediaPlane.parseRoutingActions(&compound));
    var fir: [20]u8 = .{ 0x84, 206, 0, 4, 0, 0, 0, 77, 0, 0, 0, 0, 0, 0, 0, 9, 1, 0, 0, 0 };
    try testing.expectEqual(@as(u32, 9), (try MediaPlane.parseRoutingActions(&fir)).actions[0].ssrc);
    fir[19] = 1;
    try testing.expectError(error.InvalidIngress, MediaPlane.parseRoutingActions(&fir));
    fir[19] = 0;
    fir[11] = 9;
    try testing.expectError(error.InvalidIngress, MediaPlane.parseRoutingActions(&fir));
    var nack: [16]u8 = undefined;
    const bytes = try rtcp_translate.buildNack(77, 9, &.{65535}, &nack);
    try testing.expectEqual(@as(u16, 65535), (try MediaPlane.parseRoutingActions(bytes)).actions[0].seqs[0]);
    try testing.expectError(error.Truncated, MediaPlane.parseRoutingActions(bytes[0..12]));
    var oversized: [12 + 65 * 4]u8 = undefined;
    var sequences: [65]u16 = undefined;
    for (&sequences, 0..) |*seq, i| seq.* = @intCast(i);
    const too_many = try rtcp_translate.buildNack(77, 9, &sequences, &oversized);
    try testing.expectError(error.TooMany, MediaPlane.parseRoutingActions(too_many));
    var doubled: [24]u8 = undefined;
    @memcpy(doubled[0..12], &pli);
    @memcpy(doubled[12..24], &pli);
    try testing.expectEqual(@as(usize, 1), (try MediaPlane.parseRoutingActions(&doubled)).count);
    var nack_then_pli: [28]u8 = undefined;
    @memcpy(nack_then_pli[0..16], bytes);
    @memcpy(nack_then_pli[16..28], &pli);
    try testing.expectEqual(@as(usize, 2), (try MediaPlane.parseRoutingActions(&nack_then_pli)).count);
    var multi_fir: [28]u8 = @splat(0);
    @memcpy(multi_fir[0..20], &fir);
    multi_fir[2] = 0;
    multi_fir[3] = 6;
    multi_fir[11] = 0;
    multi_fir[23] = 10;
    try testing.expectEqual(@as(usize, 2), (try MediaPlane.parseRoutingActions(&multi_fir)).count);
    var malformed_sr: [20]u8 = @splat(0);
    @memcpy(malformed_sr[0..12], &pli);
    malformed_sr[12] = 0x80;
    malformed_sr[13] = 200;
    malformed_sr[15] = 1;
    try testing.expectError(error.BadLength, MediaPlane.parseRoutingActions(&malformed_sr));
}

test "FIR PLI per-SSRC feedback budget drops burst and preserves other and periodic SSRCs" {
    var budget: MediaPlane.FirPliSsrcBudget = .{};
    // One SSRC may burst only up to the bound inside a single window.
    for (0..MediaPlane.FirPliSsrcBudget.limit) |_| try testing.expect(budget.allow(4242, 1000));
    for (0..3) |_| try testing.expect(!budget.allow(4242, 1000));
    try testing.expectEqual(@as(u64, 3), budget.dropped);
    // A different SSRC keeps its own independent allowance in that window.
    try testing.expect(budget.allow(5252, 1000));
    // A legitimate periodic PLI after the window is admitted again.
    try testing.expect(budget.allow(4242, 1000 + MediaPlane.FirPliSsrcBudget.window_ms));
    try testing.expect(budget.allow(4242, 1000 + 2 * MediaPlane.FirPliSsrcBudget.window_ms));
    // Missing or regressed feedback clocks fail closed, never unbounded.
    try testing.expect(!budget.allow(4242, 0));
    try testing.expect(!budget.allow(4242, 999));
    // Tracking stays bounded: once every slot is live, a new SSRC is refused.
    var bounded: MediaPlane.FirPliSsrcBudget = .{};
    for (0..MediaPlane.FirPliSsrcBudget.max_tracked) |i| try testing.expect(bounded.allow(@intCast(6000 + i), 1000));
    try testing.expect(!bounded.allow(6999, 1000));
}

test "physical media NACK uses actual current recipient spatial policy and fresh recipient positive" {
    const fixture = try FiveBlockerGroupFixture.create(true);
    defer fixture.destroy();
    // This exercises spatial policy; the two negative UDP polls must not age
    // the unchanged cached packet while waiting for their timeouts.
    try pressureTestWaitCompleted(fixture.physical.owner, @intCast(fixture.peers.len - 1));
    fixture.physical.owner.test_retransmit_now.store(100, .release);
    try fixture.physical.domain.setPhysicalSelection("#five-blocker", .{ .shard = 0, .slot = 1, .gen = 0 }, .{ .max_spatial = 0, .max_temporal = 7 });
    var packet: [64]u8 = undefined;
    _ = try rtp_profile.encodeHeader(.{ .payload_type = 96, .sequence = 81, .timestamp = 900, .ssrc = 8101 }, packet[0..12]);
    packet[0] |= 0x10;
    const ext = try @import("../proto/rtp_ext.zig").buildOneByteExtension(&.{.{ .id = 13, .data = &.{1} }}, packet[12..]);
    @memcpy(packet[12 + ext.len ..][0..6], "layer1");
    const bytes = packet[0 .. 18 + ext.len];
    fixture.peers[0].sendTo(fixture.destination, bytes);
    var received: [1024]u8 = undefined;
    const visible = fixture.peers[2].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, bytes, visible.data);
    try testing.expect(fixture.peers[1].recvFrom(&received) == null);
    var request_buffer: [64]u8 = undefined;
    const nack = try rtcp_translate.buildNack(77, 8101, &.{81}, &request_buffer);
    const denied_before = pressureTestCompleted(fixture.physical.owner);
    fixture.peers[1].sendTo(fixture.destination, nack);
    try pressureTestWaitCompleted(fixture.physical.owner, denied_before);
    try testing.expect(fixture.peers[1].recvFrom(&received) == null);
    // Receiver has never emitted this index. Only the actual source selection
    // changes; cache, source keys and sequence history stay installed.
    try fixture.physical.domain.setPhysicalSelection("#five-blocker", .{ .shard = 0, .slot = 1, .gen = 0 }, .{ .max_spatial = 1, .max_temporal = 7 });
    fixture.peers[1].sendTo(fixture.destination, nack);
    const approved = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, bytes, approved.data);
}

// Scheduling fixtures enqueue canonical egress directly under the owner gate;
// they exercise real socket output and production revalidation, not ingress
// authentication. Existing physical ingress tests prove that separate boundary.
const PumpProducerTest = struct {
    owner: *MediaPlane,
    source: routing.EndpointStamp,
    target: routing.EndpointStamp,
    stream: u32,
    packet: []const u8,
    stop: std.atomic.Value(bool) = .init(false),
    accepted: std.atomic.Value(usize) = .init(0),
    failed: std.atomic.Value(bool) = .init(false),
    fn enqueue(self: *@This()) !RoutingAccepted {
        lockSpin(&self.owner.mutex);
        defer self.owner.mutex.unlock();
        return self.owner.enqueueCanonicalBytesLocked(self.source, self.target, .rtp, self.stream, self.packet);
    }
    fn run(self: *@This()) void {
        while (!self.stop.load(.acquire)) {
            _ = self.enqueue() catch |err| {
                if (err != error.QueueFull) {
                    self.failed.store(true, .release);
                    return;
                }
                std.Thread.yield() catch {};
                continue;
            };
            _ = self.accepted.fetchAdd(1, .release);
        }
    }
    fn fromFixture(fixture: *FiveBlockerGroupFixture, packet: []const u8) @This() {
        const owner = fixture.physical.owner;
        lockSpin(&owner.mutex);
        defer owner.mutex.unlock();
        const source = owner.physical_rows.get(fixture.credentials[0].key).?.identity;
        const target = owner.physical_rows.get(fixture.credentials[1].key).?.identity;
        return .{ .owner = owner, .source = source.stamp, .target = target.stamp, .stream = source.stream_id, .packet = packet };
    }
};
fn waitPumpCounterTest(counter: *const std.atomic.Value(u64), previous: u64) !void {
    const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (counter.load(.acquire) <= previous) {
        if (std.Io.Clock.awake.now(testing.io).nanoseconds >= deadline.raw.nanoseconds) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
}
fn pumpQueueStateTest(owner: *MediaPlane) ?RoutingEgressState {
    lockSpin(&owner.mutex);
    defer owner.mutex.unlock();
    const queue = owner.routing_egress orelse return null;
    lockSpin(&queue.mutex);
    defer queue.mutex.unlock();
    return .{ .queued = queue.len, .inflight = queue.inflight != null, .fenced = queue.fence != null, .capacity = queue.rows.len, .payload_limit = queue.payload_limit, .next_ordinal = queue.next_ordinal };
}
fn waitPumpDrainedTest(owner: *MediaPlane) !void {
    const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (true) {
        const state = pumpQueueStateTest(owner) orelse return error.TestUnexpectedResult;
        if (state.queued == 0 and !state.inflight) return;
        if (std.Io.Clock.awake.now(testing.io).nanoseconds >= deadline.raw.nanoseconds) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
}

test "media pump wake services idle off-thread FIFO enqueue before UDP idle deadline" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(false, 64);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    const token = try fixture.physical.paused(1);
    owner.socket.?.recv_timeout_ms = 1500;
    const previous = owner.test_waits.load(.acquire);
    try owner.resumePaused(token);
    try waitPumpCounterTest(&owner.test_waits, previous);
    var packet_buf: [128]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 77, .timestamp = 480, .ssrc = 7001 }, .payload = "idle-producer-wake" }, &packet_buf);
    var producer = PumpProducerTest.fromFixture(fixture, packet);
    fixture.peers[1].setRecvTimeoutMs(200);
    const accepted = try producer.enqueue();
    var wire: [256]u8 = undefined;
    const received = fixture.peers[1].recvFrom(&wire) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, packet, received.data);
    try waitPumpDrainedTest(owner);
    try testing.expectEqual(accepted.ordinal + 1, pumpQueueStateTest(owner).?.next_ordinal);
    // A pause request also wakes the actual 1500ms idle wait.
    const pause = try owner.requestPause(2);
    defer owner.resumePaused(pause) catch unreachable;
    try owner.awaitPaused(pause, std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(200) }));
}

test "media pump wake bounds FIFO turns and services ingress under sustained production" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(false, 64);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    var packet_buf: [128]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 88, .timestamp = 960, .ssrc = 7001 }, .payload = "bounded-output-turn" }, &packet_buf);
    var producer = PumpProducerTest.fromFixture(fixture, packet);
    const pause = try fixture.physical.paused(1);
    // Install a real backlog greater than one turn before releasing the worker.
    for (0..40) |_| _ = try producer.enqueue();
    try testing.expectEqual(@as(usize, 40), pumpQueueStateTest(owner).?.queued);
    try owner.resumePaused(pause);
    var wire: [256]u8 = undefined;
    for (0..40) |_| {
        const received = fixture.peers[1].recvFrom(&wire) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, packet, received.data);
    }
    try waitPumpDrainedTest(owner);
    try testing.expectEqual(routing_send_turn_rows, owner.test_max_send_turn.load(.acquire));
    const thread = try std.Thread.spawn(.{}, PumpProducerTest.run, .{&producer});
    var joined = false;
    defer if (!joined) {
        producer.stop.store(true, .release);
        thread.join();
    };
    const producer_deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (producer.accepted.load(.acquire) < 64) {
        if (producer.failed.load(.acquire) or std.Io.Clock.awake.now(testing.io).nanoseconds >= producer_deadline.raw.nanoseconds) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
    const request = try PhysicalIceFixture.request(&fixture.credentials[0].creds, 0xf1);
    defer testing.allocator.free(request);
    fixture.peers[0].setRecvTimeoutMs(500);
    fixture.peers[0].sendTo(fixture.destination, request);
    const response = fixture.peers[0].recvFrom(&wire) orelse return error.TestUnexpectedResult;
    try testing.expect(try stun.verifyMessageIntegrity(response.data, &fixture.credentials[0].creds.pwd));
    producer.stop.store(true, .release);
    thread.join();
    joined = true;
    try testing.expect(!producer.failed.load(.acquire));
    try testing.expect(producer.accepted.load(.acquire) != 0);
    try waitPumpDrainedTest(owner);
    try testing.expect(owner.test_max_send_turn.load(.acquire) <= routing_send_turn_rows);
    const settled = try fixture.physical.paused(2);
    defer owner.resumePaused(settled) catch unreachable;
    const queue = owner.routing_egress.?;
    try testing.expectEqual(queue.next_ordinal - 1, queue.completed);
    try testing.expectEqual(queue.completed % queue.rows.len, queue.head);
    try testing.expect(std.mem.allEqual(u8, queue.payloads, 0));
}

test "media pump wake preserves pause arriving after boundary before idle wait" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(false, 64);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    const initial = try fixture.physical.paused(1);
    var observer: PumpBoundaryObserverTest = .{};
    defer observer.released.store(true, .release);
    // Configuration occurs while the worker is actually paused. The observer
    // holds only scheduling, without owning any Domain/Plane/FIFO gate.
    owner.socket.?.recv_timeout_ms = 1500;
    lockSpin(&owner.mutex);
    owner.test_boundary_observer = &observer;
    owner.mutex.unlock();
    try owner.resumePaused(initial);
    const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (!observer.reached.load(.acquire)) {
        if (std.Io.Clock.awake.now(testing.io).nanoseconds >= deadline.raw.nanoseconds) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
    // The pump has passed boundary but has not performed its readiness wait.
    // The former boundary-then-drain ordering erased precisely this signal.
    const pause = try owner.requestPause(2);
    defer owner.resumePaused(pause) catch unreachable;
    observer.released.store(true, .release);
    try owner.awaitPaused(pause, std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(200) }));
    lockSpin(&owner.mutex);
    owner.test_boundary_observer = null;
    owner.mutex.unlock();
}

test "media pump fatal readiness fences admission and settles accepted FIFO before exit" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(false, 64);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    const pause = try fixture.physical.paused(1);
    var packet_buf: [128]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 91, .timestamp = 960, .ssrc = 7001 }, .payload = "accepted-before-readiness-failure" }, &packet_buf);
    var producer = PumpProducerTest.fromFixture(fixture, packet);
    const original_fd = owner.socket.?.fd;
    defer {
        owner.requestStopAndWake();
        owner.joinLegacyAfterStop() catch @panic("failed pump did not join");
        owner.socket.?.fd = original_fd;
        owner.dtls_enabled = false;
    }
    // No descriptor is closed or reused. The actual OS readiness syscall sees
    // an invalid media handle, while the private wake/write handle stays valid.
    owner.socket.?.fd = std.math.maxInt(media_socket.SocketHandle);
    owner.dtls_enabled = true;
    owner.sendRtcpTo(fixture.destination, "queued-control");
    try testing.expectEqual(@as(usize, 1), owner.rtcp_out_len);
    for (0..40) |_| _ = try producer.enqueue();
    try testing.expectEqual(@as(usize, 40), pumpQueueStateTest(owner).?.queued);
    try owner.resumePaused(pause);
    const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (!owner.runtime.exited.load(.acquire)) {
        if (std.Io.Clock.awake.now(testing.io).nanoseconds >= deadline.raw.nanoseconds) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
    try testing.expect(owner.stop_flag.load(.acquire));
    try testing.expect(owner.pump_failed.load(.acquire));
    try owner.joinLegacyAfterStop();
    const queue = owner.routing_egress.?;
    try testing.expectEqual(routing_send_turn_rows, owner.test_max_send_turn.load(.acquire));
    try testing.expectEqual(@as(u64, 41), queue.next_ordinal);
    try testing.expectEqual(@as(u64, 40), queue.completed);
    try testing.expectEqual(@as(usize, 0), queue.len);
    try testing.expect(queue.inflight == null and queue.pump_id == null and !queue.poisoned);
    try testing.expectEqual(queue.completed % queue.rows.len, queue.head);
    try testing.expectEqual(RoutingDisposition.source_error, queue.last_disposition.?);
    try testing.expect(std.mem.allEqual(u8, queue.payloads, 0));
    try testing.expectEqual(@as(usize, 0), owner.rtcp_out_len);
    try testing.expect(std.mem.allEqual(u8, &owner.rtcp_out[0].bytes, 0));
    // Signal transport is still healthy: failure fencing, rather than wake
    // write failure, must refuse every common wire publication path.
    lockSpin(&owner.mutex);
    defer owner.mutex.unlock();
    owner.pump_wake.?.drain();
    try owner.pump_wake.?.signal();
    for ([_]RoutingWireKind{ .canonical, .native_frame, .native_feedback }) |wire| {
        try testing.expectError(error.ProducerFenced, owner.enqueueWireBytesLocked(producer.source, producer.target, .rtp, producer.stream, packet, wire));
    }
    try testing.expectEqual(@as(u64, 41), queue.next_ordinal);
}

test "media pump failed owner refuses pause checkpoint restart and legacy control admission" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(false, 64);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    const pause = try fixture.physical.paused(1);
    const original_fd = owner.socket.?.fd;
    const recipient = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try fixture.peers[1].localPort());
    owner.sendTo(recipient, "healthy-before-failure");
    var wire: [128]u8 = undefined;
    const healthy = fixture.peers[1].recvFrom(&wire) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("healthy-before-failure", healthy.data);
    defer {
        owner.requestStopAndWake();
        owner.joinLegacyAfterStop() catch @panic("failed pump did not join");
        owner.socket.?.fd = original_fd;
        owner.dtls_enabled = false;
    }
    owner.socket.?.fd = std.math.maxInt(media_socket.SocketHandle);
    try owner.resumePaused(pause);
    const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (!owner.runtime.exited.load(.acquire)) {
        if (std.Io.Clock.awake.now(testing.io).nanoseconds >= deadline.raw.nanoseconds) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
    try owner.joinLegacyAfterStop();
    owner.socket.?.fd = original_fd;
    // The exact same retained UDP socket remains usable: lower-layer positive
    // delivery prevents an invalid FD from making the refusal oracle vacuous.
    try testing.expectEqual(media_socket.SendDisposition.sent, owner.socket.?.trySendTo(recipient, "retained-socket-positive"));
    const retained = fixture.peers[1].recvFrom(&wire) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("retained-socket-positive", retained.data);
    owner.sendTo(recipient, "forbidden-after-failure");
    fixture.peers[1].setRecvTimeoutMs(50);
    try testing.expect(fixture.peers[1].recvFrom(&wire) == null);
    try testing.expect(owner.allocate("#failed", "new-client") == null);
    try testing.expect(owner.groupKey("#failed") == null);
    try testing.expect(!owner.setReceiverSpatial("#failed", "new-client", 0));
    try testing.expectError(error.Stopped, owner.bindOfferedFingerprint("#failed", "new-client", @splat(0)));
    try testing.expectError(error.Stopped, fiveBlockerOfferTest(&fixture.physical, .{ .shard = 0, .slot = 4, .gen = 0 }, false));
    try testing.expect(!owner.upgradeContinuityReady());
    try testing.expectError(error.Stopped, owner.requestPause(2));
    try testing.expectError(error.Stopped, owner.captureUnstarted());
    try testing.expectError(error.Stopped, owner.startPreparedLegacyWorker());
    try testing.expectError(error.Stopped, owner.start(loopback_be, 0));
    owner.dtls_enabled = true;
    owner.sendRtcpTo(fixture.destination, "after-terminal-failure");
    try testing.expectEqual(@as(usize, 0), owner.rtcp_out_len);
}

fn waitPumpBoolTest(flag: *const std.atomic.Value(bool)) !void {
    const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (!flag.load(.acquire)) {
        if (std.Io.Clock.awake.now(testing.io).nanoseconds >= deadline.raw.nanoseconds) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
}

test "media pump failure waits for validated offer lexical publication before fencing" {
    const fixture = try FiveBlockerGroupFixture.create(false);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    const domain = fixture.physical.domain;
    const pause = try fixture.physical.paused(1);
    const original_fd = owner.socket.?.fd;
    defer {
        owner.requestStopAndWake();
        owner.joinLegacyAfterStop() catch @panic("failed offer-race pump did not join");
        owner.socket.?.fd = original_fd;
    }
    const offers = try domain.prepareOffers("#failure-publish-race", .{ .shard = 0, .slot = 4, .gen = 0 }, &.{.{ .leg = .webrtc, .mode = .legacy_group }});
    defer offers.deinit();
    const candidate = try owner.prepareOffer(domain, offers, "#failure-publish-race", webrtcCandidateTestProfile(), 1, null);
    defer candidate.deinit();
    try testing.expect(webrtcPlan(candidate).advertisement == null);
    const Cut = struct {
        domain: *routing.Domain,
        offers: *routing.PreparedOffers,
        candidate: *PreparedWebrtcOffer,
        validated: std.atomic.Value(bool) = .init(false),
        release: std.atomic.Value(bool) = .init(false),
        published: std.atomic.Value(bool) = .init(false),
        failed: std.atomic.Value(bool) = .init(false),
        fn body(scope: *routing.Locked, ctx: *@This()) !void {
            try ctx.candidate.validateLocked(ctx.domain, scope, ctx.offers);
            ctx.validated.store(true, .release);
            // Hold the real lexical publication cut without holding Plane.
            while (!ctx.release.load(.acquire)) std.Thread.yield() catch {};
            ctx.candidate.commitLocked(ctx.domain, scope);
            ctx.offers.commitLocked(ctx.domain, scope);
            ctx.published.store(true, .release);
        }
        fn run(ctx: *@This()) void {
            ctx.domain.withLocked(ctx, body) catch ctx.failed.store(true, .release);
        }
    };
    var cut = Cut{ .domain = domain, .offers = offers, .candidate = candidate };
    const thread = try std.Thread.spawn(.{}, Cut.run, .{&cut});
    var joined = false;
    defer if (!joined) {
        cut.release.store(true, .release);
        thread.join();
    };
    try waitPumpBoolTest(&cut.validated);
    owner.socket.?.fd = std.math.maxInt(media_socket.SocketHandle);
    try owner.resumePaused(pause);
    // This observer advances only after the ACTUAL readiness syscall failed.
    // Failure must then wait for the held Domain cut, not invalidate its commit.
    try waitPumpCounterTest(&owner.test_readiness_failures, 0);
    try testing.expect(!owner.pump_failed.load(.acquire));
    try testing.expect(!cut.published.load(.acquire));
    cut.release.store(true, .release);
    thread.join();
    joined = true;
    try testing.expect(!cut.failed.load(.acquire));
    try testing.expect(cut.published.load(.acquire));
    try waitPumpBoolTest(&owner.runtime.exited);
    try owner.joinLegacyAfterStop();
    try testing.expect(owner.pump_failed.load(.acquire));
    try testing.expectEqual(@as(usize, 4), owner.physical_rows.count());
}

test "media pump failure rejects already prepared advertisement-free offer validation" {
    const fixture = try FiveBlockerGroupFixture.create(false);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    const domain = fixture.physical.domain;
    const pause = try fixture.physical.paused(1);
    const original_fd = owner.socket.?.fd;
    defer {
        owner.requestStopAndWake();
        owner.joinLegacyAfterStop() catch @panic("failed prepared-offer pump did not join");
        owner.socket.?.fd = original_fd;
    }
    const offers = try domain.prepareOffers("#failure-before-validate", .{ .shard = 0, .slot = 4, .gen = 0 }, &.{.{ .leg = .webrtc, .mode = .legacy_group }});
    defer offers.deinit();
    const candidate = try owner.prepareOffer(domain, offers, "#failure-before-validate", webrtcCandidateTestProfile(), 1, null);
    defer candidate.deinit();
    try testing.expect(webrtcPlan(candidate).advertisement == null);
    owner.socket.?.fd = std.math.maxInt(media_socket.SocketHandle);
    try owner.resumePaused(pause);
    try waitPumpBoolTest(&owner.runtime.exited);
    try owner.joinLegacyAfterStop();
    const Validate = struct {
        domain: *routing.Domain,
        offers: *routing.PreparedOffers,
        candidate: *PreparedWebrtcOffer,
        fn run(scope: *routing.Locked, ctx: @This()) !void {
            try ctx.candidate.validateLocked(ctx.domain, scope, ctx.offers);
        }
    };
    try testing.expectError(error.StaleCandidate, domain.withLocked(Validate{ .domain = domain, .offers = offers, .candidate = candidate }, Validate.run));
    try testing.expectEqual(@as(usize, 3), owner.physical_rows.count());
}

fn pressureTestCompleted(owner: *MediaPlane) u64 {
    lockSpin(&owner.mutex);
    defer owner.mutex.unlock();
    return owner.routing_ingress_completed;
}
fn pressureTestWaitCompleted(owner: *MediaPlane, previous: u64) !void {
    const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (pressureTestCompleted(owner) <= previous) {
        if (deadline.untilNow(testing.io).raw.nanoseconds >= 0) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
}
fn pressureTestNack(out: *[268]u8, ssrc: u32, sequence: u16) []const u8 {
    @memset(out, 0);
    out[0] = 0x81;
    out[1] = 205;
    std.mem.writeInt(u16, out[2..4], 66, .big);
    std.mem.writeInt(u32, out[4..8], 77, .big);
    std.mem.writeInt(u32, out[8..12], ssrc, .big);
    for (0..64) |i| std.mem.writeInt(u16, out[12 + i * 4 ..][0..2], sequence +% @as(u16, @intCast(i)), .big);
    return out;
}
fn pressureTestPublisher(fixture: *FiveBlockerGroupFixture, ssrc: u32, sequence: u16, storage: []u8) !void {
    var received: [1024]u8 = undefined;
    for (0..64) |i| {
        const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = sequence +% @as(u16, @intCast(i)), .timestamp = 480, .ssrc = ssrc }, .payload = "pressure-proof" }, storage);
        fixture.peers[0].sendTo(fixture.destination, packet);
        for (fixture.peers[1..]) |*peer| {
            const got = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
            try testing.expectEqualSlices(u8, packet, got.data);
        }
    }
}

test "physical WebRTC feedback budgets bound actual keyframe and cached retransmit work" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(true, 128);
    defer fixture.destroy();
    // This test varies feedback quota time, not cache age.
    fixture.physical.owner.test_retransmit_now.store(100, .release);
    routing.TestFeedbackClock.set(fixture.physical.domain, 1000);
    var packet: [128]u8 = undefined;
    try pressureTestPublisher(fixture, 9001, 1, &packet);
    var request: [64]u8 = undefined;
    const pli = try rtcp_translate.buildKeyframeRequest(77, 9001, &request);
    var received: [1024]u8 = undefined;
    fixture.peers[1].sendTo(fixture.destination, pli);
    const first = fixture.peers[0].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, pli, first.data);
    const before = pressureTestCompleted(fixture.physical.owner);
    fixture.peers[1].sendTo(fixture.destination, pli);
    try pressureTestWaitCompleted(fixture.physical.owner, before);
    try testing.expect(fixture.peers[0].recvFrom(&received) == null);
    // A different requester retains capacity against the same publisher.
    fixture.peers[2].sendTo(fixture.destination, pli);
    const independent = fixture.peers[0].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, pli, independent.data);
    // A second real publisher has independent target accounting.
    var other_packet: [128]u8 = undefined;
    const other = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 2, .timestamp = 960, .ssrc = 9002 }, .payload = "second-publisher" }, &other_packet);
    fixture.peers[2].sendTo(fixture.destination, other);
    for (fixture.peers[0..2]) |*peer| {
        const got = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, other, got.data);
    }
    var other_request: [64]u8 = undefined;
    const other_pli = try rtcp_translate.buildKeyframeRequest(77, 9002, &other_request);
    fixture.peers[0].sendTo(fixture.destination, other_pli);
    const other_delivery = fixture.peers[2].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, other_pli, other_delivery.data);
    routing.TestFeedbackClock.set(fixture.physical.domain, 3000);
    fixture.peers[1].sendTo(fixture.destination, pli);
    const retry = fixture.peers[0].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, pli, retry.data);

    var nack_buf: [268]u8 = undefined;
    const nack = pressureTestNack(&nack_buf, 9001, 1);
    for (0..2) |_| {
        fixture.peers[1].sendTo(fixture.destination, nack);
        for (0..64) |_| {
            const packet_again = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
            try testing.expectEqualStrings("pressure-proof", packet_again.data[12..]);
        }
    }
    const limited_before = pressureTestCompleted(fixture.physical.owner);
    fixture.peers[1].sendTo(fixture.destination, nack);
    try pressureTestWaitCompleted(fixture.physical.owner, limited_before);
    try testing.expect(fixture.peers[1].recvFrom(&received) == null);
    fixture.peers[2].sendTo(fixture.destination, nack);
    for (0..64) |_| {
        const packet_again = fixture.peers[2].recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("pressure-proof", packet_again.data[12..]);
    }
    const first_budget = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    const publisher_budget = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[0].key);
    try testing.expectEqual(@as(u16, 128), first_budget.source_nack);
    try testing.expectEqual(@as(u16, 192), publisher_budget.publisher_nack);
    routing.TestFeedbackClock.set(fixture.physical.domain, 4000);
    fixture.peers[1].sendTo(fixture.destination, nack);
    for (0..64) |_| {
        const packet_again = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("pressure-proof", packet_again.data[12..]);
    }
    const refilled = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    try testing.expectEqual(@as(u16, 64), refilled.source_nack);
}

test "physical WebRTC NACK queue saturation charges only retained outputs" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(true, 4);
    defer fixture.destroy();
    // This test varies feedback quota time, not cache age.
    fixture.physical.owner.test_retransmit_now.store(100, .release);
    routing.TestFeedbackClock.set(fixture.physical.domain, 1000);
    var packet: [128]u8 = undefined;
    try pressureTestPublisher(fixture, 9101, 1, &packet);
    var nack_buf: [268]u8 = undefined;
    const nack = pressureTestNack(&nack_buf, 9101, 1);
    const before = pressureTestCompleted(fixture.physical.owner);
    fixture.peers[1].sendTo(fixture.destination, nack);
    try pressureTestWaitCompleted(fixture.physical.owner, before);
    var received: [1024]u8 = undefined;
    // Audio reserves one of the four slots for feedback.
    for (0..3) |_| {
        const got = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("pressure-proof", got.data[12..]);
    }
    try testing.expect(fixture.peers[1].recvFrom(&received) == null);
    const requester = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    const publisher = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[0].key);
    try testing.expectEqual(@as(u16, 3), requester.source_nack);
    try testing.expectEqual(@as(u16, 3), publisher.publisher_nack);
}

test "physical WebRTC aggregate feedback limits preserve other publishers and refill" {
    const fixture = try PressureAggregateFixture.createWithCapacity(true, 128);
    defer fixture.destroy();
    // This test varies feedback quota time, not cache age.
    fixture.physical.owner.test_retransmit_now.store(100, .release);
    routing.TestFeedbackClock.set(fixture.physical.domain, 1000);
    var packet: [128]u8 = undefined;
    var received: [1024]u8 = undefined;
    for (0..64) |i| {
        const first = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = @intCast(i + 1), .timestamp = 480, .ssrc = 9201 }, .payload = "aggregate-first" }, &packet);
        fixture.peers[0].sendTo(fixture.destination, first);
        for (fixture.peers[1..]) |*peer| {
            const got = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
            try testing.expectEqualSlices(u8, first, got.data);
        }
    }
    var other_packet: [128]u8 = undefined;
    for (0..64) |i| {
        const other = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = @intCast(i + 2), .timestamp = 960, .ssrc = 9202 }, .payload = "aggregate-other" }, &other_packet);
        fixture.peers[1].sendTo(fixture.destination, other);
        for (&fixture.peers, 0..) |*peer, j| {
            if (j == 1) continue;
            const got = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
            try testing.expectEqualSlices(u8, other, got.data);
        }
    }
    var request: [64]u8 = undefined;
    const pli = try rtcp_translate.buildKeyframeRequest(77, 9201, &request);
    for (fixture.peers[1..5]) |*peer| {
        peer.sendTo(fixture.destination, pli);
        const got = fixture.peers[0].recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, pli, got.data);
    }
    const before = pressureTestCompleted(fixture.physical.owner);
    fixture.peers[5].sendTo(fixture.destination, pli);
    try pressureTestWaitCompleted(fixture.physical.owner, before);
    try testing.expect(fixture.peers[0].recvFrom(&received) == null);
    const first_budget = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[0].key);
    try testing.expectEqual(@as(u16, 4), first_budget.publisher_keyframe);
    const denied_keyframe = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[5].key);
    try testing.expectEqual(@as(u16, 0), denied_keyframe.source_keyframe);
    var other_request: [64]u8 = undefined;
    const other_pli = try rtcp_translate.buildKeyframeRequest(77, 9202, &other_request);
    fixture.peers[5].sendTo(fixture.destination, other_pli);
    const delivered = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, other_pli, delivered.data);

    var nack_buf: [268]u8 = undefined;
    const nack = pressureTestNack(&nack_buf, 9201, 1);
    for (fixture.peers[1..5]) |*peer| {
        for (0..2) |_| {
            peer.sendTo(fixture.destination, nack);
            for (0..64) |_| {
                const got = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
                try testing.expectEqualStrings("aggregate-first", got.data[12..]);
            }
        }
    }
    const nack_before = pressureTestCompleted(fixture.physical.owner);
    fixture.peers[5].sendTo(fixture.destination, nack);
    try pressureTestWaitCompleted(fixture.physical.owner, nack_before);
    try testing.expect(fixture.peers[5].recvFrom(&received) == null);
    const exhausted = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[0].key);
    try testing.expectEqual(@as(u16, 512), exhausted.publisher_nack);
    const denied_nack = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[5].key);
    try testing.expectEqual(@as(u16, 0), denied_nack.source_nack);
    var other_nack_buf: [268]u8 = undefined;
    const other_nack = pressureTestNack(&other_nack_buf, 9202, 2);
    fixture.peers[5].sendTo(fixture.destination, other_nack);
    for (0..64) |_| {
        const got = fixture.peers[5].recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("aggregate-other", got.data[12..]);
    }
    routing.TestFeedbackClock.set(fixture.physical.domain, 2000);
    fixture.peers[1].sendTo(fixture.destination, nack);
    for (0..64) |_| {
        const got = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("aggregate-first", got.data[12..]);
    }
    const refilled = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[0].key);
    try testing.expectEqual(@as(u16, 64), refilled.publisher_nack);
}

test "physical WebRTC compound RR PLI and NACK route distinct authorized actions" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(true, 128);
    defer fixture.destroy();
    // This test varies feedback quota time, not cache age.
    fixture.physical.owner.test_retransmit_now.store(100, .release);
    routing.TestFeedbackClock.set(fixture.physical.domain, 1000);
    var packet: [128]u8 = undefined;
    try pressureTestPublisher(fixture, 9301, 1, &packet);
    const rr = [_]u8{ 0x80, 201, 0, 1, 0, 0, 0, 77 };
    var pli_buf: [20]u8 = undefined;
    const pli = try rtcp_translate.buildKeyframeRequest(77, 9301, &pli_buf);
    var nack_buf: [20]u8 = undefined;
    const nack = try rtcp_translate.buildNack(77, 9301, &.{1}, &nack_buf);
    var compound: [40]u8 = undefined;
    @memcpy(compound[0..8], &rr);
    @memcpy(compound[8..20], pli);
    @memcpy(compound[20..36], nack);
    fixture.peers[1].sendTo(fixture.destination, compound[0..36]);
    var received: [1024]u8 = undefined;
    const keyframe = fixture.peers[0].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, pli, keyframe.data);
    const report = fixture.peers[0].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, &rr, report.data);
    const resent = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("pressure-proof", resent.data[12..]);
    const observer = fixture.peers[2].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, &rr, observer.data);
    const publisher = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[0].key);
    try testing.expectEqual(@as(u16, 1), publisher.publisher_keyframe);
    try testing.expectEqual(@as(u16, 1), publisher.publisher_nack);
}

test "routing compound normalizes FIR targets and duplicate NACK sequences with bounds" {
    const fir = [_]u8{ 0x84, 206, 0, 6, 0, 0, 0, 77, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0, 0, 0, 2, 8, 0, 0, 0 };
    const parsed = try MediaPlane.parseRoutingActions(&fir);
    try testing.expectEqual(@as(usize, 2), parsed.count);
    try testing.expectEqual(@as(u32, 1), parsed.actions[0].ssrc);
    try testing.expectEqual(@as(u32, 2), parsed.actions[1].ssrc);
    var duplicate: [20]u8 = undefined;
    const nack = try rtcp_translate.buildNack(77, 1, &.{ 9, 9 }, &duplicate);
    const normalized = try MediaPlane.parseRoutingActions(nack);
    try testing.expectEqual(@as(usize, 1), normalized.actions[0].count);
    try testing.expectEqual(@as(u16, 9), normalized.actions[0].seqs[0]);
    var too_many: [12 + 9 * 8]u8 = @splat(0);
    too_many[0] = 0x84;
    too_many[1] = 206;
    std.mem.writeInt(u16, too_many[2..4], @intCast(too_many.len / 4 - 1), .big);
    for (0..9) |i| std.mem.writeInt(u32, too_many[12 + i * 8 ..][0..4], @intCast(i + 1), .big);
    try testing.expectError(error.InvalidIngress, MediaPlane.parseRoutingActions(&too_many));
}

test "physical WebRTC multi target FIR limits partial output and rejects missing target before output" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(true, 128);
    defer fixture.destroy();
    routing.TestFeedbackClock.set(fixture.physical.domain, 1000);
    var packet: [128]u8 = undefined;
    try pressureTestPublisher(fixture, 9401, 1, &packet);
    var other_storage: [128]u8 = undefined;
    const other = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 1, .timestamp = 480, .ssrc = 9402 }, .payload = "other-fir" }, &other_storage);
    fixture.peers[2].sendTo(fixture.destination, other);
    var received: [1024]u8 = undefined;
    for (fixture.peers[0..2]) |*peer| {
        const got = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, other, got.data);
    }
    var fir: [28]u8 = @splat(0);
    fir[0] = 0x84;
    fir[1] = 206;
    std.mem.writeInt(u16, fir[2..4], 6, .big);
    std.mem.writeInt(u32, fir[4..8], 77, .big);
    std.mem.writeInt(u32, fir[12..16], 9401, .big);
    fir[16] = 1;
    std.mem.writeInt(u32, fir[20..24], 9999, .big);
    fir[24] = 2;
    // Rejected ingress increments the refusal counter, not the completion
    // counter. Observe that exact worker result before checking both sockets.
    lockSpin(&fixture.physical.owner.mutex);
    const before = fixture.physical.owner.routing_ingress_refused;
    fixture.physical.owner.mutex.unlock();
    fixture.peers[1].sendTo(fixture.destination, &fir);
    const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (true) {
        lockSpin(&fixture.physical.owner.mutex);
        const refused = fixture.physical.owner.routing_ingress_refused;
        const last = fixture.physical.owner.routing_last_ingress_error;
        fixture.physical.owner.mutex.unlock();
        if (refused > before) {
            try testing.expectEqual(before + 1, refused);
            try testing.expect(last != null and last.? == error.RouteDenied);
            break;
        }
        if (deadline.untilNow(testing.io).raw.nanoseconds >= 0) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
    try testing.expect(fixture.peers[0].recvFrom(&received) == null);
    try testing.expect(fixture.peers[2].recvFrom(&received) == null);
    const pristine = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    try testing.expectEqual(@as(u16, 0), pristine.source_keyframe);
    std.mem.writeInt(u32, fir[20..24], 9402, .big);
    const later = pressureTestCompleted(fixture.physical.owner);
    fixture.peers[1].sendTo(fixture.destination, &fir);
    try pressureTestWaitCompleted(fixture.physical.owner, later);
    const got = fixture.peers[0].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 20), got.data.len);
    try testing.expectEqual(@as(u32, 9401), std.mem.readInt(u32, got.data[12..16], .big));
    try testing.expectEqual(@as(u8, 1), got.data[16]);
    try testing.expect(fixture.peers[2].recvFrom(&received) == null);
    const charged = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    try testing.expectEqual(@as(u16, 1), charged.source_keyframe);
}

test "physical WebRTC NACK respects age boundary without charging stale pressure" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(true, 16);
    defer fixture.destroy();
    routing.TestFeedbackClock.set(fixture.physical.domain, 1000);
    fixture.physical.owner.test_retransmit_now.store(100, .release);
    var storage: [128]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 65535, .timestamp = 480, .ssrc = 9501 }, .payload = "fresh-frame" }, &storage);
    var received: [1024]u8 = undefined;
    fixture.peers[0].sendTo(fixture.destination, packet);
    for (fixture.peers[1..]) |*peer| {
        const delivered = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, packet, delivered.data);
    }
    var request: [64]u8 = undefined;
    const nack = try rtcp_translate.buildNack(77, 9501, &.{65535}, &request);
    fixture.physical.owner.test_retransmit_now.store(1099, .release);
    fixture.peers[1].sendTo(fixture.destination, nack);
    const fresh = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, packet, fresh.data);
    const charged = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    try testing.expectEqual(@as(u16, 1), charged.source_nack);
    fixture.physical.owner.test_retransmit_now.store(1100, .release);
    const before = pressureTestCompleted(fixture.physical.owner);
    fixture.peers[1].sendTo(fixture.destination, nack);
    try pressureTestWaitCompleted(fixture.physical.owner, before);
    try testing.expect(fixture.peers[1].recvFrom(&received) == null);
    const after = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    try testing.expectEqual(charged.source_nack, after.source_nack);
}

test "physical WebRTC NACK recovery policy serves fresh and counts stale cached retransmit" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(true, 16);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    routing.TestFeedbackClock.set(fixture.physical.domain, 1000);
    owner.test_retransmit_now.store(100, .release);
    var storage: [128]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 65535, .timestamp = 480, .ssrc = 9801 }, .payload = "recovery-policy" }, &storage);
    var received: [1024]u8 = undefined;
    fixture.peers[0].sendTo(fixture.destination, packet);
    for (fixture.peers[1..]) |*peer| {
        const delivered = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, packet, delivered.data);
    }
    try waitPumpDrainedTest(owner);
    var request: [64]u8 = undefined;
    const nack = try rtcp_translate.buildNack(77, 9801, &.{65535}, &request);
    // Fresh cached packet (age 999 ms) is served and not counted late.
    owner.test_retransmit_now.store(1099, .release);
    fixture.peers[1].sendTo(fixture.destination, nack);
    const fresh = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, packet, fresh.data);
    try testing.expectEqual(@as(u64, 0), owner.retransmit_recovery.dropped_late);
    try waitPumpDrainedTest(owner);
    const baseline = retransmitQueueSnapshotTest(owner);
    // The retransmit is enqueued while fresh, then the serving clock reaches
    // the deadline: it must be dropped, counted late, and not served.
    owner.test_retransmit_next.store(1100, .release);
    owner.test_retransmit_now.store(1099, .release);
    fixture.peers[1].sendTo(fixture.destination, nack);
    const dropped = try waitRetransmitCompletionTest(owner, baseline.completed);
    try testing.expectEqual(@as(?RoutingDisposition, .stale), dropped.last);
    try testing.expect(fixture.peers[1].recvFrom(&received) == null);
    try testing.expectEqual(@as(u64, 1), owner.retransmit_recovery.dropped_late);
}

test "routing queued retransmission expiry completes once and preserves later queue credit" {
    const domain = try routing.Domain.create(testing.allocator);
    defer domain.destroyQuiesced() catch @panic("deadline retained Domain");
    var owner = try MediaPlane.initFallible(testing.allocator);
    defer owner.deinit();
    const binding = try domain.bindWebrtc(&owner);
    defer domain.releaseWebrtc(binding) catch @panic("deadline retained binding");
    try owner.prepareRoutingEgress(domain, 4, 256);
    defer owner.disposeRoutingEgress(domain) catch @panic("deadline retained queue");
    const stamp: routing.EndpointStamp = .{
        .endpoint = .{ .call = .{ .domain = .{ .serial = 1 }, .serial = 1 }, .serial = 1, .leg = .webrtc },
        .binding_revision = 1,
        .security_revision = 1,
        .offering_client = .{ .shard = 0, .slot = 0, .gen = 1 },
    };
    var packet: [13]u8 = @splat(0);
    _ = try rtp_profile.encodeHeader(.{ .payload_type = 111, .sequence = 1, .timestamp = 1, .ssrc = 1 }, &packet);
    packet[12] = 'p';
    const expired = try owner.enqueueWireBytesWithDeadlineLocked(stamp, stamp, .rtp, 1, &packet, .canonical, 100);
    const following = try owner.enqueueCanonicalBytesLocked(stamp, stamp, .rtp, 1, &packet);
    const queue = owner.routing_egress.?;
    queue.pump_id = std.Thread.getCurrentId();
    defer queue.pump_id = null;
    owner.test_retransmit_now.store(1100, .release);
    var unused_socket: MediaSocket = undefined;
    try testing.expectEqual(RoutingDisposition.stale, (try owner.drainOneRoutingEgress(&unused_socket)).?);
    try testing.expectEqual(@as(usize, 1), queue.len);
    try testing.expectEqual(@as(u64, 1), queue.completed);
    try testing.expectEqual(following.ordinal, queue.rows[queue.head].ordinal);
    try testing.expectEqual(@as(u64, 3), queue.next_ordinal);
    try testing.expectEqual(expired.ordinal + 1, following.ordinal);
    try testing.expect(std.mem.allEqual(u8, queue.payloads[0..queue.payload_limit], 0));
    queue.inflight = following.ordinal;
    owner.finishRoutingEgressAttempt(queue, following.ordinal, .sent);
    try testing.expectEqual(@as(usize, 0), queue.len);
    try testing.expectEqual(@as(u64, 2), queue.completed);
    try testing.expect(std.mem.allEqual(u8, queue.payloads, 0));
}

const RetransmitQueueSnapshotTest = struct { queued: usize, completed: u64, next_ordinal: u64, last: ?RoutingDisposition, wiped: bool };
fn retransmitQueueSnapshotTest(owner: *MediaPlane) RetransmitQueueSnapshotTest {
    lockSpin(&owner.mutex);
    defer owner.mutex.unlock();
    const queue = owner.routing_egress.?;
    lockSpin(&queue.mutex);
    defer queue.mutex.unlock();
    return .{ .queued = queue.len, .completed = queue.completed, .next_ordinal = queue.next_ordinal, .last = queue.last_disposition, .wiped = std.mem.allEqual(u8, queue.payloads, 0) };
}
fn waitRetransmitCompletionTest(owner: *MediaPlane, previous: u64) !RetransmitQueueSnapshotTest {
    const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (true) {
        const state = retransmitQueueSnapshotTest(owner);
        if (state.completed > previous and state.queued == 0) return state;
        if (deadline.untilNow(testing.io).raw.nanoseconds >= 0) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
}
test "physical WebRTC actual pump drops queued retransmission at deadline and progresses" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(true, 16);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    routing.TestFeedbackClock.set(fixture.physical.domain, 1000);
    owner.test_retransmit_now.store(100, .release);
    var storage: [128]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 65535, .timestamp = 480, .ssrc = 9601 }, .payload = "queued-deadline" }, &storage);
    var received: [1024]u8 = undefined;
    fixture.peers[0].sendTo(fixture.destination, packet);
    for (fixture.peers[1..]) |*peer| {
        const delivered = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, packet, delivered.data);
    }
    try waitPumpDrainedTest(owner);
    const baseline = retransmitQueueSnapshotTest(owner);
    try testing.expect(baseline.wiped);
    const prior_budget = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    var request: [64]u8 = undefined;
    const nack = try rtcp_translate.buildNack(77, 9601, &.{65535}, &request);
    owner.test_retransmit_next.store(1100, .release);
    owner.test_retransmit_now.store(1099, .release);
    fixture.peers[1].sendTo(fixture.destination, nack);
    const dropped = try waitRetransmitCompletionTest(owner, baseline.completed);
    try testing.expectEqual(baseline.completed + 1, dropped.completed);
    try testing.expectEqual(baseline.next_ordinal + 1, dropped.next_ordinal);
    try testing.expectEqual(@as(?RoutingDisposition, .stale), dropped.last);
    try testing.expect(dropped.wiped);
    try testing.expect(fixture.peers[1].recvFrom(&received) == null);
    const charged = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    try testing.expectEqual(prior_budget.source_nack + 1, charged.source_nack);
    // A new real packet, then its real retransmission, must use the released
    // queue capacity and the pump after the stale completion.
    const later = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 0, .timestamp = 960, .ssrc = 9601 }, .payload = "fresh-after-drop" }, &storage);
    fixture.peers[0].sendTo(fixture.destination, later);
    for (fixture.peers[1..]) |*peer| {
        const delivered = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, later, delivered.data);
    }
    var retry_buf: [64]u8 = undefined;
    const retry = try rtcp_translate.buildNack(77, 9601, &.{0}, &retry_buf);
    fixture.peers[1].sendTo(fixture.destination, retry);
    const resent = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, later, resent.data);
    try waitPumpDrainedTest(owner);
    try testing.expect(retransmitQueueSnapshotTest(owner).wiped);
}

test "physical legacy group duplicate RTP cannot renew cached retransmit lifetime" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(true, 16);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    routing.TestFeedbackClock.set(fixture.physical.domain, 1000);
    owner.test_retransmit_now.store(100, .release);
    var storage: [128]u8 = undefined;
    const packet = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 65535, .timestamp = 480, .ssrc = 9701 }, .payload = "duplicate-original" }, &storage);
    var received: [1024]u8 = undefined;
    fixture.peers[0].sendTo(fixture.destination, packet);
    for (fixture.peers[1..]) |*peer| {
        const delivered = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, packet, delivered.data);
    }
    owner.test_retransmit_now.store(1099, .release);
    fixture.peers[0].sendTo(fixture.destination, packet);
    for (fixture.peers[1..]) |*peer| {
        const delivered = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, packet, delivered.data);
    }
    const prior = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    var request: [64]u8 = undefined;
    const nack = try rtcp_translate.buildNack(77, 9701, &.{65535}, &request);
    owner.test_retransmit_now.store(1100, .release);
    const before = pressureTestCompleted(owner);
    fixture.peers[1].sendTo(fixture.destination, nack);
    try pressureTestWaitCompleted(owner, before);
    try testing.expect(fixture.peers[1].recvFrom(&received) == null);
    const after = try routing.TestFeedbackClock.read(fixture.physical.domain, fixture.credentials[1].key);
    try testing.expectEqual(prior.source_nack, after.source_nack);
    // A genuinely new extended sequence after the wrap receives a new lifetime.
    const later = try rtp_profile.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = 0, .timestamp = 960, .ssrc = 9701 }, .payload = "new-cycle" }, &storage);
    fixture.peers[0].sendTo(fixture.destination, later);
    for (fixture.peers[1..]) |*peer| {
        const delivered = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, later, delivered.data);
    }
    var retry_buf: [64]u8 = undefined;
    const retry = try rtcp_translate.buildNack(77, 9701, &.{0}, &retry_buf);
    fixture.peers[1].sendTo(fixture.destination, retry);
    const fresh = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, later, fresh.data);
}

test "WebRTC endpoint SSRC cap prevents global physical_ssrcs exhaustion and preserves other publishers" {
    const fixture = try FiveBlockerGroupFixture.createWithCapacity(false, 16);
    defer fixture.destroy();
    const owner = fixture.physical.owner;
    var storage: [128]u8 = undefined;
    var received: [1024]u8 = undefined;

    // Peer 0 may claim up to max_ssrcs_per_endpoint distinct SSRCs.
    for (0..MediaPlane.max_ssrcs_per_endpoint) |i| {
        const ssrc: u32 = @intCast(50_000 + i);
        const pkt = try rtp_profile.encodePacket(.{
            .header = .{ .payload_type = 111, .sequence = @intCast(i + 1), .timestamp = @intCast((i + 1) * 480), .ssrc = ssrc },
            .payload = "ok",
        }, &storage);
        fixture.peers[0].sendTo(fixture.destination, pkt);
        for (fixture.peers[1..]) |*peer| {
            const delivered = peer.recvFrom(&received) orelse return error.TestUnexpectedResult;
            try testing.expectEqualSlices(u8, pkt, delivered.data);
        }
    }

    // Attempts past max_ssrcs_per_endpoint must fail closed with SsrcCapacity
    // without consuming any additional physical_ssrcs slots.
    for (0..4) |extra| {
        lockSpin(&owner.mutex);
        const before_refused = owner.routing_ingress_refused;
        owner.mutex.unlock();
        const ssrc: u32 = @intCast(60_000 + extra);
        const pkt = try rtp_profile.encodePacket(.{
            .header = .{ .payload_type = 111, .sequence = @intCast(extra + 1), .timestamp = @intCast((extra + 1) * 480), .ssrc = ssrc },
            .payload = "excess",
        }, &storage);
        fixture.peers[0].sendTo(fixture.destination, pkt);
        const deadline = std.Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
        while (true) {
            lockSpin(&owner.mutex);
            const refused = owner.routing_ingress_refused;
            const last = owner.routing_last_ingress_error;
            owner.mutex.unlock();
            if (refused > before_refused) {
                try testing.expect(last != null and last.? == error.SsrcCapacity);
                break;
            }
            if (deadline.untilNow(testing.io).raw.nanoseconds >= 0) return error.TestUnexpectedResult;
            std.Thread.yield() catch {};
        }
    }

    lockSpin(&owner.mutex);
    var live_ssrcs: usize = 0;
    for (owner.physical_ssrcs) |entry| if (entry.live) {
        live_ssrcs += 1;
    };
    owner.mutex.unlock();
    try testing.expectEqual(MediaPlane.max_ssrcs_per_endpoint, live_ssrcs);

    // Another publisher (peer 2) can still claim a fresh SSRC and forward normally.
    const other_pkt = try rtp_profile.encodePacket(.{
        .header = .{ .payload_type = 111, .sequence = 1, .timestamp = 480, .ssrc = 77_001 },
        .payload = "other-pub",
    }, &storage);
    fixture.peers[2].sendTo(fixture.destination, other_pkt);
    const delivered_p0 = fixture.peers[0].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, other_pkt, delivered_p0.data);
    const delivered_p1 = fixture.peers[1].recvFrom(&received) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, other_pkt, delivered_p1.data);
}

test "FIR PLI per-SSRC budget scales beyond 8 SSRCs and isolates rooms per call" {
    var budget: MediaPlane.FirPliSsrcBudget = .{};
    // Room 1 floods its full per-call cap of distinct SSRCs.
    for (0..MediaPlane.FirPliSsrcBudget.max_tracked_per_call) |i| {
        try testing.expect(budget.allowForCall(1, @intCast(1000 + i), 1000));
    }
    // Room 1 cannot occupy more than max_tracked_per_call slots.
    try testing.expect(!budget.allowForCall(1, 1999, 1000));
    // Room 2 is completely unaffected and still gets its own full keyframe budget.
    for (0..MediaPlane.FirPliSsrcBudget.max_tracked_per_call) |i| {
        try testing.expect(budget.allowForCall(2, @intCast(2000 + i), 1000));
    }
}

test "standalone handleNack rejects unbound and cross-channel requesters" {
    var plane = MediaPlane.init(testing.allocator);
    defer plane.deinit();

    var srv_sock = try MediaSocket.bind(loopback_be, 0);
    defer srv_sock.deinit();
    var alice_sock = try MediaSocket.bind(loopback_be, 0);
    defer alice_sock.deinit();
    var charlie_sock = try MediaSocket.bind(loopback_be, 0);
    defer charlie_sock.deinit();
    var bob_sock = try MediaSocket.bind(loopback_be, 0);
    defer bob_sock.deinit();
    var eve_sock = try MediaSocket.bind(loopback_be, 0);
    defer eve_sock.deinit();

    const alice_addr = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try alice_sock.localPort());
    const charlie_addr = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try charlie_sock.localPort());
    const bob_addr = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try bob_sock.localPort());
    const eve_addr = try TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try eve_sock.localPort());

    var prng = std.Random.DefaultPrng.init(0x5EC);
    _ = try plane.transport.allocate("#secret", "alice", prng.random());
    _ = try plane.transport.allocate("#secret", "charlie", prng.random());
    _ = try plane.transport.allocate("#other", "bob", prng.random());
    try testing.expect(plane.transport.bindRemote("#secret", "alice", alice_addr));
    try testing.expect(plane.transport.bindRemote("#secret", "charlie", charlie_addr));
    try testing.expect(plane.transport.bindRemote("#other", "bob", bob_addr));

    // Cache one RTP packet from alice in #secret under ssrc 0x5EC0.
    var rtp: [20]u8 = @splat(0);
    rtp[0] = 0x80;
    rtp[1] = 111;
    std.mem.writeInt(u16, rtp[2..4], 42, .big);
    std.mem.writeInt(u32, rtp[8..12], 0x5EC0, .big);
    @memcpy(rtp[12..20], "secret!!");
    var ignored: [0]TransportAddress = .{};
    _ = plane.transport.forwardFromSource(alice_addr, &rtp, 0x5EC0, 42, &ignored);

    var fci: [4]u8 = @splat(0);
    std.mem.writeInt(u16, fci[0..2], 42, .big);

    // Unbound Eve and cross-channel Bob must receive 0 packets.
    plane.handleNack(&srv_sock, eve_addr, 0x5EC0, &fci);
    try testing.expect(!try eve_sock.testOnlyReadableNow());
    plane.handleNack(&srv_sock, bob_addr, 0x5EC0, &fci);
    try testing.expect(!try bob_sock.testOnlyReadableNow());

    // Same-channel Charlie receives the cached packet.
    charlie_sock.setRecvTimeoutMs(1000);
    plane.handleNack(&srv_sock, charlie_addr, 0x5EC0, &fci);
    var buf: [64]u8 = undefined;
    const got = charlie_sock.recvFrom(&buf) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, &rtp, got.data);
}

test "MediaPlane adaptEgressPacing clamps rate, applies loss/RTT backoff, and updates live pacer" {
    var plane = try MediaPlane.initFallible(testing.allocator);
    defer plane.deinit();

    // Without an attached routing_egress queue, still returns the clamped bps.
    try testing.expectEqual(routing_pacer_min_video_bps, plane.adaptEgressPacing(50, 0, 10));
    try testing.expectEqual(routing_pacer_video_bps, plane.adaptEgressPacing(50_000, 0, 10));
    // 1000 kbps with 10% loss => 750 kbps; with 5% loss or 250ms RTT => 850 kbps.
    try testing.expectEqual(@as(u64, 750_000), plane.adaptEgressPacing(1_000, 10, 20));
    try testing.expectEqual(@as(u64, 850_000), plane.adaptEgressPacing(1_000, 5, 20));
    try testing.expectEqual(@as(u64, 850_000), plane.adaptEgressPacing(1_000, 0, 250));

    // Attach a minimal RoutingEgressQueue and verify only video rate changes.
    var rows: [1]RoutingEgressRow = undefined;
    var payloads: [64]u8 = undefined;
    var queue: RoutingEgressQueue = .{ .rows = &rows, .payloads = &payloads, .payload_limit = payloads.len };
    plane.routing_egress = &queue;
    defer plane.routing_egress = null;

    const applied = plane.adaptEgressPacing(2_000, 12, 40);
    try testing.expectEqual(@as(u64, 1_500_000), applied);
    try testing.expectEqual(@as(u64, 1_500_000), queue.pacer.video.target_bps);
    try testing.expectEqual(routing_pacer_audio_bps, queue.pacer.audio.target_bps);
    try testing.expectEqual(routing_pacer_control_bps, queue.pacer.control.target_bps);
}
