// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Prepared WebRTC/media output, negotiation, advertisement, and browser join state transitions
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const LinuxServer = server_mod.LinuxServer;
const Bridge = server_mod.Bridge;
const ConnState = server_mod.ConnState;
const MediaAuthorityTurn = server_mod.MediaAuthorityTurn;
const MediaPhysicalAttachment = server_mod.MediaPhysicalAttachment;
const ReplyCapture = server_mod.ReplyCapture;
const RingFdToken = server_mod.RingFdToken;
const Server = server_mod.Server;
const WsState = server_mod.WsState;
const builtin = server_mod.builtin;
const cadence_frame = server_mod.cadence_frame;
const client_model = server_mod.client_model;
const default_reply_bytes = server_mod.default_reply_bytes;
const dtls_peer_verify_mod = server_mod.dtls_peer_verify_mod;
const event_spine = server_mod.event_spine;
const linux = server_mod.linux;
const mediaKindBit = server_mod.mediaKindBit;
const media_call_chan_max = server_mod.media_call_chan_max;
const media_call_part_max = server_mod.media_call_part_max;
const media_crypto_scope = server_mod.media_crypto_scope;
const media_plane_mod = server_mod.media_plane_mod;
const media_room = server_mod.media_room;
const media_routing = server_mod.media_routing;
const media_session = server_mod.media_session;
const native_media_mod = server_mod.native_media_mod;
const prepareMediaIssuerBytes = server_mod.prepareMediaIssuerBytes;
const sdp = server_mod.sdp;
const sendq = server_mod.sendq;
const tls_conn = server_mod.tls_conn;
const ws_output = server_mod.ws_output;

pub const PreparedMediaOutput = struct {
    server: *LinuxServer,
    id: client_model.ClientId,
    conn: *ConnState,
    adapter: *tls_conn.TlsConn,
    allocator: std.mem.Allocator,
    channel: [128]u8 = @splat(0),
    channel_len: usize,
    plaintext: []u8,
    raw_chunk: [1][]const u8,
    framed: ?ws_output.Prepared,
    snapshot: Snapshot,
    newly_funded_control: bool,
    done: bool = false,
    custody: union(enum) {
        software: struct {
            write: tls_conn.TlsConn.PreparedWrite,
            queue: sendq.PreparedAppend(*ConnState),
        },
        kernel: sendq.PreparedAppend(*ConnState),
        deferred: sendq.PreparedDeferred(*ConnState),
    },

    const Snapshot = struct {
        fd: linux.fd_t,
        token: RingFdToken,
        send_len: usize,
        send_offset: usize,
        send_overflow_len: usize,
        send_overflow_ptr: usize,
        send_overflow_capacity: usize,
        sendq_cap: usize,
        send_armed: bool,
        submitted_len: usize,
        submitted_offset: usize,
        deferred_len: usize,
        deferred_ptr: usize,
        deferred_capacity: usize,
        deferred_charge: usize,
        control_charge: usize,
        kernel_prefix: u64,
        overflow_allocator: std.mem.Allocator,
        ws: ?*WsState,
        tx_offloaded: bool,
        rx_offloaded: bool,
        version: ?tls_conn.Version,
        read_sequence: u64,
        write_sequence: u64,
        control_phase: tls_conn.ControlBarrierPhase,
        held_len: u32,
        reply_pending: bool,
        reply_sent: u8,
        open_control: u8,
        alert_prefix_len: u8,
        alert_prefix_byte: u8,

        pub fn capture(c: *const ConnState, t: *const tls_conn.TlsConn) Snapshot {
            return .{
                .fd = c.fd,
                .token = c.token,
                .send_len = c.send_len,
                .send_offset = c.send_offset,
                .send_overflow_len = c.send_overflow.items.len,
                .send_overflow_ptr = @intFromPtr(c.send_overflow.items.ptr),
                .send_overflow_capacity = c.send_overflow.capacity,
                .sendq_cap = c.sendq_cap,
                .send_armed = c.send_armed,
                .submitted_len = c.send_submitted_len,
                .submitted_offset = c.send_submitted_offset,
                .deferred_len = c.tls_deferred_plain.items.len,
                .deferred_ptr = @intFromPtr(c.tls_deferred_plain.items.ptr),
                .deferred_capacity = c.tls_deferred_plain.capacity,
                .deferred_charge = c.tls_deferred_charge,
                .control_charge = c.tls_control_charge,
                .kernel_prefix = c.tls_kernel_prefix_remaining,
                .overflow_allocator = c.overflow_allocator,
                .ws = c.ws,
                .tx_offloaded = c.tls_tx_offloaded,
                .rx_offloaded = c.tls_rx_offloaded,
                .version = t.negotiatedVersion(),
                .read_sequence = switch (t.engine) {
                    inline .tls12, .tls13 => |*s| s.app_read_seq,
                    .undecided => 0,
                },
                .write_sequence = switch (t.engine) {
                    inline .tls12, .tls13 => |*s| s.app_write_seq,
                    .undecided => 0,
                },
                .control_phase = t.control_phase,
                .held_len = t.held_record_len,
                .reply_pending = t.tx_ku_reply_pending,
                .reply_sent = t.tx_ku_reply_sent,
                .open_control = t.rx_open_control_type,
                .alert_prefix_len = t.alert_prefix_len,
                .alert_prefix_byte = t.alert_prefix_byte,
            };
        }
    };

    fn requireCaller(server: *LinuxServer, id: client_model.ClientId, conn: *ConnState, channel: []const u8) !*tls_conn.TlsConn {
        try server.requireMediaCaller(id, conn, channel);
        if (conn.output_barrier_server != null) return error.OutputBarrierPending;
        if (conn.fd < 0) return error.BadState;
        const t = conn.tls orelse return error.BadState;
        if (!t.handshakeDone() or t.terminal_error != null or t.control_turn_active or
            t.unpublished.items.len != 0 or conn.tls_tx_offloaded != t.ktls_tx_offloaded or
            conn.tls_rx_offloaded != t.ktls_rx_offloaded) return error.BadState;
        if (conn.ws) |ws| if (ws.phase != .open) return error.BadState;
        return t;
    }

    pub fn prepare(server: *LinuxServer, id: client_model.ClientId, conn: *ConnState, channel: []const u8, final_plaintext: []const u8) !PreparedMediaOutput {
        const t = try requireCaller(server, id, conn, channel);
        if (channel.len > 128 or final_plaintext.len == 0 or !std.mem.endsWith(u8, final_plaintext, "\r\n") or
            t.hasPreparedWrite()) return error.BadState;
        // Backend observation is outside the final routing cut. The original
        // owner retains this exact fd/adapter turn through publication. Kernel
        // sequence may advance under an armed SEND; its key epoch may not.
        if (conn.tls_tx_offloaded) {
            try t.validateKernelTxEpoch(conn.fd);
            try tls_conn.validateKernelTxPrefix(true, t.control_phase, t.tx_ku_reply_pending, @intCast(conn.tls_control_charge), conn.tls_kernel_prefix_remaining, sendq.wireBacklog(conn));
        }
        const allocator = server.allocator;
        const plaintext = try allocator.dupe(u8, final_plaintext);
        errdefer {
            std.crypto.secureZero(u8, plaintext);
            allocator.free(plaintext);
        }
        var framed: ?ws_output.Prepared = null;
        errdefer if (framed) |*frames| {
            std.crypto.secureZero(u8, frames.initial);
            std.crypto.secureZero(u8, frames.wire.items);
            std.crypto.secureZero(u8, frames.suffix.items);
            frames.deinit();
        };
        if (conn.ws) |ws| {
            const backlog = sendq.backlog(conn);
            if (backlog > conn.sendq_cap) return error.OutputTooSmall;
            framed = try ws_output.prepareSensitive(WsState.max_frame, conn.overflow_allocator, ws.tx_buf[0..ws.tx_len], &.{plaintext}, ws.tx_buf.len, conn.sendq_cap - @as(usize, @intCast(backlog)));
            if (framed.?.tail().len != 0 or framed.?.frameChunks().len == 0) return error.BadState;
        }
        const plaintext_chunks: []const []const u8 = if (framed) |*frames| frames.frameChunks() else &.{plaintext};
        const wire_plaintext = if (framed) |*frames| frames.bytes() else plaintext;
        const holding = t.control_phase == .userspace_requested_ku_held or t.control_phase == .kernel_control_read_held;
        var funded = false;
        errdefer if (funded) sendq.cancelControlReservation(conn);
        const custody: @FieldType(PreparedMediaOutput, "custody") = if (conn.tls_tx_offloaded) blk: {
            if (holding and conn.tls_control_charge == 0) {
                var credit = try sendq.prepareControlReservation(conn, 5);
                credit.commit();
                funded = true;
            }
            break :blk .{ .kernel = try sendq.prepareAppend(conn, wire_plaintext.len) };
        } else if (t.applicationOutputDeferred() or conn.tls_deferred_plain.items.len != 0) blk: {
            const charge = try t.deferredAppendCharge(conn.tls_deferred_plain.items, plaintext_chunks);
            if (holding and conn.tls_control_charge == 0 and charge != 0) {
                var credit = try sendq.prepareControlReservation(conn, 27);
                credit.commit();
                funded = true;
            }
            break :blk .{ .deferred = try sendq.prepareDeferredAppend(conn, plaintext_chunks, charge) };
        } else blk: {
            var write = try t.prepareWriteBatch(plaintext_chunks);
            errdefer write.deinit();
            break :blk .{ .software = .{ .write = write, .queue = try sendq.prepareAppend(conn, write.bytes().len) } };
        };
        var result: PreparedMediaOutput = .{
            .server = server,
            .id = id,
            .conn = conn,
            .adapter = t,
            .allocator = allocator,
            .channel_len = channel.len,
            .plaintext = plaintext,
            .raw_chunk = .{plaintext},
            .framed = framed,
            .snapshot = Snapshot.capture(conn, t),
            .newly_funded_control = funded,
            .custody = custody,
        };
        @memcpy(result.channel[0..channel.len], channel);
        return result;
    }

    /// Pure revalidation inside the final Domain cut; no getters, allocations,
    /// arming, callbacks or destructor. The enclosing command holds World and
    /// the same original connection owner turn throughout prepare/validate/commit.
    pub fn validate(self: *const PreparedMediaOutput) !void {
        if (self.done or try requireCaller(self.server, self.id, self.conn, self.channel[0..self.channel_len]) != self.adapter or
            !std.meta.eql(self.snapshot, Snapshot.capture(self.conn, self.adapter))) return error.BadState;
        if (self.framed) |*frames| {
            const ws = self.conn.ws orelse return error.BadState;
            if (ws.tx_len != frames.initial.len or !std.mem.eql(u8, ws.tx_buf[0..ws.tx_len], frames.initial)) return error.BadState;
        }
        switch (self.custody) {
            .software => |*prepared| if (!prepared.write.canCommit()) return error.BadState,
            .kernel => {
                if (self.adapter.hasPreparedWrite()) return error.BadState;
                try tls_conn.validateKernelTxPrefix(true, self.adapter.control_phase, self.adapter.tx_ku_reply_pending, @intCast(self.conn.tls_control_charge), self.conn.tls_kernel_prefix_remaining, sendq.wireBacklog(self.conn));
            },
            .deferred => |*prepared| {
                if (self.adapter.hasPreparedWrite() or try self.adapter.deferredAppendCharge(self.conn.tls_deferred_plain.items, self.chunks()) != prepared.charge) return error.BadState;
            },
        }
    }

    fn chunks(self: *const PreparedMediaOutput) []const []const u8 {
        return if (self.framed) |*frames| frames.frameChunks() else &self.raw_chunk;
    }

    /// Caller has validated every endpoint/profile/JOIN/output plan under ONE
    /// cut. All accepted storage publication is pure; retirement is deferred.
    pub fn commit(self: *PreparedMediaOutput) void {
        self.validate() catch unreachable;
        switch (self.custody) {
            .software => |*prepared| {
                prepared.queue.commit(prepared.write.bytes());
                prepared.write.commit();
            },
            .kernel => |*queue| queue.commit(if (self.framed) |*frames| frames.bytes() else self.plaintext),
            .deferred => |*retained| retained.commitRetainingMetadata(self.chunks()),
        }
        if (self.framed) |*frames| frames.commitTail(self.conn.ws.?);
        self.done = true;
    }

    /// Outside Domain, while source lifetimes still hold. Abort cancels only
    /// this unadmitted speculative credit; previously admitted obligations stay.
    pub fn deinit(self: *PreparedMediaOutput) void {
        switch (self.custody) {
            .software => |*prepared| {
                if (!self.done) prepared.queue.abort();
                prepared.write.deinit();
            },
            .kernel => |*queue| if (!self.done) queue.abort(),
            .deferred => |*retained| retained.deinit(),
        }
        if (!self.done and self.newly_funded_control) sendq.cancelControlReservation(self.conn);
        if (self.framed) |*frames| {
            std.crypto.secureZero(u8, frames.initial);
            std.crypto.secureZero(u8, frames.wire.items);
            std.crypto.secureZero(u8, frames.suffix.items);
            frames.deinit();
        }
        std.crypto.secureZero(u8, self.plaintext);
        self.allocator.free(self.plaintext);
        self.* = undefined;
    }
};

/// One private command-owned value constructs every agreed transport candidate
/// and the separate caller-offered Room capability profile. It is data, never
/// an endpoint, protected-output or source readiness receipt. World and the
/// original ConnState owner remain held through all preparation/publication.
pub const PreparedMediaNegotiation = struct {
    server: *LinuxServer,
    id: client_model.ClientId,
    conn: *ConnState,
    action: Action,
    channel: [128]u8 = @splat(0),
    channel_len: usize,
    offered: media_room.CallProfile,
    agreed: media_room.CallProfile,
    shared_before: ?media_room.CallProfile,
    expected_fp: ?[dtls_peer_verify_mod.digest_len]u8,
    wants_webrtc: bool,
    ws: ?*WsState,
    tx_denied: bool,
    media_enabled: bool,
    dtls_enabled: bool,
    ws_relay: bool,
    fallback_host: [255]u8 = @splat(0),
    fallback_host_len: usize,

    pub const Action = enum { offer, answer };

    /// CallProfile intentionally leaves unused codec tails uninitialized. Only
    /// semantic initialized values participate in the captured source relation.
    pub fn sameProfile(a: media_room.CallProfile, b: media_room.CallProfile) bool {
        return a.eql(b);
    }

    fn sameOptionalProfile(a: ?media_room.CallProfile, b: ?media_room.CallProfile) bool {
        if ((a == null) != (b == null)) return false;
        return if (a) |first| sameProfile(first, b.?) else true;
    }

    fn copyProfile(codecs: []const sdp.Codec, fec: sdp.Fec) !media_room.CallProfile {
        if (codecs.len == 0 or codecs.len > media_room.max_profile_codecs) return error.NoCommonCodec;
        var result: media_room.CallProfile = .{ .fec = fec, .codec_count = @intCast(codecs.len) };
        @memcpy(result.codecs[0..codecs.len], codecs);
        return result;
    }

    pub fn prepare(server: *LinuxServer, id: client_model.ClientId, conn: *ConnState, channel: []const u8, action: Action, codec_csv: []const u8, extra_args: []const []const u8) !PreparedMediaNegotiation {
        try server.requireMediaCaller(id, conn, channel);
        if (channel.len == 0 or channel.len > 128) return error.BadState;
        const host = server.config.media_host;
        if (host.len == 0 or host.len > 255 or std.mem.indexOfAny(u8, host, "\r\n\x00") != null) return error.BadState;
        var offered_storage: [media_room.max_profile_codecs]sdp.Codec = undefined;
        const offered_count = LinuxServer.parseCodecCsv(&offered_storage, codec_csv);
        if (offered_count == 0) return error.NoCodecs;
        const offered_fec: sdp.Fec = .{ .scheme = .rs_block, .redundancy = 1 };
        const offered = try copyProfile(offered_storage[0..offered_count], offered_fec);
        const shared = server.media_rooms.transportProfileOf(channel);
        if (shared) |profile| {
            if (profile.codec_count == 0 or profile.codec_count > media_room.max_profile_codecs) return error.BadState;
        }
        var expected_fp: ?[dtls_peer_verify_mod.digest_len]u8 = null;
        switch (LinuxServer.parseOfferedFingerprint(extra_args)) {
            .none => {},
            .malformed => return error.BadFingerprint,
            .ok => |digest| {
                if (!server.config.media_dtls_srtp) return error.DtlsUnavailable;
                expected_fp = digest;
            },
        }
        // Preserve the actual command's supported SFU profile. Raw offered
        // capabilities remain recorded even when this agreement denies them.
        const supported_codecs = [_]sdp.Codec{
            .{ .tag = .cadencevox, .clock_rate = 48000, .params = 0 },
            .{ .tag = .cadencevis, .clock_rate = 90000, .params = 0 },
        };
        const basis: media_room.CallProfile = switch (action) {
            .offer => try copyProfile(&supported_codecs, offered_fec),
            .answer => shared orelse return error.NoOffer,
        };
        const local: sdp.MediaDescription = .{ .band_id = 64, .kind = .audio, .codecs = basis.slice(), .fec = basis.fec, .direction = .sendrecv };
        const remote: sdp.MediaDescription = .{ .band_id = 64, .kind = .audio, .codecs = offered.slice(), .fec = offered.fec, .direction = .sendrecv };
        var negotiated = try media_session.negotiate(server.allocator, local, remote);
        defer negotiated.deinit(server.allocator);
        var result: PreparedMediaNegotiation = .{
            .server = server,
            .id = id,
            .conn = conn,
            .action = action,
            .channel_len = channel.len,
            .offered = offered,
            .agreed = try copyProfile(negotiated.codecs, negotiated.fec),
            .shared_before = shared,
            .expected_fp = expected_fp,
            .wants_webrtc = expected_fp != null or LinuxServer.isWebrtcTransport(extra_args),
            .ws = conn.ws,
            .tx_denied = conn.session.hasUmode(.media_tx_deny),
            .media_enabled = server.config.media_enabled,
            .dtls_enabled = server.config.media_dtls_srtp,
            .ws_relay = server.config.ws_media_relay,
            .fallback_host_len = host.len,
        };
        @memcpy(result.channel[0..channel.len], channel);
        @memcpy(result.fallback_host[0..host.len], host);
        return result;
    }

    pub fn channelSlice(self: *const PreparedMediaNegotiation) []const u8 {
        return self.channel[0..self.channel_len];
    }

    /// Pure current-source check in the final routing cut. This does not replace
    /// required leaf advertisement/negotiation, Profiles, Bridge or output joins.
    pub fn validate(self: *const PreparedMediaNegotiation) !void {
        try self.server.requireMediaCaller(self.id, self.conn, self.channelSlice());
        if (self.conn.ws != self.ws or
            self.conn.session.hasUmode(.media_tx_deny) != self.tx_denied or
            self.server.config.media_enabled != self.media_enabled or
            self.server.config.media_dtls_srtp != self.dtls_enabled or
            self.server.config.ws_media_relay != self.ws_relay or
            !std.mem.eql(u8, self.server.config.media_host, self.fallback_host[0..self.fallback_host_len]) or
            !sameOptionalProfile(self.shared_before, self.server.media_rooms.transportProfileOf(self.channelSlice()))) return error.BadState;
    }
};

/// Private ownership of the source-issued advertisement relation used to render
/// ONE command's final issuer bytes. Endpoint candidates and their parent offers
/// outlive this value and its final validation. It publishes no route or output.
/// Server retains only an opaque owned routing lifetime. A saved construction
/// pointer exposes neither a Domain nor release/join authority through this type.
pub const OwnedMediaRouting = opaque {};

pub const MediaRoutingBacking = struct {
    server: *LinuxServer,
    allocator: std.mem.Allocator,
    domain: *media_routing.Domain,
    native_binding: ?*media_routing.NativeBinding,
    webrtc_binding: ?*media_routing.WebrtcBinding,
    producer_fence: ?media_plane_mod.RoutingProducerFence = null,
    prepared_egress: ?*const anyopaque = null,
    queue_retired: bool = false,
};

pub fn mediaRoutingBacking(owner: *OwnedMediaRouting) *MediaRoutingBacking {
    return @ptrCast(@alignCast(owner));
}

/// Exclusive command ownership. Every source plan and final issuer allocation
/// is prepared before the one routing cut; no candidate can rebind after render.
/// Public codec negotiation may use plaintext signaling. This distinct plan
/// contains no endpoint credential and can never satisfy a secret output join.
pub const PreparedPublicMediaOutput = struct {
    protected: ?PreparedMediaOutput = null,
    plain: ?Plain = null,
    const Plain = struct {
        server: *LinuxServer,
        id: client_model.ClientId,
        conn: *ConnState,
        channel_buf: [128]u8,
        channel_len: usize,
        bytes: []u8,
        framed: ?ws_output.Prepared,
        queue: sendq.PreparedAppend(*ConnState),
        fd: linux.fd_t,
        token: RingFdToken,
        send_len: usize,
        send_offset: usize,
        overflow_len: usize,
        overflow_ptr: usize,
        overflow_capacity: usize,
        cap: usize,
        ws: ?*WsState,
        overflow_allocator: std.mem.Allocator,
        send_armed: bool,
        submitted_len: usize,
        submitted_offset: usize,
        done: bool = false,
    };

    pub fn prepare(server: *LinuxServer, id: client_model.ClientId, conn: *ConnState, channel: []const u8, bytes: []const u8) !PreparedPublicMediaOutput {
        if (conn.tls != null) return .{ .protected = try PreparedMediaOutput.prepare(server, id, conn, channel, bytes) };
        try server.requireMediaCaller(id, conn, channel);
        if (conn.output_barrier_server != null) return error.OutputBarrierPending;
        // Own the name. Callers pass a slice into a by-value negotiation that
        // is copied on return; keeping that slice would dangle at validate.
        if (channel.len == 0 or channel.len > 128) return error.BadState;
        // A unit sink keeps fd < 0 and retains the SendQ. A live descriptor,
        // including a capture row that the test writes itself, stays eligible.
        if (conn.fd < 0) {
            const capture_sink = if (comptime builtin.is_test) conn.test_sendq_capture else false;
            if (!capture_sink) return error.BadState;
        }
        if (conn.tls_tx_offloaded or conn.tls_rx_offloaded or conn.tls_control_charge != 0 or conn.tls_deferred_charge != 0 or conn.tls_deferred_plain.items.len != 0) return error.BadState;
        const owned = try server.allocator.dupe(u8, bytes);
        errdefer server.allocator.free(owned);
        var framed: ?ws_output.Prepared = null;
        errdefer if (framed) |*frames| frames.deinit();
        if (conn.ws) |ws| {
            if (ws.phase != .open) return error.BadState;
            const backlog = sendq.backlog(conn);
            if (backlog > conn.sendq_cap) return error.OutputTooSmall;
            framed = try ws_output.prepareSensitive(WsState.max_frame, conn.overflow_allocator, ws.tx_buf[0..ws.tx_len], &.{owned}, ws.tx_buf.len, conn.sendq_cap - @as(usize, @intCast(backlog)));
            if (framed.?.tail().len != 0) return error.BadState;
        }
        const wire = if (framed) |*frames| frames.bytes() else owned;
        var queue = try sendq.prepareAppend(conn, wire.len);
        errdefer queue.abort();
        var plain: Plain = .{ .server = server, .id = id, .conn = conn, .channel_buf = undefined, .channel_len = channel.len, .bytes = owned, .framed = framed, .queue = queue, .fd = conn.fd, .token = conn.token, .send_len = conn.send_len, .send_offset = conn.send_offset, .overflow_len = conn.send_overflow.items.len, .overflow_ptr = @intFromPtr(conn.send_overflow.items.ptr), .overflow_capacity = conn.send_overflow.capacity, .cap = conn.sendq_cap, .ws = conn.ws, .overflow_allocator = conn.overflow_allocator, .send_armed = conn.send_armed, .submitted_len = conn.send_submitted_len, .submitted_offset = conn.send_submitted_offset };
        @memcpy(plain.channel_buf[0..channel.len], channel);
        return .{ .plain = plain };
    }

    pub fn validate(self: *const PreparedPublicMediaOutput) !void {
        if (self.protected) |*output| return output.validate();
        const plain = if (self.plain) |*owned| owned else return error.BadState;
        const conn = plain.conn;
        try plain.server.requireMediaCaller(plain.id, conn, plain.channel_buf[0..plain.channel_len]);
        if (plain.done or conn.fd != plain.fd or !std.meta.eql(conn.token, plain.token) or conn.tls != null or conn.tls_tx_offloaded or conn.tls_rx_offloaded or conn.tls_control_charge != 0 or conn.tls_deferred_charge != 0 or conn.tls_deferred_plain.items.len != 0 or conn.send_len != plain.send_len or conn.send_offset != plain.send_offset or conn.send_overflow.items.len != plain.overflow_len or @intFromPtr(conn.send_overflow.items.ptr) != plain.overflow_ptr or conn.send_overflow.capacity != plain.overflow_capacity or conn.sendq_cap != plain.cap or conn.ws != plain.ws or conn.overflow_allocator.ptr != plain.overflow_allocator.ptr or conn.overflow_allocator.vtable != plain.overflow_allocator.vtable or conn.send_armed != plain.send_armed or conn.send_submitted_len != plain.submitted_len or conn.send_submitted_offset != plain.submitted_offset) return error.BadState;
        if (plain.framed) |*frames| {
            const ws = conn.ws orelse return error.BadState;
            if (ws.phase != .open or ws.tx_len != frames.initial.len or !std.mem.eql(u8, ws.tx_buf[0..ws.tx_len], frames.initial)) return error.BadState;
        } else if (conn.ws != null) return error.BadState;
    }

    pub fn commit(self: *PreparedPublicMediaOutput) void {
        self.validate() catch unreachable;
        if (self.protected) |*output| return output.commit();
        const plain = &self.plain.?;
        plain.queue.commit(if (plain.framed) |*frames| frames.bytes() else plain.bytes);
        if (plain.framed) |*frames| frames.commitTail(plain.conn.ws.?);
        plain.done = true;
    }

    pub fn deinit(self: *PreparedPublicMediaOutput) void {
        if (self.protected) |*output| output.deinit();
        if (self.plain) |*plain| {
            if (!plain.done) plain.queue.abort();
            if (plain.framed) |*frames| frames.deinit();
            plain.server.allocator.free(plain.bytes);
        }
        self.* = undefined;
    }
};

pub const PreparedPublicMediaNegotiation = struct {
    turn: *MediaAuthorityTurn,
    domain: *media_routing.Domain,
    negotiation: PreparedMediaNegotiation,
    profile: ?*media_room.PreparedSharedProfile,
    output: PreparedPublicMediaOutput,
    done: bool = false,

    pub fn prepare(turn: *MediaAuthorityTurn, domain: *media_routing.Domain, negotiation: PreparedMediaNegotiation) !PreparedPublicMediaNegotiation {
        try turn.requireEmptyIssuer();
        if (negotiation.expected_fp != null) return error.DtlsUnavailable;
        const server = negotiation.server;
        const profile = if (negotiation.action == .offer) try server.media_rooms.prepareSharedProfile(negotiation.channelSlice(), negotiation.agreed) else null;
        errdefer if (profile) |plan| plan.deinit();
        var storage: [default_reply_bytes]u8 = undefined;
        var capture: ReplyCapture = .{ .buf = &storage };
        var line: [event_spine.max_event_line_len]u8 = undefined;
        var detail_buf: [256]u8 = undefined;
        const detail = LinuxServer.formatMediaCodecDetail(&detail_buf, negotiation.agreed.slice(), negotiation.agreed.fec) orelse return error.OutputTooSmall;
        capture.append(try server.renderMediaEventReply(negotiation.conn, if (negotiation.action == .offer) "OFFER-ACK" else "ANSWER-ACK", negotiation.channelSlice(), detail, &line));
        for ([_]media_room.MediaKind{ .voice, .video }) |kind| {
            if (!LinuxServer.codecSetHasKind(negotiation.offered.slice(), kind) or LinuxServer.codecSetHasKind(negotiation.agreed.slice(), kind)) continue;
            const denied = try std.fmt.bufPrint(&detail_buf, "kind={s} reason=no_common_codec", .{media_room.kindName(kind)});
            capture.append(try server.renderMediaEventReply(negotiation.conn, "KIND-DENIED", negotiation.channelSlice(), denied, &line));
        }
        const final_bytes = try prepareMediaIssuerBytes(server.allocator, &capture, turn.label());
        defer server.allocator.free(final_bytes);
        return .{ .turn = turn, .domain = domain, .negotiation = negotiation, .profile = profile, .output = try PreparedPublicMediaOutput.prepare(server, negotiation.id, negotiation.conn, negotiation.channelSlice(), final_bytes) };
    }

    pub fn publishLocked(scope: *media_routing.Locked, self: *PreparedPublicMediaNegotiation) !void {
        if (self.done) return error.BadState;
        const expected: MediaAuthorityTurn.Action = if (self.negotiation.action == .offer) .offer else .answer;
        if (try MediaAuthorityTurn.require(self.negotiation.server, self.negotiation.id, self.negotiation.conn, expected, self.negotiation.channelSlice()) != self.turn) return error.BadState;
        try self.turn.requireEmptyIssuer();
        try self.negotiation.validate();
        if (self.profile) |plan| try plan.validateLocked(self.domain, scope, self.negotiation.agreed);
        try self.output.validate();
        self.output.commit();
        if (self.profile) |plan| plan.commitLocked(self.domain, scope);
        self.done = true;
        self.turn.published = true;
    }

    pub fn deinit(self: *PreparedPublicMediaNegotiation) void {
        self.output.deinit();
        if (self.profile) |plan| plan.deinit();
        self.* = undefined;
    }
};

/// A non-browser JOIN publishes actual physical and logical membership without
/// deriving a MACKEY or creating a UDP offer. Labels are admitted before commit.
pub const PreparedLogicalMediaJoin = struct {
    turn: *MediaAuthorityTurn,
    domain: *media_routing.Domain,
    physical: PreparedMediaPhysicalJoin,
    membership: *media_routing.PreparedMembership,
    room: *media_room.PreparedJoin,
    output: ?PreparedPublicMediaOutput,
    recording: ?PreparedMediaBrowserJoin.RecordingBinding,
    consent: bool,
    stops_recording: bool,
    done: bool = false,
    pub fn prepare(turn: *MediaAuthorityTurn, domain: *media_routing.Domain, kind: media_room.MediaKind) !?PreparedLogicalMediaJoin {
        try turn.requireEmptyIssuer();
        var physical = try PreparedMediaPhysicalJoin.prepare(turn.server, turn.id, turn.conn, turn.channel, kind);
        errdefer physical.deinit();
        if (physical.browser) return error.BadState;
        if (!physical.changed) {
            physical.deinit();
            return null;
        }
        const membership = try domain.prepareMembership(turn.channel, turn.id, mediaKindBit(kind));
        errdefer membership.deinit();
        const room = try turn.server.media_rooms.prepareJoin(membership.preview(), turn.channel, turn.conn.session.displayName(), kind);
        errdefer room.deinit();
        const recording = PreparedMediaBrowserJoin.RecordingBinding.capture(turn.server, turn.channel);
        const consent = turn.server.media_rooms.hasConsent(turn.channel, turn.conn.session.displayName());
        const stops_recording = physical.first_kind and recording != null and recording.?.active and !consent;
        var output: ?PreparedPublicMediaOutput = null;
        errdefer if (output) |*plan| plan.deinit();
        if (stops_recording or turn.label() != null) {
            var storage: [default_reply_bytes]u8 = undefined;
            var capture: ReplyCapture = .{ .buf = &storage };
            var line: [event_spine.max_event_line_len]u8 = undefined;
            if (stops_recording) capture.append(try turn.server.renderMediaEventReply(turn.conn, "RECORD", turn.channel, "stopped", &line));
            const bytes = try prepareMediaIssuerBytes(turn.server.allocator, &capture, turn.label());
            defer turn.server.allocator.free(bytes);
            output = try PreparedPublicMediaOutput.prepare(turn.server, turn.id, turn.conn, turn.channel, bytes);
        }
        return .{ .turn = turn, .domain = domain, .physical = physical, .membership = membership, .room = room, .output = output, .recording = recording, .consent = consent, .stops_recording = stops_recording };
    }
    pub fn publishLocked(scope: *media_routing.Locked, self: *PreparedLogicalMediaJoin) !void {
        if (self.done or try MediaAuthorityTurn.require(self.turn.server, self.turn.id, self.turn.conn, .join, self.turn.channel) != self.turn) return error.BadState;
        try self.turn.requireEmptyIssuer();
        try self.physical.validate();
        try self.membership.validateLocked(self.domain, scope);
        try self.room.validateLocked(self.domain, scope, self.membership);
        if (!std.meta.eql(self.recording, PreparedMediaBrowserJoin.RecordingBinding.capture(self.turn.server, self.turn.channel)) or self.consent != self.turn.server.media_rooms.hasConsent(self.turn.channel, self.turn.conn.session.displayName())) return error.BadState;
        if (self.output) |*plan| try plan.validate();
        if (self.output) |*plan| plan.commit();
        self.physical.commit();
        self.room.commitLocked(self.domain, scope);
        self.membership.commitLocked(self.domain, scope);
        if (self.stops_recording) {
            const stopped = self.turn.server.media_rooms.stopRecording(self.turn.channel);
            std.debug.assert(stopped);
            _ = self.turn.server.stopMediaRecorder(self.turn.channel);
        }
        self.done = true;
        self.turn.published = true;
    }
    pub fn deinit(self: *PreparedLogicalMediaJoin) void {
        if (self.output) |*plan| plan.deinit();
        self.room.deinit();
        self.membership.deinit();
        self.physical.deinit();
        self.* = undefined;
    }
};

pub const PreparedMediaOfferCommand = struct {
    turn: *MediaAuthorityTurn,
    domain: *media_routing.Domain,
    negotiation: PreparedMediaNegotiation,
    offers: *media_routing.PreparedOffers,
    native: ?*native_media_mod.PreparedNativeOffer,
    webrtc: ?*media_plane_mod.PreparedWebrtcOffer,
    profiles: *media_room.PreparedProfiles,
    bridge: *media_routing.PreparedPhysicalBridge,
    advertisements: PreparedMediaAdvertisements,
    output: PreparedMediaOutput,
    done: bool = false,

    fn acceptedKinds(profile: media_room.CallProfile) !u8 {
        return media_room.agreedKindBits(profile) catch return error.NoCommonCodec;
    }

    pub fn prepare(turn: *MediaAuthorityTurn, domain: *media_routing.Domain, negotiation: PreparedMediaNegotiation) !PreparedMediaOfferCommand {
        try turn.requireEmptyIssuer();
        const server = negotiation.server;
        const is_ws = negotiation.ws != null;
        var legs: [2]media_routing.OfferLeg = undefined;
        var count: usize = 0;
        if (!is_ws and server.native_media.port != 0) {
            legs[count] = .{ .leg = .native, .mode = .legacy_group };
            count += 1;
        }
        if (server.media_plane.port != 0 and (!is_ws or negotiation.wants_webrtc)) {
            legs[count] = .{ .leg = .webrtc, .mode = if (negotiation.expected_fp != null) .dtls_required else .legacy_group };
            count += 1;
        }
        if (count == 0) return error.NoTransportSelected;
        _ = try PreparedMediaOutput.requireCaller(negotiation.server, negotiation.id, negotiation.conn, negotiation.channelSlice());

        if (negotiation.expected_fp != null and legs[count - 1].leg != .webrtc) return error.DtlsUnavailable;
        const offers = try domain.prepareOffers(negotiation.channelSlice(), negotiation.id, legs[0..count]);
        errdefer offers.deinit();
        const kinds = try acceptedKinds(negotiation.agreed);
        var native: ?*native_media_mod.PreparedNativeOffer = null;
        errdefer if (native) |plan| plan.deinit();
        var webrtc: ?*media_plane_mod.PreparedWebrtcOffer = null;
        errdefer if (webrtc) |plan| plan.deinit();
        for (legs[0..count]) |leg| switch (leg.leg) {
            .native => native = try server.native_media.prepareOffer(domain, offers, negotiation.channelSlice(), negotiation.conn.session.displayName(), negotiation.agreed, kinds),
            .webrtc => webrtc = try server.media_plane.prepareOffer(domain, offers, negotiation.channelSlice(), negotiation.agreed, kinds, negotiation.expected_fp),
        };
        const preview = offers.preview();
        var keys: [2]media_room.PhysicalProfileKey = undefined;
        for (preview.endpoints[0..preview.count], 0..) |endpoint, n| keys[n] = .{
            .call = preview.call,
            .client = negotiation.id,
            .leg = endpoint.reference.endpoint.leg,
        };
        const profiles = try server.media_rooms.prepareTransportProfiles(keys[0..preview.count], negotiation.channelSlice(), negotiation.conn.session.displayName(), if (negotiation.action == .offer) negotiation.agreed else null, negotiation.offered);
        errdefer profiles.deinit();
        const bridge = try domain.preparePhysicalBridge(offers, negotiation.channelSlice(), native, webrtc);
        errdefer bridge.deinit();
        var advertisements = try PreparedMediaAdvertisements.prepare(&negotiation, domain, offers, native, webrtc, kinds);
        errdefer advertisements.deinit();
        var output = try prepareMediaTransportIssuerOutput(&advertisements, turn.label());
        errdefer output.deinit();
        return .{ .turn = turn, .domain = domain, .negotiation = negotiation, .offers = offers, .native = native, .webrtc = webrtc, .profiles = profiles, .bridge = bridge, .advertisements = advertisements, .output = output };
    }

    pub fn publishLocked(scope: *media_routing.Locked, self: *PreparedMediaOfferCommand) !void {
        if (self.done) return error.BadState;
        const action: MediaAuthorityTurn.Action = if (self.negotiation.action == .offer) .offer else .answer;
        if (try MediaAuthorityTurn.require(self.negotiation.server, self.negotiation.id, self.negotiation.conn, action, self.negotiation.channelSlice()) != self.turn) return error.BadState;
        try self.turn.requireEmptyIssuer();
        try self.negotiation.validate();
        try self.offers.validateLocked(self.domain, scope);
        if (self.native) |plan| try plan.validateLocked(self.domain, scope, self.offers);
        if (self.webrtc) |plan| try plan.validateLocked(self.domain, scope, self.offers);
        try self.profiles.validateLocked(self.domain, scope, self.offers);
        try self.bridge.validateLocked(self.domain, scope, self.offers, self.native, self.webrtc);
        try self.advertisements.validateLocked(scope);
        try self.output.validate();
        // No allocator callback, backend syscall, SEND or external notification
        // can intervene between accepted output and exact authority publication.
        self.output.commit();
        if (self.native) |plan| plan.commitLocked(self.domain, scope);
        if (self.webrtc) |plan| plan.commitLocked(self.domain, scope);
        self.profiles.commitLocked(self.domain, scope);
        self.bridge.commitLocked(self.domain, scope);
        self.offers.commitLocked(self.domain, scope);
        self.done = true;
        self.turn.published = true;
    }

    pub fn deinit(self: *PreparedMediaOfferCommand) void {
        self.output.deinit();
        self.advertisements.deinit();
        self.bridge.deinit();
        self.profiles.deinit();
        if (self.webrtc) |plan| plan.deinit();
        if (self.native) |plan| plan.deinit();
        self.offers.deinit();
        self.* = undefined;
    }
};

pub const PreparedMediaAdvertisements = struct {
    negotiation: PreparedMediaNegotiation,
    domain: *media_routing.Domain,
    offers: *media_routing.PreparedOffers,
    native: ?*native_media_mod.PreparedNativeOffer,
    webrtc: ?*media_plane_mod.PreparedWebrtcOffer,
    native_ad: ?native_media_mod.NativeAdvertisement,
    webrtc_ad: ?media_plane_mod.WebrtcAdvertisement,
    native_host: ?*media_plane_mod.PreparedAdvertisementHost,
    native_host_ad: ?media_plane_mod.HostAdvertisement,
    accepted_kind_bits: u8,

    fn requirePreview(negotiation: *const PreparedMediaNegotiation, offers: *media_routing.PreparedOffers, native: ?*native_media_mod.PreparedNativeOffer, webrtc: ?*media_plane_mod.PreparedWebrtcOffer) !void {
        try negotiation.validate();
        const preview = offers.preview();
        if (preview.count == 0 or preview.count > preview.endpoints.len) return error.BadState;
        var expected_native: ?media_routing.EndpointObservation = null;
        var expected_webrtc: ?media_routing.EndpointObservation = null;
        for (preview.endpoints[0..preview.count]) |endpoint| {
            if (!endpoint.reference.offering_client.eql(negotiation.id) or
                !std.meta.eql(endpoint.reference.endpoint.call, preview.call)) return error.BadState;
            switch (endpoint.reference.endpoint.leg) {
                .native => {
                    if (expected_native != null or negotiation.ws != null) return error.BadState;
                    expected_native = endpoint;
                },
                .webrtc => {
                    if (expected_webrtc != null or
                        (negotiation.ws != null and !negotiation.wants_webrtc)) return error.BadState;
                    const expected_mode: media_routing.SecurityMode = if (negotiation.expected_fp != null) .dtls_required else .legacy_group;
                    if (endpoint.mode != expected_mode) return error.BadState;
                    expected_webrtc = endpoint;
                },
            }
        }
        if ((native == null) != (expected_native == null) or
            (webrtc == null) != (expected_webrtc == null) or
            (negotiation.expected_fp != null and webrtc == null)) return error.BadState;
        if (native) |candidate| if (!std.meta.eql(candidate.preview().identity, expected_native.?)) return error.BadState;
        if (webrtc) |candidate| if (!std.meta.eql(candidate.preview().identity, expected_webrtc.?)) return error.BadState;
    }

    /// The enclosing private command candidate builder supplies accepted kinds
    /// from its actual source policy. This mask is only the relation checked
    /// against genuine leaf plans; it is not an independent admission proof.
    pub fn prepare(negotiation: *const PreparedMediaNegotiation, domain: *media_routing.Domain, offers: *media_routing.PreparedOffers, native: ?*native_media_mod.PreparedNativeOffer, webrtc: ?*media_plane_mod.PreparedWebrtcOffer, accepted_kind_bits: u8) !PreparedMediaAdvertisements {
        try requirePreview(negotiation, offers, native, webrtc);
        _ = try PreparedMediaOutput.requireCaller(negotiation.server, negotiation.id, negotiation.conn, negotiation.channelSlice());
        if (accepted_kind_bits == 0 or accepted_kind_bits & ~@as(u8, 7) != 0) return error.BadState;
        var native_ad: ?native_media_mod.NativeAdvertisement = null;
        if (native) |candidate| {
            try candidate.captureAdvertisement();
            native_ad = try candidate.advertisement();
        }
        var webrtc_ad: ?media_plane_mod.WebrtcAdvertisement = null;
        var host: ?*media_plane_mod.PreparedAdvertisementHost = null;
        errdefer if (host) |candidate| candidate.deinit();
        const fallback = negotiation.fallback_host[0..negotiation.fallback_host_len];
        if (webrtc) |candidate| {
            try candidate.captureAdvertisement(fallback);
            webrtc_ad = try candidate.advertisement();
        } else {
            // The Server owns this real final-address inline Plane even when no
            // RTC leg/socket/credentials were selected. Its issued binding and
            // pending pin supply host lifetime; a scalar fallback never does.
            host = try negotiation.server.media_plane.prepareAdvertisementHost(domain, offers, negotiation.channelSlice(), fallback);
        }
        const result: PreparedMediaAdvertisements = .{
            .negotiation = negotiation.*,
            .domain = domain,
            .offers = offers,
            .native = native,
            .webrtc = webrtc,
            .native_ad = native_ad,
            .webrtc_ad = webrtc_ad,
            .native_host = host,
            .native_host_ad = if (host) |candidate| candidate.preview() else null,
            .accepted_kind_bits = accepted_kind_bits,
        };
        if (result.negotiation.ws != null and LinuxServer.mediaHostIsLoopback(result.hostSlice())) return error.BrowserTransportUnroutable;
        return result;
    }

    pub fn hostSlice(self: *const PreparedMediaAdvertisements) []const u8 {
        if (self.webrtc_ad) |*advertisement| return advertisement.hostSlice();
        if (self.native_host_ad) |*advertisement| return advertisement.hostSlice();
        unreachable;
    }

    /// EVERY related leaf/Room/Bridge/output validator must finish before the
    /// enclosing authority turn's first no-fail publication. No getter syscall,
    /// preparation, cleanup, SEND or backend callback occurs in this function.
    pub fn validateLocked(self: *const PreparedMediaAdvertisements, scope: *const media_routing.Locked) !void {
        try requirePreview(&self.negotiation, self.offers, self.native, self.webrtc);
        try self.offers.validateLocked(self.domain, scope);
        if (self.native) |candidate| {
            try candidate.requireAdvertisementLocked(self.domain, scope, self.offers);
            try candidate.requireNegotiationLocked(self.domain, scope, self.offers, self.negotiation.agreed, self.accepted_kind_bits);
        }
        if (self.webrtc) |candidate| {
            try candidate.requireAdvertisementLocked(self.domain, scope, self.offers);
            try candidate.requireNegotiationLocked(self.domain, scope, self.offers, self.negotiation.agreed, self.accepted_kind_bits, self.negotiation.expected_fp);
        } else {
            try self.native_host.?.validateLocked(self.domain, scope, self.offers, self.negotiation.fallback_host[0..self.negotiation.fallback_host_len]);
        }
    }

    /// Outside Domain while the actual parent offers, leaf owner, config and
    /// original physical connection lifetimes are retained. Other plans remain
    /// exclusively owned by the enclosing command transaction.
    pub fn deinit(self: *PreparedMediaAdvertisements) void {
        if (self.native_host) |candidate| candidate.deinit();
        self.* = undefined;
    }
};

/// Final issuer bytes use the same private command negotiation plus owned
/// source-issued advertisement copies. A copy is a rendering value only. The
/// outer command must validate these original source plans and EVERY related
/// Room/Bridge/output participant before one no-fail joined publication.
pub fn prepareMediaTransportIssuerOutput(advertisements: *const PreparedMediaAdvertisements, label: ?[]const u8) !PreparedMediaOutput {
    const negotiation = &advertisements.negotiation;
    try PreparedMediaAdvertisements.requirePreview(negotiation, advertisements.offers, advertisements.native, advertisements.webrtc);
    const server = negotiation.server;
    const id = negotiation.id;
    const conn = negotiation.conn;
    const channel = negotiation.channelSlice();
    _ = try PreparedMediaOutput.requireCaller(server, id, conn, channel);
    const native = advertisements.native;
    const webrtc = advertisements.webrtc;
    const action = negotiation.action;
    const offered = negotiation.offered.slice();
    const negotiated = negotiation.agreed.slice();
    const fec = negotiation.agreed.fec;
    var storage: [default_reply_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &storage);
    var capture: ReplyCapture = .{ .buf = &storage };
    var line: [event_spine.max_event_line_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &line);
    var detail_buf: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &detail_buf);
    const detail = LinuxServer.formatMediaCodecDetail(&detail_buf, negotiated, fec) orelse return error.OutputTooSmall;
    capture.append(try server.renderMediaEventReply(conn, switch (action) {
        .offer => "OFFER-ACK",
        .answer => "ANSWER-ACK",
    }, channel, detail, &line));
    for ([_]media_room.MediaKind{ .voice, .video }) |kind| {
        if (!LinuxServer.codecSetHasKind(offered, kind) or LinuxServer.codecSetHasKind(negotiated, kind)) continue;
        const denied = try std.fmt.bufPrint(&detail_buf, "kind={s} reason=no_common_codec", .{media_room.kindName(kind)});
        capture.append(try server.renderMediaEventReply(conn, "KIND-DENIED", channel, denied, &line));
    }
    const host = advertisements.hostSlice();
    if (webrtc) |candidate| {
        const credentials = candidate.preview();
        if (conn.ws != null and LinuxServer.mediaHostIsLoopback(host)) return error.BadState;
        const transport = if (credentials.identity.mode == .dtls_required) blk: {
            if (credentials.group_key != null) return error.BadState;
            const fp = advertisements.webrtc_ad.?.fingerprintSlice();
            if (fp.len == 0) return error.BadState;
            break :blk try std.fmt.bufPrint(&detail_buf, "ufrag={s} pwd={s} candidate={s}:{d} fingerprint={s} setup=passive", .{
                credentials.ufrag, credentials.pwd, host, advertisements.webrtc_ad.?.port, fp,
            });
        } else blk: {
            const key = credentials.group_key orelse return error.BadState;
            var encoded_key: [std.base64.standard.Encoder.calcSize(@sizeOf(@TypeOf(key.*)))]u8 = undefined;
            defer std.crypto.secureZero(u8, &encoded_key);
            const encoded = std.base64.standard.Encoder.encode(&encoded_key, key);
            break :blk try std.fmt.bufPrint(&detail_buf, "ufrag={s} pwd={s} candidate={s}:{d} srtp={s}", .{
                credentials.ufrag, credentials.pwd, host, advertisements.webrtc_ad.?.port, encoded,
            });
        };
        capture.append(try server.renderMediaEventReply(conn, "TRANSPORT", channel, transport, &line));
    }
    if (native) |candidate| {
        const credentials = candidate.preview();
        const description = try std.fmt.bufPrint(&detail_buf, "candidate={s}:{d} stream={d} codec=CadenceVox/CadenceVis mac=hmac-sha256-128", .{
            host, advertisements.native_ad.?.port, credentials.identity.stream_id,
        });
        capture.append(try server.renderMediaEventReply(conn, "NATIVE", channel, description, &line));
        var encoded_key: [std.base64.standard.Encoder.calcSize(@sizeOf(@TypeOf(credentials.master.*)))]u8 = undefined;
        defer std.crypto.secureZero(u8, &encoded_key);
        const encoded = std.base64.standard.Encoder.encode(&encoded_key, credentials.master);
        const secret = try std.fmt.bufPrint(&detail_buf, "stream={d} key={s}", .{ credentials.identity.stream_id, encoded });
        capture.append(try server.renderMediaEventReply(conn, "NATIVE-MACKEY", channel, secret, &line));
    }
    // Overflow, labels/BATCH, WS framing, TLS epochs, control credit and complete
    // queue admission all fail before any endpoint/profile publication. Every
    // temporary secret buffer is wiped on ordinary and allocation-failure exit.
    const final_bytes = try prepareMediaIssuerBytes(server.allocator, &capture, label);
    defer {
        std.crypto.secureZero(u8, final_bytes);
        server.allocator.free(final_bytes);
    }
    return PreparedMediaOutput.prepare(server, id, conn, channel, final_bytes);
}

/// Server-owned half of browser JOIN. Domain/Room source plans still validate
/// their own authority; this private plan stages the existing physical/E2EE and
/// WS-call fields without publishing them during reply/capacity preparation.
pub const PreparedMediaPhysicalJoin = struct {
    server: *LinuxServer,
    id: client_model.ClientId,
    conn: *ConnState,
    requested: MediaPhysicalAttachment,
    kind: media_room.MediaKind,
    old_index: ?usize,
    old_kind_bits: u8,
    old_len: usize,
    old_capacity: usize,
    old_ptr: usize,
    first_kind: bool,
    changed: bool,
    browser: bool,
    binding: Binding,
    replacement: ?std.ArrayList(MediaPhysicalAttachment) = null,
    done: bool = false,

    pub const Binding = struct {
        channel: [media_call_chan_max]u8 = @splat(0),
        channel_len: usize,
        participant: [media_call_part_max]u8 = @splat(0),
        participant_len: usize,
        attachment: [LinuxServer.media_e2ee_attachment_bytes]u8,
        attachment_bound: bool,
        crypto_scope: media_crypto_scope.Scope,
        ws: ?*WsState,

        pub fn capture(conn: *const ConnState) Binding {
            var result: Binding = .{
                .channel_len = conn.media_call_channel_len,
                .participant_len = conn.media_call_participant_len,
                .attachment = conn.media_e2ee_scope.attachment,
                .attachment_bound = conn.media_e2ee_scope.bound,
                .crypto_scope = conn.media_e2ee_scope,
                .ws = conn.ws,
            };
            @memcpy(result.channel[0..result.channel_len], conn.media_call_channel[0..result.channel_len]);
            @memcpy(result.participant[0..result.participant_len], conn.media_call_participant[0..result.participant_len]);
            return result;
        }
    };

    pub fn arrayPtr(attachments: *const std.ArrayList(MediaPhysicalAttachment)) usize {
        return if (attachments.capacity == 0) 0 else @intFromPtr(attachments.items.ptr);
    }

    pub fn prepare(server: *LinuxServer, id: client_model.ClientId, conn: *ConnState, channel: []const u8, kind: media_room.MediaKind) !PreparedMediaPhysicalJoin {
        try server.requireMediaCaller(id, conn, channel);
        const nick = conn.session.displayName();
        const requested = MediaPhysicalAttachment.init(id, channel, nick, kind) orelse return error.NameTooLong;
        const index = server.mediaPhysicalIndex(id, channel, nick);
        const old_bits = if (index) |idx| server.media_physical_attachments.items[idx].kind_bits else 0;
        const changed = (old_bits & mediaKindBit(kind)) == 0;
        const browser = server.config.ws_media_relay and conn.ws != null;
        if (browser and (channel.len > conn.media_call_channel.len or nick.len > conn.media_call_participant.len)) return error.NameTooLong;
        var plan: PreparedMediaPhysicalJoin = .{
            .server = server,
            .id = id,
            .conn = conn,
            .requested = requested,
            .kind = kind,
            .old_index = index,
            .old_kind_bits = old_bits,
            .old_len = server.media_physical_attachments.items.len,
            .old_capacity = server.media_physical_attachments.capacity,
            .old_ptr = arrayPtr(&server.media_physical_attachments),
            .first_kind = !server.mediaPhysicalKindPresent(channel, nick, kind),
            .changed = changed,
            .browser = browser,
            .binding = Binding.capture(conn),
        };
        if (changed and index == null and plan.old_len == plan.old_capacity) {
            const required = std.math.add(usize, plan.old_len, 1) catch return error.OutOfMemory;
            var detached: std.ArrayList(MediaPhysicalAttachment) = .empty;
            errdefer detached.deinit(server.allocator);
            try detached.ensureTotalCapacity(server.allocator, required);
            plan.replacement = detached;
        }
        return plan;
    }

    /// World and original connection ownership are retained through this cut.
    /// No byte comparison touches undefined padding in the inline name buffers.
    pub fn validate(self: *const PreparedMediaPhysicalJoin) !void {
        if (self.done) return error.BadState;
        const channel = self.requested.channelSlice();
        const nick = self.requested.nickSlice();
        try self.server.requireMediaCaller(self.id, self.conn, channel);
        if (!std.mem.eql(u8, nick, self.conn.session.displayName()) or
            self.server.media_physical_attachments.items.len != self.old_len or
            self.server.media_physical_attachments.capacity != self.old_capacity or
            arrayPtr(&self.server.media_physical_attachments) != self.old_ptr or
            self.server.mediaPhysicalIndex(self.id, channel, nick) != self.old_index or
            self.browser != (self.server.config.ws_media_relay and self.conn.ws != null) or
            !std.meta.eql(self.binding, Binding.capture(self.conn)) or
            self.first_kind == self.server.mediaPhysicalKindPresent(channel, nick, self.kind)) return error.BadState;
        if (self.old_index) |idx| {
            if (self.server.media_physical_attachments.items[idx].kind_bits != self.old_kind_bits) return error.BadState;
        }
    }

    /// Pure publication alongside actual Domain/Room/output commits. Retired
    /// physical backing stays owned here until the caller leaves Domain.
    pub fn commit(self: *PreparedMediaPhysicalJoin) void {
        self.validate() catch unreachable;
        if (self.changed) {
            if (self.replacement) |*detached| {
                detached.appendSliceAssumeCapacity(self.server.media_physical_attachments.items);
                std.mem.swap(std.ArrayList(MediaPhysicalAttachment), &self.server.media_physical_attachments, detached);
            }
            if (self.old_index) |idx| self.server.media_physical_attachments.items[idx].kind_bits |= mediaKindBit(self.kind) else self.server.media_physical_attachments.appendAssumeCapacity(self.requested);
            if ((self.server.media_physical_attachments.items.len == 1 or self.first_kind) and self.conn.media_e2ee_scope.matchesIdentity(self.requested.channelSlice(), self.requested.nickSlice())) self.conn.clearMediaE2eeAttachment();
            if (self.browser) self.conn.setMediaCall(self.requested.channelSlice(), self.requested.nickSlice());
        }
        self.done = true;
    }

    pub fn deinit(self: *PreparedMediaPhysicalJoin) void {
        if (self.replacement) |*retired| retired.deinit(self.server.allocator);
        self.* = undefined;
    }
};

/// Server-owned physical membership retirement for ONE complete ClientId cut.
/// The command/close owner retains World and the original slab row throughout.
/// This candidate alone cannot revoke transport, Bridge or pending FIFO work.
/// Every genuine Domain/leaf/Room/Bridge plan must validate before this commit.
pub const PreparedMediaPhysicalClientDeparture = struct {
    server: *LinuxServer,
    id: client_model.ClientId,
    conn: *ConnState,
    terminal: bool,
    allocator: std.mem.Allocator,
    old_ptr: usize,
    old_capacity: usize,
    old_rows: []MediaPhysicalAttachment,
    remaining: std.ArrayList(MediaPhysicalAttachment) = .empty,
    removed: usize,
    binding: PreparedMediaPhysicalJoin.Binding,
    nick: [client_model.MAX_NICK_BYTES]u8 = @splat(0),
    nick_len: usize,
    done: bool = false,

    fn sameRow(a: *const MediaPhysicalAttachment, b: *const MediaPhysicalAttachment) bool {
        // Inline names have undefined unused tails. Compare logical initialized
        // fields only; hashing/comparing struct padding is not a revision proof.
        return a.client.eql(b.client) and a.kind_bits == b.kind_bits and
            std.mem.eql(u8, a.channelSlice(), b.channelSlice()) and
            std.mem.eql(u8, a.nickSlice(), b.nickSlice());
    }

    fn requireOwner(server: *LinuxServer, id: client_model.ClientId, conn: *ConnState, terminal: bool) !void {
        // Closing is legal here: retirement precedes slab/World removal. An
        // active signalling requirement would strand a just-closed owner. At
        // terminal teardown, unregistered and S2S slab rows also need their
        // exact ClientId retirement before the Domain can be destroyed.
        if (id.isNone() or id.shard != server.rx().shard_id or
            server.connFor(id) != conn or (!terminal and !conn.session.registered())) return error.BadState;
    }

    pub fn prepare(server: *LinuxServer, id: client_model.ClientId, conn: *ConnState) !PreparedMediaPhysicalClientDeparture {
        return prepareMode(server, id, conn, false);
    }

    pub fn prepareTerminal(server: *LinuxServer, id: client_model.ClientId, conn: *ConnState) !PreparedMediaPhysicalClientDeparture {
        return prepareMode(server, id, conn, true);
    }

    fn prepareMode(server: *LinuxServer, id: client_model.ClientId, conn: *ConnState, terminal: bool) !PreparedMediaPhysicalClientDeparture {
        try requireOwner(server, id, conn, terminal);
        const allocator = server.allocator;
        const rows = server.media_physical_attachments.items;
        var removed: usize = 0;
        for (rows) |row| if (row.client.eql(id)) {
            removed += 1;
        };
        var result: PreparedMediaPhysicalClientDeparture = .{
            .server = server,
            .id = id,
            .conn = conn,
            .terminal = terminal,
            .allocator = allocator,
            .old_ptr = PreparedMediaPhysicalJoin.arrayPtr(&server.media_physical_attachments),
            .old_capacity = server.media_physical_attachments.capacity,
            .old_rows = try allocator.dupe(MediaPhysicalAttachment, rows),
            .removed = removed,
            .binding = PreparedMediaPhysicalJoin.Binding.capture(conn),
            .nick_len = conn.session.displayName().len,
        };
        errdefer allocator.free(result.old_rows);
        @memcpy(result.nick[0..result.nick_len], conn.session.displayName());
        if (removed != 0) {
            try result.remaining.ensureTotalCapacity(allocator, rows.len - removed);
            errdefer result.remaining.deinit(allocator);
            for (rows) |row| if (!row.client.eql(id)) {
                result.remaining.appendAssumeCapacity(row);
            };
        }
        return result;
    }

    pub fn validate(self: *const PreparedMediaPhysicalClientDeparture) !void {
        if (self.done) return error.BadState;
        try requireOwner(self.server, self.id, self.conn, self.terminal);
        const source = &self.server.media_physical_attachments;
        if (!std.meta.eql(self.allocator, self.server.allocator) or
            PreparedMediaPhysicalJoin.arrayPtr(source) != self.old_ptr or
            source.capacity != self.old_capacity or source.items.len != self.old_rows.len or
            !std.meta.eql(self.binding, PreparedMediaPhysicalJoin.Binding.capture(self.conn)) or
            !std.mem.eql(u8, self.nick[0..self.nick_len], self.conn.session.displayName())) return error.BadState;
        for (source.items, self.old_rows) |*current, *old| {
            if (!sameRow(current, old)) return error.BadState;
        }
    }

    fn hasPart(actual: *media_routing.PreparedClientDeparture, channel: []const u8) bool {
        for (0..actual.count()) |n| {
            if (std.ascii.eqlIgnoreCase(actual.part(n).channel(), channel)) return true;
        }
        return false;
    }

    pub fn validateLocked(self: *const PreparedMediaPhysicalClientDeparture, domain: *media_routing.Domain, scope: *media_routing.Locked, actual: *media_routing.PreparedClientDeparture) !void {
        try self.validate();
        try actual.validateLocked(domain, scope);
        for (0..actual.count()) |n| {
            const part = actual.part(n);
            try actual.requirePartLocked(domain, scope, n, part);
            if (!part.ownerKey(.native).client.eql(self.id) or
                !part.ownerKey(.webrtc).client.eql(self.id)) return error.BadState;
        }
        // Server rows missing from the actual Domain census are an explicit
        // join failure. Never remove them using nick or a caller remaining bit.
        for (self.old_rows) |*row| {
            if (row.client.eql(self.id) and !hasPart(actual, row.channelSlice())) return error.BadState;
        }
        if (self.binding.channel_len != 0 and
            !hasPart(actual, self.binding.channel[0..self.binding.channel_len])) return error.BadState;
    }

    /// Pure after ALL participants validate. Detached OLD storage stays owned
    /// by this plan until deinit OUTSIDE routing exclusion.
    pub fn commit(self: *PreparedMediaPhysicalClientDeparture) void {
        self.validate() catch unreachable;
        if (self.removed != 0)
            std.mem.swap(std.ArrayList(MediaPhysicalAttachment), &self.server.media_physical_attachments, &self.remaining);
        self.conn.clearMediaCall();
        self.conn.clearMediaE2eeAttachment();
        self.done = true;
    }

    pub fn deinit(self: *PreparedMediaPhysicalClientDeparture) void {
        self.remaining.deinit(self.allocator);
        self.allocator.free(self.old_rows);
        std.crypto.secureZero(u8, &self.binding.attachment);
        self.* = undefined;
    }
};

/// Browser JOIN joins actual Domain and Room candidates, Server physical/E2EE
/// binding, and final protected issuer bytes. The original World/connection turn
/// and every allocator outlive cleanup; this plan grants no Domain lifetime.
pub const PreparedMediaBrowserJoin = struct {
    server: *LinuxServer,
    domain: *media_routing.Domain,
    physical: PreparedMediaPhysicalJoin,
    membership: *media_routing.PreparedMembership,
    room: *media_room.PreparedJoin,
    output: PreparedMediaOutput,
    recording: ?RecordingBinding,
    consent: bool,
    stops_recording: bool,
    done: bool = false,

    const RecordingBinding = struct {
        active: bool,
        by: [64]u8 = @splat(0),
        by_len: usize,
        pub fn capture(server: *LinuxServer, channel: []const u8) ?RecordingBinding {
            const note = server.media_rooms.recordingOf(channel) orelse return null;
            var result: RecordingBinding = .{ .active = note.active, .by_len = note.by_len };
            @memcpy(result.by[0..note.by_len], note.by());
            return result;
        }
    };

    pub fn prepare(server: *LinuxServer, domain: *media_routing.Domain, id: client_model.ClientId, conn: *ConnState, channel: []const u8, kind: media_room.MediaKind, label: ?[]const u8) !?PreparedMediaBrowserJoin {
        // A WS label, TLS flag or authenticated IRC nick cannot grant capability
        // delivery. Refuse before preparing membership or deriving its key.
        _ = try PreparedMediaOutput.requireCaller(server, id, conn, channel);
        var physical = try PreparedMediaPhysicalJoin.prepare(server, id, conn, channel, kind);
        errdefer physical.deinit();
        if (!physical.browser) return error.BadState;
        if (!physical.changed) {
            physical.deinit();
            return null;
        }
        const membership = try domain.prepareMembership(channel, id, mediaKindBit(kind));
        errdefer membership.deinit();
        const room = try server.media_rooms.prepareJoin(membership.preview(), channel, conn.session.displayName(), kind);
        errdefer room.deinit();
        const recording = RecordingBinding.capture(server, channel);
        const consent = server.media_rooms.hasConsent(channel, conn.session.displayName());
        const stops_recording = physical.first_kind and recording != null and recording.?.active and !consent;
        var storage: [default_reply_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &storage);
        var capture: ReplyCapture = .{ .buf = &storage };
        var line_buf: [event_spine.max_event_line_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &line_buf);
        if (stops_recording) capture.append(try server.renderMediaEventReply(conn, "RECORD", channel, "stopped", &line_buf));
        var key: [cadence_frame.MAC_KEY_BYTES]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        cadence_frame.deriveNativeMediaMacKey(&server.native_stream_key, channel, conn.session.displayName(), &key);
        var b64: [std.base64.standard.Encoder.calcSize(cadence_frame.MAC_KEY_BYTES)]u8 = undefined;
        defer std.crypto.secureZero(u8, &b64);
        const encoded = std.base64.standard.Encoder.encode(&b64, &key);
        capture.append(try server.renderMediaEventReply(conn, "MACKEY", channel, encoded, &line_buf));
        const final_bytes = try prepareMediaIssuerBytes(server.allocator, &capture, label);
        defer {
            std.crypto.secureZero(u8, final_bytes);
            server.allocator.free(final_bytes);
        }
        const output = try PreparedMediaOutput.prepare(server, id, conn, channel, final_bytes);
        return .{ .server = server, .domain = domain, .physical = physical, .membership = membership, .room = room, .output = output, .recording = recording, .consent = consent, .stops_recording = stops_recording };
    }

    pub fn validateLocked(self: *PreparedMediaBrowserJoin, scope: *media_routing.Locked) !void {
        if (self.done) return error.BadState;
        try self.membership.validateLocked(self.domain, scope);
        try self.room.validateLocked(self.domain, scope, self.membership);
        try self.physical.validate();
        try self.output.validate();
        const channel = self.physical.requested.channelSlice();
        if (!std.meta.eql(self.recording, RecordingBinding.capture(self.server, channel)) or
            self.consent != self.server.media_rooms.hasConsent(channel, self.physical.requested.nickSlice())) return error.BadState;
    }

    /// All validation precedes the first publication. No destructor, allocator,
    /// entropy, getter, SEND arming or external notification occurs inside cut.
    pub fn publishLocked(scope: *media_routing.Locked, self: *PreparedMediaBrowserJoin) !void {
        try self.validateLocked(scope);
        self.output.commit();
        self.physical.commit();
        self.membership.commitLocked(self.domain, scope);
        self.room.commitLocked(self.domain, scope);
        if (self.stops_recording) {
            const stopped = self.server.media_rooms.stopRecording(self.physical.requested.channelSlice());
            std.debug.assert(stopped);
            _ = self.server.stopMediaRecorder(self.physical.requested.channelSlice());
        }
        self.done = true;
    }

    pub fn deinit(self: *PreparedMediaBrowserJoin) void {
        self.output.deinit();
        self.room.deinit();
        self.membership.deinit();
        self.physical.deinit();
        self.* = undefined;
    }
};
