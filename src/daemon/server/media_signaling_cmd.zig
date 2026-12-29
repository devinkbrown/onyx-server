// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Voice/video SFU signaling, WebRTC SDP/transport provisioning, ABR, stats/roster, and datagram relay handlers
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const Bridge = server_mod.Bridge;
const Buf = server_mod.Buf;
const ConnState = server_mod.ConnState;
const MediaAuthorityTurn = server_mod.MediaAuthorityTurn;
const PreparedMediaNegotiation = server_mod.PreparedMediaNegotiation;
const PreparedMediaOfferCommand = server_mod.PreparedMediaOfferCommand;
const PreparedPublicMediaNegotiation = server_mod.PreparedPublicMediaNegotiation;
const Server = server_mod.Server;
const WsState = server_mod.WsState;
const account_identity = server_mod.account_identity;
const base64url = server_mod.base64url;
const cadence_frame = server_mod.cadence_frame;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const client_model = server_mod.client_model;
const default_reply_bytes = server_mod.default_reply_bytes;
const dtls_fingerprint_mod = server_mod.dtls_fingerprint_mod;
const dtls_peer_verify_mod = server_mod.dtls_peer_verify_mod;
const init = server_mod.LinuxServer.init;
const irc_line = server_mod.irc_line;
const list = server_mod.list;
const lockSpin = server_mod.lockSpin;
const mediaRoutingBacking = server_mod.mediaRoutingBacking;
const media_abr_controller = server_mod.media_abr_controller;
const media_bridge_mod = server_mod.media_bridge_mod;
const media_cmd = server_mod.media_cmd;
const media_e2ee_attachment_bytes = server_mod.LinuxServer.media_e2ee_attachment_bytes;
const media_plane_mod = server_mod.media_plane_mod;
const media_room = server_mod.media_room;
const media_routing = server_mod.media_routing;
const media_session = server_mod.media_session;
const native_media_mod = server_mod.native_media_mod;
const queueNumeric = server_mod.queueNumeric;
const sdp = server_mod.sdp;
const sendq = server_mod.sendq;
const simulcast_select = server_mod.simulcast_select;
const undertow_media = server_mod.undertow_media;
const websocket = server_mod.websocket;
const who = server_mod.who;
const worldIdFromClient = server_mod.worldIdFromClient;
const world_model = server_mod.world_model;
const wsAdmitsBinaryApplication = server_mod.wsAdmitsBinaryApplication;

pub fn handleMedia(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count >= 2) {
        const sub = parsed.paramSlice()[0];
        const channel = parsed.paramSlice()[1];
        // Retained room rows cannot authorize new crypto/control writes.
        // Read queries still use media_cmd's current IRC/oper ACLs; they
        // never gain authority solely from an old in-call participant row.
        const current_read_acl = std.ascii.eqlIgnoreCase(sub, "ROSTER") or
            std.ascii.eqlIgnoreCase(sub, "PROFILE") or std.ascii.eqlIgnoreCase(sub, "STATS") or
            std.ascii.eqlIgnoreCase(sub, "QUALITY");
        if (!current_read_acl and !std.ascii.eqlIgnoreCase(sub, "LEAVE") and !std.ascii.eqlIgnoreCase(sub, "TURN") and
            world_model.isChannelName(channel) and (self.mediaChannelRetiring(id, channel) or self.mediaChannelPublicationPending(channel)))
            return self.failReply(conn, "MEDIA", "TEMPORARILY_UNAVAILABLE", "Media departure is pending; retry after cleanup");
    }
    return media_cmd.handle(self, id, conn, parsed);
}

/// Surface a media (voice/video) presence/state transition through the IRCX
/// EVENT plane: `MEDIA <verb> <#chan> <nick> [kind]`, delivered as
/// `:server EVENT <member> MEDIA …` to MEDIA-subscribed members across all
/// shards AND every mesh peer (call presence now converges network-wide). The
/// old local-only media notice broadcast is gone; clients consume EVENT MEDIA.
pub fn broadcastMediaEvent(self: anytype, channel: []const u8, verb: []const u8, nick: []const u8, kind: []const u8) !void {
    if (mediaPresencePrivate(self, nick)) return;
    try self.publishMediaEvent(verb, channel, nick, kind);
}

pub fn publishMediaE2eeDetach(self: anytype, channel: []const u8, nick: []const u8, attachment: [media_e2ee_attachment_bytes]u8) !void {
    var token_buf: [base64url.encodedLen(media_e2ee_attachment_bytes)]u8 = undefined;
    const token = base64url.encode(&token_buf, &attachment) catch return error.OutputTooSmall;
    try self.publishMediaEvent("E2EE-DETACH", channel, nick, token);
}

/// Ingest one binary-WebSocket media datagram from a registered call
/// participant: validate the Cadence frame shape, lenient-verify the per-stream
/// MAC, and fan it out to the channel's other on-node WS call members.
///
/// Browser media plane (primary when `ws_media_relay` is on): MACKEY on JOIN
/// authenticates each Cadence frame; the Cadence payload is client-held E2EE
/// ciphertext (attachment-bound AES-GCM). The daemon never decrypts it and
/// never feeds it into the native↔WebRTC rewrap bridge — doing so would either
/// require a group key the server does not hold, or would ship undecryptable
/// ciphertext to native/RTP peers. Cross-leg mixed calls remain native UDP ↔
/// WebRTC RTP only. A bad datagram is not relayed and does not close the IRC
/// session. The sender is told with numeric 404, at most once a second.
pub fn handleWsMediaDatagram(self: anytype, id: client_model.ClientId, conn: *ConnState, datagram: []const u8) void {
    if (conn.delivery_gap.load(.acquire)) return;
    if (!self.config.ws_media_relay) return;
    if (!conn.session.registered()) return;
    if (conn.session.hasUmode(.media_tx_deny)) {
        noteMediaFrameDrop(self, conn, "*", "Media transmission is disabled");
        return;
    }
    const channel = conn.mediaCallChannel() orelse {
        noteMediaFrameDrop(self, conn, "*", "Join the call before sending media");
        return;
    };
    const participant = conn.mediaCallParticipant();

    // One call validates the frame shape AND lenient-verifies a present tag,
    // using the same `native_stream_key`-derived `(channel, participant)` key
    // the native UDP leg uses. On any error the datagram is dropped.
    const frame_bytes = cadence_frame.acceptNativeMediaMac(
        &self.native_stream_key,
        channel,
        participant,
        datagram,
        self.config.ws_media_require_mac,
    ) catch {
        noteMediaFrameDrop(self, conn, channel, "Media frame rejected");
        return;
    };
    const frame = cadence_frame.decode(frame_bytes) catch {
        noteMediaFrameDrop(self, conn, channel, "Media frame rejected");
        return;
    };

    // The participant-scoped MAC proves possession of this connection's
    // media key, not that the caller used its own stream id or an authorized
    // media kind. Bind both after MAC verification and before any relay so a
    // participant cannot MAC a victim's stream id and impersonate that track.
    if (!wsMediaFrameAuthorized(self, id, channel, participant, frame)) {
        noteMediaFrameDrop(self, conn, channel, "Media frame rejected");
        return;
    }

    // Opaque WS fan-out only — never rewrap into native/RTP (E2EE).
    relayWsMediaDatagram(self, id, channel, datagram);
}

/// Tell the sender that a browser media datagram was not relayed. The IRC
/// session stays up. A one-second quiet period keeps a stream of bad frames
/// from filling the send queue.
pub fn noteMediaFrameDrop(self: anytype, conn: *ConnState, channel: []const u8, why: []const u8) void {
    const now = self.nowMs();
    const quiet_until = std.math.add(i64, conn.media_drop_notice_ms, 1000) catch std.math.maxInt(i64);
    if (conn.media_drop_notice_ms != 0 and now < quiet_until) return;
    conn.media_drop_notice_ms = now;
    const chan = if (channel.len == 0) "*" else channel;
    queueNumeric(conn, .ERR_CANNOTSENDTOCHAN, &.{chan}, why) catch return;
    if (conn.fd >= 0) self.armSendIfNeeded(conn) catch {};
}

pub fn wsMediaFrameAuthorized(
    self: anytype,
    id: client_model.ClientId,
    channel: []const u8,
    participant: []const u8,
    frame: cadence_frame.FrameView,
) bool {
    if (self.mediaChannelRetiring(id, channel)) return false;
    if (!self.world.isMember(channel, worldIdFromClient(id))) return false;
    if (!connForMediaAttachmentAuthorized(self, id, channel, participant, frame.payload)) return false;

    const expected_stream = switch (frame.codec) {
        .cadencevox_audio => browserMediaStreamId(channel, participant, "audio"),
        .cadencevis_video => browserMediaStreamId(channel, participant, "video"),
        .raw => return false,
    };
    if (frame.stream_id != expected_stream) return false;

    for (self.media_rooms.roster(channel)) |entry| {
        if (!std.mem.eql(u8, entry.id.slice(), participant)) continue;
        return switch (frame.codec) {
            .cadencevox_audio => self.mediaPhysicalCanPublish(id, channel, participant, .voice) and entry.canPublish(.voice),
            // CadenceVis is the encoded family for both camera and screen;
            // either explicit publishing kind authorizes that codec family.
            .cadencevis_video => (self.mediaPhysicalCanPublish(id, channel, participant, .video) and entry.canPublish(.video)) or
                (self.mediaPhysicalCanPublish(id, channel, participant, .screen) and entry.canPublish(.screen)),
            // `raw` has no exact MediaKind binding in the Cadence header, so
            // the authenticated WS admission path rejects it fail-closed.
            .raw => false,
        };
    }
    return false;
}

pub fn connForMediaAttachmentAuthorized(self: anytype, id: client_model.ClientId, channel: []const u8, participant: []const u8, payload: []const u8) bool {
    const conn = self.connFor(id) orelse return false;
    if (!conn.media_e2ee_scope.matchesIdentity(channel, participant) or payload.len < media_e2ee_attachment_bytes + account_identity.signature_len) return false;
    const claimed: [media_e2ee_attachment_bytes]u8 = payload[0..media_e2ee_attachment_bytes].*;
    return std.crypto.timing_safe.eql([media_e2ee_attachment_bytes]u8, conn.media_e2ee_scope.attachment, claimed);
}

/// Browser Cadence stream-id contract: JS FNV-1a32 over UTF-8
/// `lower(channel) + NUL + lower(nick) + NUL + kind`. IRC channel/nick
/// syntax is ASCII, so bytewise ASCII lowering is exactly the browser result
/// for every accepted identity byte.
pub fn browserMediaStreamId(channel: []const u8, nick: []const u8, kind: []const u8) u32 {
    var hash: u32 = 0x811c9dc5;
    for (channel) |byte| {
        hash ^= std.ascii.toLower(byte);
        hash *%= 0x01000193;
    }
    hash ^= 0;
    hash *%= 0x01000193;
    for (nick) |byte| {
        hash ^= std.ascii.toLower(byte);
        hash *%= 0x01000193;
    }
    hash ^= 0;
    hash *%= 0x01000193;
    for (kind) |byte| {
        hash ^= byte;
        hash *%= 0x01000193;
    }
    return hash;
}

/// Fan a validated media datagram out to the channel's other call participants
/// over a binary WS frame, then origin-cascade once onto the secured mesh so
/// remote-node participants receive the same opaque E2EE bytes. Same-node
/// recipients are encoded once and reused; cross-shard recipients ride the
/// reactor fabric as a preframed secure payload. Cross-node receivers only
/// local-fanout (never re-mesh) — see `drainMediaWsDatagrams`.
pub fn relayWsMediaDatagram(self: anytype, sender: client_model.ClientId, channel: []const u8, datagram: []const u8) void {
    fanoutWsMediaDatagramLocal(self, sender, channel, datagram);
    self.meshBroadcastMediaWsDatagram(channel, datagram);
}

/// Local-only binary WS fanout for a Cadence media datagram. `sender` is the
/// originating client when this node admitted the frame (excluded from the
/// fanout); `null` means a mesh-received cascade (every local participant
/// is a candidate). Does not mesh-publish — callers that own the origin
/// path invoke `meshBroadcastMediaWsDatagram` separately.
pub fn fanoutWsMediaDatagramLocal(self: anytype, sender: ?client_model.ClientId, channel: []const u8, datagram: []const u8) void {
    if (datagram.len > WsState.max_media_frame) return; // exceeds the media frame ceiling
    // A media datagram (video keyframe) can be ~1.3 MB — far too large for a
    // stack buffer — so encode the binary WS frame once on the heap and reuse
    // it for every recipient. Best-effort: an OOM just drops this datagram.
    const frame_buf = self.allocator.alloc(u8, datagram.len + 10) catch return;
    defer self.allocator.free(frame_buf);
    const ws_frame = websocket.encodeFrame(WsState.max_media_frame, .{ .opcode = .binary }, datagram, frame_buf) catch return;

    var members = self.world.memberIterator(channel) orelse return;
    while (members.next()) |member| {
        const mid = clientIdFromWorld(member.*);
        if (sender) |sid| {
            if (mid.eql(sid)) continue;
        }
        const mconn = self.connFor(mid) orelse continue;
        if (mconn.closing or !self.mediaChannelMembershipCurrent(mid, channel)) continue;
        const recipient_ws = mconn.ws orelse continue; // browser media only goes to WS peers
        // Never inject a binary application frame before the HTTP Upgrade
        // completes or onto a text.ircv3.net connection. Legacy/no-offer
        // and onyx.irc-media.v1 recipients retain binary compatibility.
        if (recipient_ws.phase != .open or !wsAdmitsBinaryApplication(recipient_ws)) continue;
        // Deliver to actual call participants, not every channel member.
        if (!self.media_rooms.isParticipant(channel, mconn.session.displayName())) continue;
        // Lossy media sheds under its own budget instead of crowding out
        // control, chat, or replay. Foreign-shard recipients are charged
        // by their owner's SendQ cap only; their backlog is not readable here.
        const local_recipient = mid.shard == self.rx().shard_id;
        if (local_recipient) {
            const turn = &self.rx().output_class_turn;
            const decision = turn.decide(self.output_class_policy, .media, sendq.backlog(mconn), mconn.sendq_cap, ws_frame.len);
            if (decision != .admit) {
                turn.record(.media, decision);
                continue;
            }
        }
        self.enqueuePreframedSecureDelivery(mid, ws_frame) catch continue;
        if (local_recipient) self.rx().output_class_turn.commit(.media, ws_frame.len);
    }
}

/// Derive this participant's per-stream MAC key and hand it to them over the
/// authenticated WS as a caller-only MEDIA Event Spine reply (`MACKEY`).
/// For browser clients with `ws_media_relay`, this key plus binary Cadence
/// frames is the primary media plane — not the UDP NATIVE/TRANSPORT
/// candidates (those are suppressed when unroutable; see
/// `provisionMediaTransports`). Only the owning participant ever receives
/// its own key; the server re-derives to verify (stateless).
pub fn issueMediaMacKey(self: anytype, conn: *ConnState, channel: []const u8, participant: []const u8) void {
    var k32: [cadence_frame.MAC_KEY_BYTES]u8 = undefined;
    cadence_frame.deriveNativeMediaMacKey(&self.native_stream_key, channel, participant, &k32);
    defer std.crypto.secureZero(u8, k32[0..]);

    var b64: [std.base64.standard.Encoder.calcSize(cadence_frame.MAC_KEY_BYTES)]u8 = undefined;
    const enc = std.base64.standard.Encoder.encode(&b64, &k32);

    var detail_buf: [128]u8 = undefined;
    const detail = std.fmt.bufPrint(&detail_buf, "{s}", .{enc}) catch return;
    self.sendMediaEventReply(conn, "MACKEY", channel, detail) catch {
        conn.closing = true;
        return;
    };
    self.armSendIfNeeded(conn) catch {};
}

pub fn mediaPresencePrivate(self: anytype, nick: []const u8) bool {
    const wid = self.world.findNick(nick) orelse return false;
    const c = self.connFor(clientIdFromWorld(wid)) orelse return false;
    return c.session.hasUmode(.media_presence_private);
}

/// Remove a departing client from every media call it was in, broadcasting a
/// LEAVE to each affected channel. Called on disconnect (before the client is
/// removed from the world, so it is still a member for the broadcast).
pub fn leaveAllMediaRooms(self: anytype, id: client_model.ClientId, conn: *ConnState) void {
    if (self.media_routing_owner) |owner| {
        const domain = mediaRoutingBacking(owner).domain;
        const census = domain.prepareClientDeparture(id) catch {
            self.fenceMediaAndPoison(id);
            return;
        };
        const names = self.allocator.alloc(media_routing.ChannelKey, census.count()) catch {
            census.deinit();
            self.fenceMediaAndPoison(id);
            return;
        };
        defer self.allocator.free(names);
        for (names, 0..) |*name, n| name.* = media_routing.ChannelKey.init(census.part(n).channel()) catch unreachable;
        census.deinit();
        for (names) |name| {
            _ = self.retireMediaPhysicalChannel(id, conn, name.bytes[0..name.len], conn.session.displayName()) catch {
                self.fenceMediaAndPoison(id);
                return;
            };
        }
    }
    var index: usize = 0;
    while (index < self.media_physical_attachments.items.len) {
        const row = self.media_physical_attachments.items[index];
        if (!row.client.eql(id)) {
            index += 1;
            continue;
        }
        // Copy inline names before swapRemove invalidates the source row.
        const removal = self.retireMediaPhysicalChannel(id, conn, row.channelSlice(), row.nickSlice()) catch {
            self.fenceMediaAndPoison(id);
            return;
        };
        if (removal == .pending) {
            // The exact scope is already denied; Domain retains cleanup
            // custody while this same physical IRC connection can proceed.
            index += 1;
            continue;
        }
        // Successful retirement removes this row; inspect its replacement.
        if (index < self.media_physical_attachments.items.len and
            self.media_physical_attachments.items[index].client.eql(id) and
            std.mem.eql(u8, self.media_physical_attachments.items[index].channelSlice(), row.channelSlice()))
        {
            self.fenceMediaAndPoison(id);
            return;
        }
    }
    // Protected calls can exist before a legacy row is materialized. The
    // owned Domain full-client close transaction handles disconnect; for a
    // still-live identity mutation, no orphan route may retain old profile.
    if (conn.media_e2ee_scope.bound and !self.mediaChannelRetiring(id, conn.media_e2ee_scope.channelSlice())) {
        const saved_crypto = conn.media_e2ee_scope;
        _ = self.retireMediaPhysicalChannel(id, conn, saved_crypto.channelSlice(), saved_crypto.participantSlice()) catch {
            self.fenceMediaAndPoison(id);
            return;
        };
    }
    if (conn.mediaCallChannel()) |channel| {
        var saved: [client_model.MAX_CHANNEL_NAME_BYTES]u8 = undefined;
        if (channel.len > saved.len) {
            self.fenceMediaAndPoison(id);
            return;
        }
        @memcpy(saved[0..channel.len], channel);
        const stable = saved[0..channel.len];
        _ = self.retireMediaPhysicalChannel(id, conn, stable, conn.session.displayName()) catch {
            self.fenceMediaAndPoison(id);
            return;
        };
    }
}

pub fn retireLogicalMediaBeforeNickMutation(self: anytype, logical_ids: []const client_model.ClientId) void {
    for (logical_ids) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        leaveAllMediaRooms(self, logical_id, logical_conn);
        // Fail closed even when this connection had no physical registry
        // entry: no old-nick WS call or handshake authority survives NICK.
        logical_conn.clearMediaCall();
        if (!self.mediaCryptoCleanupPending(logical_id, logical_conn)) logical_conn.clearMediaE2eeAttachment();
    }
}

/// Emit the current call roster for `channel` to the caller as targeted
/// MEDIA Event Spine replies.
pub fn codecTagName(tag: sdp.CodecTag) []const u8 {
    return switch (tag) {
        .cadencevox => "cadencevox",
        .cadencevis => "cadencevis",
        .raw => "raw",
        .opus => "opus",
        .vp8 => "vp8",
    };
}

pub fn codecMediaKind(tag: sdp.CodecTag) ?media_room.MediaKind {
    return switch (tag) {
        .cadencevox, .opus => .voice,
        .cadencevis, .vp8 => .video,
        .raw => null,
    };
}

pub fn codecSetHasKind(codecs: []const sdp.Codec, kind: media_room.MediaKind) bool {
    for (codecs) |codec| {
        if (codecMediaKind(codec.tag) == kind) return true;
    }
    return false;
}

pub fn bridgeCodecTag(tag: sdp.CodecTag) media_bridge_mod.Codec {
    // Bridge codec identity shares sdp.CodecTag ordinals (causeway.Codec
    // is non-exhaustive with the same backing values, including the
    // gateway opus/vp8 values); convert by backing int, not by name.
    return @fromBackingInt(@backingInt(tag));
}

pub fn bridgeCodecsFromSdp(out: []media_bridge_mod.Codec, codecs: []const sdp.Codec) []const media_bridge_mod.Codec {
    var n: usize = 0;
    for (codecs) |codec| {
        if (n >= out.len) break;
        out[n] = bridgeCodecTag(codec.tag);
        n += 1;
    }
    return out[0..n];
}

pub fn fecSchemeName(scheme: sdp.FecScheme) []const u8 {
    return switch (scheme) {
        .none => "none",
        .rateless_lt => "rateless_lt",
        .rs_block => "rs_block",
    };
}

/// Parse a "codec[,codec...]" list into `out`, returning how many were
/// recognized. Unknown names are skipped; the clock rate is codec-derived.
pub fn parseCodecCsv(out: []sdp.Codec, codec_csv: []const u8) usize {
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, codec_csv, ',');
    while (it.next()) |name| {
        if (name.len == 0 or n >= out.len) continue;
        // English wire names plus standard WebRTC gateway codecs.
        const tag: sdp.CodecTag = if (std.ascii.eqlIgnoreCase(name, "cadencevox"))
            .cadencevox
        else if (std.ascii.eqlIgnoreCase(name, "cadencevis"))
            .cadencevis
        else if (std.ascii.eqlIgnoreCase(name, "opus"))
            .opus
        else if (std.ascii.eqlIgnoreCase(name, "vp8"))
            .vp8
        else if (std.ascii.eqlIgnoreCase(name, "raw"))
            .raw
        else
            continue;
        out[n] = .{ .tag = tag, .clock_rate = if (tag == .cadencevis or tag == .vp8) 90000 else 48000, .params = 0 };
        n += 1;
    }
    return n;
}

/// Format just `codecs=<list> fec=<scheme>` (no wire prefix) — the detail body
/// of a MEDIA PROFILE event. Returns the written slice, or null if it overflows.
pub fn formatMediaCodecDetail(buf: []u8, codecs: []const sdp.Codec, fec: sdp.Fec) ?[]const u8 {
    var w = Buf{ .storage = buf };
    w.append("codecs=") catch return null;
    for (codecs, 0..) |c, i| {
        if (i != 0) w.appendByte(',') catch return null;
        w.append(codecTagName(c.tag)) catch return null;
    }
    w.append(" fec=") catch return null;
    w.append(fecSchemeName(fec.scheme)) catch return null;
    return w.written();
}

/// Emit `MEDIA <label> <#chan> codecs=<list> fec=<scheme>` to the caller as an
/// Event Spine reply.
pub fn mediaNegotiatedReply(self: anytype, conn: *ConnState, channel: []const u8, label: []const u8, codecs: []const sdp.Codec, fec: sdp.Fec) !void {
    var buf: [320]u8 = undefined;
    const detail = formatMediaCodecDetail(&buf, codecs, fec) orelse return;
    try self.sendMediaEventReply(conn, label, channel, detail);
}

pub fn publishMediaCaps(self: anytype, channel: []const u8, nick: []const u8, codecs: []const sdp.Codec, fec: sdp.Fec) !void {
    var buf: [320]u8 = undefined;
    const detail = formatMediaCodecDetail(&buf, codecs, fec) orelse return;
    try self.publishMediaEvent("CAPS", channel, nick, detail);
}

pub fn sendDeniedMediaKinds(self: anytype, conn: *ConnState, channel: []const u8, offered: []const sdp.Codec, accepted: []const sdp.Codec) !void {
    const kinds = [_]media_room.MediaKind{ .voice, .video };
    for (kinds) |kind| {
        if (!codecSetHasKind(offered, kind) or codecSetHasKind(accepted, kind)) continue;
        var buf: [96]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "kind={s} reason=no_common_codec", .{media_room.kindName(kind)}) catch return;
        try self.sendMediaEventReply(conn, "KIND-DENIED", channel, detail);
    }
}

pub fn mediaAbrActionName(action: undertow_media.AbrAction) []const u8 {
    return switch (action) {
        .hold => "hold",
        .increase => "increase",
        .decrease => "decrease",
        .pause => "pause",
    };
}

pub fn mediaAbrLayers() [3]simulcast_select.Layer {
    return .{
        .{ .spatial = 0, .temporal = 0, .bitrate_bps = 150_000 },
        .{ .spatial = 1, .temporal = 0, .bitrate_bps = 500_000 },
        .{ .spatial = 2, .temporal = 0, .bitrate_bps = 1_200_000 },
    };
}

pub fn mediaAbrTargetBps(target_kbps: u32) u32 {
    const bps = @as(u64, target_kbps) * 1000;
    return if (bps > std.math.maxInt(u32)) std.math.maxInt(u32) else @intCast(bps);
}

pub fn mediaAbrSelection(hint: undertow_media.AbrHint) !simulcast_select.Selection {
    const layers = mediaAbrLayers();
    const target_bps = if (hint.action == .pause) layers[0].bitrate_bps else mediaAbrTargetBps(hint.target_bitrate_kbps);
    return simulcast_select.selectStable(&layers, target_bps, null, 50_000);
}

pub fn evaluateMediaAbr(
    self: anytype,
    channel: []const u8,
    nick: []const u8,
    hint: undertow_media.AbrHint,
) !media_abr_controller.Evaluation {
    const layers = mediaAbrLayers();
    return self.media_abr.evaluate(&layers, channel, nick, hint, self.nowMs());
}

/// The peer's RFC 8122 DTLS-SRTP request, parsed from a MEDIA OFFER/ANSWER's
/// trailing args. `.none` = no fingerprint token (legacy SDES path);
/// `.malformed` = a fingerprint token present but invalid (⇒ FAIL MEDIA);
/// `.ok` = a well-formed SHA-256 fingerprint of the cert the peer will present.
pub const OfferedFp = union(enum) {
    none,
    malformed,
    ok: [dtls_peer_verify_mod.digest_len]u8,
};

/// Value of a `key=` token within `args`, or null if not present.
pub fn mediaTokenValue(args: []const []const u8, prefix: []const u8) ?[]const u8 {
    for (args) |a| {
        if (std.mem.startsWith(u8, a, prefix)) return a[prefix.len..];
    }
    return null;
}

/// Parse a `fingerprint=sha-256:<colon-hex>` token from a MEDIA OFFER/ANSWER.
/// A single whitespace-delimited token (colon-joined alg) so it survives IRC
/// param tokenization; the daemon's TRANSPORT reply renders the RFC 8122
/// space form. Fail-closed: any malformed value (bad/unknown alg, wrong hex
/// length, non-hex nibble) yields `.malformed` rather than being ignored.
pub fn parseOfferedFingerprint(args: []const []const u8) OfferedFp {
    const val = mediaTokenValue(args, "fingerprint=") orelse return .none;
    const colon = std.mem.indexOfScalar(u8, val, ':') orelse return .malformed;
    const alg = val[0..colon];
    // Only SHA-256 is accepted (SHA-1 and unknown algs are rejected, not
    // silently downgraded).
    if (!std.ascii.eqlIgnoreCase(alg, "sha-256")) return .malformed;
    const hex = val[colon + 1 ..];
    var digest: [dtls_peer_verify_mod.digest_len]u8 = undefined;
    _ = dtls_fingerprint_mod.decodeDigest(.sha256, hex, &digest) catch return .malformed;
    return .{ .ok = digest };
}

/// Physical selectors are joined to the actual owned row and World here;
/// nick, fd, transport flags and a surviving sibling do not identify a caller.
/// The command owner holds World and its connection turn through publication.
pub fn requireMediaCaller(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8) !void {
    if (id.isNone() or id.shard != self.rx().shard_id or self.connFor(id) != conn or
        !conn.session.registered() or conn.closing or conn.tls_terminal_failure or
        !self.world.isMember(channel, worldIdFromClient(id))) return error.BadState;
}

/// `MEDIA OFFER <#chan> <codec[,codec...]>` — negotiate the call's codec + FEC
/// set against the SFU's supported codecs (real sdp/media_session offer/answer),
/// persist it as the channel's active call profile, and reply with the agreed
/// set. The UDP transport plane (ICE/STUN/TURN/jitter) is a separate layer;
/// this is the live signaling/negotiation half.
pub fn mediaOffer(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8, codec_csv: []const u8, extra_args: []const []const u8) !void {
    try mediaNegotiateJoined(self, id, conn, channel, .offer, codec_csv, extra_args);
}

pub fn mediaNegotiateJoined(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8, action: PreparedMediaNegotiation.Action, codec_csv: []const u8, extra_args: []const []const u8) !void {
    if (self.mediaChannelRetiring(id, channel))
        return self.failReply(conn, "MEDIA", "TEMPORARILY_UNAVAILABLE", "Media departure is pending; retry negotiation after cleanup");
    try requireMediaCaller(self, id, conn, channel);
    const negotiation = PreparedMediaNegotiation.prepare(self, id, conn, channel, action, codec_csv, extra_args) catch |err| switch (err) {
        error.NoCodecs => return self.failReply(conn, "MEDIA", "NO_CODECS", "Offer at least one codec: cadencevox,cadencevis,raw"),
        error.NoOffer => return self.failReply(conn, "MEDIA", "NO_OFFER", "No active call profile; send MEDIA OFFER first"),
        error.NoCommonCodec => return self.failReply(conn, "MEDIA", "NO_COMMON_CODEC", "No codec in common with the SFU"),
        error.BadFingerprint => return self.failReply(conn, "MEDIA", "BAD_FINGERPRINT", "Malformed fingerprint (expected fingerprint=sha-256:<colon-hex>)"),
        error.DtlsUnavailable => return self.failReply(conn, "MEDIA", "DTLS_UNAVAILABLE", "DTLS-SRTP keying is not enabled on this server"),
        else => return err,
    };
    const turn = MediaAuthorityTurn.require(self, id, conn, if (action == .offer) .offer else .answer, channel) catch |err| switch (err) {
        error.BadState => return self.failReply(conn, "MEDIA", "TEMPORARILY_UNAVAILABLE", "Media signaling state is not ready; retry"),
    };
    const owner = self.media_routing_owner orelse return self.failReply(conn, "MEDIA", "TRANSPORT_UNAVAILABLE", "Media transport is unavailable");
    var candidate: ?PreparedMediaOfferCommand = PreparedMediaOfferCommand.prepare(turn, mediaRoutingBacking(owner).domain, negotiation) catch |err| switch (err) {
        error.NoTransportSelected, error.BrowserTransportUnroutable => null,
        error.BadState => return self.failReply(conn, "MEDIA", "SECURE_SIGNALING_REQUIRED", "Endpoint credentials require a live protected signaling connection"),
        error.DtlsUnavailable => return self.failReply(conn, "MEDIA", "DTLS_UNAVAILABLE", "DTLS-SRTP keying is not enabled on this server"),
        error.ParticipantCapacityExceeded => return self.failReply(conn, "MEDIA", "CALL_FULL", "Media call has reached participant capacity"),
        error.Busy, error.StaleCandidate, error.Closing, error.EndpointUnavailable, error.PublisherCollision, error.InvalidProfile => return self.failReply(conn, "MEDIA", "TEMPORARILY_UNAVAILABLE", "Media negotiation could not complete; retry"),
        else => return err,
    };
    if (candidate) |*plan| {
        defer plan.deinit();
        plan.domain.withLocked(plan, PreparedMediaOfferCommand.publishLocked) catch |err| switch (err) {
            error.ParticipantCapacityExceeded => return self.failReply(conn, "MEDIA", "CALL_FULL", "Media call has reached participant capacity"),
            error.Busy, error.StaleCandidate, error.Closing, error.EndpointUnavailable, error.PublisherCollision, error.InvalidProfile, error.BadState => return self.failReply(conn, "MEDIA", "TEMPORARILY_UNAVAILABLE", "Media negotiation could not complete; retry"),
            else => return err,
        };
    } else {
        // Public-only negotiation creates neither an empty offer nor a
        // credential. Its Room profile and complete reply still join once.
        var plan = PreparedPublicMediaNegotiation.prepare(turn, mediaRoutingBacking(owner).domain, negotiation) catch |err| switch (err) {
            error.ParticipantCapacityExceeded => return self.failReply(conn, "MEDIA", "CALL_FULL", "Media call has reached participant capacity"),
            error.Busy, error.StaleCandidate, error.Closing, error.EndpointUnavailable, error.PublisherCollision, error.InvalidProfile, error.BadState => return self.failReply(conn, "MEDIA", "TEMPORARILY_UNAVAILABLE", "Media negotiation could not complete; retry"),
            else => return err,
        };
        defer plan.deinit();
        plan.domain.withLocked(&plan, PreparedPublicMediaNegotiation.publishLocked) catch |err| switch (err) {
            error.ParticipantCapacityExceeded => return self.failReply(conn, "MEDIA", "CALL_FULL", "Media call has reached participant capacity"),
            error.Busy, error.StaleCandidate, error.Closing, error.EndpointUnavailable, error.PublisherCollision, error.InvalidProfile, error.BadState => return self.failReply(conn, "MEDIA", "TEMPORARILY_UNAVAILABLE", "Media negotiation could not complete; retry"),
            else => return err,
        };
    }
    // Accepted issuer bytes already have protected SendQ custody. Subsequent
    // channel events use the existing Event Spine and never a label capture.
    conn.reply_capture = null;
    try publishMediaCaps(self, channel, conn.session.displayName(), negotiation.offered.slice(), negotiation.offered.fec);
    if (action == .offer) {
        var detail_buf: [256]u8 = undefined;
        const detail = formatMediaCodecDetail(&detail_buf, negotiation.agreed.slice(), negotiation.agreed.fec) orelse return error.OutputTooSmall;
        try self.publishMediaEvent("PROFILE", channel, conn.session.displayName(), detail);
    }
}

pub fn provisionMediaTransports(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8, participant_codecs: []const sdp.Codec, dtls_mode: bool, extra_args: []const []const u8) !void {
    try requireMediaCaller(self, id, conn, channel);
    const nick = conn.session.displayName();
    const want_webrtc = dtls_mode or isWebrtcTransport(extra_args);

    // Prefer the STUN-discovered reflexive candidate over the static host.
    var host_buf: [16]u8 = undefined;
    const cand_host = self.media_plane.candidateIp(&host_buf) orelse self.config.media_host;
    const host_loopback = mediaHostIsLoopback(cand_host);

    // Browser WebSocket clients: the primary media plane is MACKEY + binary
    // Cadence frames over the authenticated WS (`ws_media_relay`). Those
    // frames carry client-held E2EE ciphertext the daemon cannot decrypt, so
    // they are never rewrapped onto the native Cadence UDP or WebRTC RTP legs
    // (see `handleWsMediaDatagram`). Advertising NATIVE/TRANSPORT with the
    // default loopback `media_host` (no STUN) is actively misleading — the
    // browser cannot use raw Cadence UDP, and a 127.0.0.1 ICE candidate is
    // unroutable from a remote peer.
    //
    // Policy for WS connections:
    //   - never advertise NATIVE (browser path is not the native UDP leg)
    //   - advertise TRANSPORT only when the client explicitly requested
    //     WebRTC/DTLS AND the candidate host is not loopback
    //   - bridge-register only when a UDP leg was actually provisioned
    // Non-WS (native IRC) clients keep the historical TRANSPORT+NATIVE path.
    const is_ws = conn.ws != null;
    const advertise_transport = if (is_ws) want_webrtc and !host_loopback else true;
    const advertise_native = !is_ws;

    // Allocate this participant's ICE endpoint and advertise the server
    // transport (ufrag/pwd + media candidate) so the client can run STUN to
    // the SFU. OFFER and ANSWER both call this: negotiation is useless if
    // the answerer never receives reachable transport credentials.
    if (advertise_transport) {
        if (self.media_plane.allocate(channel, nick)) |creds| {
            var tbuf: [400]u8 = undefined;
            if (dtls_mode) {
                // RFC 8122: advertise the server's DTLS certificate fingerprint +
                // setup=passive (Onyx Server is the DTLS server) INSTEAD of the SDES
                // group key. The peer's offered fingerprint was already stored
                // (fail-closed) above, so the handshake fails closed on a cert
                // mismatch. `dtls_mode` implies `dtlsFingerprint` is non-null.
                var fp_buf: [128]u8 = undefined;
                const server_fp = self.media_plane.dtlsFingerprint(&fp_buf) orelse "";
                const detail = std.fmt.bufPrint(&tbuf, "ufrag={s} pwd={s} candidate={s}:{d} fingerprint={s} setup=passive", .{
                    creds.ufragSlice(), creds.pwdSlice(), cand_host, self.media_plane.port, server_fp,
                }) catch return;
                try self.sendMediaEventReply(conn, "TRANSPORT", channel, detail);
            } else {
                // Legacy SDES path (byte-identical to pre-Increment-3): ship the
                // per-call SRTP group key, base64'd, over the TLS IRC link.
                const gk = self.media_plane.groupKey(channel) orelse return;
                var gk_b64: [std.base64.standard.Encoder.calcSize(gk.len)]u8 = undefined;
                const srtp_b64 = std.base64.standard.Encoder.encode(&gk_b64, &gk);
                const detail = std.fmt.bufPrint(&tbuf, "ufrag={s} pwd={s} candidate={s}:{d} srtp={s}", .{
                    creds.ufragSlice(), creds.pwdSlice(), cand_host, self.media_plane.port, srtp_b64,
                }) catch return;
                try self.sendMediaEventReply(conn, "TRANSPORT", channel, detail);
            }
        }
    }

    // Native transport (our own CadenceVox/CadenceVis codec leg): register this
    // participant for the channel's native call and advertise the candidate +
    // the stream_id the client must stamp into its cadence frames. Independent
    // of the WebRTC plane above; best-effort (media is optional). Skipped for
    // WebSocket clients — their media plane is MACKEY + binary WS frames.
    const stream_id = nativeStreamId(self, channel, nick);
    if (advertise_native and self.native_media.port != 0) {
        self.native_media.register(channel, nick, .voice, stream_id, .{}) catch {};
        var nbuf: [256]u8 = undefined;
        const mac_token = if (self.config.native_media_require_mac) " mac=hmac-sha256-128" else "";
        // Advertise the STUN-discovered reflexive candidate (the public NAT
        // address), falling back to the configured host — same as the WebRTC
        // plane above. The native UDP socket sits behind the same NAT as the
        // WebRTC socket, so the reflexive IP is identical; without this a
        // remote native client would be told 127.0.0.1 and never reach the SFU.
        const detail = std.fmt.bufPrint(&nbuf, "candidate={s}:{d} stream={d} codec=CadenceVox/CadenceVis{s}", .{
            cand_host, self.native_media.port, stream_id, mac_token,
        }) catch return;
        try self.sendMediaEventReply(conn, "NATIVE", channel, detail);
    }

    // Record this participant's leg in the per-channel cross-leg bridge only
    // when they actually sit on a UDP leg. The bridge lets a native participant
    // and an opt-in-WebRTC participant in the same call hear each other
    // (rewrap only, never transcode). A pure WS browser is on neither leg.
    if (advertise_transport or advertise_native) {
        const leg: media_bridge_mod.Leg = if (want_webrtc and advertise_transport) .webrtc else .native;
        bridgeRegister(self, channel, nick, leg, stream_id, participant_codecs);
    }
}

/// True when an advertised media candidate host is loopback/unroutable from
/// a remote peer. Used to suppress TRANSPORT/NATIVE replies to browser WS
/// clients so they do not chase a 127.0.0.1 ICE path.
pub fn mediaHostIsLoopback(host: []const u8) bool {
    if (host.len == 0) return true;
    if (std.ascii.eqlIgnoreCase(host, "localhost")) return true;
    if (std.mem.eql(u8, host, "::1")) return true;
    // IPv4 loopback 127.0.0.0/8 (covers 127.0.0.1 and the whole block).
    if (std.mem.startsWith(u8, host, "127.")) return true;
    return false;
}

/// True when the OFFER opts into the WebRTC leg via a `transport=webrtc`
/// token (or a bare `webrtc` token); anything else means native. A DTLS-SRTP
/// request always implies the WebRTC leg.
pub fn isWebrtcTransport(args: []const []const u8) bool {
    for (args) |a| {
        const v = if (std.mem.startsWith(u8, a, "transport=")) a["transport=".len..] else a;
        if (std.ascii.eqlIgnoreCase(v, "webrtc")) return true;
    }
    return false;
}

/// Register (or update) a participant's leg in the channel's bridge roster.
pub fn bridgeRegister(self: anytype, channel: []const u8, id: []const u8, leg: media_bridge_mod.Leg, stream_id: u32, codecs: []const sdp.Codec) void {
    lockSpin(&self.media_bridges_mu);
    defer self.media_bridges_mu.unlock();
    const gop = self.media_bridges.getOrPut(self.allocator, channel) catch return;
    if (!gop.found_existing) {
        const key = self.allocator.dupe(u8, channel) catch {
            _ = self.media_bridges.remove(channel);
            return;
        };
        gop.key_ptr.* = key;
        gop.value_ptr.* = Bridge.init();
    }
    var member = media_bridge_mod.Member{ .leg = leg, .stream_id = stream_id, .ssrc = stream_id };
    var codec_buf: [media_bridge_mod.max_member_codecs]media_bridge_mod.Codec = undefined;
    member.setCodecs(bridgeCodecsFromSdp(&codec_buf, codecs));
    gop.value_ptr.register(id, member) catch {};
}

/// Remove a participant from the channel's bridge; drop the channel once empty.
pub fn bridgeUnregister(self: anytype, channel: []const u8, id: []const u8) void {
    lockSpin(&self.media_bridges_mu);
    defer self.media_bridges_mu.unlock();
    const br = self.media_bridges.getPtr(channel) orelse return;
    _ = br.unregister(id);
    if (br.count() != 0) return;
    const key = self.media_bridges.getKey(channel).?;
    _ = self.media_bridges.remove(channel);
    self.allocator.free(key);
}

/// Per-(channel,participant) cadence stream id advertised to the native client;
/// it stamps this into every cadence frame it publishes so the SFU can map a
/// frame back to its publisher. Keyed by the per-process `native_stream_key`
/// (a secret PRF), so the id is UNGUESSABLE without that secret: it doubles as
/// a capability token delivered over the TLS IRC channel, preventing an
/// attacker who knows the public (channel, nick) from precomputing a victim's
/// stream id and hijacking/injecting on the native-media UDP port. Stable per
/// (channel,nick) for the process lifetime so re-JOIN is idempotent. Never 0.
pub fn nativeStreamId(self: anytype, channel: []const u8, nick: []const u8) u32 {
    return nativeStreamIdKeyed(&self.native_stream_key, channel, nick);
}

/// Pure keyed derivation behind `nativeStreamId` (HMAC-SHA256 over
/// `channel ":" nick` under `key`, low 32 bits). Factored out so it is unit
/// testable without constructing a full server.
pub fn nativeStreamIdKeyed(key: *const [16]u8, channel: []const u8, nick: []const u8) u32 {
    const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
    var mac = HmacSha256.init(key);
    mac.update(channel);
    mac.update(":");
    mac.update(nick);
    var out: [HmacSha256.mac_length]u8 = undefined;
    mac.final(&out);
    const v = std.mem.readInt(u32, out[0..4], .little);
    return if (v == 0) 1 else v;
}

/// `MEDIA ANSWER <#chan> <codec[,codec...]>` — a later participant reconciles
/// their codec capabilities against the call's active profile (set by OFFER).
/// Replies with the intersection so everyone converges on a shared media set.
/// A DTLS-SRTP answerer may carry its own `fingerprint=sha-256:<hex>`; it is
/// validated (fail-closed) and stored so the answerer's DTLS leg fails closed
/// on a certificate mismatch, exactly as the OFFER path.
pub fn mediaAnswer(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8, codec_csv: []const u8, extra_args: []const []const u8) !void {
    try mediaNegotiateJoined(self, id, conn, channel, .answer, codec_csv, extra_args);
}

/// `MEDIA STATS <#chan>` — per-participant transport state: ICE status and
/// relayed packet/byte counts, terminated by an end line.
pub fn mediaStats(self: anytype, conn: *ConnState, channel: []const u8) !void {
    var buf_stats: [64]media_plane_mod.MediaTransport.ParticipantStat = undefined;
    const n = self.media_plane.statsForChannel(channel, &buf_stats);
    for (buf_stats[0..n]) |s| {
        var buf: [default_reply_bytes]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "{s} leg=webrtc ice={s} ssrc={x} rx_pkts={d} rx_bytes={d}", .{
            s.name(), if (s.connected) "connected" else "pending", s.ssrc, s.rx_packets, s.rx_bytes,
        }) catch continue;
        try self.sendMediaEventReply(conn, "STATS", channel, detail);
    }
    // Native leg (our own CadenceVox/CadenceVis codec) stats.
    // `stream_id` is a secret per-(channel,participant) UDP capability token;
    // only reveal it to its own participant or a server operator.
    var native_stats: [native_media_mod.max_call_participants]native_media_mod.NativeMediaTransport.Stat = undefined;
    const nn = self.native_media.statsForChannel(channel, &native_stats);
    const viewer_nick = conn.session.displayName();
    const viewer_oper = conn.session.isOper();
    for (native_stats[0..nn]) |s| {
        var buf: [default_reply_bytes]u8 = undefined;
        const reveal_stream = viewer_oper or std.ascii.eqlIgnoreCase(s.name(), viewer_nick);
        const detail = if (reveal_stream)
            std.fmt.bufPrint(&buf, "{s} leg=native stream={d} rx_pkts={d} rx_bytes={d}", .{
                s.name(), s.stream_id, s.rx_packets, s.rx_bytes,
            }) catch continue
        else
            std.fmt.bufPrint(&buf, "{s} leg=native rx_pkts={d} rx_bytes={d}", .{
                s.name(), s.rx_packets, s.rx_bytes,
            }) catch continue;
        try self.sendMediaEventReply(conn, "STATS", channel, detail);
    }
    var end_buf: [default_reply_bytes]u8 = undefined;
    const end = std.fmt.bufPrint(&end_buf, "count={d}", .{n + nn}) catch return;
    try self.sendMediaEventReply(conn, "STATS-END", channel, end);
}

/// `MEDIA QUALITY <#chan>` — one latest sample per current member who has
/// reported. Loss, RTT, chosen spatial layer, and target bitrate only.
/// Ice credentials, SRTP keys, and any other keying material are not fields
/// of the sample and are not copied into the reply.
pub fn mediaQuality(self: anytype, conn: *ConnState, channel: []const u8) !void {
    var emitted: usize = 0;
    for (self.media_rooms.roster(channel)) |p| {
        const sample = self.media_rooms.qualityOf(channel, p.id.slice()) orelse continue;
        var buf: [default_reply_bytes]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "{s} loss={d} rtt={d} spatial={d} bitrate={d}", .{
            p.id.slice(),
            sample.loss_pct,
            sample.rtt_ms,
            sample.spatial,
            sample.bitrate_kbps,
        }) catch continue;
        try self.sendMediaEventReply(conn, "QUALITY", channel, detail);
        emitted += 1;
    }
    var end_buf: [64]u8 = undefined;
    const end = std.fmt.bufPrint(&end_buf, "count={d}", .{emitted}) catch return;
    try self.sendMediaEventReply(conn, "QUALITY-END", channel, end);
}

/// `MEDIA QUEUE <#chan>` — raised-hand order, head first. Positions are not
/// an input, and the reply is only the order the room can read.
pub fn mediaQueue(self: anytype, conn: *ConnState, channel: []const u8) !void {
    var nicks: [media_room.max_participants][]const u8 = undefined;
    const n = self.media_rooms.copySpeakQueue(channel, &nicks);
    for (nicks[0..n], 0..) |speaker, i| {
        var buf: [default_reply_bytes]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "{d} {s}", .{ i, speaker }) catch continue;
        try self.sendMediaEventReply(conn, "QUEUE", channel, detail);
    }
    var end_buf: [64]u8 = undefined;
    const end = std.fmt.bufPrint(&end_buf, "count={d}", .{n}) catch return;
    try self.sendMediaEventReply(conn, "QUEUE-END", channel, end);
}

pub fn mediaRoster(self: anytype, conn: *ConnState, channel: []const u8) !void {
    const call_id: ?media_routing.CallId = if (self.media_routing_owner) |owner| blk: {
        const domain = mediaRoutingBacking(owner).domain;
        const Lookup = struct {
            domain: *media_routing.Domain,
            channel: []const u8,
            fn run(scope: *media_routing.Locked, ctx: @This()) !?media_routing.CallId {
                return ctx.domain.callForChannelLocked(scope, ctx.channel);
            }
        };
        break :blk domain.withLocked(Lookup{ .domain = domain, .channel = channel }, Lookup.run) catch null;
    } else null;
    for (self.media_rooms.roster(channel)) |p| {
        var kinds_buf: [32]u8 = undefined;
        var n: usize = 0;
        inline for (.{ media_room.MediaKind.voice, .video, .screen }) |k| {
            if (p.joined.contains(k)) {
                const name = media_room.kindName(k);
                const mark: []const u8 = if (p.muted.contains(k)) "-" else if (p.speaking.contains(k)) "*" else "";
                if (n != 0 and n < kinds_buf.len) {
                    kinds_buf[n] = ',';
                    n += 1;
                }
                for (mark) |c| {
                    if (n < kinds_buf.len) {
                        kinds_buf[n] = c;
                        n += 1;
                    }
                }
                if (n + name.len <= kinds_buf.len) {
                    @memcpy(kinds_buf[n .. n + name.len], name);
                    n += name.len;
                }
            }
        }
        const breakout = self.media_rooms.breakoutOf(channel, p.id.slice());
        const pos = self.media_rooms.positionOf(channel, p.id.slice());
        const hand: []const u8 = if (self.media_rooms.handRaised(channel, p.id.slice())) "hand" else "-";
        var buf: [default_reply_bytes]u8 = undefined;
        const consent: u8 = if (self.media_rooms.hasConsent(channel, p.id.slice())) 1 else 0;
        const detail = if (self.media_rooms.rosterProfileOf(channel, call_id, p.id.slice())) |prof| blk: {
            var caps_buf: [256]u8 = undefined;
            const caps = formatMediaCodecDetail(&caps_buf, prof.slice(), prof.fec) orelse break :blk std.fmt.bufPrint(&buf, "{s} {s} {s} {d} {d} {s} consent={d}", .{ p.id.slice(), kinds_buf[0..n], breakout, pos.x, pos.y, hand, consent }) catch continue;
            break :blk std.fmt.bufPrint(&buf, "{s} {s} {s} {d} {d} {s} {s} consent={d}", .{ p.id.slice(), kinds_buf[0..n], breakout, pos.x, pos.y, hand, caps, consent }) catch continue;
        } else std.fmt.bufPrint(&buf, "{s} {s} {s} {d} {d} {s} consent={d}", .{ p.id.slice(), kinds_buf[0..n], breakout, pos.x, pos.y, hand, consent }) catch continue;
        try self.sendMediaEventReply(conn, "ROSTER", channel, detail);
    }
    var end_buf: [default_reply_bytes]u8 = undefined;
    const end = std.fmt.bufPrint(&end_buf, "count={d}", .{self.media_rooms.roster(channel).len}) catch return;
    try self.sendMediaEventReply(conn, "ROSTER-END", channel, end);
}

test "parseCodecCsv: English only; codecTagName emits English" {
    var out: [8]sdp.Codec = undefined;
    var n = parseCodecCsv(&out, "cadencevox,cadencevis,raw");
    try std.testing.expectEqual(@as(usize, 3), n);
    try std.testing.expectEqual(sdp.CodecTag.cadencevox, out[0].tag);
    try std.testing.expectEqual(sdp.CodecTag.cadencevis, out[1].tag);
    try std.testing.expectEqual(sdp.CodecTag.raw, out[2].tag);
    // Japanese aliases are rejected.
    n = parseCodecCsv(&out, "kaguravox,kaguravis");
    try std.testing.expectEqual(@as(usize, 0), n);
    n = parseCodecCsv(&out, "CADENCEVOX");
    try std.testing.expectEqual(@as(usize, 1), n);
    try std.testing.expectEqualStrings("cadencevox", codecTagName(.cadencevox));
    try std.testing.expectEqualStrings("cadencevis", codecTagName(.cadencevis));
    try std.testing.expectEqualStrings("raw", codecTagName(.raw));
}

test "parseOfferedFingerprint: none / malformed / ok" {
    // No fingerprint token → legacy path.
    try std.testing.expect(parseOfferedFingerprint(&.{ "transport=webrtc", "setup=active" }) == .none);
    try std.testing.expect(parseOfferedFingerprint(&.{}) == .none);

    // Well-formed sha-256 token → ok, decoded to the raw digest.
    var fpbuf: [128]u8 = undefined;
    const line = try dtls_fingerprint_mod.format(.sha256, "some cert der", &fpbuf);
    const hex = line["sha-256 ".len..];
    var tokbuf: [160]u8 = undefined;
    const tok = try std.fmt.bufPrint(&tokbuf, "fingerprint=sha-256:{s}", .{hex});
    const ok = parseOfferedFingerprint(&.{ "transport=webrtc", tok });
    try std.testing.expect(ok == .ok);
    var expect: [dtls_peer_verify_mod.digest_len]u8 = undefined;
    _ = try dtls_fingerprint_mod.decodeDigest(.sha256, hex, &expect);
    try std.testing.expectEqualSlices(u8, &expect, &ok.ok);

    // Malformed variants → .malformed (never ignored, never a trap).
    try std.testing.expect(parseOfferedFingerprint(&.{"fingerprint=sha-256"}) == .malformed); // no colon
    try std.testing.expect(parseOfferedFingerprint(&.{"fingerprint=sha-1:00:11"}) == .malformed); // unsupported alg
    try std.testing.expect(parseOfferedFingerprint(&.{"fingerprint=sha-256:00:11:22"}) == .malformed); // short hex
    try std.testing.expect(parseOfferedFingerprint(&.{"fingerprint="}) == .malformed); // empty value
}

test "mediaHostIsLoopback covers loopback and rejects routable hosts" {
    try std.testing.expect(mediaHostIsLoopback("127.0.0.1"));
    try std.testing.expect(mediaHostIsLoopback("127.1.2.3"));
    try std.testing.expect(mediaHostIsLoopback("::1"));
    try std.testing.expect(mediaHostIsLoopback("localhost"));
    try std.testing.expect(mediaHostIsLoopback("LOCALHOST"));
    try std.testing.expect(mediaHostIsLoopback(""));
    try std.testing.expect(!mediaHostIsLoopback("203.0.113.5"));
    try std.testing.expect(!mediaHostIsLoopback("stun.example.net"));
    try std.testing.expect(!mediaHostIsLoopback("10.0.0.1"));
}

test "native stream id is keyed, stable per key, and unguessable across keys" {
    const key_a = @as([16]u8, @splat(0xA1));
    const key_b = @as([16]u8, @splat(0xB2));
    // Stable per (key, channel, nick): re-JOIN must reproduce the same id.
    const a1 = nativeStreamIdKeyed(&key_a, "#chan", "alice");
    try std.testing.expectEqual(a1, nativeStreamIdKeyed(&key_a, "#chan", "alice"));
    // A different secret yields a different id, so the public (channel, nick)
    // does not reveal the id without the per-process key.
    try std.testing.expect(a1 != nativeStreamIdKeyed(&key_b, "#chan", "alice"));
    // Distinct participants get distinct ids; never 0.
    try std.testing.expect(a1 != nativeStreamIdKeyed(&key_a, "#chan", "bob"));
    try std.testing.expect(a1 != 0);
}
