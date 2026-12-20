// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared server integration test harnesses, fixtures, TLS/cloak/retirement helpers
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const LinuxServer = server_mod.LinuxServer;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const CompletionHandler = server_mod.CompletionHandler;
const Config = server_mod.Config;
const ConnState = server_mod.ConnState;
const Reactor = server_mod.Reactor;
const Server = server_mod.Server;
const ServerError = server_mod.ServerError;
const TestLiveUpgradeCapture = server_mod.TestLiveUpgradeCapture;
const WsState = server_mod.WsState;
const akick_checkpoint = server_mod.akick_checkpoint;
const appendCurrentMandatoryUpgradeStateForTest = server_mod.appendCurrentMandatoryUpgradeStateForTest;
const appendSecuredToConn = server_mod.appendSecuredToConn;
const attachment_delivery_spool = server_mod.attachment_delivery_spool;
const bindSocket = server_mod.bindSocket;
const bot_grant_snapshot = server_mod.bot_grant_snapshot;
const builtin = server_mod.builtin;
const cadence_frame = server_mod.cadence_frame;
const challenge_mod = server_mod.challenge_mod;
const chghost = server_mod.chghost;
const clientPrefix = server_mod.clientPrefix;
const client_model = server_mod.client_model;
const cloak = server_mod.cloak;
const closeFd = server_mod.closeFd;
const closeListenerFd = server_mod.closeListenerFd;
const connSendBacklog = server_mod.connSendBacklog;
const connectLoopback = server_mod.connectLoopback;
const createListener = server_mod.createListener;
const createTestServer = server_mod.createTestServer;
const default_reply_bytes = server_mod.default_reply_bytes;
const dispatch = server_mod.dispatch;
const durable_credential_props = server_mod.durable_credential_props;
const e2ee_group_mesh_authority = server_mod.e2ee_group_mesh_authority;
const e2ee_policy = server_mod.e2ee_policy;
const ecdsa_p256 = server_mod.ecdsa_p256;
const entity_prop_event = server_mod.entity_prop_event;
const event_history_mod = server_mod.event_history_mod;
const event_spine = server_mod.event_spine;
const event_spine_replay_guard = server_mod.event_spine_replay_guard;
const expectContains = server_mod.expectContains;
const findTagValue = server_mod.findTagValue;
const helix_capsule = server_mod.helix_capsule;
const helix_live = server_mod.helix_live;
const host_presentation_snapshot = server_mod.host_presentation_snapshot;
const idFromToken = server_mod.idFromToken;
const invite = server_mod.invite;
const irc_line = server_mod.irc_line;
const ircx_prop_store = server_mod.ircx_prop_store;
const kick = server_mod.kick;
const ktls = server_mod.ktls;
const linux = server_mod.linux;
const list = server_mod.list;
const listenSocket = server_mod.listenSocket;
const lockSpin = server_mod.lockSpin;
const lotus = server_mod.lotus;
const mediaKindBit = server_mod.mediaKindBit;
const mediaRoutingBacking = server_mod.mediaRoutingBacking;
const media_plane_mod = server_mod.media_plane_mod;
const media_room = server_mod.media_room;
const media_routing = server_mod.media_routing;
const mesh_clock_mod = server_mod.mesh_clock_mod;
const mesh_clock_snapshot = server_mod.mesh_clock_snapshot;
const mesh_uid_alloc = server_mod.mesh_uid_alloc;
const message_relay = server_mod.message_relay;
const migration_relay = server_mod.migration_relay;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const native_media_mod = server_mod.native_media_mod;
const node_identity = server_mod.node_identity;
const operTestConfig = server_mod.operTestConfig;
const oper_event = server_mod.oper_event;
const oper_grant_snapshot = server_mod.oper_grant_snapshot;
const oper_mod = server_mod.oper_mod;
const os_runtime = server_mod.os_runtime;
const platform = server_mod.platform;
const posix = server_mod.posix;
const prop_checkpoint = server_mod.prop_checkpoint;
const reactor_backend = server_mod.reactor_backend;
const reactor_mod = server_mod.reactor_mod;
const readFd = server_mod.readFd;
const read_marker_store = server_mod.read_marker_store;
const relay_v2_event_log = server_mod.relay_v2_event_log;
const relay_v2_outbox = server_mod.relay_v2_outbox;
const relay_v2_replay_guard = server_mod.relay_v2_replay_guard;
const ringlane = server_mod.ringlane;
const s2s_link = server_mod.s2s_link;
const s2s_peer_mod = server_mod.s2s_peer_mod;
const saccess_checkpoint = server_mod.saccess_checkpoint;
const sasl = server_mod.sasl;
const saslPlainPrelude = server_mod.saslPlainPrelude;
const schedule_snapshot = server_mod.schedule_snapshot;
const search_index_mod = server_mod.search_index_mod;
const secured_s2s_link = server_mod.secured_s2s_link;
const sendq = server_mod.sendq;
const server_name = server_mod.server_name;
const services_mod = server_mod.services_mod;
const session_migrate = server_mod.session_migrate;
const session_reclaim_attachment = server_mod.session_reclaim_attachment;
const session_reclaim_mesh = server_mod.session_reclaim_mesh;
const session_replica_v2 = server_mod.session_replica_v2;
const session_resume_credential = server_mod.session_resume_credential;
const sessions_mod = server_mod.sessions_mod;
const setsockopt = server_mod.setsockopt;
const sleepOneMillis = server_mod.sleepOneMillis;
const socketPort = server_mod.socketPort;
const socketTcp = server_mod.socketTcp;
const test_oper_bindings = server_mod.test_oper_bindings;
const thread_snapshot = server_mod.thread_snapshot;
const tls_certs = server_mod.tls_certs;
const tls_conn = server_mod.tls_conn;
const tls_server = server_mod.tls_server;
const tls_snapshot = server_mod.tls_snapshot;
const tokenFromId = server_mod.tokenFromId;
const ward_checkpoint = server_mod.ward_checkpoint;
const warden = server_mod.warden;
const webpush_mod = server_mod.webpush_mod;
const websocket = server_mod.websocket;
const worldIdFromClient = server_mod.worldIdFromClient;
const world_model = server_mod.world_model;
const writeAllFd = server_mod.writeAllFd;
const wsAdmitsBinaryApplication = server_mod.wsAdmitsBinaryApplication;

pub const SessionReplayTestPair = struct {
    ida: node_identity.NodeIdentity,
    idb: node_identity.NodeIdentity,
    a: secured_s2s_link.SecuredLink,
    b: secured_s2s_link.SecuredLink,

    pub fn init(allocator: std.mem.Allocator) !SessionReplayTestPair {
        return initWithSeeds(allocator, 0x31, 0x32);
    }

    pub fn initWithSeeds(
        allocator: std.mem.Allocator,
        local_seed: u8,
        remote_seed: u8,
    ) !SessionReplayTestPair {
        return initWithSeedsAndNames(allocator, local_seed, remote_seed, "replay-a.test", "replay-b.test");
    }

    pub fn initWithSeedsAndNames(
        allocator: std.mem.Allocator,
        local_seed: u8,
        remote_seed: u8,
        name_a: []const u8,
        name_b: []const u8,
    ) !SessionReplayTestPair {
        return initWithSeedsNamesAndGroup(allocator, local_seed, remote_seed, name_a, name_b, false);
    }

    pub fn initWithSeedsNamesAndGroup(allocator: std.mem.Allocator, local_seed: u8, remote_seed: u8, name_a: []const u8, name_b: []const u8, group_transport: bool) !SessionReplayTestPair {
        var pair = try initUnpumpedWithSeedsNamesAndGroup(allocator, local_seed, remote_seed, name_a, name_b, group_transport);
        errdefer pair.deinit();
        pair.rebindIdentities();
        try pair.pump(allocator);
        try std.testing.expect(pair.a.established());
        try std.testing.expect(pair.b.established());
        try std.testing.expect(pair.a.supportsSessionReplicaV2());
        try std.testing.expect(pair.b.supportsSessionReplicaV2());
        return pair;
    }

    pub fn initUnpumpedWithSeedsNamesAndGroup(allocator: std.mem.Allocator, local_seed: u8, remote_seed: u8, name_a: []const u8, name_b: []const u8, group_transport: bool) !SessionReplayTestPair {
        return initUnpumpedWithSeedsNamesGroupAndNow(allocator, local_seed, remote_seed, name_a, name_b, group_transport, 20, 1000);
    }

    pub fn initUnpumpedWithSeedsNamesGroupAndNow(allocator: std.mem.Allocator, local_seed: u8, remote_seed: u8, name_a: []const u8, name_b: []const u8, group_transport: bool, base_now_ms: u64, ttl_ms: u64) !SessionReplayTestPair {
        var ida = try node_identity.fromSeed(
            @as([32]u8, @splat(local_seed)),
            "session-replay-test",
        );
        errdefer ida.deinit();
        var idb = try node_identity.fromSeed(
            @as([32]u8, @splat(remote_seed)),
            "session-replay-test",
        );
        errdefer idb.deinit();
        const pre_now = base_now_ms -| 10;
        const pre_a = try ida.signedPrekey(1, pre_now, ttl_ms, LinuxServer.s2s_bands, LinuxServer.s2s_features);
        const pre_b = try idb.signedPrekey(2, pre_now, ttl_ms, LinuxServer.s2s_bands, LinuxServer.s2s_features);
        var a = try secured_s2s_link.SecuredLink.init(.{
            .allocator = allocator,
            .role = .initiator,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = .{
                .realm = ida.realm,
                .supported_bands = LinuxServer.s2s_bands,
                .supported_features = LinuxServer.s2s_features,
                .mesh_pass = "session-replay-secret",
                .now_ms = base_now_ms,
            },
            .rng = std.testing.io,
            .server_name = name_a,
            .inner_config = .{ .session_group_inventory_enabled = group_transport },
        });
        errdefer a.deinit();
        var b = try secured_s2s_link.SecuredLink.init(.{
            .allocator = allocator,
            .role = .responder,
            .identity = &idb,
            .local_prekey = pre_b,
            .cfg = .{
                .realm = idb.realm,
                .supported_bands = LinuxServer.s2s_bands,
                .supported_features = LinuxServer.s2s_features,
                .mesh_pass = "",
                .now_ms = base_now_ms,
            },
            .rng = std.testing.io,
            .server_name = name_b,
            .inner_config = .{ .session_group_inventory_enabled = group_transport },
        });
        errdefer b.deinit();
        return SessionReplayTestPair{ .ida = ida, .idb = idb, .a = a, .b = b };
    }

    pub fn rebindLinkIdentity(link: *secured_s2s_link.SecuredLink, identity: *const node_identity.NodeIdentity) void {
        link.identity = identity;
        if (link.session) |*session| switch (session.inner) {
            .initiator => |*handshake| {
                handshake.local_node = &identity.sign_kp;
                if (handshake.local_pq_node != null) handshake.local_pq_node = &identity.pq_sign_kp;
                handshake.local_prekey_secret = if (link.ephemeral_kem) |ek| &ek.secret_key else &identity.kem_kp.secret_key;
            },
            .responder => |*handshake| {
                handshake.local_node = &identity.sign_kp;
                if (handshake.local_pq_node != null) handshake.local_pq_node = &identity.pq_sign_kp;
                handshake.local_prekey_secret = if (link.ephemeral_kem) |ek| &ek.secret_key else &identity.kem_kp.secret_key;
            },
        };
    }

    pub fn rebindIdentities(self: *SessionReplayTestPair) void {
        rebindLinkIdentity(&self.a, &self.ida);
        rebindLinkIdentity(&self.b, &self.idb);
    }

    pub fn pump(self: *SessionReplayTestPair, allocator: std.mem.Allocator) !void {
        var rounds: usize = 0;
        while (rounds < 64) : (rounds += 1) {
            if (self.a.outbound().len == 0 and self.b.outbound().len == 0) return;
            {
                const a_out = try allocator.dupe(u8, self.a.outbound());
                defer allocator.free(a_out);
                const b_out = try allocator.dupe(u8, self.b.outbound());
                defer allocator.free(b_out);
                self.a.clearOutbound();
                self.b.clearOutbound();
                if (a_out.len != 0) try self.b.feed(a_out, @as(u64, @intCast(rounds + 21)));
                if (b_out.len != 0) try self.a.feed(b_out, @as(u64, @intCast(rounds + 21)));
            }
        }
        return error.TestUnexpectedResult;
    }

    pub fn deinit(self: *SessionReplayTestPair) void {
        self.a.deinit();
        self.b.deinit();
        // Link deinit unmaps the shared identity signing page. Drop the
        // dangling pointer so the identity wipe does not unmap it again.
        self.ida.sign_kp.secret_key.page = null;
        self.idb.sign_kp.secret_key.page = null;
        self.ida.deinit();
        self.idb.deinit();
    }
};

pub fn pumpSecuredTestLinks(
    allocator: std.mem.Allocator,
    a: *secured_s2s_link.SecuredLink,
    b: *secured_s2s_link.SecuredLink,
) !void {
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        if (a.outbound().len == 0 and b.outbound().len == 0) return;
        const a_out = try allocator.dupe(u8, a.outbound());
        defer allocator.free(a_out);
        const b_out = try allocator.dupe(u8, b.outbound());
        defer allocator.free(b_out);
        a.clearOutbound();
        b.clearOutbound();
        if (a_out.len != 0) try b.feed(a_out, @as(u64, @intCast(rounds + 21)));
        if (b_out.len != 0) try a.feed(b_out, @as(u64, @intCast(rounds + 21)));
    }
    return error.TestUnexpectedResult;
}

pub fn copyTestSendQ(allocator: std.mem.Allocator, conn: *const ConnState) ![]u8 {
    const inline_bytes = conn.send_buf[conn.send_offset..conn.send_len];
    const total = try std.math.add(usize, inline_bytes.len, conn.send_overflow.items.len);
    const out = try allocator.alloc(u8, total);
    @memcpy(out[0..inline_bytes.len], inline_bytes);
    @memcpy(out[inline_bytes.len..], conn.send_overflow.items);
    return out;
}

/// A live secured peer may already have paged whole records into its socket
/// SendQ while later ciphertext remains owned by SecuredLink. Reconstruct the
/// stream in transport order: queued prefix first, then the link's unsent tail.
pub fn copySecuredConnOutputInWireOrder(
    allocator: std.mem.Allocator,
    conn: *const ConnState,
    link: *const secured_s2s_link.SecuredLink,
) ![]u8 {
    const queued = try copyTestSendQ(allocator, conn);
    defer allocator.free(queued);
    const pending = link.outbound();
    const total = try std.math.add(usize, queued.len, pending.len);
    const out = try allocator.alloc(u8, total);
    @memcpy(out[0..queued.len], queued);
    @memcpy(out[queued.len..], pending);
    return out;
}

/// Count the complete AEAD records in a captured secured-link stream. This
/// catches partial SendQ tails as well as missing bytes between the queued and
/// still-link-owned portions of the stream.
pub fn countCompleteSecuredRecords(wire: []const u8) !u64 {
    var offset: usize = 0;
    var count: u64 = 0;
    while (offset < wire.len) {
        try std.testing.expect(wire.len - offset >= 4);
        const body_len = std.mem.readInt(u32, wire[offset..][0..4], .little);
        try std.testing.expect(body_len >= 16);
        const record_len = try std.math.add(usize, 4, @as(usize, @intCast(body_len)));
        try std.testing.expect(record_len <= wire.len - offset);
        offset += record_len;
        count += 1;
    }
    return count;
}

pub fn resetTestSendQ(conn: *ConnState) void {
    conn.send_len = 0;
    conn.send_offset = 0;
    if (conn.send_overflow.items.len != 0) conn.send_overflow.clearRetainingCapacity();
}

pub fn gapA11HoldOtherCadences(server: *Server) void {
    const held = server.nowMs() + 3_600_000;
    server.last_oper_grant_refresh_ms = held;
    server.last_session_replica_refresh_ms = held;
    server.last_session_attachment_lease_refresh_ms = held;
    server.last_peer_rtt_probe_ms = held;
}

pub fn gapA11QueuedWire(allocator: std.mem.Allocator, conn: *const ConnState) ![]u8 {
    const inline_bytes = conn.send_buf[conn.send_offset..conn.send_len];
    const out = try allocator.alloc(u8, inline_bytes.len + conn.send_overflow.items.len);
    @memcpy(out[0..inline_bytes.len], inline_bytes);
    @memcpy(out[inline_bytes.len..], conn.send_overflow.items);
    return out;
}

pub fn gapA11ClearQueued(conn: *ConnState) void {
    conn.send_len = 0;
    conn.send_offset = 0;
    conn.send_overflow.clearRetainingCapacity();
}

pub fn gapA11RosterHas(members: []const s2s_peer_mod.MemberInfo, nick: []const u8) bool {
    for (members) |member| {
        if (std.mem.eql(u8, member.nick, nick)) return true;
    }
    return false;
}

pub fn m02QueuedLen(conn: *const ConnState) usize {
    return (conn.send_len - conn.send_offset) + conn.send_overflow.items.len;
}

pub const GapA3Roster = struct {
    peer: s2s_peer_mod.S2sPeer,
    state: *s2s_peer_mod.ChannelCrdt,

    pub fn deinit(self: *@This()) void {
        self.peer.deinit();
        self.state.deinit();
        std.testing.allocator.destroy(self.state);
    }
};

/// Handshake a secured SESSION_REPLICA_V2 link and apply one MEMBERSHIP through
/// `server.residenceVerifier`. `prime_node == 0` starts from an empty roster.
/// A non-zero prime is the Helix-restored holder already on this link: the
/// new frame still arrives through `sendMembership`, and trust is the verifier's.
pub fn gapA3Exchange(
    server: *LinuxServer,
    now_ms: *u64,
    sender_seed: [sign_mod.seed_len]u8,
    observer_seed: [sign_mod.seed_len]u8,
    channel: []const u8,
    nick: []const u8,
    account: []const u8,
    hlc: u64,
    prime_node: u64,
    prime_hlc: u64,
    prime_account: []const u8,
    prime_trusted: bool,
) !GapA3Roster {
    const allocator = std.testing.allocator;
    var sender_kp = try sign_mod.KeyPair.fromSeed(sender_seed);
    var observer_kp = try sign_mod.KeyPair.fromSeed(observer_seed);
    const sender_node = message_relay.originShortId(sender_kp.public_key);
    const observer_node = message_relay.originShortId(observer_kp.public_key);
    if (sender_node == 0 or observer_node == 0 or sender_node == observer_node) {
        sender_kp.deinit();
        observer_kp.deinit();
        return error.TestUnexpectedResult;
    }

    const sender_state = try allocator.create(s2s_peer_mod.ChannelCrdt);
    sender_state.* = s2s_peer_mod.ChannelCrdt.init(allocator, sender_node);
    const receiver_state = try allocator.create(s2s_peer_mod.ChannelCrdt);
    receiver_state.* = s2s_peer_mod.ChannelCrdt.init(allocator, observer_node);

    var sender = initServerTestPeer(sender_state, now_ms, sender_kp, observer_node, 1000, "a3-origin.test", true) catch |err| {
        sender_kp.deinit();
        observer_kp.deinit();
        sender_state.deinit();
        receiver_state.deinit();
        allocator.destroy(sender_state);
        allocator.destroy(receiver_state);
        return err;
    };
    var receiver = initServerTestPeer(receiver_state, now_ms, observer_kp, sender_node, 2000, "a3-obs.test", true) catch |err| {
        observer_kp.deinit();
        sender.deinit();
        sender_state.deinit();
        receiver_state.deinit();
        allocator.destroy(sender_state);
        allocator.destroy(receiver_state);
        return err;
    };

    var failed = true;
    defer {
        if (failed) {
            sender.deinit();
            receiver.deinit();
            sender_state.deinit();
            receiver_state.deinit();
            allocator.destroy(sender_state);
            allocator.destroy(receiver_state);
        }
    }

    receiver.setResidenceVerifier(server.residenceVerifier());
    var to_receiver = ServerPeerTestBuffer{};
    defer to_receiver.deinit();
    var to_sender = ServerPeerTestBuffer{};
    defer to_sender.deinit();
    try sender.startHandshake(to_receiver.sink());
    try receiver.startHandshake(to_sender.sink());
    try pumpServerTestPeers(&sender, &receiver, &to_receiver, &to_sender, now_ms.*, 0xA310);
    try std.testing.expect(receiver.supportsSessionReplicaV2());

    if (prime_node != 0) {
        const primed_at: i64 = @intCast(@min(now_ms.*, @as(u64, std.math.maxInt(i64))));
        _ = try receiver.routes.applyMembership(channel, nick, prime_node, 0, prime_hlc, true, .{
            .username = "u",
            .realname = "r",
            .host = "held.test",
            .account = prime_account,
            .account_trusted = prime_trusted,
        }, primed_at);
    }

    try sender.sendMembership(to_receiver.sink(), channel, nick, 0, hlc, true, .{
        .username = "u",
        .realname = "r",
        .host = "origin.test",
        .account = account,
    }, "");
    try pumpServerTestPeers(&sender, &receiver, &to_receiver, &to_sender, now_ms.*, 0xA311);
    // v2 links hold MEMBERSHIP until the daemon has committed this feed's
    // authority. The offers were already applied; this is that commit point.
    receiver.processDeferredResidenceFrames(now_ms.*);

    sender.deinit();
    sender_state.deinit();
    allocator.destroy(sender_state);
    failed = false;
    return .{ .peer = receiver, .state = receiver_state };
}

pub fn admitAndQuiesceSecuredFixtureForTest(server: *Server, id: client_model.ClientId, link: *secured_s2s_link.SecuredLink, remote: *secured_s2s_link.SecuredLink, remote_fd: linux.fd_t) !void {
    const previous = server_mod.current_reactor;
    server_mod.current_reactor = &server.reactors[id.shard];
    defer server_mod.current_reactor = previous;
    const conn = server.connFor(id) orelse return error.TestUnexpectedResult;
    try std.testing.expect(conn.s2s_secured == link and link.established());
    if (conn.s2s_semantic_admission == null) {
        server.world.lockWrite();
        {
            defer server.world.unlockWrite();
            try std.testing.expect(!server.resolveS2sCollision(conn, link.remoteName()));
            server.driveS2sSecured(conn, link, "");
        }
    }
    try std.testing.expect(server.canonicalMeshCaptureOwner(conn));
    const wire = try copySecuredConnOutputInWireOrder(server.allocator, conn, link);
    defer server.allocator.free(wire);
    if (wire.len != 0) {
        var socket = LiveClient{ .fd = remote_fd };
        var handler = CompletionHandler{ .server = server };
        var completions: [16]reactor_backend.CompletionBuffer = undefined;
        const deadline = platform.monotonicMillis() + 5_000;
        while (socket.written().len < wire.len or conn.send_armed) {
            if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
            server.world.lockWrite();
            {
                defer server.world.unlockWrite();
                _ = server.flushMeshBurstStage(conn);
                try server.armSendIfNeeded(conn);
            }
            _ = try server.rx().ring.submit();
            try server.rx().ring.reapCompletions(&completions, 0, &handler);
            if (handler.err) |err| return err;
            try socket.readAvailable();
            try std.testing.expect(socket.written().len <= wire.len);
            sleepOneMillis();
        }
        try std.testing.expectEqualSlices(u8, wire, socket.written());
        try remote.feed(socket.written(), @intCast(@max(@as(i64, 0), server.nowMs())));
    }
    try server.quiesceOwnedSocketIo();
    try std.testing.expect(server.ownedSocketIoQuiesced());
    try std.testing.expectEqual(@as(usize, 0), connSendBacklog(conn));
    try std.testing.expectEqual(@as(usize, 0), link.outbound().len);
}

/// Establish the real accepted-address/registration profile and complete its
/// native reply custody before a fixture seals the physical generation.
pub fn registerUpgradeSocketClientForTest(core: *Server, id: client_model.ClientId, remote_fd: linux.fd_t, nick: []const u8, user: []const u8, realname: []const u8) !void {
    const previous = server_mod.current_reactor;
    server_mod.current_reactor = &core.reactors[id.shard];
    defer server_mod.current_reactor = previous;
    const conn = core.connFor(id).?;
    conn.overflow_allocator = core.allocator;
    core.applyAcceptedAddress(conn, .{ .ipv4 = .{ 127, 0, 0, 1 } });
    var buffer: [512]u8 = undefined;
    core.world.lockWrite();
    {
        defer core.world.unlockWrite();
        try core.processLiveLine(id, conn, try std.fmt.bufPrint(&buffer, "NICK {s}", .{nick}));
        try core.processLiveLine(id, conn, try std.fmt.bufPrint(&buffer, "USER {s} 0 * :{s}", .{ user, realname }));
    }
    try std.testing.expect(conn.session.registered());
    try std.testing.expectEqualStrings(nick, conn.session.displayName());
    try std.testing.expectEqual(host_presentation_snapshot.Source.generated_address, conn.host_presentation.source);
    try PhysicalRelationCarryFixtureForTest.drainPhysicalOutput(core, id, remote_fd);
}

pub fn identifyUpgradeSocketClientForTest(core: *Server, id: client_model.ClientId, remote_fd: linux.fd_t, account: []const u8) !void {
    const previous = server_mod.current_reactor;
    server_mod.current_reactor = &core.reactors[id.shard];
    defer server_mod.current_reactor = previous;
    const conn = core.connFor(id).?;
    var buffer: [256]u8 = undefined;
    core.world.lockWrite();
    {
        defer core.world.unlockWrite();
        try core.processLiveLine(id, conn, try std.fmt.bufPrint(&buffer, "IDENTIFY {s} :{s}", .{ account, AccountCloakPolicyForTest.password }));
    }
    try std.testing.expect(!conn.closing);
    try std.testing.expect(std.ascii.eqlIgnoreCase(account, conn.session.account() orelse return error.TestUnexpectedResult));
    try expectContains(conn.send_buf[conn.send_offset..conn.send_len], "You are now identified as");
    try PhysicalRelationCarryFixtureForTest.drainPhysicalOutput(core, id, remote_fd);
}

/// Own genuine predecessor socket slots for codec-focused upgrade fixtures.
/// Their historical session/TLS/S2S images are authored separately by each test;
/// the physical relation always comes from actual full slab IDs and live FDs.
pub const UpgradePhysicalOwnersForTest = struct {
    source: *Server,
    ids: []client_model.ClientId,
    fds: []const linux.fd_t,

    pub fn init(a: std.mem.Allocator, fds: []const linux.fd_t) !@This() {
        return initConfigured(a, fds, .{ .host = "127.0.0.1", .port = 0 });
    }

    pub fn initConfigured(a: std.mem.Allocator, fds: []const linux.fd_t, config: Config) !@This() {
        const source = try createTestServer(a, config);
        errdefer {
            source.deinit();
            a.destroy(source);
        }
        const ids = try a.alloc(client_model.ClientId, fds.len);
        errdefer a.free(ids);
        for (ids) |*id| {
            const old = try source.reactors[0].clients.alloc(ConnState.init(-1));
            try std.testing.expect(source.reactors[0].clients.free(old));
            id.* = try source.reactors[0].clients.alloc(ConnState.init(-1));
            source.reactors[0].clients.get(id.*).?.token = try tokenFromId(id.*);
        }
        // Only the fully allocated fixture takes descriptor custody.
        for (ids, fds) |id, fd| source.reactors[0].clients.get(id).?.fd = fd;
        return .{ .source = source, .ids = ids, .fds = fds };
    }

    pub fn seal(self: *@This(), pieces: *std.ArrayList(helix_live.StatePiece), blobs: *std.ArrayList([]u8)) !void {
        self.source.world.lockWrite();
        defer self.source.world.unlockWrite();
        try self.source.sealPhysicalConnectionRelation(pieces, blobs, self.fds);
    }

    pub fn release(self: *@This()) void {
        for (self.ids) |id| self.source.reactors[0].clients.get(id).?.fd = -1;
    }

    pub fn deinit(self: *@This()) void {
        const a = self.source.allocator;
        self.source.deinit();
        a.destroy(self.source);
        a.free(self.ids);
    }
};

pub fn upgradePieceBytesForTest(
    pieces: []const helix_live.StatePiece,
    kind: helix_capsule.CapsuleKind,
) ?[]const u8 {
    for (pieces) |piece| if (piece.kind == kind) return piece.bytes;
    return null;
}

pub fn upgradeEventReplayBytesForTest(pieces: []const helix_live.StatePiece) ?[]const u8 {
    for (pieces) |piece| {
        if (piece.kind == .mesh_checkpoint and
            event_spine_replay_guard.isCheckpoint(piece.bytes)) return piece.bytes;
    }
    return null;
}

pub fn upgradeRelayReplayBytesForTest(pieces: []const helix_live.StatePiece) ?[]const u8 {
    for (pieces) |piece| {
        if (piece.kind == .mesh_checkpoint and
            relay_v2_replay_guard.isCheckpoint(piece.bytes)) return piece.bytes;
    }
    return null;
}

pub fn upgradeRelayOutboxBytesForTest(pieces: []const helix_live.StatePiece) ?[]const u8 {
    for (pieces) |piece| {
        if (piece.kind == .mesh_checkpoint and
            relay_v2_outbox.isCheckpoint(piece.bytes)) return piece.bytes;
    }
    return null;
}

pub fn upgradeRelayEventLogBytesForTest(pieces: []const helix_live.StatePiece) ?[]const u8 {
    for (pieces) |piece| {
        if (piece.kind == .mesh_checkpoint and
            relay_v2_event_log.isCheckpoint(piece.bytes)) return piece.bytes;
    }
    return null;
}

pub fn upgradeAttachmentDeliveryBytesForTest(pieces: []const helix_live.StatePiece) ?[]const u8 {
    for (pieces) |piece| {
        if (piece.kind == .mesh_checkpoint and
            attachment_delivery_spool.isCheckpoint(piece.bytes)) return piece.bytes;
    }
    return null;
}

pub fn upgradeOperGrantBytesForTest(pieces: []const helix_live.StatePiece) ?[]const u8 {
    for (pieces) |piece| {
        if (piece.kind == .mesh_checkpoint and
            oper_grant_snapshot.isCheckpoint(piece.bytes)) return piece.bytes;
    }
    return null;
}

pub fn upgradeBotGrantBytesForTest(pieces: []const helix_live.StatePiece) ?[]const u8 {
    for (pieces) |piece| {
        if (piece.kind == .mesh_checkpoint and
            bot_grant_snapshot.isCheckpoint(piece.bytes)) return piece.bytes;
    }
    return null;
}

pub fn upgradeThreadBytesForTest(pieces: []const helix_live.StatePiece) ?[]const u8 {
    for (pieces) |piece| {
        if (piece.kind == .mesh_checkpoint and
            thread_snapshot.isCheckpoint(piece.bytes)) return piece.bytes;
    }
    return null;
}

pub fn upgradeScheduleBytesForTest(pieces: []const helix_live.StatePiece) ?[]const u8 {
    for (pieces) |piece| {
        if (piece.kind == .mesh_checkpoint and
            schedule_snapshot.isCheckpoint(piece.bytes)) return piece.bytes;
    }
    return null;
}

pub fn countSliceForTest(hay: []const u8, needle: []const u8) usize {
    if (needle.len == 0 or hay.len < needle.len) return 0;
    var n: usize = 0;
    var i: usize = 0;
    while (i + needle.len <= hay.len) : (i += 1) {
        if (std.mem.eql(u8, hay[i..][0..needle.len], needle)) n += 1;
    }
    return n;
}

pub fn copyTaggedValueForTest(buf: []const u8, key: []const u8, out: []u8) ?[]const u8 {
    const at = std.mem.indexOf(u8, buf, key) orelse return null;
    const rest = buf[at + key.len ..];
    var end: usize = 0;
    while (end < rest.len) : (end += 1) {
        switch (rest[end]) {
            ';', ' ', '\r', '\n' => break,
            else => {},
        }
    }
    if (end == 0 or end > out.len) return null;
    @memcpy(out[0..end], rest[0..end]);
    return out[0..end];
}

pub fn eventHistoryBytesForTest(
    allocator: std.mem.Allocator,
    history: *event_history_mod.EventHistory(512),
) ![]u8 {
    var writer = std.Io.Writer.Allocating.init(allocator);
    defer writer.deinit();
    try history.serializeInto(&writer.writer);
    return allocator.dupe(u8, writer.written());
}

pub fn readMarkerServerForTest(allocator: std.mem.Allocator, services: *services_mod.Services, identity: *const node_identity.NodeIdentity) !*Server {
    return createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = services,
        .node_identity = identity,
        .node_id = identity.shortId(),
        .crypto_io = std.testing.io,
    });
}

pub fn readMarkerClientForTest(server: *Server, nick: []const u8, account: ?[]const u8) !client_model.ClientId {
    const id = try addTestLocalClient(server, nick, account);
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    conn.session.addCap(.read_marker);
    return id;
}

pub fn readMarkerLineForTest(server: *Server, id: client_model.ClientId, line: []const u8) !void {
    const conn = server.connFor(id).?;
    resetTestSendQ(conn);
    try server.processLiveLine(id, conn, line);
}

pub fn signedReadMarkerForTest(identity: *const node_identity.NodeIdentity, owner: []const u8, target: []const u8, timestamp: []const u8, hlc: u64, out: []u8) ![]const u8 {
    var key_buf: [entity_prop_event.max_key_len]u8 = undefined;
    const key = Server.readMarkerPropKey(target, &key_buf);
    var value_buf: [25 + read_marker_store.default_max_target_bytes]u8 = undefined;
    const value = try std.fmt.bufPrint(&value_buf, "{s} {s}", .{ timestamp, target });
    var event = entity_prop_event.EntityPropEvent{
        .kind = .user,
        .present = true,
        .origin_node = identity.shortId(),
        .hlc = hlc,
        .entity = owner,
        .key = key,
        .value = value,
        .owner = owner,
    };
    var public_key: [entity_prop_event.pubkey_len]u8 = undefined;
    var signature: [entity_prop_event.sig_len]u8 = undefined;
    const transcript = try entity_prop_event.originTranscript(std.testing.allocator, event);
    defer std.testing.allocator.free(transcript);
    try entity_prop_event.signInPlace(&event, &identity.sign_kp, transcript, &public_key, &signature);
    return entity_prop_event.encode(event, out);
}

pub fn reserveTwoLoopbackPorts() ServerError!struct { u16, u16 } {
    if (comptime builtin.os.tag == .linux) {
        const fd1 = try createListener("127.0.0.1", 0, 8);
        defer closeFd(fd1);
        const fd2 = try createListener("127.0.0.1", 0, 8);
        defer closeFd(fd2);
        return .{ try socketPort(fd1), try socketPort(fd2) };
    } else return error.Unsupported;
}

pub fn reserveThreeLoopbackPorts() ServerError!struct { u16, u16, u16 } {
    if (comptime builtin.os.tag == .linux) {
        const fd1 = try createListener("127.0.0.1", 0, 8);
        defer closeFd(fd1);
        const fd2 = try createListener("127.0.0.1", 0, 8);
        defer closeFd(fd2);
        const fd3 = try createListener("127.0.0.1", 0, 8);
        defer closeFd(fd3);
        return .{ try socketPort(fd1), try socketPort(fd2), try socketPort(fd3) };
    } else return error.Unsupported;
}

/// Move everything queued on `conn` into the remote end of its secured pair
/// and return how many MESSAGE_V2 frames that end accepted for admission.
pub fn m07DeliverV2ToRemote(alloc: std.mem.Allocator, conn: *ConnState, remote: *secured_s2s_link.SecuredLink) !usize {
    const bytes = try copyTestSendQ(alloc, conn);
    defer alloc.free(bytes);
    resetTestSendQ(conn);
    if (bytes.len != 0) try remote.feed(bytes, 100);
    const v2 = try remote.takeInboundV2();
    defer {
        for (v2) |*item| item.deinit(alloc);
        alloc.free(v2);
    }
    return v2.len;
}

/// Move an established test link onto the heap so `closeConn` can own and
/// destroy it, the way the GAP-O3 mooring test does. The pair's stack copy is
/// never deinited afterwards; its `b` side and identities still are.
pub fn m07HeapLink(allocator: std.mem.Allocator, pair: *SessionReplayTestPair) !*secured_s2s_link.SecuredLink {
    const link = try allocator.create(secured_s2s_link.SecuredLink);
    link.* = pair.a;
    return link;
}

pub fn m07ReleaseMovedPair(pair: *SessionReplayTestPair) void {
    pair.b.deinit();
    pair.ida.sign_kp.secret_key.page = null;
    pair.idb.sign_kp.secret_key.page = null;
    pair.ida.deinit();
    pair.idb.deinit();
}

pub fn gapA4ReplayShowsPeer(server: *Server, alloc: std.mem.Allocator) !void {
    server_mod.current_reactor = &server.reactors[0];
    const id = try addTestLocalClient(server, "a4oper", "a4oper");
    const conn = server.rx().clients.get(id).?;
    conn.session.is_oper = true;
    conn.send_armed = true;
    try server.handleEventReplay(conn, true, &.{ "REPLAY", "JSON", "5" });
    const queued = try copyTestSendQ(alloc, conn);
    defer alloc.free(queued);
    try std.testing.expect(std.mem.indexOf(u8, queued, "relay-origin.test") != null);
    try std.testing.expect(std.mem.indexOf(u8, queued, "peer flood verdict") != null);
}

pub fn gapA4HistoryId(server: *Server, message: []const u8) ?oper_event.EventId {
    var buf: [512]event_history_mod.StoredEvent = undefined;
    const n = server.event_history.collect(null, 0, &buf);
    var i: usize = 0;
    while (i < n) : (i += 1) {
        if (std.mem.eql(u8, buf[i].message(), message)) return buf[i].eventId();
    }
    return null;
}

pub fn gapP2Say(server: *Server, id: client_model.ClientId, conn: *ConnState, command: []const u8, text: []const u8) !void {
    var buf: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(&buf, "{s} #slow :{s}", .{ command, text });
    var parsed = try irc_line.parseLine(line);
    try server.handleMessage(id, conn, &parsed, command);
}

pub fn gapP4Send(server: *Server, id: client_model.ClientId, conn: *ConnState, line: []const u8) !void {
    var parsed = try irc_line.parseLine(line);
    try server.handleMessage(id, conn, &parsed, parsed.command);
}

pub fn gapP4SearchHas(index: *search_index_mod.SearchIndex, word: []const u8, msgid: []const u8) bool {
    for (index.find(word)) |hit| {
        if (std.mem.eql(u8, hit, msgid)) return true;
    }
    return false;
}

pub fn gapP4BodyIndexed(index: *search_index_mod.SearchIndex, body: []const u8, msgid: []const u8) bool {
    const payload = if (std.mem.startsWith(u8, body, e2ee_policy.room_envelope_prefix))
        body[e2ee_policy.room_envelope_prefix.len..]
    else
        body;
    var start: ?usize = null;
    for (payload, 0..) |byte, index_at| {
        const word = std.ascii.isAlphanumeric(byte) or byte == '_';
        if (word) {
            if (start == null) start = index_at;
            continue;
        }
        if (start) |from| {
            if (gapP4SearchHas(index, payload[from..index_at], msgid)) return true;
            start = null;
        }
    }
    if (start) |from| return gapP4SearchHas(index, payload[from..], msgid);
    return false;
}

pub fn gapP4RoomBody(raw: *const [33]u8, out: []u8) []const u8 {
    const prefix = e2ee_policy.room_envelope_prefix;
    @memcpy(out[0..prefix.len], prefix);
    const payload = std.base64.url_safe_no_pad.Encoder.encode(out[prefix.len..], raw);
    return out[0 .. prefix.len + payload.len];
}

pub fn gapP4Newest(server: *Server, target: []const u8, id_out: []u8) !struct { id: []const u8, text: []const u8 } {
    var msgs: [1]lotus.Message = undefined;
    const found = try server.history.latest(target, 1, &msgs);
    if (found.len == 0 or found[0].msgid.len > id_out.len) return error.NotFound;
    @memcpy(id_out[0..found[0].msgid.len], found[0].msgid);
    return .{ .id = id_out[0..found[0].msgid.len], .text = found[0].text };
}

pub const O6Remote = struct {
    kind: s2s_peer_mod.S2sPeer.MembershipDelta.Kind,
    nick: []const u8,
    username: []const u8 = "u",
    realname: []const u8 = "",
    host: []const u8 = "remote.test",
    channel: []const u8,
    status: u4 = 0,
    prev_status: u4 = 0,
    setter: []const u8 = "",
    account: []const u8 = "",
};

pub fn gapO6Remote(server: *Server, channel: []const u8, remote: []const u8, nick: []const u8) void {
    server.emitRemoteMembership(O6Remote{
        .kind = .joined,
        .nick = nick,
        .host = remote,
        .channel = channel,
    }, remote);
}

pub fn gapO6Join(server: *Server, id: client_model.ClientId, conn: *ConnState, channel: []const u8) !void {
    var buf: [64]u8 = undefined;
    const line = try std.fmt.bufPrint(&buf, "JOIN {s}", .{channel});
    var parsed = try irc_line.parseLine(line);
    try server.handleJoin(id, conn, &parsed);
}

pub fn gapO6FloodVerdicts(server: *Server, needle: []const u8) usize {
    var buf: [8]event_history_mod.StoredEvent = undefined;
    const n = server.event_history.collect(
        @backingInt(event_spine.EventCategory.flood),
        @backingInt(event_spine.EventSeverity.warn),
        &buf,
    );
    var count: usize = 0;
    for (buf[0..n]) |ev| {
        if (!ev.has_event_id) continue;
        if (std.mem.indexOf(u8, ev.message(), needle) == null) continue;
        count += 1;
    }
    return count;
}

pub fn fixedHexAfter(haystack: []const u8, marker: []const u8, hex_len: usize) ?[]const u8 {
    const start = (std.mem.indexOf(u8, haystack, marker) orelse return null) + marker.len;
    if (start + hex_len > haystack.len) return null;
    const out = haystack[start .. start + hex_len];
    for (out) |ch| {
        if (!std.ascii.isHex(ch)) return null;
    }
    return out;
}

pub fn addTestLocalClient(server: *Server, nick: []const u8, account: ?[]const u8) !client_model.ClientId {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const id = try server.rx().clients.alloc(ConnState.init(-1));
        const conn = server.rx().clients.get(id).?;
        conn.token = try tokenFromId(id);
        // Match the production accept path: tests that exercise a real SendQ
        // overflow must have an allocator for the heap-backed tail.
        conn.overflow_allocator = server.allocator;
        // These clients have no socket and their tests inspect the retained
        // SendQ. Native kqueue rejects fd=-1 immediately; declare the fixture
        // sink instead of attempting an operation or inventing kernel custody.
        if (comptime builtin.is_test and builtin.os.tag == .openbsd)
            conn.test_sendq_capture = true;
        try conn.session.setNick(nick);
        if (account) |acct| conn.session.loginAs(acct);
        try server.world.registerNick(nick, worldIdFromClient(id));
        if (account != null) server.trackSession(id, conn);
        return id;
    } else return error.SkipZigTest;
}

/// Install roster-backed sender-home authority for tests that call the legacy
/// relay-v1 delivery boundary directly. Production only accepts such a relay
/// after membership convergence; keeping that precondition explicit in the
/// fixture prevents policy tests from accidentally exercising an unknown-home
/// drop instead of the delivery rule they intend to cover.
pub fn addTestRelayHomes(
    server: *Server,
    peer: *s2s_link.S2sLink,
    origin_node: s2s_link.NodeId,
    nicks: []const []const u8,
) !void {
    const alloc = std.testing.allocator;
    try peer.init(.{
        .allocator = alloc,
        .local_node_id = origin_node,
        .remote_node_id = server.config.node_id,
        .local_epoch_ms = 1000,
        .server_name = "relay-origin.test",
        .config = .{ .require_signed_frames = false },
    });
    errdefer peer.deinit();
    const link = try alloc.create(s2s_link.S2sLink);
    var server_owns_link = false;
    errdefer if (!server_owns_link) alloc.destroy(link);
    try link.init(.{
        .allocator = alloc,
        .local_node_id = server.config.node_id,
        .remote_node_id = origin_node,
        .local_epoch_ms = 1001,
        .server_name = "relay-receiver.test",
        .config = .{ .require_signed_frames = false },
    });
    errdefer if (!server_owns_link) link.deinit();
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;
    server_owns_link = true;

    try peer.start(50);
    for (nicks, 0..) |nick, index| try peer.sendMembership(
        "#relay-home",
        nick,
        0,
        100 + index,
        true,
        .{ .username = "relay", .host = "origin.test" },
        "",
    );
    try pumpLinkPair(peer, link, alloc);
    try std.testing.expect(link.established());
    for (nicks) |nick| try std.testing.expectEqual(origin_node, server.meshNickHomeNode(nick).?);
}

/// Most legacy server fixtures predate physical attachment identifiers. SESSION
/// SID tests must opt into the production-only stable row identity explicitly;
/// a null attachment intentionally has no public SID.
pub fn assignTestSessionAttachment(server: *Server, account: []const u8, id: client_model.ClientId, marker: u8) !void {
    const cid = monitorIdFromClient(id);
    const rows = try server.sessions.copySessionsAlloc(std.testing.allocator, account);
    defer std.testing.allocator.free(rows);
    const old = for (rows) |row| {
        if (row.client == cid) break row;
    } else return error.TestUnexpectedResult;
    try std.testing.expect(server.sessions.remove(account, cid));
    const attachment = try sessions_mod.AttachmentId.fromBytes(@as([16]u8, @splat(marker)));
    _ = try server.sessions.attachWithAttachment(account, cid, old.token, attachment, old.signon_ms);
}

pub const LiveClient = struct {
    fd: linux.fd_t,
    buf: [default_reply_bytes]u8 = undefined,
    len: usize = 0,

    pub fn readAvailable(self: *LiveClient) ServerError!void {
        if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
            while (true) {
                var fds = [_]posix.pollfd{.{
                    .fd = self.fd,
                    .events = posix.POLL.IN,
                    .revents = 0,
                }};
                const ready = posix.poll(&fds, 0) catch return error.Unexpected;
                if (ready == 0 or (fds[0].revents & posix.POLL.IN) == 0) return;
                if (self.len == self.buf.len) return error.OutputTooSmall;
                const n = try readFd(self.fd, self.buf[self.len..]);
                if (n == 0) return;
                self.len += n;
            }
        } else return error.Unsupported;
    }

    pub fn written(self: *const LiveClient) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn reset(self: *LiveClient) void {
        self.len = 0;
    }
};

pub fn totpAtomicServerForTest(services: *services_mod.Services) !*Server {
    const server = try std.testing.allocator.create(Server);
    errdefer std.testing.allocator.destroy(server);
    try server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = services,
        .crypto_io = std.testing.io,
    });
    return server;
}

pub fn totpAtomicClientForTest(server: *Server) !client_model.ClientId {
    const id = try addTestLocalClient(server, "kain", "kain");
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    conn.session.auth_factor = .password;
    conn.is_tls = true;
    return id;
}

pub fn totpAtomicLineForTest(server: *Server, id: client_model.ClientId, line: []const u8) !void {
    const conn = server.connFor(id).?;
    conn.send_len = 0;
    try server.processLiveLine(id, conn, line);
}

pub fn commitDurableDeviceFactForBootTest(
    state: *durable_credential_props.State,
    identity: *const node_identity.NodeIdentity,
    hlc: u64,
) !void {
    var pubkey: [entity_prop_event.pubkey_len]u8 = undefined;
    var signature: [entity_prop_event.sig_len]u8 = undefined;
    const fact = try buildSignedEntityProp(
        &identity.sign_kp,
        .user,
        "alice",
        "e2ee.device.phone",
        "mls-x25519:abcd+/=",
        "alice",
        hlc,
        true,
        &pubkey,
        &signature,
    );
    var prepared = switch (try state.prepare(.{
        .present = fact.present,
        .kind = fact.kind,
        .origin_node = fact.origin_node,
        .hlc = fact.hlc,
        .entity = fact.entity,
        .key = fact.key,
        .value = fact.value,
        .owner = fact.owner,
        .origin_pubkey = fact.origin_pubkey,
        .origin_sig = fact.origin_sig,
    })) {
        .update => |update| update,
        else => return error.TestUnexpectedResult,
    };
    prepared.commitInto(state);
}

pub fn enrollTestE2eeDevice(server: *Server, account: []const u8, device: []const u8) !void {
    var key_buf: [e2ee_policy.device_prop_prefix.len + e2ee_policy.max_device_id_len]u8 = undefined;
    const key = e2ee_policy.devicePropKey(device, &key_buf) orelse return error.TestUnexpectedResult;
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
    _ = try server.props.setProp(entity, key, "mls-x25519:abcd", .{ .id = account, .access = .member });
}

pub const AccountCloakPolicyForTest = struct {
    pub const password = "correct horse battery staple";
    pub fn verifyAccount(ptr: *anyopaque, creds: sasl.PlainCredentials) bool {
        const services: *services_mod.Services = @ptrCast(@alignCast(ptr));
        _ = services.identifyAccount(creds.authcid, creds.password) catch return false;
        return true;
    }
    pub fn registered(server: *Server, nick: []const u8, sasl_account: ?[]const u8) !client_model.ClientId {
        const id = try server.rx().clients.alloc(ConnState.init(-1));
        const conn = server.connFor(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = server.allocator;
        conn.test_sendq_capture = true;
        server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 55 } });
        server.injectSessionState(conn);
        try command(server, id, "CAP LS 302");
        try command(server, id, "CAP REQ :chghost account-notify sasl");
        try expectContains(conn.send_buf[0..conn.send_len], " ACK ");
        var buffer: [256]u8 = undefined;
        try command(server, id, try std.fmt.bufPrint(&buffer, "NICK {s}", .{nick}));
        try command(server, id, "USER account-user 0 * :Account host consistency");
        if (sasl_account) |account| {
            try command(server, id, "AUTHENTICATE PLAIN");
            try expectContains(conn.send_buf[0..conn.send_len], "AUTHENTICATE +");
            var raw_buffer: [128]u8 = undefined;
            const raw = try std.fmt.bufPrint(&raw_buffer, "\x00{s}\x00{s}", .{ account, password });
            var encoded_buffer: [192]u8 = undefined;
            const encoded = std.base64.standard.Encoder.encode(&encoded_buffer, raw);
            try command(server, id, try std.fmt.bufPrint(&buffer, "AUTHENTICATE {s}", .{encoded}));
            try expectContains(conn.send_buf[0..conn.send_len], " 903 ");
        }
        try command(server, id, "CAP END");
        try expectContains(conn.send_buf[0..conn.send_len], " 001 ");
        try std.testing.expect(conn.session.registered());
        return id;
    }
    pub fn client(server: *Server, nick: []const u8) !client_model.ClientId {
        const id = try addTestLocalClient(server, nick, null);
        const conn = server.connFor(id).?;
        conn.session.restore(.{ .nick = nick, .username = "account-user", .realname = "Account policy fixture" });
        conn.session.registration.registered = true;
        conn.test_sendq_capture = true;
        conn.session.addCap(.chghost);
        server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 55 } });
        return id;
    }
    pub fn command(server: *Server, id: client_model.ClientId, text: []const u8) !void {
        server.world.lockWrite();
        defer server.world.unlockWrite();
        resetTestSendQ(server.connFor(id).?);
        try server.processLiveLine(id, server.connFor(id).?, text);
    }
    pub fn identify(server: *Server, id: client_model.ClientId, account: []const u8) !void {
        var buffer: [256]u8 = undefined;
        try command(server, id, try std.fmt.bufPrint(&buffer, "IDENTIFY {s} :{s}", .{ account, password }));
        const conn = server.connFor(id).?;
        try std.testing.expect(!conn.closing);
        try std.testing.expect(std.ascii.eqlIgnoreCase(account, conn.session.account() orelse return error.TestUnexpectedResult));
        try expectContains(conn.send_buf[0..conn.send_len], "You are now identified as");
    }
    pub fn grant(server: *Server, admin: client_model.ClientId, host: []const u8) !void {
        try command(server, admin, "IRCX");
        try expectContains(server.connFor(admin).?.send_buf[0..server.connFor(admin).?.send_len], " 800 ");
        try command(server, admin, "SACCESS ADD DENY *!*@* 0 :account cloak isolation");
        try expectContains(server.connFor(admin).?.send_buf[0..server.connFor(admin).?.send_len], " 801 ");
        var buffer: [512]u8 = undefined;
        try command(server, admin, try std.fmt.bufPrint(&buffer, "SACCESS ADD GRANT *!*@{s}", .{host}));
        try expectContains(server.connFor(admin).?.send_buf[0..server.connFor(admin).?.send_len], " 801 ");
    }
};

pub const sign_mod = @import("../../crypto/sign.zig");

pub fn applyTestRemoteSessionReplica(
    server: *LinuxServer,
    kp: *const sign_mod.KeyPair,
    token: session_migrate.Token,
    account: []const u8,
    nick: []const u8,
    logical: u64,
) !void {
    return applyTestRemoteSessionReplicaSnapshot(
        server,
        kp,
        token,
        account,
        nick,
        logical,
        "+i",
        &.{},
        &.{},
    );
}

pub fn applyTestRemoteSessionReplicaSnapshot(
    server: *LinuxServer,
    kp: *const sign_mod.KeyPair,
    token: session_migrate.Token,
    account: []const u8,
    nick: []const u8,
    logical: u64,
    umodes: []const u8,
    channels: []const []const u8,
    channel_modes: []const u8,
) !void {
    return applyTestRemoteSessionReplicaSnapshotWithAllocator(std.testing.allocator, server, kp, token, account, nick, logical, umodes, channels, channel_modes);
}

pub fn applyTestRemoteSessionReplicaSnapshotWithAllocator(
    allocator: std.mem.Allocator,
    server: *LinuxServer,
    kp: *const sign_mod.KeyPair,
    token: session_migrate.Token,
    account: []const u8,
    nick: []const u8,
    logical: u64,
    umodes: []const u8,
    channels: []const []const u8,
    channel_modes: []const u8,
) !void {
    const snapshot = try (migration_relay.Snapshot{
        .nick = nick,
        .umodes = umodes,
        .channels = channels,
        .channel_modes = channel_modes,
        .account = account,
    }).encode(allocator);
    defer allocator.free(snapshot);
    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64) - 60_000)));
    const physical: u64 = @intCast(now);
    const wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .upsert,
        .token = token,
        .revision = .{
            .epoch = physical,
            .sequence = (physical << mesh_clock_mod.seq_bits) | logical,
            .origin_node = message_relay.originShortId(kp.public_key),
        },
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
        .account = account,
        .nick = nick,
        .snapshot = snapshot,
    }, kp);
    defer allocator.free(wire);
    const signed = try session_replica_v2.decodeOffer(wire);
    const result = try server.session_replica_store.applySignedOffer(
        signed,
        message_relay.originShortId(kp.public_key),
        now,
    );
    try std.testing.expectEqual(session_replica_v2.ApplyDisposition.inserted, result.disposition);
    const lease_wire = try session_replica_v2.encodeAttachmentLease(allocator, .{
        .token = token,
        .revision = .{
            .epoch = physical,
            .sequence = (physical << mesh_clock_mod.seq_bits) | (logical + 1),
            .origin_node = message_relay.originShortId(kp.public_key),
        },
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
    }, kp);
    defer allocator.free(lease_wire);
    try std.testing.expectEqual(
        session_replica_v2.AttachmentLeaseDisposition.inserted,
        try server.session_replica_store.applySignedAttachmentLease(
            try session_replica_v2.decodeAttachmentLease(lease_wire),
            now,
        ),
    );
}

pub const ServerPeerTestBuffer = struct {
    bytes: std.ArrayListUnmanaged(u8) = .empty,

    pub fn write(ctx: *anyopaque, bytes: []const u8) !void {
        const self: *ServerPeerTestBuffer = @ptrCast(@alignCast(ctx));
        try self.bytes.appendSlice(std.testing.allocator, bytes);
    }

    pub fn sink(self: *ServerPeerTestBuffer) s2s_peer_mod.ByteSink {
        return .{ .ptr = self, .write_fn = write };
    }

    pub fn deinit(self: *ServerPeerTestBuffer) void {
        self.bytes.deinit(std.testing.allocator);
    }
};

pub fn serverPeerTestNow(ctx: *anyopaque) u64 {
    return @as(*const u64, @ptrCast(@alignCast(ctx))).*;
}

pub fn initServerTestPeer(
    state: *s2s_peer_mod.ChannelCrdt,
    now_ms: *u64,
    kp: sign_mod.KeyPair,
    remote_node: u64,
    epoch_ms: u64,
    name: []const u8,
    replica_v2: bool,
) !s2s_peer_mod.S2sPeer {
    return s2s_peer_mod.S2sPeer.init(.{
        .allocator = std.testing.allocator,
        .state = state,
        .clock = .{ .ptr = now_ms, .now_fn = serverPeerTestNow },
        .local_node_id = message_relay.originShortId(kp.public_key),
        .remote_node_id = remote_node,
        .local_epoch_ms = epoch_ms,
        .server_name = name,
        .description = "server integration test",
        .signing_key = kp,
        .session_replica_transport_enabled = replica_v2,
    });
}

pub fn pumpServerTestPeers(
    a: *s2s_peer_mod.S2sPeer,
    b: *s2s_peer_mod.S2sPeer,
    a_to_b: *ServerPeerTestBuffer,
    b_to_a: *ServerPeerTestBuffer,
    now_ms: u64,
    rng_seed: u64,
) !void {
    for (0..16) |round| {
        var progressed = false;
        if (a_to_b.bytes.items.len != 0) {
            const wire = a_to_b.bytes.items;
            a_to_b.bytes.items.len = 0;
            try b.feed(wire, b_to_a.sink(), now_ms, rng_seed +% round);
            progressed = true;
        }
        if (b_to_a.bytes.items.len != 0) {
            const wire = b_to_a.bytes.items;
            b_to_a.bytes.items.len = 0;
            try a.feed(wire, a_to_b.sink(), now_ms, rng_seed +% round +% 100);
            progressed = true;
        }
        if (!progressed) break;
    }
}

pub const TestEntityPropFact = struct {
    kind: entity_prop_event.EntityKind,
    entity: []const u8,
    key: []const u8,
    value: []const u8,
    owner: []const u8,
    hlc: u64,
    present: bool,
    origin_node: u64,
    origin_pubkey: []const u8 = "",
    origin_sig: []const u8 = "",
};

/// Build an ENTITY_PROP fact signed by `kp` at its self-certified origin id.
pub fn buildSignedEntityProp(
    kp: *const sign_mod.KeyPair,
    kind: entity_prop_event.EntityKind,
    entity: []const u8,
    key: []const u8,
    value: []const u8,
    owner: []const u8,
    hlc: u64,
    present: bool,
    pk_buf: *[entity_prop_event.pubkey_len]u8,
    sig_buf: *[entity_prop_event.sig_len]u8,
) !TestEntityPropFact {
    var ev = entity_prop_event.EntityPropEvent{
        .present = present,
        .kind = kind,
        .origin_node = entity_prop_event.originShortId(kp.public_key),
        .hlc = hlc,
        .entity = entity,
        .key = key,
        .value = value,
        .owner = owner,
    };
    const transcript = try entity_prop_event.originTranscript(std.testing.allocator, ev);
    defer std.testing.allocator.free(transcript);
    try entity_prop_event.signInPlace(&ev, kp, transcript, pk_buf, sig_buf);
    return .{
        .kind = kind,
        .entity = entity,
        .key = key,
        .value = value,
        .owner = owner,
        .hlc = hlc,
        .present = present,
        .origin_node = ev.origin_node,
        .origin_pubkey = ev.origin_pubkey,
        .origin_sig = ev.origin_sig,
    };
}

pub fn pumpLinkPair(a: *s2s_link.S2sLink, b: *s2s_link.S2sLink, alloc: std.mem.Allocator) !void {
    var now: u64 = 100;
    var rounds: usize = 0;
    while (rounds < 128) : (rounds += 1) {
        const a_out = a.outbound();
        const b_out = b.outbound();
        if (a_out.len == 0 and b_out.len == 0) break;
        const a_copy = try alloc.dupe(u8, a_out);
        defer alloc.free(a_copy);
        const b_copy = try alloc.dupe(u8, b_out);
        defer alloc.free(b_copy);
        a.clearOutbound();
        b.clearOutbound();
        if (a_copy.len != 0) try b.feed(a_copy, now, 7);
        if (b_copy.len != 0) try a.feed(b_copy, now, 9);
        now += 1;
    }
}

pub const JoinPartCut = struct {
    line: []const u8,
    rest: []const u8,
};

/// Split one IRCX ONJOIN/ONPART value on the two stored bytes `\` + `n`.
/// A trailing break does not invent an empty line. Real newlines are not cuts.
pub fn nextJoinPartLine(value: []const u8) JoinPartCut {
    var i: usize = 0;
    while (i + 1 < value.len) : (i += 1) {
        if (value[i] == '\\' and value[i + 1] == 'n') {
            return .{ .line = value[0..i], .rest = value[i + 2 ..] };
        }
    }
    return .{ .line = value, .rest = value[value.len..] };
}

pub fn recvUntil(client: *LiveClient, needle: []const u8, max_polls: usize) !void {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        // Use a WALL-CLOCK deadline rather than a fixed poll count: under heavy
        // parallel-test CPU contention the reactor thread can be briefly starved, so
        // a count-based budget (poll returns early on data, burning iterations)
        // produced spurious TestTimeouts. `max_polls` now sets a lower bound on the
        // budget; we wait at least that long but cap at a generous 20s so genuine
        // bugs still fail in bounded time.
        const budget_ms: i64 = @max(@as(i64, @intCast(max_polls)) * 25, 20_000);
        const deadline = platform.monotonicMillis() + budget_ms;
        while (true) {
            if (std.mem.indexOf(u8, client.written(), needle) != null) return;
            if (platform.monotonicMillis() >= deadline) {
                const received = client.written();
                const tail = received[received.len - @min(received.len, 1024) ..];
                std.debug.print("live client timeout fd={d} expected={s} received_bytes={d} tail={s}\n", .{ client.fd, needle, received.len, tail });
                return error.TestTimeout;
            }
            var fds = [_]posix.pollfd{.{ .fd = client.fd, .events = posix.POLL.IN, .revents = 0 }};
            const ready = posix.poll(&fds, 50) catch return error.Unexpected;
            if (ready == 0) continue;
            if ((fds[0].revents & posix.POLL.IN) == 0) continue;
            if (client.len == client.buf.len) return error.OutputTooSmall;
            const n = try readFd(client.fd, client.buf[client.len..]);
            if (n == 0) return error.ConnectionReset;
            client.len += n;
        }
    } else return error.SkipZigTest;
}

pub fn extractMsgid(bytes: []const u8) ?[]const u8 {
    const marker = "msgid=";
    const start = (std.mem.indexOf(u8, bytes, marker) orelse return null) + marker.len;
    var end = start;
    while (end < bytes.len and bytes[end] != ';' and bytes[end] != ' ') : (end += 1) {}
    if (end == start) return null;
    return bytes[start..end];
}

pub fn extractTimeTag(bytes: []const u8) ?[]const u8 {
    const marker = "time=";
    const start = (std.mem.indexOf(u8, bytes, marker) orelse return null) + marker.len;
    var end = start;
    while (end < bytes.len and bytes[end] != ';' and bytes[end] != ' ') : (end += 1) {}
    if (end == start) return null;
    return bytes[start..end];
}

/// Return the complete IRC line containing `needle`.  Threaded mesh tests can
/// legitimately receive unrelated presence/maintenance lines alongside the
/// event under test, so extracting the first tag in the whole receive buffer
/// would compare metadata from different events.
pub fn ircLineContaining(bytes: []const u8, needle: []const u8) ?[]const u8 {
    const at = std.mem.indexOf(u8, bytes, needle) orelse return null;
    const start = if (std.mem.lastIndexOf(u8, bytes[0..at], "\r\n")) |previous|
        previous + 2
    else
        0;
    const end = if (std.mem.indexOf(u8, bytes[at..], "\r\n")) |following|
        at + following
    else
        bytes.len;
    return bytes[start..end];
}

/// Assert that one concrete 353 line carries a non-empty authoritative roster
/// entry for `nick`, exactly once, with its complete expected status prefix.
/// Matching strips only Onyx Server's advertised status prefix alphabet.
pub fn expectSingleNamesNick(
    bytes: []const u8,
    header: []const u8,
    nick: []const u8,
    expected_entry: []const u8,
) !void {
    const line = ircLineContaining(bytes, header) orelse return error.TestUnexpectedResult;
    const trailing_at = std.mem.indexOf(u8, line, " :") orelse return error.TestUnexpectedResult;
    const trailing = line[trailing_at + 2 ..];
    var entries = std.mem.tokenizeScalar(u8, trailing, ' ');
    var matches: usize = 0;
    while (entries.next()) |entry| {
        var nick_at: usize = 0;
        while (nick_at < entry.len and std.mem.indexOfScalar(u8, "*!.@+", entry[nick_at]) != null)
            nick_at += 1;
        if (!std.ascii.eqlIgnoreCase(entry[nick_at..], nick)) continue;
        matches += 1;
        try std.testing.expectEqualStrings(expected_entry, entry);
    }
    try std.testing.expectEqual(@as(usize, 1), matches);
}

/// Assert the complete (possibly split across several 353 replies) roster has
/// exactly one entry, with the expected status spelling, and no generated mesh
/// UID. The terminating 366 must already have been received by the caller.
pub fn expectExactSingleNamesRoster(bytes: []const u8, header: []const u8, expected_entry: []const u8) !void {
    var lines = std.mem.splitSequence(u8, bytes, "\r\n");
    var entries_seen: usize = 0;
    while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, header) == null) continue;
        const trailing_at = std.mem.indexOf(u8, line, " :") orelse return error.TestUnexpectedResult;
        var entries = std.mem.tokenizeScalar(u8, line[trailing_at + 2 ..], ' ');
        while (entries.next()) |entry| {
            entries_seen += 1;
            try std.testing.expectEqualStrings(expected_entry, entry);
            var nick_at: usize = 0;
            while (nick_at < entry.len and std.mem.indexOfScalar(u8, "*!.@+", entry[nick_at]) != null)
                nick_at += 1;
            try std.testing.expect(!mesh_uid_alloc.validate(entry[nick_at..]));
        }
    }
    try std.testing.expectEqual(@as(usize, 1), entries_seen);
}

pub fn waitMillis(ms: i64) void {
    const deadline = platform.monotonicMillis() + ms;
    while (platform.monotonicMillis() < deadline) {}
}

pub const DaemonOutputTestPair = struct {
    const Client = union(tls_conn.Version) {
        tls12: @import("../../crypto/tls12_client.zig").Client,
        tls13: @import("../../crypto/tls_client.zig").Client,
    };
    conn: ConnState,
    tls: tls_conn.TlsConn,
    client: Client,
    cert13: [2048]u8,
    cert12: [4096]u8,
    chain13: [1][]const u8,
    chain12: [1][]const u8,

    pub fn create(version: tls_conn.Version) !*DaemonOutputTestPair {
        return createSuite(version, null);
    }

    pub fn createSuite(version: tls_conn.Version, suite: ?u16) !*DaemonOutputTestPair {
        const a = std.testing.allocator;
        const pair = try a.create(DaemonOutputTestPair);
        errdefer a.destroy(pair);
        pair.conn = .{ .overflow_allocator = a, .test_sendq_capture = true };
        pair.conn.tls = &pair.tls;
        const Ed25519 = std.crypto.sign.Ed25519;
        const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x5d)));
        const x509 = @import("../../proto/x509_selfsign.zig");
        pair.chain13[0] = try x509.buildSelfSigned(&pair.cert13, .{
            .common_name = "irc.test",
            .not_before = 1_704_067_200,
            .not_after = 1_893_456_000,
            .serial = &.{1},
            .key_pair = kp,
            .dns_names = &.{"irc.test"},
            .is_ca = true,
        });
        const cfg13 = tls_server.Config{ .cert_chain = &pair.chain13, .signing_key = kp };
        switch (version) {
            .tls13 => {
                pair.tls = try tls_conn.TlsConn.init(a, cfg13);
                errdefer pair.tls.deinit();
                pair.client = .{ .tls13 = try @import("../../crypto/tls_client.zig").Client.init(a, .{ .server_name = "irc.test", .trust_anchors = &pair.chain13 }) };
            },
            .tls12 => {
                const ec = ecdsa_p256.KeyPair.generate(std.testing.io);
                pair.chain12[0] = try x509.buildSelfSignedEcdsaP256(&pair.cert12, .{
                    .common_name = "irc.test",
                    .not_before = 1_704_067_200,
                    .not_after = 1_893_456_000,
                    .serial = &.{1},
                    .key_pair = ec,
                    .dns_names = &.{"irc.test"},
                    .is_ca = true,
                });
                pair.tls = tls_conn.TlsConn.initDual(a, cfg13, .{ .cert_chain = &pair.chain12, .ecdsa_p256_signing_key = ec });
                errdefer pair.tls.deinit();
                pair.client = .{ .tls12 = try @import("../../crypto/tls12_client.zig").Client.init(a, .{ .server_name = "irc.test", .trust_anchors = &pair.chain12, .now_unix_seconds = 1_735_689_600 }) };
            },
        }
        errdefer {
            pair.tls.deinit();
            switch (pair.client) {
                inline else => |*client| client.deinit(),
            }
        }
        if (suite) |chosen| {
            std.debug.assert(version == .tls13);
            switch (chosen) {
                0x1301 => @import("../../crypto/tls_client.zig").Client.TestSuiteOffer.aes128(&pair.client.tls13),
                0x1302 => pair.client.tls13.force_aes256_only_for_test = true,
                0x1303 => pair.client.tls13.force_chacha_only_for_test = true,
                else => return error.UnsupportedCipherSuite,
            }
        }
        const hello = switch (pair.client) {
            inline else => |*client| try client.start(),
        };
        defer a.free(hello);
        const flight = try pair.tls.onInbound(hello);
        const finished = switch (pair.client) {
            inline else => |*client| switch (try client.feed(flight.handshake_bytes)) {
                .bytes_to_send => |bytes| bytes,
                .need_more => return error.TestUnexpectedResult,
            },
        };
        defer a.free(finished);
        const final = try pair.tls.onInbound(finished);
        if (version == .tls12) _ = try pair.client.tls12.feed(final.handshake_bytes);
        try std.testing.expect(pair.tls.handshakeDone());
        if (suite) |chosen| {
            const server_selected = pair.tls.engine.tls13.selected_suite orelse return error.TestUnexpectedResult;
            const client_selected = pair.client.tls13.selected_suite orelse return error.TestUnexpectedResult;
            try std.testing.expectEqual(chosen, @as(u16, @backingInt(server_selected)));
            try std.testing.expectEqual(chosen, @as(u16, @backingInt(client_selected)));
        }
        return pair;
    }

    pub fn destroy(self: *DaemonOutputTestPair) void {
        self.conn.send_overflow.deinit(std.testing.allocator);
        self.conn.tls_deferred_plain.deinit(std.testing.allocator);
        self.tls.deinit();
        switch (self.client) {
            inline else => |*client| client.deinit(),
        }
        std.testing.allocator.destroy(self);
    }

    pub fn sequence(self: *const DaemonOutputTestPair) u64 {
        return switch (self.tls.engine) {
            inline .tls12, .tls13 => |engine| engine.app_write_seq,
            .undecided => unreachable,
        };
    }

    pub fn generation(self: *const DaemonOutputTestPair) u64 {
        return switch (self.tls.engine) {
            inline .tls12, .tls13 => |engine| engine.app_write_generation,
            .undecided => unreachable,
        };
    }

    pub fn decode(self: *DaemonOutputTestPair, bytes: []const u8) ![]u8 {
        const a = std.testing.allocator;
        var decoded: std.ArrayList(u8) = .empty;
        errdefer decoded.deinit(a);
        var at: usize = 0;
        while (at != bytes.len) {
            if (bytes.len - at < 5) return error.TestUnexpectedResult;
            const len = 5 + @as(usize, std.mem.readInt(u16, bytes[at..][3..5], .big));
            if (len > bytes.len - at) return error.TestUnexpectedResult;
            const payload = switch (self.client) {
                inline else => |*client| try client.decrypt(bytes[at..][0..len]),
            };
            defer a.free(payload);
            try decoded.appendSlice(a, payload);
            at += len;
        }
        return decoded.toOwnedSlice(a);
    }

    /// Decode a gracefully closed stream: application records followed by
    /// exactly one authenticated close_notify as the final record (RFC 8446
    /// §6.1). Anything after it, or a missing alert, fails.
    pub fn decodeClosed(self: *DaemonOutputTestPair, bytes: []const u8) ![]u8 {
        var at: usize = 0;
        while (true) {
            if (bytes.len - at < 5) return error.MissingCloseNotify;
            const len = 5 + @as(usize, std.mem.readInt(u16, bytes[at..][3..5], .big));
            if (len > bytes.len - at) return error.TestUnexpectedResult;
            if (at + len == bytes.len) break;
            at += len;
        }
        const plain = try self.decode(bytes[0..at]);
        errdefer std.testing.allocator.free(plain);
        switch (self.client) {
            .tls13 => |*client| {
                try std.testing.expectError(error.EndOfStream, client.decrypt(bytes[at..]));
                try std.testing.expectEqual(@import("../../proto/tls_alert.zig").AlertDescription.close_notify, client.last_alert.?.description);
            },
            .tls12 => |*client| try std.testing.expectError(error.EndOfStream, client.decrypt(bytes[at..])),
        }
        return plain;
    }
};

pub fn daemonOutputQueued(a: std.mem.Allocator, conn: *const ConnState) ![]u8 {
    var queued: std.ArrayList(u8) = .empty;
    errdefer queued.deinit(a);
    try queued.appendSlice(a, conn.send_buf[conn.send_offset..conn.send_len]);
    try queued.appendSlice(a, conn.send_overflow.items);
    return queued.toOwnedSlice(a);
}

// The declared sink owns a real slab connection and socket. The test explicitly
// drives the physical FIFO; no armed operation or fake kernel custody is used.
pub const Tls3ServerFixture = struct {
    server: *Server,
    pair: *DaemonOutputTestPair,
    id: client_model.ClientId,
    peer_fd: i32,

    pub fn create(suite: u16) !Tls3ServerFixture {
        return createTransport(suite, false);
    }

    pub fn createTransport(suite: u16, tcp: bool) !Tls3ServerFixture {
        // The TLS fixture drives full-server reactors; no portable equivalent exists.
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.Unsupported;
        const a = std.testing.allocator;
        const pair = try DaemonOutputTestPair.createSuite(.tls13, suite);
        errdefer pair.destroy();
        const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .tls_cert_chain = &pair.chain13, .tls_signing_key = pair.tls.cfg13.signing_key });
        errdefer {
            server.deinit();
            a.destroy(server);
        }
        const sockets = if (tcp) blk: {
            if (comptime builtin.os.tag != .linux) return error.Unsupported;
            const peer = try connectLoopback(try server.boundPort());
            errdefer closeFd(peer);
            var ready = [_]posix.pollfd{.{ .fd = server.reactors[0].listener_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
            const accepted = linux.accept4(server.reactors[0].listener_fd, null, null, linux.SOCK.CLOEXEC);
            if (posix.errno(accepted) != .SUCCESS) return error.TestUnexpectedResult;
            break :blk [2]i32{ @intCast(accepted), peer };
        } else try sameIPTestSocketPair();
        errdefer closeFd(sockets[0]);
        errdefer closeFd(sockets[1]);
        try os_runtime.setNonblocking(sockets[0]);
        const id = try addTestLocalClient(server, "Tls3Owner", null);
        const conn = server.rx().clients.get(id).?;
        conn.session.restore(.{ .nick = "Tls3Owner", .username = "owner", .realname = "TLS3 owner" });
        conn.test_sendq_capture = true;
        // Move the authenticated adapter into the same heap custody used by a
        // live accepted connection. Real close/CQE paths may destroy this row.
        var empty_adapter = try tls_conn.TlsConn.init(a, pair.tls.cfg13);
        errdefer empty_adapter.deinit();
        const owned_adapter = try a.create(tls_conn.TlsConn);
        owned_adapter.* = pair.tls;
        pair.tls = empty_adapter;
        conn.fd = sockets[0];
        conn.tls = owned_adapter;
        conn.is_tls = true;
        return .{ .server = server, .pair = pair, .id = id, .peer_fd = sockets[1] };
    }

    pub fn connection(self: *Tls3ServerFixture) *ConnState {
        return self.server.reactors[0].clients.get(self.id).?;
    }

    pub fn deinit(self: *Tls3ServerFixture) void {
        // The first adapter and any adopted adapters have ordinary Server
        // ownership, including when a real completion already retired the row.
        self.server.deinit();
        std.testing.allocator.destroy(self.server);
        closeFd(self.peer_fd);
        self.pair.destroy();
    }
};

pub fn tls3ServerDrain(fixture: *Tls3ServerFixture, conn: *ConnState) ![]u8 {
    const a = std.testing.allocator;
    try std.testing.expect(!conn.send_armed);
    const queued = try daemonOutputQueued(a, conn);
    defer a.free(queued);
    try std.testing.expect(queued.len != 0);
    // These bounded fixtures fit the socket buffer. Compare actual received
    // ciphertext before the owner retires the queue prefix.
    try writeAllFd(conn.fd, queued);
    const received = try a.alloc(u8, queued.len);
    defer a.free(received);
    var offset: usize = 0;
    while (offset != received.len) {
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
        const n = try readFd(fixture.peer_fd, received[offset..]);
        if (n == 0) return error.TestUnexpectedResult;
        offset += n;
    }
    try std.testing.expectEqualSlices(u8, queued, received);
    const decoded = try fixture.pair.decode(received);
    conn.send_len = 0;
    conn.send_offset = 0;
    conn.send_overflow.clearRetainingCapacity();
    return decoded;
}

pub fn tls3ServerCapture(conn: *ConnState) ![]u8 {
    return tls3ServerCaptureWithAllocator(conn, std.testing.allocator);
}

pub fn tls3ServerCaptureWithAllocator(conn: *ConnState, a: std.mem.Allocator) ![]u8 {
    var captured = try conn.tls.?.prepareCapture(a, .{
        .fd = conn.fd,
        .tx_offloaded = conn.tls_tx_offloaded,
        .rx_offloaded = conn.tls_rx_offloaded,
        .wire_chunks = &.{ conn.send_buf[conn.send_offset..conn.send_len], conn.send_overflow.items },
        .deferred_plain = conn.tls_deferred_plain.items,
        .deferred_ciphertext_charge = conn.tls_deferred_charge,
        .control_charge = @intCast(conn.tls_control_charge),
        .queue_cap = conn.sendq_cap,
        .kernel_tx_prefix_remaining = conn.tls_kernel_prefix_remaining,
    });
    defer captured.deinit();
    return tls_snapshot.encode(a, .{
        .kernel_tx_prefix_remaining = captured.kernel_tx_prefix_remaining,
        .fd = conn.fd,
        .state = captured.state,
        .pending_out = captured.pending_out,
        .tx_offloaded = conn.tls_tx_offloaded,
        .rx_offloaded = conn.tls_rx_offloaded,
        .control_charge = @intCast(conn.tls_control_charge),
        .deferred_ciphertext_charge = conn.tls_deferred_charge,
        .deferred_plain = conn.tls_deferred_plain.items,
    });
}

pub fn tls3ServerAssertKernelTupleT(comptime KS: type, fd: i32, direction: ktls.Direction, cipher: ktls.Cipher, peer_secret: []const u8, sequence: u64) !void {
    var raw: [KS.hash_len]u8 = undefined;
    @memcpy(&raw, peer_secret[0..KS.hash_len]);
    defer std.crypto.secureZero(u8, &raw);
    var secret = KS.SecretBytes.init(raw);
    defer secret.wipe();
    var key: [32]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key);
    var iv: [12]u8 = undefined;
    defer std.crypto.secureZero(u8, &iv);
    try KS.hkdfExpandLabel(&secret, "key", "", key[0..cipher.keyLen()]);
    try KS.hkdfExpandLabel(&secret, "iv", "", &iv);
    const info = try ktls.tls13CryptoInfo(cipher, &iv, key[0..cipher.keyLen()], sequence);
    var encoded: [ktls.max_crypto_info_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &encoded);
    var actual = try ktls.getTuple(fd, direction, cipher);
    defer actual.wipe();
    try std.testing.expectEqualSlices(u8, try info.encode(&encoded), actual.encoded());
}

pub fn tls3ServerAssertKernelTuple(suite: u16, fd: i32, direction: ktls.Direction, peer_secret: []const u8, sequence: u64) !void {
    const hkdf = @import("../../crypto/hkdf_tls13.zig");
    const cipher: ktls.Cipher = switch (suite) {
        0x1301 => .aes_gcm_128,
        0x1302 => .aes_gcm_256,
        0x1303 => .chacha20_poly1305,
        else => unreachable,
    };
    if (suite == 0x1302) return tls3ServerAssertKernelTupleT(hkdf.Sha384, fd, direction, cipher, peer_secret, sequence);
    return tls3ServerAssertKernelTupleT(hkdf.Sha256, fd, direction, cipher, peer_secret, sequence);
}

pub fn tls3ServerPumpPrefix(fixture: *Tls3ServerFixture, owner: *Server, conn: *ConnState, expected: []const u8) !void {
    const a = std.testing.allocator;
    server_mod.current_reactor = &owner.reactors[0];
    conn.test_sendq_capture = false;
    try owner.armSendIfNeeded(conn);
    var handler: CompletionHandler = .{ .server = owner };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var cipher: std.ArrayList(u8) = .empty;
    defer cipher.deinit(a);
    var plain: std.ArrayList(u8) = .empty;
    defer plain.deinit(a);
    var scratch: [1024]u8 = undefined;
    var complete = false;
    for (0..2000) |_| {
        _ = try owner.rx().ring.submit();
        _ = try owner.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        _ = try owner.activatePendingSocketIo();
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) return error.TestUnexpectedResult;
            try cipher.appendSlice(a, scratch[0..n]);
        }
        while (cipher.items.len >= 5) {
            const len = 5 + @as(usize, std.mem.readInt(u16, cipher.items[3..5], .big));
            if (cipher.items.len < len) break;
            switch (try fixture.pair.client.tls13.decryptApp(cipher.items[0..len])) {
                .application_data => |bytes| {
                    defer a.free(bytes);
                    try plain.appendSlice(a, bytes);
                },
                .control => return error.TestUnexpectedResult,
            }
            std.mem.copyForwards(u8, cipher.items[0 .. cipher.items.len - len], cipher.items[len..]);
            cipher.shrinkRetainingCapacity(cipher.items.len - len);
        }
        if (!conn.send_armed and conn.tls_kernel_prefix_remaining == 0 and
            conn.tls.?.engine.tls13.post_handshake_recv_len == 2 and
            plain.items.len == expected.len and cipher.items.len == 0)
        {
            complete = true;
            break;
        }
    }
    try std.testing.expect(complete);
    try std.testing.expectEqualSlices(u8, expected, plain.items);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.kernel_control_read_held, conn.tls.?.control_phase);
}

pub fn tls3ServerKernelAdopt(suite: u16, kernel_tx: bool) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.createTransport(suite, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const original = fixture.connection();
    const fd = original.fd;
    const t = original.tls.?;
    try t.enableKtlsRx(fd);
    original.tls_rx_offloaded = true;
    if (kernel_tx) {
        try t.enableKtlsTx(fd);
        original.tls_tx_offloaded = true;
    }
    const old_rx = fixture.pair.client.tls13.client_app_secret;
    const old_tx = fixture.pair.client.tls13.server_app_secret;
    var exporter: [32]u8 = undefined;
    try t.channelBindingTlsExporter(&exporter);
    try appendSecuredToConn(original, "old before native cursor");
    original.sendq_cap = @intCast(sendq.wireBacklog(original));
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 2, 3 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    const first_len = 5 + @as(usize, std.mem.readInt(u16, request[3..5], .big));
    try writeAllFd(fixture.peer_fd, request[0..first_len]);
    var ready = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
    if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
    const rc = linux.recvfrom(fd, original.recv_buf[0..].ptr, original.recv_buf.len, linux.MSG.DONTWAIT, null, null);
    try std.testing.expectEqual(posix.E.IO, posix.errno(rc));
    try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(fixture.id, original));
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.kernel_control_read_held, t.control_phase);
    try std.testing.expectEqual(@as(usize, 0), original.tls_control_charge);
    const initial = try tls3ServerCapture(original);
    defer a.free(initial);
    const ts1 = try tls_snapshot.decodeCurrent(initial);
    try std.testing.expectEqual(if (kernel_tx) sendq.wireBacklog(original) else @as(u64, 0), ts1.kernel_tx_prefix_remaining);
    try tls3ServerAssertKernelTuple(suite, fd, .rx, &old_rx, ts1.state.engine.tls13.app_read_seq);
    const successor1 = try createTestServer(a, fixture.server.config);
    defer a.destroy(successor1);
    defer successor1.deinit();
    server_mod.current_reactor = &successor1.reactors[0];
    var client1 = original.session.snapshot();
    client1.fd = fd;
    client1.was_secured = true;
    var wrong = ts1;
    wrong.state.engine.tls13.client_app_secret[0] ^= 1;
    try std.testing.expect(!successor1.adoptInheritedClient(client1, wrong, null, false));
    try std.testing.expectEqual(@as(usize, 0), successor1.reactors[0].clients.len());
    try std.testing.expect(successor1.world.findNick("Tls3Owner") == null);
    try tls3ServerAssertKernelTuple(suite, fd, .rx, &old_rx, ts1.state.engine.tls13.app_read_seq);
    try std.testing.expect(successor1.adoptInheritedClient(client1, ts1, null, false));
    original.fd = -1;
    var first_it = successor1.reactors[0].clients.iterator();
    const c1 = first_it.next().?.value;
    try std.testing.expectEqual(fd, c1.fd);
    try std.testing.expect(!c1.recv_armed and !c1.send_armed);
    try std.testing.expectEqualSlices(u8, &exporter, &c1.tls_exporter_buf);
    // The suffix gains complete custody after funding credit; it is never
    // included in the inherited old-prefix cursor, even in the same inline buf.
    try appendSecuredToConn(c1, "suffix after two inherited cursors");
    const funded = try tls3ServerCapture(c1);
    defer a.free(funded);
    const funded_state = try tls_snapshot.decodeCurrent(funded);
    try std.testing.expectEqual(@as(u32, if (kernel_tx) 5 else 27), funded_state.control_charge);
    if (kernel_tx) {
        try std.testing.expect(funded_state.kernel_tx_prefix_remaining != 0);
        try std.testing.expect(funded_state.kernel_tx_prefix_remaining < funded_state.pending_out.len);
    }
    try tls3ServerPumpPrefix(&fixture, successor1, c1, "old before native cursor");
    try std.testing.expectEqual(@as(u3, 2), c1.tls.?.engine.tls13.post_handshake_recv_len);
    const partial = try tls3ServerCapture(c1);
    defer a.free(partial);
    const ts2 = try tls_snapshot.decodeCurrent(partial);
    try std.testing.expectEqual(@as(u3, 2), ts2.state.engine.tls13.ku_prefix_len);
    try std.testing.expectEqualSlices(u8, request[0..0], ts2.state.pending_recv); // kernel owns the remaining wire
    try std.testing.expectEqual(@as(u64, 0), ts2.kernel_tx_prefix_remaining);
    try tls3ServerAssertKernelTuple(suite, fd, .rx, &old_rx, ts2.state.engine.tls13.app_read_seq);
    const successor2 = try createTestServer(a, fixture.server.config);
    defer a.destroy(successor2);
    defer successor2.deinit();
    server_mod.current_reactor = &successor2.reactors[0];
    var client2 = c1.session.snapshot();
    client2.fd = fd;
    client2.was_secured = true;
    try std.testing.expect(successor2.adoptInheritedClient(client2, ts2, null, false));
    c1.fd = -1;
    var second_it = successor2.reactors[0].clients.iterator();
    const c2 = second_it.next().?.value;
    c2.test_sendq_capture = false;
    try std.testing.expectEqual(fd, c2.fd);
    try std.testing.expectEqualSlices(u8, &exporter, &c2.tls_exporter_buf);
    try tls3ServerAssertKernelTuple(suite, fd, .rx, &old_rx, ts2.state.engine.tls13.app_read_seq);
    if (kernel_tx) try tls3ServerAssertKernelTuple(suite, fd, .tx, &old_tx, ts2.state.engine.tls13.app_write_seq);
    try writeAllFd(fixture.peer_fd, request[first_len..]);
    var handler: CompletionHandler = .{ .server = successor2 };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var cipher: std.ArrayList(u8) = .empty;
    defer cipher.deinit(a);
    var plain: std.ArrayList(u8) = .empty;
    defer plain.deinit(a);
    var replies: usize = 0;
    var scratch: [1024]u8 = undefined;
    var complete = false;
    for (0..2000) |_| {
        _ = try successor2.activatePendingSocketIo();
        _ = try successor2.rx().ring.submit();
        _ = try successor2.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        var peer_ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&peer_ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) return error.TestUnexpectedResult;
            try cipher.appendSlice(a, scratch[0..n]);
        }
        while (cipher.items.len >= 5) {
            const len = 5 + @as(usize, std.mem.readInt(u16, cipher.items[3..5], .big));
            if (cipher.items.len < len) break;
            switch (try fixture.pair.client.tls13.decryptApp(cipher.items[0..len])) {
                .application_data => |bytes| {
                    defer a.free(bytes);
                    try std.testing.expectEqual(@as(usize, 1), replies);
                    try plain.appendSlice(a, bytes);
                },
                .control => {
                    try std.testing.expectEqual(@as(usize, 0), plain.items.len);
                    replies += 1;
                },
            }
            std.mem.copyForwards(u8, cipher.items[0 .. cipher.items.len - len], cipher.items[len..]);
            cipher.shrinkRetainingCapacity(cipher.items.len - len);
        }
        if (!c2.send_armed and sendq.wireBacklog(c2) == 0 and c2.tls_deferred_charge == 0 and
            c2.tls.?.control_phase == .none and !c2.tls.?.tx_ku_reply_pending and
            plain.items.len == "suffix after two inherited cursors".len and replies == 1 and cipher.items.len == 0)
        {
            complete = true;
            break;
        }
    }
    try std.testing.expect(complete);
    try std.testing.expectEqualStrings("suffix after two inherited cursors", plain.items);
    try std.testing.expectEqualSlices(u8, &fixture.pair.client.tls13.client_app_secret, &c2.tls.?.engine.tls13.client_app_secret);
    try std.testing.expectEqualSlices(u8, &fixture.pair.client.tls13.server_app_secret, &c2.tls.?.engine.tls13.server_app_secret);
    try tls3ServerAssertKernelTuple(suite, fd, .rx, &fixture.pair.client.tls13.client_app_secret, 0);
    if (kernel_tx) try tls3ServerAssertKernelTuple(suite, fd, .tx, &fixture.pair.client.tls13.server_app_secret, 1);
    try std.testing.expectEqual(@as(usize, 0), c2.tls_control_charge);
    try std.testing.expect(!c2.closing);
}

pub fn assertNoInjectedWireLine(captured: []const u8) !void {
    var body = captured;
    // Peel one legitimate trailing CRLF terminator, if present.
    if (body.len >= 2 and body[body.len - 2] == '\r' and body[body.len - 1] == '\n') {
        body = body[0 .. body.len - 2];
    }
    // Anything remaining must be a single line: no embedded CR or LF.
    if (std.mem.indexOfScalar(u8, body, '\r') != null or std.mem.indexOfScalar(u8, body, '\n') != null) {
        return error.WireLineInjected;
    }
}

pub fn awaitChangeId(client: *LiveClient) !u64 {
    try recvUntil(client, " change=", 300);
    const marker = " change=";
    while (true) {
        const text = client.written();
        const start = (std.mem.lastIndexOf(u8, text, marker) orelse return error.TestUnexpectedResult) + marker.len;
        if (std.mem.indexOfPos(u8, text, start, "\r\n")) |end| return std.fmt.parseInt(u64, text[start..end], 10);
        try client.readAvailable();
    }
}

pub fn sameIPTestSocketPair() ![2]linux.fd_t {
    var sockets: [2]linux.fd_t = undefined;
    if (comptime builtin.os.tag == .openbsd) {
        if (posix.system.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets) != 0)
            return error.SocketUnavailable;
    } else {
        if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
            return error.SocketUnavailable;
    }
    return sockets;
}

/// Drive native SEND syscalls/completions as well as Ringlane CQEs while reading
/// the physical peer. A control/RECV CQE may precede SEND; no blocking read may
/// assume that one reap call already retired the stream.
pub fn duplicateListenerFd(fd: linux.fd_t) ServerError!linux.fd_t {
    const rc = linux.dup(fd);
    if (linux.errno(@as(u64, @intCast(rc))) != .SUCCESS) return error.SocketUnavailable;
    return @as(linux.fd_t, @intCast(rc));
}

pub const HeldLoopbackListener = struct {
    fd: linux.fd_t,
    port: u16,

    pub fn close(self: HeldLoopbackListener) void {
        closeFd(self.fd);
    }
};

pub fn holdLoopbackListener() ServerError!HeldLoopbackListener {
    if (comptime !(builtin.os.tag == .linux or builtin.os.tag == .openbsd)) return error.Unsupported;
    const fd = try createListener("127.0.0.1", 0, 8);
    errdefer closeFd(fd);
    return .{ .fd = fd, .port = try socketPort(fd) };
}

pub fn holdTwoLoopbackListeners() ServerError!struct { HeldLoopbackListener, HeldLoopbackListener } {
    const first = try holdLoopbackListener();
    errdefer first.close();
    return .{ first, try holdLoopbackListener() };
}

pub fn acquireHeavyMeshAcceptanceTestLock() !linux.fd_t {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const open_rc = linux.open(
        "/tmp/onyx-heavy-mesh-acceptance-test.lock",
        .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true },
        0o600,
    );
    if (linux.errno(open_rc) != .SUCCESS) return error.TestUnexpectedResult;
    const fd: linux.fd_t = @intCast(open_rc);
    errdefer closeFd(fd);
    while (true) {
        const lock_rc = linux.flock(fd, 2); // LOCK_EX
        switch (linux.errno(lock_rc)) {
            .SUCCESS => return fd,
            .INTR => continue,
            else => return error.TestUnexpectedResult,
        }
    }
}

pub fn testSleepMs(ms: isize) void {
    if (comptime builtin.os.tag == .openbsd) {
        os_runtime.sleepMillis(@intCast(@max(ms, 0)));
        return;
    }
    var ts = linux.timespec{
        .sec = @divFloor(ms, 1000),
        .nsec = @mod(ms, 1000) * @as(isize, std.time.ns_per_ms),
    };
    _ = linux.nanosleep(&ts, null);
}

pub fn expectMeshPeerVisible(client: *LiveClient, peer_name: []const u8, max_probes: usize) !void {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var probes: usize = 0;
        while (probes < max_probes) : (probes += 1) {
            client.reset();
            try writeAllFd(client.fd, "LINKS\r\nLUSERS\r\n");
            const deadline = platform.monotonicMillis() + 250;
            while (platform.monotonicMillis() < deadline) {
                var fds = [_]posix.pollfd{.{ .fd = client.fd, .events = posix.POLL.IN, .revents = 0 }};
                const ready = posix.poll(&fds, 20) catch return error.Unexpected;
                if (ready != 0 and (fds[0].revents & posix.POLL.IN) != 0) try client.readAvailable();
                const got_now = client.written();
                if (std.mem.indexOf(u8, got_now, " 365 ") != null and
                    std.mem.indexOf(u8, got_now, " 255 ") != null) break;
            }
            const got = client.written();
            if (std.mem.indexOf(u8, got, peer_name) != null and
                std.mem.indexOf(u8, got, " on 2 servers") != null) return;
            testSleepMs(25);
        }
        return error.TestTimeout;
    } else return error.SkipZigTest;
}

pub fn testDmRelayVerify(_: *anyopaque, creds: sasl.PlainCredentials) bool {
    return (std.mem.eql(u8, creds.authcid, "nova") or std.mem.eql(u8, creds.authcid, "kazu")) and
        std.mem.eql(u8, creds.password, "pw");
}

pub var test_dm_relay_anchor: u8 = 0;

pub const test_dm_relay_checker = sasl.PlainChecker{ .ptr = &test_dm_relay_anchor, .verifyFn = testDmRelayVerify };

// Three-node line acceptance additionally needs one real mesh-admin connection
// to hold the B-C leg down and reconnect it deterministically.
pub const LiveUpgradeTestNode = struct {
    allocator: std.mem.Allocator,
    server: *Server,
    run: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    const UpgradeSummary = struct {
        state_fds: usize,
        clients: usize,
        s2s_preserved: usize,
    };

    pub fn init(allocator: std.mem.Allocator, config: Config) !LiveUpgradeTestNode {
        const server = try allocator.create(Server);
        errdefer allocator.destroy(server);
        try server.initInPlace(allocator, config);
        return .{ .allocator = allocator, .server = server };
    }

    pub fn start(self: *LiveUpgradeTestNode) !void {
        if (self.thread != null) return error.TestUnexpectedResult;
        self.server.start();
        self.run.store(true, .release);
        self.thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ self.server, &self.run });
    }

    pub fn deinit(self: *LiveUpgradeTestNode) void {
        if (self.thread) |thread_value| {
            var thread = thread_value;
            self.server.requestStop(&self.run);
            thread.join();
            self.thread = null;
        }
        server_mod.current_reactor = null;
        self.server.deinit();
        self.allocator.destroy(self.server);
        self.* = undefined;
    }

    pub fn upgrade(self: *LiveUpgradeTestNode, successor_config: Config) !UpgradeSummary {
        if (self.thread == null) return error.TestUnexpectedResult;
        var capture = TestLiveUpgradeCapture{};
        try self.server.requestLiveUpgradeCaptureForTest(&capture);
        const deadline = platform.monotonicMillis() + 15_000;
        while (!capture.completed.load(.acquire)) {
            if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
            testSleepMs(1);
        }
        if (capture.failure) |err| {
            std.debug.print("live upgrade test capture failed: {s}\n", .{@errorName(err)});
            return err;
        }
        if (capture.arena_fd < 0 or capture.state_fd_count == 0) return error.TestUnexpectedResult;

        var predecessor_thread = self.thread.?;
        predecessor_thread.join();
        self.thread = null;
        try std.testing.expect(!self.run.load(.acquire));

        var arena_owned = true;
        defer if (arena_owned) closeFd(capture.arena_fd);
        var fds_owned = true;
        defer if (fds_owned) {
            for (capture.state_fds[0..capture.state_fd_count]) |fd| closeFd(fd);
        };

        // Linux exec closes the predecessor's CLOEXEC S2S listeners before the
        // successor rebinds that configured port. Model that same boundary only
        // after capture and join; every carried client/peer fd remains held.
        for (self.server.reactors) |*reactor| {
            closeListenerFd(reactor.s2s_listener_fd);
            reactor.s2s_listener_fd = -1;
            closeListenerFd(reactor.s2s_listener_companion_fd);
            reactor.s2s_listener_companion_fd = -1;
        }
        const successor = try createTestServer(self.allocator, successor_config);
        var successor_owned = true;
        errdefer if (successor_owned) {
            successor.deinit();
            self.allocator.destroy(successor);
        };
        successor.config.resume_arena_fd = capture.arena_fd;
        successor.config.inherited_state_fds = capture.state_fds[0..capture.state_fd_count];
        successor.config.inherited_state_fd_manifest_present = true;
        successor.config.inherited_state_fd_manifest_valid = true;
        try successor.adoptInheritedSessions();
        server_mod.current_reactor = null;
        arena_owned = false;
        fds_owned = false;

        // The capture seam set every transferred predecessor ConnState fd to -1,
        // so destroying its rings/stores cannot close successor-owned sockets.
        self.server.deinit();
        self.allocator.destroy(self.server);
        self.server = successor;
        successor_owned = false;
        try self.start();
        return .{
            .state_fds = capture.state_fd_count,
            .clients = capture.clients,
            .s2s_preserved = capture.s2s_preserved,
        };
    }
};

pub fn testSessionTokenFromReply(bytes: []const u8, marker: []const u8) ?[]const u8 {
    const start = (std.mem.indexOf(u8, bytes, marker) orelse return null) + marker.len;
    const tail = bytes[start..];
    const cr = std.mem.indexOfScalar(u8, tail, '\r') orelse return null;
    const token_len = std.mem.indexOfScalar(u8, tail[0..cr], ' ') orelse cr;
    if (token_len == 0) return null;
    return tail[0..token_len];
}

pub fn expectFreshMeshSessionToken(
    bytes: []const u8,
    mesh_key: []const u8,
    account: []const u8,
    local_credential: []const u8,
) ![]const u8 {
    // SRM2 authority is asymmetric and origin-signed. The mesh shared secret is
    // intentionally irrelevant to validating this credential.
    _ = mesh_key;
    const local = switch (try session_resume_credential.decode(local_credential)) {
        .local => |value| value,
        .mesh => return error.TestUnexpectedResult,
    };
    const mesh_credential = testSessionTokenFromReply(bytes, "SESSION MTOKEN ") orelse
        return error.TestUnexpectedResult;
    const mesh = switch (try session_resume_credential.decode(mesh_credential)) {
        .mesh => |value| value,
        .local => return error.TestUnexpectedResult,
    };
    try std.testing.expect(mesh.attachment_id.eql(local.attachment_id));
    if (mesh.sealed_hex.len % 2 != 0 or
        mesh.sealed_hex.len / 2 > session_reclaim_attachment.max_claim_wire_len)
        return error.TestUnexpectedResult;
    var raw: [session_reclaim_attachment.max_claim_wire_len]u8 = undefined;
    const wire = std.fmt.hexToBytes(raw[0 .. mesh.sealed_hex.len / 2], mesh.sealed_hex) catch
        return error.TestUnexpectedResult;
    const signed = try session_reclaim_attachment.decodeClaim(wire);
    try session_reclaim_attachment.verifyClaim(signed);
    const now = @max(@as(i64, 0), platform.realtimeMillis());
    try session_reclaim_attachment.validateAt(signed.claim, now, .{});
    try std.testing.expectEqual(session_reclaim_attachment.ClaimKind.exact_restore, signed.claim.kind);
    try std.testing.expectEqualStrings(account, signed.claim.account);
    try std.testing.expectEqual(local.group_token, signed.claim.group_token);
    try std.testing.expect(signed.claim.attachment_id.eql(local.attachment_id));
    try std.testing.expectEqual(signed.claim.origin_node, signed.claim.destination_node);
    try std.testing.expectEqual(
        @as(i64, @intCast(LinuxServer.mesh_reclaim_ttl_ms)),
        signed.claim.expires_at_ms - signed.claim.issued_at_ms,
    );
    try std.testing.expect(signed.claim.expires_at_ms >= now);
    return mesh_credential;
}

/// Explicitly mint the SRM1 compatibility credential used by integration
/// scenarios whose contract is create-new attachment on another mesh node.
/// Current SESSION MTOKEN issuance is SRM2 exact-restore and must redirect to
/// its signed origin instead of silently changing these scenarios' semantics.
pub fn testLegacyMeshResumeCredential(
    out_hex: []u8,
    mesh_key: []const u8,
    account: []const u8,
    local_or_group_credential: []const u8,
    origin_node: []const u8,
) ![]const u8 {
    var token_hex: [session_resume_credential.token_hex_len]u8 = undefined;
    if (std.mem.startsWith(u8, local_or_group_credential, "srm2l.")) {
        const local = switch (try session_resume_credential.decode(local_or_group_credential)) {
            .local => |value| value,
            .mesh => return error.TestUnexpectedResult,
        };
        token_hex = std.fmt.bytesToHex(local.group_token, .lower);
    } else {
        if (local_or_group_credential.len != token_hex.len) return error.TestUnexpectedResult;
        var group: session_migrate.Token = undefined;
        _ = std.fmt.hexToBytes(&group, local_or_group_credential) catch
            return error.TestUnexpectedResult;
        @memcpy(&token_hex, local_or_group_credential);
    }
    const now: u64 = @intCast(@max(@as(i64, 0), platform.realtimeMillis()));
    var raw: [512]u8 = undefined;
    const len = try session_reclaim_mesh.seal(mesh_key, .{
        .account = account,
        .session_id = &token_hex,
        .origin_node = origin_node,
        .issued_ms = now,
        .expiry_ms = now + LinuxServer.mesh_reclaim_ttl_ms,
        .nonce = now | 1,
    }, &raw);
    if (len * 2 > out_hex.len) return error.TestUnexpectedResult;
    return LinuxServer.toHexLower(raw[0..len], out_hex);
}

pub fn testMessageTagValue(bytes: []const u8, body: []const u8, key: []const u8) ?[]const u8 {
    const body_at = std.mem.indexOf(u8, bytes, body) orelse return null;
    const line_start = if (std.mem.lastIndexOfScalar(u8, bytes[0..body_at], '\n')) |newline|
        newline + 1
    else
        0;
    if (line_start >= body_at or bytes[line_start] != '@') return null;
    const tags_end = line_start + (std.mem.indexOfScalar(u8, bytes[line_start..body_at], ' ') orelse return null);
    return findTagValue(bytes[line_start + 1 .. tags_end], key);
}

/// Actual TCP/Mooring A-B-C, with independent ordinary clients and no A-C leg.
/// Far WHOIS and the guest DM use the original signed presence record and the
/// exact guest-direct frame. The legacy v1 MESSAGE leaf stays terminal.
pub const UpgradeFixtureAuthority = enum {
    mesh_clock,
    property,
    replica_store,
    pending,
    e2ee_group,
};

pub fn replaceUpgradeFixtureAuthority(
    pieces: *std.ArrayList(helix_live.StatePiece),
    authority: UpgradeFixtureAuthority,
    replacement: helix_live.StatePiece,
) bool {
    for (pieces.items) |*piece| {
        const matches = switch (authority) {
            .mesh_clock => piece.kind == .mesh_checkpoint and
                std.mem.startsWith(u8, piece.bytes, &mesh_clock_snapshot.magic),
            .property => piece.kind == .mesh_checkpoint and prop_checkpoint.isUpgradeCheckpoint(piece.bytes),
            .replica_store => piece.kind == .mesh_checkpoint and session_replica_v2.isCoreUpgradeCheckpoint(piece.bytes),
            .pending => piece.kind == .pending_migration,
            .e2ee_group => piece.kind == .mesh_checkpoint and
                e2ee_group_mesh_authority.isCheckpoint(piece.bytes),
        };
        if (!matches) continue;
        piece.* = replacement;
        return true;
    }
    return false;
}

pub const upgrade_atomic_sentinel_token: session_migrate.Token = @splat(0xD4);

pub const upgrade_atomic_pending_token: session_migrate.Token = @splat(0xE5);

pub fn seedUpgradeAtomicPublicationSentinels(server: *LinuxServer) !void {
    return seedUpgradeAtomicPublicationSentinelsWithAllocator(server, std.testing.allocator);
}

pub fn seedUpgradeAtomicPublicationSentinelsWithAllocator(server: *LinuxServer, temporary_allocator: std.mem.Allocator) !void {
    const sentinel = try ircx_prop_store.Entity.fromId("Sentinel");
    _ = try server.props.setProp(sentinel, "CUSTOM", "old triplet", .{ .id = "Sentinel", .access = .user });
    try std.testing.expect(server.recordChannelPropClock("#Sentinel", "OLD", "old", 11, false, 1, "", ""));
    try std.testing.expect(server.recordEntityPropClock(.user, "Sentinel", "OLD", "old", 12, false, 1, "", ""));

    var remote = try sign_mod.KeyPair.fromSeed(@as(sign_mod.Seed, @splat(0xA6)));
    defer remote.deinit();
    try applyTestRemoteSessionReplicaSnapshotWithAllocator(
        temporary_allocator,
        server,
        &remote,
        upgrade_atomic_sentinel_token,
        "sentinel-account",
        "SentinelReplica",
        1,
        "+i",
        &.{},
        &.{},
    );

    server.pending_migrations = session_migrate.PendingMigrations.init(server.allocator);
    try server.pending_migrations.?.put(.{
        .token = upgrade_atomic_pending_token,
        .account = "sentinel-account",
        .snapshot = "old pending snapshot",
    }, @max(@as(i64, 0), server.nowMs()));

    server.mesh_clock = .{ .last_physical = 0, .last_stamp = 100 };
}

pub fn expectUpgradeAtomicPublicationSentinels(server: *LinuxServer, generation: u64) !void {
    const sentinel = try ircx_prop_store.Entity.fromId("Sentinel");
    const staged = try ircx_prop_store.Entity.fromId("Staged");
    try std.testing.expectEqualStrings("old triplet", (try server.props.getPropRaw(sentinel, "CUSTOM")).value);
    try std.testing.expectError(error.PropMissing, server.props.getPropRaw(staged, "CUSTOM"));
    try std.testing.expect(server.channelPropClock("#Sentinel", "OLD") != null);
    try std.testing.expect(server.entityPropClock(.user, "Sentinel", "OLD") != null);
    try std.testing.expectEqual(@as(u64, 100), server.mesh_clock.last_stamp);
    try std.testing.expectEqual(@as(usize, 1), server.session_replica_store.entryCount());
    try std.testing.expectEqual(@as(usize, 1), server.session_replica_store.attachmentLeaseCount());
    try std.testing.expectEqual(generation, server.session_replica_store_generation);
    try std.testing.expectEqual(@as(usize, 1), server.pending_migrations.?.count());
    const pending = server.pending_migrations.?.get(upgrade_atomic_pending_token) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("sentinel-account", pending.account);
    try std.testing.expectEqualStrings("old pending snapshot", pending.snapshot);
}

pub fn mintRehashTlsLeaf(buf: []u8, seed_byte: u8, cn: []const u8) !struct {
    der: []const u8,
    kp: std.crypto.sign.Ed25519.KeyPair,
} {
    const Ed25519 = std.crypto.sign.Ed25519;
    const x509_selfsign = @import("../../proto/x509_selfsign.zig");
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(seed_byte)));
    const der = try x509_selfsign.buildSelfSigned(buf, .{
        .common_name = cn,
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ seed_byte, 0x01 },
        .key_pair = kp,
        .dns_names = &.{cn},
        .is_ca = true,
    });
    return .{ .der = der, .kp = kp };
}

/// Build a cwd-relative path into a testing tmp dir (matches `tls_certs`'s helper
/// so `std.Io.Dir.cwd()` reads resolve to the `.zig-cache/tmp/<sub>/<name>` file).
pub fn rehashTmpPath(allocator: std.mem.Allocator, tmp: std.testing.TmpDir, name: []const u8) ![]u8 {
    return std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/{s}", .{ tmp.sub_path, name });
}

pub fn initTlsPolicyTestServer(allocator: std.mem.Allocator, cfg: Config) !*Server {
    const server = try allocator.create(Server);
    errdefer allocator.destroy(server);
    // Construct in place: a by-value LinuxServer temporary overflows the
    // default 8 MiB test-thread stack.
    try server.initInPlace(allocator, cfg);
    return server;
}

pub fn appendRaw(buf: []u8, n: *usize, text: []const u8) bool {
    if (n.* + text.len > buf.len) return false;
    @memcpy(buf[n.*..][0..text.len], text);
    n.* += text.len;
    return true;
}

pub fn appendJsonQuoted(buf: []u8, n: *usize, text: []const u8) bool {
    if (!appendRaw(buf, n, "\"")) return false;
    const hex = "0123456789abcdef";
    for (text) |c| {
        if (c == '"') {
            if (!appendRaw(buf, n, "\\\"")) return false;
        } else if (c == '\\') {
            if (!appendRaw(buf, n, "\\\\")) return false;
        } else if (c == '\n') {
            if (!appendRaw(buf, n, "\\n")) return false;
        } else if (c == '\r') {
            if (!appendRaw(buf, n, "\\r")) return false;
        } else if (c < 0x20) {
            const piece = [_]u8{ '\\', 'u', '0', '0', hex[c >> 4], hex[c & 0xf] };
            if (!appendRaw(buf, n, &piece)) return false;
        } else {
            if (n.* >= buf.len) return false;
            buf[n.*] = c;
            n.* += 1;
        }
    }
    return appendRaw(buf, n, "\"");
}

pub fn formatOutboundBody(
    buf: []u8,
    category: event_spine.EventCategory,
    severity: event_spine.EventSeverity,
    origin: []const u8,
    message: []const u8,
) ?[]const u8 {
    var n: usize = 0;
    if (!appendRaw(buf, &n, "{\"category\":")) return null;
    if (!appendJsonQuoted(buf, &n, category.code())) return null;
    if (!appendRaw(buf, &n, ",\"severity\":")) return null;
    if (!appendJsonQuoted(buf, &n, severity.token())) return null;
    if (!appendRaw(buf, &n, ",\"server\":")) return null;
    if (!appendJsonQuoted(buf, &n, origin)) return null;
    if (!appendRaw(buf, &n, ",\"message\":")) return null;
    if (!appendJsonQuoted(buf, &n, message)) return null;
    if (!appendRaw(buf, &n, "}")) return null;
    return buf[0..n];
}

pub fn outboundSignature(secret: []const u8, body: []const u8, out: *[71]u8) []const u8 {
    const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, body, secret);
    const prefix = "sha256=";
    @memcpy(out[0..prefix.len], prefix);
    const hex = "0123456789abcdef";
    for (mac, 0..) |b, i| {
        out[prefix.len + i * 2] = hex[b >> 4];
        out[prefix.len + i * 2 + 1] = hex[b & 0xf];
    }
    return out;
}

pub fn outboundNormalizeHost(raw: []const u8, buf: []u8) []const u8 {
    var host = std.mem.trim(u8, raw, " \t");
    if (host.len >= 2 and host[0] == '[') {
        if (std.mem.indexOfScalar(u8, host, ']')) |end| host = host[1..end];
    }
    if (std.mem.indexOfScalar(u8, host, '%')) |zone| host = host[0..zone];
    if (host.len == 0 or host.len > buf.len) return "";
    for (host, 0..) |c, i| buf[i] = std.ascii.toLower(c);
    return buf[0..host.len];
}

pub fn outboundAddrPrivate(addr: std.Io.net.IpAddress) bool {
    return webpush_mod.isDisallowedPushAddr(addr);
}

pub fn outboundHostIsHostname(raw: []const u8, port: u16) bool {
    var host_buf: [256]u8 = undefined;
    const host = outboundNormalizeHost(raw, &host_buf);
    if (host.len == 0) return false;
    _ = std.Io.net.IpAddress.parse(host, port) catch return true;
    return false;
}

pub fn shouldWindowsPinnedAAAAFallback(addr: std.Io.net.IpAddress, hostname: bool, connected: bool, err: anyerror) bool {
    return builtin.os.tag == .windows and hostname and addr == .ip4 and !connected and
        (err == error.ConnectFailed or err == error.ConnectTimeout);
}

pub fn outboundHostPrivate(raw: []const u8) bool {
    var buf: [256]u8 = undefined;
    const host = outboundNormalizeHost(raw, &buf);
    if (host.len == 0) return true;
    if (std.ascii.eqlIgnoreCase(host, "localhost") or std.ascii.eqlIgnoreCase(host, "localhost.")) return true;
    const parsed = std.Io.net.IpAddress.parse(host, 0) catch return false;
    return outboundAddrPrivate(parsed);
}

pub fn parseOutboundCategories(raw: []const u8) ?event_spine.CategoryMask {
    var mask = event_spine.CategoryMask.empty();
    var any = false;
    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |part| {
        const tok = std.mem.trim(u8, part, " \t");
        if (tok.len == 0) return null;
        if (std.ascii.eqlIgnoreCase(tok, "ALL")) {
            mask = event_spine.CategoryMask.all();
            any = true;
            continue;
        }
        const cat = event_spine.EventCategory.parse(tok) orelse return null;
        mask.add(cat);
        any = true;
    }
    if (!any or mask.isEmpty()) return null;
    return mask;
}

pub fn outboundCategoryText(mask: event_spine.CategoryMask, buf: []u8) []const u8 {
    var n: usize = 0;
    inline for (@typeInfo(event_spine.EventCategory).@"enum".field_names) |field_name| {
        const cat: event_spine.EventCategory = @field(event_spine.EventCategory, field_name);
        if (mask.contains(cat)) {
            const name = cat.code();
            if (n != 0 and n < buf.len) {
                buf[n] = ',';
                n += 1;
            }
            if (n + name.len <= buf.len) {
                @memcpy(buf[n..][0..name.len], name);
                n += name.len;
            }
        }
    }
    return buf[0..n];
}

pub fn httpStatus2xx(resp: []const u8) bool {
    const sp = std.mem.indexOfScalar(u8, resp, ' ') orelse return false;
    if (sp + 4 > resp.len) return false;
    const code = std.fmt.parseInt(u16, resp[sp + 1 .. sp + 4], 10) catch return false;
    return code >= 200 and code < 300;
}

pub const BoundTcp = struct { fd: linux.fd_t, port: u16 };

pub fn bindLoopback(do_listen: bool) ServerError!BoundTcp {
    const fd = try socketTcp();
    errdefer closeFd(fd);
    var yes: u32 = 1;
    try setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&yes));
    const addr = posix.sockaddr.in{
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f00_0001),
    };
    try bindSocket(fd, &addr);
    if (do_listen) {
        try listenSocket(fd, 16);
        // Readiness can disappear before the probe's accept. Keep that syscall
        // nonblocking on both targets; accepted Linux connections stay blocking.
        os_runtime.setNonblocking(fd) catch return error.Unexpected;
    }
    return .{ .fd = fd, .port = try socketPort(fd) };
}

pub fn gapP8Open(server: *Server) !client_model.ClientId {
    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.token = try tokenFromId(id);
    conn.overflow_allocator = server.allocator;
    conn.connected_at_ms = server.nowMs();
    return id;
}

pub fn gapP8Pow(seed: []const u8, out: []u8) ?[]const u8 {
    var i: u32 = 0;
    while (i < 4096) : (i += 1) {
        const text = std.fmt.bufPrint(out, "{d}", .{i}) catch return null;
        if (challenge_mod.admit(.pow, .{ .seed = seed }, text)) return text;
    }
    return null;
}

pub const NativeCloakClock = struct {
    wall_ms: std.atomic.Value(i64),
    fn mono(_: *anyopaque) i64 {
        return platform.monotonicMillis();
    }
    fn wall(raw: *anyopaque) i64 {
        return @as(*@This(), @ptrCast(@alignCast(raw))).wall_ms.load(.acquire);
    }
    pub const vtable = reactor_mod.Reactor.VTable{ .nowMillis = mono, .wallMillis = wall };
};

pub fn nativeCloakConnect(port: u16, nick: []const u8, user: []const u8, address: []const u8, mapped: bool) !LiveClient {
    const fd = try connectLoopback(port);
    errdefer closeFd(fd);
    var client = LiveClient{ .fd = fd };
    var buffer: [1024]u8 = undefined;
    // Trust is independently configured only for the actual loopback proxy.
    const prefix = if (mapped)
        try std.fmt.bufPrint(&buffer, "PROXY TCP6 ::ffff:{s} ::ffff:127.0.0.1 12345 6667\r\n", .{address})
    else
        try std.fmt.bufPrint(&buffer, "PROXY TCP4 {s} 127.0.0.1 12345 6667\r\n", .{address});
    try writeAllFd(fd, prefix);
    const registration = try std.fmt.bufPrint(&buffer, "CAP LS 302\r\nCAP REQ :chghost\r\nCAP END\r\nNICK {s}\r\nUSER {s} 0 * :Native cloak fixture\r\n", .{ nick, user });
    try writeAllFd(fd, registration);
    const marker = try std.fmt.bufPrint(&buffer, " 001 {s} ", .{nick});
    try recvUntil(&client, marker, 300);
    return client;
}

pub fn nativeCloakPing(client: *LiveClient, marker: []const u8) !void {
    client.reset();
    var buffer: [256]u8 = undefined;
    try writeAllFd(client.fd, try std.fmt.bufPrint(&buffer, "PING :{s}\r\n", .{marker}));
    try recvUntil(client, marker, 300);
}

// Planned test body: clock remains real through AKE, registrations, ordinary
// positive delivery; then advance within SAME epoch before crossing boundary.
pub const NativeCloakPolicy = struct {
    pub const Kind = enum { access, akick, saccess, ward, ban, exempt, invex, quiet };

    fn channelRows(server: *Server, kind: Kind) []const world_model.ListEntry {
        return switch (kind) {
            .ban => server.world.bansOf("#policy-native") orelse &.{},
            .exempt => server.world.exemptsOf("#policy-native") orelse &.{},
            .invex => server.world.invexOf("#policy-native") orelse &.{},
            .quiet => server.world.mutesOf("#policy-native") orelse &.{},
            else => &.{},
        };
    }

    fn channelReady(server: *Server, kind: Kind, mask: []const u8) !void {
        const deadline = platform.monotonicMillis() + 5_000;
        while (platform.monotonicMillis() < deadline) {
            server.world.lockWrite();
            const rows = channelRows(server, kind);
            const ready = rows.len == 1 and std.mem.eql(u8, rows[0].mask, mask) and
                (kind != .invex or server.world.channelHasFlag("#policy-native", .invite_only)) and
                (kind != .exempt or (if (server.world.bansOf("#policy-native")) |bans| bans.len == 1 and std.mem.eql(u8, bans[0].mask, "*!*@*") else false));
            server.world.unlockWrite();
            if (ready) return;
            testSleepMs(1);
        }
        return error.TestTimeout;
    }

    fn channelRemoved(server: *Server, kind: Kind) !void {
        const deadline = platform.monotonicMillis() + 5_000;
        while (platform.monotonicMillis() < deadline) {
            server.world.lockWrite();
            const ready = channelRows(server, kind).len == 0 and
                (kind != .invex or !server.world.channelHasFlag("#policy-native", .invite_only)) and
                (kind != .exempt or (if (server.world.bansOf("#policy-native")) |rows| rows.len == 0 else true));
            server.world.unlockWrite();
            if (ready) return;
            testSleepMs(1);
        }
        return error.TestTimeout;
    }

    fn policyImage(server: *Server, kind: Kind) ![]u8 {
        server.world.lockWrite();
        defer server.world.unlockWrite();
        const allocator = std.testing.allocator;
        switch (kind) {
            .access => {
                var bytes: std.ArrayList(u8) = .empty;
                errdefer bytes.deinit(allocator);
                // Match evaluation advances the store's wall clock. Compare
                // policy identity/order/expiry, not that observation clock.
                for (server.access.entries.items) |row| try bytes.print(allocator, "{s}\t{s}\t{s}\t{s}\t{?d}\t{?d}\t{d}\t{d}\n", .{ row.channel, @tagName(row.level), row.mask, row.set_by, row.duration, row.expires_at, row.hlc, row.origin_node });
                return bytes.toOwnedSlice(allocator);
            },
            .akick => return akick_checkpoint.encode(allocator, &server.chan_akick),
            .saccess => return saccess_checkpoint.encode(allocator, &server.saccess),
            .ward => return ward_checkpoint.encode(allocator, &server.warden),
            else => {
                var bytes: std.ArrayList(u8) = .empty;
                errdefer bytes.deinit(allocator);
                try bytes.print(allocator, "invite={d}\n", .{@intFromBool(server.world.channelHasFlag("#policy-native", .invite_only))});
                // Physical order, original mask, setter and timestamp are all
                // part of the oracle, including the independent broad +b used
                // to prove that +e really grants the exact exception.
                for ([_]Kind{ .ban, .exempt, .invex, .quiet }) |list_kind| {
                    try bytes.print(allocator, "{s}\n", .{@tagName(list_kind)});
                    for (channelRows(server, list_kind)) |row| try bytes.print(allocator, "{s}\t{s}\t{d}\n", .{ row.mask, row.setter, row.set_at });
                }
                return bytes.toOwnedSlice(allocator);
            },
        }
    }

    fn expectPolicyImage(server: *Server, kind: Kind, expected: []const u8) !void {
        const actual = try policyImage(server, kind);
        defer std.testing.allocator.free(actual);
        try std.testing.expectEqualSlices(u8, expected, actual);
    }

    pub fn open(port: u16, nick: []const u8, user: []const u8, address: []const u8) !LiveClient {
        const fd = try connectLoopback(port);
        errdefer closeFd(fd);
        const client = LiveClient{ .fd = fd };
        var line: [1024]u8 = undefined;
        try writeAllFd(fd, try std.fmt.bufPrint(&line, "PROXY {s} {s} {s} 12345 6667\r\nNICK {s}\r\nUSER {s} 0 * :Policy subject\r\nPRIVMSG PolicyObserverA :policy-pipelined-remote\r\nPRIVMSG PolicyObserverB :policy-pipelined-local\r\n", .{ if (std.mem.indexOfScalar(u8, address, ':') != null) @as([]const u8, "TCP6") else "TCP4", address, if (std.mem.indexOfScalar(u8, address, ':') != null) @as([]const u8, "::1") else "127.0.0.1", nick, user }));
        return client;
    }

    // This is a post-001 admission contract: dispatch may already have emitted
    // the welcome before server-level policy runs. The meaningful refusal is
    // terminal ERROR+EOF and zero accepted commands pipelined after USER.
    fn eof(client: *LiveClient) !void {
        const deadline = platform.monotonicMillis() + 5_000;
        while (platform.monotonicMillis() < deadline) {
            var polls = [_]posix.pollfd{.{ .fd = client.fd, .events = posix.POLL.IN, .revents = 0 }};
            const ready = try posix.poll(&polls, 50);
            if (ready == 0) continue;
            if (client.len == client.buf.len) return error.OutputTooSmall;
            const received = try readFd(client.fd, client.buf[client.len..]);
            if (received == 0) return;
            client.len += received;
        }
        return error.TestTimeout;
    }

    fn prepareProbes(remote: *LiveClient, local: *LiveClient) !void {
        try remote.readAvailable();
        try local.readAvailable();
        try privacy(remote.written());
        try privacy(local.written());
        remote.reset();
        local.reset();
    }

    fn finishProbes(author: *LiveClient, remote: *LiveClient, local: *LiveClient, subject: ?*LiveClient) !void {
        errdefer std.debug.print("native moderation registration probe: accepted={any}\n", .{subject != null});
        // 001 can arrive before the pipelined commands have run. Fence those
        // commands on their own socket before sending the observer markers.
        // A denied connection has already reached EOF at the caller.
        if (subject) |client| {
            try nativeCloakPing(client, "policy-pipeline-processed");
            recvUntil(remote, "PRIVMSG PolicyObserverA :policy-pipelined-remote\r\n", 300) catch |err| {
                std.debug.print("native moderation accepted-subject remote PRIVMSG barrier failed: {s}\n", .{@errorName(err)});
                return err;
            };
            recvUntil(local, "PRIVMSG PolicyObserverB :policy-pipelined-local\r\n", 300) catch |err| {
                std.debug.print("native moderation accepted-subject local PRIVMSG barrier failed: {s}\n", .{@errorName(err)});
                return err;
            };
        }
        try command(author, "NOTICE PolicyObserverA :policy-probe-remote-barrier\r\nNOTICE PolicyObserverB :policy-probe-local-barrier\r\nPING :policy-probe-owner-alive\r\n", "PONG");
        try recvUntil(remote, "NOTICE PolicyObserverA :policy-probe-remote-barrier", 300);
        try recvUntil(local, "NOTICE PolicyObserverB :policy-probe-local-barrier", 300);
        const expected: usize = @intFromBool(subject != null);
        try std.testing.expectEqual(expected, std.mem.count(u8, remote.written(), "PRIVMSG PolicyObserverA :policy-pipelined-remote\r\n"));
        try std.testing.expectEqual(expected, std.mem.count(u8, local.written(), "PRIVMSG PolicyObserverB :policy-pipelined-local\r\n"));
        try privacy(remote.written());
        try privacy(local.written());
    }

    fn admin(port: u16, nick: []const u8) !LiveClient {
        const fd = try connectLoopback(port);
        errdefer closeFd(fd);
        var client = LiveClient{ .fd = fd };
        try writeAllFd(fd, "PROXY TCP4 203.0.113.1 127.0.0.1 12345 6667\r\n");
        try saslPlainPrelude(fd, "admin", "native-policy-proof");
        var line: [256]u8 = undefined;
        try writeAllFd(fd, try std.fmt.bufPrint(&line, "NICK {s}\r\nUSER admin 0 * :Policy admin\r\n", .{nick}));
        try recvUntil(&client, " 903 ", 300);
        try recvUntil(&client, try std.fmt.bufPrint(&line, " 381 {s} ", .{nick}), 300);
        try writeAllFd(fd, "IRCX\r\n");
        try recvUntil(&client, try std.fmt.bufPrint(&line, " 800 {s} 1 0 ", .{nick}), 300);
        return client;
    }

    pub fn command(client: *LiveClient, line: []const u8, reply: []const u8) !void {
        client.reset();
        try writeAllFd(client.fd, line);
        try recvUntil(client, reply, 300);
    }

    fn absentAtAuthority(server: *Server, nick: []const u8) bool {
        server.world.lockWrite();
        defer server.world.unlockWrite();
        if (server.world.findNick(nick) != null or server.findRemoteWhoisRaw(nick) != null) return false;
        for (server.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied) continue;
            if (slot.value.s2s_secured) |link| {
                if (link.findRemoteMember(nick) != null) return false;
                for (link.channelMembers("#policy-native")) |member| if (std.ascii.eqlIgnoreCase(member.nick, nick)) return false;
            } else if (slot.value.s2s) |link| {
                if (link.findRemoteMember(nick) != null) return false;
                for (link.channelMembers("#policy-native")) |member| if (std.ascii.eqlIgnoreCase(member.nick, nick)) return false;
            }
        };
        return true;
    }

    pub fn retired(a: *Server, b: *Server, nick: []const u8) !void {
        const deadline = platform.monotonicMillis() + 5_000;
        while (platform.monotonicMillis() < deadline) {
            // World contains local owners, while authenticated link tables
            // retain remote authority. Tuple reuse requires both to retire.
            if (absentAtAuthority(a, nick) and absentAtAuthority(b, nick)) return;
            testSleepMs(1);
        }
        return error.TestTimeout;
    }

    pub fn quit(client: *LiveClient, a: *Server, b: *Server, nick: []const u8) !void {
        try writeAllFd(client.fd, "QUIT :policy case complete\r\n");
        try eof(client);
        try retired(a, b, nick);
    }

    fn wardReady(server: *Server, mask: []const u8, present: bool) !void {
        const deadline = platform.monotonicMillis() + 5_000;
        while (platform.monotonicMillis() < deadline) {
            server.world.lockWrite();
            const ward_row = server.warden.find(.mask, mask);
            const ready = if (present) (if (ward_row) |row| row.scope == .mesh and row.action == .expel else false) else ward_row == null;
            server.world.unlockWrite();
            if (ready) return;
            testSleepMs(1);
        }
        return error.TestTimeout;
    }

    pub fn privacy(bytes: []const u8) !void {
        for ([_][]const u8{ "203.0.113.1", "203.0.113.9", "203.0.113.10", "203.0.113.11", "203.0.113.12", "native-policy-proof" }) |private|
            try std.testing.expect(std.mem.indexOf(u8, bytes, private) == null);
    }

    pub fn speech(subject: *LiveClient, remote: *LiveClient, local: *LiveClient, marker: []const u8, allowed: bool) !void {
        errdefer std.debug.print("native moderation channel probe: {s} allowed={any}\n", .{ marker, allowed });
        try remote.readAvailable();
        try local.readAvailable();
        try privacy(remote.written());
        try privacy(local.written());
        remote.reset();
        local.reset();
        subject.reset();
        var line: [1024]u8 = undefined;
        try writeAllFd(subject.fd, try std.fmt.bufPrint(&line, "PRIVMSG #policy-native :{s}\r\nNOTICE PolicyObserverA :{s}-remote\r\nNOTICE PolicyObserverB :{s}-local\r\n", .{ marker, marker, marker }));
        var needle: [256]u8 = undefined;
        try recvUntil(remote, try std.fmt.bufPrint(&needle, "NOTICE PolicyObserverA :{s}-remote", .{marker}), 300);
        try recvUntil(local, try std.fmt.bufPrint(&needle, "NOTICE PolicyObserverB :{s}-local", .{marker}), 300);
        const payload = try std.fmt.bufPrint(&needle, "PRIVMSG #policy-native :{s}\r\n", .{marker});
        try std.testing.expectEqual(@as(usize, if (allowed) 1 else 0), std.mem.count(u8, remote.written(), payload));
        try std.testing.expectEqual(@as(usize, if (allowed) 1 else 0), std.mem.count(u8, local.written(), payload));
        if (!allowed) try recvUntil(subject, " 404 ", 300);
        try privacy(remote.written());
        try privacy(local.written());
    }
};

pub fn runNativeCloakPolicyJourney(kind: NativeCloakPolicy.Kind, cross_node: bool) !void {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var phase: enum { setup, authentication, baseline, install, rotation, cases, grant_override, delete, recovery } = .setup;
    errdefer std.debug.print("native moderation failure: {s}/{s}\n", .{ @tagName(kind), @tagName(phase) });
    const allocator = std.testing.allocator;
    const lock = try acquireHeavyMeshAcceptanceTestLock();
    defer closeFd(lock);
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store_a = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "policy-a.wal");
    defer store_a.deinit();
    var store_b = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "policy-b.wal");
    defer store_b.deinit();
    var services_a = services_mod.Services.init(&store_a, null);
    var services_b = services_mod.Services.init(&store_b, null);
    var scratch: [2048]u8 = undefined;
    _ = try services_a.registerAccount("admin", "native-policy-proof", &scratch);
    _ = try services_b.registerAccount("admin", "native-policy-proof", &scratch);
    const bridge = @import("../sasl_bridge.zig");
    var checker_a = bridge.ServicesPlainChecker{ .services = &services_a };
    var checker_b = bridge.ServicesPlainChecker{ .services = &services_b };
    const held = try holdTwoLoopbackListeners();
    defer held[0].close();
    defer held[1].close();
    const initial_wall = platform.realtimeMillis();
    var clock_a = NativeCloakClock{ .wall_ms = .init(initial_wall) };
    var clock_b = NativeCloakClock{ .wall_ms = .init(initial_wall) };
    const seam_b = reactor_mod.Reactor{ .ptr = &clock_b, .vtable = &NativeCloakClock.vtable };
    var a_identity = try node_identity.fromSeed(@splat(0xD1), "cloak-native");
    defer a_identity.deinit();
    var b_identity = try node_identity.fromSeed(@splat(0xD2), "cloak-native");
    defer b_identity.deinit();
    const ah = std.fmt.bytesToHex(a_identity.sign_kp.public_key, .lower);
    const bh = std.fmt.bytesToHex(b_identity.sign_kp.public_key, .lower);
    const key = cloak.SecretKey.init(@splat(0xD3));
    var b_config = operTestConfig(0);
    b_config.account_services = &services_b;
    b_config.sasl_checker = checker_b.checker();
    b_config.node_identity = &b_identity;
    b_config.node_id = b_identity.shortId();
    b_config.crypto_io = std.testing.io;
    b_config.mesh_realm = "cloak-native";
    b_config.mesh_pass = "native-cloak-test-only";
    b_config.mesh_trust_roots = &.{&ah};
    b_config.require_secured = true;
    b_config.server_name = "cloak-b.test";
    b_config.s2s_port = held[1].port;
    b_config.inherited_s2s_fd = held[1].fd;
    b_config.cloak_key = key;
    b_config.cloak_anon_epoch_secs = 14 * 24 * 60 * 60;
    b_config.cloak_suffix = "onyx";
    b_config.proxy_protocol_enabled = true;
    b_config.trusted_proxies = &.{"127.0.0.1"};
    b_config.reactor = seam_b;
    b_config.num_shards = 1;
    b_config.sweep_interval_ms = 100;
    var b = try LiveUpgradeTestNode.init(allocator, b_config);
    defer b.deinit();
    try b.start();
    var peer_buffer: [32]u8 = undefined;
    const peer = try std.fmt.bufPrint(&peer_buffer, "127.0.0.1:{d}", .{held[1].port});
    var a_config = b_config;
    a_config.account_services = &services_a;
    a_config.sasl_checker = checker_a.checker();
    a_config.reactor = .{ .ptr = &clock_a, .vtable = &NativeCloakClock.vtable };
    a_config.node_identity = &a_identity;
    a_config.node_id = a_identity.shortId();
    a_config.server_name = "cloak-a.test";
    a_config.mesh_trust_roots = &.{&bh};
    a_config.mesh_connect = &.{peer};
    a_config.s2s_port = held[0].port;
    a_config.inherited_s2s_fd = held[0].fd;
    var a = try LiveUpgradeTestNode.init(allocator, a_config);
    defer a.deinit();
    try a.start();

    phase = .authentication;
    var admin_a = try NativeCloakPolicy.admin(try a.server.boundPort(), "PolicyAdminA");
    defer closeFd(admin_a.fd);
    var admin_b = try NativeCloakPolicy.admin(try b.server.boundPort(), "PolicyAdminB");
    defer closeFd(admin_b.fd);
    try expectMeshPeerVisible(&admin_a, "cloak-b.test", 100);
    try expectMeshPeerVisible(&admin_b, "cloak-a.test", 100);
    // Keep B's first real member and its remote observer across every case.
    try NativeCloakPolicy.command(&admin_b, "JOIN #policy-native\r\n", " 366 PolicyAdminB #policy-native ");
    try NativeCloakPolicy.command(&admin_a, "JOIN #policy-native\r\n", " 366 PolicyAdminA #policy-native ");
    // Operators intentionally receive private connection/audit events. Public
    // observations belong to independent anonymous clients, never those opers.
    var observer_a = try nativeCloakConnect(try a.server.boundPort(), "PolicyObserverA", "watcha", "203.0.113.11", false);
    defer closeFd(observer_a.fd);
    var observer_b = try nativeCloakConnect(try b.server.boundPort(), "PolicyObserverB", "watchb", "203.0.113.12", false);
    defer closeFd(observer_b.fd);
    try NativeCloakPolicy.privacy(observer_a.written());
    try NativeCloakPolicy.command(&observer_a, "JOIN #policy-native\r\n", " 366 PolicyObserverA #policy-native ");
    try NativeCloakPolicy.privacy(observer_b.written());
    try NativeCloakPolicy.command(&observer_b, "JOIN #policy-native\r\n", " 366 PolicyObserverB #policy-native ");
    phase = .baseline;
    const original_server = if (cross_node) a.server else b.server;
    var original = try nativeCloakConnect(try original_server.boundPort(), "Returner", "returner", "203.0.113.9", false);
    defer closeFd(original.fd);
    try NativeCloakPolicy.command(&original, "JOIN #policy-native\r\n", " 366 Returner #policy-native ");
    try NativeCloakPolicy.speech(&original, &observer_a, &observer_b, "policy-before", true);
    var ident_buffer: [64]u8 = undefined;
    var ident_len: usize = 0;
    var mask_buffer: [512]u8 = undefined;
    var old_host_buffer: [cloak.max_cloak_len]u8 = undefined;
    const epoch = @as(u64, @intCast(initial_wall)) / 1000 / b_config.cloak_anon_epoch_secs;
    const old_host = try cloak.cloakOpaqueEpochV4(&old_host_buffer, &key, "203.0.113.9", epoch, b_config.cloak_anon_epoch_secs, .{});
    var host_was_original = false;
    original_server.world.lockWrite();
    for (original_server.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
        if (!slot.occupied or !std.mem.eql(u8, slot.value.session.displayName(), "Returner")) continue;
        const actual_ident = slot.value.session.username();
        ident_len = actual_ident.len;
        @memcpy(ident_buffer[0..ident_len], actual_ident);
        host_was_original = std.mem.eql(u8, old_host, slot.value.session.host());
    };
    original_server.world.unlockWrite();
    try std.testing.expect(ident_len != 0 and host_was_original);
    const mask = try std.fmt.bufPrint(&mask_buffer, "Returner!{s}@{s}", .{ ident_buffer[0..ident_len], old_host });
    try NativeCloakPolicy.quit(&original, a.server, b.server, "Returner");
    var command_buffer: [1024]u8 = undefined;
    phase = .install;
    const Admin = struct { client: *LiveClient, nick: []const u8 };
    const admins = [_]Admin{ .{ .client = &admin_a, .nick = "PolicyAdminA" }, .{ .client = &admin_b, .nick = "PolicyAdminB" } };
    var reply_buffer: [256]u8 = undefined;
    // Channel list modes and WARD have actual signed mesh distribution. The
    // node-local Services/ACCESS policies are independently authored at each
    // authority; this test never treats a local rule as mesh replicated.
    if (kind == .ward) {
        if (!cross_node) {
            try NativeCloakPolicy.command(&admin_a, try std.fmt.bufPrint(&command_buffer, "WARD ADD mask {s} mesh expel 0 :continuity-ward\r\n", .{mask}), "mesh/expel proof=");
            try NativeCloakPolicy.wardReady(b.server, mask, true);
        }
    } else if (kind == .ban or kind == .exempt or kind == .invex or kind == .quiet) {
        const mode = switch (kind) {
            .ban => "+b",
            .exempt => "+e",
            .invex => "+iI",
            .quiet => "+Z",
            else => unreachable,
        };
        if (kind == .exempt) try NativeCloakPolicy.command(&admin_a, "MODE #policy-native +b *!*@*\r\n", " MODE #policy-native +b");
        try NativeCloakPolicy.command(&admin_a, try std.fmt.bufPrint(&command_buffer, "MODE #policy-native {s} {s}\r\n", .{ mode, mask }), try std.fmt.bufPrint(&reply_buffer, " MODE #policy-native {s}", .{mode}));
        try NativeCloakPolicy.channelReady(b.server, kind, mask);
    } else for (admins, 0..) |admin, index| {
        if (!cross_node and index == 0) continue;
        switch (kind) {
            .access => {
                try NativeCloakPolicy.command(admin.client, try std.fmt.bufPrint(&command_buffer, "ACCESS #policy-native ADD VOICE {s} {d}\r\n", .{ mask, if (cross_node) @as(u64, 2 * 14 * 24 * 60 * 60) else 0 }), try std.fmt.bufPrint(&reply_buffer, " 801 {s} #policy-native VOICE ", .{admin.nick}));
                try NativeCloakPolicy.command(admin.client, "ACCESS #policy-native LIST\r\n", try std.fmt.bufPrint(&reply_buffer, " 805 {s} #policy-native ", .{admin.nick}));
                try expectContains(admin.client.written(), mask);
            },
            .akick => {
                try NativeCloakPolicy.command(admin.client, "CHANNEL REGISTER #policy-native\r\n", "Channel #policy-native registered to admin");
                try NativeCloakPolicy.command(admin.client, try std.fmt.bufPrint(&command_buffer, "CHANNEL AKICK #policy-native ADD {s} continuity-akick\r\n", .{mask}), "AKICK added on #policy-native:");
                try NativeCloakPolicy.command(admin.client, "CHANNEL AKICK #policy-native LIST\r\n", "End of AKICK list for #policy-native");
                try expectContains(admin.client.written(), mask);
            },
            .saccess => {
                try NativeCloakPolicy.command(admin.client, try std.fmt.bufPrint(&command_buffer, "SACCESS ADD DENY {s} {d} :continuity-saccess\r\n", .{ mask, if (cross_node) @as(u64, 2 * 14 * 24 * 60 * 60) else 0 }), try std.fmt.bufPrint(&reply_buffer, " 801 {s} * DENY ", .{admin.nick}));
                try NativeCloakPolicy.command(admin.client, "SACCESS LIST\r\n", try std.fmt.bufPrint(&reply_buffer, " 805 {s} * ", .{admin.nick}));
                try expectContains(admin.client.written(), mask);
            },
            else => unreachable,
        }
    }
    if (kind == .access) {
        // +m is mesh channel state, unlike the independently installed ACCESS
        // rows. Issue one real transition: a later node's no-op has no echo.
        try NativeCloakPolicy.command(if (cross_node) &admin_a else &admin_b, "MODE #policy-native +m\r\n", " MODE #policy-native +m");
        for ([_]*Server{ a.server, b.server }) |authority| {
            const deadline = platform.monotonicMillis() + 5_000;
            while (true) {
                authority.world.lockWrite();
                const moderated = authority.world.channelHasFlag("#policy-native", .moderated);
                authority.world.unlockWrite();
                if (moderated) break;
                if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
                testSleepMs(1);
            }
        }
        try nativeCloakPing(&admin_a, "policy-moderated-ready-a");
        try nativeCloakPing(&admin_b, "policy-moderated-ready-b");
    }
    var before_a = try NativeCloakPolicy.policyImage(a.server, kind);
    defer allocator.free(before_a);
    var before_b = try NativeCloakPolicy.policyImage(b.server, kind);
    defer allocator.free(before_b);
    var online: ?LiveClient = null;
    defer if (online) |client| closeFd(client.fd);
    if (cross_node) {
        // SACCESS DENY is an admission gate. Keep an actual positive GRANT
        // control online, then prove its shared decision still matches after
        // rotation. WARD expel is installed after rotation because a live
        // matching expel is intentionally terminal before that boundary.
        if (kind == .saccess) try NativeCloakPolicy.command(&admin_a, try std.fmt.bufPrint(&command_buffer, "SACCESS ADD GRANT {s}\r\n", .{mask}), " 801 PolicyAdminA * GRANT ");
        online = try nativeCloakConnect(try a.server.boundPort(), "Returner", "returner", "203.0.113.9", false);
        online.?.reset();
    }
    // Existing timers observe candidate wall time. No rotation helper calls or
    // hand-pumped S2S; the old mask remains exactly as authored above.
    phase = .rotation;
    const boundary: i64 = @intCast((epoch + 1) * b_config.cloak_anon_epoch_secs * 1000);
    clock_a.wall_ms.store(boundary + 1000, .release);
    clock_b.wall_ms.store(boundary + 1000, .release);
    try nativeCloakPing(&admin_a, "policy-clock-a");
    try nativeCloakPing(&admin_b, "policy-clock-b");
    if (online) |*client| {
        var next_host_buffer: [cloak.max_cloak_len]u8 = undefined;
        const next_host = try cloak.cloakOpaqueEpochV4(&next_host_buffer, &key, "203.0.113.9", epoch + 1, a_config.cloak_anon_epoch_secs, .{});
        var change_buffer: [1024]u8 = undefined;
        const change = try std.fmt.bufPrint(&change_buffer, ":Returner!{s}@{s} CHGHOST {s} {s}\r\n", .{ ident_buffer[0..ident_len], old_host, ident_buffer[0..ident_len], next_host });
        try recvUntil(client, change, 300);
        try nativeCloakPing(client, "policy-online-rotation-complete");
        if (kind == .ward) {
            try NativeCloakPolicy.command(&admin_a, try std.fmt.bufPrint(&command_buffer, "WARD ADD mask {s} mesh expel 2419200 :continuity-ward\r\n", .{mask}), "mesh/expel proof=");
            try NativeCloakPolicy.wardReady(b.server, mask, true);
            try recvUntil(client, "Banned: continuity-ward", 300);
            try NativeCloakPolicy.eof(client);
            try NativeCloakPolicy.retired(a.server, b.server, "Returner");
            const accepted_a = try NativeCloakPolicy.policyImage(a.server, kind);
            errdefer allocator.free(accepted_a);
            const accepted_b = try NativeCloakPolicy.policyImage(b.server, kind);
            allocator.free(before_a);
            allocator.free(before_b);
            before_a = accepted_a;
            before_b = accepted_b;
        } else {
            if (kind == .saccess) {
                a.server.world.lockWrite();
                var granted = false;
                for (a.server.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
                    if (!slot.occupied or !std.mem.eql(u8, slot.value.session.displayName(), "Returner")) continue;
                    granted = switch (a.server.serverAccessDecision(&slot.value)) {
                        .grant => true,
                        else => false,
                    };
                };
                a.server.world.unlockWrite();
                try std.testing.expect(granted);
            }
            client.reset();
            try writeAllFd(client.fd, "JOIN #policy-native\r\n");
            if (kind == .ban or kind == .akick) {
                try recvUntil(client, " 474 Returner #policy-native ", 300);
                try nativeCloakPing(client, "policy-online-denied");
            } else {
                try recvUntil(client, " 366 Returner #policy-native ", 300);
                try NativeCloakPolicy.speech(client, &observer_a, &observer_b, "policy-online-after-rotation", kind != .quiet);
            }
            try NativeCloakPolicy.quit(client, a.server, b.server, "Returner");
            if (kind == .saccess) try NativeCloakPolicy.command(&admin_a, try std.fmt.bufPrint(&command_buffer, "SACCESS DELETE GRANT {s}\r\n", .{mask}), " 802 PolicyAdminA * GRANT ");
        }
        closeFd(client.fd);
        online = null;
    }
    const cases = [_]struct { nick: []const u8, user: []const u8, ip: []const u8, matches: bool }{
        .{ .nick = "Returner", .user = "returner", .ip = "203.0.113.9", .matches = true },
        .{ .nick = "Different", .user = "returner", .ip = "203.0.113.9", .matches = false },
        .{ .nick = "Returner", .user = "different", .ip = "203.0.113.9", .matches = false },
        .{ .nick = "Returner", .user = "returner", .ip = "203.0.113.10", .matches = false },
        .{ .nick = "Returner", .user = "returner", .ip = "::ffff:203.0.113.9", .matches = true },
    };
    phase = .cases;
    for ([_]*Server{ a.server, b.server }, 0..) |destination, destination_index| {
        if (!cross_node and destination_index == 0) continue;
        const author = if (destination_index == 0) &admin_a else &admin_b;
        for (cases, 0..) |case, case_index| {
            errdefer std.debug.print("native moderation destination: {d}, case: {d}\n", .{ destination_index, case_index });
            try NativeCloakPolicy.prepareProbes(&observer_a, &observer_b);
            var subject = try NativeCloakPolicy.open(try destination.boundPort(), case.nick, case.user, case.ip);
            defer closeFd(subject.fd);
            const registration_denied = case.matches and (kind == .saccess or kind == .ward);
            if (registration_denied) {
                try recvUntil(&subject, if (kind == .saccess) "ERROR :continuity-saccess" else "Banned: continuity-ward", 300);
                try NativeCloakPolicy.eof(&subject);
                try NativeCloakPolicy.finishProbes(author, &observer_a, &observer_b, null);
                try NativeCloakPolicy.retired(a.server, b.server, case.nick);
            } else {
                var case_reply_buffer: [256]u8 = undefined;
                try recvUntil(&subject, try std.fmt.bufPrint(&case_reply_buffer, " 001 {s} ", .{case.nick}), 300);
                try NativeCloakPolicy.finishProbes(author, &observer_a, &observer_b, &subject);
                // Check the actual new host at the owner, without exposing its IP to
                // an independent observer. All cases must be genuinely post-rotation.
                subject.reset();
                try writeAllFd(subject.fd, try std.fmt.bufPrint(&case_reply_buffer, "WHOIS {s}\r\n", .{case.nick}));
                try recvUntil(&subject, " 318 ", 300);
                var expected_host_buffer: [cloak.max_cloak_len]u8 = undefined;
                const expected_host = try cloak.cloakOpaqueEpochV4(&expected_host_buffer, &key, if (std.mem.startsWith(u8, case.ip, "::ffff:")) case.ip[7..] else case.ip, epoch + 1, b_config.cloak_anon_epoch_secs, .{});
                try expectContains(subject.written(), expected_host);
                subject.reset();
                try writeAllFd(subject.fd, "JOIN #policy-native\r\n");
                const join_denied = ((kind == .akick or kind == .ban) and case.matches) or ((kind == .exempt or kind == .invex) and !case.matches);
                if (join_denied) {
                    try recvUntil(&subject, if (kind == .invex) " 473 " else " 474 ", 300);
                    try nativeCloakPing(&subject, "policy-denial-processed");
                    try std.testing.expect(std.mem.indexOf(u8, subject.written(), " 366 ") == null);
                } else {
                    try recvUntil(&subject, " 366 ", 300);
                    if (kind == .access) {
                        destination.world.lockWrite();
                        const member_id = destination.world.findNick(case.nick);
                        const member_mode = if (member_id) |wid| destination.world.memberModes("#policy-native", wid) else null;
                        const granted_voice = if (member_mode) |modes| modes.canSpeakModerated() else false;
                        destination.world.unlockWrite();
                        try std.testing.expectEqual(case.matches, granted_voice);
                    }
                    var marker_buffer: [64]u8 = undefined;
                    const marker = try std.fmt.bufPrint(&marker_buffer, "policy-case-{d}", .{case_index});
                    try NativeCloakPolicy.speech(&subject, &observer_a, &observer_b, marker, if (kind == .access) case.matches else !(kind == .quiet and case.matches));
                }
                try NativeCloakPolicy.quit(&subject, a.server, b.server, case.nick);
            }
        }
    }
    try NativeCloakPolicy.expectPolicyImage(a.server, kind, before_a);
    try NativeCloakPolicy.expectPolicyImage(b.server, kind, before_b);
    // Positive SACCESS override is exact, not a wildcard that could conceal
    // lost denial enforcement; remove it and prove the original DENY again.
    phase = .grant_override;
    if (kind == .saccess) {
        try NativeCloakPolicy.command(&admin_b, try std.fmt.bufPrint(&command_buffer, "SACCESS ADD GRANT {s}\r\n", .{mask}), " 801 PolicyAdminB * GRANT ");
        try NativeCloakPolicy.prepareProbes(&observer_a, &observer_b);
        var granted = try NativeCloakPolicy.open(try b.server.boundPort(), "Returner", "returner", "203.0.113.9");
        defer closeFd(granted.fd);
        try recvUntil(&granted, " 001 Returner ", 300);
        try NativeCloakPolicy.finishProbes(&admin_b, &observer_a, &observer_b, &granted);
        try NativeCloakPolicy.quit(&granted, a.server, b.server, "Returner");
        try NativeCloakPolicy.command(&admin_b, try std.fmt.bufPrint(&command_buffer, "SACCESS DELETE GRANT {s}\r\n", .{mask}), " 802 PolicyAdminB * GRANT ");
        try NativeCloakPolicy.prepareProbes(&observer_a, &observer_b);
        var denied_again = try NativeCloakPolicy.open(try b.server.boundPort(), "Returner", "returner", "203.0.113.9");
        defer closeFd(denied_again.fd);
        try recvUntil(&denied_again, "ERROR :continuity-saccess", 300);
        try NativeCloakPolicy.eof(&denied_again);
        try NativeCloakPolicy.finishProbes(&admin_b, &observer_a, &observer_b, null);
        try NativeCloakPolicy.retired(a.server, b.server, "Returner");
    }
    phase = .delete;
    if (kind == .ward) {
        try NativeCloakPolicy.command(&admin_a, try std.fmt.bufPrint(&command_buffer, "WARD DEL mask {s}\r\n", .{mask}), "removed proof=");
        try NativeCloakPolicy.wardReady(b.server, mask, false);
    } else if (kind == .ban or kind == .exempt or kind == .invex or kind == .quiet) {
        const mode = switch (kind) {
            .ban => "-b",
            .exempt => "-e",
            .invex => "-iI",
            .quiet => "-Z",
            else => unreachable,
        };
        try NativeCloakPolicy.command(&admin_a, try std.fmt.bufPrint(&command_buffer, "MODE #policy-native {s} {s}\r\n", .{ mode, mask }), try std.fmt.bufPrint(&reply_buffer, " MODE #policy-native {s}", .{mode}));
        if (kind == .exempt) try NativeCloakPolicy.command(&admin_a, "MODE #policy-native -b *!*@*\r\n", " MODE #policy-native -b");
        try NativeCloakPolicy.channelRemoved(b.server, kind);
    } else for (admins, 0..) |admin, index| {
        if (!cross_node and index == 0) continue;
        switch (kind) {
            .access => try NativeCloakPolicy.command(admin.client, try std.fmt.bufPrint(&command_buffer, "ACCESS #policy-native DELETE VOICE {s}\r\n", .{mask}), try std.fmt.bufPrint(&reply_buffer, " 802 {s} #policy-native VOICE ", .{admin.nick})),
            .akick => try NativeCloakPolicy.command(admin.client, try std.fmt.bufPrint(&command_buffer, "CHANNEL AKICK #policy-native DEL {s}\r\n", .{mask}), "AKICK removed on #policy-native:"),
            .saccess => try NativeCloakPolicy.command(admin.client, try std.fmt.bufPrint(&command_buffer, "SACCESS DELETE DENY {s}\r\n", .{mask}), try std.fmt.bufPrint(&reply_buffer, " 802 {s} * DENY ", .{admin.nick})),
            else => unreachable,
        }
    }
    phase = .recovery;
    try NativeCloakPolicy.prepareProbes(&observer_a, &observer_b);
    var recovered = try NativeCloakPolicy.open(try b.server.boundPort(), "Returner", "returner", "203.0.113.9");
    defer closeFd(recovered.fd);
    try recvUntil(&recovered, " 001 Returner ", 300);
    try NativeCloakPolicy.finishProbes(&admin_b, &observer_a, &observer_b, &recovered);
    try NativeCloakPolicy.command(&recovered, "JOIN #policy-native\r\n", " 366 Returner #policy-native ");
    try NativeCloakPolicy.speech(&recovered, &observer_a, &observer_b, "policy-after-delete", kind != .access);
    try NativeCloakPolicy.privacy(observer_a.written());
    try NativeCloakPolicy.privacy(observer_b.written());
    if (cross_node and kind == .access) {
        // ACCESS uses the configured reactor wall clock. A short timeout is
        // exercised through actual ADD, PART/JOIN and speech, without changing
        // a Store clock/counter or rewriting a retained policy row.
        for (admins) |admin| try NativeCloakPolicy.command(admin.client, try std.fmt.bufPrint(&command_buffer, "ACCESS #policy-native ADD VOICE {s} 2\r\n", .{mask}), try std.fmt.bufPrint(&reply_buffer, " 801 {s} #policy-native VOICE ", .{admin.nick}));
        try NativeCloakPolicy.command(&recovered, "PART #policy-native :short timeout\r\n", " PART #policy-native ");
        try NativeCloakPolicy.command(&recovered, "JOIN #policy-native\r\n", " 366 Returner #policy-native ");
        try NativeCloakPolicy.speech(&recovered, &observer_a, &observer_b, "policy-before-access-expiry", true);
        clock_a.wall_ms.store(boundary + 4000, .release);
        clock_b.wall_ms.store(boundary + 4000, .release);
        try nativeCloakPing(&admin_a, "policy-expiry-clock-a");
        try nativeCloakPing(&admin_b, "policy-expiry-clock-b");
        try NativeCloakPolicy.command(&recovered, "PART #policy-native :expired timeout\r\n", " PART #policy-native ");
        try NativeCloakPolicy.command(&recovered, "JOIN #policy-native\r\n", " 366 Returner #policy-native ");
        try NativeCloakPolicy.speech(&recovered, &observer_a, &observer_b, "policy-after-access-expiry", false);
        try NativeCloakPolicy.quit(&recovered, a.server, b.server, "Returner");
        try NativeCloakPolicy.prepareProbes(&observer_a, &observer_b);
        var expired_a = try NativeCloakPolicy.open(try a.server.boundPort(), "Returner", "returner", "203.0.113.9");
        defer closeFd(expired_a.fd);
        try recvUntil(&expired_a, " 001 Returner ", 300);
        try NativeCloakPolicy.finishProbes(&admin_a, &observer_a, &observer_b, &expired_a);
        try NativeCloakPolicy.command(&expired_a, "JOIN #policy-native\r\n", " 366 Returner #policy-native ");
        try NativeCloakPolicy.speech(&expired_a, &observer_a, &observer_b, "policy-after-access-expiry-a", false);
        try NativeCloakPolicy.quit(&expired_a, a.server, b.server, "Returner");
    }
    if (cross_node and kind == .ward) {
        // WARD uses real epoch time, independently of the cloak fixture clock.
        // A real temporary signed rule first expels the live exact subject,
        // then ordinary registration accepts the same tuple after its deadline.
        try NativeCloakPolicy.command(&admin_a, try std.fmt.bufPrint(&command_buffer, "WARD ADD mask {s} mesh expel 1 :continuity-ward-expiry\r\n", .{mask}), "mesh/expel proof=");
        try NativeCloakPolicy.wardReady(b.server, mask, true);
        try recvUntil(&recovered, "Banned: continuity-ward-expiry", 300);
        try NativeCloakPolicy.eof(&recovered);
        try NativeCloakPolicy.retired(a.server, b.server, "Returner");
        a.server.world.lockWrite();
        const row = a.server.warden.find(.mask, mask) orelse {
            a.server.world.unlockWrite();
            return error.TestUnexpectedResult;
        };
        const expires = row.expires_ms;
        const stamped = row.created_ms;
        const setter_matches = std.mem.eql(u8, row.set_by, "PolicyAdminA");
        a.server.world.unlockWrite();
        try std.testing.expect(setter_matches);
        try std.testing.expectEqual(@as(i64, 1000), expires - stamped);
        const a_wire = try NativeCloakPolicy.policyImage(a.server, .ward);
        defer allocator.free(a_wire);
        const b_wire = try NativeCloakPolicy.policyImage(b.server, .ward);
        defer allocator.free(b_wire);
        try std.testing.expectEqualSlices(u8, a_wire, b_wire);
        while (platform.realtimeMillis() <= expires) testSleepMs(1);
        for ([_]*Server{ a.server, b.server }, 0..) |destination, index| {
            try NativeCloakPolicy.prepareProbes(&observer_a, &observer_b);
            var returned = try NativeCloakPolicy.open(try destination.boundPort(), "Returner", "returner", "203.0.113.9");
            defer closeFd(returned.fd);
            try recvUntil(&returned, " 001 Returner ", 300);
            try NativeCloakPolicy.finishProbes(if (index == 0) &admin_a else &admin_b, &observer_a, &observer_b, &returned);
            try NativeCloakPolicy.command(&returned, "JOIN #policy-native\r\n", " 366 Returner #policy-native ");
            try NativeCloakPolicy.speech(&returned, &observer_a, &observer_b, "policy-after-real-ward-expiry", true);
            try NativeCloakPolicy.quit(&returned, a.server, b.server, "Returner");
        }
    }
}

pub fn addExactWsMembershipTest(server: *Server, id: client_model.ClientId, channel: []const u8, nick: []const u8) !void {
    const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
    const membership = try domain.prepareMembership(channel, id, mediaKindBit(.voice));
    defer membership.deinit();
    const room = try server.media_rooms.prepareJoin(membership.preview(), channel, nick, .voice);
    defer room.deinit();
    const Cut = struct {
        domain: *media_routing.Domain,
        membership: *media_routing.PreparedMembership,
        room: *media_room.PreparedJoin,
        fn run(scope: *media_routing.Locked, ctx: @This()) !void {
            try ctx.membership.validateLocked(ctx.domain, scope);
            try ctx.room.validateLocked(ctx.domain, scope, ctx.membership);
            ctx.membership.commitLocked(ctx.domain, scope);
            ctx.room.commitLocked(ctx.domain, scope);
        }
    };
    try domain.withLocked(Cut{ .domain = domain, .membership = membership, .room = room }, Cut.run);
}

// CACHE DRAFT ONLY. Not promoted/compiled; actual module command regressions.
// Integrate after accepted preflight-reap design, never around old try-reap.
pub const AtomicAkickCommandFixture = struct {
    allocator: std.mem.Allocator,
    dir: std.Io.Dir,
    store: services_mod.OroStore,
    services: services_mod.Services,
    checker: @import("../sasl_bridge.zig").ServicesPlainChecker,
    server: *Server,
    actor_id: client_model.ClientId,
    server_open: bool,
    store_open: bool,
    const Self = @This();
    const Snapshot = struct {
        live: []u8,
        wal: []u8,
        pub fn deinit(self: Snapshot, allocator: std.mem.Allocator) void {
            allocator.free(self.live);
            allocator.free(self.wal);
        }
    };

    pub fn create(allocator: std.mem.Allocator, dir: std.Io.Dir) !*Self {
        const self = try allocator.create(Self);
        errdefer allocator.destroy(self);
        self.allocator = allocator;
        self.server_open = false;
        self.store_open = false;
        self.dir = dir;
        self.store = try services_mod.OroStore.open(allocator, std.testing.io, dir, "akick-command.wal");
        self.store_open = true;
        errdefer {
            self.store.deinit();
            self.store_open = false;
        }
        self.services = services_mod.Services.initWithConfig(&self.store, null, .{ .pbkdf2_rounds = 1 });
        self.checker = .{ .services = &self.services };
        var scratch: [2048]u8 = undefined;
        _ = try self.services.registerAccount("admin", "atomic-command-proof", &scratch);
        _ = try self.services.registerAccount("member", "atomic-command-proof", &scratch);
        try self.openServer(false);
        errdefer self.closeServer();
        try self.command("CHANNEL REGISTER #atomic", "Channel #atomic registered to admin");
        try self.command("JOIN #atomic", " 366 AtomicAdmin #atomic ");
        // New channels begin +nt. Verify real operator membership, then
        // exercise BOTH actual transitions rather than waiting on a no-op echo.
        const actor_modes = self.server.world.memberModes("#atomic", worldIdFromClient(self.actor_id)).?;
        try std.testing.expect(actor_modes.isOperator());
        try std.testing.expect(self.server.world.channelHasFlag("#atomic", .no_external));
        try self.command("MODE #atomic -n", " MODE #atomic -n");
        try std.testing.expect(!self.server.world.channelHasFlag("#atomic", .no_external));
        try self.command("MODE #atomic +n", " MODE #atomic +n");
        try std.testing.expect(self.server.world.channelHasFlag("#atomic", .no_external));
        return self;
    }

    fn openServer(self: *Self, replay: bool) !void {
        self.server = try createTestServer(self.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .crypto_io = std.testing.io,
            .account_services = &self.services,
            .sasl_checker = self.checker.checker(),
            .allow_plaintext_password_sasl = true,
            .oper_registry = try oper_mod.OperRegistry.init(&test_oper_bindings),
        });
        self.server_open = true;
        errdefer self.closeServer();
        try self.server.ensureModuleRuntime();
        if (replay) _ = try self.server.replayServicesLiveStateFallible(&self.services);
        server_mod.current_reactor = &self.server.reactors[0];
        self.actor_id = try self.server.rx().clients.alloc(ConnState.init(-1));
        const actor = self.server.connFor(self.actor_id).?;
        actor.token = try tokenFromId(self.actor_id);
        actor.overflow_allocator = self.allocator;
        actor.test_sendq_capture = true; // Explicit fd=-1 sink, never kernel SEND custody.
        self.server.injectSessionState(actor);
        try self.dispatch("CAP REQ :sasl");
        try self.dispatch("AUTHENTICATE PLAIN");
        var encoded: [64]u8 = undefined;
        const credentials = std.base64.standard.Encoder.encode(&encoded, "\x00admin\x00atomic-command-proof");
        var line: [128]u8 = undefined;
        try self.dispatch(try std.fmt.bufPrint(&line, "AUTHENTICATE {s}", .{credentials}));
        try self.dispatch("CAP END");
        try self.dispatch("NICK AtomicAdmin");
        try self.dispatch("USER admin 0 * :Atomic command fixture");
        try std.testing.expectEqualStrings("admin", actor.session.account().?);
        try std.testing.expect(actor.session.isOper());
        try expectContains(actor.send_buf[0..actor.send_len], " 903 ");
        try expectContains(actor.send_buf[0..actor.send_len], " 381 AtomicAdmin ");
    }

    pub fn dispatch(self: *Self, line: []const u8) !void {
        server_mod.current_reactor = &self.server.reactors[0];
        self.server.world.lockWrite();
        defer self.server.world.unlockWrite();
        try self.server.processLiveLine(self.actor_id, self.server.connFor(self.actor_id).?, line);
    }
    pub fn command(self: *Self, line: []const u8, expected: []const u8) !void {
        const actor = self.server.connFor(self.actor_id).?;
        try std.testing.expect(actor.fd < 0 and actor.test_sendq_capture and !Server.kernelOwnsConnStorage(actor));
        // Unit capture sink fd=-1 has no kernel SEND custody.
        actor.send_len = 0;
        actor.send_offset = 0;
        try self.dispatch(line);
        const actual = actor.send_buf[0..actor.send_len];
        if (std.mem.startsWith(u8, line, "CLEAR ") and std.mem.indexOf(u8, actual, expected) == null) {
            std.debug.print("retirement-stage=clear-unexpected-reply oper={any} member={any} parser_or_plan_refusal={any} partial={any} missing_channel={any}\n", .{
                actor.session.isOper(),
                self.server.world.isMember("#atomic", worldIdFromClient(self.actor_id)),
                std.mem.indexOf(u8, actual, "Cannot clear channel users") != null,
                std.mem.indexOf(u8, actual, "FAIL CLEAR PARTIAL") != null,
                std.mem.indexOf(u8, actual, " 403 ") != null,
            });
        }
        try expectContains(actual, expected);
    }
    pub fn addRegistered(self: *Self, nick: []const u8, account: ?[]const u8) !client_model.ClientId {
        const id = try self.server.rx().clients.alloc(ConnState.init(-1));
        const conn = self.server.connFor(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = self.allocator;
        conn.test_sendq_capture = true; // Explicit fd=-1 unit recipient.
        self.server.injectSessionState(conn);
        server_mod.current_reactor = &self.server.reactors[0];
        if (account) |name| {
            try self.server.processLiveLine(id, conn, "CAP REQ :sasl");
            try self.server.processLiveLine(id, conn, "AUTHENTICATE PLAIN");
            var raw: [128]u8 = undefined;
            const credentials = try std.fmt.bufPrint(&raw, "\x00{s}\x00atomic-command-proof", .{name});
            var encoded: [192]u8 = undefined;
            const value = std.base64.standard.Encoder.encode(&encoded, credentials);
            var line: [256]u8 = undefined;
            try self.server.processLiveLine(id, conn, try std.fmt.bufPrint(&line, "AUTHENTICATE {s}", .{value}));
            try self.server.processLiveLine(id, conn, "CAP END");
        }
        var line: [256]u8 = undefined;
        try self.server.processLiveLine(id, conn, try std.fmt.bufPrint(&line, "NICK {s}", .{nick}));
        try self.server.processLiveLine(id, conn, "USER member 0 * :Atomic member");
        try self.server.processLiveLine(id, conn, "JOIN #atomic");
        try std.testing.expect(self.server.world.isMember("#atomic", worldIdFromClient(id)));
        return id;
    }

    pub fn snapshot(self: *Self) !Snapshot {
        const live = try akick_checkpoint.encode(std.testing.allocator, &self.server.chan_akick);
        errdefer std.testing.allocator.free(live);
        const wal = try self.dir.readFileAlloc(std.testing.io, "akick-command.wal", std.testing.allocator, .limited(16 * 1024 * 1024));
        return .{ .live = live, .wal = wal };
    }
    fn closeServer(self: *Self) void {
        if (!self.server_open) return;
        server_mod.current_reactor = null;
        self.server.deinit();
        self.allocator.destroy(self.server);
        self.server_open = false;
    }
    pub fn coldReopen(self: *Self) !void {
        self.closeServer();
        self.store.deinit();
        self.store_open = false;
        self.store = try services_mod.OroStore.open(self.allocator, std.testing.io, self.dir, "akick-command.wal");
        self.store_open = true;
        self.services = services_mod.Services.initWithConfig(&self.store, null, .{ .pbkdf2_rounds = 1 });
        self.checker = .{ .services = &self.services };
        try self.openServer(true);
    }
    pub fn deinit(self: *Self) void {
        self.closeServer();
        if (self.store_open) self.store.deinit();
        self.allocator.destroy(self);
    }
};

pub const RetirementTlsPeer = struct {
    owner: *AtomicAkickCommandFixture,
    server: *Server,
    pair: *DaemonOutputTestPair,
    id: client_model.ClientId,
    peer_fd: i32,
    pub fn create(owner: *AtomicAkickCommandFixture, nick: []const u8, account: ?[]const u8) !@This() {
        return createTransport(owner, nick, account, false);
    }
    pub fn createWs(owner: *AtomicAkickCommandFixture, nick: []const u8, account: ?[]const u8) !@This() {
        return createTransport(owner, nick, account, true);
    }
    pub fn createTransport(owner: *AtomicAkickCommandFixture, nick: []const u8, account: ?[]const u8, ws: bool) !@This() {
        const pair = try DaemonOutputTestPair.createSuite(.tls13, 0x1301);
        errdefer pair.destroy();
        const sockets = try sameIPTestSocketPair();
        var accepted_owned = true;
        errdefer {
            if (accepted_owned) closeFd(sockets[0]);
            closeFd(sockets[1]);
        }
        try os_runtime.setNonblocking(sockets[0]);
        const id = try owner.server.rx().clients.alloc(ConnState.init(-1));
        errdefer owner.closeServer();
        const conn = owner.server.connFor(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = owner.allocator;
        owner.server.injectSessionState(conn);
        var empty = try tls_conn.TlsConn.init(std.testing.allocator, pair.tls.cfg13);
        var empty_owned = true;
        errdefer if (empty_owned) empty.deinit();
        const owned = try owner.allocator.create(tls_conn.TlsConn);
        owned.* = pair.tls;
        pair.tls = empty;
        empty_owned = false;
        // Actual accepted descriptor/SendQ custody belongs to the Server.
        // This fixture drives its genuine SEND SQEs and matching CQEs below.
        conn.fd = sockets[0];
        accepted_owned = false;
        conn.tls = owned;
        conn.is_tls = true;
        conn.test_sendq_capture = false;
        var self = @This(){ .owner = owner, .server = owner.server, .pair = pair, .id = id, .peer_fd = sockets[1] };
        errdefer self.closeOwnedConnection() catch @panic("failed fixture retained kernel ownership");
        if (ws) {
            conn.ws = try owner.allocator.create(WsState);
            conn.ws.?.* = .{};
            try owner.server.driveWs(id, conn, "GET /irc HTTP/1.1\r\nHost: retirement.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: onyx.irc-media.v1\r\n\r\n");
            try std.testing.expect(conn.ws.?.phase == .open and wsAdmitsBinaryApplication(conn.ws.?));
            const response = try self.plaintext();
            defer std.testing.allocator.free(response);
            try expectContains(response, "101 Switching Protocols");
        }
        if (account) |name| {
            try self.call("CAP REQ :sasl");
            try self.call("AUTHENTICATE PLAIN");
            var raw: [128]u8 = undefined;
            const credentials = try std.fmt.bufPrint(&raw, "\x00{s}\x00atomic-command-proof", .{name});
            var encoded: [192]u8 = undefined;
            const value = std.base64.standard.Encoder.encode(&encoded, credentials);
            var line: [256]u8 = undefined;
            try self.call(try std.fmt.bufPrint(&line, "AUTHENTICATE {s}", .{value}));
            try self.call("CAP END");
        }
        var line: [256]u8 = undefined;
        try self.call(try std.fmt.bufPrint(&line, "NICK {s}", .{nick}));
        try self.call("USER media 0 * :Retirement packet fixture");
        if (account) |name| try std.testing.expectEqualStrings(name, conn.session.account().?);
        try std.testing.expect(conn.session.registered() and conn.tls.?.handshakeDone());
        try self.call("JOIN #atomic");
        try self.call("JOIN #unrelated-media");
        try self.drain();
        return self;
    }
    pub fn call(self: *@This(), line: []const u8) !void {
        server_mod.current_reactor = &self.server.reactors[0];
        self.server.world.lockWrite();
        defer self.server.world.unlockWrite();
        const conn = self.server.connFor(self.id).?;
        if (conn.ws != null) {
            var text: [4096]u8 = undefined;
            const payload = try std.fmt.bufPrint(&text, "{s}\r\n", .{line});
            var frame: [4128]u8 = undefined;
            const encoded = try websocket.encodeFrame(WsState.max_media_frame, .{ .opcode = .text, .mask_key = .{ 1, 2, 3, 4 } }, payload, &frame);
            try self.server.driveWs(self.id, conn, encoded);
        } else try self.server.processLiveLine(self.id, conn, line);
    }
    pub fn binary(self: *@This(), bytes: []const u8) !void {
        var frame: [4096]u8 = undefined;
        const encoded = try websocket.encodeFrame(WsState.max_media_frame, .{ .opcode = .binary, .mask_key = .{ 4, 3, 2, 1 } }, bytes, &frame);
        server_mod.current_reactor = &self.server.reactors[0];
        self.server.world.lockWrite();
        defer self.server.world.unlockWrite();
        try self.server.driveWs(self.id, self.server.connFor(self.id).?, encoded);
    }

    fn closeRetryable(err: anyerror) bool {
        return err == error.PendingMembership or err == error.OutputBarrierPending;
    }

    fn logRetirementFailure(self: *@This(), operation: []const u8, err: anyerror) void {
        if (self.server.connFor(self.id)) |conn| {
            std.debug.print("retirement fixture {s} failed id={d}:{d}:{d} error={s} fd={d} closing={} send={} zc={} cancel={} len={} off={} overflow={} tls={} tx={} rx={} control={} deferred={} ku_pending={} ku_sent={} prefix={}\n", .{
                operation,
                self.id.shard,
                self.id.slot,
                self.id.gen,
                @errorName(err),
                conn.fd,
                conn.closing,
                conn.send_armed,
                conn.send_zc_armed,
                conn.send_cancel_pending,
                conn.send_len,
                conn.send_offset,
                conn.send_overflow.items.len,
                conn.tls != null,
                conn.tls_tx_offloaded,
                conn.tls_rx_offloaded,
                conn.tls_control_charge,
                conn.tls_deferred_charge,
                if (conn.tls) |t| t.tx_ku_reply_pending else false,
                if (conn.tls) |t| t.tx_ku_reply_sent else @as(u3, 0),
                conn.tls_kernel_prefix_remaining,
            });
        } else {
            std.debug.print("retirement fixture {s} failed id={d}:{d}:{d} error={s} row=retired peer_fd={d}\n", .{
                operation,
                self.id.shard,
                self.id.slot,
                self.id.gen,
                @errorName(err),
                self.peer_fd,
            });
        }
    }

    fn driveKernelSends(self: *@This()) !void {
        try std.testing.expect(self.owner.server_open and self.server.reactors.len == 1);
        server_mod.current_reactor = &self.server.reactors[0];
        const deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
        while (true) {
            var pending = false;
            self.server.world.lockWrite();
            const armed = blk: {
                errdefer self.server.world.unlockWrite();
                self.server.abortPoisonedDeliveries();
                for (self.server.rx().clients.slots.items) |*slot| {
                    if (!slot.occupied) continue;
                    const conn = &slot.value;
                    if (conn.fd < 0) {
                        try std.testing.expect(conn.test_sendq_capture and !Server.kernelOwnsConnStorage(conn));
                        continue;
                    }
                    if (conn.closing and !Server.kernelOwnsConnStorage(conn)) {
                        self.server.closeConn(conn.token, conn.close_reason) catch |err| {
                            if (!closeRetryable(err)) return err;
                        };
                        continue;
                    }
                    try self.server.armSendIfNeeded(conn);
                    if (Server.hasUnsentOutput(conn) or (conn.closing and Server.kernelOwnsConnStorage(conn))) pending = true;
                }
                break :blk pending;
            };
            self.server.world.unlockWrite();
            if (!armed) return;
            if (deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) {
                self.logRetirementFailure("drive-kernel-sends", error.TestTimeout);
                return error.TestTimeout;
            }
            _ = try self.server.rx().ring.submit();
            var handler = CompletionHandler{ .server = self.server };
            var cqes: [ringlane.max_cqe_batch]reactor_backend.CompletionBuffer = undefined;
            _ = try self.server.rx().ring.reapCompletions(cqes[0..], 0, &handler);
            if (handler.err) |err| {
                self.logRetirementFailure("reap-kernel-sends", err);
                return err;
            }
            std.Thread.yield() catch {};
        }
    }
    pub fn closeOwnedConnection(self: *@This()) !void {
        if (!self.owner.server_open) return;
        const deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
        while (true) {
            const live = self.server.connFor(self.id) orelse return;
            server_mod.current_reactor = &self.server.reactors[0];
            self.server.world.lockWrite();
            var close_failure: ?anyerror = null;
            self.server.closeConn(live.token, "packet fixture close") catch |err| {
                close_failure = err;
            };
            self.server.world.unlockWrite();
            if (close_failure) |err| if (!closeRetryable(err)) {
                self.logRetirementFailure("close-owned-connection", err);
                return err;
            };
            self.driveKernelSends() catch |err| {
                self.logRetirementFailure("close-owned-drive", err);
                return err;
            };
            if (self.server.connFor(self.id) == null) return;
            if (deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) {
                self.logRetirementFailure("close-owned-connection", error.TestTimeout);
                return error.TestTimeout;
            }
            std.Thread.yield() catch {};
        }
    }
    pub fn plaintext(self: *@This()) ![]u8 {
        try self.driveKernelSends();
        // Other peers' completed sends may have retired their SendQ already.
        // Their ciphertext remains in their own socket, never discarded here.
        const allocator = std.testing.allocator;
        var cipher: std.ArrayList(u8) = .empty;
        defer cipher.deinit(allocator);
        var bytes: [4096]u8 = undefined;
        while (true) {
            var ready = [_]posix.pollfd{.{ .fd = self.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&ready, 0) == 0) break;
            const count = try readFd(self.peer_fd, &bytes);
            if (count == 0) break;
            try cipher.appendSlice(allocator, bytes[0..count]);
        }
        try std.testing.expect(cipher.items.len != 0);
        // Completion plus stream exhaustion yields complete real TLS records;
        // decode verifies every record with the original paired client keys.
        return if (self.server.connFor(self.id) == null)
            self.pair.decodeClosed(cipher.items)
        else
            self.pair.decode(cipher.items);
    }
    pub fn drain(self: *@This()) !void {
        if (!self.owner.server_open) return;
        try self.driveKernelSends();
        // Drains are optional after a peer has already been closed. A stream
        // socket reports EOF as readable, with no ciphertext left to decode.
        // Keep plaintext() strict for required payload assertions; only this
        // cleanup path accepts an empty EOF after the server retired the row.
        const allocator = std.testing.allocator;
        var cipher: std.ArrayList(u8) = .empty;
        defer cipher.deinit(allocator);
        var bytes: [4096]u8 = undefined;
        var peer_eof = false;
        while (true) {
            var ready = [_]posix.pollfd{.{ .fd = self.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&ready, 0) == 0) break;
            const count = try readFd(self.peer_fd, &bytes);
            if (count == 0) {
                peer_eof = true;
                break;
            }
            try cipher.appendSlice(allocator, bytes[0..count]);
        }
        if (cipher.items.len == 0) {
            if (peer_eof and self.server.connFor(self.id) == null) return;
            if (peer_eof) return error.TestUnexpectedResult;
            return;
        }
        const text = if (self.server.connFor(self.id) == null)
            try self.pair.decodeClosed(cipher.items)
        else
            try self.pair.decode(cipher.items);
        defer {
            std.crypto.secureZero(u8, text);
            std.testing.allocator.free(text);
        }
    }
    pub fn deinit(self: *@This()) void {
        self.closeOwnedConnection() catch |err| {
            self.logRetirementFailure("deinit-release", err);
            // A deferred cleanup must not mask the test's original error or
            // free an adapter still referenced by a live kernel send. Retire
            // the whole owning Server as the safe fallback before pair release.
            if (self.server.connFor(self.id) != null and self.owner.server_open) self.owner.closeServer();
        };
        closeFd(self.peer_fd);
        self.pair.destroy();
    }
};

pub const RetirementPacketProof = struct {
    const capability = @import("../../substrate/media_capability.zig");
    const rtp = @import("../../proto/rtp_profile.zig");
    const stun = @import("../../proto/stun.zig");
    pub const Leg = enum { native, rtc };
    pub const Cut = enum { part, kick, clear, akick, media_leave, quit, close };
    pub const Credentials = struct {
        identity: media_routing.EndpointObservation,
        native_keys: capability.Keys = .{ .c2s_frame = @splat(0), .s2c_frame = @splat(0), .c2s_feedback = @splat(0), .s2c_feedback = @splat(0) },
        rtc: media_plane_mod.Creds = .{ .ufrag = @splat(0), .pwd = @splat(0) },
        pub fn wipe(self: *@This()) void {
            self.native_keys.wipe();
            std.crypto.secureZero(u8, &self.rtc.pwd);
        }
    };
    pub fn offer(peer: *RetirementTlsPeer, channel: []const u8, leg: Leg) !Credentials {
        var line: [256]u8 = undefined;
        try peer.call(try std.fmt.bufPrint(&line, "MEDIA OFFER {s} cadencevox", .{channel}));
        // Decrypt the real issuer records before borrowing current endpoint
        // metadata, as the positive protected-output boundary does.
        const plaintext = try peer.plaintext();
        defer {
            std.crypto.secureZero(u8, plaintext);
            std.testing.allocator.free(plaintext);
        }
        const domain = peer.server.media_plane.routing_domain.?;
        const FindCall = struct {
            channel: []const u8,
            domain: *media_routing.Domain,
            fn run(scope: *media_routing.Locked, ctx: @This()) !media_routing.CallId {
                return (try ctx.domain.callForChannelLocked(scope, ctx.channel)) orelse error.TestUnexpectedResult;
            }
        };
        const call_id = domain.withLocked(FindCall{ .channel = channel, .domain = domain }, FindCall.run) catch |err| {
            const current = peer.server.connFor(peer.id);
            std.debug.print("retirement-stage=initial-offer-missing-call registered={any} member={any} fd_live={any} tls_ready={any} secure_refusal={any} no_codecs={any} command_unavailable={any}\n", .{
                if (current) |conn| conn.session.registered() else false,
                peer.server.world.isMember(channel, worldIdFromClient(peer.id)),
                if (current) |conn| conn.fd >= 0 else false,
                if (current) |conn| if (conn.tls) |tls| tls.handshakeDone() else false else false,
                std.mem.indexOf(u8, plaintext, "SECURE_SIGNALING_REQUIRED") != null,
                std.mem.indexOf(u8, plaintext, "NO_CODECS") != null,
                std.mem.indexOf(u8, plaintext, " 421 ") != null,
            });
            return err;
        };
        if (leg == .native) {
            var it = peer.server.native_media.physical_endpoints.iterator();
            while (it.next()) |entry| {
                if (!entry.key_ptr.client.eql(peer.id) or !std.meta.eql(entry.key_ptr.call, call_id)) continue;
                var encoded: [std.base64.standard.Encoder.calcSize(32)]u8 = undefined;
                defer std.crypto.secureZero(u8, &encoded);
                const key = std.base64.standard.Encoder.encode(&encoded, &entry.value_ptr.master);
                try std.testing.expect(std.mem.indexOf(u8, plaintext, "NATIVE-MACKEY") != null);
                try std.testing.expect(std.mem.indexOf(u8, plaintext, key) != null);
                return .{ .identity = entry.value_ptr.identity, .native_keys = entry.value_ptr.keys };
            }
        } else {
            var it = peer.server.media_plane.physical_rows.iterator();
            while (it.next()) |entry| {
                if (!entry.key_ptr.client.eql(peer.id) or !std.meta.eql(entry.key_ptr.call, call_id)) continue;
                try std.testing.expectEqual(media_routing.SecurityMode.legacy_group, entry.value_ptr.identity.mode);
                try std.testing.expect(std.mem.indexOf(u8, plaintext, &entry.value_ptr.endpoint.ufrag) != null);
                try std.testing.expect(std.mem.indexOf(u8, plaintext, &entry.value_ptr.endpoint.pwd) != null);
                return .{ .identity = entry.value_ptr.identity, .rtc = .{ .ufrag = entry.value_ptr.endpoint.ufrag, .pwd = entry.value_ptr.endpoint.pwd } };
            }
        }
        return error.TestUnexpectedResult;
    }
    pub fn send(socket: *native_media_mod.MediaSocket, target: native_media_mod.TransportAddress, peer: *const Credentials, leg: Leg, sequence: u16) !void {
        var wire: [512]u8 = undefined;
        if (leg == .native) {
            var clear: [256]u8 = undefined;
            const size = try cadence_frame.encode(.{ .band_id = cadence_frame.MEDIA_BAND_FLOOR, .stream_id = peer.identity.stream_id, .sequence = sequence, .timestamp = sequence, .keyframe = false, .codec = .cadencevox_audio, .payload = "retirement-valid-native" }, &clear);
            socket.sendTo(target, try cadence_frame.appendNativeMediaMacWithKey(&peer.native_keys.c2s_frame, clear[0..size], &wire));
        } else {
            const packet = try rtp.encodePacket(.{ .header = .{ .payload_type = 111, .sequence = sequence, .timestamp = @as(u32, sequence) * 960, .ssrc = peer.identity.stream_id }, .payload = "retirement-valid-rtc" }, &wire);
            socket.sendTo(target, packet);
        }
    }
    pub fn receive(socket: *native_media_mod.MediaSocket, receiver: *const Credentials, sender: *const Credentials, leg: Leg) !void {
        var wire: [1024]u8 = undefined;
        const packet = socket.recvFrom(&wire) orelse return error.TestTimeout;
        if (leg == .native) {
            const clear = try cadence_frame.verifyNativeMediaMacWithKey(&receiver.native_keys.s2c_frame, packet.data);
            const decoded = try cadence_frame.decode(clear);
            try std.testing.expectEqual(sender.identity.stream_id, decoded.stream_id);
            try std.testing.expectEqualStrings("retirement-valid-native", decoded.payload);
        } else {
            const decoded = try rtp.decodePacket(packet.data);
            try std.testing.expectEqual(sender.identity.stream_id, decoded.packet.header.ssrc);
            try std.testing.expectEqualStrings("retirement-valid-rtc", decoded.packet.payload);
        }
    }
    fn bindRtc(socket: *native_media_mod.MediaSocket, target: native_media_mod.TransportAddress, peer: *const Credentials, serial: u8) !void {
        var username: [@import("../../substrate/media_transport.zig").ufrag_len + 5]u8 = undefined;
        @memcpy(username[0..peer.rtc.ufrag.len], &peer.rtc.ufrag);
        @memcpy(username[peer.rtc.ufrag.len..], ":peer");
        const request = try stun.buildBindingRequest(std.testing.allocator, @splat(serial), .{ .username = &username, .integrity_key = &peer.rtc.pwd, .fingerprint = true });
        defer std.testing.allocator.free(request);
        socket.sendTo(target, request);
        var response: [1024]u8 = undefined;
        const packet = socket.recvFrom(&response) orelse return error.TestTimeout;
        try std.testing.expect(try stun.verifyMessageIntegrity(packet.data, &peer.rtc.pwd));
        try std.testing.expect(try stun.verifyFingerprint(packet.data));
    }
    fn awaitNativeBoundAndSettled(server: *Server, peer: *const Credentials) !void {
        const domain = server.media_plane.routing_domain.?;
        const Observe = struct {
            server: *Server,
            domain: *media_routing.Domain,
            fn run(scope: *media_routing.Locked, ctx: @This()) !bool {
                const state = try ctx.server.media_plane.routingEgressStateLocked(ctx.domain, scope);
                return state.queued == 0 and !state.inflight;
            }
        };
        const deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
        while (true) {
            const bound = blk: {
                lockSpin(&server.native_media.mutex);
                defer server.native_media.mutex.unlock();
                const row = server.native_media.physical_endpoints.getPtr(.{ .call = peer.identity.stamp.endpoint.call, .client = peer.identity.stamp.offering_client, .leg = .native }) orelse return error.TestUnexpectedResult;
                break :blk row.remote != null;
            };
            // Remote is published by the real MAC-authenticated UDP worker.
            // Taking Domain after this observation joins its complete fanout,
            // preventing a false empty-queue observation before ingress starts.
            if (bound and try domain.withLocked(Observe{ .server = server, .domain = domain }, Observe.run)) return;
            if (deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) {
                std.debug.print("retirement-stage=warm-bind-settle-timeout bound={any} accepted={d} refused={d} errors={d} busy={d}\n", .{ bound, server.native_media.routed_accepted.load(.acquire), server.native_media.routed_refused.load(.acquire), server.native_media.routed_errors.load(.acquire), server.native_media.test_routed_busy.load(.acquire) });
                return error.TestTimeout;
            }
            std.Thread.yield() catch {};
        }
    }
    pub fn warm(server: *Server, sockets: *[3]native_media_mod.MediaSocket, peers: *[3]Credentials, target: native_media_mod.TransportAddress, leg: Leg) !void {
        if (leg == .rtc) {
            for (sockets, peers, 0..) |*socket, *peer, n| try bindRtc(socket, target, peer, @intCast(0xa0 + n));
            try send(&sockets[1], target, &peers[1], leg, 1);
            try receive(&sockets[0], &peers[0], &peers[1], leg);
            try receive(&sockets[2], &peers[2], &peers[1], leg);
            try send(&sockets[2], target, &peers[2], leg, 1);
            try receive(&sockets[0], &peers[0], &peers[2], leg);
            try receive(&sockets[1], &peers[1], &peers[2], leg);
        } else {
            {
                lockSpin(&server.native_media.mutex);
                defer server.native_media.mutex.unlock();
                for (peers) |*peer| {
                    const row = server.native_media.physical_endpoints.getPtr(.{ .call = peer.identity.stamp.endpoint.call, .client = peer.identity.stamp.offering_client, .leg = .native }).?;
                    try std.testing.expect(row.remote == null);
                }
            }
            // A genuine first-bind mutates address authority and may return
            // Busy while the previous packet still owns an egress pin. Join
            // that exact accepted bind and its settled FIFO before the next
            // peer's first datagram; never seed remote addresses or retry keys.
            try send(&sockets[1], target, &peers[1], leg, 1);
            try awaitNativeBoundAndSettled(server, &peers[1]);
            try send(&sockets[2], target, &peers[2], leg, 1);
            try awaitNativeBoundAndSettled(server, &peers[2]);
            try receive(&sockets[1], &peers[1], &peers[2], leg);
        }
        try send(&sockets[0], target, &peers[0], leg, 1);
        if (leg == .native) try awaitNativeBoundAndSettled(server, &peers[0]);
        try receive(&sockets[1], &peers[1], &peers[0], leg);
        try receive(&sockets[2], &peers[2], &peers[0], leg);
    }
};

pub const RetirementFaultFixture = struct {
    owner: *AtomicAkickCommandFixture,
    peers: [3]RetirementTlsPeer = undefined,
    credentials: [3]RetirementPacketProof.Credentials = undefined,
    sockets: [3]native_media_mod.MediaSocket = undefined,
    peers_open: usize = 0,
    creds_open: usize = 0,
    sockets_open: usize = 0,
    workers: bool = false,
    destination: native_media_mod.TransportAddress = undefined,
    pub fn create(allocator: std.mem.Allocator, dir: std.Io.Dir, account: ?[]const u8) !*@This() {
        const self = try std.testing.allocator.create(@This());
        var initialized = false;
        errdefer if (!initialized) std.testing.allocator.destroy(self);
        self.* = .{ .owner = try AtomicAkickCommandFixture.create(allocator, dir) };
        initialized = true;
        errdefer self.deinit();
        const server = self.owner.server;
        server.config.media_enabled = true;
        server.config.media_host = "127.0.0.1";
        try server.configureMediaColdPolicy();
        try server.native_media.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
        try server.media_plane.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
        try server.prepareMediaRoutingOwner();
        self.peers[0] = try RetirementTlsPeer.create(self.owner, "NativeAlice", account);
        self.peers_open += 1;
        self.peers[1] = try RetirementTlsPeer.create(self.owner, "NativeBob", "member");
        self.peers_open += 1;
        self.peers[2] = try RetirementTlsPeer.create(self.owner, "NativeCharlie", "member");
        self.peers_open += 1;
        for (0..3) |index| {
            self.credentials[index] = try RetirementPacketProof.offer(&self.peers[index], "#atomic", .native);
            self.creds_open += 1;
            self.sockets[index] = try native_media_mod.MediaSocket.bind(native_media_mod.loopback_be, 0);
            self.sockets_open += 1;
            self.sockets[index].setRecvTimeoutMs(750);
        }
        self.destination = try native_media_mod.TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, server.native_media.port);
        try server.media_plane.startPreparedLegacyWorker();
        errdefer {
            server.media_plane.requestStopAndWake();
            server.media_plane.joinLegacyAfterStop() catch unreachable;
        }
        try server.native_media.startPreparedLegacyWorker();
        self.workers = true;
        try RetirementPacketProof.warm(server, &self.sockets, &self.credentials, self.destination, .native);
        return self;
    }
    pub fn pause(self: *@This(), epoch: u64) !struct { native: @import("../runtime_pause.zig").Token, rtc: @import("../runtime_pause.zig").Token } {
        const server = self.owner.server;
        const limit = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
        const native = try server.native_media.requestPause(epoch);
        errdefer server.native_media.resumePaused(native) catch {};
        try server.native_media.awaitPaused(native, limit);
        const rtc = try server.media_plane.requestPause(epoch);
        errdefer server.media_plane.resumePaused(rtc) catch {};
        try server.media_plane.awaitPaused(rtc, limit);
        return .{ .native = native, .rtc = rtc };
    }
    pub fn proveRetired(self: *@This(), sequence: u16) !void {
        try RetirementPacketProof.send(&self.sockets[0], self.destination, &self.credentials[0], .native, sequence);
        try RetirementPacketProof.send(&self.sockets[1], self.destination, &self.credentials[1], .native, sequence);
        try RetirementPacketProof.receive(&self.sockets[2], &self.credentials[2], &self.credentials[1], .native);
        var unwanted: [1024]u8 = undefined;
        try std.testing.expect(self.sockets[0].recvFrom(&unwanted) == null);
        try std.testing.expect(self.sockets[1].recvFrom(&unwanted) == null);
        try RetirementPacketProof.send(&self.sockets[2], self.destination, &self.credentials[2], .native, sequence);
        try RetirementPacketProof.receive(&self.sockets[1], &self.credentials[1], &self.credentials[2], .native);
    }
    pub fn deinit(self: *@This()) void {
        if (self.workers) {
            self.owner.server.native_media.requestStopAndWake();
            self.owner.server.native_media.joinLegacyAfterStop() catch unreachable;
            self.owner.server.media_plane.requestStopAndWake();
            self.owner.server.media_plane.joinLegacyAfterStop() catch unreachable;
        }
        for (self.peers[0..self.peers_open]) |*peer| peer.deinit();
        for (self.credentials[0..self.creds_open]) |*credential| credential.wipe();
        for (self.sockets[0..self.sockets_open]) |*socket| socket.deinit();
        self.owner.deinit();
        std.testing.allocator.destroy(self);
    }
};

pub fn stoppedAcceptSocketCookieForTest(fd: linux.fd_t) !?u64 {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var cookie: u64 = 0;
    var length: posix.socklen_t = @sizeOf(u64);
    switch (linux.errno(linux.getsockopt(fd, posix.SOL.SOCKET, linux.SO.COOKIE, @ptrCast(&cookie), &length))) {
        .SUCCESS => {},
        .BADF, .NOTSOCK => return null,
        else => return error.SocketCookieUnavailable,
    }
    if (length != @sizeOf(u64) or cookie == 0) return error.InvalidSocketCookie;
    return cookie;
}

pub const PhysicalRelationCarryFixtureForTest = struct {
    source: *Server,
    source_id: client_model.ClientId,
    peer_fd: linux.fd_t,
    carried: [1]linux.fd_t,
    pieces: std.ArrayList(helix_live.StatePiece) = .empty,
    blobs: std.ArrayList([]u8) = .empty,
    pub const event: attachment_delivery_spool.EventId = @splat(0x6A);
    pub const line = ":source!u@public NOTICE RelationGuest :anonymous physical carry\r\n";

    pub fn drainPhysicalOutput(source: *Server, id: client_model.ClientId, remote_fd: linux.fd_t) !void {
        const conn = source.connFor(id).?;
        const expected = try copyTestSendQ(source.allocator, conn);
        defer source.allocator.free(expected);
        var remote = LiveClient{ .fd = remote_fd };
        var handler = CompletionHandler{ .server = source };
        var completions: [16]reactor_backend.CompletionBuffer = undefined;
        const deadline = platform.monotonicMillis() + 5_000;
        while (remote.written().len < expected.len or conn.send_armed or conn.send_zc_armed or connSendBacklog(conn) != 0) {
            if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
            source.world.lockWrite();
            {
                defer source.world.unlockWrite();
                try source.armSendIfNeeded(conn);
            }
            _ = try source.rx().ring.submit();
            try source.rx().ring.reapCompletions(&completions, 0, &handler);
            if (handler.err) |err| return err;
            try remote.readAvailable();
            try std.testing.expect(remote.written().len <= expected.len);
            sleepOneMillis();
        }
        try std.testing.expectEqualSlices(u8, expected, remote.written());
        try std.testing.expect(!conn.send_armed and !conn.send_zc_armed);
        try std.testing.expectEqual(@as(usize, 0), connSendBacklog(conn));
    }

    pub fn drainRetainedPhysicalOutput(server: *Server, conn: *ConnState, remote: *LiveClient, expected: []const u8) !void {
        var handler = CompletionHandler{ .server = server };
        var completions: [16]reactor_backend.CompletionBuffer = undefined;
        const deadline = platform.monotonicMillis() + 5_000;
        const physical = monitorIdFromClient(idFromToken(conn.token));
        while (remote.written().len < expected.len or conn.send_armed or conn.send_zc_armed or
            connSendBacklog(conn) != 0 or server.attachment_delivery_spool.pendingCountFor(physical) != 0)
        {
            if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
            server.world.lockWrite();
            {
                defer server.world.unlockWrite();
                // The ordinary owner retries ADS after each exact SEND receipt;
                // merely submitting the first chunk cannot receipt later rows.
                server.drainAttachmentSpoolForCurrentReactorDeep();
                try server.armSendIfNeeded(conn);
            }
            _ = try server.rx().ring.submit();
            try server.rx().ring.reapCompletions(&completions, 0, &handler);
            if (handler.err) |err| return err;
            try remote.readAvailable();
            try std.testing.expect(remote.written().len <= expected.len);
            sleepOneMillis();
        }
        try std.testing.expectEqualSlices(u8, expected, remote.written());
        try std.testing.expect(!conn.send_armed and !conn.send_zc_armed);
        try std.testing.expectEqual(@as(usize, 0), connSendBacklog(conn));
        try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.pendingCountFor(physical));
    }

    pub fn create() !@This() {
        return createConfigured(.{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    }

    pub fn createConfigured(config: Config) !@This() {
        return createAccountConfigured(config, false);
    }

    pub fn createAccountConfigured(config: Config, legacy_account: bool) !@This() {
        return createScenario(config, legacy_account, false);
    }

    pub fn createScenario(config: Config, legacy_account: bool, rotate: bool) !@This() {
        const a = std.testing.allocator;
        const source = try createTestServer(a, config);
        errdefer {
            source.deinit();
            a.destroy(source);
        }
        server_mod.current_reactor = &source.reactors[0];
        // Exercise a real predecessor generation, not a made-up old integer.
        const discarded = try source.rx().clients.alloc(ConnState.init(-1));
        try std.testing.expect(source.rx().clients.free(discarded));
        var sockets: [2]linux.fd_t = undefined;
        if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
        errdefer closeFd(sockets[1]);
        var fd_owned = false;
        errdefer if (!fd_owned) closeFd(sockets[0]);
        const id = try addTestLocalClient(source, "RelationGuest", null);
        const conn = source.connFor(id).?;
        conn.fd = sockets[0];
        fd_owned = true;
        conn.session.restore(.{ .nick = "RelationGuest", .username = "guest", .realname = "Actual anonymous socket" });
        if (legacy_account) {
            conn.session.addCap(.chghost);
            source.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 55 } });
            try AccountCloakPolicyForTest.identify(source, id, "Canonical");
            try drainPhysicalOutput(source, id, sockets[1]);
            const old_intent = conn.host_presentation;
            var prior_host_buffer: [255]u8 = undefined;
            const prior_host = try std.fmt.bufPrint(&prior_host_buffer, "{s}", .{conn.session.host()});
            // Reproduce the old encoder failure through the actual accepted
            // Services/IDENTIFY path, retaining the real canonical assignment.
            conn.test_legacy_account_cloak_failure = true;
            try AccountCloakPolicyForTest.identify(source, id, "_");
            conn.test_legacy_account_cloak_failure = false;
            try std.testing.expectEqualStrings(prior_host, conn.session.host());
            try std.testing.expectEqualDeep(old_intent, conn.host_presentation);
            try drainPhysicalOutput(source, id, sockets[1]);
        } else if (rotate) {
            const cadence = source.config.cloak_anon_epoch_secs;
            source.config.cloak_anon_epoch_secs = cadence + 1;
            source.applyAcceptedAddress(conn, .{ .ipv4 = .{ 198, 51, 100, 7 } });
            var old_host_buffer: [255]u8 = undefined;
            const old_host = try std.fmt.bufPrint(&old_host_buffer, "{s}", .{conn.session.host()});
            source.config.cloak_anon_epoch_secs = cadence;
            source.last_anon_cloak_epoch = 0;
            source.world.lockWrite();
            source.rotateDueAnonCloaks();
            source.world.unlockWrite();
            try std.testing.expect(!std.mem.eql(u8, old_host, conn.session.host()));
            try std.testing.expectEqual(host_presentation_snapshot.Source.generated_address, conn.host_presentation.source);
            try drainPhysicalOutput(source, id, sockets[1]);
        } else LinuxServer.setPresentedHost(conn, "guest.public", .operator);
        try std.testing.expect(id.gen != discarded.gen);
        if (legacy_account) {
            try std.testing.expectEqualStrings("_", conn.session.account() orelse return error.TestUnexpectedResult);
            try std.testing.expectEqual(host_presentation_snapshot.Source.generated_account, conn.host_presentation.source);
            try std.testing.expectEqualStrings("canonical", conn.host_presentation.account());
        } else try std.testing.expect(conn.session.account() == null);
        if (legacy_account or rotate) {
            try source.quiesceOwnedSocketIo();
            try std.testing.expect(source.ownedSocketIoQuiesced());
            try std.testing.expectEqual(@as(usize, 0), connSendBacklog(conn));
        }
        _ = try source.attachment_delivery_spool.reserveBatch(&.{.{ .client = monitorIdFromClient(id), .event_id = event, .bytes = line }});
        var fixture = @This(){ .source = source, .source_id = id, .peer_fd = sockets[1], .carried = .{sockets[0]} };
        errdefer {
            for (fixture.blobs.items) |bytes| a.free(bytes);
            fixture.blobs.deinit(a);
            fixture.pieces.deinit(a);
        }
        try appendCurrentMandatoryUpgradeStateForTest(source, &fixture.pieces, &fixture.blobs);
        source.world.lockWrite();
        defer source.world.unlockWrite();
        var count: usize = 0;
        var sealed = LinuxServer.SealCounts{};
        source.sealShardClients(source.rx(), &fixture.pieces, &fixture.blobs, &fixture.carried, &count, &sealed);
        try std.testing.expectEqual(@as(usize, 1), count);
        try std.testing.expectEqual(@as(usize, 1), sealed.clients);
        try std.testing.expect(!sealed.fd_prepare_failed);
        try source.validateSealedAttachedPhysicalRelations(fixture.pieces.items, &fixture.carried);
        var pending: [1]attachment_delivery_spool.PendingRecord = undefined;
        const retained = source.attachment_delivery_spool.collectPending(&pending);
        try std.testing.expectEqual(@as(usize, 1), retained.len);
        try std.testing.expectEqual(monitorIdFromClient(id), retained[0].client);
        try std.testing.expectEqualSlices(u8, &event, &retained[0].event_id);
        try std.testing.expectEqual(attachment_delivery_spool.OutputEncoding.irc_record, retained[0].encoding);
        try std.testing.expectEqualStrings(line, retained[0].bytes);
        try std.testing.expectEqual(line.len, source.attachment_delivery_spool.totalBytes());
        // Anonymous accepted output has no reusable bearer; an actual IDENTIFY
        // attaches its output owner to HSSN. Both must retain the same IRC bytes.
        try std.testing.expectEqual(legacy_account, source.attachmentHasReusableSession(id));
        try std.testing.expectEqual(!legacy_account, source.hasUnmappableAttachmentCustody());
        try std.testing.expect(source.upgradeContinuityBlockerLocked() == null);
        return fixture;
    }

    pub fn deinit(self: *@This()) void {
        server_mod.current_reactor = &self.source.reactors[0];
        self.source.deinit();
        std.testing.allocator.destroy(self.source);
        closeFd(self.peer_fd);
        for (self.blobs.items) |bytes| std.testing.allocator.free(bytes);
        self.blobs.deinit(std.testing.allocator);
        self.pieces.deinit(std.testing.allocator);
    }
};

pub const HostPresentationExecFixture = if (builtin.is_test) struct {
    pub const password = "host-fixture-password";
    pub fn line(bytes: []const u8) !void {
        const rc = linux.write(1, bytes.ptr, bytes.len);
        if (linux.errno(rc) != .SUCCESS or rc != bytes.len) return error.FixtureOutput;
    }
    pub fn client(core: *LinuxServer, nick: []const u8) ?client_model.ClientId {
        var entries = core.reactors[0].clients.iterator();
        while (entries.next()) |entry| {
            if (entry.value.session.registered() and std.mem.eql(u8, entry.value.session.displayName(), nick)) return entry.id;
        }
        return null;
    }
    pub fn command(core: *LinuxServer, id: client_model.ClientId, text: []const u8) !void {
        core.world.lockWrite();
        defer core.world.unlockWrite();
        try core.processLiveLine(id, core.connFor(id).?, text);
    }
    pub fn identify(core: *LinuxServer, id: client_model.ClientId, account: []const u8) !void {
        var buffer: [256]u8 = undefined;
        try command(core, id, try std.fmt.bufPrint(&buffer, "IDENTIFY {s} :{s}", .{ account, password }));
        if (!std.ascii.eqlIgnoreCase(core.connFor(id).?.session.account() orelse "", account)) return error.FixtureLoginFailed;
    }
    fn requireGrant(core: *LinuxServer, conn: *ConnState, expected: bool) !void {
        var buffer: ClientPrefixBuffer = undefined;
        const mask = clientPrefix(conn, &buffer);
        const matched = core.saccess.matchHostmaskWithCloak(.grant, mask, core.cloakMatchContext(conn)) != null;
        if (matched != expected) return error.FixtureGrantIsolationFailed;
    }
    pub fn enqueueCutPrefix(core: *LinuxServer) !void {
        for ([_][]const u8{ "GeneratedOwner", "HostObserver" }) |nick| {
            const id = client(core, nick) orelse return error.FixtureClientMissing;
            var buffer: [256]u8 = undefined;
            const wire = try std.fmt.bufPrint(&buffer, ":host-proof.test NOTICE {s} :retained-before-host-repair\r\n", .{nick});
            // A late accepted IRC producer at the final cut uses the actual
            // checkpointable, owned ADS1 admission path. OutputRecord's raw
            // plaintext lane is intentionally not a checkpointable IRC record.
            lockSpin(&core.attachment_delivery_mu);
            defer core.attachment_delivery_mu.unlock();
            const digest = LinuxServer.hostPresentationDigest(wire);
            var event_id: attachment_delivery_spool.EventId = undefined;
            @memcpy(&event_id, digest[0..event_id.len]);
            _ = try core.attachment_delivery_spool.reserveBatch(&.{.{ .client = monitorIdFromClient(id), .event_id = event_id, .bytes = wire }});
            if (core.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(id)) == 0) return error.FixturePrefixNotOwned;
        }
    }
    pub fn requireCapturedPrefix(pieces: []const helix_live.StatePiece) !void {
        for ([_][]const u8{ "GeneratedOwner", "HostObserver" }) |nick| {
            var buffer: [256]u8 = undefined;
            const wire = try std.fmt.bufPrint(&buffer, ":host-proof.test NOTICE {s} :retained-before-host-repair\r\n", .{nick});
            var found = false;
            for (pieces) |piece| {
                if (piece.kind == .mesh_checkpoint and attachment_delivery_spool.isCheckpoint(piece.bytes) and std.mem.indexOf(u8, piece.bytes, wire) != null) found = true;
            }
            if (!found) return error.FixturePrefixNotCaptured;
        }
    }
    pub fn run(a: std.mem.Allocator, io: std.Io, mode: []const u8) !void {
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        const successor = std.mem.eql(u8, mode, "--supervisor");
        const unknown = std.mem.eql(u8, mode, "source-unknown");
        if (!successor and !unknown and !std.mem.eql(u8, mode, "source")) return error.BadArguments;
        var store = try services_mod.OroStore.open(a, io, std.Io.Dir.cwd(), "host-proof.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        if (!successor) {
            var scratch: [1024]u8 = undefined;
            for ([_][]const u8{ "Canonical", "_", "admin" }) |account| _ = try services.registerAccount(account, password, &scratch);
        }
        var config: Config = .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .server_name = "host-proof.test", .crypto_io = io, .exe_path = "/proc/self/exe", .account_services = &services, .cloak_account = true, .cloak_key = cloak.SecretKey.init(@splat(0x56)), .cloak_suffix = "OnYx", .oper_registry = try oper_mod.OperRegistry.init(&test_oper_bindings) };
        const carry_env = helix_live.resumeFromEnv();
        if (successor) {
            const inherited = if (carry_env) |*value| value else return error.FixtureMissingHandoff;
            config.inherited_listener_fd = inherited.listen_fd;
            config.resume_arena_fd = inherited.arena_fd;
            config.inherited_state_fds = inherited.stateFds();
            config.inherited_state_fd_manifest_present = inherited.state_fd_manifest_present;
            config.inherited_state_fd_manifest_valid = inherited.state_fd_manifest_valid;
        } else if (carry_env != null) return error.FixtureUnexpectedHandoff;
        const core = try a.create(LinuxServer);
        defer a.destroy(core);
        try core.initInPlace(a, config);
        defer core.deinit();
        const prior = server_mod.current_reactor;
        server_mod.current_reactor = &core.reactors[0];
        defer server_mod.current_reactor = prior;
        var running: std.atomic.Value(bool) = .init(true);
        core.shutdown = &running;
        if (!successor) {
            var port_buffer: [64]u8 = undefined;
            try line(try std.fmt.bufPrint(&port_buffer, "PORT {d}\n", .{try core.boundPort()}));
            for (0..20_000) |_| {
                try core.runOnce();
                const owner = client(core, "GeneratedOwner") orelse continue;
                const observer = client(core, "HostObserver") orelse continue;
                const oper = client(core, "OperControl") orelse continue;
                if (!core.world.isMember("#host-proof", worldIdFromClient(owner)) or !core.world.isMember("#host-proof", worldIdFromClient(observer)) or !core.world.isMember("#host-proof", worldIdFromClient(oper))) continue;
                try identify(core, owner, "Canonical");
                const conn = core.connFor(owner).?;
                if (conn.host_presentation.source != .generated_account) return error.FixtureGeneratedIntentMissing;
                try identify(core, oper, "admin");
                try command(core, oper, "VHOST operator.control");
                if (core.connFor(oper).?.host_presentation.source != .operator) return error.FixtureOperatorIntentMissing;
                try command(core, oper, "IRCX");
                try command(core, oper, "SACCESS ADD DENY *!*@* 0 :host proof");
                var grant_buffer: [512]u8 = undefined;
                try command(core, oper, try std.fmt.bufPrint(&grant_buffer, "SACCESS ADD GRANT *!*@{s}", .{conn.session.host()}));
                try requireGrant(core, conn, true);
                if (std.meta.activeTag(core.serverAccessDecision(conn)) != .grant) return error.FixtureGrantPrecedenceFailed;
                try line("BASELINE\n");
                for (0..20_000) |_| {
                    try core.runOnce();
                    if (core.test_host_native_baselines != 7) continue;
                    var drained = true;
                    for ([_]client_model.ClientId{ owner, observer, oper }) |id| {
                        const live_conn = core.connFor(id).?;
                        if (live_conn.send_armed or live_conn.send_zc_armed or live_conn.send_len != 0 or live_conn.send_overflow.items.len != 0) drained = false;
                    }
                    if (drained) break;
                } else return error.FixtureBaselineTimeout;
                conn.test_legacy_account_cloak_failure = true;
                try identify(core, owner, "_");
                conn.test_legacy_account_cloak_failure = false;
                if (!std.mem.eql(u8, conn.host_presentation.account(), "canonical")) return error.FixtureIntentChanged;
                var host_buffer: [cloak.max_cloak_len]u8 = undefined;
                const next_host = try cloak.cloakAccount(&host_buffer, "_", "OnYx");
                var host_line_buffer: [640]u8 = undefined;
                try line(try std.fmt.bufPrint(&host_line_buffer, "HOST {s} {s}\n", .{ conn.session.host(), next_host }));
                if (unknown) {
                    // Negative tamper never creates positive host authority.
                    conn.host_presentation = .{};
                    core.performUpgrade(.signal) catch {
                        try line("REFUSED\n");
                        break;
                    };
                    return error.FixtureUnknownExecuted;
                }
                core.test_host_native_prefix = true;
                try core.performUpgrade(.signal);
                return error.FixtureExecReturned;
            } else return error.FixtureSourceTimeout;
        } else {
            try core.adoptInheritedSessions();
            const owner = core.connFor(client(core, "GeneratedOwner") orelse return error.FixtureClientMissing).?;
            var expected_buffer: [cloak.max_cloak_len]u8 = undefined;
            if (!std.mem.eql(u8, owner.session.host(), try cloak.cloakAccount(&expected_buffer, "_", "OnYx"))) return error.FixtureHostNotRepaired;
            try requireGrant(core, owner, false);
            // The carried old grant must still positively match its exact old
            // public prefix. An empty/rebuilt table cannot satisfy this oracle.
            var old_host_buffer: [cloak.max_cloak_len]u8 = undefined;
            const old_host = try cloak.cloakAccount(&old_host_buffer, "Canonical", "OnYx");
            var old_prefix_buffer: ClientPrefixBuffer = undefined;
            const old_prefix = try std.fmt.bufPrint(&old_prefix_buffer, "GeneratedOwner!issuer@{s}", .{old_host});
            if (core.saccess.matchHostmask(.grant, old_prefix) == null) return error.FixtureOldGrantLost;
            if (std.meta.activeTag(core.serverAccessDecision(owner)) != .deny) return error.FixtureDenyNotApplied;

            const oper = core.connFor(client(core, "OperControl") orelse return error.FixtureClientMissing).?;
            if (!std.mem.eql(u8, oper.session.host(), "operator.control") or oper.host_presentation.source != .operator) return error.FixtureOperatorHostChanged;
            const oper_id = client(core, "OperControl").?;
            try command(core, oper_id, "IRCX");
            var grant_buffer: [512]u8 = undefined;
            try command(core, oper_id, try std.fmt.bufPrint(&grant_buffer, "SACCESS ADD GRANT *!*@{s}", .{owner.session.host()}));
            if (std.meta.activeTag(core.serverAccessDecision(owner)) != .grant) return error.FixtureNewGrantNotApplied;
            _ = try core.activatePendingSocketIo();
            try line("ADOPTED\n");
        }
        for (0..20_000) |_| {
            try core.runOnce();
            if (core.test_host_native_finish) {
                if (client(core, "GeneratedOwner") == null or client(core, "HostObserver") == null or client(core, "OperControl") == null) return error.FixtureClientLost;
                try line("PASS\n");
                return;
            }
        }
        return error.FixtureCanaryTimeout;
    }
} else void;
