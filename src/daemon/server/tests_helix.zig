// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Helix adopt, Armor3 RFC 9266, Guest binding, and Issuer Core tests
//! extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const linux = std.os.linux;

const server_mod = @import("../server.zig");
const createTestServer = server_mod.createTestServer;
const account_identity = @import("../../proto/account_identity.zig");
const acme_runner = @import("../acme_runner.zig");
const attachment_delivery_spool = @import("../attachment_delivery_spool.zig");
const cadence_frame = @import("../../substrate/cadence_frame.zig");
const chghost = @import("../../proto/chghost.zig");
const client_model = @import("../client.zig");
const cloak = @import("../../proto/cloak.zig");
const crypto_sign = @import("../../crypto/sign.zig");
const dispatch = @import("../dispatch.zig");
const dns = @import("../../proto/dns.zig");
const dnsbl_resolver = @import("../dnsbl_resolver.zig");
const event_collapse_mod = @import("../event_collapse.zig");
const event_history_mod = @import("../event_history.zig");
const event_spine = @import("../event_spine.zig");
const event_spine_replay_guard = @import("../event_spine_replay_guard.zig");
const guest_presence_route = @import("../guest_presence_route.zig");
const helix_capsule = @import("../helix/capsule.zig");
const helix_live = @import("../helix/live.zig");
const host_presentation_snapshot = @import("../helix/host_presentation_snapshot.zig");
const invite = @import("../../proto/invite.zig");
const local_guest_binding = @import("../local_guest_binding.zig");
const local_guest_issuer_capsule = @import("../helix/local_guest_issuer_capsule.zig");
const media_room = @import("../media_room.zig");
const media_routing = @import("../../substrate/media_routing.zig");
const mesh_clock_mod = @import("../../substrate/undertow/mesh_clock.zig");
const mesh_presence_v2 = @import("../../proto/mesh_presence_v2.zig");
const mesh_report = @import("../../proto/mesh_report.zig");
const migration_relay = @import("../helix/migration_relay.zig");
const monitor = @import("../../proto/monitor.zig");
const native_media_mod = @import("../native_media_transport.zig");
const observe_event = @import("../../proto/observe_event.zig");
const observe_mod = @import("../observe.zig");
const offer_retry_reuse = @import("../session_offer_retry_reuse.zig");
const physical_connection_relation = @import("../helix/physical_connection_relation.zig");
const relay_v2_replay_guard = @import("../relay_v2_replay_guard.zig");
const remote_presentation_snapshot = @import("../helix/remote_presentation_snapshot.zig");
const s2s_link = @import("../s2s_link.zig");
const s2s_peer_mod = @import("../../substrate/undertow/s2s_peer.zig");
const sasl = @import("../../proto/sasl.zig");
const session_capsule = @import("../helix/session_capsule.zig");
const session_migrate = @import("../helix/session_migrate.zig");
const session_replica_v2 = @import("../helix/session_replica.zig");
const session_resume_credential = @import("../../proto/session_resume_credential.zig");
const session_snapshot = @import("../helix/session_snapshot.zig");
const supported_groups = @import("../../proto/supported_groups.zig");
const tls_server = @import("../../crypto/tls_server.zig");
const tls_snapshot = @import("../helix/tls_snapshot.zig");
const undertow_media = @import("../../substrate/undertow/media.zig");
const warden = @import("../warden.zig");
const websocket = @import("../../proto/websocket.zig");
const whois = @import("../whois.zig");
const whois_profile = @import("../../proto/whois_profile.zig");
const world_model = @import("../world.zig");

const AccountCloakPolicyForTest = server_mod.AccountCloakPolicyForTest;
const AtomicAkickCommandFixture = server_mod.AtomicAkickCommandFixture;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const CompletionHandler = server_mod.CompletionHandler;
const Config = server_mod.Config;
const ConnState = server_mod.ConnState;
const CrlfReplyIterator = server_mod.CrlfReplyIterator;
const DaemonOutputTestPair = server_mod.DaemonOutputTestPair;
const DeferredSessionMeshPart = server_mod.DeferredSessionMeshPart;
const IssuerProductionExecFixture = server_mod.IssuerProductionExecFixture;
const LinuxServer = server_mod.LinuxServer;
const LiveClient = server_mod.LiveClient;
const LiveUpgradeTestNode = server_mod.LiveUpgradeTestNode;
const MediaPhysicalRemoval = server_mod.MediaPhysicalRemoval;
const NativeCloakClock = server_mod.NativeCloakClock;
const NativeCloakPolicy = server_mod.NativeCloakPolicy;
const PhysicalRelationCarryFixtureForTest = server_mod.PhysicalRelationCarryFixtureForTest;
const Reactor = server_mod.Reactor;
const RemoteVisibleKey = server_mod.RemoteVisibleKey;
const RetirementFaultFixture = server_mod.RetirementFaultFixture;
const RetirementPacketProof = server_mod.RetirementPacketProof;
const RetirementTlsPeer = server_mod.RetirementTlsPeer;
const RingFdToken = server_mod.RingFdToken;
const Server = server_mod.Server;
const SessionReplayTestPair = server_mod.SessionReplayTestPair;
const WsState = server_mod.WsState;
const acquireHeavyMeshAcceptanceTestLock = server_mod.acquireHeavyMeshAcceptanceTestLock;
const addTestLocalClient = server_mod.addTestLocalClient;
const appendCurrentMandatoryUpgradeStateForTest = server_mod.appendCurrentMandatoryUpgradeStateForTest;
const appendOwnedPhysicalOutput = server_mod.appendOwnedPhysicalOutput;
const appendToConn = server_mod.appendToConn;
const applyTestRemoteSessionReplicaSnapshotWithAllocator = server_mod.applyTestRemoteSessionReplicaSnapshotWithAllocator;
const base64url = server_mod.base64url;
const clientIdFromMonitor = server_mod.clientIdFromMonitor;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const clientPrefix = server_mod.clientPrefix;
const closeFd = server_mod.closeFd;
const connSendBacklog = server_mod.connSendBacklog;
const conn_class = server_mod.conn_class;
const connectLoopback = server_mod.connectLoopback;
const copySecuredConnOutputInWireOrder = server_mod.copySecuredConnOutputInWireOrder;
const copyTestSendQ = server_mod.copyTestSendQ;
const daemonOutputQueued = server_mod.daemonOutputQueued;
const default_host = server_mod.default_host;
const default_reply_bytes = server_mod.default_reply_bytes;
const default_sendq_cap = server_mod.default_sendq_cap;
const ecdsa_p256 = server_mod.ecdsa_p256;
const encodeTestMediaHandshake = server_mod.encodeTestMediaHandshake;
const enrollTestMediaIdentity = server_mod.enrollTestMediaIdentity;
const expectContains = server_mod.expectContains;
const expectMeshPeerVisible = server_mod.expectMeshPeerVisible;
const expectUpgradeAtomicPublicationSentinels = server_mod.expectUpgradeAtomicPublicationSentinels;
const flood_guard = server_mod.flood_guard;
const formatMessage = server_mod.formatMessage;
const gapA11HoldOtherCadences = server_mod.gapA11HoldOtherCadences;
const holdTwoLoopbackListeners = server_mod.holdTwoLoopbackListeners;
const hostOf = server_mod.hostOf;
const idFromToken = server_mod.idFromToken;
const identifyUpgradeSocketClientForTest = server_mod.identifyUpgradeSocketClientForTest;
const initTlsPolicyTestServer = server_mod.initTlsPolicyTestServer;
const irc_line = server_mod.irc_line;
const ktls = server_mod.ktls;
const legacy_guest_counter_floor = server_mod.legacy_guest_counter_floor;
const listener_token = server_mod.listener_token;
const lockSpin = server_mod.lockSpin;
const mediaRoutingBacking = server_mod.mediaRoutingBacking;
const mesh_quit_setter = server_mod.mesh_quit_setter;
const metrics_http = server_mod.metrics_http;
const mintRehashTlsLeaf = server_mod.mintRehashTlsLeaf;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const mooring_hs = server_mod.mooring_hs;
const nativeCloakConnect = server_mod.nativeCloakConnect;
const nativeCloakPing = server_mod.nativeCloakPing;
const node_identity = server_mod.node_identity;
const operTestConfig = server_mod.operTestConfig;
const oper_mod = server_mod.oper_mod;
const os_runtime = server_mod.os_runtime;
const platform = server_mod.platform;
const pumpLinkPair = server_mod.pumpLinkPair;
const rawAppendToConn = server_mod.rawAppendToConn;
const reactor_backend = server_mod.reactor_backend;
const reactor_fabric = server_mod.reactor_fabric;
const reactor_mod = server_mod.reactor_mod;
const reactor_wake = server_mod.reactor_wake;
const reconcileTestOper = server_mod.reconcileTestOper;
const recvUntil = server_mod.recvUntil;
const registerUpgradeSocketClientForTest = server_mod.registerUpgradeSocketClientForTest;
const replaceUpgradeFixtureAuthority = server_mod.replaceUpgradeFixtureAuthority;
const resetTestSendQ = server_mod.resetTestSendQ;
const ringTokenEql = server_mod.ringTokenEql;
const ringlane = server_mod.ringlane;
const runNativeCloakPolicyJourney = server_mod.runNativeCloakPolicyJourney;
const sameIPTestSocketPair = server_mod.sameIPTestSocketPair;
const saslAdminPrelude = server_mod.saslAdminPrelude;
const secured_s2s_link = server_mod.secured_s2s_link;
const seedUpgradeAtomicPublicationSentinels = server_mod.seedUpgradeAtomicPublicationSentinels;
const seedUpgradeAtomicPublicationSentinelsWithAllocator = server_mod.seedUpgradeAtomicPublicationSentinelsWithAllocator;
const sendq = server_mod.sendq;
const server_name = server_mod.server_name;
const services_mod = server_mod.services_mod;
const session_drop_tx = server_mod.session_drop_tx;
const session_replica_refresh_interval_ms = server_mod.session_replica_refresh_interval_ms;
const sessions_mod = server_mod.sessions_mod;
const setCloexec = server_mod.setCloexec;
const setsockopt = server_mod.setsockopt;
const sign_mod = server_mod.sign_mod;
const sleepOneMillis = server_mod.sleepOneMillis;
const socketPort = server_mod.socketPort;
const stale_member_ttl_ms = server_mod.stale_member_ttl_ms;
const stoppedAcceptSocketCookieForTest = server_mod.stoppedAcceptSocketCookieForTest;
const testSessionTokenFromReply = server_mod.testSessionTokenFromReply;
const testSleepMs = server_mod.testSleepMs;
const test_oper_bindings = server_mod.test_oper_bindings;
const timer_token = server_mod.timer_token;
const tls_conn = server_mod.tls_conn;
const tokenFromId = server_mod.tokenFromId;
const upgradePieceBytesForTest = server_mod.upgradePieceBytesForTest;
const upgrade_atomic_sentinel_token = server_mod.upgrade_atomic_sentinel_token;
const worldIdFromClient = server_mod.worldIdFromClient;
const writeAllFd = server_mod.writeAllFd;
const ws_output = server_mod.ws_output;

test "retirement packets: close retires mixed protected and legacy-only exact rows without relaxing protected census" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try RetirementFaultFixture.create(std.testing.allocator, tmp.dir, null);
    defer fixture.deinit();
    const server = fixture.owner.server;
    // This fixture exercises the supported old registry shape alongside a
    // genuine protected endpoint. It deliberately grants no Domain identity
    // to the legacy-only row; strict census validation must stay unchanged.
    _ = try server.addMediaPhysicalAttachment(fixture.peers[0].id, "#legacy-only", "NativeAlice", .voice);
    try server.media_rooms.join("#legacy-only", "NativeAlice", .voice);
    try server.native_media.register("#legacy-only", "NativeAlice", .voice, 0xfedc0123, .{});
    try std.testing.expect(server.media_rooms.isParticipant("#legacy-only", "NativeAlice"));
    const paused = try fixture.pause(1);
    var resumed = false;
    defer if (!resumed) {
        server.native_media.resumePaused(paused.native) catch unreachable;
        server.media_plane.resumePaused(paused.rtc) catch unreachable;
    };
    try server.closeConn(try tokenFromId(fixture.peers[0].id), "mixed media exact close");
    try std.testing.expect(server.connFor(fixture.peers[0].id) == null);
    try std.testing.expect(!server.hasPhysicalMediaRows(fixture.peers[0].id));
    try std.testing.expect(!server.media_rooms.isParticipant("#legacy-only", "NativeAlice"));
    {
        lockSpin(&server.native_media.mutex);
        defer server.native_media.mutex.unlock();
        try std.testing.expect(!server.native_media.stream_index.contains(0xfedc0123));
    }
    try server.native_media.resumePaused(paused.native);
    try server.media_plane.resumePaused(paused.rtc);
    resumed = true;
    // Both protected directions are tested using the credentials that worked
    // immediately before close; the healthy independent endpoints still talk.
    try fixture.proveRetired(2);
}

fn actualScopedBusyRetirement(cut: RetirementPacketProof.Cut) !void {
    const leg = RetirementPacketProof.Leg.native;
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const owner = try AtomicAkickCommandFixture.create(std.testing.allocator, tmp.dir);
    defer owner.deinit();
    const server = owner.server;
    server.config.media_enabled = true;
    server.config.media_host = "127.0.0.1";
    try server.configureMediaColdPolicy();
    try server.native_media.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
    try server.media_plane.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
    try server.prepareMediaRoutingOwner();
    var a = try RetirementTlsPeer.create(owner, "NativeAlice", null);
    defer a.deinit();
    var b = try RetirementTlsPeer.create(owner, "NativeBob", "member");
    defer b.deinit();
    var c = try RetirementTlsPeer.create(owner, "NativeCharlie", "member");
    defer c.deinit();
    var primary = [_]RetirementPacketProof.Credentials{ try RetirementPacketProof.offer(&a, "#atomic", leg), try RetirementPacketProof.offer(&b, "#atomic", leg), try RetirementPacketProof.offer(&c, "#atomic", leg) };
    defer for (&primary) |*peer| peer.wipe();
    var other = [_]RetirementPacketProof.Credentials{ try RetirementPacketProof.offer(&a, "#unrelated-media", leg), try RetirementPacketProof.offer(&b, "#unrelated-media", leg), try RetirementPacketProof.offer(&c, "#unrelated-media", leg) };
    defer for (&other) |*peer| peer.wipe();
    var primary_sockets: [3]native_media_mod.MediaSocket = undefined;
    var other_sockets: [3]native_media_mod.MediaSocket = undefined;
    var opened: usize = 0;
    defer for (0..opened) |index| {
        primary_sockets[index].deinit();
        other_sockets[index].deinit();
    };
    for (0..3) |index| {
        primary_sockets[index] = try native_media_mod.MediaSocket.bind(native_media_mod.loopback_be, 0);
        other_sockets[index] = native_media_mod.MediaSocket.bind(native_media_mod.loopback_be, 0) catch |err| {
            primary_sockets[index].deinit();
            return err;
        };
        opened += 1;
        primary_sockets[index].setRecvTimeoutMs(750);
        other_sockets[index].setRecvTimeoutMs(750);
    }
    const target = try native_media_mod.TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, if (leg == .native) server.native_media.port else server.media_plane.port);
    try server.media_plane.startPreparedLegacyWorker();
    try server.native_media.startPreparedLegacyWorker();
    defer {
        server.native_media.requestStopAndWake();
        server.native_media.joinLegacyAfterStop() catch @panic("native retirement worker retained");
        server.media_plane.requestStopAndWake();
        server.media_plane.joinLegacyAfterStop() catch @panic("RTC retirement worker retained");
    }
    try RetirementPacketProof.warm(server, &primary_sockets, &primary, target, leg);
    try RetirementPacketProof.warm(server, &other_sockets, &other, target, leg);
    const Observer = @typeInfo(@typeInfo(@FieldType(native_media_mod.NativeMediaTransport, "test_egress_observer")).optional.child).pointer.child;
    var observer: Observer = .{};
    defer observer.released.store(true, .release);
    server.native_media.test_egress_observer = &observer;
    // Real unrelated-call UDP egress owns the pin; workers are not paused.
    try RetirementPacketProof.send(&other_sockets[1], target, &other[1], .native, 2);
    const pin_deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (!observer.reached.load(.acquire)) {
        if (pin_deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) return error.TestTimeout;
        std.Thread.yield() catch {};
    }
    try std.testing.expect(observer.ordinal.load(.acquire) != 0);
    try a.drain();
    switch (cut) {
        .part => try a.call("PART #atomic :scoped busy retirement"),
        .media_leave => try a.call("MEDIA LEAVE #atomic"),
        else => unreachable,
    }
    const source = server.connFor(a.id).?;
    try std.testing.expect(!source.closing and !source.delivery_gap.load(.acquire));
    try std.testing.expectEqual(cut == .media_leave, server.world.isMember("#atomic", worldIdFromClient(a.id)));
    const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
    try std.testing.expect(try domain.channelRetiring("#atomic", a.id));
    try std.testing.expect(!try domain.channelRetiring("#unrelated-media", a.id));
    var pending: [32]media_routing.ChannelRetirementIntent = undefined;
    try std.testing.expect(domain.pendingChannelRetirementsInto(&pending) != 0);
    try a.call("MEDIA ROSTER #atomic");
    try std.testing.expect(!server.world.isMember("#unrelated-media", worldIdFromClient(owner.actor_id)));
    try owner.command("MEDIA QUALITY #unrelated-media", "MEDIA QUALITY-END #unrelated-media ");
    try a.call("PING :scoped-busy-irc-survives");
    const pong = try a.plaintext();
    defer {
        std.crypto.secureZero(u8, pong);
        std.testing.allocator.free(pong);
    }
    try expectContains(pong, "PONG");
    try expectContains(pong, "scoped-busy-irc-survives");
    if (cut == .part) {
        try std.testing.expect(std.mem.indexOf(u8, pong, " 442 ") != null);
        try std.testing.expect(std.mem.indexOf(u8, pong, "MEDIA ROSTER-END #atomic ") == null);
    } else try std.testing.expect(std.mem.indexOf(u8, pong, "MEDIA ROSTER-END #atomic ") != null);
    try std.testing.expect(!source.closing and !source.delivery_gap.load(.acquire));
    observer.released.store(true, .release);
    try RetirementPacketProof.receive(&other_sockets[0], &other[0], &other[1], .native);
    try RetirementPacketProof.receive(&other_sockets[2], &other[2], &other[1], .native);
    try RetirementPacketProof.send(&other_sockets[0], target, &other[0], .native, 3);
    try RetirementPacketProof.receive(&other_sockets[1], &other[1], &other[0], .native);
    try RetirementPacketProof.receive(&other_sockets[2], &other[2], &other[0], .native);
    // Fresh primary credentials are denied; healthy B/C closes output windows.
    try RetirementPacketProof.send(&primary_sockets[0], target, &primary[0], .native, 2);
    try RetirementPacketProof.send(&primary_sockets[1], target, &primary[1], .native, 2);
    try RetirementPacketProof.receive(&primary_sockets[2], &primary[2], &primary[1], .native);
    var unwanted: [1024]u8 = undefined;
    try std.testing.expect(primary_sockets[0].recvFrom(&unwanted) == null);
    try std.testing.expect(primary_sockets[1].recvFrom(&unwanted) == null);
    try RetirementPacketProof.send(&primary_sockets[2], target, &primary[2], .native, 2);
    try RetirementPacketProof.receive(&primary_sockets[1], &primary[1], &primary[2], .native);
    const cleanup_deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (try domain.channelRetiring("#atomic", a.id)) {
        if (cleanup_deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) return error.TestTimeout;
        server.world.lockWrite();
        server.retryPendingMediaChannelRetirements();
        server.world.unlockWrite();
        std.Thread.yield() catch {};
    }
    {
        lockSpin(&server.native_media.mutex);
        defer server.native_media.mutex.unlock();
        try std.testing.expect(!server.native_media.physical_endpoints.contains(.{ .call = primary[0].identity.stamp.endpoint.call, .client = a.id, .leg = .native }));
        try std.testing.expect(server.native_media.physical_endpoints.contains(.{ .call = other[0].identity.stamp.endpoint.call, .client = a.id, .leg = .native }));
    }
    try std.testing.expect(!source.closing and !source.delivery_gap.load(.acquire));
}

test "retirement packets: PART and MEDIA LEAVE preserve IRC and other calls under a real unrelated egress pin" {
    inline for (.{ RetirementPacketProof.Cut.part, .media_leave }) |cut| try actualScopedBusyRetirement(cut);
}

const RetirementWsProof = struct {
    const Ed = std.crypto.sign.Ed25519;
    fn enroll(server: *Server, kp: Ed.KeyPair) !void {
        const public = kp.public_key.toBytes();
        const public_hex = std.fmt.bytesToHex(public, .lower);
        var transcript_buf: [account_identity.max_transcript_len]u8 = undefined;
        const transcript = account_identity.transcript("member", "media", public, &transcript_buf).?;
        const signature = try kp.sign(transcript, null);
        const signature_hex = std.fmt.bytesToHex(signature.toBytes(), .lower);
        var value_buf: [account_identity.max_value_len]u8 = undefined;
        const value = account_identity.claimValue(&public_hex, &signature_hex, &value_buf).?;
        _ = try server.props.setProp(.{ .kind = .user, .id = "member" }, "identity.key.media", value, .{ .id = "member", .access = .member });
    }
    fn handshakeCommand(channel: []const u8, kp: Ed.KeyPair, serial: u8, out: []u8) ![]const u8 {
        var envelope: [Server.media_e2ee_handshake_v2_bytes]u8 = @splat(0x5a);
        envelope[0] = 2;
        @memset(envelope[1..17], serial);
        envelope[17] = 0x04;
        envelope[82] = 0x04;
        @memcpy(envelope[179..211], &kp.public_key.toBytes());
        var transcript_buf: [Server.media_e2ee_handshake_domain.len + client_model.MAX_CHANNEL_NAME_BYTES + 1 + Server.media_e2ee_handshake_unsigned_bytes]u8 = undefined;
        const transcript = Server.mediaE2eeHandshakeTranscript(channel, envelope[0..Server.media_e2ee_handshake_unsigned_bytes], &transcript_buf).?;
        const signature = (try kp.sign(transcript, null)).toBytes();
        @memcpy(envelope[Server.media_e2ee_handshake_unsigned_bytes..], &signature);
        var encoded: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
        const value = std.base64.standard.Encoder.encode(&encoded, &envelope);
        return std.fmt.bufPrint(out, "MEDIA E2EE-HANDSHAKE {s} :{s}", .{ channel, value });
    }
    fn join(peer: *RetirementTlsPeer, channel: []const u8, kp: Ed.KeyPair, serial: u8) ![32]u8 {
        var diag_join_phase: []const u8 = "drain";
        var diag_join_done = false;
        defer if (!diag_join_done) {
            std.debug.print("retirement WS join failure phase={s}\n", .{diag_join_phase});
        };
        try peer.drain();
        var line: [2048]u8 = undefined;
        diag_join_phase = "irc-join";
        try peer.call(try std.fmt.bufPrint(&line, "JOIN {s}", .{channel}));
        diag_join_phase = "media-join";
        try peer.call(try std.fmt.bufPrint(&line, "MEDIA JOIN {s} voice", .{channel}));
        diag_join_phase = "mackey-output";
        const text = try peer.plaintext();
        defer {
            std.crypto.secureZero(u8, text);
            std.testing.allocator.free(text);
        }
        var marker_buf: [128]u8 = undefined;
        const marker = try std.fmt.bufPrint(&marker_buf, "MEDIA MACKEY {s} ", .{channel});
        diag_join_phase = "mackey-marker";
        const at = (std.mem.indexOf(u8, text, marker) orelse return error.TestUnexpectedResult) + marker.len;
        if (text.len - at < 44) return error.TestUnexpectedResult;
        var key: [32]u8 = undefined;
        diag_join_phase = "mackey-decode";
        try std.base64.standard.Decoder.decode(&key, text[at..][0..44]);
        var envelope: [Server.media_e2ee_handshake_v2_bytes]u8 = @splat(0x5a);
        envelope[0] = 2;
        @memset(envelope[1..17], serial);
        envelope[17] = 0x04;
        envelope[82] = 0x04;
        @memcpy(envelope[179..211], &kp.public_key.toBytes());
        var transcript_buf: [Server.media_e2ee_handshake_domain.len + client_model.MAX_CHANNEL_NAME_BYTES + 1 + Server.media_e2ee_handshake_unsigned_bytes]u8 = undefined;
        const transcript = Server.mediaE2eeHandshakeTranscript(channel, envelope[0..Server.media_e2ee_handshake_unsigned_bytes], &transcript_buf).?;
        const signature = (try kp.sign(transcript, null)).toBytes();
        @memcpy(envelope[Server.media_e2ee_handshake_unsigned_bytes..], &signature);
        var encoded: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
        const value = std.base64.standard.Encoder.encode(&encoded, &envelope);
        diag_join_phase = "signed-handshake-dispatch";
        try peer.call(try std.fmt.bufPrint(&line, "MEDIA E2EE-HANDSHAKE {s} :{s}", .{ channel, value }));
        diag_join_phase = "signed-handshake-binding";
        try std.testing.expect(peer.server.connFor(peer.id).?.mediaE2eeAttachmentMatches(@as([16]u8, @splat(serial))));
        diag_join_done = true;
        return key;
    }
    fn frame(peer: *RetirementTlsPeer, channel: []const u8, key: *const [32]u8, serial: u8, sequence: u32, out: []u8) ![]const u8 {
        var payload: [Server.media_e2ee_attachment_bytes + 1 + account_identity.signature_len]u8 = @splat(0x5a);
        @memset(payload[0..16], serial);
        var raw: [256]u8 = undefined;
        const size = try cadence_frame.encode(.{ .band_id = cadence_frame.MEDIA_BAND_FLOOR, .stream_id = Server.browserMediaStreamId(channel, peer.server.connFor(peer.id).?.session.displayName(), "audio"), .sequence = sequence, .timestamp = sequence, .keyframe = false, .codec = .cadencevox_audio, .payload = &payload }, &raw);
        return cadence_frame.appendNativeMediaMacWithKey(key, raw[0..size], out);
    }
    fn expectBinary(peer: *RetirementTlsPeer, expected: []const u8, present: bool) !void {
        // Actual framed PONG bounds the negative observation window.
        try peer.call("PING :ws-retirement-window");
        const text = try peer.plaintext();
        defer {
            std.crypto.secureZero(u8, text);
            std.testing.allocator.free(text);
        }
        try expectContains(text, "ws-retirement-window");
        var remaining: []const u8 = text;
        var found = false;
        while (remaining.len != 0) {
            const decoded = try websocket.decodeFrame(WsState.max_media_frame, .server_to_client, remaining, &.{});
            if (decoded.frame.opcode == .binary and std.mem.eql(u8, decoded.frame.payload, expected)) found = true;
            remaining = remaining[decoded.consumed..];
        }
        if (present != found) std.debug.print("retirement WS binary mismatch expected_present={} actual_present={}\n", .{ present, found });
        try std.testing.expectEqual(present, found);
    }
};

test "retirement WS: exact joined scope retires under an unrelated native pin while IRC other call and unjoined sibling stay correct" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var diag_ws_phase: []const u8 = "fixture-create";
    var diag_ws_done = false;
    defer if (!diag_ws_done) {
        std.debug.print("retirement WS failure phase={s}\n", .{diag_ws_phase});
    };
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try RetirementFaultFixture.create(std.testing.allocator, tmp.dir, null);
    defer fixture.deinit();
    const server = fixture.owner.server;
    server.config.ws_media_relay = true;
    server.config.ws_media_require_mac = true;
    diag_ws_phase = "actor-upgrade-register";
    var actor = try RetirementTlsPeer.createWs(fixture.owner, "WsActor", "member");
    defer actor.deinit();
    diag_ws_phase = "recipient-upgrade-register";
    var recipient = try RetirementTlsPeer.createWs(fixture.owner, "WsRecipient", "member");
    defer recipient.deinit();
    diag_ws_phase = "other-upgrade-register";
    var other = try RetirementTlsPeer.createWs(fixture.owner, "WsOther", "member");
    defer other.deinit();
    diag_ws_phase = "sibling-upgrade-register";
    var unjoined = try RetirementTlsPeer.createWs(fixture.owner, "WsUnjoined", "member");
    defer unjoined.deinit();
    diag_ws_phase = "event-subscriptions";
    try actor.call("IRCX");
    try recipient.call("IRCX");
    try actor.call("EVENT ADD MEDIA *");
    try recipient.call("EVENT ADD MEDIA *");
    diag_ws_phase = "identity-enrollment";
    const kp = try RetirementWsProof.Ed.KeyPair.generateDeterministic(@as([32]u8, @splat(0x71)));
    try RetirementWsProof.enroll(server, kp);
    diag_ws_phase = "actor-spare-join";
    var actor_spare_key = try RetirementWsProof.join(&actor, "#ws-spare", kp, 0xa0);
    defer std.crypto.secureZero(u8, &actor_spare_key);
    diag_ws_phase = "actor-selected-join";
    var actor_key = try RetirementWsProof.join(&actor, "#ws-retire", kp, 0xa1);
    defer std.crypto.secureZero(u8, &actor_key);
    diag_ws_phase = "recipient-selected-join";
    var recipient_key = try RetirementWsProof.join(&recipient, "#ws-retire", kp, 0xb1);
    defer std.crypto.secureZero(u8, &recipient_key);
    diag_ws_phase = "other-spare-join";
    var other_key = try RetirementWsProof.join(&other, "#ws-spare", kp, 0xc1);
    defer std.crypto.secureZero(u8, &other_key);
    // Obtain a real issued bearer and use the actual local RESUME command.
    // This sibling inherits IRC identity/membership, never a physical MEDIA JOIN.
    try actor.drain();
    diag_ws_phase = "token-issue";
    try actor.call("SESSION TOKEN");
    const token_text = try actor.plaintext();
    defer {
        std.crypto.secureZero(u8, token_text);
        std.testing.allocator.free(token_text);
    }
    diag_ws_phase = "token-websocket-text-decode";
    // TLS plaintext is still a stream of server WebSocket frames. Production
    // ws_output encodes each IRC line without CRLF; reconstruct that delimiter
    // only after validating actual text-frame boundaries, then use the existing
    // IRC credential parser unchanged.
    var token_lines: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, token_lines.items);
        token_lines.deinit(std.testing.allocator);
    }
    // Each unmasked server header occupies at least the two bytes replaced by
    // CRLF. Reserve before copying secrets so no growth frees unwiped payload.
    try token_lines.ensureTotalCapacity(std.testing.allocator, token_text.len);
    var token_frames_remaining: []const u8 = token_text;
    var token_text_frames: usize = 0;
    while (token_frames_remaining.len != 0) {
        const token_frame = try websocket.decodeFrame(WsState.max_media_frame, .server_to_client, token_frames_remaining, &.{});
        try std.testing.expect(token_frame.frame.fin and token_frame.frame.opcode == .text);
        token_lines.appendSliceAssumeCapacity(token_frame.frame.payload);
        token_lines.appendSliceAssumeCapacity("\r\n");
        token_text_frames += 1;
        token_frames_remaining = token_frames_remaining[token_frame.consumed..];
    }
    diag_ws_phase = "token-reply-parse";
    const credential = testSessionTokenFromReply(token_lines.items, "SESSION TOKEN ") orelse {
        std.debug.print("retirement WS token reply text_frames={d} notice={} token_marker={} fail={} warn={} no_session_token={}\n", .{
            token_text_frames,
            std.mem.indexOf(u8, token_lines.items, " NOTICE ") != null,
            std.mem.indexOf(u8, token_lines.items, "SESSION TOKEN ") != null,
            std.mem.indexOf(u8, token_lines.items, "FAIL SESSION ") != null,
            std.mem.indexOf(u8, token_lines.items, "WARN SESSION ") != null,
            std.mem.indexOf(u8, token_lines.items, "SESSION: no token for this session") != null,
        });
        return error.TestUnexpectedResult;
    };
    var resume_line: [session_resume_credential.local_text_len + 32]u8 = undefined;
    defer std.crypto.secureZero(u8, &resume_line);
    diag_ws_phase = "sibling-resume";
    try unjoined.call(try std.fmt.bufPrint(&resume_line, "SESSION RESUME {s}", .{credential}));
    diag_ws_phase = "sibling-resume-identity";
    try std.testing.expectEqualStrings("WsActor", server.connFor(unjoined.id).?.session.displayName());
    const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
    try std.testing.expect(!try domain.hasCurrentMembership("#ws-retire", unjoined.id));
    try actor.drain();
    try recipient.drain();
    try other.drain();
    try unjoined.drain();
    var actor_wire: [512]u8 = undefined;
    const actor_frame = try RetirementWsProof.frame(&actor, "#ws-retire", &actor_key, 0xa1, 1, &actor_wire);
    diag_ws_phase = "selected-call-positive";
    try actor.binary(actor_frame);
    try RetirementWsProof.expectBinary(&recipient, actor_frame, true);
    diag_ws_phase = "unjoined-sibling-negative";
    try RetirementWsProof.expectBinary(&unjoined, actor_frame, false);
    var other_wire: [512]u8 = undefined;
    const other_frame = try RetirementWsProof.frame(&other, "#ws-spare", &other_key, 0xc1, 1, &other_wire);
    diag_ws_phase = "spare-call-positive";
    try other.binary(other_frame);
    try RetirementWsProof.expectBinary(&actor, other_frame, true);
    var signaling: [2048]u8 = undefined;
    diag_ws_phase = "positive-handshake";
    try actor.call(try RetirementWsProof.handshakeCommand("#ws-retire", kp, 0xa1, &signaling));
    var sender_attachment: [base64url.encodedLen(16)]u8 = undefined;
    var target_attachment: [base64url.encodedLen(16)]u8 = undefined;
    const sender_encoded = try base64url.encode(&sender_attachment, &@as([16]u8, @splat(0xa1)));
    const target_encoded = try base64url.encode(&target_attachment, &@as([16]u8, @splat(0xb1)));
    var groupkey_line: [512]u8 = undefined;
    const groupkey = try std.fmt.bufPrint(&groupkey_line, "MEDIA E2EE-GROUPKEY #ws-retire {s} WsRecipient {s} 7 :d3JhcHBlZC1tZWRpYS1ncm91cC1rZXk=", .{ sender_encoded, target_encoded });
    diag_ws_phase = "positive-groupkey";
    try actor.call(groupkey);
    try recipient.call("PING :control-positive-window");
    const positive_control = try recipient.plaintext();
    defer {
        std.crypto.secureZero(u8, positive_control);
        std.testing.allocator.free(positive_control);
    }
    diag_ws_phase = "positive-control-delivery";
    try std.testing.expect(std.mem.indexOf(u8, positive_control, "MEDIA E2EE-HANDSHAKE #ws-retire WsActor :") != null);
    try std.testing.expect(std.mem.indexOf(u8, positive_control, "MEDIA E2EE-GROUPKEY #ws-retire WsActor ") != null);
    try actor.drain();
    diag_ws_phase = "hold-real-native-pin";
    const Observer = @typeInfo(@typeInfo(@FieldType(native_media_mod.NativeMediaTransport, "test_egress_observer")).optional.child).pointer.child;
    var observer: Observer = .{};
    defer observer.released.store(true, .release);
    server.native_media.test_egress_observer = &observer;
    try RetirementPacketProof.send(&fixture.sockets[1], fixture.destination, &fixture.credentials[1], .native, 2);
    const deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (!observer.reached.load(.acquire)) {
        if (deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) return error.TestTimeout;
        std.Thread.yield() catch {};
    }
    diag_ws_phase = "scoped-leave";
    try actor.call("MEDIA LEAVE #ws-retire");
    diag_ws_phase = "scoped-denial-state";
    try std.testing.expect(try domain.channelRetiring("#ws-retire", actor.id));
    try std.testing.expect(!try domain.channelRetiring("#ws-spare", actor.id));
    diag_ws_phase = "pending-control-dispatch";
    try actor.call("MEDIA JOIN #ws-retire voice");
    try actor.call("MEDIA OFFER #ws-retire cadencevox");
    try actor.call(try RetirementWsProof.handshakeCommand("#ws-retire", kp, 0xa9, &signaling));
    try actor.call(groupkey);
    try actor.call("MEDIA ROSTER #ws-retire");
    try recipient.call("PING :control-negative-window");
    diag_ws_phase = "negative-control-read";
    const negative_control = try recipient.plaintext();
    defer {
        std.crypto.secureZero(u8, negative_control);
        std.testing.allocator.free(negative_control);
    }
    diag_ws_phase = "negative-control-absence";
    try std.testing.expect(std.mem.indexOf(u8, negative_control, "MEDIA E2EE-HANDSHAKE #ws-retire WsActor :") == null);
    try std.testing.expect(std.mem.indexOf(u8, negative_control, "MEDIA E2EE-GROUPKEY #ws-retire WsActor ") == null);
    try std.testing.expect(server.connFor(actor.id).?.mediaE2eeAttachmentMatches(@as([16]u8, @splat(0xa1))));
    diag_ws_phase = "pending-reply-read";
    const pending_reply = try actor.plaintext();
    defer {
        std.crypto.secureZero(u8, pending_reply);
        std.testing.allocator.free(pending_reply);
    }
    diag_ws_phase = "pending-reply-contract";
    try std.testing.expectEqual(@as(usize, 4), std.mem.count(u8, pending_reply, "FAIL MEDIA TEMPORARILY_UNAVAILABLE"));
    try std.testing.expect(std.mem.indexOf(u8, pending_reply, "MEDIA ROSTER-END #ws-retire ") != null);
    try std.testing.expect(!server.connFor(actor.id).?.closing and !server.connFor(actor.id).?.delivery_gap.load(.acquire));
    var next_actor_wire: [512]u8 = undefined;
    const next_actor_frame = try RetirementWsProof.frame(&actor, "#ws-retire", &actor_key, 0xa1, 2, &next_actor_wire);
    diag_ws_phase = "retired-producer-negative";
    try actor.binary(next_actor_frame);
    try RetirementWsProof.expectBinary(&recipient, next_actor_frame, false);
    var recipient_wire: [512]u8 = undefined;
    const recipient_frame = try RetirementWsProof.frame(&recipient, "#ws-retire", &recipient_key, 0xb1, 2, &recipient_wire);
    diag_ws_phase = "retired-recipient-negative";
    try recipient.binary(recipient_frame);
    try RetirementWsProof.expectBinary(&actor, recipient_frame, false);
    try RetirementWsProof.expectBinary(&unjoined, recipient_frame, false);
    var next_other_wire: [512]u8 = undefined;
    const next_other_frame = try RetirementWsProof.frame(&other, "#ws-spare", &other_key, 0xc1, 2, &next_other_wire);
    diag_ws_phase = "pending-spare-call-positive";
    try other.binary(next_other_frame);
    try RetirementWsProof.expectBinary(&actor, next_other_frame, true);
    diag_ws_phase = "release-native-pin";
    observer.released.store(true, .release);
    try RetirementPacketProof.receive(&fixture.sockets[0], &fixture.credentials[0], &fixture.credentials[1], .native);
    try RetirementPacketProof.receive(&fixture.sockets[2], &fixture.credentials[2], &fixture.credentials[1], .native);
    diag_ws_phase = "pending-cleanup";
    const cleanup_deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (try domain.channelRetiring("#ws-retire", actor.id)) {
        if (cleanup_deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) return error.TestTimeout;
        server.world.lockWrite();
        server.retryPendingMediaChannelRetirements();
        server.world.unlockWrite();
        std.Thread.yield() catch {};
    }
    diag_ws_phase = "post-cleanup-survivor";
    try std.testing.expect(try domain.hasCurrentMembership("#ws-spare", actor.id));
    try std.testing.expect(!server.connFor(actor.id).?.closing and !server.connFor(actor.id).?.delivery_gap.load(.acquire));
    diag_ws_phase = "rejoin-selected-call";
    var renewed_key = try RetirementWsProof.join(&actor, "#ws-retire", kp, 0xa2);
    defer std.crypto.secureZero(u8, &renewed_key);
    var renewed_wire: [512]u8 = undefined;
    const renewed_frame = try RetirementWsProof.frame(&actor, "#ws-retire", &renewed_key, 0xa2, 3, &renewed_wire);
    diag_ws_phase = "rejoined-positive";
    try actor.binary(renewed_frame);
    try RetirementWsProof.expectBinary(&recipient, renewed_frame, true);
    diag_ws_phase = "rejoined-unjoined-sibling-negative";
    try RetirementWsProof.expectBinary(&unjoined, renewed_frame, false);
    diag_ws_done = true;
}

test "CLEAR dispatch framing: single multiword and option-shaped trailing reasons stay literal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_][]const u8{ "retirement", "multiple words: exact reason", "KEEP member ALLOW admin" }) |reason| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const fixture = try AtomicAkickCommandFixture.create(std.testing.allocator, tmp.dir);
        defer fixture.deinit();
        const victim = try fixture.addRegistered("ClearTarget", null);
        const healthy = try fixture.addRegistered("ClearAllowed", "member");
        const victim_conn = fixture.server.connFor(victim).?;
        victim_conn.send_len = 0;
        victim_conn.send_offset = 0;
        var command: [512]u8 = undefined;
        try fixture.command(try std.fmt.bufPrint(&command, "CLEAR #atomic USERS ALLOW member :{s}", .{reason}), "CLEAR #atomic: removed 1 user(s)");
        var expected: [512]u8 = undefined;
        const kick_line = try std.fmt.bufPrint(&expected, " KICK #atomic ClearTarget :{s}\r\n", .{reason});
        try std.testing.expect(std.mem.indexOf(u8, victim_conn.send_buf[0..victim_conn.send_len], kick_line) != null);
        try std.testing.expect(!fixture.server.world.isMember("#atomic", worldIdFromClient(victim)));
        try std.testing.expect(fixture.server.world.isMember("#atomic", worldIdFromClient(healthy)));
        try std.testing.expect(!fixture.server.connFor(healthy).?.delivery_gap.load(.acquire));
    }
}

fn assertClearDispatchRejected(command: []const u8, expected: ?[]const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try AtomicAkickCommandFixture.create(std.testing.allocator, tmp.dir);
    defer fixture.deinit();
    var scratch: [2048]u8 = undefined;
    _ = try fixture.services.registerAccount("victim", "atomic-command-proof", &scratch);
    const victim = try fixture.addRegistered("ClearTarget", "victim");
    const healthy = try fixture.addRegistered("ClearAllowed", "member");
    const handle = fixture.server.sessions.resumeHandleForClient("victim", monitorIdFromClient(victim)).?;
    const before = fixture.server.sessions.tokenLocalChannelProjection(handle.token, "#atomic");
    const had_before = before != null;
    const before_present = if (before) |row| row.present else false;
    const before_modes: u32 = if (before) |row| row.member_mode_bits else 0;
    const actor = fixture.server.connFor(fixture.actor_id).?;
    actor.send_len = 0;
    actor.send_offset = 0;
    try fixture.dispatch(command);
    const reply = actor.send_buf[0..actor.send_len];
    try std.testing.expect(reply.len != 0);
    if (expected) |marker| try std.testing.expect(std.mem.indexOf(u8, reply, marker) != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "CLEAR #atomic: removed") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, " KICK #atomic ") == null);
    try std.testing.expect(fixture.server.world.isMember("#atomic", worldIdFromClient(victim)));
    try std.testing.expect(fixture.server.world.isMember("#atomic", worldIdFromClient(healthy)));
    const after = fixture.server.sessions.tokenLocalChannelProjection(handle.token, "#atomic");
    try std.testing.expectEqual(had_before, after != null);
    if (after) |row| {
        try std.testing.expectEqual(before_present, row.present);
        try std.testing.expectEqual(before_modes, @as(u32, row.member_mode_bits));
    }
    for ([_]client_model.ClientId{ victim, healthy, fixture.actor_id }) |id| {
        const conn = fixture.server.connFor(id).?;
        try std.testing.expect(!conn.closing and !conn.delivery_gap.load(.acquire));
    }
}

test "CLEAR dispatch framing: empty and overlong reasons reject before membership or intent publication" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    try assertClearDispatchRejected("CLEAR #atomic USERS ALLOW member :", null);
    var reason: [181]u8 = @splat('x');
    var command: [512]u8 = undefined;
    try assertClearDispatchRejected(try std.fmt.bufPrint(&command, "CLEAR #atomic USERS ALLOW member :{s}", .{&reason}), null);
}

test "CLEAR dispatch framing: reconstruction overflow cannot execute a truncated valid prefix" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var reason: [1200]u8 = @splat('x');
    var command: [1400]u8 = undefined;
    const line = try std.fmt.bufPrint(&command, "CLEAR #atomic USERS ALLOW member :{s}", .{&reason});
    _ = try irc_line.parseLine(line); // Valid actual parser input (<8191), not a forged LineView.
    try assertClearDispatchRejected(line, "FAIL CLEAR INVALID_PARAMS");
}

test "CLEAR dispatch framing: nested parser preserves exact trailing metadata" {
    const cases = [_]struct {
        raw: []const u8,
        has_trailing: bool,
        final: []const u8,
        prefix: ?[]const u8 = null,
        tags: ?[]const u8 = null,
    }{
        .{ .raw = "CLEAR #atomic USERS ALLOW member", .has_trailing = false, .final = "member" },
        .{ .raw = "CLEAR #atomic USERS :", .has_trailing = true, .final = "" },
        .{ .raw = "CLEAR #atomic USERS ::literal", .has_trailing = true, .final = ":literal" },
        .{ .raw = "@label=clear :Admin!user@host CLEAR #atomic USERS :KEEP member ALLOW admin", .has_trailing = true, .final = "KEEP member ALLOW admin", .prefix = "Admin!user@host", .tags = "label=clear" },
        .{ .raw = "@label=clear :Admin!user@host CLEAR #atomic USERS ALLOW member", .has_trailing = false, .final = "member", .prefix = "Admin!user@host", .tags = "label=clear" },
    };
    for (cases) |case| {
        const parsed = try irc_line.parseLine(case.raw);
        try std.testing.expectEqual(case.has_trailing, parsed.has_trailing);
        try std.testing.expectEqualStrings(case.final, parsed.paramSlice()[parsed.param_count - 1]);
        if (case.prefix) |prefix| try std.testing.expectEqualStrings(prefix, parsed.prefix.?) else try std.testing.expect(parsed.prefix == null);
        if (case.tags) |tags| try std.testing.expectEqualStrings(tags, parsed.tags_raw.?) else try std.testing.expect(parsed.tags_raw == null);
    }
    const synthetic = irc_line.LineView{ .raw = "", .command = "MODE" };
    try std.testing.expect(!synthetic.has_trailing);
}

test "TLS fixture suite contract: each requested suite authenticates both selections and bidirectional records" {
    const allocator = std.testing.allocator;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| {
        const pair = try DaemonOutputTestPair.createSuite(.tls13, suite);
        defer pair.destroy();
        const request = try pair.client.tls13.encrypt("suite-contract-client-proof");
        defer allocator.free(request);
        const inbound = try pair.tls.onInbound(request);
        try std.testing.expectEqualStrings("suite-contract-client-proof", inbound.plaintext);
        const response = try pair.tls.write("suite-contract-server-proof");
        const decoded = try pair.decode(response);
        defer allocator.free(decoded);
        try std.testing.expectEqualStrings("suite-contract-server-proof", decoded);
    }
}

test "TLS fixture suite contract: unknown request rejects and null keeps the negotiated default" {
    try std.testing.expectError(error.UnsupportedCipherSuite, DaemonOutputTestPair.createSuite(.tls13, 0x1304));
    const pair = try DaemonOutputTestPair.create(.tls13);
    defer pair.destroy();
    const server_selected = pair.tls.engine.tls13.selected_suite orelse return error.TestUnexpectedResult;
    const client_selected = pair.client.tls13.selected_suite orelse return error.TestUnexpectedResult;
    // No particular default is pinned: use the production policy unchanged.
    try std.testing.expectEqual(@as(u16, @backingInt(server_selected)), @as(u16, @backingInt(client_selected)));
}

// Trusted-PROXY parser boundary + canonical private Services/SASL registration.
// This is not a native TCP trust-ACL or Helix runtime acceptance claim.
test "WHOWAS privacy: trusted PROXY v4 v6 mapped account and anonymous NICK rotation close QUIT snapshots" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const headers = [_][]const u8{
        "PROXY TCP4 203.0.113.9 127.0.0.1 12345 6667\r\n",
        "PROXY TCP6 2001:db8::9 ::1 12345 6667\r\n",
        "PROXY TCP6 ::ffff:203.0.113.9 ::ffff:127.0.0.1 12345 6667\r\n",
    };
    for (headers) |header| for ([_]bool{ false, true }) |authenticated| for ([_]bool{ false, true }) |clean_quit| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const owner = try AtomicAkickCommandFixture.create(allocator, tmp.dir);
        defer owner.deinit();
        const server = owner.server;
        server_mod.current_reactor = &server.reactors[0];
        var clock = NativeCloakClock{ .wall_ms = .init(1_700_000_000_000) };
        server.reactor = .{ .ptr = &clock, .vtable = &NativeCloakClock.vtable };
        server.config.cloak_key = cloak.SecretKey.init(@splat(0x98));
        server.config.cloak_account = true;
        server.config.cloak_anon_epoch_secs = 1_209_600;
        const subject_id = try server.rx().clients.alloc(ConnState.init(-1));
        const subject = server.connFor(subject_id).?;
        subject.token = try tokenFromId(subject_id);
        subject.overflow_allocator = allocator;
        subject.test_sendq_capture = true;
        server.injectSessionState(subject);
        // proxy_pending is set by the trusted-accept decision in production.
        subject.proxy_pending = true;
        subject.accept_kind = .plain;
        var auth_raw: [96]u8 = undefined;
        const credentials = try std.fmt.bufPrint(&auth_raw, "\x00member\x00atomic-command-proof", .{});
        var auth_b64: [128]u8 = undefined;
        const auth = std.base64.standard.Encoder.encode(&auth_b64, credentials);
        var input_buf: [1024]u8 = undefined;
        const input = if (authenticated)
            try std.fmt.bufPrint(&input_buf, "{s}CAP LS 302\r\nCAP REQ :sasl\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {s}\r\nCAP END\r\nNICK PrivacyOld\r\nUSER pubuser 0 * :Public history corpus\r\n", .{ header, auth })
        else
            try std.fmt.bufPrint(&input_buf, "{s}NICK PrivacyOld\r\nUSER pubuser 0 * :Public history corpus\r\n", .{header});
        server.world.lockWrite();
        defer server.world.unlockWrite();
        try std.testing.expect(try server.driveProxyHeader(subject_id, subject, input));
        try std.testing.expect(subject.session.registered() and !subject.closing and !subject.proxy_pending);
        try std.testing.expectEqual(authenticated, subject.session.account() != null);
        if (authenticated) {
            try std.testing.expectEqualStrings("member", subject.session.account().?);
            try expectContains(subject.send_buf[0..subject.send_len], " 903 ");
        }
        const raw_host = try allocator.dupe(u8, subject.session.realHost());
        defer allocator.free(raw_host);
        const old_host = try allocator.dupe(u8, subject.session.snapshot().host);
        defer allocator.free(old_host);
        try std.testing.expect(raw_host.len != 0 and old_host.len != 0 and !std.mem.eql(u8, raw_host, old_host));
        if (authenticated) try std.testing.expect(std.mem.indexOf(u8, old_host, ".users.") != null) else try std.testing.expect(std.mem.indexOf(u8, old_host, ".opq4.") != null);
        var rename = try irc_line.parseLine("NICK PrivacyNew");
        try server.handleNickChange(subject_id, subject, &rename);
        try std.testing.expectEqualStrings("PrivacyNew", subject.session.displayName());
        // A valid historical snapshot must not change when the live cloak does.
        clock.wall_ms.store(1_700_000_000_000 + 1_209_600_000, .release);
        server.rotateDueAnonCloaks();
        const new_host = try allocator.dupe(u8, subject.session.snapshot().host);
        defer allocator.free(new_host);
        try std.testing.expectEqual(authenticated, std.mem.eql(u8, old_host, new_host));
        if (clean_quit) {
            var quit = try irc_line.parseLine("QUIT :public history corpus");
            try server.handleQuit(subject_id, subject, &quit);
        }
        try server.closeConn(subject.token, "public history corpus");
        const asker_id = try addTestLocalClient(server, "PublicAsker", null);
        const asker = server.connFor(asker_id).?;
        asker.test_sendq_capture = true;
        try std.testing.expect(!asker.session.isOper());
        for ([_]struct { nick: []const u8, host: []const u8 }{
            .{ .nick = "PrivacyOld", .host = old_host },
            .{ .nick = "PrivacyNew", .host = new_host },
        }) |expected| {
            resetTestSendQ(asker);
            var query_buf: [96]u8 = undefined;
            var query = try irc_line.parseLine(try std.fmt.bufPrint(&query_buf, "WHOWAS {s}", .{expected.nick}));
            try server.handleWhowas(asker, &query);
            const response = asker.send_buf[0..asker.send_len];
            var expected_buf: [512]u8 = undefined;
            try expectContains(response, try std.fmt.bufPrint(&expected_buf, " 314 PublicAsker {s} pubuser {s} * :Public history corpus", .{ expected.nick, expected.host }));
            try std.testing.expect(std.mem.indexOf(u8, response, raw_host) == null);
            if (authenticated) try expectContains(response, " member :is logged in as") else try std.testing.expect(std.mem.indexOf(u8, response, " 330 ") == null);
            try expectContains(response, " 369 ");
        }
    };
}

test "WHOWAS privacy: invalid or absent explicit visible host never uses real fallback" {
    var conn = ConnState.init(-1);
    conn.session.setRealHost("203.0.113.77");
    for ([_][]const u8{ "", "bad host", "bad\r\nhost", "bad\x00host" }) |invalid| {
        // Deliberately malformed owned storage exercises the defensive sink;
        // normal setters reject control bytes before this boundary.
        @memcpy(conn.session.host_store.bytes[0..invalid.len], invalid);
        conn.session.host_store.len = invalid.len;
        if (invalid.len == 0) try std.testing.expectEqualStrings("203.0.113.77", conn.session.host());
        try std.testing.expectEqualStrings(default_host, LinuxServer.whowasRecordedHost(&conn));
    }
    conn.session.setVisibleHost("explicit.public.example");
    try std.testing.expectEqualStrings("explicit.public.example", LinuxServer.whowasRecordedHost(&conn));
}

test "WHOWAS privacy: explicit uncloaked public address remains a valid history snapshot" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .cloak_key = null });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    var conn = ConnState.init(-1);
    for ([_]dns.Address{ .{ .ipv4 = .{ 203, 0, 113, 88 } }, .{ .ipv6 = .{ 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88 } } }) |address| {
        server.applyAcceptedAddress(&conn, address);
        try std.testing.expectEqualStrings(conn.session.realHost(), conn.session.snapshot().host);
        try std.testing.expectEqualStrings(conn.session.snapshot().host, LinuxServer.whowasRecordedHost(&conn));
    }
}

const MediaCryptoScopeProof = struct {
    fn handshake(peer: *RetirementTlsPeer, channel: []const u8, aid: [16]u8, key: std.crypto.sign.Ed25519.KeyPair) !void {
        var encoded: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
        const envelope = try encodeTestMediaHandshake(&encoded, aid, key, channel);
        var line: [512]u8 = undefined;
        try peer.call(try std.fmt.bufPrint(&line, "MEDIA E2EE-HANDSHAKE {s} :{s}", .{ channel, envelope }));
    }
    fn join(peer: *RetirementTlsPeer, channel: []const u8) !void {
        var line: [256]u8 = undefined;
        try peer.call(try std.fmt.bufPrint(&line, "JOIN {s}", .{channel}));
        try peer.call(try std.fmt.bufPrint(&line, "MEDIA JOIN {s} voice", .{channel}));
        const reply = try peer.plaintext();
        defer {
            std.crypto.secureZero(u8, reply);
            std.testing.allocator.free(reply);
        }
        try std.testing.expect(std.mem.indexOf(u8, reply, "FAIL MEDIA") == null);
        try std.testing.expect(try mediaRoutingBacking(peer.server.media_routing_owner.?).domain.hasCurrentMembership(channel, peer.id));
    }
};

test "media crypto scope: native cross-call identical bytes detach OLD scope and preserve sibling unrelated routing" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const owner = try AtomicAkickCommandFixture.create(a, tmp.dir);
    defer owner.deinit();
    try owner.server.prepareMediaRoutingOwner();
    const key = try enrollTestMediaIdentity(owner.server, "admin", "crypto-scope", 0x92);
    const member_key = try enrollTestMediaIdentity(owner.server, "member", "crypto-scope", 0x94);
    var source = try RetirementTlsPeer.create(owner, "ScopeActor", "admin");
    defer source.deinit();
    var recipient = try RetirementTlsPeer.create(owner, "ScopeRecipient", "member");
    defer recipient.deinit();
    for ([_][]const u8{ "#scope-a", "#scope-b" }) |channel| {
        try MediaCryptoScopeProof.join(&source, channel);
        try MediaCryptoScopeProof.join(&recipient, channel);
    }
    try recipient.call("IRCX");
    try recipient.call("EVENT ADD MEDIA *");
    try recipient.drain();
    const aid: [16]u8 = @splat(0xA2);
    try MediaCryptoScopeProof.handshake(&source, "#scope-a", aid, key);
    try std.testing.expect(source.server.connFor(source.id).?.mediaE2eeScopeMatches("#scope-a", "ScopeActor", aid));
    try recipient.drain();
    // The same bytes in a different signed channel MUST be a replacement.
    try MediaCryptoScopeProof.handshake(&source, "#scope-b", aid, key);
    try recipient.call("PING :scope-cross-channel-window");
    const crossed = try recipient.plaintext();
    defer {
        std.crypto.secureZero(u8, crossed);
        a.free(crossed);
    }
    const old_detach = std.mem.indexOf(u8, crossed, "MEDIA E2EE-DETACH #scope-a ScopeActor ") orelse return error.TestUnexpectedResult;
    const new_handshake = std.mem.indexOf(u8, crossed, "MEDIA E2EE-HANDSHAKE #scope-b ScopeActor :") orelse return error.TestUnexpectedResult;
    try std.testing.expect(old_detach < new_handshake);
    // Different bytes across calls obey the SAME old-scope ordering.
    try recipient.drain();
    try MediaCryptoScopeProof.handshake(&source, "#scope-a", @splat(0xA3), key);
    try recipient.call("PING :scope-different-id-window");
    const changed_id = try recipient.plaintext();
    defer {
        std.crypto.secureZero(u8, changed_id);
        a.free(changed_id);
    }
    const detach_b = std.mem.indexOf(u8, changed_id, "MEDIA E2EE-DETACH #scope-b ScopeActor ") orelse return error.TestUnexpectedResult;
    const handshake_a = std.mem.indexOf(u8, changed_id, "MEDIA E2EE-HANDSHAKE #scope-a ScopeActor :") orelse return error.TestUnexpectedResult;
    try std.testing.expect(detach_b < handshake_a);
    try MediaCryptoScopeProof.handshake(&source, "#scope-b", aid, key);
    const conn = source.server.connFor(source.id).?;
    try MediaCryptoScopeProof.join(&source, "#native-unrelated");
    try std.testing.expect(conn.mediaE2eeScopeMatches("#scope-b", "ScopeActor", aid));
    try std.testing.expect(conn.mediaCallChannel() == null); // native crypto cannot create a browser route
    try std.testing.expect(conn.mediaE2eeScopeMatches("#scope-b", "ScopeActor", aid));
    var sender: [base64url.encodedLen(16)]u8 = undefined;
    var target: [base64url.encodedLen(16)]u8 = undefined;
    const sender_text = try base64url.encode(&sender, &aid);
    const target_text = try base64url.encode(&target, &@as([16]u8, @splat(0xB2)));
    var line: [512]u8 = undefined;
    try source.drain();
    try source.call(try std.fmt.bufPrint(&line, "MEDIA E2EE-GROUPKEY #scope-a {s} ScopeRecipient {s} 1 :d3JhcHBlZA==", .{ sender_text, target_text }));
    const denied = try source.plaintext();
    defer {
        std.crypto.secureZero(u8, denied);
        a.free(denied);
    }
    try expectContains(denied, "FAIL MEDIA BAD_E2EE_SENDER");
    try recipient.drain();
    // Retiring A does not erase the accepted B crypto on the SAME physical conn.
    try source.call("MEDIA LEAVE #scope-a");
    try std.testing.expect(!try mediaRoutingBacking(owner.server.media_routing_owner.?).domain.hasCurrentMembership("#scope-a", source.id));
    try std.testing.expect(try mediaRoutingBacking(owner.server.media_routing_owner.?).domain.hasCurrentMembership("#scope-a", recipient.id));
    try std.testing.expect(conn.mediaE2eeScopeMatches("#scope-b", "ScopeActor", aid));
    try std.testing.expect(try mediaRoutingBacking(owner.server.media_routing_owner.?).domain.hasCurrentMembership("#scope-b", source.id));
    try std.testing.expect(!conn.closing and !conn.delivery_gap.load(.acquire));
    const recipient_conn = owner.server.connFor(recipient.id).?;
    try MediaCryptoScopeProof.handshake(&recipient, "#scope-b", @splat(0xB2), member_key);
    try std.testing.expect(recipient_conn.mediaE2eeScopeMatches("#scope-b", "ScopeRecipient", @splat(0xB2)));
    try source.call("MEDIA LEAVE #scope-b");
    try std.testing.expect(!try mediaRoutingBacking(owner.server.media_routing_owner.?).domain.hasCurrentMembership("#scope-b", source.id));
    try std.testing.expect(try mediaRoutingBacking(owner.server.media_routing_owner.?).domain.hasCurrentMembership("#scope-b", recipient.id));
    try std.testing.expect(!conn.media_e2ee_scope.bound);
    try std.testing.expect(recipient_conn.mediaE2eeScopeMatches("#scope-b", "ScopeRecipient", @splat(0xB2)));
    try source.call("PING :scope-native-survives");
    const pong = try source.plaintext();
    defer {
        std.crypto.secureZero(u8, pong);
        a.free(pong);
    }
    try expectContains(pong, "scope-native-survives");
}

test "media crypto scope: accepting native-channel handshake never redirects existing WS route" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const owner = try AtomicAkickCommandFixture.create(a, tmp.dir);
    defer owner.deinit();
    try owner.server.prepareMediaRoutingOwner();
    owner.server.config.ws_media_relay = true;
    const key = try enrollTestMediaIdentity(owner.server, "admin", "scope-browser", 0x93);
    var peer = try RetirementTlsPeer.createWs(owner, "ScopeBrowser", "admin");
    defer peer.deinit();
    try MediaCryptoScopeProof.join(&peer, "#crypto-call");
    try MediaCryptoScopeProof.join(&peer, "#browser-route");
    const conn = owner.server.connFor(peer.id).?;
    try std.testing.expectEqualStrings("#browser-route", conn.mediaCallChannel().?);
    try MediaCryptoScopeProof.handshake(&peer, "#crypto-call", @splat(0xC1), key);
    try std.testing.expectEqualStrings("#browser-route", conn.mediaCallChannel().?);
    try std.testing.expectEqualStrings("ScopeBrowser", conn.mediaCallParticipant());
    try std.testing.expect(conn.mediaE2eeScopeMatches("#crypto-call", "ScopeBrowser", @splat(0xC1)));
    try std.testing.expect(!conn.mediaE2eeScopeMatches("#browser-route", "ScopeBrowser", @splat(0xC1)));
    // Joining an unrelated new call must not erase an already accepted scope.
    try MediaCryptoScopeProof.join(&peer, "#unrelated-route");
    try std.testing.expect(conn.mediaE2eeScopeMatches("#crypto-call", "ScopeBrowser", @splat(0xC1)));
}

test "media crypto scope: actual signed publication allocation cuts preserve old or denied replacement authority" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var reached_success = false;
    var failed_before_detach: usize = 0;
    var failed_after_detach: usize = 0;
    for (0..128) |index| {
        var node = try node_identity.fromSeed(@splat(0x97), "crypto-scope-publication");
        defer node.deinit();
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const owner = try AtomicAkickCommandFixture.create(a, tmp.dir);
        defer owner.deinit();
        try owner.server.prepareMediaRoutingOwner();
        const key = try enrollTestMediaIdentity(owner.server, "admin", "scope-oom", 0x95);
        var peer = try RetirementTlsPeer.create(owner, "ScopeFailure", "admin");
        defer peer.deinit();
        try MediaCryptoScopeProof.join(&peer, "#old-scope");
        try MediaCryptoScopeProof.join(&peer, "#new-scope");
        try peer.call("IRCX");
        try peer.call("EVENT ADD MEDIA *");
        owner.server.config.node_identity = &node;
        owner.server.config.node_id = node.shortId();
        const old_id: [16]u8 = @splat(0xD1);
        const new_id: [16]u8 = @splat(0xD2);
        try MediaCryptoScopeProof.handshake(&peer, "#old-scope", old_id, key);
        const conn = owner.server.connFor(peer.id).?;
        try std.testing.expect(conn.mediaE2eeScopeMatches("#old-scope", "ScopeFailure", old_id));
        try peer.drain();
        var encoded: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
        const envelope = try encodeTestMediaHandshake(&encoded, new_id, key, "#new-scope");
        var command: [512]u8 = undefined;
        var parsed = try irc_line.parseLine(try std.fmt.bufPrint(&command, "MEDIA E2EE-HANDSHAKE #new-scope :{s}", .{envelope}));
        var fail = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
        owner.server.world.lockWrite();
        const result = blk: {
            defer owner.server.world.unlockWrite();
            owner.server.allocator = fail.allocator();
            defer owner.server.allocator = a;
            break :blk owner.server.handleMedia(peer.id, conn, &parsed);
        };
        if (result) |_| {
            try std.testing.expect(conn.mediaE2eeScopeMatches("#new-scope", "ScopeFailure", new_id));
            if (!fail.has_induced_failure) {
                reached_success = true;
                break;
            }
        } else |_| {
            try std.testing.expect(fail.has_induced_failure);
            if (conn.media_e2ee_scope.bound) {
                try std.testing.expect(conn.mediaE2eeScopeMatches("#old-scope", "ScopeFailure", old_id));
                failed_before_detach += 1;
            } else {
                // The only clearing cut follows successful OLD DETACH. A new
                // publication error must never resurrect that retired scope.
                try std.testing.expect(!conn.mediaE2eeScopeMatches("#new-scope", "ScopeFailure", new_id));
                failed_after_detach += 1;
            }
        }
        try std.testing.expect(conn.mediaCallChannel() == null);
    }
    try std.testing.expect(reached_success and failed_before_detach != 0 and failed_after_detach != 0);
}

test "media crypto scope publication acceptance never acknowledges collapse suppression or keyed refusal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(a, .{ .host = "127.0.0.1", .port = 0, .server_name = "media-publication.test" }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const message = "MEDIA E2EE-DETACH #old OldIdentity fixed-test-attachment";
    // Existing log suppression remains in effect for benign oper notices.
    // Exhaust it deliberately; lifecycle acceptance must be independent.
    for (0..event_collapse_mod.default_threshold) |_| {
        try std.testing.expect(server.event_collapse.admit(@backingInt(event_spine.EventCategory.service), @backingInt(event_spine.EventSeverity.notice), message, platform.realtimeMillis()));
    }
    try std.testing.expect(!server.event_collapse.admit(@backingInt(event_spine.EventCategory.service), @backingInt(event_spine.EventSeverity.notice), message, platform.realtimeMillis()));
    const before = server.event_stats.totalCount();
    for (0..event_collapse_mod.default_threshold + 2) |_| {
        const accepted = try server.acceptMediaLifecycleEvent(message, "#old");
        try std.testing.expect(accepted == .accepted_legacy);
    }
    try std.testing.expectEqual(before + event_collapse_mod.default_threshold + 2, server.event_stats.totalCount());
    const legacy_name: [event_history_mod.max_origin_len + 1]u8 = @splat('l');
    server.config.server_name = &legacy_name;
    try std.testing.expect((try server.acceptMediaLifecycleEvent(message, "#old")) == .accepted_legacy);
    server.config.server_name = "media-publication.test";
    var identity = try node_identity.fromSeed(@splat(0xA7), "media-publication-refusal");
    defer identity.deinit();
    server.config.node_identity = &identity;
    server.config.node_id = identity.shortId();
    // A validly signed event with an origin too long for exact retained
    // history is not admissible. In particular nil cannot ACK a pending edge.
    const oversized_name: [event_history_mod.max_origin_len + 1]u8 = @splat('s');
    server.config.server_name = &oversized_name;
    try std.testing.expectError(error.OutputTooSmall, server.acceptMediaLifecycleEvent(message, "#old"));
    server.config.server_name = "media-publication.test";
    // A malformed local sovereign handle fails stamping rather than reporting
    // an accepted identity. Keep that refusal visible to lifecycle callers.
    server.config.node_id = identity.shortId() ^ 1;
    try std.testing.expectError(error.OriginMismatch, server.acceptMediaLifecycleEvent(message, "#old"));
    server.config.node_id = identity.shortId();
    // An exhausted real replay-origin budget returns optional nil from
    // admitEventSpineV2 even though stamping and canonical authorship pass.
    // That refusal must never look like accepted/deduplicated publication.
    var capacity_guard = try event_spine_replay_guard.Guard.init(a, .{ .max_origins = 1 });
    defer capacity_guard.deinit();
    std.mem.swap(event_spine_replay_guard.Guard, &server.event_spine_replay_guard, &capacity_guard);
    var other_identity = try node_identity.fromSeed(@splat(0xA6), "media-publication-prior-origin");
    defer other_identity.deinit();
    try std.testing.expectEqual(@as(relay_v2_replay_guard.Decision, .accepted), try server.event_spine_replay_guard.inner.admit(other_identity.sign_kp.public_key, 1, @splat(0x81)));
    const denied_count = server.event_stats.totalCount();
    try std.testing.expectError(error.EventSpineAdmissionRejected, server.acceptMediaLifecycleEvent(message, "#old"));
    try std.testing.expectEqual(denied_count, server.event_stats.totalCount());
    server.config.node_identity = null;
}

fn resumePublicationSiblingForTest(source: *RetirementTlsPeer, sibling: *RetirementTlsPeer) !void {
    try source.drain();
    try source.call("SESSION TOKEN");
    const reply = try source.plaintext();
    defer {
        std.crypto.secureZero(u8, reply);
        std.testing.allocator.free(reply);
    }
    const credential = testSessionTokenFromReply(reply, "SESSION TOKEN ") orelse return error.TestUnexpectedResult;
    var line: [session_resume_credential.local_text_len + 32]u8 = undefined;
    defer std.crypto.secureZero(u8, &line);
    try sibling.call(try std.fmt.bufPrint(&line, "SESSION RESUME {s}", .{credential}));
    try std.testing.expectEqualStrings(source.server.connFor(source.id).?.session.displayName(), sibling.server.connFor(sibling.id).?.session.displayName());
}

test "media crypto scope publication: failed DETACH and final LEAVE survive identity mutation Conn free and collapse threshold" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    for ([_]bool{ false, true }) |remaining| {
        var identity = try node_identity.fromSeed(@splat(0xA9), "scope-retirement-obligation");
        defer identity.deinit();
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const owner = try AtomicAkickCommandFixture.create(a, tmp.dir);
        defer owner.deinit();
        const server = owner.server;
        try server.prepareMediaRoutingOwner();
        server.config.node_identity = &identity;
        server.config.node_id = identity.shortId();
        const key = try enrollTestMediaIdentity(server, "admin", "retirement-publication", 0xA8);
        var source = try RetirementTlsPeer.create(owner, "PublicationOld", "admin");
        defer source.deinit();
        var sibling = try RetirementTlsPeer.create(owner, "PublicationTemporary", "admin");
        defer sibling.deinit();
        var observer = try RetirementTlsPeer.create(owner, "PublicationObserver", "member");
        defer observer.deinit();
        if (remaining) try resumePublicationSiblingForTest(&source, &sibling);
        try MediaCryptoScopeProof.join(&source, "#publication-cut");
        try MediaCryptoScopeProof.join(&observer, "#publication-cut");
        if (remaining) try MediaCryptoScopeProof.join(&sibling, "#publication-cut");
        try MediaCryptoScopeProof.join(&sibling, "#publication-unrelated");
        try MediaCryptoScopeProof.join(&observer, "#publication-unrelated");
        try observer.call("IRCX");
        try observer.call("EVENT ADD MEDIA *");
        const attachment: [16]u8 = @splat(0xE9);
        try MediaCryptoScopeProof.handshake(&source, "#publication-cut", attachment, key);
        try observer.drain();
        const conn = server.connFor(source.id).?;
        const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
        var fail = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        server.world.lockWrite();
        const removal = blk: {
            defer server.world.unlockWrite();
            server.allocator = fail.allocator();
            defer server.allocator = a;
            break :blk try server.retireMediaPhysicalChannel(source.id, conn, "#publication-cut", "PublicationOld");
        };
        try std.testing.expect(fail.has_induced_failure);
        try std.testing.expectEqual(MediaPhysicalRemoval.pending, removal);
        try std.testing.expect(!try domain.hasCurrentMembership("#publication-cut", source.id));
        const old_receipt = (try domain.retirementPublicationHead("#publication-cut")).?;
        try std.testing.expect(old_receipt.client.eql(source.id));
        try std.testing.expectEqualStrings("PublicationOld", old_receipt.publication.participantSlice());
        try std.testing.expectEqualStrings("#publication-cut", old_receipt.publication.channelSlice());
        if (remaining) {
            try std.testing.expectEqual(@as(@FieldType(media_routing.RetirementPublication, "action"), .detach), old_receipt.publication.action);
            try std.testing.expectEqualSlices(u8, &attachment, &old_receipt.publication.attachment);
        } else try std.testing.expectEqual(@as(@FieldType(media_routing.RetirementPublication, "action"), .leave), old_receipt.publication.action);
        // These are real authored identity commands. Pending publication cannot
        // be inferred from Domain geometry (already gone), or Conn-local scope
        // (now erased), nor may it follow the new nickname/account.
        // NICK is logical-group identity mutation. Exercise it on the final
        // publisher case; do not pretend a same-token sibling's other call is
        // unrelated to an intentional group-wide nickname change.
        if (!remaining) {
            try source.call("NICK PublicationNew");
            try source.call("LOGOUT");
        }
        try source.call("QUIT :publication obligation test");
        try source.closeOwnedConnection();
        try std.testing.expect(server.connFor(source.id) == null);
        try std.testing.expect(std.meta.eql(old_receipt, (try domain.retirementPublicationHead("#publication-cut")).?));
        // Exceed the oper collapse threshold with genuine pre-admission OOM.
        // None may erase the original edge or substitute a suppressed summary.
        for (0..event_collapse_mod.default_threshold + 8) |_| {
            var retry_fail = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
            server.world.lockWrite();
            {
                defer server.world.unlockWrite();
                server.allocator = retry_fail.allocator();
                defer server.allocator = a;
                server.tryRetirementPublicationHead("#publication-cut");
            }
            try std.testing.expect(retry_fail.has_induced_failure);
            try std.testing.expect(std.meta.eql(old_receipt, (try domain.retirementPublicationHead("#publication-cut")).?));
        }
        try std.testing.expect(try domain.hasCurrentMembership("#publication-unrelated", sibling.id));
        try sibling.call("PING :publication-sibling-survives");
        server.world.lockWrite();
        server.tryRetirementPublicationHead("#publication-cut");
        server.world.unlockWrite();
        try std.testing.expect((try domain.retirementPublicationHead("#publication-cut")) == null);
        try std.testing.expect(!domain.acknowledgeRetirementPublication(old_receipt));
        try observer.call("PING :publication-window");
        const delivered = try observer.plaintext();
        defer {
            std.crypto.secureZero(u8, delivered);
            a.free(delivered);
        }
        if (remaining) try expectContains(delivered, "MEDIA E2EE-DETACH #publication-cut PublicationOld ") else try expectContains(delivered, "MEDIA LEAVE #publication-cut PublicationOld");
        try std.testing.expect(std.mem.indexOf(u8, delivered, "MEDIA LEAVE #publication-unrelated") == null);
        try std.testing.expect(std.mem.indexOf(u8, delivered, "MEDIA E2EE-DETACH #publication-unrelated") == null);
        try std.testing.expect(std.mem.indexOf(u8, delivered, "MEDIA LEAVE #publication-cut PublicationNew") == null);
    }
}

fn settlePublicationProofAfterTest(server: *Server) void {
    server.world.lockWrite();
    defer server.world.unlockWrite();
    const owner = server.media_routing_owner orelse return;
    const domain = mediaRoutingBacking(owner).domain;
    // Fixture cleanup only: retain normal production maintenance and fail hard
    // if it cannot make progress. No synthetic ACK or source state erasure.
    while (domain.retirementWorkCount() != 0) {
        const before = domain.retirementWorkCount();
        server.retryPendingMediaChannelRetirements();
        if (domain.retirementWorkCount() >= before) @panic("publication proof cleanup retained source custody");
    }
}

fn queuedLegacyPublicationOrderProof(graph_first: bool, graph_last: bool, surviving_kind: media_room.MediaKind) !void {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var identity = try node_identity.fromSeed(@splat(0xBA), "legacy-publication-order");
    defer identity.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const owner = try AtomicAkickCommandFixture.create(a, tmp.dir);
    defer owner.deinit();
    const server = owner.server;
    try server.prepareMediaRoutingOwner();
    server.config.node_identity = &identity;
    server.config.node_id = identity.shortId();
    const key = try enrollTestMediaIdentity(server, "admin", "legacy-publication-order", 0xB9);
    var first = try RetirementTlsPeer.create(owner, "LegacyOrigin", "admin");
    defer first.deinit();
    var last = try RetirementTlsPeer.create(owner, "LegacyTemporary", "admin");
    defer last.deinit();
    var observer = try RetirementTlsPeer.create(owner, "LegacyObserver", "member");
    defer observer.deinit();
    defer settlePublicationProofAfterTest(server);
    try resumePublicationSiblingForTest(&first, &last);
    for ([_]*RetirementTlsPeer{ &first, &last, &observer }) |peer| try peer.call("JOIN #legacy-publication");
    if (graph_first) {
        try first.call("MEDIA JOIN #legacy-publication voice");
    } else {
        // Supported legacy flat admission, paid through its actual source
        // adapter. No Domain membership/endpoint is invented for this client.
        _ = try server.addMediaPhysicalAttachment(first.id, "#legacy-publication", "LegacyOrigin", .voice);
        try server.media_rooms.join("#legacy-publication", "LegacyOrigin", .voice);
    }
    if (graph_last) {
        var join_line: [96]u8 = undefined;
        try last.call(try std.fmt.bufPrint(&join_line, "MEDIA JOIN #legacy-publication {s}", .{if (surviving_kind == .voice) @as([]const u8, "voice") else "video"}));
    } else {
        _ = try server.addMediaPhysicalAttachment(last.id, "#legacy-publication", "LegacyOrigin", surviving_kind);
        try server.media_rooms.join("#legacy-publication", "LegacyOrigin", surviving_kind);
    }
    const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
    try std.testing.expectEqual(graph_first, try domain.hasCurrentMembership("#legacy-publication", first.id));
    try std.testing.expectEqual(graph_last, try domain.hasCurrentMembership("#legacy-publication", last.id));
    try last.call(if (surviving_kind == .voice) "MEDIA SPEAKING #legacy-publication voice on" else "MEDIA SPEAKING #legacy-publication video on");
    try observer.call("IRCX");
    try observer.call("EVENT ADD MEDIA *");
    const first_aid: [16]u8 = @splat(0xB1);
    const last_aid: [16]u8 = @splat(0xB2);
    try MediaCryptoScopeProof.handshake(&first, "#legacy-publication", first_aid, key);
    try MediaCryptoScopeProof.handshake(&last, "#legacy-publication", last_aid, key);
    try observer.drain();
    // First accepted cleanup queues DETACH, but actual sovereign admission OOM
    // leaves the source credit pending. No fabricated publisher result is used.
    var first_fail = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    server.world.lockWrite();
    const first_removal = blk: {
        defer server.world.unlockWrite();
        server.allocator = first_fail.allocator();
        defer server.allocator = a;
        break :blk try server.retireMediaPhysicalChannel(first.id, server.connFor(first.id).?, "#legacy-publication", "LegacyOrigin");
    };
    try std.testing.expect(first_fail.has_induced_failure);
    try std.testing.expectEqual(MediaPhysicalRemoval.pending, first_removal);
    const blocked = (try domain.retirementPublicationHead("#legacy-publication")).?;
    try std.testing.expect(blocked.client.eql(first.id));
    try std.testing.expectEqual(@as(@FieldType(media_routing.RetirementPublication, "action"), .detach), blocked.publication.action);
    try std.testing.expect(server.media_rooms.isParticipant("#legacy-publication", "LegacyOrigin"));
    const survivor = server.media_rooms.room("#legacy-publication").?.participant(try undertow_media.ParticipantId.init("LegacyOrigin")).?;
    try std.testing.expect(survivor.joined.contains(surviving_kind));
    try std.testing.expect(survivor.speaking.contains(surviving_kind));
    try std.testing.expect(server.connFor(last.id).?.mediaE2eeScopeMatches("#legacy-publication", "LegacyOrigin", last_aid));
    try std.testing.expectEqual(graph_last, try domain.hasCurrentMembership("#legacy-publication", last.id));
    // Another client's queued publication must not stand in for LAST's own
    // custody. Final geometry classification is captured before room removal.
    var last_fail = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    server.world.lockWrite();
    const last_removal = blk: {
        defer server.world.unlockWrite();
        server.allocator = last_fail.allocator();
        defer server.allocator = a;
        break :blk try server.retireMediaPhysicalChannel(last.id, server.connFor(last.id).?, "#legacy-publication", "LegacyOrigin");
    };
    // LAST must enqueue behind FIRST, not re-sign FIRST's failed head.
    try std.testing.expect(!last_fail.has_induced_failure);
    try std.testing.expectEqual(MediaPhysicalRemoval.pending, last_removal);
    try std.testing.expectEqual(media_routing.Domain.RetirementPhase.publication, try domain.retirementPhase("#legacy-publication", last.id));
    try std.testing.expect(std.meta.eql(blocked, (try domain.retirementPublicationHead("#legacy-publication")).?));
    try std.testing.expect(!server.media_rooms.isParticipant("#legacy-publication", "LegacyOrigin"));
    try std.testing.expect(!server.connFor(first.id).?.media_e2ee_scope.bound and !server.connFor(last.id).?.media_e2ee_scope.bound);
    try observer.call("PING :legacy-pending-window");
    const before = try observer.plaintext();
    defer {
        std.crypto.secureZero(u8, before);
        a.free(before);
    }
    try std.testing.expect(std.mem.indexOf(u8, before, "MEDIA E2EE-DETACH #legacy-publication") == null);
    try std.testing.expect(std.mem.indexOf(u8, before, "MEDIA LEAVE #legacy-publication") == null);
    try observer.drain();
    server.world.lockWrite();
    {
        defer server.world.unlockWrite();
        server.tryRetirementPublicationHead("#legacy-publication");
        const final = (try domain.retirementPublicationHead("#legacy-publication")).?;
        try std.testing.expect(final.client.eql(last.id));
        try std.testing.expectEqual(@as(@FieldType(media_routing.RetirementPublication, "action"), .leave), final.publication.action);
        server.tryRetirementPublicationHead("#legacy-publication");
        server.tryRetirementPublicationHead("#legacy-publication"); // no duplicate
    }
    try std.testing.expect(!domain.hasPendingChannelRetirements());
    try observer.call("PING :legacy-accepted-window");
    const delivered = try observer.plaintext();
    defer {
        std.crypto.secureZero(u8, delivered);
        a.free(delivered);
    }
    const detach = "MEDIA E2EE-DETACH #legacy-publication LegacyOrigin ";
    const leave = "MEDIA LEAVE #legacy-publication LegacyOrigin";
    const detach_index = std.mem.indexOf(u8, delivered, detach) orelse return error.TestUnexpectedResult;
    const leave_index = std.mem.indexOf(u8, delivered, leave) orelse return error.TestUnexpectedResult;
    try std.testing.expect(detach_index < leave_index);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, delivered, detach));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, delivered, leave));
}

test "media crypto scope publication: queued legacy DETACH retains another legacy client's final LEAVE" {
    try queuedLegacyPublicationOrderProof(false, false, .voice);
}

test "media crypto scope publication: mixed protected and legacy departures preserve same and disjoint kinds in both orders" {
    for ([_]media_room.MediaKind{ .voice, .video }) |kind| {
        try queuedLegacyPublicationOrderProof(true, false, kind);
        try queuedLegacyPublicationOrderProof(false, true, kind);
    }
}

test "media crypto scope publication budget stays within outer World invocation across nested lines" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0 });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    defer server_mod.current_reactor = null;
    const id = try addTestLocalClient(server, "BudgetReader", null);
    const conn = server.connFor(id).?;
    conn.test_sendq_capture = true;
    server.world.lockWrite();
    defer server.world.unlockWrite();
    const outer = server.beginMediaRetirementPublicationScope();
    try std.testing.expect(outer);
    server.media_retirement_publication_budget = 7;
    const nested = server.beginMediaRetirementPublicationScope();
    try std.testing.expect(!nested);
    try server.processLiveLine(id, conn, "PING :nested-publication-budget");
    try std.testing.expectEqual(@as(u8, 7), server.media_retirement_publication_budget);
    try expectContains(conn.send_buf[0..conn.send_len], "nested-publication-budget");
    server.endMediaRetirementPublicationScope(nested);
    try std.testing.expect(server.media_retirement_publication_scope_active);
    server.endMediaRetirementPublicationScope(outer);
    try std.testing.expect(!server.media_retirement_publication_scope_active);
    const next = server.beginMediaRetirementPublicationScope();
    try std.testing.expect(next);
    try std.testing.expectEqual(@as(u8, 32), server.media_retirement_publication_budget);
    server.endMediaRetirementPublicationScope(next);
}

fn expectTupleTransportUnchanged(server: *Server, owner: client_model.ClientId, credentials: *const RetirementPacketProof.Credentials) !void {
    const key = media_routing.EndpointKey{ .call = credentials.identity.stamp.endpoint.call, .client = owner, .leg = .native };
    lockSpin(&server.native_media.mutex);
    defer server.native_media.mutex.unlock();
    const endpoint = server.native_media.physical_endpoints.getPtr(key) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.meta.eql(credentials.identity, endpoint.identity));
    try std.testing.expect(std.meta.eql(credentials.native_keys, endpoint.keys));
}

fn cryptoTupleSiblingProof(retire_first_owner: bool) !void {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const owner = try AtomicAkickCommandFixture.create(a, tmp.dir);
    defer owner.deinit();
    const server = owner.server;
    server.config.media_enabled = true;
    server.config.media_host = "127.0.0.1";
    try server.configureMediaColdPolicy();
    try server.native_media.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
    try server.media_plane.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
    try server.prepareMediaRoutingOwner();
    const signing_key = try enrollTestMediaIdentity(server, "admin", "tuple-siblings", 0xC7);
    var first = try RetirementTlsPeer.create(owner, "TupleOwner", "admin");
    defer first.deinit();
    var second = try RetirementTlsPeer.create(owner, "TupleTemporary", "admin");
    defer second.deinit();
    var observer = try RetirementTlsPeer.create(owner, "TupleObserver", "member");
    defer observer.deinit();
    defer settlePublicationProofAfterTest(server);
    try resumePublicationSiblingForTest(&first, &second);
    try std.testing.expect(!first.id.eql(second.id));
    try std.testing.expectEqualStrings("TupleOwner", server.connFor(second.id).?.session.displayName());
    var first_session = server.sessions.resumeHandleForClient("admin", monitorIdFromClient(first.id)) orelse return error.TestUnexpectedResult;
    defer std.crypto.secureZero(u8, &first_session.token);
    var second_session = server.sessions.resumeHandleForClient("admin", monitorIdFromClient(second.id)) orelse return error.TestUnexpectedResult;
    defer std.crypto.secureZero(u8, &second_session.token);
    try std.testing.expect(std.crypto.timing_safe.eql(sessions_mod.Token, first_session.token, second_session.token));
    try MediaCryptoScopeProof.join(&first, "#tuple-unique");
    try MediaCryptoScopeProof.join(&second, "#tuple-unique");
    try observer.call("JOIN #tuple-unique");
    try observer.call("JOIN #tuple-other");
    try observer.call("IRCX");
    try observer.call("EVENT ADD MEDIA *");
    var first_transport = try RetirementPacketProof.offer(&first, "#tuple-unique", .native);
    defer first_transport.wipe();
    var second_transport = try RetirementPacketProof.offer(&second, "#tuple-unique", .native);
    defer second_transport.wipe();
    const first_aid: [16]u8 = @splat(0xC1);
    const second_aid: [16]u8 = @splat(0xC2);
    try MediaCryptoScopeProof.handshake(&first, "#tuple-unique", first_aid, signing_key);
    try MediaCryptoScopeProof.handshake(&second, "#tuple-unique", second_aid, signing_key);
    try std.testing.expect(server.connFor(first.id).?.mediaE2eeScopeMatches("#tuple-unique", "TupleOwner", first_aid));
    try std.testing.expect(server.connFor(second.id).?.mediaE2eeScopeMatches("#tuple-unique", "TupleOwner", second_aid));
    try expectTupleTransportUnchanged(server, first.id, &first_transport);
    try expectTupleTransportUnchanged(server, second.id, &second_transport);
    try observer.drain();
    try second.drain();
    const first_old_scope = server.connFor(first.id).?.media_e2ee_scope;
    const second_old_scope = server.connFor(second.id).?.media_e2ee_scope;
    // This uses the same enrolled account key and an actual valid signed
    // envelope for the same channel/attachment. Different physical IDs cannot
    // share the tuple even though their logical identity and token are shared.
    try MediaCryptoScopeProof.handshake(&second, "#tuple-unique", first_aid, signing_key);
    const denied = try second.plaintext();
    defer {
        std.crypto.secureZero(u8, denied);
        a.free(denied);
    }
    try expectContains(denied, "FAIL MEDIA E2EE_ATTACHMENT_IN_USE");
    try std.testing.expect(std.meta.eql(first_old_scope, server.connFor(first.id).?.media_e2ee_scope));
    try std.testing.expect(std.meta.eql(second_old_scope, server.connFor(second.id).?.media_e2ee_scope));
    try std.testing.expect(server.connFor(first.id).?.mediaE2eeScopeMatches("#tuple-unique", "TupleOwner", first_aid));
    try std.testing.expect(server.connFor(second.id).?.mediaE2eeScopeMatches("#tuple-unique", "TupleOwner", second_aid));
    try expectTupleTransportUnchanged(server, first.id, &first_transport);
    try expectTupleTransportUnchanged(server, second.id, &second_transport);
    try observer.call("PING :tuple-collision-window");
    const no_replacement = try observer.plaintext();
    defer {
        std.crypto.secureZero(u8, no_replacement);
        a.free(no_replacement);
    }
    try std.testing.expect(std.mem.indexOf(u8, no_replacement, "MEDIA E2EE-DETACH") == null);
    try std.testing.expect(std.mem.indexOf(u8, no_replacement, "MEDIA E2EE-HANDSHAKE") == null);
    // Canonical channel spelling cannot evade ownership. The helper signs the
    // exact uppercase command channel, so signature rejection is not the oracle.
    try second.drain();
    try MediaCryptoScopeProof.handshake(&second, "#TUPLE-UNIQUE", first_aid, signing_key);
    const canonical_denied = try second.plaintext();
    defer {
        std.crypto.secureZero(u8, canonical_denied);
        a.free(canonical_denied);
    }
    try expectContains(canonical_denied, "FAIL MEDIA E2EE_ATTACHMENT_IN_USE");
    try std.testing.expect(std.meta.eql(first_old_scope, server.connFor(first.id).?.media_e2ee_scope));
    try std.testing.expect(std.meta.eql(second_old_scope, server.connFor(second.id).?.media_e2ee_scope));
    try std.testing.expect(server.connFor(first.id).?.mediaE2eeScopeMatches("#tuple-unique", "TupleOwner", first_aid));
    try std.testing.expect(server.connFor(second.id).?.mediaE2eeScopeMatches("#tuple-unique", "TupleOwner", second_aid));
    try expectTupleTransportUnchanged(server, first.id, &first_transport);
    try expectTupleTransportUnchanged(server, second.id, &second_transport);
    try observer.call("PING :tuple-canonical-window");
    const canonical_no_output = try observer.plaintext();
    defer {
        std.crypto.secureZero(u8, canonical_no_output);
        a.free(canonical_no_output);
    }
    try std.testing.expect(std.mem.indexOf(u8, canonical_no_output, "MEDIA E2EE-DETACH") == null);
    try std.testing.expect(std.mem.indexOf(u8, canonical_no_output, "MEDIA E2EE-HANDSHAKE") == null);
    // The uppercase spelling is also a positive authority control: its owner
    // can refresh and send a GROUPKEY without rewriting the raw signed envelope
    // or the published channel bytes. A blanket NOT_IN_CALL denial cannot pass.
    try first.drain();
    try observer.drain();
    var canonical_envelope_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const canonical_envelope = try encodeTestMediaHandshake(&canonical_envelope_buf, first_aid, signing_key, "#TUPLE-UNIQUE");
    var canonical_command_buf: [512]u8 = undefined;
    try first.call(try std.fmt.bufPrint(&canonical_command_buf, "MEDIA E2EE-HANDSHAKE #TUPLE-UNIQUE :{s}", .{canonical_envelope}));
    var sender_token_buf: [base64url.encodedLen(16)]u8 = undefined;
    var target_token_buf: [base64url.encodedLen(16)]u8 = undefined;
    const sender_token = try base64url.encode(&sender_token_buf, &first_aid);
    const target_token = try base64url.encode(&target_token_buf, &second_aid);
    try first.call(try std.fmt.bufPrint(&canonical_command_buf, "MEDIA E2EE-GROUPKEY #TUPLE-UNIQUE {s} TupleOwner {s} 7 :d3JhcHBlZA==", .{ sender_token, target_token }));
    try first.call("PING :tuple-canonical-sender");
    const canonical_sender = try first.plaintext();
    defer {
        std.crypto.secureZero(u8, canonical_sender);
        a.free(canonical_sender);
    }
    try expectContains(canonical_sender, "tuple-canonical-sender");
    try std.testing.expect(std.mem.indexOf(u8, canonical_sender, "FAIL MEDIA") == null);
    try observer.call("PING :tuple-canonical-positive");
    const canonical_positive = try observer.plaintext();
    defer {
        std.crypto.secureZero(u8, canonical_positive);
        a.free(canonical_positive);
    }
    var canonical_expected_buf: [512]u8 = undefined;
    const canonical_handshake = try std.fmt.bufPrint(&canonical_expected_buf, "MEDIA E2EE-HANDSHAKE #TUPLE-UNIQUE TupleOwner :{s}", .{canonical_envelope});
    try expectContains(canonical_positive, canonical_handshake);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, canonical_positive, canonical_handshake));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, canonical_positive, "MEDIA E2EE-HANDSHAKE "));
    const canonical_groupkey = try std.fmt.bufPrint(&canonical_expected_buf, "MEDIA E2EE-GROUPKEY #TUPLE-UNIQUE TupleOwner {s} TupleOwner {s} 7 :d3JhcHBlZA==", .{ sender_token, target_token });
    try expectContains(canonical_positive, canonical_groupkey);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, canonical_positive, canonical_groupkey));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, canonical_positive, "MEDIA E2EE-GROUPKEY "));
    try std.testing.expect(std.mem.indexOf(u8, canonical_positive, "MEDIA E2EE-DETACH") == null);
    try std.testing.expect(server.connFor(first.id).?.mediaE2eeScopeMatches("#TUPLE-UNIQUE", "TupleOwner", first_aid));
    try std.testing.expect(std.meta.eql(second_old_scope, server.connFor(second.id).?.media_e2ee_scope));
    try expectTupleTransportUnchanged(server, first.id, &first_transport);
    try expectTupleTransportUnchanged(server, second.id, &second_transport);
    // Refreshing one's own tuple remains valid. Same attachment bytes in a
    // different channel also remain valid and never redirect a browser route.
    try observer.drain();
    try MediaCryptoScopeProof.handshake(&first, "#tuple-unique", first_aid, signing_key);
    try observer.call("PING :tuple-self-refresh");
    const refreshed = try observer.plaintext();
    defer {
        std.crypto.secureZero(u8, refreshed);
        a.free(refreshed);
    }
    try expectContains(refreshed, "MEDIA E2EE-HANDSHAKE #tuple-unique TupleOwner :");
    try std.testing.expect(std.mem.indexOf(u8, refreshed, "MEDIA E2EE-DETACH") == null);
    try MediaCryptoScopeProof.join(&second, "#tuple-other");
    try MediaCryptoScopeProof.handshake(&second, "#tuple-other", first_aid, signing_key);
    try std.testing.expect(server.connFor(second.id).?.mediaE2eeScopeMatches("#tuple-other", "TupleOwner", first_aid));
    try std.testing.expect(server.connFor(first.id).?.mediaE2eeScopeMatches("#tuple-unique", "TupleOwner", first_aid));
    try observer.call("PING :tuple-cross-channel-positive");
    const cross_channel = try observer.plaintext();
    defer {
        std.crypto.secureZero(u8, cross_channel);
        a.free(cross_channel);
    }
    try expectContains(cross_channel, "MEDIA E2EE-HANDSHAKE #tuple-other TupleOwner :");
    try MediaCryptoScopeProof.handshake(&second, "#tuple-unique", second_aid, signing_key);
    try expectTupleTransportUnchanged(server, first.id, &first_transport);
    try expectTupleTransportUnchanged(server, second.id, &second_transport);
    try observer.drain();
    const retired = if (retire_first_owner) &first else &second;
    const survivor = if (retire_first_owner) &second else &first;
    const retired_aid = if (retire_first_owner) first_aid else second_aid;
    const surviving_aid = if (retire_first_owner) second_aid else first_aid;
    try retired.call("MEDIA LEAVE #tuple-unique");
    try std.testing.expect(!server.connFor(retired.id).?.media_e2ee_scope.bound);
    try std.testing.expect(server.connFor(survivor.id).?.mediaE2eeScopeMatches("#tuple-unique", "TupleOwner", surviving_aid));
    try expectTupleTransportUnchanged(server, survivor.id, if (retire_first_owner) &second_transport else &first_transport);
    try observer.call("PING :tuple-one-retired");
    const first_leave = try observer.plaintext();
    defer {
        std.crypto.secureZero(u8, first_leave);
        a.free(first_leave);
    }
    var token_buf: [base64url.encodedLen(16)]u8 = undefined;
    const token = try base64url.encode(&token_buf, &retired_aid);
    var needle_buf: [128]u8 = undefined;
    const needle = try std.fmt.bufPrint(&needle_buf, "MEDIA E2EE-DETACH #tuple-unique TupleOwner {s}", .{token});
    try expectContains(first_leave, needle);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, first_leave, needle));
    try std.testing.expect(std.mem.indexOf(u8, first_leave, "MEDIA LEAVE #tuple-unique TupleOwner") == null);
    try observer.drain();
    try survivor.call("MEDIA LEAVE #tuple-unique");
    try observer.call("PING :tuple-final-retired");
    const final_leave = try observer.plaintext();
    defer {
        std.crypto.secureZero(u8, final_leave);
        a.free(final_leave);
    }
    try expectContains(final_leave, "MEDIA LEAVE #tuple-unique TupleOwner");
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, final_leave, "MEDIA LEAVE #tuple-unique TupleOwner"));
    try std.testing.expect(std.mem.indexOf(u8, final_leave, "MEDIA E2EE-DETACH #tuple-unique") == null);
    try std.testing.expect(try mediaRoutingBacking(server.media_routing_owner.?).domain.hasCurrentMembership("#tuple-other", second.id));
}

test "media crypto scope tuple collision rejects signed same-token sibling replacement and preserves either survivor" {
    try cryptoTupleSiblingProof(true);
    try cryptoTupleSiblingProof(false);
}

// Private classification fixtures use real Core, reactor slabs, World and Store.
const OrdinaryGuestWitnessFixtureForTest = struct {
    server: *Server,
    identity: *node_identity.NodeIdentity,
    guest: client_model.ClientId,
    other: client_model.ClientId,
    fn create() !@This() {
        const a = std.testing.allocator;
        const identity = try a.create(node_identity.NodeIdentity);
        errdefer a.destroy(identity);
        identity.* = try node_identity.fromSeed(@splat(0xD8), "ordinary-witness-test");
        errdefer identity.deinit();
        const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .node_identity = identity, .node_id = identity.shortId(), .crypto_io = std.testing.io });
        errdefer {
            server.deinit();
            a.destroy(server);
        }
        const previous = server_mod.current_reactor;
        server_mod.current_reactor = &server.reactors[0];
        defer server_mod.current_reactor = previous;
        const guest = try addTestLocalClient(server, "ClassGuest", null);
        server.connFor(guest).?.session.restore(.{ .nick = "ClassGuest", .username = "guest", .realname = "Ordinary witness" });
        const other = try addTestLocalClient(server, "ClassOther", null);
        server.connFor(other).?.session.restore(.{ .nick = "ClassOther", .username = "other", .realname = "Other physical client" });
        return .{ .server = server, .identity = identity, .guest = guest, .other = other };
    }
    fn deinit(self: *@This()) void {
        self.server.deinit();
        std.testing.allocator.destroy(self.server);
        self.identity.deinit();
        std.testing.allocator.destroy(self.identity);
    }
};
const OrdinaryGuestWitnessProbeForTest = struct {
    server: *Server,
    id: client_model.ClientId,
    called: usize = 0,
    fail: bool = false,
    fn run(self: *@This(), witness: *const Server.OrdinaryGuestWitness) !void {
        self.called += 1;
        try witness.requireReady(self.server, self.id);
        if (self.fail) return error.OrdinaryWitnessCallbackFailure;
    }
};
fn finishOrdinaryGuestDropForTest(server: *Server, transaction: session_drop_tx.TxId) !void {
    try server.session_drop_journal.requestAbort(transaction, .cancelled);
    _ = try server.session_drop_journal.markReservationReleased(transaction, .target);
    _ = try server.session_drop_journal.markReservationReleased(transaction, .successor);
    try server.session_drop_journal.markResultConsumed(transaction);
    try std.testing.expect(server.session_drop_journal.reapIfDone(transaction));
}
fn beginOrdinaryGuestDropForTest(server: *Server, requester: client_model.ClientId, target: client_model.ClientId) !session_drop_tx.TxId {
    return server.session_drop_journal.begin(.{ .requester = requester, .account = "pending-classification", .target = .{ .client = monitorIdFromClient(target), .token = @splat(0x54), .signon_ms = 1 }, .target_nick = "PendingPhysical", .reply = .{ .ordinal = 1 }, .deadline_ms = std.math.maxInt(u64) });
}

test "ordinary guest witness real Core callback error releases Store and leaves no identity publication" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const server = fixture.server;
    server_mod.current_reactor = &server.reactors[0];
    server.world.lockWrite();
    defer server.world.unlockWrite();
    var probe = OrdinaryGuestWitnessProbeForTest{ .server = server, .id = fixture.guest, .fail = true };
    const old_serial = server.guest_serial;
    try std.testing.expectError(error.OrdinaryWitnessCallbackFailure, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    try std.testing.expectEqual(@as(usize, 1), probe.called);
    try std.testing.expect(server.sessions.lock.tryLockExclusive());
    server.sessions.lock.unlockExclusive();
    probe.fail = false;
    try server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run);
    try std.testing.expectEqual(@as(usize, 2), probe.called);
    try std.testing.expectEqual(old_serial, server.guest_serial);
    try std.testing.expect(std.mem.allEqual(u8, &server.connFor(fixture.guest).?.guest_id, 0));
    // The retired incarnation's revisions go with it, so a later Helix seal
    // carries no guest metadata for this account session.
    try std.testing.expectEqual(@as(u64, 0), server.connFor(fixture.guest).?.guest_revision);
    try std.testing.expectEqual(@as(u64, 0), server.connFor(fixture.guest).?.guest_claim_revision);
    try std.testing.expectEqual(@as(u64, 0), server.connFor(fixture.guest).?.guest_claim_hlc);
    try std.testing.expect(server.guest_presence == null);
}

test "ordinary guest witness account-cleared retained and sentinel rows deny across actual Store" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const server = fixture.server;
    server_mod.current_reactor = &server.reactors[0];
    server.world.lockWrite();
    defer server.world.unlockWrite();
    var probe = OrdinaryGuestWitnessProbeForTest{ .server = server, .id = fixture.guest };
    const conn = server.connFor(fixture.guest).?;
    conn.session.loginAs("OriginalAccount");
    _ = try server.sessions.attach("OriginalAccount", monitorIdFromClient(fixture.guest), @splat(0x61), 1);
    conn.session.logout();
    try std.testing.expect(conn.session.account() == null);
    try std.testing.expectError(error.PhysicalAuthorityPresent, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    try std.testing.expectEqual(@as(usize, 0), probe.called);
    try std.testing.expectEqual(@as(usize, 1), server.sessions.removeClient(monitorIdFromClient(fixture.guest)));
    _ = try server.sessions.attach("UnrelatedCaseAlias", monitorIdFromClient(fixture.guest), @splat(0), 2);
    try std.testing.expectError(error.PhysicalAuthorityPresent, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    try std.testing.expectEqual(@as(usize, 1), server.sessions.removeClient(monitorIdFromClient(fixture.guest)));
    _ = try server.sessions.attach("OtherAccount", monitorIdFromClient(fixture.other), @splat(0x62), 3);
    try server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run);
    var stale = fixture.guest;
    stale.gen +%= 1;
    try std.testing.expectError(error.StaleConnection, server.withOrdinaryGuestWitness(stale, &probe, OrdinaryGuestWitnessProbeForTest.run));
    try std.testing.expectEqual(@as(usize, 1), probe.called);
}

test "ordinary guest witness refuses unset wrong reactor foreign thread and wrong World ownership" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const server = fixture.server;
    var probe = OrdinaryGuestWitnessProbeForTest{ .server = server, .id = fixture.guest };
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expectError(error.ExclusiveLockNotHeldByCaller, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    server.world.lock.lockShared();
    try std.testing.expectError(error.ExclusiveLockNotHeldByCaller, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    server.world.lock.unlockShared();
    server.world.lockWrite();
    defer server.world.unlockWrite();
    server_mod.current_reactor = null;
    try std.testing.expectError(error.WrongReactor, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    server_mod.current_reactor = &server.reactors[1];
    try std.testing.expectError(error.WrongReactor, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    server_mod.current_reactor = &server.reactors[0];
    const ThreadProbe = struct {
        server: *Server,
        id: client_model.ClientId,
        outcome: ?anyerror = null,
        fn run(self: *@This()) void {
            var p = OrdinaryGuestWitnessProbeForTest{ .server = self.server, .id = self.id };
            self.server.withOrdinaryGuestWitness(self.id, &p, OrdinaryGuestWitnessProbeForTest.run) catch |err| {
                self.outcome = err;
            };
        }
    };
    var threaded = ThreadProbe{ .server = server, .id = fixture.guest };
    const thread = try std.Thread.spawn(.{}, ThreadProbe.run, .{&threaded});
    thread.join();
    try std.testing.expect(threaded.outcome.? == error.ExclusiveLockNotHeldByCaller);
    server.world.unregisterNick(worldIdFromClient(fixture.guest));
    server.world.unregisterNick(worldIdFromClient(fixture.other));
    try server.world.registerNick("ClassGuest", worldIdFromClient(fixture.other));
    try std.testing.expectError(error.WorldNickMismatch, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    server.world.unregisterNick(worldIdFromClient(fixture.other));
    try server.world.registerNick("ClassGuest", worldIdFromClient(fixture.guest));
    try server.world.registerNick("ClassOther", worldIdFromClient(fixture.other));
    try server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run);
}

test "ordinary guest witness readiness rechecks every exclusion and exact original identity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const server = fixture.server;
    server_mod.current_reactor = &server.reactors[0];
    var other_identity = try node_identity.fromSeed(@splat(0xD9), "ordinary-witness-test");
    defer other_identity.deinit();
    const secured = try server.newSecuredLink(.initiator);
    defer {
        secured.deinit();
        server.allocator.destroy(secured);
    }
    var legacy: s2s_link.S2sLink = undefined;
    try legacy.init(.{ .allocator = std.testing.allocator, .local_node_id = 17, .remote_node_id = 19, .local_epoch_ms = 1000, .server_name = "classification-peer.test", .config = .{ .require_signed_frames = false } });
    defer legacy.deinit();
    server.world.lockWrite();
    defer server.world.unlockWrite();
    const Context = struct {
        fixture: *OrdinaryGuestWitnessFixtureForTest,
        secured: *secured_s2s_link.SecuredLink,
        legacy: *s2s_link.S2sLink,
        other_identity: *node_identity.NodeIdentity,
        fn run(self: @This(), witness: *const Server.OrdinaryGuestWitness) !void {
            const s = self.fixture.server;
            const id = self.fixture.guest;
            const conn = s.connFor(id).?;
            const original_identity = s.config.node_identity;
            // If an expectation fails, never leave borrowed link/stack/key
            // pointers installed for the independent fixture teardown.
            defer {
                conn.closing = false;
                conn.session.registration.registered = true;
                conn.session.logout();
                conn.s2s = null;
                conn.s2s_secured = null;
                inline for (.{ "session_handoff_retry", "session_handoff_complete", "session_handoff_checked", "resume_autojoin_deferred", "preserve_resume_credential_once", "session_mesh_announce_pending", "session_mesh_announce_token_bound", "session_mesh_announce_requires_authority", "session_mesh_announce_old_retracted", "session_mesh_announce_nick_change" }) |field| @field(conn, field) = false;
                conn.session_mesh_announce_token = @splat(0);
                conn.session_mesh_announce_old_nick_len = 0;
                conn.session_mesh_announce_parts = &.{};
                conn.session_mesh_announce_old_identity = .{};
                conn.resume_autojoin_deadline_ms = 0;
                s.config.node_identity = original_identity;
                server_mod.current_reactor = &s.reactors[0];
            }
            try witness.requireReady(s, id);
            var wrong = id;
            wrong.gen +%= 1;
            try std.testing.expectError(error.WrongPhysicalClient, witness.requireReady(s, wrong));
            inline for (.{ "closing", "session_handoff_retry", "session_handoff_complete", "session_handoff_checked", "resume_autojoin_deferred", "preserve_resume_credential_once", "session_mesh_announce_pending", "session_mesh_announce_token_bound", "session_mesh_announce_requires_authority", "session_mesh_announce_old_retracted", "session_mesh_announce_nick_change" }) |field| {
                @field(conn, field) = true;
                const expected: anyerror = if (std.mem.eql(u8, field, "closing")) error.NotOrdinaryGuest else error.TransientSessionAuthority;
                try std.testing.expectError(expected, witness.requireReady(s, id));
                @field(conn, field) = false;
                try witness.requireReady(s, id);
            }
            conn.session.registration.registered = false;
            try std.testing.expectError(error.NotOrdinaryGuest, witness.requireReady(s, id));
            conn.session.registration.registered = true;
            conn.session.loginAs("new-account");
            try std.testing.expectError(error.NotOrdinaryGuest, witness.requireReady(s, id));
            conn.session.logout();
            conn.s2s = self.legacy;
            try std.testing.expectError(error.NotOrdinaryGuest, witness.requireReady(s, id));
            conn.s2s = null;
            conn.s2s_secured = self.secured;
            try std.testing.expectError(error.NotOrdinaryGuest, witness.requireReady(s, id));
            conn.s2s_secured = null;
            conn.resume_autojoin_deadline_ms = 1;
            try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(s, id));
            conn.resume_autojoin_deadline_ms = 0;
            inline for (.{ "username_len", "realname_len", "host_len", "account_len", "real_host_len", "certfp_len" }) |field| {
                @field(conn.session_mesh_announce_old_identity, field) = 1;
                try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(s, id));
                @field(conn.session_mesh_announce_old_identity, field) = 0;
            }
            conn.session_mesh_announce_token = @splat(1);
            try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(s, id));
            conn.session_mesh_announce_token = @splat(0);
            conn.session_mesh_announce_old_nick_len = 1;
            try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(s, id));
            conn.session_mesh_announce_old_nick_len = 0;
            var parts = [_]DeferredSessionMeshPart{try DeferredSessionMeshPart.init("#pending")};
            conn.session_mesh_announce_parts = &parts;
            try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(s, id));
            conn.session_mesh_announce_parts = &.{};
            const identity = s.config.node_identity;
            s.config.node_identity = null;
            try std.testing.expectError(error.MissingNodeIdentity, witness.requireReady(s, id));
            s.config.node_identity = self.other_identity;
            try std.testing.expectError(error.GuestWitnessChanged, witness.requireReady(s, id));
            s.config.node_identity = identity;
            try conn.session.setNick("DifferentGuest");
            s.world.unregisterNick(worldIdFromClient(id));
            try s.world.registerNick("DifferentGuest", worldIdFromClient(id));
            try std.testing.expectError(error.GuestWitnessChanged, witness.requireReady(s, id));
            try conn.session.setNick("ClassGuest");
            s.world.unregisterNick(worldIdFromClient(id));
            try s.world.registerNick("ClassGuest", worldIdFromClient(id));
            server_mod.current_reactor = &s.reactors[1];
            try std.testing.expectError(error.WrongReactor, witness.requireReady(s, id));
            server_mod.current_reactor = &s.reactors[0];
            try witness.requireReady(s, id);
        }
    };
    try server.withOrdinaryGuestWitness(fixture.guest, Context{ .fixture = &fixture, .secured = secured, .legacy = &legacy, .other_identity = &other_identity }, Context.run);
}

test "ordinary guest witness DROP requester target and successor ownership is rechecked inside same cut" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const server = fixture.server;
    server_mod.current_reactor = &server.reactors[0];
    server.world.lockWrite();
    defer server.world.unlockWrite();
    var probe = OrdinaryGuestWitnessProbeForTest{ .server = server, .id = fixture.guest };
    const unrelated = try beginOrdinaryGuestDropForTest(server, fixture.other, fixture.other);
    defer finishOrdinaryGuestDropForTest(server, unrelated) catch @panic("unrelated DROP cleanup");
    try server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run);
    {
        const requester = try beginOrdinaryGuestDropForTest(server, fixture.guest, fixture.other);
        defer finishOrdinaryGuestDropForTest(server, requester) catch @panic("requester DROP cleanup");
        try std.testing.expectError(error.TransientSessionAuthority, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    }
    {
        const target = try beginOrdinaryGuestDropForTest(server, fixture.other, fixture.guest);
        defer finishOrdinaryGuestDropForTest(server, target) catch @panic("target DROP cleanup");
        try std.testing.expectError(error.TransientSessionAuthority, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    }
    // Fund the target reservation through the actual Store BEFORE entering its
    // absence callback. Only the new successor intent is inserted inside it.
    const target_row = try server.sessions.attach("DropTarget", monitorIdFromClient(fixture.other), @splat(0x54), 1);
    const target_selector = sessions_mod.ExactSelector{ .client = target_row.client, .token = target_row.token, .signon_ms = target_row.signon_ms, .attachment_id = target_row.attachment_id };
    const successor_transaction = try beginOrdinaryGuestDropForTest(server, fixture.other, fixture.other);
    defer {
        _ = server.sessions.cancelDropReservation("DropTarget", target_selector, session_drop_tx.reservationId(successor_transaction));
        finishOrdinaryGuestDropForTest(server, successor_transaction) catch @panic("successor DROP cleanup");
    }
    try std.testing.expectEqual(sessions_mod.ReserveDropResult.reserved, server.sessions.reserveDrop("DropTarget", target_selector, session_drop_tx.reservationId(successor_transaction)));
    try server.session_drop_journal.markTargetReserved(successor_transaction);
    const Context = struct {
        fixture: *OrdinaryGuestWitnessFixtureForTest,
        transaction: session_drop_tx.TxId,
        fn run(self: @This(), witness: *const Server.OrdinaryGuestWitness) !void {
            const s = self.fixture.server;
            const id = self.fixture.guest;
            try witness.requireReady(s, id);
            try s.session_drop_journal.setSuccessorPending(self.transaction, .{ .client = monitorIdFromClient(id), .token = @splat(0x55), .signon_ms = 1 });
            try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(s, id));
        }
    };
    try server.withOrdinaryGuestWitness(fixture.guest, Context{ .fixture = &fixture, .transaction = successor_transaction }, Context.run);
}

test "ordinary guest witness retained Store ticket is Busy and later World acquisition invalidates readiness" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const server = fixture.server;
    server_mod.current_reactor = &server.reactors[0];
    server.world.lockWrite();
    defer server.world.unlockWrite();
    var probe = OrdinaryGuestWitnessProbeForTest{ .server = server, .id = fixture.guest };
    var ticket = try server.sessions.prepareLifecycleBatch(.{ .io = std.testing.io, .operations = &.{}, .observation_only = .{ .account = "not-created", .client = monitorIdFromClient(fixture.guest) } });
    try std.testing.expectError(error.Busy, server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run));
    ticket.abort();
    ticket.deinit();
    try server.withOrdinaryGuestWitness(fixture.guest, &probe, OrdinaryGuestWitnessProbeForTest.run);
    const Context = struct {
        fixture: *OrdinaryGuestWitnessFixtureForTest,
        fn run(self: @This(), witness: *const Server.OrdinaryGuestWitness) !void {
            const s = self.fixture.server;
            // Controlled negative test: fixture reactors are not running. The
            // production callback contract forbids this interrupted acquisition.
            s.world.unlockWrite();
            s.world.lockWrite();
            try std.testing.expectError(error.ExclusiveAcquisitionChanged, witness.requireReady(s, self.fixture.guest));
        }
    };
    try server.withOrdinaryGuestWitness(fixture.guest, Context{ .fixture = &fixture }, Context.run);
    try std.testing.expect(server.sessions.lock.tryLockExclusive());
    server.sessions.lock.unlockExclusive();
}

// Private test fragment: append to the paired server source only after review.
// Tests use real slab, World, SessionStore and signed node identity fixtures.
const CoreWitnessFaultProbe = struct {
    server: *LinuxServer,
    id: client_model.ClientId,
    conn: *ConnState,
    calls: usize = 0,
    fail: bool = false,
    fn run(self: *@This(), witness: *const LinuxServer.OrdinaryGuestWitness) !void {
        self.calls += 1;
        try witness.requireReady(self.server, self.id);
        var wrong_id = self.id;
        wrong_id.gen +%= 1;
        try std.testing.expectError(error.WrongPhysicalClient, witness.requireReady(self.server, wrong_id));
        {
            const previous = server_mod.current_reactor;
            defer server_mod.current_reactor = previous;
            server_mod.current_reactor = null;
            try std.testing.expectError(error.WrongReactor, witness.requireReady(self.server, self.id));
        }
        inline for (.{ "session_handoff_retry", "session_handoff_complete", "session_handoff_checked", "resume_autojoin_deferred", "preserve_resume_credential_once", "session_mesh_announce_pending", "session_mesh_announce_token_bound", "session_mesh_announce_requires_authority", "session_mesh_announce_old_retracted", "session_mesh_announce_nick_change" }) |field| {
            @field(self.conn, field) = true;
            try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(self.server, self.id));
            @field(self.conn, field) = false;
        }
        self.conn.session_mesh_announce_old_nick_len = 1;
        try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(self.server, self.id));
        self.conn.session_mesh_announce_old_nick_len = 0;
        self.conn.session_mesh_announce_token = @splat(1);
        try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(self.server, self.id));
        self.conn.session_mesh_announce_token = @splat(0);
        {
            var part = try DeferredSessionMeshPart.init("#pending");
            self.conn.session_mesh_announce_parts = (&part)[0..1];
            defer self.conn.session_mesh_announce_parts = &.{};
            try std.testing.expectError(error.TransientSessionAuthority, witness.requireReady(self.server, self.id));
        }
        self.conn.closing = true;
        try std.testing.expectError(error.NotOrdinaryGuest, witness.requireReady(self.server, self.id));
        self.conn.closing = false;
        self.conn.session.registration.registered = false;
        try std.testing.expectError(error.NotOrdinaryGuest, witness.requireReady(self.server, self.id));
        self.conn.session.registration.registered = true;
        self.conn.session.loginAs("account");
        try std.testing.expectError(error.NotOrdinaryGuest, witness.requireReady(self.server, self.id));
        self.conn.session.logout();
        try self.conn.session.setNick("GUEST");
        try std.testing.expectError(error.GuestWitnessChanged, witness.requireReady(self.server, self.id));
        try self.conn.session.setNick("Guest");
        try self.conn.session.setNick("OtherNick");
        try std.testing.expectError(error.WorldNickMismatch, witness.requireReady(self.server, self.id));
        try self.conn.session.setNick("Guest");
        {
            const identity = self.server.config.node_identity;
            defer self.server.config.node_identity = identity;
            self.server.config.node_identity = null;
            try std.testing.expectError(error.MissingNodeIdentity, witness.requireReady(self.server, self.id));
        }
        try witness.requireReady(self.server, self.id);
        if (self.fail) return error.CoreWitnessCallbackFault;
    }
};

test "core witness fault: actual slab World Store rechecks and callback errors" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var identity = try node_identity.fromSeed(@splat(0xa1), "witness-fault");
    defer identity.deinit();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var server = Server.init(failing.allocator(), .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .node_identity = &identity, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    defer server_mod.current_reactor = null;
    if (server.reactors.len < 2) return error.SkipZigTest;
    server_mod.current_reactor = &server.reactors[0];
    server.world.lockWrite();
    defer server.world.unlockWrite();
    const id = try addTestLocalClient(&server, "Guest", null);
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    var probe = CoreWitnessFaultProbe{ .server = &server, .id = id, .conn = conn };
    const allocations = failing.alloc_index;
    failing.fail_index = failing.alloc_index;
    try server.withOrdinaryGuestWitness(id, &probe, CoreWitnessFaultProbe.run);
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try std.testing.expectEqual(allocations, failing.alloc_index);
    probe.fail = true;
    try std.testing.expectError(error.CoreWitnessCallbackFault, server.withOrdinaryGuestWitness(id, &probe, CoreWitnessFaultProbe.run));
    probe.fail = false;
    try server.withOrdinaryGuestWitness(id, &probe, CoreWitnessFaultProbe.run);
    try std.testing.expectEqual(@as(usize, 3), probe.calls);
    try std.testing.expectEqual(allocations, failing.alloc_index);
    failing.fail_index = std.math.maxInt(usize);
    var stale = id;
    stale.gen +%= 1;
    try std.testing.expectError(error.StaleConnection, server.withOrdinaryGuestWitness(stale, &probe, CoreWitnessFaultProbe.run));
    var wrong_shard = id;
    wrong_shard.shard = 1;
    try std.testing.expectError(error.WrongReactor, server.withOrdinaryGuestWitness(wrong_shard, &probe, CoreWitnessFaultProbe.run));
    server_mod.current_reactor = &server.reactors[1];
    try std.testing.expectError(error.WrongReactor, server.withOrdinaryGuestWitness(id, &probe, CoreWitnessFaultProbe.run));
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expectEqual(@as(usize, 3), probe.calls);
}

test "core witness fault: logged-out physical connection retains Store authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var identity = try node_identity.fromSeed(@splat(0xa2), "witness-retained");
    defer identity.deinit();
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .node_identity = &identity, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = &server.reactors[0];
    server.world.lockWrite();
    defer server.world.unlockWrite();
    const id = try addTestLocalClient(&server, "Guest", "acct");
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    try std.testing.expect(server.sessions.containsClient("acct", monitorIdFromClient(id)));
    conn.session.logout();
    try std.testing.expect(conn.session.account() == null);
    var probe = CoreWitnessFaultProbe{ .server = &server, .id = id, .conn = conn };
    try std.testing.expectError(error.PhysicalAuthorityPresent, server.withOrdinaryGuestWitness(id, &probe, CoreWitnessFaultProbe.run));
    try std.testing.expectEqual(@as(usize, 0), probe.calls);
    try std.testing.expect(server.sessions.containsClient("acct", monitorIdFromClient(id)));
}

test "core witness fault: DROP requester target and successor references block after row removal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var identity = try node_identity.fromSeed(@splat(0xa3), "witness-drop");
    defer identity.deinit();
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .node_identity = &identity, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = &server.reactors[0];
    server.world.lockWrite();
    defer server.world.unlockWrite();
    const id = try addTestLocalClient(&server, "Guest", "acct");
    const other = try addTestLocalClient(&server, "Other", "otheracct");
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    var guest_rows: [sessions_mod.snapshot_capacity]sessions_mod.Session = undefined;
    var other_rows: [sessions_mod.snapshot_capacity]sessions_mod.Session = undefined;
    const guest_row = server.sessions.sessionsInto("acct", &guest_rows)[0];
    const other_row = server.sessions.sessionsInto("otheracct", &other_rows)[0];
    const guest_selector = LinuxServer.dropJournalSelector(guest_row);
    const other_selector = LinuxServer.dropJournalSelector(other_row);
    try std.testing.expectEqual(@as(usize, 1), server.sessions.removeClient(monitorIdFromClient(id)));
    conn.session.logout();
    var probe = CoreWitnessFaultProbe{ .server = &server, .id = id, .conn = conn };
    // Each journal references real slab identities and a selector captured from
    // an actual Store row before removal. No Store call occurs in the callback.
    for (0..3) |role| {
        const tx = try server.session_drop_journal.begin(.{
            .requester = if (role == 0) id else other,
            .account = "acct",
            .target = if (role == 1) guest_selector else other_selector,
            .target_nick = "Guest",
            .reply = .{ .ordinal = 1 },
            .deadline_ms = 100,
        });
        if (role == 2) {
            try server.session_drop_journal.markTargetReserved(tx);
            try server.session_drop_journal.setSuccessorPending(tx, guest_selector);
        }
        try std.testing.expectEqual(@as(usize, 1), server.session_drop_journal.activeCount());
        try std.testing.expectError(error.TransientSessionAuthority, server.withOrdinaryGuestWitness(id, &probe, CoreWitnessFaultProbe.run));
        try std.testing.expectEqual(@as(usize, 0), probe.calls);
        try std.testing.expectEqual(@as(usize, 1), server.session_drop_journal.activeCount());
        server.session_drop_journal.deinit();
        server.session_drop_journal = session_drop_tx.Journal.init();
    }
    try server.withOrdinaryGuestWitness(id, &probe, CoreWitnessFaultProbe.run);
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
}

fn ordinaryGuestBindingWitnessForTest(core: *Server, id: client_model.ClientId, context: anytype, comptime callback: anytype) !void {
    core.world.lockWrite();
    defer core.world.unlockWrite();
    try core.withOrdinaryGuestWitness(id, context, callback);
}

test "ordinary guest public facts use prepaid explicit public bytes and preserve output on refusal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const core = fixture.server;
    server_mod.current_reactor = &core.reactors[0];
    const Context = struct {
        fixture: *OrdinaryGuestWitnessFixtureForTest,
        fn run(self: @This(), witness: *const Server.OrdinaryGuestWitness) !void {
            const s = self.fixture.server;
            const id = self.fixture.guest;
            const conn = s.connFor(id).?;
            const description = s.config.server_description;
            defer {
                s.config.server_description = description;
                conn.session.logout();
                conn.closing = false;
            }
            conn.session.setRealHost("203.0.113.44");
            conn.session.setVisibleHost("");
            var facts: Server.PublicFacts = .{ .origin = @splat(0xE1) };
            const original = facts;
            try std.testing.expectError(error.PublicHostUnavailable, witness.copyPublicFactsInto(s, id, &facts));
            try std.testing.expectEqualDeep(original, facts);
            conn.session.setVisibleHost("explicit.public.example");
            try witness.copyPublicFactsInto(s, id, &facts);
            try std.testing.expect(facts.physical.eql(id));
            try std.testing.expectEqualSlices(u8, &self.fixture.identity.sign_kp.public_key, &facts.origin);
            try std.testing.expectEqualStrings("ClassGuest", facts.nick());
            try std.testing.expectEqualStrings("guest", facts.username());
            try std.testing.expectEqualStrings("explicit.public.example", facts.publicHost());
            try std.testing.expectEqualStrings("Ordinary witness", facts.realname());
            try std.testing.expectEqualStrings(s.serverName(), facts.serverName());
            try std.testing.expectEqualStrings(description, facts.description());
            try std.testing.expect(std.mem.indexOf(u8, facts.publicHost(), "203.0.113.44") == null);
            const snapshot = facts;
            const too_long: [257]u8 = @splat('x');
            s.config.server_description = &too_long;
            try std.testing.expectError(error.PublicIdentityTooLong, witness.copyPublicFactsInto(s, id, &facts));
            try std.testing.expectEqualDeep(snapshot, facts);
            s.config.server_description = description;
            conn.session.loginAs("now-account");
            try std.testing.expectError(error.NotOrdinaryGuest, witness.copyPublicFactsInto(s, id, &facts));
            try std.testing.expectEqualDeep(snapshot, facts);
            conn.session.logout();
            conn.closing = true;
            try std.testing.expectError(error.NotOrdinaryGuest, witness.copyPublicFactsInto(s, id, &facts));
            try std.testing.expectEqualDeep(snapshot, facts);
            conn.closing = false;
            conn.session.setVisibleHost("changed.public.example");
            try witness.copyPublicFactsInto(s, id, &facts);
            try std.testing.expect(!Server.PublicFacts.sameIdentity(&snapshot, &facts));
            try std.testing.expectError(error.Busy, s.cloneOrdinaryGuestSigner(snapshot.origin));
        }
    };
    try ordinaryGuestBindingWitnessForTest(core, fixture.guest, Context{ .fixture = &fixture }, Context.run);
}

test "ordinary guest signer clone is source bound independently owned and wiped after use" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const core = fixture.server;
    server_mod.current_reactor = &core.reactors[0];
    try std.testing.expectError(error.ExclusiveLockNotHeldByCaller, core.ordinaryGuestOrigin());
    var owned = blk: {
        core.world.lockWrite();
        defer core.world.unlockWrite();
        const actual = try core.ordinaryGuestOrigin();
        var wrong = actual;
        wrong[0] ^= 1;
        try std.testing.expectError(error.GuestWitnessChanged, core.cloneOrdinaryGuestSigner(wrong));
        break :blk try core.cloneOrdinaryGuestSigner(actual);
    };
    var live = true;
    defer if (live) owned.deinit();
    try std.testing.expect(owned.secretPage() != fixture.identity.sign_kp.secretPage());
    const signature = try owned.signCtx("ordinary-guest-clone-test", "independent owned key");
    try std.testing.expect(try crypto_sign.verifyCtx("ordinary-guest-clone-test", "independent owned key", signature, owned.public_key));
    owned.deinit();
    live = false;
    const original_signature = try fixture.identity.sign_kp.signCtx("ordinary-guest-clone-test", "original remains owned");
    try std.testing.expect(try crypto_sign.verifyCtx("ordinary-guest-clone-test", "original remains owned", original_signature, fixture.identity.sign_kp.public_key));
}

const OrdinaryGuestBindingCaptureForTest = struct {
    owner: *local_guest_binding.Bindings,
    ticket: local_guest_binding.TicketId,
    fn run(self: @This(), witness: *const Server.OrdinaryGuestWitness) !void {
        try self.owner.capture(self.ticket, witness);
    }
};
const OrdinaryGuestBindingCommitForTest = struct {
    owner: *local_guest_binding.Bindings,
    ticket: local_guest_binding.TicketId,
    result: ?local_guest_binding.BindingRef = null,
    called: usize = 0,
    fn run(self: *@This(), witness: *const Server.OrdinaryGuestWitness) !void {
        self.called += 1;
        self.result = try self.owner.commit(self.ticket, witness);
    }
};

test "ordinary guest binding actual witness reserve and fresh commit retain stable durable identity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const core = fixture.server;
    server_mod.current_reactor = &core.reactors[0];
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const limits: local_guest_binding.Limits = .{ .bindings = 4, .tickets = 2, .retained_bytes = 128 * 1024 };
    const owner = try local_guest_binding.Bindings.initialize(std.testing.allocator, std.testing.io, temporary.dir, "real-binding.wal", core, limits, 1000);
    defer owner.destroyQuiescent() catch @panic("binding teardown");
    core.world.lockWrite();
    core.connFor(fixture.guest).?.session.setVisibleHost("public.binding.example");
    core.world.unlockWrite();
    const ticket = try owner.begin(fixture.guest);
    var active = true;
    defer if (active) owner.abandon(ticket) catch @panic("binding ticket cleanup");
    const capture = OrdinaryGuestBindingCaptureForTest{ .owner = owner, .ticket = ticket };
    try ordinaryGuestBindingWitnessForTest(core, fixture.guest, capture, OrdinaryGuestBindingCaptureForTest.run);
    try owner.reserve(ticket);
    try owner.reserve(ticket); // Same owned reservation, not another durable ID.
    var commit = OrdinaryGuestBindingCommitForTest{ .owner = owner, .ticket = ticket };
    try ordinaryGuestBindingWitnessForTest(core, fixture.guest, &commit, OrdinaryGuestBindingCommitForTest.run);
    active = false;
    const binding = commit.result.?;
    try std.testing.expectEqual(@as(usize, 1), commit.called);
    try std.testing.expect(binding.physical.eql(fixture.guest));
    try std.testing.expectEqualSlices(u8, &fixture.identity.sign_kp.public_key, &binding.origin);
    const durable = try mesh_presence_v2.subject(binding.guest);
    try std.testing.expectEqual(@as(u64, 1), durable.epoch);
    try std.testing.expectEqual(@as(u64, 1), durable.counter);
    try std.testing.expectEqualDeep(binding, (try owner.lookup(fixture.guest)).?);
    try std.testing.expectError(error.AlreadyBound, owner.begin(fixture.guest));
    try std.testing.expectError(error.StaleTicket, owner.abandon(ticket));
    try std.testing.expect(core.guest_presence == null);
    try std.testing.expectEqual(@as(u64, 0), core.guest_serial);
    try std.testing.expect(std.mem.allEqual(u8, &core.connFor(fixture.guest).?.guest_id, 0));
    // The retired incarnation's revisions go with it, so a later Helix seal
    // carries no guest metadata for this account session.
    try std.testing.expectEqual(@as(u64, 0), core.connFor(fixture.guest).?.guest_revision);
    try std.testing.expectEqual(@as(u64, 0), core.connFor(fixture.guest).?.guest_claim_revision);
    try std.testing.expectEqual(@as(u64, 0), core.connFor(fixture.guest).?.guest_claim_hlc);
}

test "ordinary guest binding rejects fresh public class and origin changes while reserved numbers stay burned" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const core = fixture.server;
    server_mod.current_reactor = &core.reactors[0];
    var changed_identity = try node_identity.fromSeed(@splat(0xDA), "ordinary-witness-test");
    defer changed_identity.deinit();
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const limits: local_guest_binding.Limits = .{ .bindings = 4, .tickets = 2, .retained_bytes = 128 * 1024 };
    const owner = try local_guest_binding.Bindings.initialize(std.testing.allocator, std.testing.io, temporary.dir, "burn-binding.wal", core, limits, 1000);
    defer owner.destroyQuiescent() catch @panic("binding teardown");
    const conn = core.connFor(fixture.guest).?;
    const original_identity = core.config.node_identity;
    defer {
        core.world.lockWrite();
        core.config.node_identity = original_identity;
        conn.session.logout();
        core.world.unlockWrite();
    }
    inline for (.{ "public", "class", "origin" }) |change| {
        core.world.lockWrite();
        conn.session.setVisibleHost("before.public.example");
        core.world.unlockWrite();
        const ticket = try owner.begin(fixture.guest);
        var active = true;
        defer if (active) owner.abandon(ticket) catch @panic("binding ticket cleanup");
        try ordinaryGuestBindingWitnessForTest(core, fixture.guest, OrdinaryGuestBindingCaptureForTest{ .owner = owner, .ticket = ticket }, OrdinaryGuestBindingCaptureForTest.run);
        try owner.reserve(ticket);
        core.world.lockWrite();
        if (comptime std.mem.eql(u8, change, "public")) conn.session.setVisibleHost("after.public.example");
        if (comptime std.mem.eql(u8, change, "class")) conn.session.loginAs("became-account");
        if (comptime std.mem.eql(u8, change, "origin")) core.config.node_identity = &changed_identity;
        core.world.unlockWrite();
        var commit = OrdinaryGuestBindingCommitForTest{ .owner = owner, .ticket = ticket };
        const expected: anyerror = if (comptime std.mem.eql(u8, change, "class")) error.NotOrdinaryGuest else error.FactsChanged;
        try std.testing.expectError(expected, ordinaryGuestBindingWitnessForTest(core, fixture.guest, &commit, OrdinaryGuestBindingCommitForTest.run));
        try std.testing.expect((try owner.lookup(fixture.guest)) == null);
        core.world.lockWrite();
        core.config.node_identity = original_identity;
        conn.session.logout();
        core.world.unlockWrite();
        try owner.abandon(ticket);
        active = false;
    }
    const final_ticket = try owner.begin(fixture.guest);
    var active = true;
    defer if (active) owner.abandon(final_ticket) catch @panic("final binding ticket cleanup");
    try ordinaryGuestBindingWitnessForTest(core, fixture.guest, OrdinaryGuestBindingCaptureForTest{ .owner = owner, .ticket = final_ticket }, OrdinaryGuestBindingCaptureForTest.run);
    try owner.reserve(final_ticket);
    var final_commit = OrdinaryGuestBindingCommitForTest{ .owner = owner, .ticket = final_ticket };
    try ordinaryGuestBindingWitnessForTest(core, fixture.guest, &final_commit, OrdinaryGuestBindingCommitForTest.run);
    active = false;
    try std.testing.expectEqual(@as(u64, 4), (try mesh_presence_v2.subject(final_commit.result.?.guest)).counter);
}

fn addUnregisteredBindingClientForTest(core: *Server) !client_model.ClientId {
    const id = try core.rx().clients.alloc(ConnState.init(-1));
    const conn = core.connFor(id).?;
    conn.token = try tokenFromId(id);
    conn.overflow_allocator = core.allocator;
    if (comptime builtin.os.tag == .openbsd) conn.test_sendq_capture = true;
    conn.session.setRealHost("203.0.113.71");
    conn.session.setVisibleHost("explicit.registration.example");
    return id;
}

fn registerBindingClientForTest(core: *Server, id: client_model.ClientId, nick: []const u8) !void {
    var input: [256]u8 = undefined;
    const bytes = try std.fmt.bufPrint(&input, "NICK {s}\r\nUSER ordinary 0 * :Real ordinary client\r\n", .{nick});
    core.world.lockWrite();
    defer core.world.unlockWrite();
    try core.feedBytes(id, core.connFor(id).?, bytes);
}

test "ordinary guest binding configured cold startup refuses missing issuer and fences Helix" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const core = fixture.server;
    server_mod.current_reactor = &core.reactors[0];
    try core.prepareLocalGuestBindings(std.testing.io);
    try std.testing.expect(core.local_guest_bindings == null);
    var temporary = std.testing.tmpDir(.{ .iterate = true });
    defer temporary.cleanup();
    try temporary.dir.setPermissions(std.testing.io, .fromMode(0o700));
    const parent = try temporary.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(parent);
    const path = try std.fs.path.join(std.testing.allocator, &.{ parent, "cold.wal" });
    defer std.testing.allocator.free(path);
    core.config.guest_issuer_path = path;
    defer core.config.guest_issuer_path = "";
    try std.testing.expectError(error.FileNotFound, core.prepareLocalGuestBindings(std.testing.io));
    try std.testing.expect(core.local_guest_bindings == null);
    try std.testing.expect(core.local_guest_directory == null);
    if (temporary.dir.openFile(std.testing.io, "cold.wal", .{})) |file| {
        file.close(std.testing.io);
        return error.SilentlyInitializedIssuer;
    } else |err| try std.testing.expectEqual(error.FileNotFound, err);
    var provisioned = try @import("../mesh_presence_issuer.zig").Issuer.initialize(std.testing.allocator, std.testing.io, temporary.dir, "cold.wal", &fixture.identity.sign_kp, 1000);
    provisioned.deinit();
    try core.prepareLocalGuestBindings(std.testing.io);
    defer core.destroyLocalGuestBindings();
    try std.testing.expect(core.local_guest_bindings != null);
    core.world.lockWrite();
    defer core.world.unlockWrite();
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.local_guest_issuer, core.upgradeContinuityBlockerLocked().?);
    try std.testing.expect(core.guest_presence == null);
}

test "ordinary guest binding live registration drains outside World and exact disconnect restores churn capacity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const core = fixture.server;
    server_mod.current_reactor = &core.reactors[0];
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const owner = try local_guest_binding.Bindings.initialize(std.testing.allocator, std.testing.io, temporary.dir, "registration.wal", core, .{ .bindings = 1, .tickets = 1, .retained_bytes = 128 * 1024 }, 1000);
    core.local_guest_bindings = owner;
    defer {
        core.local_guest_bindings = null;
        owner.destroyQuiescent() catch @panic("registration binding teardown");
    }
    const first = try addUnregisteredBindingClientForTest(core);
    try registerBindingClientForTest(core, first, "DurableFirst");
    const first_conn = core.connFor(first).?;
    try std.testing.expect(first_conn.session.registered());
    try std.testing.expect(first_conn.local_guest_ticket != null);
    try std.testing.expect(!first_conn.local_guest_capture_pending);
    try std.testing.expect((try owner.lookup(first)) == null);
    const held = first_conn.local_guest_ticket.?;
    // Real issuer I/O is rejected while World is held; only the outside drain
    // may reserve. The captured ticket remains unchanged across that refusal.
    {
        core.world.lockWrite();
        defer core.world.unlockWrite();
        try std.testing.expectError(error.Busy, owner.reserve(held));
    }
    try std.testing.expect(std.meta.eql(held, first_conn.local_guest_ticket.?));
    core.drainLocalGuestBindings();
    const bound = (try owner.lookup(first)).?;
    try std.testing.expect(first_conn.local_guest_ticket == null);
    try std.testing.expectEqual(@as(u64, 1), (try mesh_presence_v2.subject(bound.guest)).counter);
    core.drainLocalGuestBindings();
    try std.testing.expect(std.meta.eql(bound, (try owner.lookup(first)).?));

    const later = try addUnregisteredBindingClientForTest(core);
    try registerBindingClientForTest(core, later, "DurableLater");
    const later_conn = core.connFor(later).?;
    try std.testing.expect(later_conn.local_guest_registration_pending);
    try std.testing.expect(later_conn.local_guest_ticket == null);
    {
        core.world.lockWrite();
        defer core.world.unlockWrite();
        try std.testing.expect(core.world.findNick("DurableLater") == null);
        try core.closeConn(first_conn.token, "binding churn");
    }
    try std.testing.expect(core.connFor(first) == null);
    try std.testing.expect((try owner.lookup(first)) == null);
    core.drainLocalGuestBindings();
    try std.testing.expect(!later_conn.local_guest_registration_pending);
    try std.testing.expect(later_conn.local_guest_ticket == null);
    const later_bound = (try owner.lookup(later)).?;
    try std.testing.expectEqual(@as(u64, 2), (try mesh_presence_v2.subject(later_bound.guest)).counter);
    try std.testing.expect(!std.mem.eql(u8, &bound.guest, &later_bound.guest));
    {
        core.world.lockWrite();
        defer core.world.unlockWrite();
        try core.closeConn(later_conn.token, "binding churn complete");
    }
    try std.testing.expect(core.connFor(later) == null);
    try std.testing.expect((try owner.lookup(later)) == null);
}

test "ordinary guest binding capacity refusal cannot bypass WARD DNSBL SACCESS or class admission" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    inline for (.{ "ward", "dnsbl", "saccess", "class" }) |policy| {
        var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
        defer fixture.deinit();
        const core = fixture.server;
        server_mod.current_reactor = &core.reactors[0];
        var temporary = std.testing.tmpDir(.{});
        defer temporary.cleanup();
        const owner = try local_guest_binding.Bindings.initialize(std.testing.allocator, std.testing.io, temporary.dir, "policy.wal", core, .{ .bindings = 1, .tickets = 1, .retained_bytes = 128 * 1024 }, 1000);
        core.local_guest_bindings = owner;
        defer {
            core.local_guest_bindings = null;
            owner.destroyQuiescent() catch @panic("policy binding teardown");
        }
        const blocker = try owner.begin(fixture.other);
        defer owner.abandon(blocker) catch @panic("policy blocker cleanup");
        var resolver = try dnsbl_resolver.Resolver.init(std.testing.allocator, &.{"listed.example.test"});
        defer resolver.deinit();
        const id = try addUnregisteredBindingClientForTest(core);
        const conn = core.connFor(id).?;
        if (comptime std.mem.eql(u8, policy, "ward")) try core.warden.add(.{ .match = .address, .pattern = "203.0.113.71", .action = .expel, .reason = "must enforce before binding pressure", .set_by = "test" });
        if (comptime std.mem.eql(u8, policy, "dnsbl")) {
            conn.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 71 } };
            resolver.remember(conn.peer_addr.?, .{ .listed = true, .code = 4 });
            core.config.dnsbl = &resolver;
        }
        if (comptime std.mem.eql(u8, policy, "saccess")) try core.saccess.add(.{ .entry_type = .deny, .mask = "*!*@*", .reason = "must enforce before binding pressure" });
        if (comptime std.mem.eql(u8, policy, "class")) conn.class_policy.require_sasl = true;
        try registerBindingClientForTest(core, id, "DeniedPending");
        try std.testing.expect(conn.closing);
        try std.testing.expect(!conn.local_guest_registration_pending);
        try std.testing.expect(conn.local_guest_ticket == null);
        {
            core.world.lockWrite();
            defer core.world.unlockWrite();
            try std.testing.expect(core.world.findNick("DeniedPending") == null);
            // A later IRC command cannot enter JOIN after the policy refusal.
            try core.feedBytes(id, conn, "JOIN #policy-bypass\r\n");
            try std.testing.expect(!core.world.channelExists("#policy-bypass"));
        }
        core.config.dnsbl = null;
    }
}

test "ordinary guest binding parser NICK supersedes stale captured facts without duplicate registration" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
    defer fixture.deinit();
    const core = fixture.server;
    server_mod.current_reactor = &core.reactors[0];
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const owner = try local_guest_binding.Bindings.initialize(std.testing.allocator, std.testing.io, temporary.dir, "rename.wal", core, .{ .bindings = 1, .tickets = 1, .retained_bytes = 128 * 1024 }, 1000);
    core.local_guest_bindings = owner;
    defer {
        core.local_guest_bindings = null;
        owner.destroyQuiescent() catch @panic("rename binding teardown");
    }
    const id = try addUnregisteredBindingClientForTest(core);
    const conn = core.connFor(id).?;
    defer core.releaseUnpublishedLocalGuestBinding(conn, id) catch @panic("renamed binding cleanup");
    try registerBindingClientForTest(core, id, "BindingBefore");
    const old = conn.local_guest_ticket.?;
    try owner.reserve(old);
    const welcomes = std.mem.count(u8, conn.send_buf[0..conn.send_len], " 001 ");
    try std.testing.expectEqual(@as(usize, 1), welcomes);
    {
        core.world.lockWrite();
        defer core.world.unlockWrite();
        try core.feedBytes(id, conn, "NICK BindingAfter\r\n");
    }
    core.drainLocalGuestBindings();
    try std.testing.expectError(error.StaleTicket, owner.reserve(old));
    try std.testing.expect(conn.local_guest_ticket == null);
    try std.testing.expect(conn.local_guest_refresh_pending);
    try std.testing.expect((try owner.lookup(id)) == null);
    core.drainLocalGuestBindings();
    try std.testing.expect(!conn.local_guest_refresh_pending);
    try std.testing.expect(conn.local_guest_ticket == null);
    const fresh = (try owner.lookup(id)).?;
    try std.testing.expectEqual(@as(u64, 2), (try mesh_presence_v2.subject(fresh.guest)).counter);
    try std.testing.expectEqual(welcomes, std.mem.count(u8, conn.send_buf[0..conn.send_len], " 001 "));
    try std.testing.expectEqualStrings("BindingAfter", conn.session.displayName());
}

test "ordinary guest binding quiet close retries actual owner contention on timer without client bytes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]bool{ false, true }) |committed| {
        var fixture = try OrdinaryGuestWitnessFixtureForTest.create();
        defer fixture.deinit();
        const core = fixture.server;
        server_mod.current_reactor = &core.reactors[0];
        var temporary = std.testing.tmpDir(.{});
        defer temporary.cleanup();
        const owner = try local_guest_binding.Bindings.initialize(std.testing.allocator, std.testing.io, temporary.dir, "quiet-close.wal", core, .{ .bindings = 1, .tickets = 1, .retained_bytes = 128 * 1024 }, 1000);
        core.local_guest_bindings = owner;
        const id = try addUnregisteredBindingClientForTest(core);
        defer {
            if (core.connFor(id)) |remaining| core.releaseUnpublishedLocalGuestBinding(remaining, id) catch @panic("quiet close ticket cleanup");
            core.local_guest_bindings = null;
            owner.destroyQuiescent() catch @panic("quiet close owner teardown");
        }
        try registerBindingClientForTest(core, id, "QuietBinding");
        const ticket = core.connFor(id).?.local_guest_ticket.?;
        try owner.reserve(ticket);
        if (committed) core.drainLocalGuestBindings();
        try std.testing.expectEqual(committed, (try owner.lookup(id)) != null);
        const Context = struct {
            core: *Server,
            id: client_model.ClientId,
            committed: bool,
            ticket: local_guest_binding.TicketId,
            fn run(ctx: @This()) !void {
                ctx.core.world.lockWrite();
                defer ctx.core.world.unlockWrite();
                const conn = ctx.core.connFor(ctx.id).?;
                try std.testing.expect(!LinuxServer.kernelOwnsConnStorage(conn));
                try std.testing.expectError(error.Busy, ctx.core.closeConn(conn.token, "quiet binding close"));
                try std.testing.expect(conn.closing);
                try std.testing.expect(conn.local_guest_close_retry);
                try std.testing.expectEqualStrings("quiet binding close", conn.close_reason);
                try std.testing.expect(ctx.core.world.findNick("QuietBinding").?.eql(worldIdFromClient(ctx.id)));
                if (!ctx.committed) try std.testing.expect(std.meta.eql(ctx.ticket, conn.local_guest_ticket.?));
                // The real periodic maintenance path sees the still-held leaf
                // lock. It must retain the same generation/custody for retry.
                ctx.core.onTimerTick();
                const retained = ctx.core.connFor(ctx.id).?;
                try std.testing.expect(retained.local_guest_close_retry);
                if (!ctx.committed) try std.testing.expect(std.meta.eql(ctx.ticket, retained.local_guest_ticket.?));
            }
        };
        try local_guest_binding.testing.withContendedOwner(owner, Context{ .core = core, .id = id, .committed = committed, .ticket = ticket }, Context.run);
        // No RECV, SEND, wake CQE or client byte is supplied. The next ordinary
        // timer turn alone retries custody release and completes exact close.
        {
            core.world.lockWrite();
            defer core.world.unlockWrite();
            core.onTimerTick();
            try std.testing.expect(core.connFor(id) == null);
            try std.testing.expect(core.world.findNick("QuietBinding") == null);
            try std.testing.expect(core.connFor(fixture.other) != null);
            try std.testing.expect(core.world.findNick("ClassOther").?.eql(worldIdFromClient(fixture.other)));
        }
        try std.testing.expect((try owner.lookup(id)) == null);
        try std.testing.expectError(error.StaleTicket, owner.reserve(ticket));
        const replacement = try addUnregisteredBindingClientForTest(core);
        const replacement_conn = core.connFor(replacement).?;
        try std.testing.expect(!replacement.eql(id));
        try std.testing.expect(!replacement_conn.local_guest_close_retry);
        {
            core.world.lockWrite();
            defer core.world.unlockWrite();
            core.onTimerTick();
            try std.testing.expect(core.connFor(replacement) != null);
        }
    }
}

/// Linux SO_COOKIE identifies the socket object across descriptor reuse. A
/// different object at the same integer is never owned by this test's cleanup.
const QueuedAcceptStopFixtureForTest = struct {
    server: *Server,
    peer: linux.fd_t,
    peer_cookie: u64,
    accepted: linux.fd_t,
    accepted_cookie: u64,
    destroyed: bool = false,

    fn create() !@This() {
        return createWithMode(false);
    }

    fn createWithMode(force_one_shot: bool) !@This() {
        if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
        const a = std.testing.allocator;
        const server = try a.create(Server);
        errdefer a.destroy(server);
        server.initInPlace(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 2, .cqe_batch = 1, .features = .{} }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        var destroyed_on_error = false;
        errdefer if (!destroyed_on_error) server.deinit();
        server_mod.current_reactor = &server.reactors[0];
        if (force_one_shot) server.rx().ring.accept_multishot = false;
        try server.armAccept();
        try std.testing.expect(server.rx().accept_armed);
        _ = try server.rx().ring.submit();
        const peer = try connectLoopback(try server.boundPort());
        errdefer closeFd(peer);
        const peer_cookie = (try stoppedAcceptSocketCookieForTest(peer)).?;
        const accepted = wait: {
            var attempts: usize = 0;
            while (attempts < 5_000) : (attempts += 1) {
                // Run any deferred io_uring task work without consuming CQEs.
                _ = try server.rx().ring.submitAndWait(0);
                const cq = &server.rx().ring.inner.cq;
                const head = cq.head.*;
                const tail = @atomicLoad(u32, cq.tail, .acquire);
                var index = head;
                while (index != tail) : (index +%= 1) {
                    const raw = cq.cqes[index & cq.mask];
                    const decoded = try ringlane.decodeUserData(raw.user_data);
                    if (decoded.kind != .accept) return error.UnexpectedStopFixtureCompletion;
                    try std.testing.expect(ringTokenEql(decoded.token, listener_token));
                    try std.testing.expect(raw.res >= 0);
                    // Observe only: cq.head remains unchanged. The actual
                    // owner must consume this matching original CQE later.
                    break :wait raw.res;
                }
                sleepOneMillis();
            }
            return error.AcceptCompletionNotPublished;
        };
        const accepted_cookie = (try stoppedAcceptSocketCookieForTest(accepted)).?;
        errdefer {
            server.deinit();
            destroyed_on_error = true;
            if ((stoppedAcceptSocketCookieForTest(accepted) catch null) == accepted_cookie) closeFd(accepted);
        }
        try std.testing.expect(accepted != peer);
        try std.testing.expect(accepted_cookie != peer_cookie);
        try std.testing.expect(LinuxServer.inheritedStateFdIsConnectedStreamSocket(accepted));
        try std.testing.expectEqual(@as(usize, 0), server.rx().clients.len());
        try std.testing.expect(server.rx().ring.inner.cq_ready() != 0);
        std.debug.print("ordinary-stop ACCEPT custody: queued positive fd={d} cookie={d}; multishot={any}; occupied_clients=0; original CQE retained\n", .{ accepted, accepted_cookie, server.rx().ring.accept_multishot });
        return .{ .server = server, .peer = peer, .peer_cookie = peer_cookie, .accepted = accepted, .accepted_cookie = accepted_cookie };
    }

    fn destroyServer(self: *@This()) void {
        self.server.deinit();
        self.destroyed = true;
    }

    fn deinit(self: *@This()) void {
        if (!self.destroyed) self.destroyServer();
        // On a RED baseline, reclaim only the positively observed original
        // accepted socket. Never close a descriptor that has been reused.
        if ((stoppedAcceptSocketCookieForTest(self.accepted) catch null) == self.accepted_cookie) closeFd(self.accepted);
        closeFd(self.peer);
        std.testing.allocator.destroy(self.server);
    }
};

test "ordinary stop closes positive ACCEPT CQE not installed in client slots" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try QueuedAcceptStopFixtureForTest.create();
    defer fixture.deinit();
    var run = std.atomic.Value(bool).init(true);
    fixture.server.requestStop(&run);
    fixture.server.runLoopResilient(&run);
    try std.testing.expectEqual(@as(usize, 0), fixture.server.rx().clients.len());
    // This is normal same-process destruction, not exec or a Helix seal.
    fixture.destroyServer();
    const after = try stoppedAcceptSocketCookieForTest(fixture.accepted);
    const same_original = after == fixture.accepted_cookie;
    std.debug.print("ordinary-stop ACCEPT custody: after normal deinit same_original={any}\n", .{same_original});
    try std.testing.expectEqual(@as(?u64, fixture.peer_cookie), try stoppedAcceptSocketCookieForTest(fixture.peer));
    try std.testing.expect(!same_original);
}

test "ordinary stop ACCEPT control Helix consumes original CQE before seal" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try QueuedAcceptStopFixtureForTest.create();
    defer fixture.deinit();
    try fixture.server.quiesceOwnedSocketIo();
    try std.testing.expect(fixture.server.rx().acceptsQuiesced());
    try std.testing.expect(fixture.server.ownedSocketIoQuiesced());
    var exact: usize = 0;
    for (fixture.server.rx().clients.slots.items) |*slot| {
        if (!slot.occupied or slot.value.fd != fixture.accepted) continue;
        try std.testing.expectEqual(@as(?u64, fixture.accepted_cookie), try stoppedAcceptSocketCookieForTest(slot.value.fd));
        exact += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), exact);
    fixture.destroyServer();
    try std.testing.expect((try stoppedAcceptSocketCookieForTest(fixture.accepted)) != fixture.accepted_cookie);
    try std.testing.expectEqual(@as(?u64, fixture.peer_cookie), try stoppedAcceptSocketCookieForTest(fixture.peer));
}

test "ordinary stop one-shot ACCEPT original terminal closes its uninstalled FD" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try QueuedAcceptStopFixtureForTest.createWithMode(true);
    defer fixture.deinit();
    try std.testing.expect(!fixture.server.rx().ring.accept_multishot);
    var run = std.atomic.Value(bool).init(true);
    fixture.server.requestStop(&run);
    fixture.server.runLoopResilient(&run);
    try std.testing.expectEqual(@as(usize, 0), fixture.server.rx().clients.len());
    fixture.destroyServer();
    try std.testing.expect((try stoppedAcceptSocketCookieForTest(fixture.accepted)) != fixture.accepted_cookie);
    try std.testing.expectEqual(@as(?u64, fixture.peer_cookie), try stoppedAcceptSocketCookieForTest(fixture.peer));
}

test "ordinary stop multishot ACCEPT full SQ retries cancel and closes the entire copied batch" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try QueuedAcceptStopFixtureForTest.create();
    defer fixture.deinit();
    if (!fixture.server.rx().ring.accept_multishot) return error.SkipZigTest;
    var peers: [3]linux.fd_t = @splat(-1);
    var peer_cookies: [3]u64 = @splat(0);
    var accepted: [4]linux.fd_t = @splat(-1);
    var cookies: [4]u64 = @splat(0);
    defer {
        // Consume original CQE custody before test-only leak reclamation,
        // including on assertions that fail before the explicit stop below.
        if (!fixture.destroyed) fixture.destroyServer();
        // Only the exact extra sockets observed in genuine positive CQEs are
        // cleanup-owned; never close a reused descriptor or the fixture's FD.
        for (accepted[1..], cookies[1..]) |fd, cookie| {
            if (fd >= 0 and (stoppedAcceptSocketCookieForTest(fd) catch null) == cookie) closeFd(fd);
        }
        for (peers) |fd| if (fd >= 0) closeFd(fd);
    }
    const port = try fixture.server.boundPort();
    for (&peers, &peer_cookies) |*fd, *cookie| {
        fd.* = try connectLoopback(port);
        cookie.* = (try stoppedAcceptSocketCookieForTest(fd.*)).?;
    }
    var count: usize = 0;
    var waited_ms: usize = 0;
    while (count != accepted.len and waited_ms < 5_000) : (waited_ms += 1) {
        _ = try fixture.server.rx().ring.submitAndWait(0);
        const cq = &fixture.server.rx().ring.inner.cq;
        const tail = @atomicLoad(u32, cq.tail, .acquire);
        var index = cq.head.*;
        count = 0;
        while (index != tail) : (index +%= 1) {
            const raw = cq.cqes[index & cq.mask];
            const decoded = try ringlane.decodeUserData(raw.user_data);
            try std.testing.expectEqual(ringlane.OpKind.accept, decoded.kind);
            try std.testing.expect(ringTokenEql(decoded.token, listener_token));
            try std.testing.expect(raw.res >= 0);
            try std.testing.expect((raw.flags & linux.IORING_CQE_F_MORE) != 0);
            if (count == accepted.len) return error.UnexpectedExtraAccept;
            accepted[count] = raw.res;
            cookies[count] = (try stoppedAcceptSocketCookieForTest(raw.res)).?;
            count += 1;
        }
        if (count != accepted.len) sleepOneMillis();
    }
    try std.testing.expectEqual(accepted.len, count);
    try std.testing.expectEqual(fixture.accepted, accepted[0]);
    try std.testing.expectEqual(fixture.accepted_cookie, cookies[0]);
    for (accepted, 0..) |fd, index| {
        for (accepted[0..index]) |prior| try std.testing.expect(fd != prior);
    }
    try std.testing.expectEqual(@as(usize, 0), fixture.server.rx().clients.len());
    // Four genuine positives fill the first teardown copy. Saturate SQ before
    // destruction so the first exact-cancel enqueue must refuse and retry only
    // after submitting/reaping, with all queued operation storage still alive.
    fixture.server.config.cqe_batch = accepted.len;
    var queued_nops: usize = 0;
    while (true) {
        _ = fixture.server.rx().ring.inner.nop(try ringlane.encodeUserData(.other, .{ .slot = 0, .gen = 0 })) catch |err| switch (err) {
            error.SubmissionQueueFull => break,
        };
        queued_nops += 1;
    }
    try std.testing.expect(queued_nops != 0);
    std.debug.print("ordinary-stop ACCEPT custody: multishot_positive_batch={d}; pending_nops={d}; SQ full before exact cancel\n", .{ count, queued_nops });
    var run = std.atomic.Value(bool).init(true);
    fixture.server.requestStop(&run);
    fixture.server.runLoopResilient(&run);
    fixture.destroyServer();
    for (accepted, cookies) |fd, cookie| try std.testing.expect((try stoppedAcceptSocketCookieForTest(fd)) != cookie);
    for (peers, peer_cookies) |fd, cookie| try std.testing.expectEqual(@as(?u64, cookie), try stoppedAcceptSocketCookieForTest(fd));
    try std.testing.expectEqual(@as(?u64, fixture.peer_cookie), try stoppedAcceptSocketCookieForTest(fixture.peer));
}

const RemoteHostNotifyFixtureForTest = struct {
    server: *Server,
    pair: *SessionReplayTestPair,
    link: ?*secured_s2s_link.SecuredLink,
    peer: client_model.ClientId,
    observer: client_model.ClientId,
    negative: client_model.ClientId,

    fn create() !@This() {
        return createWithAccountServices(null);
    }

    fn createWithAccountServices(services: ?*services_mod.Services) !@This() {
        return createWithAccountPolicy(services, null);
    }

    fn createWithAccountPolicy(services: ?*services_mod.Services, registry: ?oper_mod.OperRegistry) !@This() {
        return createWithPolicyShards(services, registry, 1);
    }

    fn createForShards(shards: u16) !@This() {
        return createWithPolicyShards(null, null, shards);
    }

    fn createWithPolicyShards(services: ?*services_mod.Services, registry: ?oper_mod.OperRegistry, shards: u16) !@This() {
        const a = std.testing.allocator;
        const pair = try a.create(SessionReplayTestPair);
        errdefer a.destroy(pair);
        pair.* = try SessionReplayTestPair.init(a);
        pair.rebindIdentities();
        errdefer pair.deinit();
        const core = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .num_shards = shards, .account_services = services, .oper_registry = registry, .node_identity = &pair.ida, .node_id = pair.ida.shortId(), .server_name = "replay-a.test", .crypto_io = std.testing.io });
        errdefer {
            core.deinit();
            a.destroy(core);
        }
        server_mod.current_reactor = &core.reactors[0];
        const peer = try core.rx().clients.alloc(ConnState.init(-1));
        const peer_conn = core.connFor(peer).?;
        peer_conn.token = try tokenFromId(peer);
        peer_conn.overflow_allocator = a;
        peer_conn.test_sendq_capture = true;
        const observer = try addTestLocalClient(core, "HostObserver", null);
        const observer_conn = core.connFor(observer).?;
        observer_conn.session.restore(.{ .nick = "HostObserver", .username = "observer", .realname = "Observer" });
        core.applyAcceptedAddress(observer_conn, .{ .ipv4 = .{ 127, 0, 0, 1 } });
        observer_conn.session.addCap(.chghost);
        observer_conn.test_sendq_capture = true;
        const negative = try addTestLocalClient(core, "NoHostCap", null);
        const negative_conn = core.connFor(negative).?;
        negative_conn.session.restore(.{ .nick = "NoHostCap", .username = "negative", .realname = "Cap negative" });
        core.applyAcceptedAddress(negative_conn, .{ .ipv4 = .{ 127, 0, 0, 1 } });
        negative_conn.test_sendq_capture = true;
        // Move a genuine established endpoint into the daemon's owned heap
        // slot. Replace the pair's moved handle with a valid empty initiator so
        // existing pair destruction never frees an endpoint owned by Core.
        const owned = try a.create(secured_s2s_link.SecuredLink);
        errdefer a.destroy(owned);
        const empty = try secured_s2s_link.SecuredLink.init(.{ .allocator = a, .role = .initiator, .identity = &pair.ida, .local_prekey = pair.a.local_prekey, .cfg = pair.a.cfg, .rng = std.testing.io, .server_name = "retired-handle.test" });
        owned.* = pair.a;
        pair.a = empty;
        SessionReplayTestPair.rebindLinkIdentity(owned, &pair.ida);
        owned.setLocalNickResolver(core.localNickResolver());
        owned.setResidenceVerifier(core.residenceVerifier());
        owned.setSessionTokenResolver(core.sessionTokenResolver());
        owned.setSessionTokenNickAuthorizer(core.sessionTokenNickAuthorizer());
        owned.setMembershipIdentityPreparer(core.remoteMembershipIdentityPreparerFor(peer_conn, owned));
        peer_conn.s2s_secured = owned;
        peer_conn.s2s_semantic_admission = peer_conn.token;
        return .{ .server = core, .pair = pair, .link = owned, .peer = peer, .observer = observer, .negative = negative };
    }

    fn deinit(self: *@This()) void {
        server_mod.current_reactor = &self.server.reactors[0];
        self.server.deinit();
        std.testing.allocator.destroy(self.server);
        self.pair.deinit();
        std.testing.allocator.destroy(self.pair);
    }

    pub fn deliver(self: *@This(), channel: []const u8, host: []const u8, hlc: u64) !void {
        try self.pair.b.sendMembership(channel, "RemoteHost", 0, hlc, true, .{ .username = "remote", .realname = "Remote subject", .host = host }, "");
        try self.drivePending();
    }

    fn drivePending(self: *@This()) !void {
        self.server.world.lockWrite();
        defer self.server.world.unlockWrite();
        const peer = self.server.connFor(self.peer).?;
        const link = self.link orelse return error.PeerAlreadyClosed;
        self.server.driveS2sSecured(peer, link, self.pair.b.outbound());
        self.pair.b.clearOutbound();
        if (peer.closing) return error.AuthenticatedMembershipRejected;
    }

    fn queuePresence(self: *@This(), host: []const u8, revision: u64) !void {
        const now = self.server.guestNowMs();
        var wire: [mesh_presence_v2.max_wire_len]u8 = undefined;
        const signed = try mesh_presence_v2.encode(.{
            .operation = .present,
            .origin = self.pair.idb.sign_kp.public_key,
            .guest = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 19 }),
            .revision = revision,
            .routing_class = .true_guest,
            .class_revision = 1,
            .claim_hlc = 1,
            .claim_revision = 1,
            .issued_ms = now,
            .expires_ms = now + 60_000,
            .nick = "RemoteHost",
            .username = "remote",
            .host = host,
            .realname = "Remote subject",
            .server = "replay-b.test",
            .description = "test origin",
        }, &self.pair.idb.sign_kp, &wire);
        try std.testing.expect(try self.pair.b.forwardGuestPresence(signed));
    }

    fn observerClient(self: *@This(), nick: []const u8) !client_model.ClientId {
        const id = try addUnregisteredBindingClientForTest(self.server);
        const conn = self.server.connFor(id).?;
        conn.test_sendq_capture = true;
        conn.session.addCap(.chghost);
        self.server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 127, 0, 0, 1 } });
        try registerBindingClientForTest(self.server, id, nick);
        return id;
    }

    fn whois(self: *@This(), id: client_model.ClientId) !void {
        self.server.world.lockWrite();
        defer self.server.world.unlockWrite();
        try self.server.processLiveLine(id, self.server.connFor(id).?, "WHOIS RemoteHost");
    }

    fn join(self: *@This(), id: client_model.ClientId, channel: []const u8) !void {
        var command: [256]u8 = undefined;
        self.server.world.lockWrite();
        defer self.server.world.unlockWrite();
        try self.server.processLiveLine(id, self.server.connFor(id).?, try std.fmt.bufPrint(&command, "JOIN {s}", .{channel}));
    }
};

test "remote CHGHOST prepared Core dedups overlapping channels after drain and funds later audience" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#host-one", "old.public", 100);
    try f.deliver("#host-two", "old.public", 101);
    try f.join(f.observer, "#host-one");
    try f.join(f.observer, "#host-two");
    try f.join(f.negative, "#host-one");
    const observer = f.server.connFor(f.observer).?;
    const negative = f.server.connFor(f.negative).?;
    resetTestSendQ(observer);
    resetTestSendQ(negative);
    const late = try f.observerClient("LateOldHostObserver");
    const late_conn = f.server.connFor(late).?;
    try f.whois(late);
    try std.testing.expect(std.mem.indexOf(u8, late_conn.send_buf[0..late_conn.send_len], " remote old.public ") != null);
    resetTestSendQ(late_conn);
    const expected = ":RemoteHost!remote@old.public CHGHOST remote new.public\r\n";
    try f.deliver("#host-one", "new.public", 200);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer.send_buf[0..observer.send_len], expected));
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, negative.send_buf[0..negative.send_len], " CHGHOST "));
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expectEqual(@as(usize, 0), late_conn.send_len);
    // WHOIS published NEW to this separate observer before it joined. A
    // nick-only NAMES later cannot invent an OLD prefix for either observer.
    const already_new = try f.observerClient("AlreadyNewHostObserver");
    const new_conn = f.server.connFor(already_new).?;
    try f.whois(already_new);
    try std.testing.expect(std.mem.indexOf(u8, new_conn.send_buf[0..new_conn.send_len], " remote new.public ") != null);
    try f.join(late, "#host-two");
    try f.join(already_new, "#host-two");
    resetTestSendQ(late_conn);
    resetTestSendQ(new_conn);
    // Same NEW on a different row is the late OLD observer's missing edge.
    // The first audience and the already-NEW observer must not receive it.
    try f.deliver("#host-two", "new.public", 201);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer.send_buf[0..observer.send_len], expected));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, late_conn.send_buf[0..late_conn.send_len], expected));
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, new_conn.send_buf[0..new_conn.send_len], " CHGHOST "));
    try f.deliver("#host-one", "old.public", 199);
    try f.deliver("#host-two", "new.public", 202);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer.send_buf[0..observer.send_len], " CHGHOST "));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, late_conn.send_buf[0..late_conn.send_len], " CHGHOST "));
    {
        f.server.world.lockWrite();
        defer f.server.world.unlockWrite();
        try std.testing.expectEqualStrings("new.public", f.server.findRemoteWhois("RemoteHost").?.host);
        // Drained presentation metadata now has mandatory RPS1 carry. The
        // separate typed notification/departure custody guards remain below.
        try std.testing.expect(f.server.upgradeContinuityBlockerLocked() == null);
    }
}

test "remote CHGHOST anonymous observer pressure retains exact custody after real peer teardown" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#host-pressure", "old.public", 100);
    try f.join(f.observer, "#host-pressure");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    observer.sendq_cap = 1;
    observer.send_buf[0] = 'X';
    observer.send_len = 1;
    try f.deliver("#host-pressure", "new.public", 200);
    try std.testing.expect(observer.session.account() == null);
    try std.testing.expectEqual(@as(usize, 1), f.server.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(f.observer)));
    try std.testing.expect(!observer.closing);
    {
        f.server.world.lockWrite();
        defer f.server.world.unlockWrite();
        try f.server.closeConn(f.server.connFor(f.peer).?.token, "host notification peer teardown");
        try std.testing.expect(f.server.connFor(f.peer) == null);
        f.link = null;
        try std.testing.expect(f.server.hasUnmappableAttachmentCustody());
        try std.testing.expect(f.server.upgradeContinuityBlockerLocked() != null);
    }
    // One ADS head plus one independently Core-owned departure record.
    try std.testing.expectEqual(@as(usize, 2), f.server.pendingRemoteHostRecordCount());
    try std.testing.expect(!observer.closing);
    resetTestSendQ(observer);
    observer.sendq_cap = default_sendq_cap;
    {
        f.server.world.lockWrite();
        defer f.server.world.unlockWrite();
        f.server.drainAttachmentSpoolForCurrentReactor();
        try std.testing.expectEqual(@as(usize, 1), f.server.pendingRemoteHostRecordCount());
        try std.testing.expectEqualStrings(":RemoteHost!remote@old.public CHGHOST remote new.public\r\n", observer.send_buf[0..observer.send_len]);
        try std.testing.expect(!observer.closing);
        // The second ordinary maintenance turn commits the next physical head.
        f.server.drainAttachmentSpoolForCurrentReactor();
    }
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public CHGHOST remote new.public\r\n" ++ ":RemoteHost!remote@new.public QUIT :replay-a.test replay-b.test\r\n", observer.send_buf[0..observer.send_len]);
    try std.testing.expect(!observer.closing);
}

test "remote CHGHOST prepared Core allocation failure leaves roster projection output and custody unchanged" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#host-oom", "old.public", 100);
    try f.join(f.observer, "#host-oom");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    const a = std.testing.allocator;
    const initial_projection_count = f.server.remote_visible_identities.count();
    try std.testing.expect(initial_projection_count != 0);
    var successes: usize = 0;
    var failures: usize = 0;
    for (0..256) |index| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
        f.server.world.lockWrite();
        const result = blk: {
            defer f.server.world.unlockWrite();
            f.server.allocator = failing.allocator();
            f.server.attachment_delivery_spool.allocator = failing.allocator();
            defer {
                f.server.allocator = a;
                f.server.attachment_delivery_spool.allocator = a;
            }
            break :blk f.link.?.inner.?.peer.routes.applyMembershipWithPreparer("#host-oom", "RemoteHost", f.pair.idb.shortId(), 0, 200, true, .{ .username = "remote", .realname = "Remote subject", .host = "new.public" }, 200, f.server.remoteMembershipIdentityPreparer());
        };
        if (result) |_| {
            successes += 1;
            try std.testing.expect(!failing.has_induced_failure);
            break;
        } else |err| {
            try std.testing.expectEqual(error.MembershipPreparePending, err);
            try std.testing.expect(failing.has_induced_failure);
            failures += 1;
            try std.testing.expectEqualStrings("old.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
            try std.testing.expectEqual(initial_projection_count, f.server.remote_visible_identities.count());
            const unchanged = f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" }).?;
            try std.testing.expect(unchanged.visible.equal("remote", "old.public"));
            try std.testing.expect(unchanged.frontiers.get(monitorIdFromClient(f.observer)).?.equal("remote", "old.public"));
            try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
            try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
            try std.testing.expectEqual(@as(usize, 0), observer.send_len);
        }
    }
    try std.testing.expect(failures != 0);
    try std.testing.expectEqual(@as(usize, 1), successes);
    try std.testing.expectEqualStrings("new.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public CHGHOST remote new.public\r\n", observer.send_buf[0..observer.send_len]);
}

test "remote CHGHOST prior authenticated signed presence in same receive batch preserves observer OLD" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#host-presence", "old.public", 100);
    try f.join(f.observer, "#host-presence");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    try std.testing.expect(f.pair.b.supportsGuestPresence());
    const now = f.server.guestNowMs();
    var wire: [mesh_presence_v2.max_wire_len]u8 = undefined;
    const signed = try mesh_presence_v2.encode(.{
        .operation = .present,
        .origin = f.pair.idb.sign_kp.public_key,
        .guest = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 19 }),
        .revision = 1,
        .routing_class = .true_guest,
        .class_revision = 1,
        .claim_hlc = 1,
        .claim_revision = 1,
        .issued_ms = now,
        .expires_ms = now + 60_000,
        .nick = "RemoteHost",
        .username = "remote",
        .host = "new.public",
        .realname = "Remote subject",
        .server = "replay-b.test",
        .description = "test origin",
    }, &f.pair.idb.sign_kp, &wire);
    try std.testing.expect(try f.pair.b.forwardGuestPresence(signed));
    // deliver appends the authenticated roster record to the SAME accumulated
    // outer wire image and drives Core once: no poll/flush ordering assumption.
    try f.deliver("#host-presence", "new.public", 200);
    const winner = f.server.liveOrdinaryGuest("RemoteHost") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("new.public", winner.host);
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public CHGHOST remote new.public\r\n", observer.send_buf[0..observer.send_len]);
    try std.testing.expectEqualStrings("new.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
    try std.testing.expectEqual(@as(usize, 0), f.link.?.inner.?.peer.guest_presence.items.len);
    // A same-origin roster proposal arriving ahead of signed presence is
    // retained unpublished, without rewriting the accepted signed winner.
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    _ = try f.link.?.inner.?.peer.routes.applyMembershipWithPreparer("#host-presence", "RemoteHost", f.pair.idb.shortId(), 0, 201, true, .{ .username = "remote", .realname = "Remote subject", .host = "later.public" }, 201, f.server.remoteMembershipIdentityPreparer());
    try std.testing.expectEqualStrings("later.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
    try std.testing.expectEqualStrings("new.public", f.server.liveOrdinaryGuest("RemoteHost").?.host);
    const projection = f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" }).?;
    try std.testing.expect(projection.visible.equal("remote", "new.public"));
    try std.testing.expect(projection.pending_public.equal("remote", "later.public"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer.send_buf[0..observer.send_len], " CHGHOST "));
}

test "remote CHGHOST expired presentation retires independently from retained physical output" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#host-expire", "old.public", 100);
    try f.join(f.observer, "#host-expire");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    observer.sendq_cap = 1;
    observer.send_buf[0] = 'X';
    observer.send_len = 1;
    try f.deliver("#host-expire", "new.public", 200);
    const key = RemoteVisibleKey{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" };
    const last_seen = f.server.remote_visible_identities.get(key).?.last_roster_seen_ms;
    {
        f.server.world.lockWrite();
        defer f.server.world.unlockWrite();
        try f.server.closeConn(f.server.connFor(f.peer).?.token, "expiry peer teardown");
        f.link = null;
        f.server.pruneExpiredRemoteVisibleIdentities(last_seen);
        f.server.pruneExpiredRemoteVisibleIdentities(last_seen + stale_member_ttl_ms - 1);
        try std.testing.expect(f.server.remote_visible_identities.contains(key));
        f.server.pruneExpiredRemoteVisibleIdentities(last_seen + stale_member_ttl_ms);
        try std.testing.expect(!f.server.remote_visible_identities.contains(key));
        try std.testing.expectEqual(@as(usize, 2), f.server.pendingRemoteHostRecordCount());
        try std.testing.expect(f.server.upgradeContinuityBlockerLocked() != null);
    }
    resetTestSendQ(observer);
    observer.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    f.server.drainAttachmentSpoolForCurrentReactor();
    try std.testing.expectEqual(@as(usize, 1), f.server.pendingRemoteHostRecordCount());
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public CHGHOST remote new.public\r\n", observer.send_buf[0..observer.send_len]);
    try std.testing.expect(!observer.closing);
    f.server.drainAttachmentSpoolForCurrentReactor();
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public CHGHOST remote new.public\r\n" ++ ":RemoteHost!remote@new.public QUIT :replay-a.test replay-b.test\r\n", observer.send_buf[0..observer.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
}

test "remote CHGHOST physical retirement removes only exact host records and never transfers them" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#host-retire", "old.public", 100);
    try f.join(f.observer, "#host-retire");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    observer.sendq_cap = 1;
    observer.send_buf[0] = 'X';
    observer.send_len = 1;
    try f.deliver("#host-retire", "new.public", 200);
    const physical = monitorIdFromClient(f.observer);
    const other_physical = monitorIdFromClient(f.negative);
    const chat_event: attachment_delivery_spool.EventId = @splat(0x41);
    const other_event: attachment_delivery_spool.EventId = @splat(0x42);
    {
        lockSpin(&f.server.attachment_delivery_mu);
        defer f.server.attachment_delivery_mu.unlock();
        _ = try f.server.attachment_delivery_spool.reserveBatch(&.{
            .{ .client = physical, .event_id = chat_event, .bytes = "chat\r\n" },
            .{ .client = other_physical, .event_id = other_event, .bytes = "other\r\n" },
        });
    }
    try std.testing.expectError(error.PendingPhysicalCustody, f.server.transferAttachmentDeliveries(physical, other_physical));
    try std.testing.expectEqual(@as(usize, 3), f.server.attachment_delivery_spool.len());
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    f.server.forgetRemoteIdentityRecipient(physical);
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
    try std.testing.expectEqual(@as(usize, 2), f.server.attachment_delivery_spool.len());
    try std.testing.expect(f.server.attachment_delivery_spool.contains(physical, chat_event));
    try std.testing.expect(f.server.attachment_delivery_spool.contains(other_physical, other_event));
    const projection = f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" }).?;
    try std.testing.expect(!projection.frontiers.contains(physical));
    // The existing reusable-session transfer can retry after physical-only
    // custody is gone; the unrelated CHAT bodies remain byte-exact.
    _ = try f.server.transferAttachmentDeliveries(physical, other_physical);
    try std.testing.expect(f.server.attachment_delivery_spool.contains(other_physical, chat_event));
    try std.testing.expect(f.server.attachment_delivery_spool.contains(other_physical, other_event));
}

test "remote CHGHOST old sender roster before signed presence reconciles coalesced and later catchup" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]bool{ false, true }) |coalesced| {
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        try f.deliver("#old-order", "old.public", 100);
        try f.join(f.observer, "#old-order");
        try f.queuePresence("old.public", 1);
        try f.drivePending();
        const observer = f.server.connFor(f.observer).?;
        resetTestSendQ(observer);
        try f.pair.b.sendMembership("#old-order", "RemoteHost", 0, 200, true, .{ .username = "remote", .realname = "Remote subject", .host = "new.public" }, "");
        const key = RemoteVisibleKey{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" };
        if (!coalesced) {
            try f.drivePending();
            const projection = f.server.remote_visible_identities.get(key).?;
            try std.testing.expect(projection.visible.equal("remote", "old.public"));
            try std.testing.expect(projection.pending_public.equal("remote", "new.public"));
            try std.testing.expectEqualStrings("old.public", f.server.liveOrdinaryGuest("RemoteHost").?.host);
            try std.testing.expectEqual(@as(usize, 0), observer.send_len);
            try std.testing.expect(!f.link.?.membershipDispatchPaused());
        }
        try f.queuePresence("new.public", 2);
        try f.drivePending();
        const projection = f.server.remote_visible_identities.get(key).?;
        try std.testing.expect(projection.visible.equal("remote", "new.public"));
        try std.testing.expectEqual(@as(usize, 0), projection.pending_channel.len);
        try std.testing.expectEqual(@as(usize, 0), projection.pending_public.host.len);
        try std.testing.expectEqualStrings("new.public", f.server.liveOrdinaryGuest("RemoteHost").?.host);
        try std.testing.expectEqualStrings(":RemoteHost!remote@old.public CHGHOST remote new.public\r\n", observer.send_buf[0..observer.send_len]);
        try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
    }
}

test "remote CHGHOST refused preparation retains authenticated proposal and timer retries before peer teardown" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#prepare-pressure", "old.public", 100);
    try f.join(f.observer, "#prepare-pressure");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    const config = f.server.attachment_delivery_spool.config;
    f.server.attachment_delivery_spool.config.max_total_bytes = 1;
    try f.deliver("#prepare-pressure", "new.public", 200);
    try std.testing.expect(f.link.?.membershipDispatchPaused());
    try std.testing.expect(f.link.?.inner.?.peer.pending_membership_len != 0 or f.link.?.inner.?.peer.deferred_membership_paused);
    try std.testing.expectEqualStrings("old.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
    try std.testing.expectEqual(@as(usize, 0), observer.send_len);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expectError(error.PendingMembership, f.link.?.exportOuterChecked());
    try std.testing.expect(f.link.?.snapshotInner() == null);
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    const peer = f.server.connFor(f.peer).?;
    const retained = f.link.?;
    try std.testing.expectError(error.PendingMembership, f.server.closeConn(peer.token, "pending proposal peer teardown"));
    try std.testing.expect(f.server.connFor(f.peer) == peer);
    try std.testing.expect(peer.mesh_ingress_close_pending);
    try std.testing.expect(!peer.closing);
    try std.testing.expect(retained.membershipDispatchPaused());
    f.server.attachment_delivery_spool.config = config;
    // The exact owner maintenance retry works with NO new socket/client bytes.
    f.server.retryPendingRemoteMemberships();
    try std.testing.expect(f.server.connFor(f.peer) == null);
    f.link = null;
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public CHGHOST remote new.public\r\n" ++ ":RemoteHost!remote@new.public QUIT :replay-a.test replay-b.test\r\n", observer.send_buf[0..observer.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
}

test "remote CHGHOST terminal Server shutdown aborts only unaccepted ingress after exact transport closure" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    var destroyed = false;
    defer if (!destroyed) f.deinit();
    try f.deliver("#terminal-custody", "old.public", 100);
    try f.join(f.observer, "#terminal-custody");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    observer.sendq_cap = 1;
    observer.send_buf[0] = 'X';
    observer.send_len = 1;
    try f.deliver("#terminal-custody", "accepted.public", 200);
    try std.testing.expectEqual(@as(usize, 1), f.server.pendingRemoteHostRecordCount());
    // Fill remaining credit without violating the immutable-capacity
    // invariant of an already populated spool.
    f.server.attachment_delivery_spool.config.max_total_bytes = f.server.attachment_delivery_spool.totalBytes();
    try f.deliver("#terminal-custody", "unaccepted.public", 300);
    try std.testing.expect(f.link.?.membershipDispatchPaused());
    try std.testing.expectEqualStrings("accepted.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
    try std.testing.expectEqual(@as(usize, 1), f.server.attachment_delivery_spool.len());
    try std.testing.expectEqual(@as(usize, 1), f.server.pendingRemoteHostRecordCount());
    try std.testing.expectError(error.PendingMembership, f.link.?.exportOuterChecked());
    var peer_sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &peer_sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(peer_sockets[1]);
    f.server.connFor(f.peer).?.fd = peer_sockets[0];
    const peer_cookie = (try stoppedAcceptSocketCookieForTest(peer_sockets[0])).?;
    const peer_other_cookie = (try stoppedAcceptSocketCookieForTest(peer_sockets[1])).?;
    var observer_sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &observer_sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(observer_sockets[1]);
    observer.fd = observer_sockets[0];
    const observer_cookie = (try stoppedAcceptSocketCookieForTest(observer_sockets[0])).?;
    const observer_other_cookie = (try stoppedAcceptSocketCookieForTest(observer_sockets[1])).?;
    // No peer-close shortcut is allowed while the observer remains alive.
    {
        f.server.world.lockWrite();
        defer f.server.world.unlockWrite();
        try std.testing.expectError(error.PendingMembership, f.server.closeConn(f.server.connFor(f.peer).?.token, "retain before terminal shutdown"));
        try std.testing.expectEqual(@as(?u64, peer_cookie), try stoppedAcceptSocketCookieForTest(peer_sockets[0]));
        try std.testing.expectEqual(@as(?u64, observer_cookie), try stoppedAcceptSocketCookieForTest(observer_sockets[0]));
    }
    // The explicit terminal destructor joins/stops transports, aborts the
    // unaccepted original, closes EVERY physical recipient, then frees ADS1.
    f.deinit();
    destroyed = true;
    try std.testing.expect((try stoppedAcceptSocketCookieForTest(peer_sockets[0])) != peer_cookie);
    try std.testing.expect((try stoppedAcceptSocketCookieForTest(observer_sockets[0])) != observer_cookie);
    try std.testing.expectEqual(@as(?u64, peer_other_cookie), try stoppedAcceptSocketCookieForTest(peer_sockets[1]));
    try std.testing.expectEqual(@as(?u64, observer_other_cookie), try stoppedAcceptSocketCookieForTest(observer_sockets[1]));
}

test "remote CHGHOST peer split funding refusal retries exact CAP FIFO without closing observer" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]bool{ false, true }) |batch_cap| {
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        try f.deliver("#split-funding", "old.public", 100);
        try f.join(f.observer, "#split-funding");
        const observer = f.server.connFor(f.observer).?;
        if (batch_cap) observer.session.addCap(.batch);
        resetTestSendQ(observer);
        observer.sendq_cap = 1;
        observer.send_buf[0] = 'X';
        observer.send_len = 1;
        try f.deliver("#split-funding", "new.public", 200);
        const config = f.server.attachment_delivery_spool.config;
        f.server.attachment_delivery_spool.config.max_total_bytes = f.server.attachment_delivery_spool.totalBytes();
        const barrier_budget = f.server.remote_departure_barrier_limit;
        f.server.remote_departure_barrier_limit = 0;
        f.server.world.lockWrite();
        {
            defer f.server.world.unlockWrite();
            const peer = f.server.connFor(f.peer).?;
            try std.testing.expectError(error.CapacityExceeded, f.server.closeConn(peer.token, "split reserve refusal"));
            try std.testing.expect(f.server.connFor(f.peer) == peer);
            try std.testing.expect(peer.s2s_transport_down);
            try std.testing.expect(peer.s2s_close_retry);
            try std.testing.expect(!peer.isActiveMeshPeer());
            try std.testing.expect(!peer.stats_s2s_tcp_counted);
            try std.testing.expect(!peer.s2s_established_counted);
            try std.testing.expectEqualStrings("new.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
            try std.testing.expectEqual(@as(usize, 1), f.server.attachment_delivery_spool.len());
            // No partially accepted image/barrier/event keys on funding refusal.
            try std.testing.expectEqual(@as(usize, 1), f.server.pendingRemoteHostRecordCount());
            try std.testing.expect(observer.output_barrier_server == null);
            try std.testing.expect(f.server.remote_departures == null);
            try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.outputBarrierCount());
            try std.testing.expect(!observer.closing);
        }
        f.server.attachment_delivery_spool.config = config;
        f.server.remote_departure_barrier_limit = barrier_budget;
        resetTestSendQ(observer);
        observer.sendq_cap = default_sendq_cap;
        f.server.world.lockWrite();
        {
            defer f.server.world.unlockWrite();
            f.server.retryPreparedPeerCloses();
            try std.testing.expect(f.server.connFor(f.peer) == null);
            f.link = null;
            f.server.drainAttachmentSpoolForCurrentReactorDeep();
        }
        const output = observer.send_buf[0..observer.send_len];
        const host_line = ":RemoteHost!remote@old.public CHGHOST remote new.public\r\n";
        try std.testing.expect(std.mem.startsWith(u8, output, host_line));
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, " CHGHOST "));
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, " QUIT :replay-a.test replay-b.test\r\n"));
        try std.testing.expectEqual(@as(usize, if (batch_cap) 2 else 0), std.mem.count(u8, output, " BATCH "));
        try std.testing.expectEqual(@as(usize, if (batch_cap) 1 else 0), std.mem.count(u8, output, "@batch="));
        try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
        try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
        try std.testing.expect(!observer.closing);
    }
}

test "remote CHGHOST different signed visible owner terminally refuses retained roster proposal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#owner-conflict", "old.public", 100);
    try f.join(f.observer, "#owner-conflict");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    var other = try node_identity.fromSeed(@splat(0x6C), "session-replay-test");
    defer other.deinit();
    const now = f.server.guestNowMs();
    var wire: [mesh_presence_v2.max_wire_len]u8 = undefined;
    const original = try mesh_presence_v2.encode(.{
        .operation = .present,
        .origin = other.sign_kp.public_key,
        .guest = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 31 }),
        .revision = 1,
        .routing_class = .true_guest,
        .class_revision = 1,
        .claim_hlc = 1,
        .claim_revision = 1,
        .issued_ms = now,
        .expires_ms = now + 60_000,
        .nick = "RemoteHost",
        .username = "other",
        .host = "other.public",
        .realname = "Different origin",
        .server = "third.test",
        .description = "actual signed winner",
    }, &other.sign_kp, &wire);
    {
        f.server.world.lockWrite();
        defer f.server.world.unlockWrite();
        const roots = try f.server.presenceApprovalRoots(other.sign_kp.public_key);
        defer std.testing.allocator.free(roots);
        const auth = try f.server.ensureGuestAuthority();
        _ = try auth.admit(original, roots, now, other.shortId(), false);
    }
    try f.deliver("#owner-conflict", "new.public", 200);
    try std.testing.expect(f.link.?.membershipProvenanceConflict());
    try std.testing.expect(f.link.?.membershipDispatchPaused());
    try std.testing.expectEqualStrings("old.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
    try std.testing.expectEqual(@as(usize, 0), observer.send_len);
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    f.server.retryPendingRemoteMemberships();
    try std.testing.expect(f.server.connFor(f.peer) == null);
    f.link = null;
    const winner = f.server.liveOrdinaryGuest("RemoteHost").?;
    try std.testing.expectEqualSlices(u8, &other.sign_kp.public_key, &winner.origin);
    try std.testing.expectEqualStrings("other.public", winner.host);
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, observer.send_buf[0..observer.send_len], " CHGHOST "));
    try std.testing.expect(!observer.closing);
}

test "remote CHGHOST prepared split allocation cuts and abort preserve prior accepted host custody" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#split-oom", "old.public", 100);
    try f.join(f.observer, "#split-oom");
    const observer = f.server.connFor(f.observer).?;
    observer.session.addCap(.batch);
    resetTestSendQ(observer);
    observer.sendq_cap = 1;
    observer.send_buf[0] = 'X';
    observer.send_len = 1;
    try f.deliver("#split-oom", "new.public", 200);
    const a = std.testing.allocator;
    const before = try f.server.attachment_delivery_spool.encodeCheckpoint(a);
    defer a.free(before);
    var failed: usize = 0;
    var succeeded = false;
    for (0..256) |index| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
        f.server.world.lockWrite();
        const attempt: anyerror!void = blk: {
            defer f.server.world.unlockWrite();
            f.server.allocator = failing.allocator();
            f.server.attachment_delivery_spool.allocator = failing.allocator();
            defer {
                f.server.allocator = a;
                f.server.attachment_delivery_spool.allocator = a;
            }
            var prepared = f.server.prepareRemotePeerDeparture(f.server.connFor(f.peer).?) catch |err| break :blk err;
            prepared.deinit();
            break :blk {};
        };
        if (attempt) |_| {
            try std.testing.expect(!failing.has_induced_failure);
            succeeded = true;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            failed += 1;
        }
        const after = try f.server.attachment_delivery_spool.encodeCheckpoint(a);
        defer a.free(after);
        try std.testing.expectEqualSlices(u8, before, after);
        try std.testing.expectEqual(@as(usize, 1), f.server.pendingRemoteHostRecordCount());
        try std.testing.expectEqualStrings("new.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
        try std.testing.expectEqual(@as(usize, 1), observer.send_len);
        try std.testing.expectEqual(@as(u8, 'X'), observer.send_buf[0]);
        try std.testing.expect(!observer.closing);
        if (succeeded) break;
    }
    try std.testing.expect(failed != 0);
    try std.testing.expect(succeeded);
}

// Append-only private candidate. Requires the paired wave-22 server fixture.
// Real kernel CQE, not a synthesized RecvEvent; copy recv fallback only.
test "mesh paused receive retains actual copy CQE until owner retry" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#lease-copy", "old.public", 100);
    try f.join(f.observer, "#lease-copy");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    const peer = f.server.connFor(f.peer).?;
    peer.fd = sockets[0];
    const config = f.server.attachment_delivery_spool.config;
    f.server.attachment_delivery_spool.config.max_total_bytes = 1;
    // Queue an actual recv before the host update enters the paused state.
    // This fixture uses the default non-multishot ring, hence copy ownership.
    try std.testing.expect(!f.server.rx().ring.features.multishot_recv);
    try f.server.armRecv(peer);
    try std.testing.expect(peer.recv_armed);
    _ = try f.server.rx().ring.submit();
    // Seal in wire order; feed the first record directly while the later record
    // is already completing on the socket.
    try f.pair.b.sendMembership("#lease-copy", "RemoteHost", 0, 200, true, .{ .username = "remote", .realname = "Remote subject", .host = "middle.public" }, "");
    const middle = try std.testing.allocator.dupe(u8, f.pair.b.outbound());
    defer std.testing.allocator.free(middle);
    f.pair.b.clearOutbound();
    try f.pair.b.sendMembership("#lease-copy", "RemoteHost", 0, 300, true, .{ .username = "remote", .realname = "Remote subject", .host = "last.public" }, "");
    const later = try std.testing.allocator.dupe(u8, f.pair.b.outbound());
    defer std.testing.allocator.free(later);
    f.pair.b.clearOutbound();
    try writeAllFd(sockets[1], later);
    // Refuse the preceding proposal before consuming its kernel completion.
    f.server.world.lockWrite();
    f.server.driveS2sSecured(peer, f.link.?, middle);
    f.server.world.unlockWrite();
    try std.testing.expect(f.link.?.membershipDispatchPaused());
    const Observed = struct {
        handler: CompletionHandler,
        token: ringlane.FdToken,
        copy_recv: usize = 0,
        pub fn onCompletion(self: *@This(), c: ringlane.Completion) void {
            switch (c) {
                .recv => |event| if (ringTokenEql(event.token, self.token) and event.res > 0) {
                    if (event.buffer_id == null) self.copy_recv += 1;
                },
                else => {},
            }
            self.handler.onCompletion(c);
        }
    };
    var observed = Observed{ .handler = .{ .server = f.server }, .token = peer.token };
    var completions: [16]reactor_backend.CompletionBuffer = undefined;
    for (0..2000) |_| {
        _ = try f.server.rx().ring.submit();
        _ = try f.server.rx().ring.reapCompletions(&completions, 0, &observed);
        if (observed.handler.err) |err| return err;
        if (observed.copy_recv != 0) break;
    }
    try std.testing.expectEqual(@as(usize, 1), observed.copy_recv);
    try std.testing.expectEqual(later.len, peer.mesh_held_copy_len);
    try std.testing.expectEqualSlices(u8, later, peer.recv_buf[0..later.len]);
    try std.testing.expect(!peer.recv_armed);
    try f.server.armRecv(peer);
    try std.testing.expect(!peer.recv_armed);
    f.server.attachment_delivery_spool.config = config;
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    f.server.retryPendingRemoteMemberships();
    try std.testing.expectEqual(@as(usize, 0), peer.mesh_held_copy_len);
    try std.testing.expect(!f.link.?.membershipDispatchPaused());
    try std.testing.expectEqualStrings("last.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
}

// Selected-buffer custody at the actual kernel boundary. This directly sets the
// already-paused state to isolate lease ownership; it does not assert a full
// authenticated-link journey or infer BIDs from write order.
test "mesh paused selected receive holds actual distinct BIDs for two socket owners" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    const server = createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .features = .{ .buf_ring = true, .multishot_recv = true } }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    if (!server.rx().ring.hasProvidedGroup() or !server.rx().ring.features.multishot_recv) return error.SkipZigTest;
    var sockets_a: [2]linux.fd_t = undefined;
    var sockets_b: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets_a)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets_a[1]);
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets_b)) != .SUCCESS) {
        closeFd(sockets_a[0]);
        return error.SocketUnavailable;
    }
    defer closeFd(sockets_b[1]);
    const first_id = try server.rx().clients.alloc(ConnState.init(sockets_a[0]));
    const second_id = try server.rx().clients.alloc(ConnState.init(sockets_b[0]));
    const first = server.connFor(first_id).?;
    const second = server.connFor(second_id).?;
    first.token = try tokenFromId(first_id);
    second.token = try tokenFromId(second_id);
    first.overflow_allocator = a;
    second.overflow_allocator = a;
    try server.armRecv(first);
    try server.armRecv(second);
    try std.testing.expect(first.recv_multishot_armed and second.recv_multishot_armed);
    _ = try server.rx().ring.submit();
    first.mesh_recv_pause_active = true;
    second.mesh_recv_pause_active = true;
    try writeAllFd(sockets_a[1], "first-owner");
    try writeAllFd(sockets_b[1], "second-owner");
    const Observed = struct {
        handler: CompletionHandler,
        first: ringlane.FdToken,
        second: ringlane.FdToken,
        first_bid: ?u16 = null,
        second_bid: ?u16 = null,
        unsupported: bool = false,
        pub fn onCompletion(self: *@This(), c: ringlane.Completion) void {
            switch (c) {
                .recv => |event| {
                    if (ringTokenEql(event.token, self.first) or ringTokenEql(event.token, self.second)) {
                        if (LinuxServer.isOptionalIoUringUnsupportedResult(event.res)) self.unsupported = true;
                        if (event.res > 0 and event.buffer_id != null) {
                            if (ringTokenEql(event.token, self.first)) self.first_bid = event.buffer_id else self.second_bid = event.buffer_id;
                        }
                    }
                },
                else => {},
            }
            self.handler.onCompletion(c);
        }
    };
    var observed = Observed{ .handler = .{ .server = server }, .first = first.token, .second = second.token };
    var completions: [16]reactor_backend.CompletionBuffer = undefined;
    for (0..2000) |_| {
        _ = try server.rx().ring.submit();
        _ = try server.rx().ring.reapCompletions(&completions, 0, &observed);
        if (observed.handler.err) |err| return err;
        if (observed.unsupported) return error.SkipZigTest;
        if (observed.first_bid != null and observed.second_bid != null) break;
    }
    const first_bid = observed.first_bid orelse return error.TestUnexpectedResult;
    const second_bid = observed.second_bid orelse return error.TestUnexpectedResult;
    try std.testing.expect(first_bid != second_bid);
    try std.testing.expectEqual(@as(?u16, first_bid), first.mesh_held_recv_head);
    try std.testing.expectEqual(@as(?u16, second_bid), second.mesh_held_recv_head);
    const first_lease = server.rx().held_mesh_recv[first_bid];
    const second_lease = server.rx().held_mesh_recv[second_bid];
    try std.testing.expect(ringTokenEql(first_lease.token.?, first.token));
    try std.testing.expect(ringTokenEql(second_lease.token.?, second.token));
    try std.testing.expectEqualStrings("first-owner", (server.rx().ring.providedSlice(first_bid) orelse return error.TestUnexpectedResult)[0..first_lease.len]);
    try std.testing.expectEqualStrings("second-owner", (server.rx().ring.providedSlice(second_bid) orelse return error.TestUnexpectedResult)[0..second_lease.len]);
    try std.testing.expect(!first_lease.staged and !second_lease.staged);
}

test "mesh paused receive cancellation retries after actual SQ full" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    const server = createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 16 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    const id = try server.rx().clients.alloc(ConnState.init(sockets[0]));
    const conn = server.connFor(id).?;
    conn.token = try tokenFromId(id);
    conn.overflow_allocator = a;
    try server.armRecv(conn);
    try std.testing.expect(conn.recv_armed);
    _ = try server.rx().ring.submit();
    conn.mesh_recv_pause_active = true;
    var timeout = linux.kernel_timespec{ .sec = 60, .nsec = 0 };
    var full = false;
    for (0..4096) |_| {
        server.rx().ring.submitTimeout(timer_token, &timeout) catch |err| switch (err) {
            error.SubmissionQueueFull => {
                full = true;
                break;
            },
            else => return err,
        };
    }
    try std.testing.expect(full);
    server.requestPausedMeshRecvCancel(conn);
    try std.testing.expect(conn.recv_armed and !conn.recv_cancel_pending);
    _ = try server.rx().ring.submit();
    server.world.lockWrite();
    server.retryPendingRemoteMemberships();
    server.world.unlockWrite();
    try std.testing.expect(conn.recv_armed and conn.recv_cancel_pending);
    _ = try server.rx().ring.submit();
    var handler: CompletionHandler = .{ .server = server };
    var completions: [32]reactor_backend.CompletionBuffer = undefined;
    for (0..2000) |_| {
        _ = try server.rx().ring.submit();
        _ = try server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        if (!conn.recv_armed) break;
    }
    try std.testing.expect(!conn.recv_armed);
    try std.testing.expect(!conn.recv_cancel_pending);
    try server.armRecv(conn);
    try std.testing.expect(!conn.recv_armed);
}

test "remote CHGHOST local shadow collision updates preserve active authenticated peer" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.join(f.observer, "#shadow-host");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    // A competing anonymous origin is a distinct identity: existing collision
    // machinery introduces its deterministic UID. Its legitimate host update
    // must keep the link healthy and never impersonate the live local nick.
    for ([_][]const u8{ "old.public", "new.public" }, 0..) |host, index| {
        try f.pair.b.sendMembership("#shadow-host", "HostObserver", 0, 100 + @as(u64, @intCast(index)), true, .{ .username = "remote", .realname = "Remote collision", .host = host }, "");
        try f.drivePending();
        try std.testing.expect(!f.link.?.membershipDispatchPaused());
        try std.testing.expect(!f.link.?.membershipProvenanceConflict());
        try std.testing.expect(f.server.connFor(f.peer).?.isActiveMeshPeer());
        try std.testing.expect(!f.server.connFor(f.peer).?.closing);
        try std.testing.expectEqual(worldIdFromClient(f.observer), f.server.world.findNick("HostObserver").?);
    }
    const routes = &f.link.?.inner.?.peer.routes;
    const stored_uid = routes.storedLoserUid(f.pair.idb.shortId(), "HostObserver") orelse return error.TestUnexpectedResult;
    const actual_row = routes.findMemberOwnedBy(&stored_uid, f.pair.idb.shortId()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(&stored_uid, actual_row.nick);
    try std.testing.expect(!std.ascii.eqlIgnoreCase(actual_row.nick, "HostObserver"));
    try std.testing.expectEqualStrings("remote", actual_row.username);
    try std.testing.expectEqualStrings("new.public", actual_row.host);
    const output = observer.send_buf[0..observer.send_len];
    var expected_buffer: [default_reply_bytes]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buffer, ":{s}!remote@old.public CHGHOST remote new.public\r\n", .{actual_row.nick});
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, expected));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, " CHGHOST "));
    var impersonations: usize = 0;
    var lines = CrlfReplyIterator{ .bytes = output };
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, ":HostObserver!") and std.mem.indexOf(u8, line, " CHGHOST ") != null) impersonations += 1;
    }
    try std.testing.expectEqual(@as(usize, 0), impersonations);
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
}

test "remote CHGHOST peer departure cursor drains legal batch through one ADS record credit" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#split-page", "old.public", 100);
    try f.join(f.observer, "#split-page");
    const observer = f.server.connFor(f.observer).?;
    observer.session.addCap(.batch);
    resetTestSendQ(observer);
    observer.sendq_cap = 1;
    observer.send_buf[0] = 'X';
    observer.send_len = 1;
    try f.deliver("#split-page", "new.public", 200);
    f.server.attachment_delivery_spool.config.max_records = 1;
    f.server.attachment_delivery_spool.config.max_attachments = 1;
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        const peer = f.server.connFor(f.peer).?;
        try f.server.closeConn(peer.token, "one credit split");
        try std.testing.expect(f.server.connFor(f.peer) == null);
        f.link = null;
        try std.testing.expect(f.server.remote_departures != null);
        try std.testing.expect(f.server.remote_departures.?.records.items.len > 1);
        try std.testing.expectEqual(@as(usize, 0), f.server.remote_departures.?.cursor);
        try std.testing.expectEqual(@as(usize, 1), f.server.attachment_delivery_spool.len());
        try std.testing.expect(!observer.closing);
    }
    resetTestSendQ(observer);
    observer.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.retryPreparedPeerCloses();
    try std.testing.expect(f.server.connFor(f.peer) == null);
    f.link = null;
    const output = observer.send_buf[0..observer.send_len];
    try std.testing.expect(std.mem.startsWith(u8, output, ":RemoteHost!remote@old.public CHGHOST remote new.public\r\n"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, " CHGHOST "));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, " QUIT :replay-a.test replay-b.test\r\n"));
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, output, " BATCH "));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, "@batch="));
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expect(!observer.closing);
}

test "remote CHGHOST peer departure uses accepted presentation over an older channel path" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#newer-path", "old.public", 100);
    try f.deliver("#older-path", "old.public", 101);
    try f.join(f.observer, "#older-path");
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    try f.deliver("#newer-path", "new.public", 200);
    const host_line = ":RemoteHost!remote@old.public CHGHOST remote new.public\r\n";
    try std.testing.expectEqualStrings(host_line, observer.send_buf[0..observer.send_len]);
    var saw_older = false;
    for (f.link.?.channelMembers("#older-path")) |row| {
        if (std.ascii.eqlIgnoreCase(row.nick, "RemoteHost")) {
            try std.testing.expectEqualStrings("old.public", row.host);
            saw_older = true;
        }
    }
    try std.testing.expect(saw_older);
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    try f.server.closeConn(f.server.connFor(f.peer).?.token, "older path departure");
    try std.testing.expect(f.server.connFor(f.peer) == null);
    f.link = null;
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    try std.testing.expectEqualStrings(host_line ++ ":RemoteHost!remote@new.public QUIT :replay-a.test replay-b.test\r\n", observer.send_buf[0..observer.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
    try std.testing.expect(!observer.closing);
}

test "remote CHGHOST peer departure keeps OLD presentation while presence intent is unpublished" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#pending-departure", "old.public", 100);
    try f.join(f.observer, "#pending-departure");
    try f.queuePresence("old.public", 1);
    try f.drivePending();
    const observer = f.server.connFor(f.observer).?;
    resetTestSendQ(observer);
    try f.deliver("#pending-departure", "new.public", 200);
    try std.testing.expectEqualStrings("new.public", f.link.?.inner.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
    const projection = f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" }).?;
    try std.testing.expect(projection.visible.equal("remote", "old.public"));
    try std.testing.expect(projection.pending_public.equal("remote", "new.public"));
    try std.testing.expectEqual(@as(usize, 0), observer.send_len);
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    try f.server.closeConn(f.server.connFor(f.peer).?.token, "unpublished presentation departure");
    try std.testing.expect(f.server.connFor(f.peer) == null);
    f.link = null;
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.reconcilePendingRemotePublicIdentities();
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public QUIT :replay-a.test replay-b.test\r\n", observer.send_buf[0..observer.send_len]);
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, observer.send_buf[0..observer.send_len], " CHGHOST "));
    try std.testing.expectEqualStrings("old.public", f.server.liveOrdinaryGuest("RemoteHost").?.host);
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
    try std.testing.expect(!observer.closing);
}

test "physical relation actual anonymous seal adopt remaps full generation and preserves ADS wire delivery" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    var f = try PhysicalRelationCarryFixtureForTest.create();
    defer f.deinit();
    const relation_wire = upgradePieceBytesForTest(f.pieces.items, .physical_connection_relation) orelse return error.TestUnexpectedResult;
    const relation = try physical_connection_relation.validateWire(relation_wire, 1, 1);
    var rows = relation.iterator();
    try std.testing.expectEqualDeep(physical_connection_relation.Entry{ .old_client = monitorIdFromClient(f.source_id), .fd_index = 0 }, rows.next().?);
    try std.testing.expect(rows.next() == null);
    const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    defer {
        target.deinit();
        a.destroy(target);
    }
    var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "physical-relation-guest", .pieces = f.pieces.items, .fds = &.{} });
    defer prepared.deinit();
    const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
    target.config.resume_arena_fd = @intCast(arena_copy);
    target.config.inherited_state_fds = &f.carried;
    target.config.inherited_state_fd_manifest_present = true;
    target.config.inherited_state_fd_manifest_valid = true;
    // Exact in-process ownership transfer, like exec: no second Conn owns fd.
    f.source.connFor(f.source_id).?.fd = -1;
    server_mod.current_reactor = &target.reactors[0];
    try target.adoptInheritedSessions();
    const new_client = target.adoptedClientIdByFd(f.carried[0]) orelse return error.TestUnexpectedResult;
    try std.testing.expect(new_client != monitorIdFromClient(f.source_id));
    const restored = target.connFor(clientIdFromMonitor(new_client)).?;
    try std.testing.expect(restored.session.account() == null);
    try std.testing.expectEqualStrings("RelationGuest", restored.session.displayName());
    try std.testing.expectEqualStrings("guest", restored.session.username());
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(f.source_id)));
    try std.testing.expectEqual(@as(usize, 1), target.attachment_delivery_spool.pendingCountFor(new_client));
    try std.testing.expect(target.attachment_delivery_spool.contains(new_client, PhysicalRelationCarryFixtureForTest.event));
    // Adoption leaves descriptors inert until the ordinary owner activation
    // turn acquires RECV. The SEND armer deliberately waits for that ownership.
    try std.testing.expect(restored.io_activation_pending);
    try std.testing.expect(restored.activation_recv_required);
    _ = try target.activatePendingSocketIo();
    try std.testing.expect(restored.recv_armed);
    target.world.lockWrite();
    target.drainAttachmentSpoolForCurrentReactorDeep();
    target.world.unlockWrite();
    try std.testing.expect(restored.send_armed);
    _ = try target.rx().ring.submit();
    var peer = LiveClient{ .fd = f.peer_fd };
    try recvUntil(&peer, PhysicalRelationCarryFixtureForTest.line, 300);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, peer.written(), PhysicalRelationCarryFixtureForTest.line));
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.len());
    try std.testing.expect(!restored.closing);
}

test "host presentation anonymous epoch rotation seals and actually adopts generated source" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    const config: Config = .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .cloak_key = cloak.SecretKey.init(@splat(0x56)), .cloak_anon_epoch_secs = 86400, .cloak_suffix = "OnYx" };
    var f = try PhysicalRelationCarryFixtureForTest.createScenario(config, false, true);
    defer f.deinit();
    var host_buffer: [255]u8 = undefined;
    const host = try std.fmt.bufPrint(&host_buffer, "{s}", .{f.source.connFor(f.source_id).?.session.host()});
    const target = try createTestServer(a, config);
    defer a.destroy(target);
    defer target.deinit();
    var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "rotated-presentation", .pieces = f.pieces.items, .fds = &.{} });
    defer prepared.deinit();
    const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
    target.config.resume_arena_fd = @intCast(arena_copy);
    target.config.inherited_state_fds = &f.carried;
    target.config.inherited_state_fd_manifest_present = true;
    target.config.inherited_state_fd_manifest_valid = true;
    f.source.connFor(f.source_id).?.fd = -1;
    server_mod.current_reactor = &target.reactors[0];
    try target.adoptInheritedSessions();
    const restored = target.connFor(clientIdFromMonitor(target.adoptedClientIdByFd(f.carried[0]).?)).?;
    try std.testing.expectEqualStrings(host, restored.session.host());
    try std.testing.expectEqual(host_presentation_snapshot.Source.generated_address, restored.host_presentation.source);
    try std.testing.expectEqual(@as(usize, 1), target.attachment_delivery_spool.len());
}

test "host presentation actual adoption repairs positive generated account behind accepted ADS prefix" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "host-presentation.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("Canonical", AccountCloakPolicyForTest.password, &scratch);
    _ = try services.registerAccount("_", AccountCloakPolicyForTest.password, &scratch);
    var pair = try SessionReplayTestPair.init(a);
    defer pair.deinit();
    pair.rebindIdentities();
    const config: Config = .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .account_services = &services, .cloak_account = true, .cloak_key = cloak.SecretKey.init(@splat(0x56)), .cloak_suffix = "OnYx", .node_id = pair.ida.shortId(), .node_identity = &pair.ida };
    var f = try PhysicalRelationCarryFixtureForTest.createAccountConfigured(config, true);
    defer f.deinit();
    const source_conn = f.source.connFor(f.source_id).?;
    const old_revision = source_conn.whois_profile_revision;
    var old_buffer: [cloak.max_cloak_len]u8 = undefined;
    const old_host = try cloak.cloakAccount(&old_buffer, "Canonical", "OnYx");
    try std.testing.expectEqualStrings(old_host, source_conn.session.host());
    try std.testing.expectEqualStrings("_", source_conn.session.account().?);
    try std.testing.expectEqual(host_presentation_snapshot.Source.generated_account, source_conn.host_presentation.source);
    try std.testing.expect(f.source.attachment_delivery_spool.contains(monitorIdFromClient(f.source_id), PhysicalRelationCarryFixtureForTest.event));
    const target = try createTestServer(a, config);
    defer a.destroy(target);
    defer target.deinit();
    var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "host-presentation-repair", .pieces = f.pieces.items, .fds = &.{} });
    defer prepared.deinit();
    const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
    target.config.resume_arena_fd = @intCast(arena_copy);
    target.config.inherited_state_fds = &f.carried;
    target.config.inherited_state_fd_manifest_present = true;
    target.config.inherited_state_fd_manifest_valid = true;
    source_conn.fd = -1;
    server_mod.current_reactor = &target.reactors[0];
    try target.adoptInheritedSessions();
    const restored = target.connFor(clientIdFromMonitor(target.adoptedClientIdByFd(f.carried[0]).?)).?;
    var new_buffer: [cloak.max_cloak_len]u8 = undefined;
    const new_host = try cloak.cloakAccount(&new_buffer, "_", "OnYx");
    try std.testing.expectEqualStrings(new_host, restored.session.host());
    try std.testing.expect(restored.whois_profile_revision > old_revision);
    try std.testing.expectEqualStrings("_", restored.host_presentation.account());
    try std.testing.expect(restored.io_activation_pending);
    var expected_buffer: [2048]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buffer, PhysicalRelationCarryFixtureForTest.line ++ ":RelationGuest!guest@{s} CHGHOST guest {s}\r\n:{s} NOTICE RelationGuest :Your host is now {s}\r\n", .{ old_host, new_host, target.serverName(), new_host });
    _ = try target.activatePendingSocketIo();
    var peer = LiveClient{ .fd = f.peer_fd };
    try PhysicalRelationCarryFixtureForTest.drainRetainedPhysicalOutput(target, restored, &peer, expected);
    try std.testing.expectEqualStrings(expected, peer.written());
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.len());
    target.world.lockWrite();
    target.drainAttachmentSpoolForCurrentReactorDeep();
    target.world.unlockWrite();
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.len());
    try peer.readAvailable();
    try std.testing.expectEqualStrings(expected, peer.written());
    // The ordinary burst publisher must advance the restored cursor in the
    // existing domain and cross a genuine authenticated Mooring stream twice.
    var peer_conn = ConnState.init(-1);
    peer_conn.s2s_secured = &pair.a;
    try std.testing.expect(LinuxServer.whoisLinkSupportsProfile(&peer_conn));
    var last_revision = restored.whois_profile_revision;
    for (0..2) |_| {
        target.world.lockWrite();
        const sent = target.sendOneWhoisProfile(&peer_conn, restored);
        target.world.unlockWrite();
        try std.testing.expect(sent);
        try pair.pump(a);
        const profiles = try pair.b.takeWhoisProfiles();
        defer {
            for (profiles) |profile| a.free(profile);
            a.free(profiles);
        }
        try std.testing.expectEqual(@as(usize, 1), profiles.len);
        const view = whois_profile.decode(profiles[0]) orelse return error.TestUnexpectedResult;
        try std.testing.expect(view.present());
        try std.testing.expectEqualStrings("RelationGuest", view.nick);
        try std.testing.expectEqual(pair.ida.shortId(), view.origin_node);
        try std.testing.expect(view.revision_ms > last_revision);
        try std.testing.expect(view.revision_ms < std.math.maxInt(u64));
        last_revision = view.revision_ms;
        try std.testing.expectEqual(last_revision, restored.whois_profile_revision);
    }
}

test "physical relation actual IRC and preserved secured owners adopt before complete ADS joins" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(a);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    const config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .node_identity = &pair.ida,
        .node_id = pair.ida.shortId(),
        .server_name = "replay-a.test",
        .mesh_pass = "session-replay-secret",
    };
    var f = try PhysicalRelationCarryFixtureForTest.createConfigured(config);
    defer f.deinit();
    server_mod.current_reactor = &f.source.reactors[0];
    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    var source_owns_fd = false;
    defer if (!source_owns_fd) closeFd(sockets[0]);
    const source_peer = try f.source.rx().clients.alloc(ConnState.init(sockets[0]));
    source_owns_fd = true;
    const source_conn = f.source.connFor(source_peer).?;
    source_conn.token = try tokenFromId(source_peer);
    source_conn.overflow_allocator = a;
    // Move a genuinely negotiated endpoint into the source's owned socket slot.
    // The replacement leaves pair destruction independent of Core custody.
    const empty = try secured_s2s_link.SecuredLink.init(.{
        .allocator = a,
        .role = .initiator,
        .identity = &pair.ida,
        .local_prekey = pair.a.local_prekey,
        .cfg = pair.a.cfg,
        .rng = std.testing.io,
        .server_name = "retired-physical-handle.test",
    });
    const owned = a.create(secured_s2s_link.SecuredLink) catch |err| {
        var cleanup = empty;
        cleanup.deinit();
        return err;
    };
    owned.* = pair.a;
    pair.a = empty;
    owned.identity = &pair.ida;
    source_conn.s2s_secured = owned;
    try std.testing.expect(owned.established());
    try std.testing.expect(owned.supportsSessionReplicaV2());
    const old_outer = try owned.exportOuterChecked();
    const old_cookie = (try stoppedAcceptSocketCookieForTest(sockets[0])).?;
    var carried = [_]linux.fd_t{ f.carried[0], sockets[0] };
    f.source.world.lockWrite();
    {
        defer f.source.world.unlockWrite();
        if (source_conn.s2s_semantic_admission == null) {
            try std.testing.expect(!f.source.resolveS2sCollision(source_conn, (owned).remoteName()));
            f.source.driveS2sSecured(source_conn, owned, "");
        }
    }
    const prior_source_wire = try copySecuredConnOutputInWireOrder(a, source_conn, owned);
    defer a.free(prior_source_wire);
    if (prior_source_wire.len != 0) {
        var source_mesh_socket = LiveClient{ .fd = sockets[1] };
        var handler = CompletionHandler{ .server = f.source };
        var completions: [16]reactor_backend.CompletionBuffer = undefined;
        const deadline = platform.monotonicMillis() + 5_000;
        while (source_mesh_socket.written().len < prior_source_wire.len or source_conn.send_armed) {
            if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
            f.source.world.lockWrite();
            {
                defer f.source.world.unlockWrite();
                _ = f.source.flushMeshBurstStage(source_conn);
                try f.source.armSendIfNeeded(source_conn);
            }
            _ = try f.source.rx().ring.submit();
            try f.source.rx().ring.reapCompletions(&completions, 0, &handler);
            if (handler.err) |err| return err;
            try source_mesh_socket.readAvailable();
            try std.testing.expect(source_mesh_socket.written().len <= prior_source_wire.len);
            sleepOneMillis();
        }
        try std.testing.expectEqualSlices(u8, prior_source_wire, source_mesh_socket.written());
        try pair.b.feed(source_mesh_socket.written(), 200);
    }
    // CompletionHandler owns the World lock while reaping real cancellations.
    try f.source.quiesceOwnedSocketIo();
    try std.testing.expectEqual(@as(usize, 0), connSendBacklog(source_conn));
    try std.testing.expect(f.source.ownedSocketIoQuiesced());
    f.source.world.lockWrite();
    {
        defer f.source.world.unlockWrite();
        try std.testing.expect(f.source.sealSecuredLink(source_conn, owned, &f.pieces, &f.blobs));
        try f.source.sealPhysicalConnectionRelation(&f.pieces, &f.blobs, &carried);
        try f.source.validateSealedAttachedPhysicalRelations(f.pieces.items, &carried);
    }
    const relation = try physical_connection_relation.validateWire(upgradePieceBytesForTest(f.pieces.items, .physical_connection_relation).?, 2, 2);
    try std.testing.expectEqual(@as(usize, 2), relation.count);
    var rows = relation.iterator();
    var saw_guest = false;
    var saw_peer = false;
    while (rows.next()) |row| {
        if (row.old_client == monitorIdFromClient(f.source_id)) {
            try std.testing.expectEqual(@as(u32, 0), row.fd_index);
            try std.testing.expectEqual(physical_connection_relation.Role.client, row.role);
            saw_guest = true;
        } else if (row.old_client == monitorIdFromClient(source_peer)) {
            try std.testing.expectEqual(@as(u32, 1), row.fd_index);
            try std.testing.expectEqual(physical_connection_relation.Role.canonical_mesh, row.role);
            saw_peer = true;
        } else return error.TestUnexpectedResult;
    }
    try std.testing.expect(saw_guest and saw_peer);
    // The independent capsule census must refute a same-FD S2S/client role
    // substitution before any successor connection or authority is published.
    for (f.pieces.items) |*piece| {
        if (piece.kind != .physical_connection_relation) continue;
        const original = piece.bytes;
        defer piece.bytes = original;
        const view = try physical_connection_relation.validateWire(original, 16, carried.len);
        var changed_rows: [2]physical_connection_relation.Entry = undefined;
        var iterator = view.iterator();
        var count: usize = 0;
        while (iterator.next()) |row| {
            changed_rows[count] = row;
            if (row.role == .canonical_mesh) changed_rows[count].role = .client;
            count += 1;
        }
        try std.testing.expectEqual(changed_rows.len, count);
        const substituted = try physical_connection_relation.encode(a, &changed_rows, carried.len);
        defer a.free(substituted);
        piece.bytes = substituted;
        try std.testing.expectError(error.RoleMismatch, f.source.validateSealedAttachedPhysicalRelations(f.pieces.items, &carried));
    }
    const target = try createTestServer(a, config);
    defer {
        target.deinit();
        a.destroy(target);
    }
    var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "physical-relation-irc-secured", .pieces = f.pieces.items, .fds = &.{} });
    defer prepared.deinit();
    const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
    target.config.resume_arena_fd = @intCast(arena_copy);
    target.config.inherited_state_fds = &carried;
    target.config.inherited_state_fd_manifest_present = true;
    target.config.inherited_state_fd_manifest_valid = true;
    f.source.connFor(f.source_id).?.fd = -1;
    source_conn.fd = -1;
    server_mod.current_reactor = &target.reactors[0];
    try target.adoptInheritedSessions();
    try std.testing.expectEqual(@as(usize, 2), target.reactors[0].clients.len());
    const new_guest = target.adoptedClientIdByFd(carried[0]) orelse return error.TestUnexpectedResult;
    const new_peer = target.adoptedClientIdByFd(carried[1]) orelse return error.TestUnexpectedResult;
    try std.testing.expect(new_guest != new_peer);
    try std.testing.expect(new_guest != monitorIdFromClient(f.source_id));
    const guest = target.connFor(clientIdFromMonitor(new_guest)).?;
    const peer = target.connFor(clientIdFromMonitor(new_peer)).?;
    try std.testing.expect(guest.session.account() == null);
    try std.testing.expectEqualStrings("RelationGuest", guest.session.displayName());
    const resumed = peer.s2s_secured orelse return error.TestUnexpectedResult;
    try std.testing.expect(resumed.established());
    const remote_key = resumed.peerNodeKey() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &pair.idb.sign_kp.public_key, &remote_key);
    const new_outer = try resumed.exportOuterChecked();
    try std.testing.expectEqual(old_outer.recv_counter, new_outer.recv_counter);
    try std.testing.expect(new_outer.send_counter > old_outer.send_counter);
    var old_keys: [mooring_hs.Established.serialized_len]u8 = undefined;
    var new_keys: [mooring_hs.Established.serialized_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &old_keys);
    defer std.crypto.secureZero(u8, &new_keys);
    old_outer.established.serialize(&old_keys);
    new_outer.established.serialize(&new_keys);
    try std.testing.expectEqualSlices(u8, &old_keys, &new_keys);
    try std.testing.expectEqual(@as(?u64, old_cookie), try stoppedAcceptSocketCookieForTest(carried[1]));
    try std.testing.expectEqual(@as(usize, 1), target.attachment_delivery_spool.pendingCountFor(new_guest));
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(f.source_id)));
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.pendingCountFor(new_peer));
    // Capture the prepared encrypted RESYNC before activating both real sockets.
    const mesh_wire = try copyTestSendQ(a, peer);
    defer a.free(mesh_wire);
    try std.testing.expect(mesh_wire.len != 0);
    _ = try target.activatePendingSocketIo();
    try std.testing.expect(guest.recv_armed and peer.recv_armed);
    try std.testing.expect(peer.send_armed);
    target.world.lockWrite();
    target.drainAttachmentSpoolForCurrentReactorDeep();
    target.world.unlockWrite();
    try std.testing.expect(guest.send_armed);
    _ = try target.rx().ring.submit();
    var guest_socket = LiveClient{ .fd = f.peer_fd };
    try recvUntil(&guest_socket, PhysicalRelationCarryFixtureForTest.line, 300);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, guest_socket.written(), PhysicalRelationCarryFixtureForTest.line));
    var mesh_socket = LiveClient{ .fd = sockets[1] };
    try recvUntil(&mesh_socket, mesh_wire, 300);
    try std.testing.expectEqualSlices(u8, mesh_wire, mesh_socket.written());
    try pair.b.feed(mesh_socket.written(), 300);
    try std.testing.expect(pair.b.takeResyncRequest());
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.len());
    try std.testing.expect(!guest.closing and !peer.closing);
}

test "physical relation real attached HSSN anonymous and detached ADS owners remain exact and disjoint" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "physical-bound-owner.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("physical-account", AccountCloakPolicyForTest.password, &scratch);
    var f = try PhysicalRelationCarryFixtureForTest.createConfigured(.{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .account_services = &services });
    defer f.deinit();
    server_mod.current_reactor = &f.source.reactors[0];
    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    var owns_fd = false;
    defer if (!owns_fd) closeFd(sockets[0]);
    const prior = try f.source.rx().clients.alloc(ConnState.init(-1));
    try std.testing.expect(f.source.rx().clients.free(prior));
    const bound_id = try f.source.rx().clients.alloc(ConnState.init(-1));
    const bound = f.source.connFor(bound_id).?;
    bound.token = try tokenFromId(bound_id);
    bound.fd = sockets[0];
    owns_fd = true;
    try registerUpgradeSocketClientForTest(f.source, bound_id, sockets[1], "BoundOwner", "bound", "Bound socket");
    try identifyUpgradeSocketClientForTest(f.source, bound_id, sockets[1], "physical-account");
    try f.source.quiesceOwnedSocketIo();
    try std.testing.expect(f.source.ownedSocketIoQuiesced());
    const old_bound = monitorIdFromClient(bound_id);
    const old_anon = monitorIdFromClient(f.source_id);
    const old_handle = f.source.sessions.resumeHandleForClient("physical-account", old_bound) orelse return error.TestUnexpectedResult;
    try std.testing.expect(old_handle.attachment_id != null);
    try std.testing.expect(bound_id.gen != prior.gen);
    const ghost_slot = try f.source.rx().clients.alloc(ConnState.init(-1));
    const old_ghost = monitorIdFromClient(ghost_slot);
    const ghost_token: sessions_mod.Token = @splat(0xA7);
    _ = try f.source.sessions.attach("physical-account", old_ghost, ghost_token, 123);
    try std.testing.expect(f.source.sessions.markDetachedWithSnapshot("physical-account", old_ghost, "exact retired physical snapshot"));
    try std.testing.expect(f.source.rx().clients.free(ghost_slot));
    const bound_event: attachment_delivery_spool.EventId = @splat(0xB1);
    const ghost_event: attachment_delivery_spool.EventId = @splat(0xB2);
    const bound_line = ":source!u@public NOTICE BoundOwner :bound physical carry\r\n";
    const ghost_line = ":source!u@public NOTICE DetachedOwner :ghost retained carry\r\n";
    _ = try f.source.attachment_delivery_spool.reserveBatch(&.{
        .{ .client = old_bound, .event_id = bound_event, .bytes = bound_line },
        .{ .client = old_ghost, .event_id = ghost_event, .bytes = ghost_line },
    });
    // Refresh the full source image AFTER all genuine Store and socket custody.
    for (f.blobs.items) |bytes| a.free(bytes);
    f.blobs.clearRetainingCapacity();
    f.pieces.clearRetainingCapacity();
    var carried = [_]linux.fd_t{ f.carried[0], sockets[0] };
    try appendCurrentMandatoryUpgradeStateForTest(f.source, &f.pieces, &f.blobs);
    f.source.world.lockWrite();
    {
        defer f.source.world.unlockWrite();
        try std.testing.expectEqual(@as(?usize, 1), f.source.sealSessionRegistry(&f.pieces, &f.blobs));
        var count: usize = 0;
        var counts = LinuxServer.SealCounts{};
        f.source.sealShardClients(f.source.rx(), &f.pieces, &f.blobs, &carried, &count, &counts);
        try std.testing.expectEqual(@as(usize, 2), count);
        try std.testing.expectEqual(@as(usize, 2), counts.clients);
        try std.testing.expect(!counts.fd_prepare_failed);
        try f.source.validateSealedAttachedPhysicalRelations(f.pieces.items, &carried);
    }
    const hssn = upgradePieceBytesForTest(f.pieces.items, .sessions) orelse return error.TestUnexpectedResult;
    var entries: [2]session_capsule.SessionEntry = undefined;
    const account = try session_capsule.SessionCapsule.decodeCurrent(hssn, &entries);
    try std.testing.expectEqual(@as(usize, 2), account.sessions.len);
    var saw_attached = false;
    var saw_detached = false;
    for (account.sessions) |entry| {
        if (entry.client == old_bound) {
            try std.testing.expect(!entry.detached);
            try std.testing.expectEqual(sockets[0], entry.fd);
            try std.testing.expectEqualSlices(u8, &old_handle.token, entry.token);
            saw_attached = true;
        } else if (entry.client == old_ghost) {
            try std.testing.expect(entry.detached);
            try std.testing.expectEqual(@as(i32, -1), entry.fd);
            try std.testing.expectEqualStrings("exact retired physical snapshot", entry.snapshot);
            saw_detached = true;
        } else return error.TestUnexpectedResult;
    }
    try std.testing.expect(saw_attached and saw_detached);
    const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    defer {
        target.deinit();
        a.destroy(target);
    }
    var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "physical-relation-attached-detached", .pieces = f.pieces.items, .fds = &.{} });
    defer prepared.deinit();
    const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
    target.config.resume_arena_fd = @intCast(arena_copy);
    target.config.inherited_state_fds = &carried;
    target.config.inherited_state_fd_manifest_present = true;
    target.config.inherited_state_fd_manifest_valid = true;
    f.source.connFor(f.source_id).?.fd = -1;
    bound.fd = -1;
    server_mod.current_reactor = &target.reactors[0];
    try target.adoptInheritedSessions();
    const new_anon = target.adoptedClientIdByFd(carried[0]) orelse return error.TestUnexpectedResult;
    const new_bound = target.adoptedClientIdByFd(sockets[0]) orelse return error.TestUnexpectedResult;
    const new_ghost = target.sessions.findDetachedTokenInAccount("physical-account", ghost_token) orelse return error.TestUnexpectedResult;
    try std.testing.expect(new_bound != old_bound and new_anon != old_anon);
    try std.testing.expect(new_ghost != old_ghost and new_ghost != new_bound and new_ghost != new_anon);
    const restored_handle = target.sessions.resumeHandleForClient("physical-account", new_bound) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &old_handle.token, &restored_handle.token);
    try std.testing.expect(restored_handle.attachment_id.?.eql(old_handle.attachment_id.?));
    const restored_snapshot = (try target.sessions.copyDetachedSnapshotInAccount(a, "physical-account", ghost_token)) orelse return error.TestUnexpectedResult;
    defer a.free(restored_snapshot);
    try std.testing.expectEqualStrings("exact retired physical snapshot", restored_snapshot);
    try std.testing.expect(target.attachment_delivery_spool.contains(new_anon, PhysicalRelationCarryFixtureForTest.event));
    try std.testing.expect(target.attachment_delivery_spool.contains(new_bound, bound_event));
    try std.testing.expect(target.attachment_delivery_spool.contains(new_ghost, ghost_event));
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.pendingCountFor(old_bound));
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.pendingCountFor(old_ghost));
    // The same real HSSN must reject a wrong physical successor and a physical
    // alias for its detached ghost, before mutating the accepted registry.
    var mappings = [_]attachment_delivery_spool.AttachmentRemap{
        .{ .old_client = old_anon, .new_client = new_anon },
        .{ .old_client = old_bound, .new_client = new_anon },
        .{ .old_client = old_ghost, .new_client = new_anon },
    };
    const less = struct {
        fn call(_: void, x: attachment_delivery_spool.AttachmentRemap, y: attachment_delivery_spool.AttachmentRemap) bool {
            return x.old_client < y.old_client;
        }
    }.call;
    var detached_seq: u64 = 0;
    var no_remaps: std.ArrayList(attachment_delivery_spool.AttachmentRemap) = .empty;
    defer no_remaps.deinit(a);
    target.world.lockWrite();
    {
        defer target.world.unlockWrite();
        std.mem.sort(attachment_delivery_spool.AttachmentRemap, mappings[0..2], {}, less);
        try std.testing.expectEqual(@as(usize, 0), target.adoptSessionRegistryAccount(account, &detached_seq, mappings[0..2], &.{}, &no_remaps));
        for (&mappings) |*mapping| if (mapping.old_client == old_bound) {
            mapping.new_client = new_bound;
        };
        std.mem.sort(attachment_delivery_spool.AttachmentRemap, &mappings, {}, less);
        try std.testing.expectEqual(@as(usize, 0), target.adoptSessionRegistryAccount(account, &detached_seq, &mappings, &.{}, &no_remaps));
    }
    try std.testing.expectEqual(@as(u64, 0), detached_seq);
    try std.testing.expectEqual(@as(usize, 0), no_remaps.items.len);
    try std.testing.expectEqual(new_ghost, target.sessions.findDetachedTokenInAccount("physical-account", ghost_token).?);
    _ = try target.activatePendingSocketIo();
    target.world.lockWrite();
    target.drainAttachmentSpoolForCurrentReactorDeep();
    target.world.unlockWrite();
    _ = try target.rx().ring.submit();
    var anonymous_peer = LiveClient{ .fd = f.peer_fd };
    var bound_peer = LiveClient{ .fd = sockets[1] };
    try recvUntil(&anonymous_peer, PhysicalRelationCarryFixtureForTest.line, 300);
    try recvUntil(&bound_peer, bound_line, 300);
    try std.testing.expectEqualStrings(PhysicalRelationCarryFixtureForTest.line, anonymous_peer.written());
    try std.testing.expectEqualStrings(bound_line, bound_peer.written());
    try std.testing.expectEqual(@as(usize, 1), target.attachment_delivery_spool.len());
    try std.testing.expect(target.attachment_delivery_spool.contains(new_ghost, ghost_event));
    try std.testing.expect(!target.connFor(clientIdFromMonitor(new_anon)).?.closing);
    try std.testing.expect(!target.connFor(clientIdFromMonitor(new_bound)).?.closing);
}

test "physical relation source capture allocation cuts preserve full old wire fd and anonymous custody" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try PhysicalRelationCarryFixtureForTest.create();
    defer f.deinit();
    const a = std.testing.allocator;
    const old_wire = try a.dupe(u8, upgradePieceBytesForTest(f.pieces.items, .physical_connection_relation).?);
    defer a.free(old_wire);
    const old_cookie = (try stoppedAcceptSocketCookieForTest(f.carried[0])).?;
    var failed: usize = 0;
    var succeeded = false;
    for (0..128) |index| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
        f.source.world.lockWrite();
        const attempt = blk: {
            defer f.source.world.unlockWrite();
            f.source.allocator = failing.allocator();
            defer f.source.allocator = a;
            break :blk f.source.sealPhysicalConnectionRelation(&f.pieces, &f.blobs, &f.carried);
        };
        if (attempt) |_| {
            try std.testing.expect(!failing.has_induced_failure);
            succeeded = true;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            failed += 1;
        }
        try std.testing.expectEqualSlices(u8, old_wire, upgradePieceBytesForTest(f.pieces.items, .physical_connection_relation).?);
        try std.testing.expectEqual(@as(?u64, old_cookie), try stoppedAcceptSocketCookieForTest(f.carried[0]));
        try std.testing.expectEqual(@as(usize, 1), f.source.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(f.source_id)));
        try std.testing.expect(f.source.connFor(f.source_id).?.session.account() == null);
        if (succeeded) break;
    }
    try std.testing.expect(failed != 0);
    try std.testing.expect(succeeded);
}

test "physical relation actual adopt refuses missing duplicate and aliased fd sections without publishing" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    for (0..3) |variant| {
        var f = try PhysicalRelationCarryFixtureForTest.create();
        defer f.deinit();
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(a);
        var relation: ?helix_live.StatePiece = null;
        for (f.pieces.items) |piece| {
            if (piece.kind == .physical_connection_relation) {
                relation = piece;
                if (variant == 0) continue;
            }
            try pieces.append(a, piece);
        }
        if (variant == 1) try pieces.append(a, relation.?);
        var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "physical-relation-refusal", .pieces = pieces.items, .fds = &.{} });
        defer prepared.deinit();
        const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
        defer {
            target.deinit();
            a.destroy(target);
        }
        try seedUpgradeAtomicPublicationSentinels(target);
        const generation = target.session_replica_store_generation;
        const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
        if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
        const keeper_raw = linux.dup(f.carried[0]);
        if (linux.errno(keeper_raw) != .SUCCESS) return error.TestUnexpectedResult;
        const keeper: linux.fd_t = @intCast(keeper_raw);
        const cookie = (try stoppedAcceptSocketCookieForTest(keeper)).?;
        // Escrow models the predecessor's independent OS ownership. Candidate
        // rejection may close its received descriptor but must not kill the
        // predecessor's actual connection or accepted source ADS1 obligation.
        f.source.connFor(f.source_id).?.fd = keeper;
        var aliased = [_]linux.fd_t{ f.carried[0], f.carried[0] };
        target.config.resume_arena_fd = @intCast(arena_copy);
        target.config.inherited_state_fds = if (variant == 2) &aliased else &f.carried;
        target.config.inherited_state_fd_manifest_present = true;
        target.config.inherited_state_fd_manifest_valid = true;
        server_mod.current_reactor = &target.reactors[0];
        try std.testing.expectError(error.InvalidInheritedHandoff, target.adoptInheritedSessions());
        try expectUpgradeAtomicPublicationSentinels(target, generation);
        try std.testing.expectEqual(@as(usize, 0), target.reactors[0].clients.len());
        try std.testing.expectEqual(@as(?u64, cookie), try stoppedAcceptSocketCookieForTest(keeper));
        try std.testing.expectEqual(@as(usize, 1), f.source.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(f.source_id)));
        try std.testing.expectEqualStrings("RelationGuest", f.source.connFor(f.source_id).?.session.displayName());
    }
}

const RemotePresentationCarryFixtureForTest = struct {
    host: RemoteHostNotifyFixtureForTest,
    second: client_model.ClientId,
    sockets: [4]linux.fd_t = @splat(-1),
    carried: [2]linux.fd_t = undefined,
    pieces: std.ArrayList(helix_live.StatePiece) = .empty,
    blobs: std.ArrayList([]u8) = .empty,

    fn create() !@This() {
        const a = std.testing.allocator;
        var host = try RemoteHostNotifyFixtureForTest.create();
        errdefer host.deinit();
        try host.deliver("#presentation-carry", "old.public", 100);
        // A WHOIS observer without common channels or extended-monitor is not
        // eligible for the later channel transition, so its OLD frontier stays.
        try host.whois(host.observer);
        const second = try host.observerClient("AlreadyNew");
        try host.join(second, "#presentation-carry");
        resetTestSendQ(host.server.connFor(host.observer).?);
        resetTestSendQ(host.server.connFor(second).?);
        try host.deliver("#presentation-carry", "new.public", 200);
        try std.testing.expectEqual(@as(usize, 0), host.server.connFor(host.observer).?.send_len);
        try expectContains(host.server.connFor(second).?.send_buf[0..host.server.connFor(second).?.send_len], " CHGHOST remote new.public\r\n");
        // Retain a real same-origin signed-presence disagreement as unpublished
        // intent. The successor must not promote it merely because its signed
        // presence store has not yet reconverged after exec.
        try host.queuePresence("new.public", 1);
        try host.drivePending();
        try host.deliver("#presentation-carry", "future.public", 300);
        host.server.world.lockWrite();
        {
            defer host.server.world.unlockWrite();
            try host.server.closeConn(host.server.connFor(host.peer).?.token, "presentation carry fixture peer departure");
            try std.testing.expect(host.server.connFor(host.peer) == null);
            host.link = null;
            try host.server.closeConn(host.server.connFor(host.negative).?.token, "unused fixture observer");
            host.server.drainAttachmentSpoolForCurrentReactorDeep();
            host.server.pruneExpiredRemoteVisibleIdentities(host.server.nowMs());
        }
        var f = @This(){ .host = host, .second = second };
        // f now owns host, including on partial fixture construction failure.
        errdefer {
            for (f.sockets) |fd| if (fd >= 0) closeFd(fd);
            for (f.blobs.items) |bytes| a.free(bytes);
            f.blobs.deinit(a);
            f.pieces.deinit(a);
        }
        for ([_]client_model.ClientId{ host.observer, second }, 0..) |id, i| {
            var pair: [2]linux.fd_t = undefined;
            if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &pair)) != .SUCCESS) return error.SocketUnavailable;
            f.sockets[i * 2 + 1] = pair[1];
            const conn = host.server.connFor(id).?;
            conn.fd = pair[0];
            conn.test_sendq_capture = false;
            resetTestSendQ(conn);
            // The source Conn owns the carried endpoint from this point.
            f.carried[i] = pair[0];
        }
        try std.testing.expectEqual(@as(usize, 0), host.server.pendingRemoteHostRecordCount());
        try std.testing.expectEqual(@as(usize, 0), host.server.attachment_delivery_spool.len());
        try appendCurrentMandatoryUpgradeStateForTest(host.server, &f.pieces, &f.blobs);
        host.server.world.lockWrite();
        {
            defer host.server.world.unlockWrite();
            var count: usize = 0;
            var counts = LinuxServer.SealCounts{};
            host.server.sealShardClients(host.server.rx(), &f.pieces, &f.blobs, &f.carried, &count, &counts);
            try std.testing.expectEqual(@as(usize, 2), count);
            try std.testing.expect(!counts.fd_prepare_failed);
            try host.server.validateSealedAttachedPhysicalRelations(f.pieces.items, &f.carried);
            try std.testing.expect(host.server.upgradeContinuityBlockerLocked() == null);
        }
        return f;
    }

    fn wire(self: *@This()) ![]const u8 {
        for (self.pieces.items) |piece| if (piece.kind == .mesh_checkpoint and remote_presentation_snapshot.isCheckpoint(piece.bytes)) return piece.bytes;
        return error.TestUnexpectedResult;
    }

    fn deinit(self: *@This()) void {
        self.host.deinit();
        for (self.sockets) |fd| if (fd >= 0) closeFd(fd);
        for (self.blobs.items) |bytes| std.testing.allocator.free(bytes);
        self.blobs.deinit(std.testing.allocator);
        self.pieces.deinit(std.testing.allocator);
    }

    fn adopt(self: *@This(), target: *Server, pieces: []const helix_live.StatePiece, keep_source: bool) !void {
        const a = std.testing.allocator;
        var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "remote-presentation-carry", .pieces = pieces, .fds = &.{} });
        defer prepared.deinit();
        const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
        if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
        var source_copies: [2]linux.fd_t = @splat(-1);
        if (keep_source) for (self.carried, 0..) |fd, i| {
            const copy = linux.dup(fd);
            if (linux.errno(copy) != .SUCCESS) {
                for (source_copies) |owned| if (owned >= 0) closeFd(owned);
                closeFd(@intCast(arena_copy));
                return error.TestUnexpectedResult;
            }
            source_copies[i] = @intCast(copy);
        };
        // Only after every fallible duplication succeeds does predecessor
        // custody move; a partial native failure leaves both originals owned.
        for ([_]client_model.ClientId{ self.host.observer, self.second }, 0..) |id, i| {
            self.host.server.connFor(id).?.fd = if (keep_source) source_copies[i] else -1;
        }
        target.config.resume_arena_fd = @intCast(arena_copy);
        target.config.inherited_state_fds = &self.carried;
        target.config.inherited_state_fd_manifest_present = true;
        target.config.inherited_state_fd_manifest_valid = true;
        server_mod.current_reactor = &target.reactors[0];
        try target.adoptInheritedSessions();
    }
};

test "remote presentation actual OLD NEW physical frontiers pending intent and roster absence survive Helix" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    var f = try RemotePresentationCarryFixtureForTest.create();
    defer f.deinit();
    const origin = f.host.pair.idb.shortId();
    const old = f.host.server.remote_visible_identities.get(.{ .node = origin, .nick = "RemoteHost" }).?;
    try std.testing.expect(old.visible.equal("remote", "new.public"));
    try std.testing.expect(old.pending_public.equal("remote", "future.public"));
    try std.testing.expect(old.frontiers.get(monitorIdFromClient(f.host.observer)).?.equal("remote", "old.public"));
    try std.testing.expect(old.frontiers.get(monitorIdFromClient(f.second)).?.equal("remote", "new.public"));
    try std.testing.expect(old.roster_absent_since_ms != null);
    const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    defer {
        target.deinit();
        a.destroy(target);
    }
    try f.adopt(target, f.pieces.items, false);
    const first = target.adoptedClientIdByFd(f.carried[0]).?;
    const second = target.adoptedClientIdByFd(f.carried[1]).?;
    const restored = target.remote_visible_identities.get(.{ .node = origin, .nick = "RemoteHost" }).?;
    try std.testing.expect(first != monitorIdFromClient(f.host.observer));
    try std.testing.expect(second != monitorIdFromClient(f.second));
    try std.testing.expect(restored.visible.equal("remote", "new.public"));
    try std.testing.expect(restored.pending_public.equal("remote", "future.public"));
    try std.testing.expectEqualStrings("#presentation-carry", restored.pending_channel);
    try std.testing.expectEqual(old.watermark, restored.watermark);
    try std.testing.expectEqual(old.transition_stamp, restored.transition_stamp);
    try std.testing.expectEqual(old.pending_hlc, restored.pending_hlc);
    try std.testing.expectEqual(old.last_roster_seen_ms, restored.last_roster_seen_ms);
    try std.testing.expectEqual(old.roster_absent_since_ms, restored.roster_absent_since_ms);
    try std.testing.expectEqual(@as(usize, 2), restored.frontiers.count());
    try std.testing.expect(restored.frontiers.get(first).?.equal("remote", "old.public"));
    try std.testing.expect(restored.frontiers.get(second).?.equal("remote", "new.public"));
    try std.testing.expect(!restored.frontiers.contains(monitorIdFromClient(f.second)));
    target.world.lockWrite();
    target.reconcilePendingRemotePublicIdentities();
    target.world.unlockWrite();
    try std.testing.expect(restored.visible.equal("remote", "new.public"));
    try std.testing.expect(restored.pending_public.equal("remote", "future.public"));
    try std.testing.expect(target.findRemoteWhois("RemoteHost") == null);
    try std.testing.expectEqual(@as(usize, 0), target.connFor(clientIdFromMonitor(first)).?.send_len);
    try std.testing.expectEqual(@as(usize, 0), target.connFor(clientIdFromMonitor(second)).?.send_len);
    try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.len());
    try std.testing.expect((try stoppedAcceptSocketCookieForTest(f.carried[0])) != null);
    try std.testing.expect((try stoppedAcceptSocketCookieForTest(f.carried[1])) != null);
}

test "remote presentation actual missing duplicate malformed outer and physical mismatch roll back adoption" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    for (0..6) |variant| {
        var f = try RemotePresentationCarryFixtureForTest.create();
        defer f.deinit();
        var pieces = try f.pieces.clone(a);
        defer pieces.deinit(a);
        const index = for (pieces.items, 0..) |piece, i| {
            if (piece.kind == .mesh_checkpoint and remote_presentation_snapshot.isCheckpoint(piece.bytes)) break i;
        } else return error.TestUnexpectedResult;
        var replacement: ?[]u8 = null;
        defer if (replacement) |bytes| a.free(bytes);
        switch (variant) {
            0 => _ = pieces.orderedRemove(index),
            1 => try pieces.append(a, pieces.items[index]),
            2 => {
                const bytes = try a.dupe(u8, pieces.items[index].bytes);
                bytes[5] = 1;
                replacement = bytes;
                pieces.items[index].bytes = bytes;
            },
            3 => pieces.items[index].min_supported = 1,
            4 => {
                var snapshot = try remote_presentation_snapshot.decodeOwned(a, try f.wire(), try f.host.server.remotePresentationLimits());
                defer snapshot.deinit();
                const fronts = try a.dupe(remote_presentation_snapshot.Frontier, snapshot.projections[0].frontiers);
                defer a.free(fronts);
                // A real retired physical generation is structurally valid,
                // but absent from the complete carried owner relation.
                fronts[0].old_client = monitorIdFromClient(f.host.negative);
                var row = snapshot.projections[0];
                row.frontiers = fronts;
                replacement = try remote_presentation_snapshot.encode(a, &.{row}, try f.host.server.remotePresentationLimits());
                pieces.items[index].bytes = replacement.?;
            },
            5 => {
                var snapshot = try remote_presentation_snapshot.decodeOwned(a, try f.wire(), try f.host.server.remotePresentationLimits());
                defer snapshot.deinit();
                var row = snapshot.projections[0];
                row.node = 0; // The publication constructor excludes origin0.
                replacement = try remote_presentation_snapshot.encode(a, &.{row}, try f.host.server.remotePresentationLimits());
                pieces.items[index].bytes = replacement.?;
            },
            else => unreachable,
        }
        const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
        defer {
            target.deinit();
            a.destroy(target);
        }
        try seedUpgradeAtomicPublicationSentinels(target);
        const generation = target.session_replica_store_generation;
        const sentinel_wire = try remote_presentation_snapshot.encode(a, &.{.{
            .node = 17,
            .nick = "BootRemote",
            .visible = .{ .username = "boot", .host = "boot.public" },
            .watermark = 1,
            .transition_stamp = 1,
            .last_roster_seen_ms = 0,
            .roster_absent_since_ms = 0,
            .pending = null,
            .frontiers = &.{},
        }}, try target.remotePresentationLimits());
        defer a.free(sentinel_wire);
        var sentinel = try remote_presentation_snapshot.decodeOwned(a, sentinel_wire, try target.remotePresentationLimits());
        defer sentinel.deinit();
        var prepared = try target.prepareRemotePresentationAdopt(&sentinel, &.{});
        defer prepared.deinit();
        prepared.commit(target);
        const sentinel_ptr = target.remote_visible_identities.get(.{ .node = 17, .nick = "BootRemote" }).?;
        try std.testing.expectError(error.InvalidInheritedHandoff, f.adopt(target, pieces.items, true));
        try expectUpgradeAtomicPublicationSentinels(target, generation);
        try std.testing.expectEqual(@as(usize, 1), target.remote_visible_identities.count());
        try std.testing.expectEqual(sentinel_ptr, target.remote_visible_identities.get(.{ .node = 17, .nick = "BootRemote" }).?);
        try std.testing.expect(sentinel_ptr.visible.equal("boot", "boot.public"));
        try std.testing.expectEqual(@as(usize, 0), target.reactors[0].clients.len());
        for ([_]client_model.ClientId{ f.host.observer, f.second }) |id|
            try std.testing.expect((try stoppedAcceptSocketCookieForTest(f.host.server.connFor(id).?.fd)) != null);
    }
}

test "remote presentation capture and prepared physical adoption allocation cuts leave old image exact" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    var f = try RemotePresentationCarryFixtureForTest.create();
    defer f.deinit();
    const before = try a.dupe(u8, try f.wire());
    defer a.free(before);
    var snapshot = try remote_presentation_snapshot.decodeOwned(a, before, try f.host.server.remotePresentationLimits());
    defer snapshot.deinit();
    const old_projection = f.host.server.remote_visible_identities.get(.{ .node = f.host.pair.idb.shortId(), .nick = "RemoteHost" }).?;
    const maps = [_]attachment_delivery_spool.AttachmentRemap{
        .{ .old_client = monitorIdFromClient(f.host.observer), .new_client = monitorIdFromClient(f.host.observer) },
        .{ .old_client = monitorIdFromClient(f.second), .new_client = monitorIdFromClient(f.second) },
    };
    for ([_]bool{ true, false }) |capture| {
        var failures: usize = 0;
        var succeeded = false;
        for (0..256) |index| {
            var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
            f.host.server.world.lockWrite();
            const attempt = blk: {
                defer f.host.server.world.unlockWrite();
                f.host.server.allocator = failing.allocator();
                defer f.host.server.allocator = a;
                if (capture) break :blk f.host.server.sealRemotePresentationCheckpoint(&f.pieces, &f.blobs);
                var prepared = f.host.server.prepareRemotePresentationAdopt(&snapshot, &maps) catch |err| break :blk @as(anyerror!void, err);
                prepared.deinit();
                break :blk @as(anyerror!void, {});
            };
            if (attempt) |_| {
                try std.testing.expect(!failing.has_induced_failure);
                succeeded = true;
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expect(failing.has_induced_failure);
                failures += 1;
            }
            try std.testing.expectEqualSlices(u8, before, try f.wire());
            try std.testing.expectEqual(old_projection, f.host.server.remote_visible_identities.get(.{ .node = f.host.pair.idb.shortId(), .nick = "RemoteHost" }).?);
            try std.testing.expect(old_projection.frontiers.get(monitorIdFromClient(f.host.observer)).?.equal("remote", "old.public"));
            try std.testing.expect(old_projection.pending_public.equal("remote", "future.public"));
            if (succeeded) break;
        }
        try std.testing.expect(failures > 0);
        try std.testing.expect(succeeded);
    }
}

test "remote presentation published UTF8 IPv6 and wire boundary identities survive exact Helix carry" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    const membership = @import("../../proto/membership_event.zig");
    const boundary_nick = @as([membership.max_nick_len]u8, @splat('N'));
    const boundary_user = @as([membership.max_username_len]u8, @splat('U'));
    const boundary_host = @as([membership.max_host_len]u8, @splat('H'));
    const identities = [_]struct { nick: []const u8, username: []const u8, host: []const u8 }{
        .{ .nick = "歴史É", .username = "usér", .host = "例え.テスト" },
        .{ .nick = "IPv6Historical", .username = "IPv6User", .host = "2001:db8:1::42" },
        .{ .nick = &boundary_nick, .username = &boundary_user, .host = &boundary_host },
    };
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    const observer = f.server.connFor(f.observer).?;
    // WHOIS's existing formatter accepts ASCII nick/host values only. Ordinary
    // authenticated JOIN publication is the existing UTF8 introduction path.
    try f.join(f.observer, "#historical-carry");
    resetTestSendQ(observer);
    const origin = f.pair.idb.shortId();
    for (identities, 0..) |identity, i| {
        // Every field crosses genuine authenticated membership admission and
        // ordinary JOIN fanout. The UTF8 case must publish an exact JOIN line;
        // IPv6 and boundary cases additionally publish exact WHOIS numeric311.
        try f.pair.b.sendMembership("#historical-carry", identity.nick, 0, 100 + i, true, .{
            .username = identity.username,
            .host = identity.host,
            .realname = "Historical identity",
        }, "");
        try f.drivePending();
        if (i != 0) {
            var command_buffer: [128]u8 = undefined;
            const command = try std.fmt.bufPrint(&command_buffer, "WHOIS {s}", .{identity.nick});
            f.server.world.lockWrite();
            {
                defer f.server.world.unlockWrite();
                try f.server.processLiveLine(f.observer, observer, command);
            }
        }
        var expected_buffer: [1024]u8 = undefined;
        const expected = if (i == 0)
            try std.fmt.bufPrint(&expected_buffer, ":{s}!{s}@{s} JOIN :#historical-carry\r\n", .{ identity.nick, identity.username, identity.host })
        else
            try std.fmt.bufPrint(&expected_buffer, " 311 HostObserver {s} {s} {s} ", .{ identity.nick, identity.username, identity.host });
        if (std.mem.indexOf(u8, observer.send_buf[0..observer.send_len], expected) == null) {
            // All bytes here are the fixed synthetic public fixture identities.
            std.debug.print("RPS synthetic publication failed case={d} output={s}\n", .{ i, observer.send_buf[0..@min(observer.send_len, 2048)] });
        }
        try expectContains(observer.send_buf[0..observer.send_len], expected);
        const published = f.server.remote_visible_identities.get(.{ .node = origin, .nick = identity.nick }) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(identity.nick, published.nick);
        try std.testing.expect(published.visible.equal(identity.username, identity.host));
        try std.testing.expect(published.frontiers.get(monitorIdFromClient(f.observer)).?.equal(identity.username, identity.host));
    }
    // All accepted JOIN/WHOIS records remain in the real SendQ. Close the
    // fixture-only peer and unused observer, then give this exact observer a
    // genuine socket so the successor must deliver those unchanged wire bytes.
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try f.server.closeConn(f.server.connFor(f.peer).?.token, "historical source peer departure");
        try std.testing.expect(f.server.connFor(f.peer) == null);
        f.link = null;
        try f.server.closeConn(f.server.connFor(f.negative).?.token, "unused historical observer");
        // publishPages performs one ordinary head drain. Complete the genuine
        // owner maintenance turn so all three accepted QUIT records enter
        // SendQ before asking the INTERMEDIATE snapshot to carry only RPS1.
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
        try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
        f.server.pruneExpiredRemoteVisibleIdentities(f.server.nowMs());
    }
    const accepted_wire = try copyTestSendQ(a, observer);
    defer a.free(accepted_wire);
    try std.testing.expect(accepted_wire.len != 0);
    try std.testing.expectEqual(@as(usize, identities.len), std.mem.count(u8, accepted_wire, " QUIT :"));
    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    observer.fd = sockets[0];
    observer.test_sendq_capture = false;
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(a);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |bytes| a.free(bytes);
        blobs.deinit(a);
    }
    try appendCurrentMandatoryUpgradeStateForTest(f.server, &pieces, &blobs);
    var carried: [1]linux.fd_t = undefined;
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        var count: usize = 0;
        var counts = LinuxServer.SealCounts{};
        f.server.sealShardClients(f.server.rx(), &pieces, &blobs, &carried, &count, &counts);
        try std.testing.expectEqual(@as(usize, 1), count);
        try std.testing.expect(!counts.fd_prepare_failed);
        try f.server.validateSealedAttachedPhysicalRelations(pieces.items, &carried);
    }
    const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    defer {
        target.deinit();
        a.destroy(target);
    }
    var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "remote-presentation-historical", .pieces = pieces.items, .fds = &.{} });
    defer prepared.deinit();
    const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
    target.config.resume_arena_fd = @intCast(arena_copy);
    target.config.inherited_state_fds = &carried;
    target.config.inherited_state_fd_manifest_present = true;
    target.config.inherited_state_fd_manifest_valid = true;
    observer.fd = -1;
    server_mod.current_reactor = &target.reactors[0];
    try target.adoptInheritedSessions();
    const new_observer = target.adoptedClientIdByFd(carried[0]).?;
    try std.testing.expect(new_observer != monitorIdFromClient(f.observer));
    try std.testing.expectEqual(@as(usize, identities.len), target.remote_visible_identities.count());
    for (identities) |identity| {
        const restored = target.remote_visible_identities.get(.{ .node = origin, .nick = identity.nick }) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(identity.nick, restored.nick);
        try std.testing.expect(restored.visible.equal(identity.username, identity.host));
        try std.testing.expect(restored.frontiers.get(new_observer).?.equal(identity.username, identity.host));
        try std.testing.expect(!restored.frontiers.contains(monitorIdFromClient(f.observer)));
    }
    const restored_conn = target.connFor(clientIdFromMonitor(new_observer)).?;
    const restored_wire = try copyTestSendQ(a, restored_conn);
    defer a.free(restored_wire);
    try std.testing.expectEqualSlices(u8, accepted_wire, restored_wire);
    _ = try target.activatePendingSocketIo();
    try std.testing.expect(restored_conn.recv_armed and restored_conn.send_armed);
    _ = try target.rx().ring.submit();
    var peer = LiveClient{ .fd = sockets[1] };
    try recvUntil(&peer, accepted_wire, 300);
    try std.testing.expectEqualSlices(u8, accepted_wire, peer.written());
    try std.testing.expect(!restored_conn.closing);
}

test "departure output owner survives peer destruction and orders plaintext WS TLS before later WHOIS" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]?tls_conn.Version{ null, .tls12, .tls13 }) |version| {
        for ([_]bool{ false, true }) |use_ws| {
            const output_pair: ?*DaemonOutputTestPair = if (version) |v| try DaemonOutputTestPair.create(v) else null;
            defer if (output_pair) |pair| pair.destroy();
            var f = try RemoteHostNotifyFixtureForTest.create();
            defer f.deinit();
            try f.deliver("#departure-output", "old.public", 100);
            try f.join(f.observer, "#departure-output");
            const conn = f.server.connFor(f.observer).?;
            resetTestSendQ(conn);
            if (output_pair) |pair| {
                const empty = try tls_conn.TlsConn.init(a, pair.tls.cfg13);
                const owned = a.create(tls_conn.TlsConn) catch |err| {
                    var discard = empty;
                    discard.deinit();
                    return err;
                };
                owned.* = pair.tls;
                pair.tls = empty;
                conn.tls = owned;
                conn.is_tls = true;
            }
            if (use_ws) {
                const ws = try a.create(WsState);
                ws.* = .{ .phase = .open };
                conn.ws = ws;
            }
            const sequence_before = if (conn.tls) |tls| switch (tls.engine) {
                inline .tls12, .tls13 => |engine| engine.app_write_seq,
                .undecided => unreachable,
            } else 0;
            conn.sendq_cap = 1;
            conn.send_buf[0] = 'X';
            conn.send_len = 1;
            try f.deliver("#departure-output", "new.public", 200);
            f.server.world.lockWrite();
            {
                defer f.server.world.unlockWrite();
                try f.server.closeConn(f.server.connFor(f.peer).?.token, "independent departure image");
                f.link = null;
                try std.testing.expect(f.server.connFor(f.peer) == null);
                try std.testing.expect(f.server.remote_departures != null);
                try std.testing.expect(f.server.attachment_delivery_spool.hasOutputBarrier(monitorIdFromClient(f.observer)));
                try appendToConn(conn, ":server NOTICE HostObserver :later output\r\n");
                try f.server.processLiveLine(f.observer, conn, "WHOIS RemoteHost");
                try std.testing.expectEqual(@as(usize, 1), conn.send_len);
                try std.testing.expect(!conn.closing);
                if (conn.tls) |tls| try std.testing.expectEqual(sequence_before, switch (tls.engine) {
                    inline .tls12, .tls13 => |engine| engine.app_write_seq,
                    .undecided => unreachable,
                });
                if (conn.ws) |ws| try std.testing.expectEqual(@as(usize, 0), ws.tx_len);
                try std.testing.expect(f.server.upgradeContinuityBlockerLocked() != null);
            }
            // Ordinary owner maintenance, with no further peer/client bytes.
            resetTestSendQ(conn);
            conn.sendq_cap = default_sendq_cap;
            f.server.world.lockWrite();
            f.server.drainAttachmentSpoolForCurrentReactorDeep();
            f.server.world.unlockWrite();
            const queued = try daemonOutputQueued(a, conn);
            defer a.free(queued);
            const decrypted = if (output_pair) |pair| try pair.decode(queued) else try a.dupe(u8, queued);
            defer a.free(decrypted);
            var plaintext: std.ArrayList(u8) = .empty;
            defer plaintext.deinit(a);
            if (use_ws) {
                var offset: usize = 0;
                while (offset < decrypted.len) {
                    const frame = try websocket.decodeFrame(WsState.max_frame, .server_to_client, decrypted[offset..], &.{});
                    try std.testing.expectEqual(websocket.Opcode.text, frame.frame.opcode);
                    try plaintext.appendSlice(a, frame.frame.payload);
                    try plaintext.appendSlice(a, "\r\n");
                    offset += frame.consumed;
                }
            } else try plaintext.appendSlice(a, decrypted);
            const output = plaintext.items;
            const host = std.mem.indexOf(u8, output, " CHGHOST remote new.public\r\n") orelse return error.TestUnexpectedResult;
            const quit = std.mem.indexOf(u8, output, " QUIT :replay-a.test replay-b.test\r\n") orelse return error.TestUnexpectedResult;
            const later = std.mem.indexOf(u8, output, " :later output\r\n") orelse return error.TestUnexpectedResult;
            const whois_offset = std.mem.indexOf(u8, output, " 401 HostObserver RemoteHost ") orelse return error.TestUnexpectedResult;
            try std.testing.expect(host < quit and quit < later and later < whois_offset);
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, " CHGHOST "));
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, " QUIT "));
            try std.testing.expect(f.server.remote_departures == null);
            try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.outputBarrierCount());
            try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
            try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
            try std.testing.expect(conn.output_barrier_server == null);
            try std.testing.expect(!conn.closing);
        }
    }
}

test "departure output owner JOIN funding refusal retains ordered transition and frontier until maintenance retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.join(f.observer, "#join-funding");
    const conn = f.server.connFor(f.observer).?;
    resetTestSendQ(conn);
    const config = f.server.attachment_delivery_spool.config;
    f.server.attachment_delivery_spool.config.max_total_bytes = 0;
    try f.deliver("#join-funding", "joined.public", 100);
    const peer = f.server.connFor(f.peer).?;
    try std.testing.expect(peer.identity_publication_retry);
    try std.testing.expect(peer.pending_join_publication != null);
    try std.testing.expectEqual(@as(usize, 1), peer.pending_join_publication.?.count);
    try std.testing.expect(!peer.closing);
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expect(f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" }) == null);
    f.server.attachment_delivery_spool.config = config;
    f.server.world.lockWrite();
    f.server.retryPendingRemoteMemberships();
    f.server.world.unlockWrite();
    try std.testing.expect(!peer.identity_publication_retry);
    try std.testing.expect(peer.pending_join_publication == null);
    try std.testing.expect(!peer.closing and !conn.closing);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, conn.send_buf[0..conn.send_len], ":RemoteHost!remote@joined.public JOIN :#join-funding\r\n"));
    const projection = f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" }) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("joined.public", projection.frontiers.get(monitorIdFromClient(f.observer)).?.host);
}

test "departure output owner retained JOIN allocation cuts publish once after exact retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var saw_failure = false;
    for (0..96) |cut| {
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        try f.join(f.observer, "#join-cut");
        const conn = f.server.connFor(f.observer).?;
        resetTestSendQ(conn);
        const config = f.server.attachment_delivery_spool.config;
        f.server.attachment_delivery_spool.config.max_total_bytes = 0;
        try f.deliver("#join-cut", "retry.public", 100);
        f.server.attachment_delivery_spool.config = config;
        const peer = f.server.connFor(f.peer).?;
        try std.testing.expect(peer.pending_join_publication != null);
        const owned = peer.pending_join_publication.?;
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = cut });
        f.server.allocator = fault.allocator();
        f.server.attachment_delivery_spool.allocator = fault.allocator();
        f.server.world.lockWrite();
        f.server.drainIdentityTransitions(peer, f.link.?);
        f.server.world.unlockWrite();
        f.server.allocator = a;
        f.server.attachment_delivery_spool.allocator = a;
        const completed = peer.pending_join_publication == null;
        if (!completed) {
            saw_failure = true;
            try std.testing.expect(peer.identity_publication_retry);
            try std.testing.expect(peer.pending_join_publication.? == owned);
            try std.testing.expectEqual(@as(usize, 0), conn.send_len);
            try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
            try std.testing.expect(f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" }) == null);
            f.server.world.lockWrite();
            f.server.drainIdentityTransitions(peer, f.link.?);
            f.server.world.unlockWrite();
        }
        try std.testing.expect(peer.pending_join_publication == null);
        try std.testing.expect(!peer.identity_publication_retry);
        try std.testing.expect(!peer.closing and !conn.closing);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, conn.send_buf[0..conn.send_len], ":RemoteHost!remote@retry.public JOIN :#join-cut\r\n"));
        const projection = f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" }) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("retry.public", projection.frontiers.get(monitorIdFromClient(f.observer)).?.host);
        if (completed) {
            try std.testing.expect(saw_failure);
            return;
        }
    }
    return error.TestUnexpectedResult;
}

test "departure output owner exact physical close retires image barrier and tail without generation inheritance" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#departure-generation", "old.public", 100);
    try f.join(f.observer, "#departure-generation");
    const conn = f.server.connFor(f.observer).?;
    resetTestSendQ(conn);
    conn.sendq_cap = 1;
    conn.send_buf[0] = 'X';
    conn.send_len = 1;
    try f.deliver("#departure-generation", "new.public", 200);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try f.server.closeConn(f.server.connFor(f.peer).?.token, "independent generation image");
        f.link = null;
        try appendToConn(conn, ":server NOTICE HostObserver :owned tail\r\n");
        try std.testing.expect(f.server.attachment_delivery_spool.hasUncheckpointedOutput());
        try f.server.closeConn(conn.token, "exact physical terminal receipt");
        try std.testing.expect(f.server.connFor(f.observer) == null);
        try std.testing.expect(!f.server.attachment_delivery_spool.hasOutputBarrier(monitorIdFromClient(f.observer)));
        try std.testing.expect(!f.server.attachment_delivery_spool.hasPendingOutput(monitorIdFromClient(f.observer)));
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        try std.testing.expect(f.server.remote_departures == null);
        try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
    }
    const replacement = try f.observerClient("ReplacementObserver");
    try std.testing.expectEqual(f.observer.slot, replacement.slot);
    try std.testing.expect(f.observer.gen != replacement.gen);
    const fresh = f.server.connFor(replacement).?;
    try std.testing.expect(fresh.output_barrier_server == null);
    resetTestSendQ(fresh);
    f.server.world.lockWrite();
    try appendToConn(fresh, ":server NOTICE ReplacementObserver :fresh generation\r\n");
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(":server NOTICE ReplacementObserver :fresh generation\r\n", fresh.send_buf[0..fresh.send_len]);
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, fresh.send_buf[0..fresh.send_len], "owned tail"));
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, fresh.send_buf[0..fresh.send_len], " QUIT "));
}

const RemotePublicationCandidateForTest = struct {
    pair: *SessionReplayTestPair,
    id: client_model.ClientId,

    fn create(f: *RemoteHostNotifyFixtureForTest, initiator: bool) !@This() {
        return createWithPeer(f, initiator, 0x32, true);
    }

    fn createWithPeer(f: *RemoteHostNotifyFixtureForTest, initiator: bool, remote_seed: u8, pumped: bool) !@This() {
        const a = std.testing.allocator;
        const pair = try a.create(SessionReplayTestPair);
        errdefer a.destroy(pair);
        pair.* = if (pumped)
            try SessionReplayTestPair.initWithSeeds(a, 0x31, remote_seed)
        else blk: {
            const base_now: u64 = @intCast(@max(20, f.server.nowMs()));
            break :blk try SessionReplayTestPair.initUnpumpedWithSeedsNamesGroupAndNow(a, 0x31, remote_seed, "replay-a.test", "replay-b.test", false, base_now, 60_000);
        };
        pair.rebindIdentities();
        errdefer pair.deinit();
        const owned = try a.create(secured_s2s_link.SecuredLink);
        errdefer a.destroy(owned);
        const empty = try secured_s2s_link.SecuredLink.init(.{ .allocator = a, .role = .initiator, .identity = &pair.ida, .local_prekey = pair.a.local_prekey, .cfg = pair.a.cfg, .rng = std.testing.io, .server_name = "retired-candidate.test" });
        owned.* = pair.a;
        pair.a = empty;
        errdefer owned.deinit();
        SessionReplayTestPair.rebindLinkIdentity(owned, &f.pair.ida);
        owned.setLocalNickResolver(f.server.localNickResolver());
        owned.setResidenceVerifier(f.server.residenceVerifier());
        owned.setSessionTokenResolver(f.server.sessionTokenResolver());
        owned.setSessionTokenNickAuthorizer(f.server.sessionTokenNickAuthorizer());
        const id = try f.server.rx().clients.alloc(ConnState.init(-1));
        const conn = f.server.connFor(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = a;
        conn.test_sendq_capture = true;
        conn.s2s_secured = owned;
        owned.setMembershipIdentityPreparer(f.server.remoteMembershipIdentityPreparerFor(conn, owned));
        conn.s2s_initiator = initiator;
        return .{ .pair = pair, .id = id };
    }

    fn deinit(self: *@This()) void {
        self.pair.deinit();
        std.testing.allocator.destroy(self.pair);
    }
};

test "canonical mesh capture refuses genuine JUPE establishment after canceled retained reply with no descriptor transfer" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    const admitted_peer = f.server.connFor(f.peer).?;
    const admission = admitted_peer.s2s_semantic_admission.?;
    try std.testing.expect(f.server.canonicalMeshCaptureOwner(admitted_peer));
    admitted_peer.s2s_semantic_admission = null;
    try std.testing.expect(!f.server.canonicalMeshCaptureOwner(admitted_peer));
    var stale_admission = admission;
    stale_admission.gen +%= 1;
    admitted_peer.s2s_semantic_admission = stale_admission;
    try std.testing.expect(!f.server.canonicalMeshCaptureOwner(admitted_peer));
    admitted_peer.s2s_semantic_admission = admission;
    try std.testing.expect(f.server.canonicalMeshCaptureOwner(admitted_peer));
    try f.server.server_jupe.add("replay-b.test", "capture admission test", "test", f.server.nowMs(), 0);
    var candidate_fixture = try RemotePublicationCandidateForTest.createWithPeer(&f, true, 0x32, false);
    defer candidate_fixture.deinit();
    const candidate = f.server.connFor(candidate_fixture.id).?;
    const link = candidate.s2s_secured.?;
    for (0..64) |round| {
        var outgoing: std.ArrayList(u8) = .empty;
        defer outgoing.deinit(a);
        try outgoing.appendSlice(a, link.outbound());
        link.clearOutbound();
        const queued = try copyTestSendQ(a, candidate);
        defer a.free(queued);
        try outgoing.appendSlice(a, queued);
        resetTestSendQ(candidate);
        if (outgoing.items.len != 0) try candidate_fixture.pair.b.feed(outgoing.items, @as(u64, @intCast(@max(20, f.server.nowMs()))) + @as(u64, @intCast(round + 1)));
        const incoming = try a.dupe(u8, candidate_fixture.pair.b.outbound());
        defer a.free(incoming);
        candidate_fixture.pair.b.clearOutbound();
        if (incoming.len != 0) {
            f.server.world.lockWrite();
            f.server.driveS2sSecured(candidate, link, incoming);
            f.server.world.unlockWrite();
        }
        if (candidate.closing) break;
    }
    try std.testing.expect(link.established() and candidate.closing and candidate.s2s_dedup);
    try std.testing.expect(candidate.s2s_semantic_admission == null);
    const pending = try copyTestSendQ(a, candidate);
    defer a.free(pending);
    try std.testing.expect(pending.len != 0);
    // Dispatch the exact canceled-SEND completion while the owner is quiesced.
    // The reply remains byte-identical; cancellation grants no admission.
    candidate.send_armed = true;
    candidate.send_cancel_pending = true;
    candidate.send_submitted_len = candidate.send_len - candidate.send_offset;
    candidate.send_submitted_offset = candidate.send_offset;
    f.server.rx().socket_io_quiescing = true;
    try f.server.handleSend(.{ .token = candidate.token, .res = -@as(i32, @backingInt(linux.E.CANCELED)), .more = false, .notif = false });
    f.server.rx().socket_io_quiescing = false;
    try std.testing.expect(!candidate.send_armed and !candidate.send_cancel_pending);
    const after = try copyTestSendQ(a, candidate);
    defer a.free(after);
    try std.testing.expectEqualSlices(u8, pending, after);
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(a);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| a.free(blob);
        blobs.deinit(a);
    }
    try std.testing.expect(!f.server.sealSecuredLink(candidate, link, &pieces, &blobs));
    try std.testing.expectEqual(@as(usize, 0), pieces.items.len);
    try std.testing.expectEqual(@as(usize, 0), blobs.items.len);
    var carried: [16]linux.fd_t = undefined;
    var fd_count: usize = 0;
    var counts: LinuxServer.SealCounts = .{};
    f.server.world.lockWrite();
    f.server.sealShardClients(f.server.rx(), &pieces, &blobs, &carried, &fd_count, &counts);
    f.server.world.unlockWrite();
    try std.testing.expect(counts.s2s_preserve_failed);
    try std.testing.expectEqual(@as(usize, 0), fd_count);
    try std.testing.expect(candidate.s2s_semantic_admission == null);
}

const LegacyPublicationCandidateForTest = struct {
    remote: *s2s_link.S2sLink,
    id: client_model.ClientId,

    fn create(f: *RemoteHostNotifyFixtureForTest, initiator: bool) !@This() {
        const a = std.testing.allocator;
        const local = try a.create(s2s_link.S2sLink);
        errdefer a.destroy(local);
        var local_key = try f.pair.ida.sign_kp.clone();
        local.init(.{ .allocator = a, .local_node_id = f.pair.ida.shortId(), .remote_node_id = f.pair.idb.shortId(), .local_epoch_ms = 1, .server_name = "replay-a.test", .signing_key = local_key }) catch |err| {
            local_key.deinit();
            return err;
        };
        local_key.secret_key.page = null;
        errdefer local.deinit();
        const remote = try a.create(s2s_link.S2sLink);
        errdefer a.destroy(remote);
        var remote_key = try f.pair.idb.sign_kp.clone();
        remote.init(.{ .allocator = a, .local_node_id = f.pair.idb.shortId(), .remote_node_id = f.pair.ida.shortId(), .local_epoch_ms = 2, .server_name = "zz-legacy-owner.test", .signing_key = remote_key }) catch |err| {
            remote_key.deinit();
            return err;
        };
        remote_key.secret_key.page = null;
        errdefer remote.deinit();
        const id = try f.server.rx().clients.alloc(ConnState.init(-1));
        const conn = f.server.connFor(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = a;
        conn.test_sendq_capture = true;
        conn.s2s_initiator = initiator;
        conn.s2s = local;
        local.setMembershipIdentityPreparer(f.server.remoteMembershipIdentityPreparerFor(conn, local));
        return .{ .remote = remote, .id = id };
    }

    fn deinit(self: *@This()) void {
        self.remote.deinit();
        std.testing.allocator.destroy(self.remote);
    }

    fn queueEstablishingFlight(self: *@This(), f: *RemoteHostNotifyFixtureForTest) !void {
        const local = f.server.connFor(self.id).?.s2s.?;
        try local.start(50);
        const opening = try std.testing.allocator.dupe(u8, local.outbound());
        defer std.testing.allocator.free(opening);
        local.clearOutbound();
        try self.remote.feed(opening, 100, 7);
        try std.testing.expect(self.remote.established() and !local.established());
        try std.testing.expect(!self.remote.supportsSessionReplicaV2());
    }

    fn drive(self: *@This(), f: *RemoteHostNotifyFixtureForTest) void {
        const conn = f.server.connFor(self.id).?;
        f.server.driveS2s(conn, conn.s2s.?, self.remote.outbound());
        self.remote.clearOutbound();
    }
};

test "retained remote publication legacy establishing identity hook refuses unadmitted exact owner before any visible mutation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]bool{ false, true }) |accept| {
        var phase: []const u8 = "admitted legacy predecessor";
        errdefer std.debug.print("legacy establishing owner failure accept={} phase={s}\n", .{ accept, phase });
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        var old_fixture = try LegacyPublicationCandidateForTest.create(&f, false);
        defer old_fixture.deinit();
        try old_fixture.queueEstablishingFlight(&f);
        f.server.world.lockWrite();
        old_fixture.drive(&f);
        f.server.world.unlockWrite();
        const old = f.server.connFor(old_fixture.id).?;
        try std.testing.expect(f.server.meshRetainsSemanticOwner(old));
        try old_fixture.remote.sendMembership("#legacy-owner", "RemoteHost", 0, 100, true, .{ .username = "remote", .host = "old.public" }, "");
        f.server.world.lockWrite();
        old_fixture.drive(&f);
        f.server.world.unlockWrite();
        try f.join(f.observer, "#legacy-owner");
        const observer = f.server.connFor(f.observer).?;
        resetTestSendQ(observer);
        const config = f.server.attachment_delivery_spool.config;
        f.server.attachment_delivery_spool.config.max_total_bytes = 0;
        const op: u4 = @truncate(world_model.MemberModes.fromModes(&.{.op}).bits);
        try old_fixture.remote.sendMembership("#legacy-owner", "RemoteHost", op, 200, true, .{ .username = "remote", .host = "old.public" }, "StatusSetter");
        f.server.world.lockWrite();
        old_fixture.drive(&f);
        f.server.world.unlockWrite();
        try std.testing.expect(old.identity_publication_retry);
        // Restore allocation/output capacity without retrying the predecessor.
        // An unbound preparer could now commit its candidate CHGHOST immediately.
        f.server.attachment_delivery_spool.config = config;
        const key: RemoteVisibleKey = .{ .node = f.pair.idb.shortId(), .nick = "RemoteHost" };
        const prior = f.server.remote_visible_identities.get(key) orelse return error.TestUnexpectedResult;
        const frontier = prior.frontiers.get(monitorIdFromClient(f.observer)).?;
        try std.testing.expectEqualStrings("old.public", prior.visible.host);
        try std.testing.expectEqualStrings("old.public", frontier.host);

        phase = "signed legacy final flight with initial and newer identity";
        var candidate_fixture = try LegacyPublicationCandidateForTest.create(&f, true);
        defer candidate_fixture.deinit();
        try candidate_fixture.queueEstablishingFlight(&f);
        try candidate_fixture.remote.sendMembership("#legacy-owner", "RemoteHost", 0, 100, true, .{ .username = "remote", .host = "old.public" }, "");
        try candidate_fixture.remote.sendMembership("#legacy-owner", "RemoteHost", op, 300, true, .{ .username = "remote", .host = "new.public" }, "");
        f.server.world.lockWrite();
        candidate_fixture.drive(&f);
        f.server.world.unlockWrite();
        const candidate = f.server.connFor(candidate_fixture.id).?;
        const candidate_link = candidate.s2s.?;
        try std.testing.expect(candidate_link.established() and !candidate_link.supportsSessionReplicaV2());
        try std.testing.expect(candidate.s2s_collision_waiting and candidate.s2s_semantic_admission == null);
        try std.testing.expect(candidate_link.membershipDispatchPaused());
        try std.testing.expectEqualStrings("old.public", candidate_link.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?.host);
        try std.testing.expect(f.server.remote_visible_identities.get(key).? == prior);
        try std.testing.expectEqualStrings("old.public", prior.visible.host);
        try std.testing.expectEqualStrings("old.public", prior.frontiers.get(monitorIdFromClient(f.observer)).?.host);
        try std.testing.expectEqual(@as(usize, 0), observer.send_len);
        try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());

        phase = "rejection or admitted retry exactly once";
        f.server.world.lockWrite();
        {
            defer f.server.world.unlockWrite();
            if (!accept) {
                try std.testing.expectError(error.PendingMembership, f.server.closeConn(candidate.token, "legacy candidate rejected"));
                f.server.retryPendingRemoteMemberships();
                f.server.retryPendingRemoteMemberships();
                if (f.server.connFor(candidate_fixture.id)) |retiring| {
                    try std.testing.expect(retiring.s2s_collision_rejected);
                    retiring.s2s_dedup_drain_deadline_ms = f.server.nowMs() - 1;
                    f.server.progressS2sDedupDrain(retiring);
                }
                try std.testing.expect(f.server.connFor(candidate_fixture.id) == null);
            }
            f.server.retryPendingRemoteMemberships();
        }
        const status_line = ":StatusSetter MODE #legacy-owner +o RemoteHost\r\n";
        const host_line = ":RemoteHost!remote@old.public CHGHOST remote new.public\r\n";
        try std.testing.expectEqualStrings(if (accept) status_line ++ host_line else status_line, observer.send_buf[0..observer.send_len]);
        const visible = f.server.remote_visible_identities.get(key) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(if (accept) "new.public" else "old.public", visible.visible.host);
        try std.testing.expectEqualStrings(if (accept) "new.public" else "old.public", visible.frontiers.get(monitorIdFromClient(f.observer)).?.host);
        if (accept) {
            try std.testing.expect(f.server.meshRetainsSemanticOwner(candidate));
            try std.testing.expect(!candidate_link.membershipDispatchPaused());
        }
        f.server.world.lockWrite();
        f.server.retryPendingRemoteMemberships();
        f.server.world.unlockWrite();
        try std.testing.expectEqualStrings(if (accept) status_line ++ host_line else status_line, observer.send_buf[0..observer.send_len]);
    }
}

test "retained remote publication direct continuity preserves PART rejoin terminal and stale PART stale first and status difference" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const Case = enum { status, rejoin, terminal, stale, stale_part };
    for ([_]Case{ .status, .rejoin, .terminal, .stale, .stale_part }) |case| {
        errdefer std.debug.print("direct continuity failure case={s}\n", .{@tagName(case)});
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        var old_fixture = try LegacyPublicationCandidateForTest.create(&f, false);
        defer old_fixture.deinit();
        try old_fixture.queueEstablishingFlight(&f);
        f.server.world.lockWrite();
        old_fixture.drive(&f);
        f.server.world.unlockWrite();
        const op: u4 = @truncate(world_model.MemberModes.fromModes(&.{.op}).bits);
        const voice: u4 = @truncate(world_model.MemberModes.fromModes(&.{.voice}).bits);
        try old_fixture.remote.sendMembership("#continuity", "RemoteHost", op, if (case == .stale_part) 300 else 200, true, .{ .username = "remote", .host = "old.public" }, "");
        f.server.world.lockWrite();
        old_fixture.drive(&f);
        f.server.world.unlockWrite();
        try f.join(f.observer, "#continuity");
        const observer = f.server.connFor(f.observer).?;
        resetTestSendQ(observer);
        var candidate_fixture = try LegacyPublicationCandidateForTest.create(&f, true);
        defer candidate_fixture.deinit();
        try candidate_fixture.queueEstablishingFlight(&f);
        if (case == .rejoin or case == .terminal) {
            try candidate_fixture.remote.sendMembership("#continuity", "RemoteHost", op, 200, true, .{ .username = "remote", .host = "old.public" }, "");
            try candidate_fixture.remote.sendMembership("#continuity", "RemoteHost", 0, 250, false, .{ .username = "remote", .host = "old.public" }, "");
            if (case == .rejoin) try candidate_fixture.remote.sendMembership("#continuity", "RemoteHost", op, 300, true, .{ .username = "remote", .host = "old.public" }, "StatusSetter");
        } else if (case == .stale_part) {
            try candidate_fixture.remote.sendMembership("#continuity", "RemoteHost", 0, 100, true, .{ .username = "remote", .host = "old.public" }, "");
            try candidate_fixture.remote.sendMembership("#continuity", "RemoteHost", 0, 200, false, .{ .username = "remote", .host = "old.public" }, "");
        } else if (case == .stale) {
            try candidate_fixture.remote.sendMembership("#continuity", "RemoteHost", 0, 100, true, .{ .username = "remote", .host = "old.public" }, "");
            try candidate_fixture.remote.sendMembership("#continuity", "RemoteHost", op, 300, true, .{ .username = "remote", .host = "old.public" }, "StatusSetter");
        } else {
            try candidate_fixture.remote.sendMembership("#continuity", "RemoteHost", voice, 300, true, .{ .username = "remote", .host = "old.public" }, "StatusSetter");
        }
        f.server.world.lockWrite();
        candidate_fixture.drive(&f);
        f.server.world.unlockWrite();
        const output = observer.send_buf[0..observer.send_len];
        try std.testing.expectEqual(@as(usize, @intFromBool(case == .rejoin)), std.mem.count(u8, output, " JOIN "));
        try std.testing.expectEqual(@as(usize, @intFromBool(case == .rejoin or case == .terminal)), std.mem.count(u8, output, " PART "));
        try std.testing.expectEqual(@as(usize, @intFromBool(case == .status or case == .rejoin)), std.mem.count(u8, output, " MODE "));
        if (case == .rejoin) {
            const part = std.mem.indexOf(u8, output, " PART ") orelse return error.TestUnexpectedResult;
            const join = std.mem.indexOf(u8, output, " JOIN ") orelse return error.TestUnexpectedResult;
            const mode = std.mem.indexOf(u8, output, " MODE ") orelse return error.TestUnexpectedResult;
            try std.testing.expect(part < join and join < mode);
        } else if (case == .status) {
            try std.testing.expect(std.mem.indexOf(u8, output, "-o") != null);
            try std.testing.expect(std.mem.indexOf(u8, output, "+v") != null);
        } else if (case == .terminal) {
            try std.testing.expectEqualStrings(":RemoteHost!remote@old.public PART #continuity\r\n", output);
        } else try std.testing.expectEqual(@as(usize, 0), output.len);
        if (case == .stale_part) {
            const restored = f.server.connFor(candidate_fixture.id).?.s2s.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()) orelse return error.TestUnexpectedResult;
            try std.testing.expectEqual(@as(u64, 300), restored.hlc);
            try std.testing.expectEqual(op, restored.status);
        }
        const before = try std.testing.allocator.dupe(u8, output);
        defer std.testing.allocator.free(before);
        f.server.world.lockWrite();
        f.server.retryPendingRemoteMemberships();
        f.server.world.unlockWrite();
        try std.testing.expectEqualStrings(before, observer.send_buf[0..observer.send_len]);
    }
}

test "retained remote publication predecessor route staging allocation cuts retain exact waiting generation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var saw_failure = false;
    for (0..96) |cut| {
        errdefer std.debug.print("predecessor route staging failure cut={d}\n", .{cut});
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        var old_fixture = try LegacyPublicationCandidateForTest.create(&f, false);
        defer old_fixture.deinit();
        try old_fixture.queueEstablishingFlight(&f);
        f.server.world.lockWrite();
        old_fixture.drive(&f);
        f.server.world.unlockWrite();
        const op: u4 = @truncate(world_model.MemberModes.fromModes(&.{.op}).bits);
        try old_fixture.remote.sendMembership("#staging-cut", "RemoteHost", op, 300, true, .{ .username = "remote", .host = "old.public" }, "");
        f.server.world.lockWrite();
        old_fixture.drive(&f);
        f.server.world.unlockWrite();
        const old = f.server.connFor(old_fixture.id).?;
        var candidate_fixture = try LegacyPublicationCandidateForTest.create(&f, true);
        defer candidate_fixture.deinit();
        try candidate_fixture.queueEstablishingFlight(&f);
        try candidate_fixture.remote.sendMembership("#staging-cut", "RemoteHost", 0, 100, true, .{ .username = "remote", .host = "old.public" }, "");
        const candidate = f.server.connFor(candidate_fixture.id).?;
        const token = candidate.token;
        const link = candidate.s2s.?;
        const signed_wire = try a.dupe(u8, candidate_fixture.remote.outbound());
        defer a.free(signed_wire);
        try link.feed(signed_wire, 100, 7);
        try std.testing.expect(link.established());
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = cut });
        link.peer.routes.allocator = fault.allocator();
        f.server.world.lockWrite();
        const deferred = f.server.resolveS2sCollision(candidate, link.remoteName());
        f.server.world.unlockWrite();
        link.peer.routes.allocator = a;
        try std.testing.expectEqualSlices(u8, signed_wire, candidate_fixture.remote.outbound());
        const old_row = old.s2s.?.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()).?;
        try std.testing.expectEqual(@as(u64, 300), old_row.hlc);
        try std.testing.expectEqual(op, old_row.status);
        if (deferred) {
            saw_failure = true;
            try std.testing.expect(fault.has_induced_failure);
            try std.testing.expect(candidate.s2s_collision_waiting and candidate.s2s_semantic_admission == null);
            try std.testing.expect(!old.s2s_dedup);
            try std.testing.expectEqualDeep(token, candidate.token);
            try std.testing.expect(f.server.connFor(candidate_fixture.id) == candidate);
            f.server.world.lockWrite();
            f.server.retryPendingRemoteMemberships();
            f.server.world.unlockWrite();
            try std.testing.expect(candidate.s2s_semantic_admission != null);
        }
        const restored = link.peer.routes.findMemberOwnedBy("RemoteHost", f.pair.idb.shortId()) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u64, 300), restored.hlc);
        try std.testing.expectEqual(op, restored.status);
        if (!deferred) {
            try std.testing.expect(!fault.has_induced_failure and saw_failure);
            return;
        }
    }
    return error.TestUnexpectedResult;
}

test "retained remote publication candidate establishing signed presence stays outside global host hook until canonical admission" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]bool{ false, true }) |before_latch| {
        for ([_]bool{ false, true }) |accept| {
            var phase: []const u8 = "predecessor pressure";
            errdefer std.debug.print("establishing presence failure before_latch={} accept={} phase={s}\n", .{ before_latch, accept, phase });
            var f = try RemoteHostNotifyFixtureForTest.create();
            defer f.deinit();
            try f.deliver("#presence-collision", "old.public", 100);
            try f.join(f.observer, "#presence-collision");
            resetTestSendQ(f.server.connFor(f.observer).?);
            const config = f.server.attachment_delivery_spool.config;
            f.server.attachment_delivery_spool.config.max_total_bytes = 0;
            try f.pair.b.sendNickChange("RemoteHost", "PresenceOldRenamed", .{ .username = "remote", .host = "old.public" }, 200);
            try f.drivePending();
            try std.testing.expect(f.server.connFor(f.peer).?.identity_publication_retry);

            phase = "third admitted peer";
            var third_fixture = try RemotePublicationCandidateForTest.createWithPeer(&f, true, 0x35, true);
            defer third_fixture.deinit();
            const third = f.server.connFor(third_fixture.id).?;
            const third_link = third.s2s_secured.?;
            f.server.world.lockWrite();
            f.server.driveS2sSecured(third, third_link, "");
            f.server.world.unlockWrite();
            try std.testing.expect(f.server.meshRetainsSemanticOwner(third));
            try third_fixture.pair.b.sendMembership("#third-host-hook", "ThirdHost", 0, 100, true, .{ .username = "third", .host = "third.old" }, "");
            f.server.world.lockWrite();
            f.server.driveS2sSecured(third, third_link, third_fixture.pair.b.outbound());
            third_fixture.pair.b.clearOutbound();
            f.server.world.unlockWrite();

            phase = "genuine final handshake plus signed presence";
            var candidate_fixture = try RemotePublicationCandidateForTest.createWithPeer(&f, true, 0x32, false);
            defer candidate_fixture.deinit();
            const candidate = f.server.connFor(candidate_fixture.id).?;
            const link = candidate.s2s_secured.?;
            var presence_queued = false;
            for (0..64) |round| {
                const outbound = try a.dupe(u8, link.outbound());
                defer a.free(outbound);
                link.clearOutbound();
                if (outbound.len != 0) try candidate_fixture.pair.b.feed(outbound, @as(u64, @intCast(@max(20, f.server.nowMs()))) + @as(u64, @intCast(round + 1)));
                if (!presence_queued and candidate_fixture.pair.b.supportsGuestPresence()) {
                    try std.testing.expect(!link.established());
                    const now = f.server.guestNowMs();
                    var buffer: [mesh_presence_v2.max_wire_len]u8 = undefined;
                    const signed = try mesh_presence_v2.encode(.{
                        .operation = .present,
                        .origin = candidate_fixture.pair.idb.sign_kp.public_key,
                        .guest = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 73 }),
                        .revision = 1,
                        .routing_class = .true_guest,
                        .class_revision = 1,
                        .claim_hlc = 1,
                        .claim_revision = 1,
                        .issued_ms = now,
                        .expires_ms = now + 60_000,
                        .nick = "CandidatePresence",
                        .username = "candidate",
                        .host = "candidate.public",
                        .realname = "Waiting candidate",
                        .server = "replay-b.test",
                        .description = "pre-admission presence",
                    }, &candidate_fixture.pair.idb.sign_kp, &buffer);
                    try std.testing.expect(try candidate_fixture.pair.b.forwardGuestPresence(signed));
                    presence_queued = true;
                }
                const incoming = try a.dupe(u8, candidate_fixture.pair.b.outbound());
                defer a.free(incoming);
                candidate_fixture.pair.b.clearOutbound();
                if (incoming.len != 0) {
                    if (!before_latch and presence_queued) {
                        f.server.world.lockWrite();
                        f.server.driveS2sSecured(candidate, link, incoming);
                        f.server.world.unlockWrite();
                    } else try link.feed(incoming, @intCast(round + 21));
                }
                if (link.established()) break;
            }
            try std.testing.expect(presence_queued and link.established());
            try std.testing.expectEqual(@as(usize, 1), link.inner.?.peer.guest_presence.items.len);
            try std.testing.expect(candidate.s2s_semantic_admission == null);
            try std.testing.expect(!f.server.meshRetainsSemanticOwner(candidate));
            try std.testing.expectEqual(!before_latch, candidate.s2s_collision_waiting);
            try std.testing.expect(f.server.liveOrdinaryGuest("CandidatePresence") == null);

            phase = "third peer invokes global hook before candidate admission";
            try third_fixture.pair.b.sendMembership("#third-host-hook", "ThirdHost", 0, 200, true, .{ .username = "third", .host = "third.new" }, "");
            f.server.world.lockWrite();
            {
                defer f.server.world.unlockWrite();
                f.server.driveS2sSecured(third, third_link, third_fixture.pair.b.outbound());
                third_fixture.pair.b.clearOutbound();
                // Exercise the exact global hook as well as its normal identity
                // update trigger, including the leaf-established pre-latch cut.
                try f.server.admitPriorGuestPresenceForHostHook();
                try std.testing.expect(f.server.liveOrdinaryGuest("CandidatePresence") == null);
                try std.testing.expectEqual(@as(usize, 1), link.inner.?.peer.guest_presence.items.len);
                if (before_latch) try std.testing.expect(f.server.resolveS2sCollision(candidate, link.remoteName()));
            }
            try std.testing.expect(candidate.s2s_collision_waiting);
            try std.testing.expect(f.server.meshRetainsIngress(candidate));
            try std.testing.expect(!f.server.meshRetainsSemanticOwner(candidate));

            phase = "canonical handoff or exact candidate rejection";
            f.server.world.lockWrite();
            {
                defer f.server.world.unlockWrite();
                if (!accept) {
                    try std.testing.expectError(error.PendingMembership, f.server.closeConn(candidate.token, "waiting candidate rejected"));
                    f.server.retryPendingRemoteMemberships();
                    f.server.retryPendingRemoteMemberships();
                    if (f.server.connFor(candidate_fixture.id)) |retiring| {
                        try std.testing.expect(retiring.s2s_collision_rejected);
                        retiring.s2s_dedup_drain_deadline_ms = f.server.nowMs() - 1;
                        f.server.progressS2sDedupDrain(retiring);
                    }
                    try std.testing.expect(f.server.connFor(candidate_fixture.id) == null);
                    try f.server.admitPriorGuestPresenceForHostHook();
                    try std.testing.expect(f.server.liveOrdinaryGuest("CandidatePresence") == null);
                }
                f.server.attachment_delivery_spool.config = config;
                f.server.retryPendingRemoteMemberships();
                if (accept) {
                    try std.testing.expect(candidate.s2s_semantic_admission != null);
                    try std.testing.expect(f.server.meshRetainsSemanticOwner(candidate));
                    const visible = f.server.liveOrdinaryGuest("CandidatePresence") orelse return error.TestUnexpectedResult;
                    try std.testing.expectEqual(@as(u64, 1), visible.revision);
                    try std.testing.expectEqualStrings("candidate.public", visible.host);
                    try std.testing.expectEqual(@as(usize, 0), link.inner.?.peer.guest_presence.items.len);
                    const count = f.server.guest_presence.?.retainedCount();
                    try f.server.admitPriorGuestPresenceForHostHook();
                    f.server.retryPendingRemoteMemberships();
                    try std.testing.expectEqual(count, f.server.guest_presence.?.retainedCount());
                    try std.testing.expectEqual(@as(u64, 1), f.server.liveOrdinaryGuest("CandidatePresence").?.revision);
                }
            }
        }
    }
}

test "retained remote publication preferred duplicate waits for NICK or JOIN custody including transport down predecessor" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]bool{ false, true }) |joining| {
        for ([_]bool{ false, true }) |transport_down| {
            var phase: []const u8 = "fixture setup";
            errdefer std.debug.print("deferred collision failure joining={} transport_down={} phase={s}\n", .{ joining, transport_down, phase });
            var f = try RemoteHostNotifyFixtureForTest.create();
            defer f.deinit();
            if (!joining) try f.deliver("#collision-publication", "old.public", 100);
            try f.join(f.observer, "#collision-publication");
            const observer = f.server.connFor(f.observer).?;
            resetTestSendQ(observer);
            const config = f.server.attachment_delivery_spool.config;
            f.server.attachment_delivery_spool.config.max_total_bytes = 0;
            if (joining) {
                try f.deliver("#collision-publication", "old.public", 200);
            } else {
                try f.pair.b.sendNickChange("RemoteHost", "CollisionRenamed", .{ .username = "remote", .realname = "Remote subject", .host = "old.public" }, 200);
                try f.drivePending();
            }
            phase = "retained predecessor publication";
            const old = f.server.connFor(f.peer).?;
            try std.testing.expect(old.identity_publication_retry);
            try std.testing.expect(if (joining) old.pending_join_publication != null else old.pending_identity_publication != null);
            if (transport_down) {
                try std.testing.expectError(error.PendingMembership, f.server.closeConn(old.token, "predecessor transport failed"));
                try std.testing.expect(old.s2s_transport_down);
            }
            var obsolete_id: ?client_model.ClientId = null;
            if (transport_down) {
                // A stale predecessor may first attract a nonpreferred redial.
                // A later preferred candidate replaces only that unadmitted
                // waiter, including exact receive-copy credit cleanup.
                var obsolete_fixture = try RemotePublicationCandidateForTest.create(&f, false);
                defer obsolete_fixture.deinit();
                obsolete_id = obsolete_fixture.id;
                const obsolete = f.server.connFor(obsolete_fixture.id).?;
                f.server.world.lockWrite();
                {
                    defer f.server.world.unlockWrite();
                    try std.testing.expect(f.server.resolveS2sCollision(obsolete, obsolete.s2s_secured.?.remoteName()));
                    try std.testing.expect(obsolete.s2s_collision_waiting);
                    try obsolete_fixture.pair.b.sendMembership("#obsolete-candidate", "NeverAdmitted", 0, 250, true, .{}, "");
                    const unadmitted = obsolete_fixture.pair.b.outbound();
                    try std.testing.expect(unadmitted.len <= obsolete.recv_buf.len);
                    @memcpy(obsolete.recv_buf[0..unadmitted.len], unadmitted);
                    try f.server.retainPausedMeshRecv(obsolete, .{ .token = obsolete.token, .res = @intCast(unadmitted.len), .more = false });
                }
            }
            phase = "preferred candidate authenticated deferral";
            var candidate_fixture = try RemotePublicationCandidateForTest.create(&f, true);
            defer candidate_fixture.deinit();
            const candidate = f.server.connFor(candidate_fixture.id).?;
            const link = candidate.s2s_secured.?;
            try std.testing.expect(link.established());
            try std.testing.expect(LinuxServer.sameS2sPeer(old, candidate));
            f.server.world.lockWrite();
            const deferred = f.server.resolveS2sCollision(candidate, link.remoteName());
            f.server.world.unlockWrite();
            try std.testing.expect(deferred and candidate.s2s_collision_waiting);
            try std.testing.expect(!candidate.meshAdmissionOpen() and !candidate.isActiveMeshPeer());
            try std.testing.expect(!old.s2s_dedup);
            try std.testing.expectEqual(@as(usize, 0), observer.send_len);
            // Repeated authenticated equal-role duplicates keep the selected
            // preferred candidate and retire every extra exact generation.
            phase = "repeated duplicate retirement";
            for (0..3) |duplicate_index| {
                errdefer std.debug.print("duplicate retirement index={d}\n", .{duplicate_index});
                var duplicate = try RemotePublicationCandidateForTest.create(&f, true);
                defer duplicate.deinit();
                const extra = f.server.connFor(duplicate.id).?;
                f.server.world.lockWrite();
                {
                    defer f.server.world.unlockWrite();
                    try std.testing.expect(f.server.resolveS2sCollision(extra, extra.s2s_secured.?.remoteName()));
                    f.server.retryPendingRemoteMemberships();
                }
                if (f.server.connFor(duplicate.id)) |remaining| {
                    try std.testing.expect(remaining.s2s_dedup and !remaining.s2s_collision_waiting);
                    remaining.s2s_dedup_drain_deadline_ms = f.server.nowMs() - 1;
                    f.server.world.lockWrite();
                    f.server.progressS2sDedupDrain(remaining);
                    f.server.world.unlockWrite();
                }
                try std.testing.expect(f.server.connFor(duplicate.id) == null);
            }
            phase = "bounded waiter and obsolete generation retirement";
            if (obsolete_id) |id| try std.testing.expect(f.server.connFor(id) == null);
            var waiting_count: usize = 0;
            for (f.server.rx().clients.slots.items) |*slot| {
                if (slot.occupied and slot.value.s2s_collision_waiting) waiting_count += 1;
            }
            try std.testing.expectEqual(@as(usize, 1), waiting_count);
            // Feed a genuine encrypted application frame while waiting. Direct
            // admission refuses it; exact owned RECV fallback remains untouched
            // until the predecessor's accepted publication has committed.
            phase = "waiting application refusal and exact receive fallback";
            try candidate_fixture.pair.b.sendMembership("#candidate-only", "CandidateAfterCut", 0, 300, true, .{ .username = "remote", .host = "candidate.public" }, "");
            const wire = candidate_fixture.pair.b.outbound();
            try std.testing.expect(wire.len != 0 and wire.len <= candidate.recv_buf.len);
            f.server.world.lockWrite();
            {
                defer f.server.world.unlockWrite();
                f.server.driveS2sSecured(candidate, link, wire);
                try std.testing.expectEqual(@as(usize, 0), link.channelMembers("#candidate-only").len);
                @memcpy(candidate.recv_buf[0..wire.len], wire);
                try f.server.retainPausedMeshRecv(candidate, .{ .token = candidate.token, .res = @intCast(wire.len), .more = false });
                candidate_fixture.pair.b.clearOutbound();
                f.server.retryPendingRemoteMemberships();
            }
            try std.testing.expect(candidate.s2s_collision_waiting);
            try std.testing.expectEqual(wire.len, candidate.mesh_held_copy_len);
            try std.testing.expectEqual(@as(usize, 0), link.channelMembers("#candidate-only").len);
            try std.testing.expectEqual(@as(usize, 0), observer.send_len);
            phase = "funded handoff maintenance";
            f.server.attachment_delivery_spool.config = config;
            // These capture endpoints have fd=-1. Quiesce acquisition while the
            // ordinary semantic maintenance cut runs; otherwise a synthetic
            // RECV CQE would retain kernel ownership that this fixture cannot
            // reap. Resume normal timeout retirement immediately afterward.
            f.server.rx().socket_io_quiescing = true;
            f.server.world.lockWrite();
            f.server.retryPendingRemoteMemberships();
            f.server.world.unlockWrite();
            f.server.rx().socket_io_quiescing = false;
            phase = "activated candidate and held application drain";
            try std.testing.expect(!candidate.s2s_collision_waiting);
            try std.testing.expect(candidate.isActiveMeshPeer());
            try std.testing.expectEqual(@as(usize, 1), link.channelMembers("#candidate-only").len);
            try std.testing.expectEqual(@as(usize, 0), candidate.mesh_held_copy_len);
            try std.testing.expect(candidate.mesh_held_recv_head == null and !candidate.mesh_recv_pause_active);
            phase = "historical exact output and old dedup retirement";
            const expected = if (joining) ":RemoteHost!remote@old.public JOIN :#collision-publication\r\n" else ":RemoteHost!remote@old.public NICK CollisionRenamed\r\n";
            try std.testing.expectEqualStrings(expected, observer.send_buf[0..observer.send_len]);
            if (f.server.connFor(f.peer)) |retiring| {
                try std.testing.expect(retiring.s2s_dedup);
                retiring.s2s_dedup_drain_deadline_ms = f.server.nowMs() - 1;
            }
            observer.last_activity_ms = f.server.nowMs();
            observer.awaiting_pong = false;
            observer.ping_sent_ms = 0;
            f.server.world.lockWrite();
            gapA11HoldOtherCadences(f.server);
            f.server.onTimerTick();
            f.server.world.unlockWrite();
            phase = "post-timeout exact output and reclaimed custody";
            if (f.server.connFor(f.peer)) |remaining| std.debug.print("old retirement blocked closing={} dedup={} down={} retry={} pause={} deadline={d} now={d}\n", .{ remaining.closing, remaining.s2s_dedup, remaining.s2s_transport_down, remaining.identity_publication_retry, remaining.mesh_recv_pause_active, remaining.s2s_dedup_drain_deadline_ms, f.server.nowMs() });
            try std.testing.expect(f.server.connFor(f.peer) == null);
            f.link = null;
            try std.testing.expectEqualStrings(expected, observer.send_buf[0..observer.send_len]);
            try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
            try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
            for (f.server.rx().clients.slots.items) |*slot| {
                if (slot.occupied) {
                    if (f.server.meshRetainsIngress(&slot.value)) std.debug.print("retained slot token={any} waiting={} rejected={} identity_retry={} pause={} copy={d}\n", .{ slot.value.token, slot.value.s2s_collision_waiting, slot.value.s2s_collision_rejected, slot.value.identity_publication_retry, slot.value.mesh_recv_pause_active, slot.value.mesh_held_copy_len });
                    try std.testing.expect(!f.server.meshRetainsIngress(&slot.value));
                }
            }
            phase = "second maintenance no duplicates or resurrection";
            observer.last_activity_ms = f.server.nowMs();
            observer.awaiting_pong = false;
            observer.ping_sent_ms = 0;
            f.server.world.lockWrite();
            f.server.onTimerTick();
            f.server.world.unlockWrite();
            try std.testing.expectEqualStrings(expected, observer.send_buf[0..observer.send_len]);
            try std.testing.expect(candidate.isActiveMeshPeer());
        }
    }
}

fn remotePublicationMembershipForTest(f: *RemoteHostNotifyFixtureForTest, channel: []const u8, nick: []const u8, status: u4, hlc: u64, present: bool, setter: []const u8) !void {
    try f.pair.b.sendMembership(channel, nick, status, hlc, present, .{ .username = "remote", .realname = "Remote subject", .host = "old.public" }, setter);
}

fn prepareGenericFabricPressureForTest(f: *RemoteHostNotifyFixtureForTest, channel: []const u8, departure_channel: []const u8) !void {
    f.server.connFor(f.negative).?.session.addCap(.chghost);
    for ([_][]const u8{ channel, departure_channel }) |name| {
        try f.deliver(name, "old.public", 100);
        try f.join(f.observer, name);
        try f.join(f.negative, name);
    }
    const blocked = f.server.connFor(f.observer).?;
    const healthy = f.server.connFor(f.negative).?;
    resetTestSendQ(blocked);
    resetTestSendQ(healthy);
    blocked.sendq_cap = 1;
    blocked.send_buf[0] = 'X';
    blocked.send_len = 1;
    // A genuine signed PART funds the common physical output lane. The remote
    // subject remains present in the other channel for the later CHGHOST cut.
    try remotePublicationMembershipForTest(f, departure_channel, "RemoteHost", 0, 200, false, "");
    try f.drivePending();
    try std.testing.expect(blocked.output_barrier_server == f.server);
    var expected_buffer: [256]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buffer, ":RemoteHost!remote@old.public PART {s}\r\n", .{departure_channel});
    try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
    resetTestSendQ(healthy);
}

test "generic output pressure existing departure barrier orders accepted local and queued fabric predecessors before next host cut" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    try prepareGenericFabricPressureForTest(&f, "#generic-predecessor", "#generic-predecessor-barrier");
    const blocked = f.server.connFor(f.observer).?;
    const healthy = f.server.connFor(f.negative).?;
    const first_host = ":RemoteHost!remote@old.public PART #generic-predecessor-barrier\r\n";
    const local_before = ":server NOTICE * :local before cut\r\n";
    const fabric_before = ":server NOTICE * :fabric before cut\r\n";
    const local_after = ":server NOTICE * :local after cut\r\n";
    const fabric_after = ":server NOTICE * :fabric after cut\r\n";
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try appendToConn(blocked, local_before);
        try appendToConn(healthy, local_before);
        const fabric = &f.server.fabric.?;
        for ([_]client_model.ClientId{ f.observer, f.negative }) |id| {
            const buf = fabric.acquire(id.shard, fabric_before) orelse return error.TestUnexpectedResult;
            if (!fabric.sendTo(id.shard, .{ .to = id, .buf = buf })) {
                fabric.release(id.shard, buf);
                return error.TestUnexpectedResult;
            }
        }
    }
    // Both accepted fabric records predate this identity cut. Their pooled
    // refs remain queued until the owner can place them in the physical FIFO.
    try f.deliver("#generic-predecessor", "final.public", 300);
    const cut_paused = f.link.?.membershipDispatchPaused();
    errdefer std.debug.print("generic predecessor cut paused={}\n", .{cut_paused});
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.retryPendingRemoteMemberships();
    f.server.world.unlockWrite();
    const second_host = ":RemoteHost!remote@old.public CHGHOST remote final.public\r\n";
    try std.testing.expectEqualStrings(local_before ++ fabric_before ++ second_host, healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqualStrings("X", blocked.send_buf[0..blocked.send_len]);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try appendToConn(blocked, local_after);
        try appendToConn(healthy, local_after);
        const fabric = &f.server.fabric.?;
        for ([_]client_model.ClientId{ f.observer, f.negative }) |id| {
            const buf = fabric.acquire(id.shard, fabric_after) orelse return error.TestUnexpectedResult;
            if (!fabric.sendTo(id.shard, .{ .to = id, .buf = buf })) {
                fabric.release(id.shard, buf);
                return error.TestUnexpectedResult;
            }
        }
        f.server.drainFabric();
    }
    const expected = local_before ++ fabric_before ++ second_host ++ local_after ++ fabric_after;
    try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
    resetTestSendQ(blocked);
    blocked.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(first_host ++ expected, blocked.send_buf[0..blocked.send_len]);
    try std.testing.expect(!blocked.closing and !healthy.closing);
    try std.testing.expect(!blocked.delivery_gap.load(.acquire) and !healthy.delivery_gap.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), f.server.fabric.?.droppedCount());
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
}

test "generic output pressure popped predecessor allocation cuts retain refs and healthy sibling progresses" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var saw_failure = false;
    for (0..96) |cut| {
        errdefer std.debug.print("generic fabric allocation cut={d}\n", .{cut});
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
        try prepareGenericFabricPressureForTest(&f, "#fabric-cut", "#fabric-cut-barrier");
        const blocked = f.server.connFor(f.observer).?;
        const healthy = f.server.connFor(f.negative).?;
        const prefix = ":server NOTICE * :accepted fabric predecessor\r\n";
        const fabric = &f.server.fabric.?;
        const owned = fabric.acquire(f.observer.shard, prefix) orelse return error.TestUnexpectedResult;
        try std.testing.expect(fabric.sendTo(f.observer.shard, .{ .to = f.observer, .buf = owned }));
        const healthy_owned = fabric.acquire(f.negative.shard, prefix) orelse return error.TestUnexpectedResult;
        try std.testing.expect(fabric.sendTo(f.negative.shard, .{ .to = f.negative, .buf = healthy_owned }));
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = cut });
        f.server.allocator = fault.allocator();
        f.server.attachment_delivery_spool.allocator = fault.allocator();
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.world.unlockWrite();
        f.server.allocator = a;
        f.server.attachment_delivery_spool.allocator = a;
        const completed = f.server.rx().retained_fabric_count == 0;
        try std.testing.expectEqualStrings(prefix, healthy.send_buf[0..healthy.send_len]);
        try std.testing.expectEqualStrings("X", blocked.send_buf[0..blocked.send_len]);
        try std.testing.expectEqual(@as(usize, 0), healthy_owned.refs.load(.acquire));
        try std.testing.expect(!blocked.closing and !healthy.closing);
        try std.testing.expect(!blocked.delivery_gap.load(.acquire) and !healthy.delivery_gap.load(.acquire));
        if (!completed) {
            saw_failure = true;
            try std.testing.expect(fault.has_induced_failure);
            try std.testing.expectEqual(@as(usize, 1), owned.refs.load(.acquire));
            try std.testing.expectEqual(@as(usize, 1), f.server.rx().retained_fabric_count);
            f.server.world.lockWrite();
            {
                defer f.server.world.unlockWrite();
                try std.testing.expectEqual(Server.UpgradeContinuityBlocker.pending_fabric_output, f.server.upgradeContinuityBlockerLocked().?);
            }
            try f.deliver("#fabric-cut", "final.public", 300);
            // Restored capacity may synchronously fund the retained prefix
            // and commit this cut. The exact byte-order oracle below applies
            // equally to that path and to a later owner maintenance retry.
        }
        f.server.rx().socket_io_quiescing = true;
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.retryPendingRemoteMemberships();
        f.server.world.unlockWrite();
        f.server.rx().socket_io_quiescing = false;
        try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
        try std.testing.expectEqual(@as(usize, 0), owned.refs.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), fabric.droppedCount());
        resetTestSendQ(blocked);
        blocked.sendq_cap = default_sendq_cap;
        f.server.world.lockWrite();
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        f.server.world.unlockWrite();
        const first = ":RemoteHost!remote@old.public PART #fabric-cut-barrier\r\n";
        const second = ":RemoteHost!remote@old.public CHGHOST remote final.public\r\n";
        try std.testing.expectEqualStrings(if (completed) first ++ prefix else first ++ prefix ++ second, blocked.send_buf[0..blocked.send_len]);
        try std.testing.expectEqualStrings(if (completed) prefix else prefix ++ second, healthy.send_buf[0..healthy.send_len]);
        if (completed) {
            try std.testing.expect(saw_failure and !fault.has_induced_failure);
            return;
        }
    }
    return error.TestUnexpectedResult;
}

test "generic output pressure partial broadcast receipt and failed capture never replay onto replacement generation" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]bool{ false, true }) |capture_oom| {
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
        try prepareGenericFabricPressureForTest(&f, "#broadcast-pressure", "#broadcast-pressure-barrier");
        const blocked = f.server.connFor(f.observer).?;
        const healthy = f.server.connFor(f.negative).?;
        for ([_]client_model.ClientId{ f.observer, f.negative }) |id| {
            const conn = f.server.connFor(id).?;
            try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
            try f.server.observe.set(monitorIdFromClient(id), "*!*@*", observe_mod.Action.connect.bit(), f.server.nowMs());
        }
        const config = f.server.attachment_delivery_spool.config;
        f.server.attachment_delivery_spool.config.max_total_bytes = f.server.attachment_delivery_spool.totalBytes();
        var wire_buffer: [observe_event.max_encoded_len]u8 = undefined;
        const subject = observe_mod.Subject{ .nick = "FabricSubject", .user = "wire", .host = "wire.public", .detail = "captured broadcast" };
        const wire = try observe_event.encode(.{ .action = @backingInt(observe_mod.Action.connect), .origin_server = "source.test", .nick = subject.nick, .user = subject.user, .host = subject.host, .detail = subject.detail }, &wire_buffer);
        var expected_buffer: [default_reply_bytes]u8 = undefined;
        const expected = observe_mod.Registry.formatEvent(&expected_buffer, "source.test", healthy.session.displayName(), .connect, subject) orelse return error.TestUnexpectedResult;
        const fabric = &f.server.fabric.?;
        const owned = fabric.acquire(0, wire) orelse return error.TestUnexpectedResult;
        try std.testing.expect(fabric.sendTo(0, .{ .to = f.observer, .buf = owned, .broadcast_observe = true }));
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        if (capture_oom) f.server.allocator = fault.allocator();
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.world.unlockWrite();
        f.server.allocator = a;
        try std.testing.expectEqual(@as(usize, 1), f.server.rx().retained_fabric_count);
        try std.testing.expectEqual(@as(usize, 1), owned.refs.load(.acquire));
        if (!capture_oom) try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
        f.server.world.lockWrite();
        {
            defer f.server.world.unlockWrite();
            try std.testing.expectEqual(Server.UpgradeContinuityBlocker.pending_fabric_output, f.server.upgradeContinuityBlockerLocked().?);
            const pressure_limit = f.server.attachment_delivery_spool.config.max_total_bytes;
            const first_close = f.server.closeConn(blocked.token, "exact broadcast recipient retired");
            if (capture_oom) {
                // The failed initial render still owns the healthy recipient's
                // predecessor. Closing cannot bypass its funded output cut.
                try std.testing.expect(fault.has_induced_failure);
                try std.testing.expectError(error.OutputBarrierPending, first_close);
                try std.testing.expect(f.server.connFor(f.observer) == blocked);
                try std.testing.expect(blocked.closing and blocked.fabric_terminal_refused);
                try std.testing.expectEqual(@as(usize, 1), f.server.rx().retained_fabric_count);
                try std.testing.expectEqual(@as(usize, 1), owned.refs.load(.acquire));
                // The ordinary owner can now render and copy the healthy
                // record into its SendQ, receipt it and retire the pool ref.
                // Keep the original zero-spare ADS budget throughout recovery.
                f.server.drainFabric();
                try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
                try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
                try std.testing.expectEqual(@as(usize, 0), owned.refs.load(.acquire));
                try std.testing.expectEqual(pressure_limit, f.server.attachment_delivery_spool.config.max_total_bytes);
                try f.server.closeConn(blocked.token, blocked.close_reason);
            } else try first_close;
            try std.testing.expectEqual(pressure_limit, f.server.attachment_delivery_spool.config.max_total_bytes);
        }
        try std.testing.expect(f.server.connFor(f.observer) == null);
        const replacement = try addTestLocalClient(f.server, "ReplacementObserver", null);
        try std.testing.expectEqual(f.observer.slot, replacement.slot);
        try std.testing.expect(f.observer.gen != replacement.gen);
        const fresh = f.server.connFor(replacement).?;
        fresh.test_sendq_capture = true;
        try reconcileTestOper(&fresh.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
        try f.server.observe.set(monitorIdFromClient(replacement), "*!*@*", observe_mod.Action.connect.bit(), f.server.nowMs());
        resetTestSendQ(fresh);
        f.server.attachment_delivery_spool.config = config;
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        f.server.world.unlockWrite();
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, healthy.send_buf[0..healthy.send_len], "FabricSubject"));
        try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, fresh.send_buf[0..fresh.send_len], "FabricSubject"));
        try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
        try std.testing.expectEqual(@as(usize, 0), owned.refs.load(.acquire));
        try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
        try std.testing.expectEqual(@as(u64, 0), fabric.droppedCount());
        // Every original pooled ref is reclaimed, including the old physical
        // generation's retired broadcast record and all failed render attempts.
        var held: [reactor_fabric.ReactorFabric.pool_slots]?*reactor_fabric.DeliverBuf = @splat(null);
        defer for (held) |entry| if (entry) |buf| fabric.release(0, buf);
        for (&held) |*entry| entry.* = fabric.acquire(0, "pool receipt") orelse return error.TestUnexpectedResult;
        try std.testing.expect(fabric.acquire(0, "exhausted") == null);
    }
}

test "generic output pressure finite affected prefix ignores unrelated retained recipient and later arrivals" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    try prepareGenericFabricPressureForTest(&f, "#scoped-prefix", "#scoped-prefix-barrier");
    const healthy = f.server.connFor(f.negative).?;
    const unrelated_id = try f.observerClient("UnrelatedSlow");
    const unrelated = f.server.connFor(unrelated_id).?;
    unrelated.test_sendq_capture = true;
    try f.deliver("#unrelated-barrier", "old.public", 100);
    try f.join(unrelated_id, "#unrelated-barrier");
    resetTestSendQ(unrelated);
    unrelated.sendq_cap = 1;
    unrelated.send_buf[0] = 'X';
    unrelated.send_len = 1;
    try remotePublicationMembershipForTest(&f, "#unrelated-barrier", "RemoteHost", 0, 200, false, "");
    try f.drivePending();
    try std.testing.expect(unrelated.output_barrier_server == f.server);
    const fabric = &f.server.fabric.?;
    const before = ":server NOTICE * :affected prefix\r\n";
    const other = ":server NOTICE UnrelatedSlow :unrelated accepted\r\n";
    const a_buf = fabric.acquire(f.negative.shard, before) orelse return error.TestUnexpectedResult;
    try std.testing.expect(fabric.sendTo(f.negative.shard, .{ .to = f.negative, .buf = a_buf }));
    const b_buf = fabric.acquire(unrelated_id.shard, other) orelse return error.TestUnexpectedResult;
    try std.testing.expect(fabric.sendTo(unrelated_id.shard, .{ .to = unrelated_id, .buf = b_buf }));
    try f.deliver("#scoped-prefix", "final.public", 300);
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.retryPendingRemoteMemberships();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(before ++ ":RemoteHost!remote@old.public CHGHOST remote final.public\r\n", healthy.send_buf[0..healthy.send_len]);
    // The ordinary owner may already copy this unrelated record into ADS.
    // Its physical SendQ remains full: prove exact accepted custody rather
    // than requiring the raw producer ref to remain the chosen storage owner.
    const Custody = struct {
        fn expect(server: *LinuxServer, id: client_model.ClientId, expected: []const u8) !void {
            var bytes: std.ArrayList(u8) = .empty;
            defer bytes.deinit(std.testing.allocator);
            var previous_sequence: ?u64 = null;
            lockSpin(&server.attachment_delivery_mu);
            defer server.attachment_delivery_mu.unlock();
            for (server.attachment_delivery_spool.entries.items) |record| {
                if (record.client != monitorIdFromClient(id)) continue;
                try std.testing.expectEqual(attachment_delivery_spool.OutputEncoding.plaintext, record.encoding);
                if (previous_sequence) |prior| try std.testing.expect(record.sequence > prior);
                previous_sequence = record.sequence;
                try bytes.appendSlice(std.testing.allocator, record.bytes);
            }
            try std.testing.expectEqualStrings(expected, bytes.items);
        }
    };
    try std.testing.expectEqualStrings("X", unrelated.send_buf[0..unrelated.send_len]);
    try Custody.expect(f.server, unrelated_id, ":RemoteHost!remote@old.public PART #unrelated-barrier\r\n" ++ other);
    try std.testing.expectEqual(@as(usize, 0), b_buf.refs.load(.acquire));
    const later = ":server NOTICE UnrelatedSlow :later unrelated accepted\r\n";
    const later_buf = fabric.acquire(unrelated_id.shard, later) orelse return error.TestUnexpectedResult;
    try std.testing.expect(fabric.sendTo(unrelated_id.shard, .{ .to = unrelated_id, .buf = later_buf }));
    try f.deliver("#scoped-prefix", "later.public", 400);
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.retryPendingRemoteMemberships();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(before ++ ":RemoteHost!remote@old.public CHGHOST remote final.public\r\n" ++ ":RemoteHost!remote@final.public CHGHOST remote later.public\r\n", healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqualStrings("X", unrelated.send_buf[0..unrelated.send_len]);
    try Custody.expect(f.server, unrelated_id, ":RemoteHost!remote@old.public PART #unrelated-barrier\r\n" ++ other ++ later);
    try std.testing.expectEqual(@as(usize, 0), later_buf.refs.load(.acquire));
    resetTestSendQ(unrelated);
    unrelated.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.world.unlockWrite();
    f.server.world.lockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public PART #unrelated-barrier\r\n" ++ other ++ later, unrelated.send_buf[0..unrelated.send_len]);
    try std.testing.expectEqual(@as(usize, 0), b_buf.refs.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), later_buf.refs.load(.acquire));
    try std.testing.expect(!unrelated.closing and !unrelated.delivery_gap.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), fabric.droppedCount());
}

test "generic output pressure host cuts progress while unrelated pooled predecessor remains retained" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    try prepareGenericFabricPressureForTest(&f, "#scoped-prefix", "#scoped-prefix-barrier");
    const healthy = f.server.connFor(f.negative).?;
    const unrelated_id = try f.observerClient("UnrelatedSlow");
    const unrelated = f.server.connFor(unrelated_id).?;
    unrelated.test_sendq_capture = true;
    try f.deliver("#unrelated-barrier", "old.public", 100);
    try f.join(unrelated_id, "#unrelated-barrier");
    resetTestSendQ(unrelated);
    unrelated.sendq_cap = 1;
    unrelated.send_buf[0] = 'X';
    unrelated.send_len = 1;
    try remotePublicationMembershipForTest(&f, "#unrelated-barrier", "RemoteHost", 0, 200, false, "");
    try f.drivePending();
    try std.testing.expect(unrelated.output_barrier_server == f.server);
    const fabric = &f.server.fabric.?;
    const before = ":server NOTICE * :affected prefix\r\n";
    const other = ":server NOTICE UnrelatedSlow :unrelated accepted\r\n";
    const a_buf = fabric.acquire(f.negative.shard, before) orelse return error.TestUnexpectedResult;
    try std.testing.expect(fabric.sendTo(f.negative.shard, .{ .to = f.negative, .buf = a_buf }));
    const b_buf = fabric.acquire(unrelated_id.shard, other) orelse return error.TestUnexpectedResult;
    try std.testing.expect(fabric.sendTo(unrelated_id.shard, .{ .to = unrelated_id, .buf = b_buf }));
    // Only B needs an allocating ADS copy; A's preallocated SendQ can accept
    // its bytes despite the same allocator failure. Restore capacity before
    // either host cut, leaving B's accepted pooled ownership genuinely live.
    var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    f.server.allocator = fault.allocator();
    f.server.attachment_delivery_spool.allocator = fault.allocator();
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.world.unlockWrite();
    f.server.allocator = a;
    f.server.attachment_delivery_spool.allocator = a;
    try std.testing.expect(fault.has_induced_failure);
    try std.testing.expectEqualStrings(before, healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqual(@as(usize, 0), a_buf.refs.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), b_buf.refs.load(.acquire));
    try f.deliver("#scoped-prefix", "final.public", 300);
    f.server.world.lockWrite();
    f.server.retryPendingRemoteMemberships();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(before ++ ":RemoteHost!remote@old.public CHGHOST remote final.public\r\n", healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqual(@as(usize, 1), f.server.rx().retained_fabric_count);
    try std.testing.expectEqual(@as(usize, 1), b_buf.refs.load(.acquire));
    const later = ":server NOTICE UnrelatedSlow :later unrelated accepted\r\n";
    const later_buf = fabric.acquire(unrelated_id.shard, later) orelse return error.TestUnexpectedResult;
    try std.testing.expect(fabric.sendTo(unrelated_id.shard, .{ .to = unrelated_id, .buf = later_buf }));
    try f.deliver("#scoped-prefix", "later.public", 400);
    f.server.world.lockWrite();
    f.server.retryPendingRemoteMemberships();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqual(@as(usize, 1), b_buf.refs.load(.acquire));
    try std.testing.expectEqualStrings(before ++ ":RemoteHost!remote@old.public CHGHOST remote final.public\r\n" ++ ":RemoteHost!remote@final.public CHGHOST remote later.public\r\n", healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqualStrings("X", unrelated.send_buf[0..unrelated.send_len]);
    try std.testing.expectEqual(@as(usize, 1), b_buf.refs.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), later_buf.refs.load(.acquire));
    resetTestSendQ(unrelated);
    unrelated.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.world.unlockWrite();
    f.server.world.lockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public PART #unrelated-barrier\r\n" ++ other ++ later, unrelated.send_buf[0..unrelated.send_len]);
    try std.testing.expectEqual(@as(usize, 0), b_buf.refs.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), later_buf.refs.load(.acquire));
    try std.testing.expect(!unrelated.closing and !unrelated.delivery_gap.load(.acquire));
    try std.testing.expect(!healthy.closing and !healthy.delivery_gap.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
    // The original affected observer is independently still SendQ-blocked.
    // Its signed PART and two host changes account for every remaining byte;
    // B's pool receipt must not silently erase that other physical custody.
    const remaining = [_][]const u8{
        ":RemoteHost!remote@old.public PART #scoped-prefix-barrier\r\n",
        ":RemoteHost!remote@old.public CHGHOST remote final.public\r\n",
        ":RemoteHost!remote@final.public CHGHOST remote later.public\r\n",
    };
    lockSpin(&f.server.attachment_delivery_mu);
    {
        defer f.server.attachment_delivery_mu.unlock();
        try std.testing.expectEqual(remaining.len, f.server.attachment_delivery_spool.entries.items.len);
        var prior: ?u64 = null;
        // PART's RemoteIdentityOutput uses prepareOutputBatch, preserving its
        // plaintext OutputRecord kind. Host identity tickets instead call
        // prepareOwnedBatch, whose Entry kind is irc_record. Both take the
        // ordinary text framing path in appendOwnedPhysicalOutput.
        const encodings = [_]attachment_delivery_spool.OutputEncoding{ .plaintext, .irc_record, .irc_record };
        for (f.server.attachment_delivery_spool.entries.items, remaining, encodings) |record, bytes, encoding| {
            try std.testing.expectEqual(monitorIdFromClient(f.observer), record.client);
            try std.testing.expectEqual(encoding, record.encoding);
            if (prior) |sequence| try std.testing.expect(record.sequence > sequence);
            prior = record.sequence;
            try std.testing.expectEqualStrings(bytes, record.bytes);
        }
    }
    const original = f.server.connFor(f.observer).?;
    try std.testing.expectEqualStrings("X", original.send_buf[0..original.send_len]);
    resetTestSendQ(original);
    original.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    const original_expected = try std.mem.concat(a, u8, &remaining);
    defer a.free(original_expected);
    try std.testing.expectEqualStrings(original_expected, original.send_buf[0..original.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.totalBytes());
    try std.testing.expectEqual(@as(u64, 0), fabric.droppedCount());
}

test "generic output pressure ordinary signed PART and QUIT preserve queued prefix and exact later tail" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    inline for ([_]bool{ false, true }) |quitting| {
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
        try prepareGenericFabricPressureForTest(&f, "#identity-cut", "#identity-cut-barrier");
        const blocked = f.server.connFor(f.observer).?;
        const healthy = f.server.connFor(f.negative).?;
        const before = ":server NOTICE * :before signed departure\r\n";
        const prefix = ":server NOTICE * :queued before signed departure\r\n";
        const after = ":server NOTICE * :after signed departure\r\n";
        const suffix = ":server NOTICE * :queued after signed departure\r\n";
        f.server.world.lockWrite();
        {
            defer f.server.world.unlockWrite();
            for ([_]client_model.ClientId{ f.observer, f.negative }) |id| {
                try appendToConn(f.server.connFor(id).?, before);
                const buf = f.server.fabric.?.acquire(id.shard, prefix) orelse return error.TestUnexpectedResult;
                try std.testing.expect(f.server.fabric.?.sendTo(id.shard, .{ .to = id, .buf = buf }));
            }
        }
        try remotePublicationMembershipForTest(&f, "#identity-cut", "RemoteHost", 0, 300, false, if (quitting) mesh_quit_setter else "");
        try f.drivePending();
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.retryPendingRemoteMemberships();
        f.server.world.unlockWrite();
        const departure = if (quitting) ":RemoteHost!remote@old.public QUIT :Remote subject\r\n" else ":RemoteHost!remote@old.public PART #identity-cut\r\n";
        try std.testing.expectEqualStrings(before ++ prefix ++ departure, healthy.send_buf[0..healthy.send_len]);
        try std.testing.expectEqualStrings("X", blocked.send_buf[0..blocked.send_len]);
        f.server.world.lockWrite();
        {
            defer f.server.world.unlockWrite();
            for ([_]client_model.ClientId{ f.observer, f.negative }) |id| {
                try appendToConn(f.server.connFor(id).?, after);
                const buf = f.server.fabric.?.acquire(id.shard, suffix) orelse return error.TestUnexpectedResult;
                try std.testing.expect(f.server.fabric.?.sendTo(id.shard, .{ .to = id, .buf = buf }));
            }
            f.server.drainFabric();
        }
        const expected = before ++ prefix ++ departure ++ after ++ suffix;
        try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
        resetTestSendQ(blocked);
        blocked.sendq_cap = default_sendq_cap;
        f.server.world.lockWrite();
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        f.server.world.unlockWrite();
        try std.testing.expectEqualStrings(":RemoteHost!remote@old.public PART #identity-cut-barrier\r\n" ++ expected, blocked.send_buf[0..blocked.send_len]);
        try std.testing.expect(!blocked.closing and !healthy.closing);
        try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
        try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
        try std.testing.expectEqual(@as(u64, 0), f.server.fabric.?.droppedCount());
    }
}

test "generic output pressure broadcast releases receipt bytes and recycles one-line budget metadata" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    const first = f.server.connFor(f.observer).?;
    const second = f.server.connFor(f.negative).?;
    for ([_]client_model.ClientId{ f.observer, f.negative }) |id| {
        const conn = f.server.connFor(id).?;
        try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
        try f.server.observe.set(monitorIdFromClient(id), "*!*@*", observe_mod.Action.connect.bit(), f.server.nowMs());
        resetTestSendQ(conn);
    }
    const subject = observe_mod.Subject{ .nick = "BudgetSubject", .user = "wire", .host = "wire.public" };
    var first_buffer: [default_reply_bytes]u8 = undefined;
    var second_buffer: [default_reply_bytes]u8 = undefined;
    const first_line = observe_mod.Registry.formatEvent(&first_buffer, "source.test", first.session.displayName(), .connect, subject) orelse return error.TestUnexpectedResult;
    const second_line = observe_mod.Registry.formatEvent(&second_buffer, "source.test", second.session.displayName(), .connect, subject) orelse return error.TestUnexpectedResult;
    const arrays: usize = std.ArrayList(client_model.ClientId).growCapacity(1) * @sizeOf(client_model.ClientId) +
        std.ArrayList(attachment_delivery_spool.OutputRecord).growCapacity(1) * @sizeOf(attachment_delivery_spool.OutputRecord);
    f.server.remote_identity_output_budget_bytes = arrays + @max(first_line.len, second_line.len);
    var wire_buffer: [observe_event.max_encoded_len]u8 = undefined;
    const wire = try observe_event.encode(.{ .action = @backingInt(observe_mod.Action.connect), .origin_server = "source.test", .nick = subject.nick, .user = subject.user, .host = subject.host }, &wire_buffer);
    const owned = f.server.fabric.?.acquire(0, wire) orelse return error.TestUnexpectedResult;
    try std.testing.expect(f.server.fabric.?.sendTo(0, .{ .to = f.observer, .buf = owned, .broadcast_observe = true }));
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(first_line, first.send_buf[0..first.send_len]);
    try std.testing.expectEqual(@as(usize, 0), second.send_len);
    // Receipted metadata releases its entire charge even with an unrendered
    // physical recipient remaining; its generation bit preserves the retry.
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
    try std.testing.expectEqual(@as(usize, 1), f.server.rx().retained_fabric_count);
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(first_line, first.send_buf[0..first.send_len]);
    try std.testing.expectEqualStrings(second_line, second.send_buf[0..second.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
    try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
    try std.testing.expectEqual(@as(usize, 0), owned.refs.load(.acquire));
}

test "generic output pressure two queued broadcasts preserve oldest working credit and exact healthy order" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    const first = f.server.connFor(f.observer).?;
    const second = f.server.connFor(f.negative).?;
    for ([_]client_model.ClientId{ f.observer, f.negative }) |id| {
        const conn = f.server.connFor(id).?;
        try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
        const actions = observe_mod.Action.connect.bit() | (if (id.slot == f.negative.slot) observe_mod.Action.quit.bit() else @as(u16, 0));
        try f.server.observe.set(monitorIdFromClient(id), "*!*@*", actions, f.server.nowMs());
        resetTestSendQ(conn);
    }
    const host: [200]u8 = @splat('h');
    const detail: [256]u8 = @splat('d');
    const subject = observe_mod.Subject{ .nick = "CreditSubject", .user = "wire", .host = &host, .detail = &detail };
    var ab: [default_reply_bytes]u8 = undefined;
    var bb: [default_reply_bytes]u8 = undefined;
    var cb: [default_reply_bytes]u8 = undefined;
    const al = observe_mod.Registry.formatEvent(&ab, "source.test", first.session.displayName(), .connect, subject) orelse return error.TestUnexpectedResult;
    const bl = observe_mod.Registry.formatEvent(&bb, "source.test", second.session.displayName(), .connect, subject) orelse return error.TestUnexpectedResult;
    const cl = observe_mod.Registry.formatEvent(&cb, "source.test", second.session.displayName(), .quit, subject) orelse return error.TestUnexpectedResult;
    const metadata: usize = std.ArrayList(client_model.ClientId).growCapacity(1) * @sizeOf(client_model.ClientId) + std.ArrayList(attachment_delivery_spool.OutputRecord).growCapacity(1) * @sizeOf(attachment_delivery_spool.OutputRecord);
    const line_capacity = @max(al.len, @max(bl.len, cl.len));
    try std.testing.expect(line_capacity > metadata);
    f.server.remote_identity_output_budget_bytes = 2 * metadata + line_capacity;
    var owned: [2]*reactor_fabric.DeliverBuf = undefined;
    for ([_]observe_mod.Action{ .connect, .quit }, 0..) |action, index| {
        var wire_buffer: [observe_event.max_encoded_len]u8 = undefined;
        const wire = try observe_event.encode(.{ .action = @backingInt(action), .origin_server = "source.test", .nick = subject.nick, .user = subject.user, .host = subject.host, .detail = subject.detail }, &wire_buffer);
        owned[index] = f.server.fabric.?.acquire(0, wire) orelse return error.TestUnexpectedResult;
        try std.testing.expect(f.server.fabric.?.sendTo(0, .{ .to = f.observer, .buf = owned[index], .broadcast_observe = true }));
    }
    for (0..4) |_| {
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.world.unlockWrite();
    }
    try std.testing.expectEqualStrings(al, first.send_buf[0..first.send_len]);
    const expected = try std.mem.concat(a, u8, &.{ bl, cl });
    defer a.free(expected);
    try std.testing.expectEqualStrings(expected, second.send_buf[0..second.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
    for (owned) |buf| try std.testing.expectEqual(@as(usize, 0), buf.refs.load(.acquire));
    var held: [reactor_fabric.ReactorFabric.pool_slots]?*reactor_fabric.DeliverBuf = @splat(null);
    defer for (held) |entry| if (entry) |buf| f.server.fabric.?.release(0, buf);
    for (&held) |*entry| entry.* = f.server.fabric.?.acquire(0, "full receipt") orelse return error.TestUnexpectedResult;
    try std.testing.expect(f.server.fabric.?.acquire(0, "exhausted") == null);
}

test "generic output pressure failed broadcast capture poison receipts before armed SEND completes" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for (0..3) |fail_index| {
        var f = try RemoteHostNotifyFixtureForTest.create();
        defer f.deinit();
        f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
        const poisoned = f.server.connFor(f.observer).?;
        const healthy = f.server.connFor(f.negative).?;
        for ([_]client_model.ClientId{ f.observer, f.negative }) |id| {
            const conn = f.server.connFor(id).?;
            try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
            try f.server.observe.set(monitorIdFromClient(id), "*!*@*", observe_mod.Action.connect.bit(), f.server.nowMs());
            resetTestSendQ(conn);
        }
        var wire_buffer: [observe_event.max_encoded_len]u8 = undefined;
        const subject = observe_mod.Subject{ .nick = "PoisonCapture", .user = "wire", .host = "public.test" };
        const wire = try observe_event.encode(.{ .action = @backingInt(observe_mod.Action.connect), .origin_server = "source.test", .nick = subject.nick, .user = subject.user, .host = subject.host }, &wire_buffer);
        const owned = f.server.fabric.?.acquire(0, wire) orelse return error.TestUnexpectedResult;
        try std.testing.expect(f.server.fabric.?.sendTo(0, .{ .to = f.observer, .buf = owned, .broadcast_observe = true }));
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        f.server.allocator = fault.allocator();
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.world.unlockWrite();
        f.server.allocator = a;
        try std.testing.expectEqual(@as(usize, 1), owned.refs.load(.acquire));
        try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
        poisoned.send_armed = true; // kernel buffer ownership survives logical refusal
        defer poisoned.send_armed = false;
        f.server.poisonOwnedDelivery(poisoned);
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.world.unlockWrite();
        try std.testing.expect(poisoned.send_armed and poisoned.closing);
        try std.testing.expectEqual(@as(usize, 0), poisoned.send_len);
        var expected_buffer: [default_reply_bytes]u8 = undefined;
        const expected = observe_mod.Registry.formatEvent(&expected_buffer, "source.test", healthy.session.displayName(), .connect, subject) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
        try std.testing.expectEqual(@as(usize, 0), owned.refs.load(.acquire));
        try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
        try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
        const reclaimed = f.server.fabric.?.acquire(0, "healthy after terminal receipt") orelse return error.TestUnexpectedResult;
        try std.testing.expect(f.server.fabric.?.sendTo(0, .{ .to = f.negative, .buf = reclaimed }));
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.world.unlockWrite();
        try std.testing.expectEqual(@as(usize, 0), reclaimed.refs.load(.acquire));
        const complete = try std.mem.concat(a, u8, &.{ expected, "healthy after terminal receipt" });
        defer a.free(complete);
        try std.testing.expectEqualStrings(complete, healthy.send_buf[0..healthy.send_len]);
        try std.testing.expect(poisoned.send_armed);
    }
}

test "generic output pressure excluded slow observer cannot pin more than pool capacity broadcasts" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    try prepareGenericFabricPressureForTest(&f, "#excluded", "#excluded-barrier");
    const healthy = f.server.connFor(f.negative).?;
    const blocked = f.server.connFor(f.observer).?;
    for ([_]client_model.ClientId{ f.observer, f.negative }) |id| {
        const conn = f.server.connFor(id).?;
        try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
        const actions = observe_mod.Action.connect.bit() | (if (id.slot == f.negative.slot) observe_mod.Action.quit.bit() else @as(u16, 0));
        try f.server.observe.set(monitorIdFromClient(id), "*!*@*", actions, f.server.nowMs());
    }
    const config = f.server.attachment_delivery_spool.config;
    f.server.attachment_delivery_spool.config.max_total_bytes = f.server.attachment_delivery_spool.totalBytes();
    const subject = observe_mod.Subject{ .nick = "ExcludedSubject", .user = "wire", .host = "public.test" };
    var retained: ?*reactor_fabric.DeliverBuf = null;
    for (0..reactor_fabric.ReactorFabric.pool_slots + 2) |index| {
        const action: observe_mod.Action = if (index == 0) .connect else .quit;
        var wire_buffer: [observe_event.max_encoded_len]u8 = undefined;
        const wire = try observe_event.encode(.{ .action = @backingInt(action), .origin_server = "source.test", .nick = subject.nick, .user = subject.user, .host = subject.host }, &wire_buffer);
        const owned = f.server.fabric.?.acquire(0, wire) orelse return error.TestUnexpectedResult;
        if (index == 0) retained = owned;
        resetTestSendQ(healthy);
        try std.testing.expect(f.server.fabric.?.sendTo(0, .{ .to = f.observer, .buf = owned, .broadcast_observe = true }));
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.world.unlockWrite();
        var expected_buffer: [default_reply_bytes]u8 = undefined;
        const expected = observe_mod.Registry.formatEvent(&expected_buffer, "source.test", healthy.session.displayName(), action, subject) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
        try std.testing.expectEqual(@as(usize, 1), f.server.rx().retained_fabric_count);
        if (index != 0) try std.testing.expectEqual(@as(usize, 0), owned.refs.load(.acquire));
        try std.testing.expectEqual(@as(usize, 1), retained.?.refs.load(.acquire));
    }
    f.server.attachment_delivery_spool.config = config;
    resetTestSendQ(blocked);
    blocked.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.drainFabric();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, blocked.send_buf[0..blocked.send_len], "ExcludedSubject"));
    try std.testing.expectEqual(@as(usize, 0), retained.?.refs.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
}

test "generic output pressure disjoint broadcast audiences release idle metadata for oldest working credit" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    const third = try f.observerClient("C");
    const fourth = try f.observerClient("DD");
    const ids = [_]client_model.ClientId{ f.observer, f.negative, third, fourth };
    for (ids, 0..) |id, index| {
        const conn = f.server.connFor(id).?;
        conn.test_sendq_capture = true;
        try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
        try f.server.observe.set(monitorIdFromClient(id), "*!*@*", (if (index < 2) observe_mod.Action.connect else observe_mod.Action.quit).bit(), f.server.nowMs());
        resetTestSendQ(conn);
    }
    const metadata: usize = std.ArrayList(client_model.ClientId).growCapacity(1) * @sizeOf(client_model.ClientId) + std.ArrayList(attachment_delivery_spool.OutputRecord).growCapacity(1) * @sizeOf(attachment_delivery_spool.OutputRecord);
    const short = observe_mod.Subject{ .nick = "S", .user = "u", .host = "h" };
    var scratch: [default_reply_bytes]u8 = undefined;
    const short_length = (observe_mod.Registry.formatEvent(&scratch, "source.test", "C", .quit, short) orelse return error.TestUnexpectedResult).len;
    const long_host: [256]u8 = @splat('h');
    const long_detail: [256]u8 = @splat('d');
    var long = observe_mod.Subject{ .nick = "Long", .user = "u", .host = long_host[0..1] };
    const base_length = (observe_mod.Registry.formatEvent(&scratch, "source.test", f.server.connFor(f.observer).?.session.displayName(), .connect, long) orelse return error.TestUnexpectedResult).len;
    const target_length = try std.math.add(usize, metadata, short_length);
    // Detail introduces one separating space; choose the exact long line using
    // bounded host/detail fields, with A (the longer display name) defining L.
    try std.testing.expect(target_length > base_length + 1);
    const extra: usize = try std.math.sub(usize, try std.math.sub(usize, target_length, base_length), 1);
    const host_extra: usize = @min(@as(usize, 255), try std.math.sub(usize, extra, 1));
    const host_length = try std.math.add(usize, 1, host_extra);
    try std.testing.expect(host_length <= long_host.len);
    long.host = long_host[0..host_length];
    const detail_length = try std.math.sub(usize, extra, host_extra);
    try std.testing.expect(detail_length <= long_detail.len);
    long.detail = long_detail[0..detail_length];
    f.server.remote_identity_output_budget_bytes = try std.math.add(usize, try std.math.mul(usize, 2, metadata), short_length);
    var expected: [4][]u8 = undefined;
    for (ids, 0..) |id, index| {
        const line = observe_mod.Registry.formatEvent(&scratch, "source.test", f.server.connFor(id).?.session.displayName(), if (index < 2) .connect else .quit, if (index < 2) long else short) orelse return error.TestUnexpectedResult;
        expected[index] = try a.dupe(u8, line);
    }
    defer for (expected) |line| a.free(line);
    try std.testing.expectEqual(target_length, expected[0].len);
    try std.testing.expect(expected[1].len > metadata);
    try std.testing.expectEqual(short_length, expected[2].len);
    try std.testing.expectEqual(try std.math.add(usize, short_length, 1), expected[3].len);
    var owned: [2]*reactor_fabric.DeliverBuf = undefined;
    for (0..2) |index| {
        const subject = if (index == 0) long else short;
        var wire_buffer: [observe_event.max_encoded_len]u8 = undefined;
        const wire = try observe_event.encode(.{ .action = @backingInt(if (index == 0) observe_mod.Action.connect else observe_mod.Action.quit), .origin_server = "source.test", .nick = subject.nick, .user = subject.user, .host = subject.host, .detail = subject.detail }, &wire_buffer);
        owned[index] = f.server.fabric.?.acquire(0, wire) orelse return error.TestUnexpectedResult;
        try std.testing.expect(f.server.fabric.?.sendTo(0, .{ .to = f.observer, .buf = owned[index], .broadcast_observe = true }));
    }
    for (0..4) |_| {
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.world.unlockWrite();
    }
    for (ids, 0..) |id, index| {
        const conn = f.server.connFor(id).?;
        try std.testing.expectEqualStrings(expected[index], conn.send_buf[0..conn.send_len]);
    }
    try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
    for (owned) |buf| try std.testing.expectEqual(@as(usize, 0), buf.refs.load(.acquire));
    var held: [reactor_fabric.ReactorFabric.pool_slots]?*reactor_fabric.DeliverBuf = @splat(null);
    defer for (held) |entry| if (entry) |buf| f.server.fabric.?.release(0, buf);
    for (&held) |*entry| entry.* = f.server.fabric.?.acquire(0, "full receipt") orelse return error.TestUnexpectedResult;
    try std.testing.expect(f.server.fabric.?.acquire(0, "exhausted") == null);
}

test "generic output pressure final Helix inventory refuses late accepted producer and zero-progress retained custody" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2 });
    defer a.destroy(server);
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    server.fabric = try reactor_fabric.ReactorFabric.init(a, server.reactors.len);
    server_mod.current_reactor = &server.reactors[1];
    const id = try addTestLocalClient(server, "LateProducerObserver", null);
    const conn = server.connFor(id).?;
    conn.test_sendq_capture = true;
    conn.session.restore(.{ .nick = "LateProducerObserver", .username = "observer", .realname = "Observer" });
    try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    try server.observe.set(monitorIdFromClient(id), "*!*@*", observe_mod.Action.connect.bit(), server.nowMs());
    for (server.reactors) |*reactor| {
        server_mod.current_reactor = reactor;
        try server.quiesceOwnedSocketIo();
    }
    server_mod.current_reactor = &server.reactors[0];
    const budget = server.remote_identity_output_budget_bytes;
    server.remote_identity_output_budget_bytes = 0;
    server.world.lockWrite();
    {
        defer server.world.unlockWrite();
        try server.validateFinalUpgradeOutputCustodyLocked();
        // Use the real late producer after the early inventory has passed.
        server.deliverObserveLocal("source.test", .connect, .{ .nick = "LateAcceptedSubject", .user = "wire", .host = "wire.public" });
        try std.testing.expect(server.fabric.?.hasPending(1));
        try std.testing.expectError(error.UpgradeFabricDidNotQuiesce, server.validateFinalUpgradeOutputCustodyLocked());
        try std.testing.expectError(error.UpgradeFabricDidNotQuiesce, server.drainAllUpgradeFabricFixedPointLocked());
        try std.testing.expectEqual(@as(usize, 1), server.reactors[1].retained_fabric_count);
        var retained: ?*reactor_fabric.DeliverBuf = null;
        for (server.reactors[1].retained_fabric) |slot| if (slot) |pending| {
            retained = pending.message.buf;
            break;
        };
        const original = retained orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 1), original.refs.load(.acquire));
        try std.testing.expectError(error.UpgradeFabricDidNotQuiesce, server.validateFinalUpgradeOutputCustodyLocked());
        try std.testing.expectEqual(@as(usize, 1), original.refs.load(.acquire));
        server.remote_identity_output_budget_bytes = budget;
        _ = try server.drainAllUpgradeFabricFixedPointLocked();
        try server.validateFinalUpgradeOutputCustodyLocked();
        try std.testing.expectEqual(@as(usize, 0), original.refs.load(.acquire));
        try std.testing.expectEqual(@as(usize, 0), server.reactors[1].retained_fabric_count);
        try std.testing.expectEqual(@as(usize, 0), server.remote_identity_output_reserved_bytes);
    }
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, conn.send_buf[0..conn.send_len], "LateAcceptedSubject"));
    try std.testing.expect(!conn.closing and !conn.delivery_gap.load(.acquire));
}

test "retained remote publication status then PART funds before retry and pressured recipient never stalls healthy sibling" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#publication-status", "old.public", 100);
    try f.join(f.observer, "#publication-status");
    try f.join(f.negative, "#publication-status");
    const blocked = f.server.connFor(f.observer).?;
    const healthy = f.server.connFor(f.negative).?;
    resetTestSendQ(blocked);
    resetTestSendQ(healthy);
    blocked.sendq_cap = 1;
    blocked.send_buf[0] = 'X';
    blocked.send_len = 1;
    const config = f.server.attachment_delivery_spool.config;
    f.server.attachment_delivery_spool.config.max_total_bytes = 0;
    const op: u4 = @truncate(world_model.MemberModes.fromModes(&.{.op}).bits);
    try remotePublicationMembershipForTest(&f, "#publication-status", "RemoteHost", op, 200, true, "StatusSetter");
    try f.drivePending();
    const peer = f.server.connFor(f.peer).?;
    try std.testing.expect(peer.identity_publication_retry);
    try std.testing.expectEqual(s2s_peer_mod.S2sPeer.MembershipDelta.Kind.status, peer.pending_identity_publication.?.membership.kind);
    try std.testing.expect(peer.pending_identity_outputs != null);
    try std.testing.expectEqual(@as(usize, 2), peer.pending_identity_outputs.?.records.items.len);
    try std.testing.expectEqual(@as(usize, 0), healthy.send_len);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expect(!blocked.closing and !healthy.closing and !peer.closing);
    f.server.attachment_delivery_spool.config = config;
    f.server.world.lockWrite();
    f.server.retryPendingRemoteMemberships();
    f.server.world.unlockWrite();
    try std.testing.expect(!peer.identity_publication_retry);
    try std.testing.expect(peer.pending_identity_publication == null);
    try std.testing.expectEqualStrings(":StatusSetter MODE #publication-status +o RemoteHost\r\n", healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqualStrings("X", blocked.send_buf[0..blocked.send_len]);
    try std.testing.expectEqual(@as(usize, 1), f.server.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(f.observer)));
    try remotePublicationMembershipForTest(&f, "#publication-status", "RemoteHost", 0, 300, false, "");
    try f.drivePending();
    try std.testing.expectEqualStrings(":StatusSetter MODE #publication-status +o RemoteHost\r\n" ++ ":RemoteHost!remote@old.public PART #publication-status\r\n", healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqual(@as(usize, 2), f.server.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(f.observer)));
    resetTestSendQ(blocked);
    blocked.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualSlices(u8, healthy.send_buf[0..healthy.send_len], blocked.send_buf[0..blocked.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expect(!blocked.closing and !healthy.closing and !peer.closing);
    try std.testing.expect(f.link.?.established());
}

test "retained remote publication coalesced NICK NICK MODE PART uses immutable audience and exact ordered retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var phase: []const u8 = "setup";
    errdefer std.debug.print("coalesced publication failure phase={s}\n", .{phase});
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    for ([_][]const u8{ "#publication-nick-a", "#publication-nick-b" }) |channel| {
        try f.deliver(channel, "old.public", 100);
        try f.join(f.observer, channel);
        try f.join(f.negative, channel);
    }
    const blocked = f.server.connFor(f.observer).?;
    const healthy = f.server.connFor(f.negative).?;
    resetTestSendQ(blocked);
    resetTestSendQ(healthy);
    blocked.sendq_cap = 1;
    blocked.send_buf[0] = 'X';
    blocked.send_len = 1;
    const config = f.server.attachment_delivery_spool.config;
    f.server.attachment_delivery_spool.config.max_total_bytes = 0;
    try f.pair.b.sendNickChange("RemoteHost", "NickMiddle", .{ .username = "remote", .realname = "Remote subject", .host = "old.public" }, 200);
    try f.pair.b.sendNickChange("NickMiddle", "NickFinal", .{ .username = "remote", .realname = "Remote subject", .host = "old.public" }, 300);
    const op: u4 = @truncate(world_model.MemberModes.fromModes(&.{.op}).bits);
    try remotePublicationMembershipForTest(&f, "#publication-nick-a", "NickFinal", op, 400, true, "StatusSetter");
    try remotePublicationMembershipForTest(&f, "#publication-nick-a", "NickFinal", 0, 500, false, "");
    try remotePublicationMembershipForTest(&f, "#publication-nick-b", "NickFinal", 0, 500, false, "");
    // One authenticated receive batch; final peer roster has no renamed row.
    phase = "authenticated batch and retained head";
    try f.drivePending();
    const peer = f.server.connFor(f.peer).?;
    try std.testing.expect(peer.pending_identity_publication != null);
    try std.testing.expectEqualStrings("RemoteHost", peer.pending_identity_publication.?.nick.old_nick);
    try std.testing.expectEqual(@as(usize, 2), peer.pending_identity_publication.?.nick.channels.len);
    try std.testing.expectEqual(f.pair.idb.shortId(), peer.pending_identity_publication.?.nick.origin_node);
    try std.testing.expectEqual(@as(usize, 0), healthy.send_len);
    try std.testing.expect(f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "NickMiddle" }) == null);
    phase = "funded retry and healthy exact bytes";
    f.server.attachment_delivery_spool.config = config;
    f.server.world.lockWrite();
    f.server.retryPendingRemoteMemberships();
    f.server.world.unlockWrite();
    const expected = ":RemoteHost!remote@old.public NICK NickMiddle\r\n" ++
        ":NickMiddle!remote@old.public NICK NickFinal\r\n" ++
        ":StatusSetter MODE #publication-nick-a +o NickFinal\r\n" ++
        ":NickFinal!remote@old.public PART #publication-nick-a\r\n" ++
        ":NickFinal!remote@old.public PART #publication-nick-b\r\n";
    try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, healthy.send_buf[0..healthy.send_len], " NICK "));
    try std.testing.expectEqualStrings("X", blocked.send_buf[0..blocked.send_len]);
    try std.testing.expect(peer.pending_identity_publication == null and peer.pending_identity_outputs == null);
    try std.testing.expect(!peer.identity_publication_retry);
    phase = "departed projection retirement and independent ADS custody";
    for ([_][]const u8{ "RemoteHost", "NickMiddle", "NickFinal" }) |nick| {
        try std.testing.expect(f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = nick }) == null);
    }
    for ([_][]const u8{ "#publication-nick-a", "#publication-nick-b" }) |channel| {
        try std.testing.expectEqual(@as(usize, 0), f.link.?.channelMembers(channel).len);
    }
    {
        lockSpin(&f.server.attachment_delivery_mu);
        defer f.server.attachment_delivery_mu.unlock();
        var count: usize = 0;
        var offset: usize = 0;
        var sequence: u64 = 0;
        for (f.server.attachment_delivery_spool.entries.items) |record| {
            try std.testing.expectEqual(monitorIdFromClient(f.observer), record.client);
            try std.testing.expectEqual(attachment_delivery_spool.OutputEncoding.plaintext, record.encoding);
            try std.testing.expect(record.sequence > sequence);
            sequence = record.sequence;
            try std.testing.expect(offset + record.bytes.len <= expected.len);
            try std.testing.expectEqualSlices(u8, expected[offset..][0..record.bytes.len], record.bytes);
            offset += record.bytes.len;
            count += 1;
        }
        try std.testing.expectEqual(@as(usize, 5), count);
        try std.testing.expectEqual(expected.len, offset);
        try std.testing.expectEqual(expected.len, f.server.attachment_delivery_spool.total_bytes);
        try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(f.negative)));
    }
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
    phase = "pressured recipient exact drain";
    resetTestSendQ(blocked);
    blocked.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(expected, blocked.send_buf[0..blocked.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    f.server.world.lockWrite();
    f.server.retryPendingRemoteMemberships();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(expected, blocked.send_buf[0..blocked.send_len]);
    try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    for ([_][]const u8{ "RemoteHost", "NickMiddle", "NickFinal" }) |nick| {
        try std.testing.expect(f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = nick }) == null);
    }
    try std.testing.expect(!blocked.closing and !healthy.closing and !peer.closing);
}

fn remotePublicationImageDigestForTest(image: *const LinuxServer.RemoteIdentityOutput) [32]u8 {
    var hash = std.crypto.hash.Blake3.init(.{});
    for (image.records.items) |record| {
        var physical: [8]u8 = undefined;
        std.mem.writeInt(u64, &physical, record.client, .little);
        hash.update(&physical);
        hash.update(record.bytes);
    }
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    return digest;
}

test "retained remote publication NICK status PART QUIT allocation cuts preserve owned image and commit once" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const Kind = enum { nick, status, part, quit };
    for ([_]Kind{ .nick, .status, .part, .quit }) |kind| {
        var saw_failure = false;
        var normal_success = false;
        for (0..96) |cut| {
            errdefer std.debug.print("publication allocation failure kind={s} cut={d}\n", .{ @tagName(kind), cut });
            var f = try RemoteHostNotifyFixtureForTest.create();
            defer f.deinit();
            try f.deliver("#publication-oom", "old.public", 100);
            try f.join(f.observer, "#publication-oom");
            try f.join(f.negative, "#publication-oom");
            const observer = f.server.connFor(f.observer).?;
            const healthy = f.server.connFor(f.negative).?;
            observer.session.addCap(.server_time);
            resetTestSendQ(observer);
            resetTestSendQ(healthy);
            const config = f.server.attachment_delivery_spool.config;
            f.server.attachment_delivery_spool.config.max_total_bytes = 0;
            const op: u4 = @truncate(world_model.MemberModes.fromModes(&.{.op}).bits);
            switch (kind) {
                .nick => try f.pair.b.sendNickChange("RemoteHost", "AfterOom", .{ .username = "remote", .realname = "Remote subject", .host = "old.public" }, 200),
                .status => try remotePublicationMembershipForTest(&f, "#publication-oom", "RemoteHost", op, 200, true, "StatusSetter"),
                .part => try remotePublicationMembershipForTest(&f, "#publication-oom", "RemoteHost", 0, 200, false, ""),
                .quit => try remotePublicationMembershipForTest(&f, "#publication-oom", "RemoteHost", 0, 200, false, mesh_quit_setter),
            }
            try f.drivePending();
            f.server.attachment_delivery_spool.config = config;
            const peer = f.server.connFor(f.peer).?;
            try std.testing.expect(peer.pending_identity_publication != null);
            try std.testing.expect(peer.pending_identity_outputs != null);
            const digest = remotePublicationImageDigestForTest(&peer.pending_identity_outputs.?);
            var expected_observer: []u8 = &.{};
            defer a.free(expected_observer);
            var expected_healthy: []u8 = &.{};
            defer a.free(expected_healthy);
            for (peer.pending_identity_outputs.?.records.items) |record| {
                if (record.client == monitorIdFromClient(f.observer)) expected_observer = try a.dupe(u8, record.bytes);
                if (record.client == monitorIdFromClient(f.negative)) expected_healthy = try a.dupe(u8, record.bytes);
            }
            try std.testing.expect(expected_observer.len != 0 and expected_healthy.len != 0);
            try std.testing.expect(std.mem.startsWith(u8, expected_observer, "@time="));
            try std.testing.expect(!std.mem.startsWith(u8, expected_healthy, "@time="));
            var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = cut });
            f.server.allocator = fault.allocator();
            f.server.attachment_delivery_spool.allocator = fault.allocator();
            f.server.world.lockWrite();
            f.server.drainIdentityTransitions(peer, f.link.?);
            f.server.world.unlockWrite();
            f.server.allocator = a;
            f.server.attachment_delivery_spool.allocator = a;
            const completed = peer.pending_identity_publication == null;
            if (!completed) {
                saw_failure = true;
                try std.testing.expect(peer.identity_publication_retry);
                const retained_digest = remotePublicationImageDigestForTest(&peer.pending_identity_outputs.?);
                try std.testing.expectEqualSlices(u8, &digest, &retained_digest);
                try std.testing.expectEqual(@as(usize, 0), observer.send_len);
                try std.testing.expectEqual(@as(usize, 0), healthy.send_len);
                try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
                try std.testing.expect(!observer.remote_quit_seen and !healthy.remote_quit_seen);
                if (kind == .nick) try std.testing.expect(f.server.remote_visible_identities.get(.{ .node = f.pair.idb.shortId(), .nick = "AfterOom" }) == null);
                f.server.world.lockWrite();
                f.server.drainIdentityTransitions(peer, f.link.?);
                f.server.world.unlockWrite();
            }
            try std.testing.expect(peer.pending_identity_publication == null and peer.pending_identity_outputs == null);
            try std.testing.expect(!peer.identity_publication_retry);
            try std.testing.expect(!observer.closing and !healthy.closing and !peer.closing);
            try std.testing.expectEqualSlices(u8, expected_observer, observer.send_buf[0..observer.send_len]);
            try std.testing.expectEqualSlices(u8, expected_healthy, healthy.send_buf[0..healthy.send_len]);
            try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
            if (kind == .quit) try std.testing.expect(observer.remote_quit_seen and healthy.remote_quit_seen);
            if (completed) {
                try std.testing.expect(saw_failure);
                normal_success = true;
                break;
            }
        }
        try std.testing.expect(normal_success);
    }
}

test "retained remote publication QUIT overlapping channels dedup only after funding and survives peer close" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    for ([_][]const u8{ "#publication-quit-a", "#publication-quit-b" }) |channel| {
        try f.deliver(channel, "old.public", 100);
        try f.join(f.observer, channel);
        try f.join(f.negative, channel);
    }
    const blocked = f.server.connFor(f.observer).?;
    const healthy = f.server.connFor(f.negative).?;
    resetTestSendQ(blocked);
    resetTestSendQ(healthy);
    blocked.sendq_cap = 1;
    blocked.send_buf[0] = 'X';
    blocked.send_len = 1;
    const config = f.server.attachment_delivery_spool.config;
    f.server.attachment_delivery_spool.config.max_total_bytes = 0;
    try remotePublicationMembershipForTest(&f, "#publication-quit-a", "RemoteHost", 0, 200, false, mesh_quit_setter);
    try remotePublicationMembershipForTest(&f, "#publication-quit-b", "RemoteHost", 0, 200, false, mesh_quit_setter);
    try f.drivePending();
    const peer = f.server.connFor(f.peer).?;
    try std.testing.expect(peer.identity_publication_retry);
    try std.testing.expect(!blocked.remote_quit_seen and !healthy.remote_quit_seen);
    try std.testing.expectEqual(@as(usize, 0), healthy.send_len);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try std.testing.expectError(error.PendingMembership, f.server.closeConn(peer.token, "publication close obligation"));
        try std.testing.expect(f.server.connFor(f.peer) == peer);
    }
    f.server.attachment_delivery_spool.config = config;
    f.server.world.lockWrite();
    f.server.retryPendingRemoteMemberships();
    f.server.world.unlockWrite();
    try std.testing.expect(f.server.connFor(f.peer) == null);
    f.link = null;
    const expected = ":RemoteHost!remote@old.public QUIT :Remote subject\r\n";
    try std.testing.expectEqualStrings(expected, healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqual(@as(usize, 1), f.server.attachment_delivery_spool.pendingCountFor(monitorIdFromClient(f.observer)));
    try std.testing.expect(blocked.remote_quit_seen and healthy.remote_quit_seen);
    resetTestSendQ(blocked);
    blocked.sendq_cap = default_sendq_cap;
    f.server.world.lockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(expected, blocked.send_buf[0..blocked.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expect(!blocked.closing and !healthy.closing);
}

test "retained remote publication legacy protected siblings stage World media denials and output before one cut" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var identity = try node_identity.fromSeed(@splat(0xD6), "legacy-publication-cut");
    defer identity.deinit();
    var remote = try node_identity.fromSeed(@splat(0xD7), "legacy-publication-cut");
    defer remote.deinit();
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const owner = try AtomicAkickCommandFixture.create(a, temporary.dir);
    defer owner.deinit();
    const server = owner.server;
    server.config.node_identity = &identity;
    server.config.node_id = identity.shortId();
    try server.prepareMediaRoutingOwner();
    const key = try enrollTestMediaIdentity(server, "admin", "legacy-publication-media", 0xD8);
    var source = try RetirementTlsPeer.create(owner, "LegacyPublisher", "admin");
    defer source.deinit();
    var sibling = try RetirementTlsPeer.create(owner, "LegacyTemporary", "admin");
    defer sibling.deinit();
    var observer = try RetirementTlsPeer.create(owner, "LegacyObserver", "member");
    defer observer.deinit();
    try resumePublicationSiblingForTest(&source, &sibling);
    for ([_][]const u8{ "#legacy-publication", "#legacy-unrelated" }) |channel| {
        try MediaCryptoScopeProof.join(&source, channel);
        try MediaCryptoScopeProof.join(&sibling, channel);
        try MediaCryptoScopeProof.join(&observer, channel);
    }
    try MediaCryptoScopeProof.handshake(&source, "#legacy-publication", @splat(0xD9), key);
    try MediaCryptoScopeProof.handshake(&sibling, "#legacy-publication", @splat(0xDA), key);
    try source.drain();
    try sibling.drain();
    try observer.drain();
    const source_conn = server.connFor(source.id).?;
    const sibling_conn = server.connFor(sibling.id).?;
    const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
    const source_handle = server.sessions.resumeHandleForClient("admin", monitorIdFromClient(source.id)).?;
    const sibling_handle = server.sessions.resumeHandleForClient("admin", monitorIdFromClient(sibling.id)).?;
    try std.testing.expect(std.crypto.timing_safe.eql(sessions_mod.Token, source_handle.token, sibling_handle.token));
    try std.testing.expect(source_conn.media_e2ee_scope.bound and sibling_conn.media_e2ee_scope.bound);

    // Actual signed standalone legacy links negotiate their control handshake.
    // They have no Mooring transport assertion and therefore no v2 authority.
    // This test exercises the Core prepared transaction, not network admission.
    var local_link: s2s_link.S2sLink = undefined;
    var local_key = try identity.sign_kp.clone();
    local_link.init(.{ .allocator = a, .local_node_id = identity.shortId(), .remote_node_id = remote.shortId(), .local_epoch_ms = 1, .server_name = "legacy-local.test", .signing_key = local_key }) catch |err| {
        local_key.deinit();
        return err;
    };
    local_key.secret_key.page = null;
    defer local_link.deinit();
    var remote_link: s2s_link.S2sLink = undefined;
    var remote_key = try remote.sign_kp.clone();
    remote_link.init(.{ .allocator = a, .local_node_id = remote.shortId(), .remote_node_id = identity.shortId(), .local_epoch_ms = 2, .server_name = "legacy-remote.test", .signing_key = remote_key }) catch |err| {
        remote_key.deinit();
        return err;
    };
    remote_key.secret_key.page = null;
    defer remote_link.deinit();
    try local_link.start(50);
    try pumpLinkPair(&local_link, &remote_link, a);
    try std.testing.expect(local_link.established() and remote_link.established());
    try std.testing.expect(!local_link.supportsSessionReplicaV2());
    var transition = s2s_peer_mod.S2sPeer.IdentityTransition{ .membership = .{
        .channel = try a.dupe(u8, "#legacy-publication"),
        .nick = try a.dupe(u8, source_conn.session.displayName()),
        .username = try a.dupe(u8, "legacy"),
        .realname = try a.dupe(u8, "Legacy prepared departure"),
        .host = try a.dupe(u8, "legacy.public"),
        .setter = try a.dupe(u8, ""),
        .account = try a.dupe(u8, "admin"),
        .kind = .parted,
        .status = 0,
        .prev_status = 0,
    } };
    defer transition.membership.deinit(a);
    const changes = @as(*const [1]s2s_peer_mod.S2sPeer.MembershipDelta, @ptrCast(&transition.membership));
    server.world.lockWrite();
    {
        defer server.world.unlockWrite();
        var failed = try LinuxServer.PreparedLegacyMembership.prepare(server, &local_link, changes);
        defer failed.deinit();
        try std.testing.expectEqual(@as(usize, 2), failed.clients.items.len);
        try std.testing.expect(failed.world != null);
        try std.testing.expectEqual(@as(usize, 1), failed.media.items.len);
        var output = try server.prepareRemoteIdentityOutput(&transition, "legacy-remote.test", &failed);
        defer output.deinit(a);
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        server.allocator = fault.allocator();
        server.attachment_delivery_spool.allocator = fault.allocator();
        const result = server.publishRemoteIdentityOutput(&output, &failed);
        server.allocator = a;
        server.attachment_delivery_spool.allocator = a;
        try std.testing.expectError(error.OutOfMemory, result);
        try std.testing.expect(!failed.committed);
        try std.testing.expect(server.world.isMember("#legacy-publication", worldIdFromClient(source.id)));
        try std.testing.expect(server.world.isMember("#legacy-publication", worldIdFromClient(sibling.id)));
        try std.testing.expect(try domain.hasCurrentMembership("#legacy-publication", source.id));
        try std.testing.expect(try domain.hasCurrentMembership("#legacy-publication", sibling.id));
        try std.testing.expect(source_conn.media_e2ee_scope.bound and sibling_conn.media_e2ee_scope.bound);
        try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    }
    server.world.lockWrite();
    {
        defer server.world.unlockWrite();
        var prepared = try LinuxServer.PreparedLegacyMembership.prepare(server, &local_link, changes);
        defer prepared.deinit();
        var output = try server.prepareRemoteIdentityOutput(&transition, "legacy-remote.test", &prepared);
        defer output.deinit(a);
        try server.publishRemoteIdentityOutput(&output, &prepared);
        try std.testing.expect(prepared.committed);
        try std.testing.expect(!server.world.isMember("#legacy-publication", worldIdFromClient(source.id)));
        try std.testing.expect(!server.world.isMember("#legacy-publication", worldIdFromClient(sibling.id)));
        try std.testing.expect(!try domain.hasCurrentMembership("#legacy-publication", source.id));
        try std.testing.expect(!try domain.hasCurrentMembership("#legacy-publication", sibling.id));
        try std.testing.expect(server.world.isMember("#legacy-publication", worldIdFromClient(observer.id)));
        prepared.finishCleanup();
        for ([_]client_model.ClientId{ source.id, sibling.id, observer.id }) |id| {
            try std.testing.expect(server.world.isMember("#legacy-unrelated", worldIdFromClient(id)));
            try std.testing.expect(try domain.hasCurrentMembership("#legacy-unrelated", id));
        }
        server.drainAttachmentSpoolForCurrentReactorDeep();
    }
    const observed = try observer.plaintext();
    defer a.free(observed);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observed, ":LegacyPublisher!legacy@legacy.public PART #legacy-publication\r\n"));
    try std.testing.expect(!source_conn.closing and !sibling_conn.closing);
}

test "retained remote publication aggregate candidate budget refuses before delivery and reclaims every healthy turn" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#publication-budget", "old.public", 100);
    try f.join(f.observer, "#publication-budget");
    try f.join(f.negative, "#publication-budget");
    const observer = f.server.connFor(f.observer).?;
    const healthy = f.server.connFor(f.negative).?;
    resetTestSendQ(observer);
    resetTestSendQ(healthy);
    const budget = f.server.remote_identity_output_budget_bytes;
    f.server.remote_identity_output_budget_bytes = 0;
    try remotePublicationMembershipForTest(&f, "#publication-budget", "RemoteHost", 1, 200, true, "BudgetSetter");
    try f.drivePending();
    const peer = f.server.connFor(f.peer).?;
    try std.testing.expect(peer.identity_publication_retry);
    try std.testing.expect(peer.pending_identity_publication != null);
    try std.testing.expect(peer.pending_identity_outputs == null);
    try std.testing.expectEqual(@as(usize, 0), observer.send_len);
    try std.testing.expectEqual(@as(usize, 0), healthy.send_len);
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
    f.server.remote_identity_output_budget_bytes = budget;
    f.server.world.lockWrite();
    f.server.retryPendingRemoteMemberships();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(":BudgetSetter MODE #publication-budget +v RemoteHost\r\n", observer.send_buf[0..observer.send_len]);
    try std.testing.expectEqualSlices(u8, observer.send_buf[0..observer.send_len], healthy.send_buf[0..healthy.send_len]);
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
    for (0..64) |turn| {
        resetTestSendQ(observer);
        resetTestSendQ(healthy);
        try remotePublicationMembershipForTest(&f, "#publication-budget", "RemoteHost", if (turn % 2 == 0) 0 else 1, 201 + @as(u64, @intCast(turn)), true, "BudgetSetter");
        try f.drivePending();
        try std.testing.expect(!peer.identity_publication_retry);
        try std.testing.expect(peer.pending_identity_publication == null and peer.pending_identity_outputs == null);
        try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer.send_buf[0..observer.send_len], " MODE #publication-budget "));
        try std.testing.expectEqualSlices(u8, observer.send_buf[0..observer.send_len], healthy.send_buf[0..healthy.send_len]);
    }
    try std.testing.expect(!observer.closing and !healthy.closing and !peer.closing);
}

// Closed native proof using the serving Core's own production exec boundary.
test "host presentation single presence repair rejects emitted maximum without advancing staged HLC" {
    var clock: mesh_clock_mod.MeshClock = .{ .last_stamp = std.math.maxInt(u64) - 1, .last_physical = mesh_clock_mod.MeshClock.physicalOf(std.math.maxInt(u64) - 1) };
    const before = clock;
    try std.testing.expectError(error.ClockExhausted, LinuxServer.hostRepairStamp(&clock, 1));
    try std.testing.expectEqualDeep(before, clock);
    clock.last_stamp -= 1;
    try std.testing.expectEqual(std.math.maxInt(u64) - 1, try LinuxServer.hostRepairStamp(&clock, 1));
    const last_usable = clock;
    try std.testing.expectError(error.ClockExhausted, LinuxServer.hostRepairStamp(&clock, 1));
    try std.testing.expectEqualDeep(last_usable, clock);
}

test "host presentation unchanged authenticated restore retains only exact validated local intent" {
    var conn = ConnState.init(-1);
    conn.session.restore(.{ .nick = "Owner", .account = "Account", .logged_in = true, .username = "u", .host = "operator.example" });
    LinuxServer.recordHostPresentation(&conn, .operator);
    var desired = conn.session;
    try std.testing.expectEqualDeep(conn.host_presentation, LinuxServer.retainedHostPresentation(&conn, &desired));
    desired.loginAs("Different");
    try std.testing.expectEqual(host_presentation_snapshot.Source.unknown, LinuxServer.retainedHostPresentation(&conn, &desired).source);
    desired = conn.session;
    desired.setVisibleHost("different.example");
    try std.testing.expectEqual(host_presentation_snapshot.Source.unknown, LinuxServer.retainedHostPresentation(&conn, &desired).source);
    desired = conn.session;
    conn.host_presentation.digest[0] ^= 1;
    try std.testing.expectEqual(host_presentation_snapshot.Source.unknown, LinuxServer.retainedHostPresentation(&conn, &desired).source);
}

test "host presentation unknown registered source capture refuses without retiring actual socket or accepted prefix" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try PhysicalRelationCarryFixtureForTest.create();
    defer f.deinit();
    const conn = f.source.connFor(f.source_id).?;
    const fd = conn.fd;
    const cookie = (try stoppedAcceptSocketCookieForTest(fd)).?;
    const old_bytes = f.source.attachment_delivery_spool.totalBytes();
    conn.host_presentation = .{};
    f.source.world.lockWrite();
    {
        defer f.source.world.unlockWrite();
        try std.testing.expectError(error.InvalidInheritedHandoff, f.source.sealPhysicalConnectionRelation(&f.pieces, &f.blobs, &f.carried));
    }
    try std.testing.expectEqual(fd, conn.fd);
    try std.testing.expectEqual(cookie, (try stoppedAcceptSocketCookieForTest(fd)).?);
    try std.testing.expectEqual(old_bytes, f.source.attachment_delivery_spool.totalBytes());
    try std.testing.expect(f.source.attachment_delivery_spool.contains(monitorIdFromClient(f.source_id), PhysicalRelationCarryFixtureForTest.event));
    try std.testing.expect(!conn.closing);
}

test "host presentation real SESSION RESUME keeps unchanged account intent captureable" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "host-resume.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("Canonical", AccountCloakPolicyForTest.password, &scratch);
    const core = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .account_services = &services, .cloak_account = true, .cloak_key = cloak.SecretKey.init(@splat(0x56)), .cloak_suffix = "OnYx", .session_resume_composite_issuance = true });
    defer a.destroy(core);
    defer core.deinit();
    server_mod.current_reactor = &core.reactors[0];
    const Registration = struct {
        fn create(server: *Server, nick: []const u8) !client_model.ClientId {
            const id = try server.rx().clients.alloc(ConnState.init(-1));
            const conn = server.connFor(id).?;
            conn.token = try tokenFromId(id);
            conn.overflow_allocator = server.allocator;
            conn.test_sendq_capture = true;
            server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 55 } });
            try AccountCloakPolicyForTest.command(server, id, "CAP LS 302");
            try AccountCloakPolicyForTest.command(server, id, "CAP REQ :chghost onyx/session-sync");
            try expectContains(conn.send_buf[0..conn.send_len], " ACK ");
            var buffer: [256]u8 = undefined;
            try AccountCloakPolicyForTest.command(server, id, try std.fmt.bufPrint(&buffer, "NICK {s}", .{nick}));
            try AccountCloakPolicyForTest.command(server, id, "USER account-user 0 * :Real resume registration");
            try AccountCloakPolicyForTest.command(server, id, "CAP END");
            try expectContains(conn.send_buf[0..conn.send_len], " 001 ");
            try std.testing.expect(conn.session.registered());
            try std.testing.expect(conn.session.hasCap(.onyx_session_sync) and conn.session.hasCap(.chghost));
            return id;
        }
    };
    const ghost_id = try Registration.create(core, "ResumeOriginal");
    const claimant_id = try Registration.create(core, "ResumeClaimant");
    try AccountCloakPolicyForTest.identify(core, ghost_id, "Canonical");
    try AccountCloakPolicyForTest.identify(core, claimant_id, "Canonical");
    try AccountCloakPolicyForTest.command(core, ghost_id, "SESSION TOKEN");
    const ghost = core.connFor(ghost_id).?;
    const account = ghost.session.account() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("canonical", account);
    const handle = core.sessions.resumeHandleForClient(account, monitorIdFromClient(ghost_id)) orelse return error.TestUnexpectedResult;
    try std.testing.expect(handle.attachment_id != null);
    try std.testing.expect(core.attachmentHasReusableSession(ghost_id));
    const marker = "SESSION TOKEN ";
    const token_reply = ghost.send_buf[0..ghost.send_len];
    const token_at = (std.mem.indexOf(u8, token_reply, marker) orelse return error.TestUnexpectedResult) + marker.len;
    const tail = token_reply[token_at..];
    const token_end = std.mem.indexOfAny(u8, tail, " \r\n") orelse return error.TestUnexpectedResult;
    const credential = try a.dupe(u8, tail[0..token_end]);
    defer a.free(credential);
    core.world.lockWrite();
    try core.closeConn(core.connFor(ghost_id).?.token, "detached for exact resume");
    core.world.unlockWrite();
    const claimant = core.connFor(claimant_id).?;
    const intent = claimant.host_presentation;
    var resume_buffer: [1600]u8 = undefined;
    try AccountCloakPolicyForTest.command(core, claimant_id, try std.fmt.bufPrint(&resume_buffer, "SESSION RESUME {s}", .{credential}));
    try expectContains(claimant.send_buf[0..claimant.send_len], "SESSION RESUME: exact session restored");
    try std.testing.expectEqualStrings("ResumeOriginal", claimant.session.displayName());
    try std.testing.expectEqualDeep(intent, claimant.host_presentation);
    resetTestSendQ(claimant);
    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    try std.testing.expect(!claimant.send_armed and !claimant.send_zc_armed);
    try std.testing.expectEqual(@as(usize, 0), connSendBacklog(claimant));
    claimant.test_sendq_capture = false;
    claimant.fd = sockets[0];
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(a);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |bytes| a.free(bytes);
        blobs.deinit(a);
    }
    try appendCurrentMandatoryUpgradeStateForTest(core, &pieces, &blobs);
    var carried: [1]linux.fd_t = undefined;
    var count: usize = 0;
    var counts: LinuxServer.SealCounts = .{};
    core.world.lockWrite();
    defer core.world.unlockWrite();
    core.sealShardClients(core.rx(), &pieces, &blobs, &carried, &count, &counts);
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expect(!counts.fd_prepare_failed);
    try core.validateSealedAttachedPhysicalRelations(pieces.items, carried[0..count]);
    const wire = upgradePieceBytesForTest(pieces.items, .host_presentation).?;
    const view = try host_presentation_snapshot.validateWire(wire, try core.hostPresentationLimits());
    var rows = view.iterator();
    const row = rows.next().?;
    try std.testing.expectEqual(host_presentation_snapshot.Source.generated_account, row.source);
    try std.testing.expectEqualStrings("canonical", row.owner_account);
    try std.testing.expect(rows.next() == null);
}

test "host presentation actual adoption rejects missing duplicate host owner and physical mismatches transactionally" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    for (0..5) |variant| {
        var f = try PhysicalRelationCarryFixtureForTest.create();
        defer f.deinit();
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(a);
        const original = upgradePieceBytesForTest(f.pieces.items, .host_presentation).?;
        var image = try host_presentation_snapshot.decodeOwned(a, original, try f.source.hostPresentationLimits());
        defer image.deinit();
        var row = image.image.rows[0];
        if (variant == 2) row.host = "different.public";
        if (variant == 3) row.owner_account = "unrelated";
        if (variant == 4) row.physical +%= 1;
        const changed = try host_presentation_snapshot.encode(a, .{ .account_cloak = image.image.account_cloak, .rows = &.{row} }, try f.source.hostPresentationLimits());
        defer a.free(changed);
        var family: ?helix_live.StatePiece = null;
        for (f.pieces.items) |piece| {
            if (piece.kind == .host_presentation) {
                if (variant == 0) continue;
                var replacement = piece;
                replacement.bytes = changed;
                family = replacement;
                try pieces.append(a, replacement);
            } else try pieces.append(a, piece);
        }
        if (variant == 1) try pieces.append(a, family.?);
        var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "host-presentation-refusal", .pieces = pieces.items, .fds = &.{} });
        defer prepared.deinit();
        const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
        defer a.destroy(target);
        defer target.deinit();
        try seedUpgradeAtomicPublicationSentinels(target);
        const generation = target.session_replica_store_generation;
        const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
        if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
        const keeper = linux.dup(f.carried[0]);
        if (linux.errno(keeper) != .SUCCESS) {
            closeFd(@intCast(arena_copy));
            return error.TestUnexpectedResult;
        }
        const cookie = (try stoppedAcceptSocketCookieForTest(f.carried[0])).?;
        // Model the separate process descriptor table: candidate owns the exact
        // inherited number while the serving fixture keeps the same endpoint.
        f.source.connFor(f.source_id).?.fd = @intCast(keeper);
        target.config.resume_arena_fd = @intCast(arena_copy);
        target.config.inherited_state_fds = &f.carried;
        target.config.inherited_state_fd_manifest_present = true;
        target.config.inherited_state_fd_manifest_valid = true;
        server_mod.current_reactor = &target.reactors[0];
        try std.testing.expectError(error.InvalidInheritedHandoff, target.adoptInheritedSessions());
        try expectUpgradeAtomicPublicationSentinels(target, generation);
        try std.testing.expectEqual(@as(usize, 0), target.reactors[0].clients.len());
        try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.len());
        try std.testing.expectEqual(cookie, (try stoppedAcceptSocketCookieForTest(f.source.connFor(f.source_id).?.fd)).?);
        try std.testing.expectEqualStrings("guest.public", f.source.connFor(f.source_id).?.session.host());
        try std.testing.expectEqualSlices(u8, original, upgradePieceBytesForTest(f.pieces.items, .host_presentation).?);
        try std.testing.expect(f.source.attachment_delivery_spool.contains(monitorIdFromClient(f.source_id), PhysicalRelationCarryFixtureForTest.event));
    }
}

test "host presentation whole actual adoption allocation cuts preserve source and boot before successful repair" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "host-adopt-oom.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("Canonical", AccountCloakPolicyForTest.password, &scratch);
    _ = try services.registerAccount("_", AccountCloakPolicyForTest.password, &scratch);
    const config: Config = .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .account_services = &services, .cloak_account = true, .cloak_key = cloak.SecretKey.init(@splat(0x56)), .cloak_suffix = "OnYx" };
    var f = try PhysicalRelationCarryFixtureForTest.createAccountConfigured(config, true);
    defer f.deinit();
    const carried_cursor: session_migrate.Token = @splat(0x85);
    f.source.session_replica_orphan_revoke_cursor = carried_cursor;
    const retry_wire = try session_replica_v2.encodeCoreUpgradeCheckpoint(a, &f.source.session_replica_store, @intCast(f.source.meshWallMs()), carried_cursor);
    f.blobs.append(a, retry_wire) catch |err| {
        a.free(retry_wire);
        return err;
    };
    try std.testing.expect(replaceUpgradeFixtureAuthority(&f.pieces, .replica_store, .{ .kind = .mesh_checkpoint, .bytes = retry_wire }));
    var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "host-adopt-allocation", .pieces = f.pieces.items, .fds = &.{} });
    defer prepared.deinit();
    const source = f.source.connFor(f.source_id).?;
    const keeper = linux.dup(source.fd);
    if (linux.errno(keeper) != .SUCCESS) return error.TestUnexpectedResult;
    source.fd = @intCast(keeper);
    const cookie = (try stoppedAcceptSocketCookieForTest(source.fd)).?;
    const intent = source.host_presentation;
    const revision = source.whois_profile_revision;
    const source_clock = f.source.mesh_clock;
    const source_bytes = f.source.attachment_delivery_spool.totalBytes();
    const source_handle = f.source.sessions.resumeHandleForClient("_", monitorIdFromClient(f.source_id)).?;
    var failures: usize = 0;
    var complete = false;
    for (0..1024) |cut| {
        if (cut != 0) {
            // Recreate only the candidate's descriptor-table entry. The source
            // keeps its original endpoint and all semantic owners throughout.
            if (linux.errno(linux.dup3(source.fd, f.carried[0], 0)) != .SUCCESS) return error.TestUnexpectedResult;
        }
        const target = try createTestServer(a, config);
        defer a.destroy(target);
        defer target.deinit();
        try seedUpgradeAtomicPublicationSentinels(target);
        const prior_cursor: session_migrate.Token = @splat(0x86);
        target.session_replica_orphan_revoke_cursor = prior_cursor;
        const generation = target.session_replica_store_generation;
        const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
        if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
        target.config.resume_arena_fd = @intCast(arena_copy);
        target.config.inherited_state_fds = &f.carried;
        target.config.inherited_state_fd_manifest_present = true;
        target.config.inherited_state_fd_manifest_valid = true;
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = cut });
        target.allocator = failing.allocator();
        server_mod.current_reactor = &target.reactors[0];
        const outcome = target.adoptInheritedSessions();
        target.allocator = a;
        if (outcome) |_| {
            try std.testing.expectEqual(@as(?session_migrate.Token, carried_cursor), target.session_replica_orphan_revoke_cursor);
            const id = target.adoptedClientIdByFd(f.carried[0]).?;
            const restored = target.connFor(clientIdFromMonitor(id)).?;
            var buffer: [cloak.max_cloak_len]u8 = undefined;
            try std.testing.expectEqualStrings(try cloak.cloakAccount(&buffer, "_", "OnYx"), restored.session.host());
            try std.testing.expect(restored.whois_profile_revision > revision);
            try std.testing.expect(restored.io_activation_pending);
            try std.testing.expect(target.attachment_delivery_spool.contains(id, PhysicalRelationCarryFixtureForTest.event));
            try std.testing.expectEqual(@as(usize, 3), target.attachment_delivery_spool.pendingCountFor(id));
            complete = !failing.has_induced_failure;
        } else |err| {
            try std.testing.expectEqual(error.InvalidInheritedHandoff, err);
            try std.testing.expect(failing.has_induced_failure);
            try expectUpgradeAtomicPublicationSentinels(target, generation);
            try std.testing.expectEqual(@as(?session_migrate.Token, prior_cursor), target.session_replica_orphan_revoke_cursor);
            try std.testing.expectEqual(@as(usize, 0), target.reactors[0].clients.len());
            try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.len());
            failures += 1;
        }
        try std.testing.expectEqual(@as(?session_migrate.Token, carried_cursor), f.source.session_replica_orphan_revoke_cursor);
        try std.testing.expectEqual(cookie, (try stoppedAcceptSocketCookieForTest(source.fd)).?);
        try std.testing.expectEqualDeep(intent, source.host_presentation);
        try std.testing.expectEqual(revision, source.whois_profile_revision);
        try std.testing.expectEqualDeep(source_clock, f.source.mesh_clock);
        try std.testing.expectEqual(source_bytes, f.source.attachment_delivery_spool.totalBytes());
        try std.testing.expectEqualDeep(source_handle, f.source.sessions.resumeHandleForClient("_", monitorIdFromClient(f.source_id)).?);
        try std.testing.expectEqual(@as(usize, 0), target.remote_identity_output_reserved_bytes);
        if (complete) break;
    }
    try std.testing.expect(failures != 0);
    try std.testing.expect(complete);
}

test "host presentation exhausted WHOIS revision refuses actual repair and unchanged adoption atomically" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "host-revision-boundary.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("Canonical", AccountCloakPolicyForTest.password, &scratch);
    _ = try services.registerAccount("_", AccountCloakPolicyForTest.password, &scratch);
    for (0..3) |variant| {
        const repair = variant != 2;
        const config: Config = if (repair) .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .account_services = &services, .cloak_account = true, .cloak_key = cloak.SecretKey.init(@splat(0x56)), .cloak_suffix = "OnYx" } else .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io };
        var f = try PhysicalRelationCarryFixtureForTest.createAccountConfigured(config, repair);
        defer f.deinit();
        const revision: u64 = if (variant == 0) std.math.maxInt(u64) - 1 else std.math.maxInt(u64);
        const source = f.source.connFor(f.source_id).?;
        source.whois_profile_revision = revision;
        const old_intent = source.host_presentation;
        const old_bytes = f.source.attachment_delivery_spool.totalBytes();
        var image = try host_presentation_snapshot.decodeOwned(a, upgradePieceBytesForTest(f.pieces.items, .host_presentation).?, try f.source.hostPresentationLimits());
        defer image.deinit();
        var row = image.image.rows[0];
        row.whois_revision = revision;
        const wire = try host_presentation_snapshot.encode(a, .{ .account_cloak = image.image.account_cloak, .rows = &.{row} }, try f.source.hostPresentationLimits());
        defer a.free(wire);
        const pieces = try a.dupe(helix_live.StatePiece, f.pieces.items);
        defer a.free(pieces);
        for (pieces) |*piece| if (piece.kind == .host_presentation) {
            piece.bytes = wire;
        };
        var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "host-revision-refusal", .pieces = pieces, .fds = &.{} });
        defer prepared.deinit();
        const target = try createTestServer(a, config);
        defer a.destroy(target);
        defer target.deinit();
        try seedUpgradeAtomicPublicationSentinels(target);
        const generation = target.session_replica_store_generation;
        const arena_copy = linux.dup(prepared.runtime.arena.?.fd);
        if (linux.errno(arena_copy) != .SUCCESS) return error.TestUnexpectedResult;
        const keeper = linux.dup(f.carried[0]);
        if (linux.errno(keeper) != .SUCCESS) {
            closeFd(@intCast(arena_copy));
            return error.TestUnexpectedResult;
        }
        source.fd = @intCast(keeper);
        const cookie = (try stoppedAcceptSocketCookieForTest(source.fd)).?;
        target.config.resume_arena_fd = @intCast(arena_copy);
        target.config.inherited_state_fds = &f.carried;
        target.config.inherited_state_fd_manifest_present = true;
        target.config.inherited_state_fd_manifest_valid = true;
        server_mod.current_reactor = &target.reactors[0];
        try std.testing.expectError(error.InvalidInheritedHandoff, target.adoptInheritedSessions());
        try expectUpgradeAtomicPublicationSentinels(target, generation);
        try std.testing.expectEqual(@as(usize, 0), target.reactors[0].clients.len());
        try std.testing.expectEqual(@as(usize, 0), target.attachment_delivery_spool.len());
        try std.testing.expectEqual(@as(usize, 0), target.remote_identity_output_reserved_bytes);
        try std.testing.expectEqual(cookie, (try stoppedAcceptSocketCookieForTest(source.fd)).?);
        try std.testing.expectEqual(revision, source.whois_profile_revision);
        try std.testing.expectEqualDeep(old_intent, source.host_presentation);
        try std.testing.expectEqual(old_bytes, f.source.attachment_delivery_spool.totalBytes());
    }
}

test "host presentation ordinary WHOIS revision exhaustion never wraps or reports burst success" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const a = std.testing.allocator;
    const core = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0 });
    defer a.destroy(core);
    defer core.deinit();
    var conn = ConnState.init(-1);
    conn.session.restore(.{ .nick = "Boundary", .username = "u", .host = "public" });
    conn.whois_profile_revision = std.math.maxInt(u64) - 2;
    try std.testing.expectEqual(std.math.maxInt(u64) - 1, try core.nextWhoisRevision(&conn));
    const before = conn.whois_profile_revision;
    try std.testing.expectError(error.WhoisRevisionExhausted, core.nextWhoisRevision(&conn));
    try std.testing.expectEqual(before, conn.whois_profile_revision);
    core.publishWhoisProfile(&conn, true);
    core.publishWhoisGone(&conn, "Boundary");
    try std.testing.expectEqual(before, conn.whois_profile_revision);
    try std.testing.expectEqual(@as(i64, 0), conn.whois_profile_sent_ms);
    var pair = try SessionReplayTestPair.init(a);
    defer pair.deinit();
    pair.rebindIdentities();
    var peer = ConnState.init(-1);
    peer.s2s_secured = &pair.a;
    try std.testing.expect(LinuxServer.whoisLinkSupportsProfile(&peer));
    const wire_before = pair.a.outbound().len;
    try std.testing.expect(!core.sendOneWhoisProfile(&peer, &conn));
    try std.testing.expectEqual(wire_before, pair.a.outbound().len);
    try std.testing.expectEqual(before, conn.whois_profile_revision);
    conn.whois_profile_revision = std.math.maxInt(u64);
    try std.testing.expectError(error.WhoisRevisionExhausted, core.nextWhoisRevision(&conn));
    try std.testing.expectEqual(std.math.maxInt(u64), conn.whois_profile_revision);
}

test "cloak native offline return: pre-epoch A quits return directly on B and A with scoped policy" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const lock = try acquireHeavyMeshAcceptanceTestLock();
    defer closeFd(lock);
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const held = try holdTwoLoopbackListeners();
    defer held[0].close();
    defer held[1].close();
    const initial_wall = platform.realtimeMillis();
    var clock_a = NativeCloakClock{ .wall_ms = .init(initial_wall) };
    var clock_b = NativeCloakClock{ .wall_ms = .init(initial_wall) };
    const seam_b = reactor_mod.Reactor{ .ptr = &clock_b, .vtable = &NativeCloakClock.vtable };
    var a_identity = try node_identity.fromSeed(@splat(0xE1), "cloak-native");
    defer a_identity.deinit();
    var b_identity = try node_identity.fromSeed(@splat(0xE2), "cloak-native");
    defer b_identity.deinit();
    const ah = std.fmt.bytesToHex(a_identity.sign_kp.public_key, .lower);
    const bh = std.fmt.bytesToHex(b_identity.sign_kp.public_key, .lower);
    const key = cloak.SecretKey.init(@splat(0xE3));
    var b_config = operTestConfig(0);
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
    const Proof = struct {
        const Subject = struct {
            host_bytes: [255]u8 = undefined,
            host_len: usize = 0,
            user_bytes: [64]u8 = undefined,
            user_len: usize = 0,
            fn host(self: *const @This()) []const u8 {
                return self.host_bytes[0..self.host_len];
            }
            fn user(self: *const @This()) []const u8 {
                return self.user_bytes[0..self.user_len];
            }
        };
        fn subject(server: *Server, nick: []const u8, address: []const u8) !Subject {
            server.world.lockWrite();
            defer server.world.unlockWrite();
            for (server.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
                if (!slot.occupied or !std.mem.eql(u8, slot.value.session.displayName(), nick)) continue;
                const conn = &slot.value;
                try std.testing.expect(conn.session.account() == null);
                var ip_buffer: [64]u8 = undefined;
                const actual_address = Server.addrText(conn.peer_addr orelse return error.TestUnexpectedResult, &ip_buffer) orelse return error.TestUnexpectedResult;
                try std.testing.expectEqualStrings(address, actual_address);
                var out: Subject = .{};
                const host = conn.session.host();
                const user = conn.session.username();
                try std.testing.expect(host.len <= out.host_bytes.len and user.len <= out.user_bytes.len);
                @memcpy(out.host_bytes[0..host.len], host);
                @memcpy(out.user_bytes[0..user.len], user);
                out.host_len = host.len;
                out.user_len = user.len;
                return out;
            };
            return error.TestUnexpectedResult;
        }
        fn departureBarrier(author: *LiveClient, left: *LiveClient, right: *LiveClient, marker: []const u8) !void {
            var buffer: [512]u8 = undefined;
            try NativeCloakPolicy.command(author, try std.fmt.bufPrint(&buffer, "NOTICE PolicyObserverA :{s}-local\r\nNOTICE PolicyObserverB :{s}-mesh\r\nPING :{s}-author\r\n", .{ marker, marker, marker }), "PONG");
            var needle: [128]u8 = undefined;
            try recvUntil(left, try std.fmt.bufPrint(&needle, "NOTICE PolicyObserverA :{s}-local", .{marker}), 300);
            try recvUntil(right, try std.fmt.bufPrint(&needle, "NOTICE PolicyObserverB :{s}-mesh", .{marker}), 300);
        }
        fn securedPeer(server: *Server) !void {
            server.world.lockWrite();
            defer server.world.unlockWrite();
            var count: usize = 0;
            for (server.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
                if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
                const secured = slot.value.s2s_secured orelse return error.TestUnexpectedResult;
                try std.testing.expect(slot.value.fd >= 0 and secured.established());
                count += 1;
            };
            try std.testing.expectEqual(@as(usize, 1), count);
        }
        fn join(client: *LiveClient, nick: []const u8, channel: []const u8, allowed: bool) !void {
            client.reset();
            var buffer: [512]u8 = undefined;
            try writeAllFd(client.fd, try std.fmt.bufPrint(&buffer, "JOIN {s}\r\n", .{channel}));
            const reply = try std.fmt.bufPrint(&buffer, " {s} {s} {s} ", .{ if (allowed) @as([]const u8, "366") else "474", nick, channel });
            try recvUntil(client, reply, 300);
            if (!allowed) try std.testing.expect(std.mem.indexOf(u8, client.written(), " 366 ") == null);
        }
        fn mode(author: *LiveClient, observer: *LiveClient, channel: []const u8, change: []const u8, mask: []const u8) !void {
            author.reset();
            observer.reset();
            var buffer: [1024]u8 = undefined;
            try writeAllFd(author.fd, try std.fmt.bufPrint(&buffer, "MODE {s} {s} {s}\r\n", .{ channel, change, mask }));
            const marker = try std.fmt.bufPrint(&buffer, " MODE {s} {s} ", .{ channel, change });
            try recvUntil(author, marker, 300);
            try recvUntil(observer, marker, 300);
            try expectContains(author.written(), mask);
            try expectContains(observer.written(), mask);
        }
    };
    const port_a = try a.server.boundPort();
    const port_b = try b.server.boundPort();
    var observer_a = try nativeCloakConnect(port_a, "PolicyObserverA", "observer-a", "203.0.113.1", false);
    defer closeFd(observer_a.fd);
    var observer_b = try nativeCloakConnect(port_b, "PolicyObserverB", "observer-b", "203.0.113.2", false);
    defer closeFd(observer_b.fd);
    var online_a = try nativeCloakConnect(port_a, "OnlineA", "returner", "203.0.113.9", false);
    defer closeFd(online_a.fd);
    var online_b = try nativeCloakConnect(port_b, "OnlineB", "returner", "203.0.113.9", false);
    defer closeFd(online_b.fd);
    var neighbor = try nativeCloakConnect(port_b, "Neighbor", "returner", "203.0.113.10", true);
    defer closeFd(neighbor.fd);
    var same_initial = try nativeCloakConnect(port_a, "SameReturner", "returner", "203.0.113.9", false);
    var same_initial_open = true;
    defer if (same_initial_open) closeFd(same_initial.fd);
    var returning = try nativeCloakConnect(port_a, "Returner", "returner", "203.0.113.9", false);
    var returning_open = true;
    defer if (returning_open) closeFd(returning.fd);
    try expectMeshPeerVisible(&observer_a, "cloak-b.test", 100);
    try expectMeshPeerVisible(&observer_b, "cloak-a.test", 100);
    try Proof.securedPeer(a.server);
    try Proof.securedPeer(b.server);
    for ([_][]const u8{ "#policy-native", "#offline-join" }) |channel| {
        try Proof.join(&observer_a, "PolicyObserverA", channel, true);
        try Proof.join(&observer_b, "PolicyObserverB", channel, true);
        try Proof.join(&online_a, "OnlineA", channel, true);
        try Proof.join(&online_b, "OnlineB", channel, true);
        try Proof.join(&neighbor, "Neighbor", channel, true);
        try Proof.join(&returning, "Returner", channel, true);
        try Proof.join(&same_initial, "SameReturner", channel, true);
    }
    const original = try Proof.subject(a.server, "Returner", "203.0.113.9");
    const same_original = try Proof.subject(a.server, "SameReturner", "203.0.113.9");
    try std.testing.expectEqualStrings(original.host(), same_original.host());
    try std.testing.expectEqualStrings(original.user(), same_original.user());
    const before_online_a = try Proof.subject(a.server, "OnlineA", "203.0.113.9");
    const before_online_b = try Proof.subject(b.server, "OnlineB", "203.0.113.9");
    const before_neighbor = try Proof.subject(b.server, "Neighbor", "203.0.113.10");
    try std.testing.expectEqualStrings(original.host(), before_online_a.host());
    try std.testing.expectEqualStrings(original.host(), before_online_b.host());
    try std.testing.expectEqualStrings(original.user(), before_online_a.user());
    try std.testing.expectEqualStrings(original.user(), before_online_b.user());
    try NativeCloakPolicy.speech(&returning, &observer_a, &observer_b, "offline-before-cut-cross-node", true);
    var prefix_buffer: [512]u8 = undefined;
    const original_prefix = try std.fmt.bufPrint(&prefix_buffer, ":Returner!{s}@{s} PRIVMSG #policy-native :offline-before-cut-cross-node\r\n", .{ original.user(), original.host() });
    try expectContains(observer_a.written(), original_prefix);
    try expectContains(observer_b.written(), original_prefix);
    var mask_buffer: [512]u8 = undefined;
    const mask = try std.fmt.bufPrint(&mask_buffer, "Returner!{s}@{s}", .{ original.user(), original.host() });
    try NativeCloakPolicy.speech(&same_initial, &observer_a, &observer_b, "same-node-control-before-cut-cross-node", true);
    var same_mask_buffer: [512]u8 = undefined;
    const same_mask = try std.fmt.bufPrint(&same_mask_buffer, "SameReturner!{s}@{s}", .{ same_original.user(), same_original.host() });
    try Proof.mode(&observer_a, &observer_b, "#offline-join", "+b", mask);
    try Proof.mode(&observer_a, &observer_b, "#offline-join", "+b", same_mask);
    observer_a.reset();
    observer_b.reset();
    try writeAllFd(returning.fd, "QUIT :offline-before-boundary\r\n");
    var quit_buffer: [640]u8 = undefined;
    const quit = try std.fmt.bufPrint(&quit_buffer, ":Returner!{s}@{s} QUIT :offline-before-boundary\r\n", .{ original.user(), original.host() });
    try recvUntil(&observer_a, quit, 300);
    try recvUntil(&observer_b, quit, 300);
    try NativeCloakPolicy.retired(a.server, b.server, "Returner");
    try Proof.departureBarrier(&online_a, &observer_a, &observer_b, "retired-Returner");
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer_a.written(), quit));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer_b.written(), quit));
    try NativeCloakPolicy.retired(a.server, b.server, "Returner");
    closeFd(returning.fd);
    returning_open = false;
    observer_a.reset();
    observer_b.reset();
    try writeAllFd(same_initial.fd, "QUIT :offline-control-before-boundary\r\n");
    const same_quit = try std.fmt.bufPrint(&quit_buffer, ":SameReturner!{s}@{s} QUIT :offline-control-before-boundary\r\n", .{ same_original.user(), same_original.host() });
    try recvUntil(&observer_a, same_quit, 300);
    try recvUntil(&observer_b, same_quit, 300);
    try NativeCloakPolicy.retired(a.server, b.server, "SameReturner");
    try Proof.departureBarrier(&online_a, &observer_a, &observer_b, "retired-SameReturner");
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer_a.written(), same_quit));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer_b.written(), same_quit));
    try NativeCloakPolicy.retired(a.server, b.server, "SameReturner");
    closeFd(same_initial.fd);
    same_initial_open = false;
    try std.testing.expectEqual(initial_wall, clock_a.wall_ms.load(.acquire));
    try std.testing.expectEqual(initial_wall, clock_b.wall_ms.load(.acquire));
    // Both actual QUIT receipts and World absence precede the only wall-time
    // advance. Monotonic time, issuer counters and connection state stay live.
    const cadence_ms = @as(i64, @intCast(b_config.cloak_anon_epoch_secs * 1000));
    const post_boundary = (@divTrunc(initial_wall, cadence_ms) + 1) * cadence_ms + 1_000;
    clock_a.wall_ms.store(post_boundary, .release);
    clock_b.wall_ms.store(post_boundary, .release);
    const epoch = @as(u64, @intCast(post_boundary)) / 1000 / b_config.cloak_anon_epoch_secs;
    var expected_buffer: [cloak.max_cloak_len]u8 = undefined;
    const expected_host = try cloak.cloakOpaqueEpochV4(&expected_buffer, &key, "203.0.113.9", epoch, b_config.cloak_anon_epoch_secs, .{});
    try std.testing.expect(!std.mem.eql(u8, original.host(), expected_host));
    var rotation_buffer: [640]u8 = undefined;
    const a_rotation = try std.fmt.bufPrint(&rotation_buffer, ":OnlineA!{s}@{s} CHGHOST {s} {s}\r\n", .{ original.user(), original.host(), original.user(), expected_host });
    try recvUntil(&observer_a, a_rotation, 300);
    try recvUntil(&observer_b, a_rotation, 300);
    const b_rotation = try std.fmt.bufPrint(&rotation_buffer, ":OnlineB!{s}@{s} CHGHOST {s} {s}\r\n", .{ original.user(), original.host(), original.user(), expected_host });
    try recvUntil(&observer_a, b_rotation, 300);
    try recvUntil(&observer_b, b_rotation, 300);
    const after_online_a = try Proof.subject(a.server, "OnlineA", "203.0.113.9");
    const after_online_b = try Proof.subject(b.server, "OnlineB", "203.0.113.9");
    const after_neighbor = try Proof.subject(b.server, "Neighbor", "203.0.113.10");
    try std.testing.expectEqualStrings(expected_host, after_online_a.host());
    try std.testing.expectEqualStrings(expected_host, after_online_b.host());
    try std.testing.expect(!std.mem.eql(u8, before_neighbor.host(), after_neighbor.host()));
    try std.testing.expect(!std.mem.eql(u8, expected_host, after_neighbor.host()));
    var cross_node_host: [255]u8 = undefined;
    var cross_node_len: usize = 0;
    const returns = [_]struct { port: u16, server: *Server, nick: []const u8, historical_mask: []const u8 }{
        .{ .port = port_b, .server = b.server, .nick = "Returner", .historical_mask = mask },
        .{ .port = port_a, .server = a.server, .nick = "SameReturner", .historical_mask = same_mask },
    };
    for (returns, 0..) |case, index| {
        returning = try nativeCloakConnect(case.port, case.nick, "returner", "203.0.113.9", false);
        returning_open = true;
        const actual = try Proof.subject(case.server, case.nick, "203.0.113.9");
        try std.testing.expectEqualStrings(original.user(), actual.user());
        try std.testing.expectEqualStrings(expected_host, actual.host());
        try std.testing.expectEqualStrings(after_online_a.host(), actual.host());
        try std.testing.expectEqualStrings(after_online_b.host(), actual.host());
        if (index == 0) {
            @memcpy(cross_node_host[0..actual.host_len], actual.host());
            cross_node_len = actual.host_len;
        } else try std.testing.expectEqualStrings(cross_node_host[0..cross_node_len], actual.host());
        try std.testing.expectEqual(post_boundary, clock_a.wall_ms.load(.acquire));
        try std.testing.expectEqual(post_boundary, clock_b.wall_ms.load(.acquire));
        // The same pre-boundary full nick!ident@cloak mask must deny both
        // genuine offline returns, regardless of their new home node.
        try Proof.join(&returning, case.nick, "#offline-join", false);
        try Proof.join(&returning, case.nick, "#policy-native", true);
        const allowed_marker = if (index == 0) "cross-node-return-positive" else "same-node-return-positive";
        try NativeCloakPolicy.speech(&returning, &observer_a, &observer_b, allowed_marker, true);
        var prefix: [640]u8 = undefined;
        const expected = try std.fmt.bufPrint(&prefix, ":{s}!{s}@{s} PRIVMSG #policy-native :{s}\r\n", .{ case.nick, actual.user(), actual.host(), allowed_marker });
        try expectContains(observer_a.written(), expected);
        try expectContains(observer_b.written(), expected);
        try Proof.mode(&observer_a, &observer_b, "#policy-native", "+b", case.historical_mask);
        try NativeCloakPolicy.speech(&returning, &observer_a, &observer_b, if (index == 0) "cross-node-historical-speech-denied" else "same-node-historical-speech-denied", false);
        // Full prefix scope must not broaden to another nickname at the exact
        // same address/ident, nor to the neighboring unrelated address.
        try NativeCloakPolicy.speech(&online_a, &observer_a, &observer_b, if (index == 0) "online-a-under-first-ban" else "online-a-under-second-ban", true);
        try NativeCloakPolicy.speech(&online_b, &observer_a, &observer_b, if (index == 0) "online-b-under-first-ban" else "online-b-under-second-ban", true);
        try NativeCloakPolicy.speech(&neighbor, &observer_a, &observer_b, if (index == 0) "neighbor-under-first-ban" else "neighbor-under-second-ban", true);
        try Proof.mode(&observer_a, &observer_b, "#policy-native", "-b", case.historical_mask);
        try NativeCloakPolicy.speech(&returning, &observer_a, &observer_b, if (index == 0) "cross-node-ban-removal-recovers" else "same-node-ban-removal-recovers", true);
        try NativeCloakPolicy.quit(&returning, a.server, b.server, case.nick);
        closeFd(returning.fd);
        returning_open = false;
    }
    // Hold both original rules while independently changing only ident or
    // address on B. These are real new PROXY sockets, never injected frames.
    try Proof.mode(&observer_a, &observer_b, "#policy-native", "+b", mask);
    const controls = [_]struct { user: []const u8, address: []const u8, mapped: bool, marker: []const u8 }{
        .{ .user = "different", .address = "203.0.113.9", .mapped = false, .marker = "same-nick-address-other-ident-allowed" },
        .{ .user = "returner", .address = "203.0.113.10", .mapped = true, .marker = "same-nick-ident-other-address-allowed" },
    };
    for (controls, 0..) |control, index| {
        returning = try nativeCloakConnect(port_b, "Returner", control.user, control.address, control.mapped);
        returning_open = true;
        const actual = try Proof.subject(b.server, "Returner", control.address);
        if (index == 0) {
            try std.testing.expectEqualStrings(expected_host, actual.host());
            try std.testing.expect(!std.mem.eql(u8, original.user(), actual.user()));
        } else {
            try std.testing.expectEqualStrings(original.user(), actual.user());
            try std.testing.expectEqualStrings(after_neighbor.host(), actual.host());
            try std.testing.expect(!std.mem.eql(u8, expected_host, actual.host()));
        }
        try Proof.join(&returning, "Returner", "#offline-join", true);
        try Proof.join(&returning, "Returner", "#policy-native", true);
        try NativeCloakPolicy.speech(&returning, &observer_a, &observer_b, control.marker, true);
        var prefix: [640]u8 = undefined;
        const expected = try std.fmt.bufPrint(&prefix, ":Returner!{s}@{s} PRIVMSG #policy-native :{s}\r\n", .{ actual.user(), actual.host(), control.marker });
        try expectContains(observer_a.written(), expected);
        try expectContains(observer_b.written(), expected);
        try NativeCloakPolicy.quit(&returning, a.server, b.server, "Returner");
        closeFd(returning.fd);
        returning_open = false;
    }
    try Proof.mode(&observer_a, &observer_b, "#policy-native", "-b", mask);
    try Proof.mode(&observer_a, &observer_b, "#offline-join", "-b", mask);
    try Proof.mode(&observer_a, &observer_b, "#offline-join", "-b", same_mask);
    try NativeCloakPolicy.speech(&online_a, &observer_a, &observer_b, "offline-proof-online-a-still-exact", true);
    try NativeCloakPolicy.speech(&online_b, &observer_a, &observer_b, "offline-proof-online-b-still-exact", true);
    try NativeCloakPolicy.speech(&neighbor, &observer_a, &observer_b, "offline-proof-neighbor-still-exact", true);
    try nativeCloakPing(&online_a, "offline-proof-a-canary");
    try nativeCloakPing(&online_b, "offline-proof-b-canary");
    try nativeCloakPing(&neighbor, "offline-proof-neighbor-canary");
    try Proof.securedPeer(a.server);
    try Proof.securedPeer(b.server);
}

// The native offline-return proof above supplies the real socket/CQE oracle.
// These bounded sink fixtures exercise the same command, World, image, ADS and
// owner-drain paths at deterministic allocator and quota boundaries. Existing
// registration/JOIN bytes remain in each declared test sink throughout.
test "local QUIT recipient union pressure retains complete generation image while healthy observer advances" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    const source = try f.observerClient("UnionSource");
    const healthy = try f.observerClient("UnionHealthy");
    const slow = try f.observerClient("UnionSlow");
    for ([_][]const u8{ "#union-first", "#union-second" }) |channel| {
        try f.join(source, channel);
        try f.join(healthy, channel);
        try f.join(slow, channel);
    }
    const source_conn = f.server.connFor(source).?;
    const healthy_conn = f.server.connFor(healthy).?;
    const slow_conn = f.server.connFor(slow).?;
    const healthy_start = healthy_conn.send_len;
    const slow_start = slow_conn.send_len;
    const outside_start = f.server.connFor(f.negative).?.send_len;
    var prefix: ClientPrefixBuffer = undefined;
    var line: [default_reply_bytes]u8 = undefined;
    const expected = try formatMessage(&line, clientPrefix(source_conn, &prefix), "QUIT", &.{}, "union pressure");
    slow_conn.sendq_cap = slow_start;
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try f.server.processLiveLine(source, source_conn, "QUIT :union pressure");
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(source)) == null);
        try std.testing.expect(f.server.hasLocalQuitCapture());
        try std.testing.expect(slow_conn.local_quit_captures != 0);
        try std.testing.expectEqual(@as(usize, 0), f.server.remote_departure_owned_bytes);
        try std.testing.expectEqualStrings(expected, healthy_conn.send_buf[healthy_start..healthy_conn.send_len]);
        try std.testing.expectEqual(slow_start, slow_conn.send_len);
        try std.testing.expectEqual(outside_start, f.server.connFor(f.negative).?.send_len);
        try std.testing.expect(!slow_conn.closing and !healthy_conn.closing);
        try f.server.closeConn(source_conn.token, "union pressure");
        slow_conn.sendq_cap = default_sendq_cap;
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        try std.testing.expectEqualStrings(expected, slow_conn.send_buf[slow_start..slow_conn.send_len]);
        try std.testing.expectEqualStrings(expected, healthy_conn.send_buf[healthy_start..healthy_conn.send_len]);
        try std.testing.expect(!f.server.hasLocalQuitCapture());
        try std.testing.expectEqual(@as(u64, 0), slow_conn.local_quit_captures);
        try std.testing.expectEqual(@as(usize, 0), f.server.remote_departure_owned_bytes);
        try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        try std.testing.expectEqualStrings(expected, slow_conn.send_buf[slow_start..slow_conn.send_len]);
    }
}

test "local QUIT recipient union allocation cuts retain source and retry exact historical output once" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var saw_refusal = false;
    var reached_success = false;
    for (0..96) |cut| {
        errdefer std.debug.print("local QUIT allocation cut={d}\n", .{cut});
        var temporary = std.testing.tmpDir(.{});
        defer temporary.cleanup();
        var store = try services_mod.OroStore.open(a, std.testing.io, temporary.dir, "quit-snapshot.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("quit-account", AccountCloakPolicyForTest.password, &scratch);
        var f = try RemoteHostNotifyFixtureForTest.createWithAccountServices(&services);
        defer f.deinit();
        const source = try f.observerClient("CutSource");
        const target = try f.observerClient("CutObserver");
        for ([_][]const u8{ "#quit-cut-a", "#quit-cut-b" }) |channel| {
            try f.join(source, channel);
            try f.join(target, channel);
        }
        const conn = f.server.connFor(source).?;
        {
            f.server.world.lockWrite();
            defer f.server.world.unlockWrite();
            try f.server.processLiveLine(source, conn, "IDENTIFY quit-account :correct horse battery staple");
            try expectContains(conn.send_buf[0..conn.send_len], "You are now identified as quit-account");
            try std.testing.expectEqualStrings("quit-account", conn.session.account() orelse return error.TestUnexpectedResult);
            try std.testing.expect(f.server.sessions.resumeHandleForClient("quit-account", monitorIdFromClient(source)) != null);
        }
        const before = f.server.sessions.findTokenSessionInAccount("quit-account", f.server.sessions.resumeHandleForClient("quit-account", monitorIdFromClient(source)).?.token).?;
        try std.testing.expect(before.attached);
        const observer = f.server.connFor(target).?;
        const start = observer.send_len;
        var prefix: ClientPrefixBuffer = undefined;
        var line: [default_reply_bytes]u8 = undefined;
        const expected = try formatMessage(&line, clientPrefix(conn, &prefix), "QUIT", &.{}, "funded retry");
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = cut });
        f.server.allocator = fault.allocator();
        f.server.attachment_delivery_spool.allocator = fault.allocator();
        f.server.sessions.allocator = fault.allocator();
        f.server.world.lockWrite();
        const result = f.server.processLiveLine(source, conn, "QUIT :funded retry");
        f.server.world.unlockWrite();
        f.server.allocator = a;
        f.server.attachment_delivery_spool.allocator = a;
        f.server.sessions.allocator = a;
        try result;
        const refused = f.server.world.nickOf(worldIdFromClient(source)) != null;
        f.server.world.lockWrite();
        {
            defer f.server.world.unlockWrite();
            if (refused) {
                saw_refusal = true;
                const unchanged = f.server.sessions.findTokenSessionInAccount("quit-account", before.token) orelse return error.TestUnexpectedResult;
                try std.testing.expectEqualDeep(before, unchanged);
                try std.testing.expect(unchanged.attached);
                try std.testing.expect(conn.closing and conn.session_handoff_retry);
                try std.testing.expectEqual(start, observer.send_len);
                try std.testing.expect(!f.server.hasLocalQuitCapture());
                try std.testing.expectEqual(@as(u64, 0), observer.local_quit_captures);
                try std.testing.expectEqual(@as(usize, 0), f.server.remote_departure_owned_bytes);
                try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
                // Retry the ordinary owner close without replaying command
                // input. The declared sink has no native SEND/CQE to dispatch.
                try f.server.closeConn(conn.token, conn.close_reason);
                f.server.drainAttachmentSpoolForCurrentReactorDeep();
            } else {
                reached_success = true;
                try f.server.closeConn(conn.token, "funded retry");
            }
            try std.testing.expect(f.server.world.nickOf(worldIdFromClient(source)) == null);
            try std.testing.expectEqualStrings(expected, observer.send_buf[start..observer.send_len]);
            try std.testing.expect(!f.server.hasLocalQuitCapture());
            try std.testing.expectEqual(@as(usize, 0), f.server.remote_departure_owned_bytes);
            try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
            f.server.drainAttachmentSpoolForCurrentReactorDeep();
            try std.testing.expectEqualStrings(expected, observer.send_buf[start..observer.send_len]);
        }
        if (reached_success) break;
    }
    try std.testing.expect(saw_refusal and reached_success);
}

test "local QUIT recipient union prepaid saturation terminal recipient releases 64 slots before its larger healthy fanout" {
    try localQuitPrepaidSaturationForTest(false);
}

test "local QUIT recipient union authenticated handoff OOM then timer retires saturated receipts with native SEND armed" {
    try localQuitPrepaidSaturationForTest(true);
}

fn localQuitPrepaidSaturationForTest(authenticated: bool) !void {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, temporary.dir, "authenticated-quit-saturation.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    if (authenticated) _ = try services.registerAccount("pool-account", AccountCloakPolicyForTest.password, &scratch);
    var f = if (authenticated) try RemoteHostNotifyFixtureForTest.createWithAccountServices(&services) else try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    const victim = try f.observerClient("PoolVictim");
    const c = try f.observerClient("PoolHealthyC");
    const e = try f.observerClient("PoolHealthyE");
    for ([_]client_model.ClientId{ victim, c, e }) |id| try f.join(id, "#pool-fanout");
    try f.join(victim, "#pool-slow");
    const victim_conn = f.server.connFor(victim).?;
    if (authenticated) {
        f.server.world.lockWrite();
        defer f.server.world.unlockWrite();
        try f.server.processLiveLine(victim, victim_conn, "IDENTIFY pool-account :correct horse battery staple");
        try expectContains(victim_conn.send_buf[0..victim_conn.send_len], "You are now identified as pool-account");
        try std.testing.expectEqualStrings("pool-account", victim_conn.session.account() orelse return error.TestUnexpectedResult);
        try std.testing.expect(f.server.sessions.resumeHandleForClient("pool-account", monitorIdFromClient(victim)) != null);
    }
    const c_conn = f.server.connFor(c).?;
    const e_conn = f.server.connFor(e).?;
    const c_start = c_conn.send_len;
    const e_start = e_conn.send_len;
    // The rendering pool has no spare credit at all. Local control operations
    // own fixed storage and cannot consume credit retained by unrelated work.
    f.server.remote_departure_budget_bytes = 0;
    for (0..64) |index| {
        var nick: [32]u8 = undefined;
        const source = try f.observerClient(try std.fmt.bufPrint(&nick, "PoolSource{d}", .{index}));
        try f.join(source, "#pool-slow");
        if (index == 0) victim_conn.sendq_cap = victim_conn.send_len;
        f.server.world.lockWrite();
        {
            defer f.server.world.unlockWrite();
            const conn = f.server.connFor(source).?;
            try f.server.processLiveLine(source, conn, "QUIT :retained control operation");
            try std.testing.expect(f.server.world.nickOf(worldIdFromClient(source)) == null);
            try f.server.closeConn(conn.token, "retained control operation");
        }
    }
    try std.testing.expectEqual(std.math.maxInt(u64), victim_conn.local_quit_captures);
    for (&f.server.local_quits) |*operation| try std.testing.expect(operation.active and operation.pending == 1);
    const overflow = try f.observerClient("PoolOverflow");
    try f.join(overflow, "#pool-slow");
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        const conn = f.server.connFor(overflow).?;
        try f.server.processLiveLine(overflow, conn, "QUIT :capacity retry");
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(overflow)) != null);
        try std.testing.expect(conn.closing and conn.session_handoff_retry);
        try std.testing.expectEqual(LinuxServer.UpgradeContinuityBlocker.remote_visible_identity, f.server.upgradeContinuityBlockerLocked().?);
    }
    var prefix: ClientPrefixBuffer = undefined;
    var line: [default_reply_bytes]u8 = undefined;
    const expected = try formatMessage(&line, clientPrefix(victim_conn, &prefix), "QUIT", &.{}, "terminal larger fanout");
    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    if (authenticated) {
        const small: i32 = 1024;
        try posix.setsockopt(sockets[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&small));
        const fill: [1024]u8 = @splat('p');
        var accepted: usize = 0;
        var full = false;
        for (0..4096) |_| {
            const n = linux.sendto(sockets[0], &fill, fill.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
            switch (linux.errno(n)) {
                .SUCCESS => {
                    if (n == 0) return error.TestUnexpectedResult;
                    accepted += n;
                },
                .AGAIN => {
                    full = true;
                    break;
                },
                else => return error.TestUnexpectedResult,
            }
        }
        try std.testing.expect(full and accepted != 0);
        full = false;
        for (0..32768) |_| {
            const n = linux.sendto(sockets[0], &fill, 1, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
            switch (linux.errno(n)) {
                .SUCCESS => {
                    if (n != 1) return error.TestUnexpectedResult;
                },
                .AGAIN => {
                    full = true;
                    break;
                },
                else => return error.TestUnexpectedResult,
            }
        }
        try std.testing.expect(full);
        var writable = [_]posix.pollfd{.{ .fd = sockets[0], .events = posix.POLL.OUT, .revents = 0 }};
        try std.testing.expectEqual(@as(usize, 0), try posix.poll(&writable, 100));
    }
    victim_conn.fd = sockets[0];
    victim_conn.test_sendq_capture = false;
    const pinned = try a.dupe(u8, victim_conn.send_buf[0..victim_conn.send_len]);
    defer a.free(pinned);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try f.server.armSendIfNeeded(victim_conn);
        try std.testing.expect(victim_conn.send_armed);
    }
    if (authenticated) {
        // Submit into an actually full native socket with a nonreading peer.
        // An unconsumed SQE/boolean alone is not the backpressure witness.
        try std.testing.expect(try f.server.rx().ring.submit() != 0);
        const Probe = struct {
            handler: CompletionHandler,
            token: RingFdToken,
            completed: usize = 0,
            pub fn onCompletion(self: *@This(), event: ringlane.Completion) void {
                switch (event) {
                    .send => |send| if (ringTokenEql(send.token, self.token)) {
                        self.completed += 1;
                    },
                    else => {},
                }
                self.handler.onCompletion(event);
            }
        };
        var probe = Probe{ .handler = .{ .server = f.server }, .token = victim_conn.token };
        var writable = [_]posix.pollfd{.{ .fd = sockets[0], .events = posix.POLL.OUT, .revents = 0 }};
        try std.testing.expectEqual(@as(usize, 0), try posix.poll(&writable, 100));
        var completions: [16]reactor_backend.CompletionBuffer = undefined;
        _ = try f.server.rx().ring.reapCompletions(&completions, 0, &probe);
        if (probe.handler.err) |err| return err;
        try std.testing.expectEqual(@as(usize, 0), probe.completed);
        try std.testing.expect(victim_conn.send_armed);
        try std.testing.expectEqualSlices(u8, pinned, victim_conn.send_buf[0..victim_conn.send_len]);
    }
    var handoff_fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    defer f.server.allocator = a;
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        if (authenticated) {
            // The genuine authenticated owner forces the initial handoff's
            // account-row copy, before QUIT can acquire a control slot.
            f.server.allocator = handoff_fault.allocator();
            var parsed = try irc_line.parseLine("QUIT :terminal larger fanout");
            const result = f.server.handleQuit(victim, victim_conn, &parsed);
            try result;
            try std.testing.expect(handoff_fault.has_induced_failure);
            try std.testing.expect(victim_conn.clean_quit_requested and victim_conn.session_handoff_retry);
            try std.testing.expectEqual(std.math.maxInt(u64), victim_conn.local_quit_captures);
            const handle = f.server.sessions.resumeHandleForClient("pool-account", monitorIdFromClient(victim)).?;
            try std.testing.expect(f.server.sessions.findTokenSessionInAccount("pool-account", handle.token).?.attached);
        } else try f.server.processLiveLine(victim, victim_conn, "QUIT :terminal larger fanout");
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(victim)) != null);
        f.server.retryFailedSessionHandoffs();
        // Even persistent allocator refusal cannot withhold the no-allocation
        // transport shutdown and independent capture retirement. Recovery is
        // restored only after that terminal progress has actually happened.
        f.server.allocator = a;
        // Shutdown disposes only independent control receipts. Kernel storage
        // and the physical generation remain live until their actual CQE.
        try std.testing.expect(victim_conn.send_armed);
        try std.testing.expect(f.server.connFor(victim) == victim_conn);
        try std.testing.expectEqualSlices(u8, pinned, victim_conn.send_buf[0..victim_conn.send_len]);
        try std.testing.expectEqual(@as(u64, 0), victim_conn.local_quit_captures);
        try std.testing.expect(!f.server.hasLocalQuitCapture());
    }
    const deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (f.server.connFor(victim) != null) {
        _ = try f.server.rx().ring.submit();
        var handler = CompletionHandler{ .server = f.server };
        var completions: [16]reactor_backend.CompletionBuffer = undefined;
        _ = try f.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        if (deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) return error.TestTimeout;
        std.Thread.yield() catch {};
    }
    f.server.world.lockWrite();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    try std.testing.expectEqualStrings(expected, c_conn.send_buf[c_start..c_conn.send_len]);
    try std.testing.expectEqualStrings(expected, e_conn.send_buf[e_start..e_conn.send_len]);
    try std.testing.expect(!f.server.hasLocalQuitCapture());
    var replacement: ?client_model.ClientId = null;
    for (0..2) |index| {
        var name: [32]u8 = undefined;
        const fresh_id = try f.observerClient(try std.fmt.bufPrint(&name, "PoolReplacement{d}", .{index}));
        const fresh = f.server.connFor(fresh_id).?;
        try std.testing.expectEqual(@as(u64, 0), fresh.local_quit_captures);
        try std.testing.expectEqual(@as(u64, 0), fresh.local_quit_time_caps);
        if (fresh_id.slot == victim.slot) replacement = fresh_id;
        if (replacement != null) break;
    }
    try std.testing.expect(replacement != null);
    try std.testing.expect(victim.gen != replacement.?.gen);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        if (f.server.connFor(overflow)) |remaining| try f.server.closeConn(remaining.token, remaining.close_reason);
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(overflow)) == null);
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        try std.testing.expectEqualStrings(expected, c_conn.send_buf[c_start..c_conn.send_len]);
        try std.testing.expectEqualStrings(expected, e_conn.send_buf[e_start..e_conn.send_len]);
        try std.testing.expect(!f.server.hasLocalQuitCapture());
        try std.testing.expectEqual(@as(usize, 0), f.server.remote_departure_owned_bytes);
    }
}

test "local QUIT recipient union maximum legal reason cannot fail after output acceptance or duplicate on close" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    const source = try f.observerClient("LongQuitSource");
    const target = try f.observerClient("LongQuitObserver");
    try f.join(source, "#long-quit-a");
    try f.join(target, "#long-quit-a");
    try f.join(source, "#long-quit-b");
    try f.join(target, "#long-quit-b");
    const conn = f.server.connFor(source).?;
    const observer = f.server.connFor(target).?;
    const prior = try copyTestSendQ(a, observer);
    defer a.free(prior);
    const reason: [default_reply_bytes - 16]u8 = @splat('q');
    var command: [default_reply_bytes]u8 = undefined;
    const input = try std.fmt.bufPrint(&command, "QUIT :{s}", .{reason});
    var prefix: ClientPrefixBuffer = undefined;
    var line: [LinuxServer.max_prefixed_delivery_bytes]u8 = undefined;
    const expected = try formatMessage(&line, clientPrefix(conn, &prefix), "QUIT", &.{}, &reason);
    try std.testing.expect(expected.len > default_reply_bytes);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try f.server.processLiveLine(source, conn, input);
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(source)) == null);
        try f.server.closeConn(conn.token, conn.close_reason);
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
    }
    const actual = try copyTestSendQ(a, observer);
    defer a.free(actual);
    try std.testing.expectEqualSlices(u8, prior, actual[0..prior.len]);
    try std.testing.expectEqualSlices(u8, expected, actual[prior.len..]);
    try std.testing.expect(!observer.closing);
    try std.testing.expect(!f.server.hasLocalQuitCapture());
}

test "local QUIT recipient union maximum validated native identity and full parser reason cross ADS and WebSocket once" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, temporary.dir, "maximum-quit.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", AccountCloakPolicyForTest.password, &scratch);
    var f = try RemoteHostNotifyFixtureForTest.createWithAccountPolicy(&services, try oper_mod.OperRegistry.init(&test_oper_bindings));
    defer f.deinit();
    const source = try addUnregisteredBindingClientForTest(f.server);
    const conn = f.server.connFor(source).?;
    conn.test_sendq_capture = true;
    const nick: [client_model.MAX_NICK_BYTES]u8 = @splat('M');
    const user: [client_model.MAX_UID_BYTES]u8 = @splat('u');
    const host: [client_model.MAX_HOST_BYTES]u8 = @splat('h');
    {
        var input_buffer: [1024]u8 = undefined;
        f.server.world.lockWrite();
        defer f.server.world.unlockWrite();
        try f.server.feedBytes(source, conn, try std.fmt.bufPrint(&input_buffer, "NICK {s}\r\nUSER {s} 0 * :Maximum actual registration\r\n", .{ nick, user }));
        try std.testing.expect(conn.session.registered());
        try std.testing.expectEqualSlices(u8, &nick, conn.session.displayName());
        try std.testing.expectEqualSlices(u8, &user, conn.session.username());
        try f.server.processLiveLine(source, conn, "IDENTIFY admin :correct horse battery staple");
        try expectContains(conn.send_buf[0..conn.send_len], "You are now identified as admin");
        try std.testing.expectEqualStrings("admin", conn.session.account() orelse return error.TestUnexpectedResult);
        try std.testing.expect(conn.session.isOper());
        try f.server.processLiveLine(source, conn, try std.fmt.bufPrint(&input_buffer, "VHOST {s}", .{host}));
        try std.testing.expectEqualSlices(u8, &host, conn.session.host());
        try std.testing.expectEqual(host_presentation_snapshot.Source.operator, conn.host_presentation.source);
    }
    const plain = try f.observerClient("MaximumPlain");
    const browser = try addUnregisteredBindingClientForTest(f.server);
    const browser_conn = f.server.connFor(browser).?;
    browser_conn.test_sendq_capture = true;
    browser_conn.ws = try a.create(WsState);
    browser_conn.ws.?.* = .{};
    const Proof = struct {
        fn call(core: *LinuxServer, id: client_model.ClientId, command: []const u8) !void {
            var payload: [1024]u8 = undefined;
            var frame: [1040]u8 = undefined;
            const text = try std.fmt.bufPrint(&payload, "{s}\r\n", .{command});
            const encoded = try websocket.encodeFrame(WsState.max_frame, .{ .opcode = .text, .mask_key = .{ 1, 2, 3, 4 } }, text, &frame);
            core.world.lockWrite();
            defer core.world.unlockWrite();
            try core.driveWs(id, core.connFor(id).?, encoded);
        }
    };
    {
        f.server.world.lockWrite();
        defer f.server.world.unlockWrite();
        try f.server.driveWs(browser, browser_conn, "GET /irc HTTP/1.1\r\nHost: maximum-quit.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: onyx.irc-media.v1\r\n\r\n");
        try std.testing.expect(browser_conn.ws.?.phase == .open);
        try expectContains(browser_conn.send_buf[0..browser_conn.send_len], "101 Switching Protocols");
    }
    try Proof.call(f.server, browser, "CAP LS 302");
    try Proof.call(f.server, browser, "CAP REQ :server-time");
    try Proof.call(f.server, browser, "NICK MaximumBrowser");
    try Proof.call(f.server, browser, "USER browser 0 * :Real framed registration");
    try Proof.call(f.server, browser, "CAP END");
    try std.testing.expect(browser_conn.session.registered() and browser_conn.session.hasCap(.server_time));
    for ([_][]const u8{ "#maximum-one", "#maximum-two" }) |channel| {
        try f.join(source, channel);
        try f.join(plain, channel);
        var join_buffer: [128]u8 = undefined;
        try Proof.call(f.server, browser, try std.fmt.bufPrint(&join_buffer, "JOIN {s}", .{channel}));
    }
    const plain_conn = f.server.connFor(plain).?;
    const prior_plain = try copyTestSendQ(a, plain_conn);
    defer a.free(prior_plain);
    const prior_browser = try copyTestSendQ(a, browser_conn);
    defer a.free(prior_browser);
    const before = ":server NOTICE MaximumBrowser :accepted ADS prefix before maximum QUIT\r\n";
    const after = ":server NOTICE MaximumBrowser :accepted ADS tail after maximum QUIT\r\n";
    const reason: [LinuxServer.local_quit_max_reason]u8 = @splat('z');
    var input_buffer: [irc_line.MAX_LINE_BODY]u8 = undefined;
    const input = try std.fmt.bufPrint(&input_buffer, "QUIT :{s}", .{reason});
    try std.testing.expectEqual(irc_line.MAX_LINE_BODY, input.len);
    const parsed = try irc_line.parseLine(input);
    try std.testing.expectEqualSlices(u8, &reason, parsed.paramSlice()[0]);
    var prefix_buffer: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(conn, &prefix_buffer);
    // USER's true native registration maximum is sixteen bytes. The complete
    // wire bound additionally allows the 64-byte account fallback on restore.
    try std.testing.expectEqual(client_model.MAX_NICK_BYTES + client_model.MAX_UID_BYTES + client_model.MAX_HOST_BYTES + 2, prefix.len);
    var line: [LinuxServer.local_quit_plain_capacity]u8 = undefined;
    const expected_plain = try formatMessage(&line, prefix, "QUIT", &.{}, &reason);
    try std.testing.expect(expected_plain.len > default_reply_bytes);
    var expected_browser: ?[]u8 = null;
    defer if (expected_browser) |bytes| a.free(bytes);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try f.server.queuePhysicalOutput(browser_conn, before, .plaintext);
        try std.testing.expectEqual(@as(usize, 1), f.server.attachment_delivery_spool.len());
        try std.testing.expectEqual(before.len, f.server.attachment_delivery_spool.totalBytes());
        try f.server.processLiveLine(source, conn, input);
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(source)) == null);
        try std.testing.expect(f.server.hasLocalQuitCapture());
        for (&f.server.local_quits) |*operation| if (operation.active and operation.source.eql(source)) {
            expected_browser = try a.dupe(u8, operation.bytes[0..operation.length]);
            try std.testing.expect(std.mem.startsWith(u8, expected_browser.?, "@time="));
            try std.testing.expect(expected_browser.?.len > LinuxServer.max_prefixed_delivery_bytes);
        };
        try std.testing.expect(expected_browser != null);
        try std.testing.expectEqual(before.len, f.server.attachment_delivery_spool.totalBytes());
        try appendToConn(browser_conn, after);
        try f.server.closeConn(conn.token, conn.close_reason);
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        try std.testing.expect(!f.server.hasLocalQuitCapture());
        try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.totalBytes());
        try std.testing.expectEqual(@as(usize, 0), browser_conn.ws.?.tx_len);
        try std.testing.expect(browser_conn.output_barrier_server == null);
    }
    const plain_wire = try copyTestSendQ(a, plain_conn);
    defer a.free(plain_wire);
    try std.testing.expectEqualSlices(u8, prior_plain, plain_wire[0..prior_plain.len]);
    try std.testing.expectEqualSlices(u8, expected_plain, plain_wire[prior_plain.len..]);
    const browser_wire = try copyTestSendQ(a, browser_conn);
    defer a.free(browser_wire);
    try std.testing.expectEqualSlices(u8, prior_browser, browser_wire[0..prior_browser.len]);
    var offset = prior_browser.len;
    for ([_][]const u8{ before, expected_browser.?, after }) |expected| {
        const frame = try websocket.decodeFrame(LinuxServer.local_quit_wire_capacity, .server_to_client, browser_wire[offset..], &.{});
        try std.testing.expectEqual(websocket.Opcode.text, frame.frame.opcode);
        try std.testing.expectEqualSlices(u8, expected[0 .. expected.len - 2], frame.frame.payload);
        offset += frame.consumed;
    }
    try std.testing.expectEqual(browser_wire.len, offset);
    try std.testing.expect(!plain_conn.closing and !browser_conn.closing);
    try std.testing.expect(!browser_conn.delivery_gap.load(.acquire));
    f.server.world.lockWrite();
    f.server.retryFailedSessionHandoffs();
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    f.server.world.unlockWrite();
    const final_wire = try copyTestSendQ(a, browser_conn);
    defer a.free(final_wire);
    try std.testing.expectEqualSlices(u8, browser_wire, final_wire);
}

test "local QUIT recipient union cross-shard ADS fabric and retained remote departure preserve both cut orders" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.createForShards(2);
    defer f.deinit();
    try std.testing.expectEqual(@as(usize, 2), f.server.reactors.len);
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    server_mod.current_reactor = &f.server.reactors[0];
    try f.deliver("#cross-quit", "old.public", 100);
    const source = try f.observerClient("CrossSource");
    try f.join(source, "#cross-quit");
    server_mod.current_reactor = &f.server.reactors[1];
    const target = try f.observerClient("CrossHealthy");
    const outside = try f.observerClient("CrossUnrelated");
    try f.join(target, "#cross-quit");
    const target_conn = f.server.connFor(target).?;
    const outside_conn = f.server.connFor(outside).?;
    const initial = try copyTestSendQ(a, target_conn);
    defer a.free(initial);
    const outside_initial = try copyTestSendQ(a, outside_conn);
    defer a.free(outside_initial);
    target_conn.sendq_cap = target_conn.send_len;
    server_mod.current_reactor = &f.server.reactors[0];
    try f.deliver("#cross-quit", "new.public", 200);
    const first = ":server NOTICE CrossHealthy :fabric before remote departure\r\n";
    const middle = ":server NOTICE CrossHealthy :fabric before local QUIT\r\n";
    const last = ":server NOTICE CrossHealthy :fabric after local QUIT\r\n";
    const fabric = &f.server.fabric.?;
    const first_ref = fabric.acquire(target.shard, first) orelse return error.TestUnexpectedResult;
    try std.testing.expect(fabric.sendTo(target.shard, .{ .to = target, .buf = first_ref }));
    try std.testing.expectEqual(@as(usize, 1), first_ref.refs.load(.acquire));
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try f.server.closeConn(f.server.connFor(f.peer).?.token, "retained remote predecessor");
        f.link = null;
        try std.testing.expect(f.server.remote_departures != null);
        try std.testing.expect(f.server.attachment_delivery_spool.hasOutputBarrier(monitorIdFromClient(target)));
        // closeConn funds the exact prefix before the remote image, then
        // publishServerLink queues SERVER UNLINK on shard1. That later producer
        // may reuse the just-released pool address; pointer.refs alone cannot
        // identify which accepted operation currently owns the buffer.
        var prefix_records: usize = 0;
        for (f.server.attachment_delivery_spool.entries.items) |record| {
            if (record.client == monitorIdFromClient(target) and std.mem.eql(u8, record.bytes, first)) prefix_records += 1;
        }
        try std.testing.expectEqual(@as(usize, 1), prefix_records);
        server_mod.current_reactor = &f.server.reactors[1];
        f.server.drainFabric();
        server_mod.current_reactor = &f.server.reactors[0];
        try std.testing.expectEqual(@as(usize, 0), first_ref.refs.load(.acquire));
        try std.testing.expectEqual(@as(usize, 0), f.server.reactors[1].retained_fabric_count);
    }
    const middle_ref = fabric.acquire(target.shard, middle) orelse return error.TestUnexpectedResult;
    try std.testing.expect(fabric.sendTo(target.shard, .{ .to = target, .buf = middle_ref }));
    const conn = f.server.connFor(source).?;
    var prefix: ClientPrefixBuffer = undefined;
    var line: [default_reply_bytes]u8 = undefined;
    const local = try formatMessage(&line, clientPrefix(conn, &prefix), "QUIT", &.{}, "local cross cut");
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try f.server.processLiveLine(source, conn, "QUIT :local cross cut");
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(source)) == null);
        try std.testing.expect(target_conn.local_quit_captures != 0);
        var middle_records: usize = 0;
        for (f.server.attachment_delivery_spool.entries.items) |record| {
            if (record.client == monitorIdFromClient(target) and std.mem.eql(u8, record.bytes, middle)) middle_records += 1;
        }
        try std.testing.expectEqual(@as(usize, 1), middle_records);
        server_mod.current_reactor = &f.server.reactors[1];
        f.server.drainFabric();
        server_mod.current_reactor = &f.server.reactors[0];
        try std.testing.expectEqual(@as(usize, 0), middle_ref.refs.load(.acquire));
        try std.testing.expectEqual(@as(usize, 0), f.server.reactors[1].retained_fabric_count);
        try f.server.closeConn(conn.token, conn.close_reason);
        const last_ref = fabric.acquire(target.shard, last) orelse return error.TestUnexpectedResult;
        try std.testing.expect(fabric.sendTo(target.shard, .{ .to = target, .buf = last_ref }));
        server_mod.current_reactor = &f.server.reactors[1];
        f.server.drainFabric();
        try std.testing.expectEqual(@as(usize, 0), last_ref.refs.load(.acquire));
        try std.testing.expectEqual(initial.len, target_conn.send_len);
        target_conn.sendq_cap = default_sendq_cap;
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
    }
    const host = ":RemoteHost!remote@old.public CHGHOST remote new.public\r\n";
    const remote = ":RemoteHost!remote@new.public QUIT :replay-a.test replay-b.test\r\n";
    var expected: std.ArrayList(u8) = .empty;
    defer expected.deinit(a);
    for ([_][]const u8{ initial, host, first, remote, middle, local, last }) |bytes| try expected.appendSlice(a, bytes);
    const actual = try copyTestSendQ(a, target_conn);
    defer a.free(actual);
    try std.testing.expectEqualSlices(u8, expected.items, actual);
    const unrelated = try copyTestSendQ(a, outside_conn);
    defer a.free(unrelated);
    try std.testing.expectEqualSlices(u8, outside_initial, unrelated);
    try std.testing.expectEqual(@as(u64, 0), target_conn.local_quit_captures);
    try std.testing.expect(!f.server.hasLocalQuitCapture());
    try std.testing.expect(f.server.remote_departures == null);
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_departure_owned_bytes);
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.totalBytes());
    try std.testing.expectEqual(@as(u64, 0), fabric.droppedCount());
    try std.testing.expect(!target_conn.closing and !outside_conn.closing);
    f.server.world.lockWrite();
    for (f.server.reactors) |*reactor| {
        server_mod.current_reactor = reactor;
        f.server.drainFabric();
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        try std.testing.expectEqual(@as(usize, 0), reactor.retained_fabric_count);
        try std.testing.expect(!fabric.hasPending(reactor.shard_id));
    }
    f.server.world.unlockWrite();
    const final_wire = try copyTestSendQ(a, target_conn);
    defer a.free(final_wire);
    try std.testing.expectEqualSlices(u8, actual, final_wire);
}

test "local QUIT recipient union terminal fabric image refunds occupied credit before native close admits healthy prefixes" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, temporary.dir, "terminal-fabric-credit.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    const bindings = [_]oper_mod.OperBinding{
        .{ .account_name = "credit-d", .class_name = "netadmin", .privileges = oper_mod.OperPrivileges.full, .presubscribe_bits = 0 },
        .{ .account_name = "credit-c", .class_name = "netadmin", .privileges = oper_mod.OperPrivileges.full, .presubscribe_bits = 0 },
        .{ .account_name = "credit-e", .class_name = "netadmin", .privileges = oper_mod.OperPrivileges.full, .presubscribe_bits = 0 },
    };
    var scratch: [1024]u8 = undefined;
    for (bindings) |binding| _ = try services.registerAccount(binding.account_name, AccountCloakPolicyForTest.password, &scratch);
    var f = try RemoteHostNotifyFixtureForTest.createWithPolicyShards(&services, try oper_mod.OperRegistry.init(&bindings), 2);
    defer f.deinit();
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    server_mod.current_reactor = &f.server.reactors[1];
    const d = try f.observerClient("CreditD");
    const c = try f.observerClient("CreditC");
    const e = try f.observerClient("CreditE");
    for ([_]struct { id: client_model.ClientId, account: []const u8 }{
        .{ .id = d, .account = "credit-d" }, .{ .id = c, .account = "credit-c" }, .{ .id = e, .account = "credit-e" },
    }) |subject| {
        var command: [256]u8 = undefined;
        f.server.world.lockWrite();
        {
            defer f.server.world.unlockWrite();
            const conn = f.server.connFor(subject.id).?;
            try f.server.processLiveLine(subject.id, conn, try std.fmt.bufPrint(&command, "IDENTIFY {s} :{s}", .{ subject.account, AccountCloakPolicyForTest.password }));
            try expectContains(conn.send_buf[0..conn.send_len], "You are now identified as");
            try std.testing.expectEqualStrings(subject.account, conn.session.account() orelse return error.TestUnexpectedResult);
            try std.testing.expect(conn.session.isOper());
            try f.server.processLiveLine(subject.id, conn, if (subject.id.eql(d)) "EVENT OBSERVE VictimCredit!*@* connect" else "EVENT OBSERVE HealthyCredit!*@* connect");
            try std.testing.expect(f.server.observe.get(monitorIdFromClient(subject.id)) != null);
        }
        try f.join(subject.id, "#terminal-fabric");
    }
    const prior_source = try f.observerClient("CreditPriorSource");
    try f.join(prior_source, "#terminal-fabric-prior");
    try f.join(d, "#terminal-fabric-prior");
    // Finish ordinary registration/authentication producers before imposing the
    // occupied budgets. No captured output or ownership counters are reset.
    for (f.server.reactors) |*reactor| {
        server_mod.current_reactor = reactor;
        f.server.world.lockWrite();
        f.server.drainFabric();
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        f.server.world.unlockWrite();
    }
    server_mod.current_reactor = &f.server.reactors[1];
    const d_conn = f.server.connFor(d).?;
    const c_conn = f.server.connFor(c).?;
    const e_conn = f.server.connFor(e).?;
    d_conn.sendq_cap = d_conn.send_len;
    const c_before = try copyTestSendQ(a, c_conn);
    defer a.free(c_before);
    const e_before = try copyTestSendQ(a, e_conn);
    defer a.free(e_before);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        const source = f.server.connFor(prior_source).?;
        try f.server.processLiveLine(prior_source, source, "QUIT :funded old control barrier");
        try f.server.closeConn(source.token, source.close_reason);
        try std.testing.expect(d_conn.local_quit_captures != 0 and d_conn.output_barrier_server == f.server);
        const body: [1900]u8 = @splat('x');
        var buffer: [2048]u8 = undefined;
        const old = try std.fmt.bufPrint(&buffer, ":server NOTICE CreditD :{s}\r\n", .{body});
        try appendToConn(d_conn, old);
        try std.testing.expectEqual(old.len, f.server.attachment_delivery_spool.totalBytes());
        f.server.attachment_delivery_spool.config.max_total_bytes = old.len;
    }
    const ads_budget = f.server.attachment_delivery_spool.config.max_total_bytes;
    const long_host: [200]u8 = @splat('h');
    const detail: [256]u8 = @splat('d');
    const victim_subject = observe_mod.Subject{ .nick = "VictimCredit", .user = "wire", .host = &long_host, .detail = &detail };
    const healthy_subject = observe_mod.Subject{ .nick = "HealthyCredit", .user = "wire", .host = "public.example", .detail = "prefix before terminal QUIT" };
    var d_line: [default_reply_bytes]u8 = undefined;
    var c_line: [default_reply_bytes]u8 = undefined;
    var e_line: [default_reply_bytes]u8 = undefined;
    const dl = observe_mod.Registry.formatEvent(&d_line, "source.test", d_conn.session.displayName(), .connect, victim_subject) orelse return error.TestUnexpectedResult;
    const cl = observe_mod.Registry.formatEvent(&c_line, "source.test", c_conn.session.displayName(), .connect, healthy_subject) orelse return error.TestUnexpectedResult;
    const el = observe_mod.Registry.formatEvent(&e_line, "source.test", e_conn.session.displayName(), .connect, healthy_subject) orelse return error.TestUnexpectedResult;
    const metadata: usize = std.ArrayList(client_model.ClientId).growCapacity(1) * @sizeOf(client_model.ClientId) + std.ArrayList(attachment_delivery_spool.OutputRecord).growCapacity(1) * @sizeOf(attachment_delivery_spool.OutputRecord);
    try std.testing.expect(dl.len >= cl.len + el.len);
    const render_budget = metadata + dl.len;
    f.server.remote_identity_output_budget_bytes = render_budget;
    server_mod.current_reactor = &f.server.reactors[0];
    f.server.world.lockWrite();
    f.server.deliverObserveLocal("source.test", .connect, victim_subject);
    f.server.world.unlockWrite();
    server_mod.current_reactor = &f.server.reactors[1];
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.world.unlockWrite();
    try std.testing.expectEqual(render_budget, f.server.remote_identity_output_reserved_bytes);
    server_mod.current_reactor = &f.server.reactors[0];
    f.server.world.lockWrite();
    f.server.deliverObserveLocal("source.test", .connect, healthy_subject);
    f.server.world.unlockWrite();
    server_mod.current_reactor = &f.server.reactors[1];
    f.server.world.lockWrite();
    f.server.drainFabric();
    f.server.world.unlockWrite();
    try std.testing.expectEqual(render_budget, f.server.remote_identity_output_reserved_bytes);
    try std.testing.expectEqual(@as(usize, 2), f.server.rx().retained_fabric_count);
    var held: [2]*reactor_fabric.DeliverBuf = undefined;
    var held_count: usize = 0;
    for (f.server.rx().retained_fabric) |slot| if (slot) |pending| {
        held[held_count] = pending.message.buf;
        held_count += 1;
    };
    try std.testing.expectEqual(@as(usize, 2), held_count);
    for (held) |buf| try std.testing.expectEqual(@as(usize, 1), buf.refs.load(.acquire));
    try std.testing.expect(!d_conn.closing and !c_conn.closing and !e_conn.closing);
    try std.testing.expect(!d_conn.delivery_gap.load(.acquire));
    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    const small: i32 = 1024;
    try posix.setsockopt(sockets[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&small));
    const fill: [1024]u8 = @splat('p');
    var filled = false;
    for (0..4096) |_| {
        const n = linux.sendto(sockets[0], &fill, fill.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(n)) {
            .SUCCESS => if (n == 0) return error.TestUnexpectedResult,
            .AGAIN => {
                filled = true;
                break;
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(filled);
    filled = false;
    for (0..32768) |_| {
        const n = linux.sendto(sockets[0], &fill, 1, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(n)) {
            .SUCCESS => if (n != 1) return error.TestUnexpectedResult,
            .AGAIN => {
                filled = true;
                break;
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(filled);
    d_conn.fd = sockets[0];
    d_conn.test_sendq_capture = false;
    const pinned = try a.dupe(u8, d_conn.send_buf[0..d_conn.send_len]);
    defer a.free(pinned);
    var prefix: ClientPrefixBuffer = undefined;
    var quit_buffer: [default_reply_bytes]u8 = undefined;
    const quit = try formatMessage(&quit_buffer, clientPrefix(d_conn, &prefix), "QUIT", &.{}, "fabric terminal credit");
    f.server.world.lockWrite();
    try f.server.armSendIfNeeded(d_conn);
    f.server.world.unlockWrite();
    try std.testing.expect(d_conn.send_armed);
    try std.testing.expect(try f.server.rx().ring.submit() != 0);
    var writable = [_]posix.pollfd{.{ .fd = d_conn.fd, .events = posix.POLL.OUT, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 0), try posix.poll(&writable, 100));
    const Probe = struct {
        handler: CompletionHandler,
        token: RingFdToken,
        sends: usize = 0,
        pub fn onCompletion(self: *@This(), event: ringlane.Completion) void {
            switch (event) {
                .send => |send| if (ringTokenEql(send.token, self.token)) {
                    self.sends += 1;
                },
                else => {},
            }
            self.handler.onCompletion(event);
        }
    };
    var early = Probe{ .handler = .{ .server = f.server }, .token = d_conn.token };
    var completions: [16]reactor_backend.CompletionBuffer = undefined;
    _ = try f.server.rx().ring.reapCompletions(&completions, 0, &early);
    if (early.handler.err) |err| return err;
    try std.testing.expectEqual(@as(usize, 0), early.sends);
    try std.testing.expect(d_conn.send_armed);
    try std.testing.expectEqualSlices(u8, pinned, d_conn.send_buf[0..d_conn.send_len]);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        try f.server.processLiveLine(d, d_conn, "QUIT :fabric terminal credit");
        try std.testing.expect(d_conn.closing and d_conn.session_handoff_retry);
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(d)) != null);
        try std.testing.expectEqual(render_budget, f.server.remote_identity_output_reserved_bytes);
        f.server.retryFailedSessionHandoffs();
        try std.testing.expect(d_conn.fabric_terminal_refused and d_conn.send_armed);
        try std.testing.expectEqualSlices(u8, pinned, d_conn.send_buf[0..d_conn.send_len]);
        try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
        try std.testing.expectEqual(render_budget, f.server.remote_identity_output_budget_bytes);
        try std.testing.expectEqual(ads_budget, f.server.attachment_delivery_spool.config.max_total_bytes);
        // Terminal cleanup owns only independent copies. Queue descriptors stay
        // alive for the owning walk, and C/E captures remain retryable.
        for (held) |buf| try std.testing.expectEqual(@as(usize, 1), buf.refs.load(.acquire));
    }
    const deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (f.server.connFor(d) != null) {
        _ = try f.server.rx().ring.submit();
        var handler = CompletionHandler{ .server = f.server };
        _ = try f.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        if (deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) return error.TestTimeout;
        std.Thread.yield() catch {};
    }
    f.server.world.lockWrite();
    for (f.server.reactors) |*reactor| {
        server_mod.current_reactor = reactor;
        f.server.drainFabric();
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
    }
    f.server.world.unlockWrite();
    const actual_c = try copyTestSendQ(a, c_conn);
    defer a.free(actual_c);
    const actual_e = try copyTestSendQ(a, e_conn);
    defer a.free(actual_e);
    const expected_c = try std.mem.concat(a, u8, &.{ c_before, cl, quit });
    defer a.free(expected_c);
    const expected_e = try std.mem.concat(a, u8, &.{ e_before, el, quit });
    defer a.free(expected_e);
    try std.testing.expectEqualSlices(u8, expected_c, actual_c);
    try std.testing.expectEqualSlices(u8, expected_e, actual_e);
    try std.testing.expect(!c_conn.closing and !e_conn.closing);
    try std.testing.expect(!c_conn.delivery_gap.load(.acquire) and !e_conn.delivery_gap.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), f.server.remote_identity_output_reserved_bytes);
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.totalBytes());
    try std.testing.expect(!f.server.hasLocalQuitCapture());
    for (held) |buf| try std.testing.expectEqual(@as(usize, 0), buf.refs.load(.acquire));
    for (f.server.reactors) |*reactor| {
        try std.testing.expectEqual(@as(usize, 0), reactor.retained_fabric_count);
        try std.testing.expect(!f.server.fabric.?.hasPending(reactor.shard_id));
    }
    server_mod.current_reactor = &f.server.reactors[1];
    const replacement = try f.observerClient("CreditReplacement");
    try std.testing.expectEqual(d.slot, replacement.slot);
    try std.testing.expect(d.gen != replacement.gen);
    const fresh = f.server.connFor(replacement).?;
    try std.testing.expect(!fresh.fabric_terminal_refused and !fresh.fabric_retirement_deferred);
    try std.testing.expect(std.mem.allEqual(u64, &fresh.fabric_broadcast_captures, 0));
    try std.testing.expectEqual(@as(u64, 0), fresh.local_quit_captures);
    _ = try f.server.rx().ring.submit();
    var late_handler = CompletionHandler{ .server = f.server };
    _ = try f.server.rx().ring.reapCompletions(&completions, 0, &late_handler);
    if (late_handler.err) |err| return err;
    try std.testing.expect(f.server.connFor(replacement) == fresh and !fresh.closing);
}

test "local QUIT recipient union reentrant close-after fabric descriptor retires only after owner borrow finishes" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.createForShards(2);
    defer f.deinit();
    f.server.fabric = try reactor_fabric.ReactorFabric.init(a, f.server.reactors.len);
    server_mod.current_reactor = &f.server.reactors[1];
    const target = try f.observerClient("DeferredClose");
    const observer = try f.observerClient("DeferredObserver");
    try f.join(target, "#deferred-close");
    try f.join(observer, "#deferred-close");
    const conn = f.server.connFor(target).?;
    const watcher = f.server.connFor(observer).?;
    const initial = try copyTestSendQ(a, watcher);
    defer a.free(initial);
    var prefix: ClientPrefixBuffer = undefined;
    var line: [default_reply_bytes]u8 = undefined;
    const expected = try formatMessage(&line, clientPrefix(conn, &prefix), "QUIT", &.{}, "deferred owner close");
    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    conn.fd = sockets[0];
    conn.test_sendq_capture = false;
    server_mod.current_reactor = &f.server.reactors[0];
    const held = f.server.fabric.?.acquire(target.shard, "") orelse return error.TestUnexpectedResult;
    try std.testing.expect(f.server.fabric.?.sendTo(target.shard, .{ .to = target, .buf = held, .close_after = true, .close_reason = "deferred owner close" }));
    server_mod.current_reactor = &f.server.reactors[1];
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        f.server.drainFabric();
        try std.testing.expect(f.server.connFor(target) == conn);
        try std.testing.expect(conn.fabric_terminal_refused and conn.closing and conn.session_handoff_retry);
        try std.testing.expect(!conn.fabric_retirement_deferred);
        try std.testing.expectEqual(@as(usize, 0), f.server.rx().fabric_output_borrow_depth);
        try std.testing.expectEqual(@as(usize, 1), f.server.rx().retained_fabric_count);
        try std.testing.expectEqual(@as(usize, 1), held.refs.load(.acquire));
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(target)) != null);
        try std.testing.expectEqual(initial.len, watcher.send_len);
        f.server.drainFabric();
        try std.testing.expectEqual(@as(usize, 0), held.refs.load(.acquire));
        try std.testing.expectEqual(@as(usize, 0), f.server.rx().retained_fabric_count);
        f.server.retryFailedSessionHandoffs();
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        try std.testing.expect(f.server.connFor(target) == null);
        try std.testing.expect(f.server.world.nickOf(worldIdFromClient(target)) == null);
    }
    const actual = try copyTestSendQ(a, watcher);
    defer a.free(actual);
    try std.testing.expectEqualSlices(u8, initial, actual[0..initial.len]);
    try std.testing.expectEqualSlices(u8, expected, actual[initial.len..]);
    try std.testing.expect(!watcher.closing and !watcher.delivery_gap.load(.acquire));
    try std.testing.expect(!f.server.hasLocalQuitCapture());
}

test "local QUIT recipient union signed plaintext peer poison defers nested close before later local fabric record" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var local_identity = try node_identity.fromSeed(@splat(0x62), "borrowed-peer-owner");
    defer local_identity.deinit();
    var remote_identity = try node_identity.fromSeed(@splat(0x63), "borrowed-peer-owner");
    defer remote_identity.deinit();
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .max_clients = 16, .server_name = "borrow-local.test", .node_identity = &local_identity, .node_id = local_identity.shortId(), .crypto_io = std.testing.io });
    defer a.destroy(server);
    defer server.deinit();
    server.fabric = try reactor_fabric.ReactorFabric.init(a, server.reactors.len);
    server_mod.current_reactor = &server.reactors[0];
    const link = try a.create(s2s_link.S2sLink);
    var local_key = try local_identity.sign_kp.clone();
    link.init(.{ .allocator = a, .local_node_id = local_identity.shortId(), .remote_node_id = remote_identity.shortId(), .local_epoch_ms = 1, .server_name = "borrow-local.test", .signing_key = local_key }) catch |err| {
        local_key.deinit();
        a.destroy(link);
        return err;
    };
    local_key.secret_key.page = null;
    const peer_id = server.rx().clients.alloc(ConnState.init(-1)) catch |err| {
        link.deinit();
        a.destroy(link);
        return err;
    };
    const peer = server.connFor(peer_id).?;
    peer.token = try tokenFromId(peer_id);
    peer.overflow_allocator = a;
    peer.test_sendq_capture = true;
    peer.s2s = link;
    link.setLocalNickResolver(server.localNickResolver());
    link.setResidenceVerifier(server.residenceVerifier());
    link.setSessionTokenResolver(server.sessionTokenResolver());
    link.setSessionTokenNickAuthorizer(server.sessionTokenNickAuthorizer());
    var remote: s2s_link.S2sLink = undefined;
    var remote_key = try remote_identity.sign_kp.clone();
    remote.init(.{ .allocator = a, .local_node_id = remote_identity.shortId(), .remote_node_id = local_identity.shortId(), .local_epoch_ms = 2, .server_name = "borrow-remote.test", .signing_key = remote_key }) catch |err| {
        remote_key.deinit();
        return err;
    };
    remote_key.secret_key.page = null;
    defer remote.deinit();
    const now: u64 = @intCast(@max(0, server.nowMs()));
    try remote.start(now);
    var delivered: usize = 0;
    for (0..64) |round| {
        if (remote.outbound().len != 0) {
            const input = try a.dupe(u8, remote.outbound());
            defer a.free(input);
            remote.clearOutbound();
            server.world.lockWrite();
            server.driveS2s(peer, link, input);
            server.world.unlockWrite();
        }
        const output = try copyTestSendQ(a, peer);
        defer a.free(output);
        if (output.len != delivered) {
            try remote.feed(output[delivered..], now + round + 1, 0x6263);
            delivered = output.len;
        }
        if (link.established() and remote.established() and remote.outbound().len == 0) break;
    }
    try std.testing.expect(link.established() and remote.established());
    try std.testing.expect(link.peer.config.require_signed_frames);
    try std.testing.expect(server.canonicalMeshCaptureOwner(peer));
    try remote.sendMembership("#peer-borrow", "RemoteBorrow", 0, 100, true, .{ .username = "remote", .realname = "Signed peer subject", .host = "borrow.public" }, "");
    server.world.lockWrite();
    server.driveS2s(peer, link, remote.outbound());
    server.world.unlockWrite();
    remote.clearOutbound();
    try std.testing.expect(!peer.closing);
    const rows = link.channelMembers("#peer-borrow");
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    try std.testing.expectEqual(remote_identity.shortId(), rows[0].node);
    const local = try addUnregisteredBindingClientForTest(server);
    const client = server.connFor(local).?;
    client.test_sendq_capture = true;
    try registerBindingClientForTest(server, local, "BorrowObserver");
    server.world.lockWrite();
    try server.processLiveLine(local, client, "JOIN #peer-borrow");
    server.world.unlockWrite();
    const before = try copyTestSendQ(a, client);
    defer a.free(before);
    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(sockets[1]);
    peer.fd = sockets[0];
    peer.test_sendq_capture = false;
    peer.sendq_cap = 0;
    const cookie = (try stoppedAcceptSocketCookieForTest(peer.fd)).?;
    const prefix = ":server NOTICE BorrowObserver :later local predecessor survives nested peer close\r\n";
    server_mod.current_reactor = &server.reactors[1];
    server.world.lockWrite();
    {
        defer server.world.unlockWrite();
        // These are genuine plaintext peer-control frames through the actual
        // foreign-shard producer. Both are accepted before owner poison is seen.
        try link.ping("first-refused-peer-frame", now + 100);
        try server.flushS2sOutboundTo(peer_id, link.outbound());
        link.clearOutbound();
        try link.ping("second-peer-frame-observes-poison", now + 101);
        try server.flushS2sOutboundTo(peer_id, link.outbound());
        link.clearOutbound();
        try server.enqueueDelivery(local, prefix);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.world.lockWrite();
    {
        defer server.world.unlockWrite();
        server.drainFabric();
        try std.testing.expect(server.connFor(peer_id) == peer);
        try std.testing.expect(peer.delivery_gap.load(.acquire) and peer.closing and peer.s2s_transport_down);
        try std.testing.expect(peer.s2s_close_retry and peer.s2s == link);
        try std.testing.expect(!LinuxServer.kernelOwnsConnStorage(peer));
        try std.testing.expectEqual(@as(usize, 0), server.rx().fabric_output_borrow_depth);
        try std.testing.expectEqual(@as(usize, 0), server.rx().retained_fabric_count);
        try std.testing.expect(server.remote_departures == null);
        try std.testing.expectEqual(@as(?u64, cookie), try stoppedAcceptSocketCookieForTest(peer.fd));
        const current = try copyTestSendQ(a, client);
        defer a.free(current);
        try std.testing.expectEqualSlices(u8, before, current[0..before.len]);
        try std.testing.expectEqualSlices(u8, prefix, current[before.len..]);
        // The retry starts outside every retained-fabric borrow, and only now
        // may fund/publish the peer departure and release the original link.
        server.retryPreparedPeerCloses();
        server.drainAttachmentSpoolForCurrentReactorDeep();
        try std.testing.expect(server.connFor(peer_id) == null);
        try std.testing.expect((try stoppedAcceptSocketCookieForTest(sockets[0])) == null);
        for (server.reactors) |*reactor| {
            server_mod.current_reactor = reactor;
            server.drainFabric();
            server.drainAttachmentSpoolForCurrentReactorDeep();
            try std.testing.expectEqual(@as(usize, 0), reactor.retained_fabric_count);
            try std.testing.expect(!server.fabric.?.hasPending(reactor.shard_id));
        }
    }
    const actual = try copyTestSendQ(a, client);
    defer a.free(actual);
    const expected = try std.mem.concat(a, u8, &.{ before, prefix, ":RemoteBorrow!remote@borrow.public QUIT :borrow-local.test borrow-remote.test\r\n" });
    defer a.free(expected);
    try std.testing.expectEqualSlices(u8, expected, actual);
    try std.testing.expect(!client.closing and !client.delivery_gap.load(.acquire));
    try std.testing.expect(server.remote_departures == null);
    try std.testing.expectEqual(@as(usize, 0), server.remote_departure_owned_bytes);
    try std.testing.expectEqual(@as(usize, 0), server.pendingRemoteHostRecordCount());
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.totalBytes());
    try std.testing.expectEqual(@as(u64, 0), server.fabric.?.droppedCount());
}

test "MESH operational snapshot: owned copies retain known facts across failed publication and age" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try RemoteHostNotifyFixtureForTest.createForShards(2);
    defer fixture.deinit();
    const server = fixture.server;
    const allocator = std.testing.allocator;
    var unknown = try server.readMeshOperationalSnapshotAt(server.nowMs());
    defer unknown.deinit(allocator);
    try std.testing.expect(!unknown.valid);
    try std.testing.expectEqual(mesh_report.Status.Freshness.unknown, unknown.status.freshness);
    try std.testing.expect(unknown.status.established == null and unknown.status.tcp_active == null);
    var first_failure = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    server.allocator = first_failure.allocator();
    server.publishMeshOperationalSnapshot();
    server.allocator = allocator;
    try std.testing.expect(first_failure.has_induced_failure);
    var still_unknown = try server.readMeshOperationalSnapshotAt(server.nowMs());
    defer still_unknown.deinit(allocator);
    try std.testing.expect(!still_unknown.valid);
    try std.testing.expectEqual(mesh_report.Status.Freshness.unknown, still_unknown.status.freshness);
    server.publishMeshOperationalSnapshot();
    var saved = try server.readMeshOperationalSnapshotAt(server.nowMs());
    defer saved.deinit(allocator);
    try std.testing.expect(saved.valid);
    try std.testing.expectEqual(mesh_report.Status.Freshness.current, saved.status.freshness);
    try std.testing.expectEqual(@as(?u64, 1), saved.status.established);
    try std.testing.expectEqual(@as(?u64, 1), saved.status.secured);
    try std.testing.expectEqual(@as(?u64, 0), saved.status.plaintext);
    // This inert crypto fixture never accepted a TCP socket: protocol and TCP
    // observations must remain separate, even when their counts differ.
    try std.testing.expectEqual(@as(?u64, 0), saved.status.tcp_active);
    try std.testing.expectEqual(@as(usize, 1), saved.rows.items.len);
    try std.testing.expectEqualStrings("replay-b.test", saved.rows.items[0].name);
    try std.testing.expect(saved.rows.items[0].name.ptr != server.mesh_operational_snapshot.rows.items[0].name.ptr);
    try std.testing.expect(saved.status.quorum == null and saved.status.peers_up == null);
    try std.testing.expectEqual(mesh_report.Status.Readiness.unknown, saved.status.service_readiness);
    var cuts: usize = 0;
    while (cuts < 16) : (cuts += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = cuts });
        server.allocator = failing.allocator();
        server.publishMeshOperationalSnapshot();
        server.allocator = allocator;
        var readback = try server.readMeshOperationalSnapshotAt(server.nowMs());
        defer readback.deinit(allocator);
        try std.testing.expectEqual(saved.status.established, readback.status.established);
        try std.testing.expectEqual(saved.status.secured, readback.status.secured);
        try std.testing.expectEqualStrings(saved.rows.items[0].name, readback.rows.items[0].name);
        try std.testing.expectEqual(if (failing.has_induced_failure) mesh_report.Status.Freshness.stale else .current, readback.status.freshness);
        if (!failing.has_induced_failure) break;
    }
    try std.testing.expect(cuts > 0 and cuts < 16);
    const too_late = server.mesh_operational_snapshot.published_at_ms + @as(i64, @intCast(server.config.sweep_interval_ms * 3)) + 1;
    var aged = try server.readMeshOperationalSnapshotAt(too_late);
    defer aged.deinit(allocator);
    try std.testing.expectEqual(mesh_report.Status.Freshness.stale, aged.status.freshness);
    try std.testing.expectEqual(saved.status.established, aged.status.established);
    // Replacing the publication cannot invalidate a reader's name or rows.
    server.publishMeshOperationalSnapshot();
    try std.testing.expectEqualStrings("replay-b.test", saved.rows.items[0].name);
    try std.testing.expect(saved.rows.items[0].name.ptr != server.mesh_operational_snapshot.rows.items[0].name.ptr);
    // A failed reader must neither erase the publication nor mark it stale.
    var reader_failure = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    server.allocator = reader_failure.allocator();
    const failed_read = server.readMeshOperationalSnapshotAt(server.nowMs());
    server.allocator = allocator;
    try std.testing.expectError(error.OutOfMemory, failed_read);
    var final = try server.readMeshOperationalSnapshotAt(server.nowMs());
    defer final.deinit(allocator);
    try std.testing.expectEqual(mesh_report.Status.Freshness.current, final.status.freshness);
    try std.testing.expectEqual(@as(?u64, 1), final.status.established);
}

test "MESH operational snapshot: native nonzero reactor operator distinguishes TCP from secured admission" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const lock = try acquireHeavyMeshAcceptanceTestLock();
    defer closeFd(lock);
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const held = try holdTwoLoopbackListeners();
    defer held[0].close();
    defer held[1].close();
    var ida = try node_identity.fromSeed(@splat(0xC7), "mesh-status-proof");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@splat(0xC8), "mesh-status-proof");
    defer idb.deinit();
    const ah = std.fmt.bytesToHex(ida.sign_kp.public_key, .lower);
    const bh = std.fmt.bytesToHex(idb.sign_kp.public_key, .lower);
    var config_b = operTestConfig(0);
    config_b.node_identity = &idb;
    config_b.node_id = idb.shortId();
    config_b.crypto_io = std.testing.io;
    config_b.mesh_realm = "mesh-status-proof";
    config_b.mesh_pass = "mesh-status-fixture-only";
    config_b.mesh_trust_roots = &.{&ah};
    config_b.require_secured = true;
    config_b.server_name = "mesh-status-b.test";
    config_b.s2s_port = held[1].port;
    config_b.inherited_s2s_fd = held[1].fd;
    config_b.num_shards = 1;
    config_b.sweep_interval_ms = 100;
    var b = try LiveUpgradeTestNode.init(allocator, config_b);
    defer b.deinit();
    try b.start();
    var endpoint: [32]u8 = undefined;
    const peer = try std.fmt.bufPrint(&endpoint, "127.0.0.1:{d}", .{held[1].port});
    var config_a = config_b;
    config_a.node_identity = &ida;
    config_a.node_id = ida.shortId();
    config_a.mesh_trust_roots = &.{&bh};
    config_a.mesh_connect = &.{peer};
    config_a.server_name = "mesh-status-a.test";
    config_a.s2s_port = held[0].port;
    config_a.inherited_s2s_fd = held[0].fd;
    config_a.num_shards = 2;
    var a = try LiveUpgradeTestNode.init(allocator, config_a);
    defer a.deinit();
    try a.start();
    const Proof = struct {
        fn register(server: *Server, shard: usize, nick: []const u8) !LiveClient {
            // Port zero gives each real reactor its own bound ephemeral
            // listener. Connect to that listener rather than re-pinning a CID.
            const port = try socketPort(server.reactors[shard].listener_fd);
            const fd = try connectLoopback(port);
            errdefer closeFd(fd);
            var client = LiveClient{ .fd = fd };
            try saslAdminPrelude(fd);
            var buffer: [256]u8 = undefined;
            try writeAllFd(fd, try std.fmt.bufPrint(&buffer, "NICK {s}\r\nUSER meshoper 0 * :Mesh operator\r\n", .{nick}));
            try recvUntil(&client, try std.fmt.bufPrint(&buffer, " 001 {s} ", .{nick}), 300);
            try recvUntil(&client, try std.fmt.bufPrint(&buffer, " 381 {s} ", .{nick}), 300);
            server.world.lockWrite();
            defer server.world.unlockWrite();
            var found = false;
            for (server.reactors, 0..) |*reactor, index| for (reactor.clients.slots.items) |*slot| {
                if (!slot.occupied or !std.mem.eql(u8, slot.value.session.displayName(), nick)) continue;
                try std.testing.expectEqual(shard, index);
                try std.testing.expect(slot.value.session.isOper());
                try std.testing.expectEqualStrings("admin", slot.value.session.account().?);
                found = true;
            };
            try std.testing.expect(found);
            return client;
        }
        fn report(client: *LiveClient, counters: []const u8) !void {
            const deadline = platform.monotonicMillis() + 20_000;
            while (true) {
                client.reset();
                try writeAllFd(client.fd, "MESH\r\nPING :mesh-status-window\r\n");
                try recvUntil(client, " :mesh-status-window\r\n", 300);
                if (std.mem.indexOf(u8, client.written(), counters) != null and
                    std.mem.indexOf(u8, client.written(), "freshness=current") != null and
                    std.mem.indexOf(u8, client.written(), "mesh peer name=mesh-status-b.test state=established security=secured") != null and
                    std.mem.indexOf(u8, client.written(), "partitioned=no quorum=yes components=1") != null) return;
                if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
                testSleepMs(10);
            }
        }
        fn body(client: *const LiveClient, buffer: []u8) ![]const u8 {
            var length: usize = 0;
            var lines = std.mem.splitSequence(u8, client.written(), "\r\n");
            while (lines.next()) |line| {
                const marker = std.mem.indexOf(u8, line, " :mesh ") orelse continue;
                const text = line[marker + 2 ..];
                if (length + text.len + 1 > buffer.len) return error.OutputTooSmall;
                @memcpy(buffer[length..][0..text.len], text);
                length += text.len;
                buffer[length] = '\n';
                length += 1;
            }
            return buffer[0..length];
        }
    };
    var zero = try Proof.register(a.server, 0, "MeshZero");
    defer closeFd(zero.fd);
    var other = try Proof.register(a.server, 1, "MeshOther");
    defer closeFd(other.fd);
    try Proof.report(&other, "tcp=1 established=1 secured=1 plaintext=0");
    try expectContains(other.written(), "session_group_v4=available session_replica_v2=available session_attachment_lease_v2=available");
    try Proof.report(&zero, "tcp=1 established=1 secured=1 plaintext=0");
    var left: [4096]u8 = undefined;
    var right: [4096]u8 = undefined;
    try std.testing.expectEqualStrings(try Proof.body(&zero, &left), try Proof.body(&other, &right));
    // A separate real TCP on the dedicated mesh listener has not completed
    // Mooring. It must raise TCP only, with unknown security/capabilities.
    const pending = try connectLoopback(held[0].port);
    var pending_open = true;
    defer if (pending_open) closeFd(pending);
    try Proof.report(&other, "tcp=2 established=1 secured=1 plaintext=0");
    try expectContains(other.written(), "state=handshaking security=unknown session_group_v4=unknown session_replica_v2=unknown session_attachment_lease_v2=unknown");
    try Proof.report(&zero, "tcp=2 established=1 secured=1 plaintext=0");
    try std.testing.expectEqualStrings(try Proof.body(&zero, &left), try Proof.body(&other, &right));
    closeFd(pending);
    pending_open = false;
    try Proof.report(&other, "tcp=1 established=1 secured=1 plaintext=0");
    // Operational publication must not replace the security-sensitive route
    // identity registry or steal privileged subcommand dispatch.
    try expectMeshPeerVisible(&other, "mesh-status-b.test", 100);
    other.reset();
    try writeAllFd(other.fd, "MESH ADMISSION\r\nPING :mesh-status-admission\r\n");
    try recvUntil(&other, " :mesh-status-admission\r\n", 300);
    try expectContains(other.written(), "NOTICE MeshOther :admission mode=");
    try std.testing.expect(std.mem.indexOf(u8, other.written(), "mesh status freshness=") == null);
    const ordinary_fd = try connectLoopback(try socketPort(a.server.reactors[1].listener_fd));
    defer closeFd(ordinary_fd);
    var ordinary = LiveClient{ .fd = ordinary_fd };
    try writeAllFd(ordinary_fd, "NICK MeshOrdinary\r\nUSER ordinary 0 * :Ordinary\r\n");
    try recvUntil(&ordinary, " 001 MeshOrdinary ", 300);
    ordinary.reset();
    try writeAllFd(ordinary_fd, "MESH\r\nPING :mesh-status-denied\r\n");
    try recvUntil(&ordinary, " :mesh-status-denied\r\n", 300);
    try expectContains(ordinary.written(), " 481 MeshOrdinary ");
    try std.testing.expect(std.mem.indexOf(u8, ordinary.written(), "mesh status freshness=") == null);
    // Positive post-observation traffic traverses the real secured mesh.
    const remote_fd = try connectLoopback(try b.server.boundPort());
    defer closeFd(remote_fd);
    var remote = LiveClient{ .fd = remote_fd };
    try writeAllFd(remote_fd, "NICK MeshRemote\r\nUSER remote 0 * :Remote\r\nJOIN #mesh-status-proof\r\n");
    try recvUntil(&remote, " 366 MeshRemote #mesh-status-proof ", 300);
    other.reset();
    remote.reset();
    try writeAllFd(other.fd, "JOIN #mesh-status-proof\r\n");
    try recvUntil(&other, " 366 MeshOther #mesh-status-proof ", 300);
    try recvUntil(&remote, ":MeshOther!", 300);
    remote.reset();
    try writeAllFd(other.fd, "PRIVMSG #mesh-status-proof :secured-oper-view-canary\r\n");
    try recvUntil(&remote, "PRIVMSG #mesh-status-proof :secured-oper-view-canary", 300);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, remote.written(), "PRIVMSG #mesh-status-proof :secured-oper-view-canary"));
}

test "cloak P03 native matrix: exact ban survives offline cross-node and same-node return" {
    try runNativeCloakPolicyJourney(.ban, true);
}
test "cloak P03 native matrix: exact exemption survives offline cross-node and same-node return" {
    try runNativeCloakPolicyJourney(.exempt, true);
}
test "cloak P03 native matrix: exact invite exception survives offline cross-node and same-node return" {
    try runNativeCloakPolicyJourney(.invex, true);
}
test "cloak P03 native matrix: exact quiet survives offline cross-node and same-node return" {
    try runNativeCloakPolicyJourney(.quiet, true);
}
test "cloak P03 native matrix: independently authored ACCESS enforces both nodes after cross-node return" {
    try runNativeCloakPolicyJourney(.access, true);
}
test "cloak P03 native matrix: independently authored AKICK enforces both nodes after cross-node return" {
    try runNativeCloakPolicyJourney(.akick, true);
}
test "cloak P03 native matrix: independently authored SACCESS enforces both nodes after cross-node return" {
    try runNativeCloakPolicyJourney(.saccess, true);
}
test "cloak P03 native matrix: signed WARD enforces both nodes after cross-node return" {
    try runNativeCloakPolicyJourney(.ward, true);
}

test "cloak P03 authorization clock: expired ACCESS never waits for maintenance or an administrative read" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const allocator = std.testing.allocator;
    const initial = platform.realtimeMillis();
    var clock = NativeCloakClock{ .wall_ms = .init(initial) };
    const core = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .reactor = .{ .ptr = &clock, .vtable = &NativeCloakClock.vtable } });
    defer {
        core.deinit();
        allocator.destroy(core);
    }
    server_mod.current_reactor = &core.reactors[0];
    const owner_id = try addUnregisteredBindingClientForTest(core);
    const guest_id = try addUnregisteredBindingClientForTest(core);
    const owner = core.connFor(owner_id).?;
    const guest = core.connFor(guest_id).?;
    owner.test_sendq_capture = true;
    guest.test_sendq_capture = true;
    try registerBindingClientForTest(core, owner_id, "ExpiryOwner");
    try registerBindingClientForTest(core, guest_id, "ExpiryGuest");
    try std.testing.expect(owner.session.registered() and guest.session.registered());
    const Proof = struct {
        fn call(server: *Server, id: client_model.ClientId, line: []const u8) !void {
            server.world.lockWrite();
            defer server.world.unlockWrite();
            try server.processLiveLine(id, server.connFor(id).?, line);
        }
    };
    try Proof.call(core, owner_id, "IRCX");
    try Proof.call(core, owner_id, "JOIN #expiry-clock");
    try Proof.call(core, owner_id, "MODE #expiry-clock +m");
    try Proof.call(core, owner_id, "ACCESS #expiry-clock ADD VOICE ExpiryGuest!*@* 2");
    try expectContains(owner.send_buf[0..owner.send_len], " 801 ExpiryOwner #expiry-clock VOICE ");
    try Proof.call(core, guest_id, "JOIN #expiry-clock");
    try Proof.call(core, guest_id, "PRIVMSG #expiry-clock :accepted-before-expiry");
    try expectContains(owner.send_buf[0..owner.send_len], "PRIVMSG #expiry-clock :accepted-before-expiry");
    try Proof.call(core, guest_id, "PART #expiry-clock :leave before deadline");
    const cached = core.access.now_seconds;
    clock.wall_ms.store(initial + 3000, .release);
    try std.testing.expectEqual(cached, core.access.now_seconds);
    // No worker/timer runs in this fixture. Exercise the actual auto-status
    // lookup independently of joinDenied's separate authorization lookup.
    const expired_status = blk: {
        core.world.lockWrite();
        defer core.world.unlockWrite();
        break :blk try core.ircxAccessJoinEntry("#expiry-clock", guest);
    };
    try std.testing.expect(expired_status == null);
    try Proof.call(core, guest_id, "JOIN #expiry-clock");
    const before_denied = owner.send_len;
    try Proof.call(core, guest_id, "PRIVMSG #expiry-clock :must-not-use-expired-voice");
    try expectContains(guest.send_buf[0..guest.send_len], " 404 ExpiryGuest #expiry-clock ");
    try std.testing.expect(std.mem.indexOf(u8, owner.send_buf[before_denied..owner.send_len], "must-not-use-expired-voice") == null);
    // An expired negative row must also stop denying immediately, without a
    // LIST command or a maintenance pass refreshing the cached Store clock.
    try Proof.call(core, owner_id, "JOIN #expiry-deny");
    try Proof.call(core, owner_id, "ACCESS #expiry-deny ADD DENY ExpiryGuest!*@* 2");
    try Proof.call(core, guest_id, "JOIN #expiry-deny");
    try expectContains(guest.send_buf[0..guest.send_len], " 474 ExpiryGuest #expiry-deny ");
    const deny_cached = core.access.now_seconds;
    clock.wall_ms.store(initial + 6000, .release);
    try std.testing.expectEqual(deny_cached, core.access.now_seconds);
    try Proof.call(core, guest_id, "JOIN #expiry-deny");
    try expectContains(guest.send_buf[0..guest.send_len], " 366 ExpiryGuest #expiry-deny ");
    // A positive ACCESS row also overrides admission modes, independently of
    // auto-VOICE on an otherwise allowed JOIN. Prove that an expired row can
    // no longer bypass +i at joinDenied's direct authorization read.
    try Proof.call(core, owner_id, "JOIN #expiry-invite");
    try Proof.call(core, owner_id, "MODE #expiry-invite +i");
    try Proof.call(core, owner_id, "ACCESS #expiry-invite ADD VOICE ExpiryGuest!*@* 2");
    try Proof.call(core, guest_id, "JOIN #expiry-invite");
    try expectContains(guest.send_buf[0..guest.send_len], " 366 ExpiryGuest #expiry-invite ");
    try Proof.call(core, guest_id, "PART #expiry-invite :leave before override expiry");
    const invite_cached = core.access.now_seconds;
    clock.wall_ms.store(initial + 9000, .release);
    try std.testing.expectEqual(invite_cached, core.access.now_seconds);
    const before_invite = guest.send_len;
    try Proof.call(core, guest_id, "JOIN #expiry-invite");
    try expectContains(guest.send_buf[before_invite..guest.send_len], " 473 ExpiryGuest #expiry-invite ");
    try std.testing.expect(std.mem.indexOf(u8, guest.send_buf[before_invite..guest.send_len], " 366 ExpiryGuest #expiry-invite ") == null);
    // Authorization skipped expired rows; ownership is unchanged until the
    // existing maintenance collector reclaims them.
    try std.testing.expectEqual(@as(usize, 3), core.access.entries.items.len);
}

const IssuerCoreCaptureFixtureForTest = struct {
    allocator: std.mem.Allocator,
    server: *Server,
    identity: *node_identity.NodeIdentity,
    temporary: std.testing.TmpDir,
    path: []u8,
    clients: [2]client_model.ClientId,
    remote_fds: [2]linux.fd_t,

    fn create(allocator: std.mem.Allocator) !@This() {
        var temporary = std.testing.tmpDir(.{ .iterate = true });
        errdefer temporary.cleanup();
        try temporary.dir.setPermissions(std.testing.io, .fromMode(0o700));
        const directory = try temporary.dir.realPathFileAlloc(std.testing.io, ".", allocator);
        defer allocator.free(directory);
        const path = try std.fs.path.join(allocator, &.{ directory, "issuer.wal" });
        errdefer allocator.free(path);
        const identity = try allocator.create(node_identity.NodeIdentity);
        errdefer allocator.destroy(identity);
        identity.* = try node_identity.fromSeed(@splat(0x76), "issuer-core-capture");
        errdefer identity.deinit();
        const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 8, .node_identity = identity, .node_id = identity.shortId(), .crypto_io = std.testing.io, .guest_issuer_path = path });
        errdefer {
            server.deinit();
            allocator.destroy(server);
        }
        const previous = server_mod.current_reactor;
        server_mod.current_reactor = &server.reactors[0];
        defer server_mod.current_reactor = previous;
        const provisioned = try local_guest_binding.Bindings.initialize(allocator, std.testing.io, temporary.dir, "issuer.wal", server, try server.localGuestBindingLimits(), server.nowMs());
        try provisioned.destroyQuiescent();
        try server.prepareLocalGuestBindings(std.testing.io);
        var remotes: [2]linux.fd_t = undefined;
        var clients: [2]client_model.ClientId = undefined;
        var count: usize = 0;
        errdefer for (remotes[0..count]) |fd| closeFd(fd);
        for ([_][]const u8{ "CommittedIssuer", "PendingIssuer" }, 0..) |nick, index| {
            var pair: [2]linux.fd_t = undefined;
            if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &pair)) != .SUCCESS) return error.SocketUnavailable;
            var owned = false;
            errdefer if (!owned) closeFd(pair[0]);
            remotes[index] = pair[1];
            count += 1;
            const id = try server.rx().clients.alloc(ConnState.init(pair[0]));
            owned = true;
            clients[index] = id;
            const conn = server.connFor(id).?;
            conn.token = try tokenFromId(id);
            conn.overflow_allocator = allocator;
            server.test_hold_local_guest_after_reserve = index == 1;
            try registerUpgradeSocketClientForTest(server, id, pair[1], nick, "issuer", "Real capture socket");
            server.drainLocalGuestBindings();
            try PhysicalRelationCarryFixtureForTest.drainPhysicalOutput(server, id, pair[1]);
        }
        try std.testing.expect((try server.local_guest_bindings.?.lookup(clients[0])) != null);
        try std.testing.expect(server.connFor(clients[1]).?.local_guest_ticket != null);
        try std.testing.expect(server.ownedSocketIoQuiesced());
        return .{ .allocator = allocator, .server = server, .identity = identity, .temporary = temporary, .path = path, .clients = clients, .remote_fds = remotes };
    }
    fn deinit(self: *@This()) void {
        const previous = server_mod.current_reactor;
        server_mod.current_reactor = &self.server.reactors[0];
        defer server_mod.current_reactor = previous;
        self.server.deinit();
        self.allocator.destroy(self.server);
        for (self.remote_fds) |fd| closeFd(fd);
        self.identity.deinit();
        self.allocator.destroy(self.identity);
        self.allocator.free(self.path);
        self.temporary.cleanup();
    }
    fn sealFamily(self: *@This()) !void {
        var frozen = try self.server.freezeLocalGuestForUpgrade();
        defer frozen.deinit();
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(self.allocator);
        var blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (blobs.items) |bytes| self.allocator.free(bytes);
            blobs.deinit(self.allocator);
        }
        self.server.world.lockWrite();
        {
            defer self.server.world.unlockWrite();
            try self.server.sealGuestIssuerDisabledCheckpoint(&pieces, &blobs);
            try self.server.sealFrozenGuestIssuer(&frozen, &pieces, &blobs, 0);
        }
        try std.testing.expectEqual(@as(usize, 1), pieces.items.len);
        try std.testing.expectEqual(helix_capsule.CapsuleKind.local_guest_issuer, pieces.items[0].kind);
        var decoded = try local_guest_issuer_capsule.decodeOwned(self.allocator, pieces.items[0].bytes, try self.server.localGuestCarryLimits());
        defer decoded.deinit();
        const active = decoded.active orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u64, 2), active.issuer.metadata.issued_through);
        try std.testing.expectEqual(@as(usize, 2), active.latches.len);
        try std.testing.expect(active.issuer.generation != 0);
    }
};

test "issuer Core capture: every allocation refusal preserves physical owners binding reservation and output" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = std.math.maxInt(usize) });
    var f = try IssuerCoreCaptureFixtureForTest.create(failing.allocator());
    defer f.deinit();
    server_mod.current_reactor = &f.server.reactors[0];
    try IssuerProductionExecFixture.enqueueCutPrefix(f.server);
    const accepted_output = try f.server.attachment_delivery_spool.encodeCheckpoint(f.allocator);
    defer f.allocator.free(accepted_output);
    try std.testing.expect(f.server.attachment_delivery_spool.totalBytes() != 0);
    try std.testing.expectEqual(@as(usize, 2), f.server.attachment_delivery_spool.len());
    const binding = (try f.server.local_guest_bindings.?.lookup(f.clients[0])).?;
    const ticket = f.server.connFor(f.clients[1]).?.local_guest_ticket.?;
    const original_fds = [2]linux.fd_t{ f.server.connFor(f.clients[0]).?.fd, f.server.connFor(f.clients[1]).?.fd };
    const original_lengths = [2]u64{ connSendBacklog(f.server.connFor(f.clients[0]).?), connSendBacklog(f.server.connFor(f.clients[1]).?) };
    var failures: usize = 0;
    var success = false;
    for (0..256) |cut| {
        failing.fail_index = failing.alloc_index + cut;
        failing.has_induced_failure = false;
        const result = f.sealFamily();
        failing.fail_index = std.math.maxInt(usize);
        if (result) |_| {
            try std.testing.expect(!failing.has_induced_failure);
            success = true;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            failures += 1;
        }
        const still_owned_output = try f.server.attachment_delivery_spool.encodeCheckpoint(f.allocator);
        defer f.allocator.free(still_owned_output);
        try std.testing.expectEqualSlices(u8, accepted_output, still_owned_output);
        try IssuerProductionExecFixture.requireOwnedPrefix(f.server);
        try std.testing.expect(!f.server.local_guest_upgrade_frozen);
        try std.testing.expectEqualDeep(binding, (try f.server.local_guest_bindings.?.lookup(f.clients[0])).?);
        try std.testing.expectEqualDeep(ticket, f.server.connFor(f.clients[1]).?.local_guest_ticket.?);
        for (f.clients, 0..) |id, index| {
            const conn = f.server.connFor(id).?;
            try std.testing.expectEqual(original_fds[index], conn.fd);
            try std.testing.expectEqual(original_lengths[index], connSendBacklog(conn));
            try std.testing.expect(!conn.closing);
            try std.testing.expectEqual(id, idFromToken(conn.token));
        }
        if (success) break;
    }
    try std.testing.expect(success and failures != 0);
    // Actual normal owner progress completes the same already-reserved ticket;
    // a refused capture neither burns a second number nor replaces the CID.
    f.server.test_hold_local_guest_after_reserve = false;
    f.server.drainLocalGuestBindings();
    try std.testing.expect(f.server.connFor(f.clients[1]).?.local_guest_ticket == null);
    const completed = (try f.server.local_guest_bindings.?.lookup(f.clients[1])).?;
    const subject = try @import("../../proto/mesh_presence.zig").subject(completed.guest);
    try std.testing.expectEqual(@as(u64, 2), subject.counter);
    for (f.clients, f.remote_fds) |id, remote_fd| {
        var remote = LiveClient{ .fd = remote_fd };
        var buffer: [256]u8 = undefined;
        const bytes = try IssuerProductionExecFixture.prefix(f.server, f.server.connFor(id).?.session.displayName(), &buffer);
        try PhysicalRelationCarryFixtureForTest.drainRetainedPhysicalOutput(f.server, f.server.connFor(id).?, &remote, bytes);
    }
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
}

test "issuer Core stage refusal: every allocation cut closes only the consumed lease duplicate" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = std.math.maxInt(usize) });
    var f = try IssuerCoreCaptureFixtureForTest.create(failing.allocator());
    defer f.deinit();
    server_mod.current_reactor = &f.server.reactors[0];
    const ticket = f.server.connFor(f.clients[1]).?.local_guest_ticket.?;
    const binding = (try f.server.local_guest_bindings.?.lookup(f.clients[0])).?;
    {
        var frozen = try f.server.freezeLocalGuestForUpgrade();
        defer frozen.deinit();
        const capture = &frozen.capture.?;
        const image = try capture.issuerImage();
        const wire_limits = try f.server.localGuestCarryLimits();
        const binding_limits = try f.server.localGuestBindingLimits();
        const Mapper = struct {
            server: *Server,
            fn map(raw: *anyopaque, id: client_model.ClientId) !client_model.ClientId {
                const ctx: *@This() = @ptrCast(@alignCast(raw));
                if (ctx.server.connFor(id) == null) return error.InvalidPhysicalMapping;
                return id;
            }
        };
        var mapper = Mapper{ .server = f.server };
        var failures: usize = 0;
        var incarnation_refused = false;
        for (0..256) |cut| {
            const duplicate = try capture.duplicateLease();
            failing.fail_index = failing.alloc_index + cut;
            failing.has_induced_failure = false;
            const result = local_guest_binding.Bindings.stageHotAdoption(f.allocator, std.testing.io, f.temporary.dir, "issuer.wal", f.server, binding_limits, .{ .rows = wire_limits.physical, .tickets = wire_limits.tickets, .wire_bytes = wire_limits.wire_bytes }, capture.bytes, image, duplicate.file, .{ .ctx = &mapper, .map_fn = Mapper.map });
            failing.fail_index = std.math.maxInt(usize);
            if (result) |owned| {
                var unexpected = owned;
                unexpected.deinit();
                return error.TestUnexpectedResult;
            } else |err| {
                if (err == error.OutOfMemory) {
                    try std.testing.expect(failing.has_induced_failure);
                    failures += 1;
                } else {
                    // This is deliberately a refusal proof, not a same-process
                    // adoption bypass. Positive carry uses actual fresh exec.
                    try std.testing.expectEqual(error.IncarnationCollision, err);
                    try std.testing.expect(!failing.has_induced_failure);
                    incarnation_refused = true;
                }
            }
            try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(duplicate.file.handle, posix.F.GETFD, 0)));
            try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(frozen.lease.?.handle, posix.F.GETFD, 0)));
            try std.testing.expectEqualDeep(ticket, f.server.connFor(f.clients[1]).?.local_guest_ticket.?);
            if (incarnation_refused) break;
        }
        try std.testing.expect(incarnation_refused and failures != 0);
    }
    try std.testing.expect(!f.server.local_guest_upgrade_frozen);
    try std.testing.expectEqualDeep(binding, (try f.server.local_guest_bindings.?.lookup(f.clients[0])).?);
    f.server.test_hold_local_guest_after_reserve = false;
    f.server.drainLocalGuestBindings();
    const completed = (try f.server.local_guest_bindings.?.lookup(f.clients[1])).?;
    const subject = try @import("../../proto/mesh_presence.zig").subject(completed.guest);
    try std.testing.expectEqual(@as(u64, 2), subject.counter);
}

test "issuer helper diagnostics: fixed phase and known error are available before teardown" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var bytes: [256]u8 = undefined;
    const record = try IssuerProductionExecFixture.failureLine(&bytes, .source_inspect, error.FixtureCounterChanged);
    try std.testing.expectEqualStrings("issuer-production-failure: stage=source_inspect error=FixtureCounterChanged\n", record);
    try std.testing.expect(std.mem.indexOf(u8, record, "CommittedIssuer") == null);
    try std.testing.expect(std.mem.indexOf(u8, record, "PendingIssuer") == null);
}

test "issuer Core lease census: captured lease is claimed once and every independent descriptor remains mandatory" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const prior = server_mod.current_reactor;
    defer server_mod.current_reactor = prior;
    var fixture = try IssuerCoreCaptureFixtureForTest.create(std.testing.allocator);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    var frozen = try fixture.server.freezeLocalGuestForUpgrade();
    defer frozen.deinit();
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(std.testing.allocator);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |bytes| std.testing.allocator.free(bytes);
        blobs.deinit(std.testing.allocator);
    }
    fixture.server.world.lockWrite();
    const sealed = blk: {
        defer fixture.server.world.unlockWrite();
        try fixture.server.sealGuestIssuerDisabledCheckpoint(&pieces, &blobs);
        break :blk fixture.server.sealFrozenGuestIssuer(&frozen, &pieces, &blobs, 0);
    };
    try sealed;
    try std.testing.expectEqual(@as(usize, 1), pieces.items.len);
    var image = try local_guest_issuer_capsule.decodeOwned(std.testing.allocator, pieces.items[0].bytes, try fixture.server.localGuestCarryLimits());
    defer image.deinit();
    const active = image.active orelse return error.TestUnexpectedResult;
    const lease_fd = frozen.lease.?.handle;
    const fds = [_]linux.fd_t{ lease_fd, fixture.server.connFor(fixture.clients[0]).?.fd, fixture.server.connFor(fixture.clients[1]).?.fd };
    var claimed = [_]bool{ false, false, false };
    var claims: LinuxServer.InheritedStateFdClaims = .{ .fds = &fds, .claimed = &claimed };
    // The exact real Core family and its independent duplicated lease complete
    // the same census reached by production adoption before any owner commit.
    try std.testing.expect(claims.claimIssuerLease(active, lease_fd));
    try std.testing.expect(!claims.allClaimed());
    try std.testing.expect(claims.claim(fds[1]) and claims.claim(fds[2]));
    try std.testing.expect(claims.allClaimed());
    try std.testing.expect(!claims.claimIssuerLease(active, lease_fd));
    // Missing proof, missing indexed descriptor, and a substituted socket may
    // not turn LGI into a waiver for the ordinary manifest census.
    var absent_bits = [_]bool{ false, false, false };
    var absent: LinuxServer.InheritedStateFdClaims = .{ .fds = &fds, .claimed = &absent_bits };
    try std.testing.expect(!absent.claimIssuerLease(active, null));
    try std.testing.expect(!absent.claimIssuerLease(active, fds[1]));
    try std.testing.expect(!absent.allClaimed());
    var empty: LinuxServer.InheritedStateFdClaims = .{ .fds = &.{}, .claimed = &.{} };
    try std.testing.expect(!empty.claimIssuerLease(active, lease_fd));
    const extra = try frozen.capture.?.duplicateLease();
    defer extra.file.close(std.testing.io);
    const extra_fds = fds ++ [_]linux.fd_t{extra.file.handle};
    var extra_bits = [_]bool{ false, false, false, false };
    var unclaimed: LinuxServer.InheritedStateFdClaims = .{ .fds = &extra_fds, .claimed = &extra_bits };
    try std.testing.expect(unclaimed.claimIssuerLease(active, lease_fd));
    try std.testing.expect(unclaimed.claim(fds[1]) and unclaimed.claim(fds[2]));
    try std.testing.expect(!unclaimed.allClaimed());
    // Explicit disabled has no lease owner and cannot authorize one.
    try std.testing.expect(empty.claimIssuerLease(null, null));
    try std.testing.expect(!empty.claimIssuerLease(null, lease_fd));
}

test "issuer helper expected epoch: exact eight byte file survives the exclusive read ceiling" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const epoch: u64 = 0x0102030405060708;
    var bytes: [9]u8 = @splat(0);
    std.mem.writeInt(u64, bytes[0..8], epoch, .big);
    try temporary.dir.writeFile(io, .{ .sub_path = "issuer-expected.bin", .data = bytes[0..8] });
    try std.testing.expectEqual(epoch, try IssuerProductionExecFixture.readExpectedEpoch(allocator, io, temporary.dir));
    try temporary.dir.writeFile(io, .{ .sub_path = "issuer-expected.bin", .data = bytes[0..7] });
    try std.testing.expectError(error.FixtureEpochChanged, IssuerProductionExecFixture.readExpectedEpoch(allocator, io, temporary.dir));
    try temporary.dir.writeFile(io, .{ .sub_path = "issuer-expected.bin", .data = &bytes });
    try std.testing.expectError(error.StreamTooLong, IssuerProductionExecFixture.readExpectedEpoch(allocator, io, temporary.dir));
}

test "issuer helper finish marker: parsed CRLF PING binds the exact registered physical owner" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const prior = server_mod.current_reactor;
    defer server_mod.current_reactor = prior;
    const allocator = std.testing.allocator;
    const core = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 4 });
    defer {
        core.deinit();
        allocator.destroy(core);
    }
    server_mod.current_reactor = &core.reactors[0];
    var pair: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &pair)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(pair[1]);
    var local_owned = false;
    errdefer if (!local_owned) closeFd(pair[0]);
    const id = try core.rx().clients.alloc(ConnState.init(pair[0]));
    local_owned = true;
    const conn = core.connFor(id).?;
    conn.token = try tokenFromId(id);
    try registerUpgradeSocketClientForTest(core, id, pair[1], "NextIssuer", "issuer", "Real finish marker socket");
    core.test_issuer_fixture_active = true;
    core.world.lockWrite();
    {
        defer core.world.unlockWrite();
        try core.feedBytes(id, conn, "PING :issuer-next-finish-extra\r\n");
    }
    try std.testing.expect(core.test_issuer_finish_owner == null);
    try PhysicalRelationCarryFixtureForTest.drainPhysicalOutput(core, id, pair[1]);
    core.world.lockWrite();
    {
        defer core.world.unlockWrite();
        try core.feedBytes(id, conn, "PING :issuer-next-finish\r\n");
    }
    try std.testing.expectEqual(id, core.test_issuer_finish_owner orelse return error.TestUnexpectedResult);
    try std.testing.expect(!conn.closing and conn.session.registered());
    try PhysicalRelationCarryFixtureForTest.drainPhysicalOutput(core, id, pair[1]);
    try std.testing.expect(!LinuxServer.hasUnsentOutput(conn));
}

test "issuer helper sentinel encoding: caller backing controls temporary wire allocations" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const prior = server_mod.current_reactor;
    defer server_mod.current_reactor = prior;
    const allocator = std.testing.allocator;
    const core = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer {
        core.deinit();
        allocator.destroy(core);
    }
    server_mod.current_reactor = &core.reactors[0];
    var remote = try sign_mod.KeyPair.fromSeed(@as(sign_mod.Seed, @splat(0xA6)));
    defer remote.deinit();
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, applyTestRemoteSessionReplicaSnapshotWithAllocator(failing.allocator(), core, &remote, upgrade_atomic_sentinel_token, "sentinel-account", "SentinelReplica", 1, "+i", &.{}, &.{}));
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), core.session_replica_store.entryCount());
    try std.testing.expectEqual(@as(usize, 0), core.session_replica_store.attachmentLeaseCount());
    try seedUpgradeAtomicPublicationSentinelsWithAllocator(core, allocator);
    try expectUpgradeAtomicPublicationSentinels(core, core.session_replica_store_generation);
}

test "issuer Core early OOM disposal: exact lease sockets and arena close before decode without touching current owners" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const prior = server_mod.current_reactor;
    defer server_mod.current_reactor = prior;
    const a = std.testing.allocator;
    var source = try IssuerCoreCaptureFixtureForTest.create(a);
    defer source.deinit();
    server_mod.current_reactor = &source.server.reactors[0];
    var frozen = try source.server.freezeLocalGuestForUpgrade();
    defer frozen.deinit();
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(a);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |bytes| a.free(bytes);
        blobs.deinit(a);
    }
    source.server.world.lockWrite();
    const sealed = blk: {
        defer source.server.world.unlockWrite();
        try source.server.sealGuestIssuerDisabledCheckpoint(&pieces, &blobs);
        break :blk source.server.sealFrozenGuestIssuer(&frozen, &pieces, &blobs, 0);
    };
    try sealed;
    var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "issuer-early-disposal", .pieces = pieces.items, .fds = &.{} });
    defer prepared.deinit();
    const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 8, .guest_issuer_path = source.path, .node_identity = source.identity, .crypto_io = std.testing.io });
    defer {
        target.deinit();
        a.destroy(target);
    }
    server_mod.current_reactor = &target.reactors[0];
    target.metrics_server = try metrics_http.MetricsServer.init(&target.metrics_snapshot, 0);
    const metrics_listener = target.metrics_server.?.listen_fd;
    var boot_pair: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &boot_pair)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(boot_pair[1]);
    var boot_owned = false;
    errdefer if (!boot_owned) closeFd(boot_pair[0]);
    const boot_id = try target.rx().clients.alloc(ConnState.init(boot_pair[0]));
    boot_owned = true;
    target.connFor(boot_id).?.token = try tokenFromId(boot_id);
    try registerUpgradeSocketClientForTest(target, boot_id, boot_pair[1], "BootOwner", "boot", "Existing target owner");
    const lease = try frozen.capture.?.duplicateLease();
    var owned: [4]linux.fd_t = undefined;
    owned[0] = lease.file.handle;
    var count: usize = 1;
    defer for (owned[0..count]) |fd| {
        if (linux.errno(linux.fcntl(fd, posix.F.GETFD, 0)) == .SUCCESS) closeFd(fd);
    };
    for (source.clients, 1..) |id, index| {
        const duplicate = try os_runtime.duplicateFile(.{ .handle = source.server.connFor(id).?.fd, .flags = .{ .nonblocking = false } });
        owned[index] = duplicate.handle;
        count += 1;
    }
    const arena = try os_runtime.duplicateFile(.{ .handle = prepared.runtime.arena.?.fd, .flags = .{ .nonblocking = false } });
    owned[3] = arena.handle;
    count += 1;
    const unrelated = try frozen.capture.?.duplicateLease();
    defer unrelated.file.close(std.testing.io);
    const listener = target.reactors[0].listener_fd;
    target.config.resume_arena_fd = arena.handle;
    target.config.inherited_state_fds = owned[0..3];
    target.config.inherited_state_fd_manifest_present = true;
    target.config.inherited_state_fd_manifest_valid = true;
    // Structural disposal is deliberately distinct from semantic admission:
    // no LGI has been decoded and no lease authority has been assigned.
    try std.testing.expect(!target.inheritedStateFdManifestTrusted(arena.handle));
    // Without an adopt-scoped disposal receipt, the existing semantic guard
    // still refuses to close an unidentified regular descriptor.
    try std.testing.expect(!target.closeInheritedStateFdManifest(arena.handle));
    for (owned) |fd| try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(fd, posix.F.GETFD, 0)));
    target.config.inherited_state_fds = owned[0..3];
    target.config.inherited_state_fd_manifest_present = true;
    target.config.inherited_state_fd_manifest_valid = true;
    var receipt = try LinuxServer.InheritedDisposalReceipt.capture(target, arena.handle);
    try std.testing.expect(receipt.matches(target, arena.handle));
    try std.testing.expect(!receipt.matches(target, prepared.runtime.arena.?.fd));
    const altered = [_]linux.fd_t{ owned[1], owned[0], owned[2] };
    target.config.inherited_state_fds = &altered;
    try std.testing.expect(!receipt.matches(target, arena.handle));
    target.config.inherited_state_fds = owned[0..3];
    receipt.consume();
    try std.testing.expect(!receipt.matches(target, arena.handle));
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    target.allocator = failing.allocator();
    const outcome = target.adoptInheritedSessions();
    target.allocator = a;
    try std.testing.expectError(error.InvalidInheritedHandoff, outcome);
    try std.testing.expect(failing.has_induced_failure);
    for (owned) |fd| try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(fd, posix.F.GETFD, 0)));
    try std.testing.expect(target.inherited_disposal_receipt == null);
    try std.testing.expect(target.config.resume_arena_fd == null);
    try std.testing.expect(!target.config.inherited_state_fd_manifest_present);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(listener, posix.F.GETFD, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(metrics_listener, posix.F.GETFD, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(unrelated.file.handle, posix.F.GETFD, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(prepared.runtime.arena.?.fd, posix.F.GETFD, 0)));
    for (source.clients) |id| try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(source.server.connFor(id).?.fd, posix.F.GETFD, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(boot_pair[0], posix.F.GETFD, 0)));
    try std.testing.expect(target.connFor(boot_id).?.session.registered());
    try std.testing.expectEqual(boot_id, clientIdFromWorld(target.world.findNick("BootOwner").?));
}

test "issuer Core entry disposal: listed current client arena ring wake and WAL aliases preserve target owners" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const prior = server_mod.current_reactor;
    defer server_mod.current_reactor = prior;
    const a = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, temporary.dir, "accounts.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var identity = try node_identity.fromSeed(@splat(0x77), "entry-disjoint.test");
    defer identity.deinit();
    const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 8, .account_services = &services, .guest_issuer_path = "unopened-issuer.wal", .node_identity = &identity, .crypto_io = std.testing.io });
    defer {
        target.deinit();
        a.destroy(target);
    }
    server_mod.current_reactor = &target.reactors[0];
    target.metrics_server = try metrics_http.MetricsServer.init(&target.metrics_snapshot, 0);
    const metrics_listener = target.metrics_server.?.listen_fd;
    try target.media_plane.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
    const media_socket_fd = target.media_plane.socket.?.fd;
    const media_wake_fd = target.media_plane.pump_wake.?.resource.fd();
    target.fabric = try reactor_fabric.ReactorFabric.init(a, target.reactors.len);
    const fabric_wake_fd = target.fabric.?.wakeFd(0);
    try std.testing.expect(target.media_plane.thread == null);
    try std.testing.expect(!target.media_plane.runtime.entered.load(.acquire));
    var boot_pair: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &boot_pair)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(boot_pair[1]);
    var boot_owned = false;
    errdefer if (!boot_owned) closeFd(boot_pair[0]);
    const boot_id = try target.rx().clients.alloc(ConnState.init(boot_pair[0]));
    boot_owned = true;
    target.connFor(boot_id).?.token = try tokenFromId(boot_id);
    try registerUpgradeSocketClientForTest(target, boot_id, boot_pair[1], "BootOwner", "boot", "Real current target owner");
    var inherited_pair: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &inherited_pair)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(inherited_pair[0]);
    defer closeFd(inherited_pair[1]);
    const pieces = [_]helix_live.StatePiece{.{ .kind = .channels, .bytes = "not reached before entry refusal" }};
    var arena = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "entry-owner-alias", .pieces = &pieces, .fds = &.{} });
    defer arena.deinit();
    const arena_fd = arena.runtime.arena.?.fd;
    const ring_fd = target.rx().ring.inner.fd;
    const wake_fd = (target.rx().wake orelse return error.TestUnexpectedResult).fd();
    const wal_fd = store.wal_file.?.handle;
    const Scenario = enum { state_client, state_client_no_arena, arena_client, arena_ring, arena_wake, arena_metrics, arena_media_socket, arena_media_wake, arena_fabric_wake, state_media_wake, state_wal, arena_wal };
    for ([_]Scenario{ .state_client, .state_client_no_arena, .arena_client, .arena_ring, .arena_wake, .arena_metrics, .arena_media_socket, .arena_media_wake, .arena_fabric_wake, .state_media_wake, .state_wal, .arena_wal }) |scenario| {
        var manifest = [_]linux.fd_t{switch (scenario) {
            .state_client, .state_client_no_arena => boot_pair[0],
            .state_wal => wal_fd,
            .state_media_wake => media_wake_fd,
            else => inherited_pair[0],
        }};
        target.config.resume_arena_fd = switch (scenario) {
            .state_client_no_arena => null,
            .arena_client => boot_pair[0],
            .arena_ring => ring_fd,
            .arena_wake => wake_fd,
            .arena_metrics => metrics_listener,
            .arena_media_socket => media_socket_fd,
            .arena_media_wake => media_wake_fd,
            .arena_fabric_wake => fabric_wake_fd,
            .arena_wal => wal_fd,
            else => arena_fd,
        };
        target.config.inherited_state_fds = &manifest;
        target.config.inherited_state_fd_manifest_present = true;
        target.config.inherited_state_fd_manifest_valid = true;
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        target.allocator = failing.allocator();
        const outcome = target.adoptInheritedSessions();
        target.allocator = a;
        try std.testing.expectError(error.InvalidInheritedHandoff, outcome);
        try std.testing.expect(!failing.has_induced_failure);
        try std.testing.expect(target.inherited_disposal_receipt == null);
        for ([_]linux.fd_t{ boot_pair[0], inherited_pair[0], arena_fd, ring_fd, wake_fd, metrics_listener, media_socket_fd, media_wake_fd, fabric_wake_fd, wal_fd, target.rx().listener_fd }) |fd|
            try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(fd, posix.F.GETFD, 0)));
        try std.testing.expect(target.connFor(boot_id).?.session.registered());
        try std.testing.expectEqual(boot_id, clientIdFromWorld(target.world.findNick("BootOwner").?));
        target.config.resume_arena_fd = null;
        target.clearInheritedStateFdManifest();
    }
}

test "issuer Core arena entry types: unlisted foreign wake directory and socket preserve every reference" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const prior = server_mod.current_reactor;
    defer server_mod.current_reactor = prior;
    const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0 });
    defer {
        target.deinit();
        a.destroy(target);
    }
    var temporary = std.testing.tmpDir(.{ .iterate = true });
    defer temporary.cleanup();
    var foreign_wake = try reactor_wake.ReactorWake.init();
    defer foreign_wake.deinit();
    var foreign_pair: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &foreign_pair)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(foreign_pair[0]);
    defer closeFd(foreign_pair[1]);
    var inherited_pair: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &inherited_pair)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(inherited_pair[0]);
    defer closeFd(inherited_pair[1]);
    const foreign_fds = [_]linux.fd_t{ foreign_wake.fd(), temporary.dir.handle, foreign_pair[0] };
    for (foreign_fds) |arena_fd| {
        var manifest = [_]linux.fd_t{inherited_pair[0]};
        target.config.resume_arena_fd = arena_fd;
        target.config.inherited_state_fds = &manifest;
        target.config.inherited_state_fd_manifest_present = true;
        target.config.inherited_state_fd_manifest_valid = true;
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        target.allocator = failing.allocator();
        const outcome = target.adoptInheritedSessions();
        target.allocator = a;
        try std.testing.expectError(error.InvalidInheritedHandoff, outcome);
        try std.testing.expect(!failing.has_induced_failure);
        try std.testing.expect(target.inherited_disposal_receipt == null);
        try std.testing.expectEqual(arena_fd, target.config.resume_arena_fd.?);
        try std.testing.expect(target.config.inherited_state_fd_manifest_present);
        try std.testing.expect(target.config.inherited_state_fd_manifest_valid);
        try std.testing.expectEqualSlices(linux.fd_t, &manifest, target.config.inherited_state_fds);
        for (foreign_fds) |fd| try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(fd, posix.F.GETFD, 0)));
        for ([_]linux.fd_t{ foreign_pair[1], inherited_pair[0], inherited_pair[1], target.rx().listener_fd }) |fd|
            try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(fd, posix.F.GETFD, 0)));
        target.config.resume_arena_fd = null;
        target.clearInheritedStateFdManifest();
    }
}

test "issuer Core closed arena disposal: undecoded actual lease and two sockets close without touching target owners" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const prior = server_mod.current_reactor;
    defer server_mod.current_reactor = prior;
    var source = try IssuerCoreCaptureFixtureForTest.create(a);
    defer source.deinit();
    server_mod.current_reactor = &source.server.reactors[0];
    var frozen = try source.server.freezeLocalGuestForUpgrade();
    defer frozen.deinit();
    const target = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 8, .guest_issuer_path = source.path, .node_identity = source.identity, .crypto_io = std.testing.io });
    defer {
        target.deinit();
        a.destroy(target);
    }
    server_mod.current_reactor = &target.reactors[0];
    var boot_pair: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &boot_pair)) != .SUCCESS) return error.SocketUnavailable;
    defer closeFd(boot_pair[1]);
    var boot_owned = false;
    errdefer if (!boot_owned) closeFd(boot_pair[0]);
    const boot_id = try target.rx().clients.alloc(ConnState.init(boot_pair[0]));
    boot_owned = true;
    target.connFor(boot_id).?.token = try tokenFromId(boot_id);
    try registerUpgradeSocketClientForTest(target, boot_id, boot_pair[1], "BootOwner", "boot", "Current target owner");
    const lease = try frozen.capture.?.duplicateLease();
    var owned: [3]linux.fd_t = undefined;
    owned[0] = lease.file.handle;
    var count: usize = 1;
    defer for (owned[0..count]) |fd| {
        if (linux.errno(linux.fcntl(fd, posix.F.GETFD, 0)) == .SUCCESS) closeFd(fd);
    };
    for (source.clients, 1..) |id, index| {
        const duplicate = try os_runtime.duplicateFile(.{ .handle = source.server.connFor(id).?.fd, .flags = .{ .nonblocking = false } });
        owned[index] = duplicate.handle;
        count += 1;
    }
    const unrelated = try frozen.capture.?.duplicateLease();
    defer unrelated.file.close(std.testing.io);
    const dead_arena = try os_runtime.duplicateFile(frozen.lease.?);
    closeFd(dead_arena.handle);
    target.config.resume_arena_fd = dead_arena.handle;
    target.config.inherited_state_fds = &owned;
    target.config.inherited_state_fd_manifest_present = true;
    target.config.inherited_state_fd_manifest_valid = true;
    // No decoded LGI marker exists: semantic admission must still refuse.
    try std.testing.expect(target.linux_inherited_guest_lease_fd == null);
    try std.testing.expect(!target.inheritedStateFdManifestTrusted(-1));
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    target.allocator = failing.allocator();
    const outcome = target.adoptInheritedSessions();
    target.allocator = a;
    try std.testing.expectError(error.InvalidInheritedHandoff, outcome);
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expect(target.inherited_disposal_receipt == null);
    try std.testing.expect(target.config.resume_arena_fd == null);
    try std.testing.expect(!target.config.inherited_state_fd_manifest_present);
    try std.testing.expect(!target.config.inherited_state_fd_manifest_valid);
    try std.testing.expectEqual(@as(usize, 0), target.config.inherited_state_fds.len);
    for (owned) |fd| try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(fd, posix.F.GETFD, 0)));
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(dead_arena.handle, posix.F.GETFD, 0)));
    for ([_]linux.fd_t{ boot_pair[0], boot_pair[1], unrelated.file.handle, frozen.lease.?.handle, target.rx().listener_fd, source.server.reactors[0].listener_fd }) |fd|
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(fd, posix.F.GETFD, 0)));
    for (source.clients) |id| try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(source.server.connFor(id).?.fd, posix.F.GETFD, 0)));
    try std.testing.expect(target.connFor(boot_id).?.session.registered());
    try std.testing.expectEqual(boot_id, clientIdFromWorld(target.world.findNick("BootOwner").?));
}

test "session replica Core cursor actual adopt: strict envelope restores absent-row cursor and malformed families preserve boot" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const prior = server_mod.current_reactor;
    defer server_mod.current_reactor = prior;
    const config: Config = .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io };
    const source = try createTestServer(a, config);
    defer {
        source.deinit();
        a.destroy(source);
    }
    const carried: session_migrate.Token = @splat(0x85);
    const boot: session_migrate.Token = @splat(0x86);
    source.session_replica_orphan_revoke_cursor = carried;
    const Scenario = enum { current, bare_store, damaged_cursor, missing, duplicate };
    for ([_]Scenario{ .current, .bare_store, .damaged_cursor, .missing, .duplicate }) |scenario| {
        const target = try createTestServer(a, config);
        defer {
            target.deinit();
            a.destroy(target);
        }
        target.session_replica_orphan_revoke_cursor = boot;
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(a);
        var blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (blobs.items) |blob| a.free(blob);
            blobs.deinit(a);
        }
        server_mod.current_reactor = &source.reactors[0];
        try appendCurrentMandatoryUpgradeStateForTest(source, &pieces, &blobs);
        for (pieces.items, 0..) |piece, i| {
            if (piece.kind != .mesh_checkpoint or !session_replica_v2.isCoreUpgradeCheckpoint(piece.bytes)) continue;
            switch (scenario) {
                .current => {},
                .bare_store => {
                    const old = try source.session_replica_store.encodeUpgradeCheckpoint(a, @intCast(source.meshWallMs()));
                    blobs.append(a, old) catch |err| {
                        a.free(old);
                        return err;
                    };
                    pieces.items[i].bytes = old;
                },
                .damaged_cursor => {
                    const damaged = try a.dupe(u8, piece.bytes);
                    blobs.append(a, damaged) catch |err| {
                        a.free(damaged);
                        return err;
                    };
                    damaged[6] ^= 1;
                    pieces.items[i].bytes = damaged;
                },
                .missing => {
                    _ = pieces.orderedRemove(i);
                },
                .duplicate => try pieces.append(a, piece),
            }
            break;
        }
        var prepared = try helix_live.prepare(a, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1000, .arena_name = "replica-core-cursor", .pieces = pieces.items, .fds = &.{} });
        defer prepared.deinit();
        const duplicate = linux.dup(prepared.runtime.arena.?.fd);
        if (linux.errno(duplicate) != .SUCCESS) return error.TestUnexpectedResult;
        target.config.resume_arena_fd = @intCast(duplicate);
        server_mod.current_reactor = &target.reactors[0];
        if (scenario == .current) {
            try target.adoptInheritedSessions();
            try std.testing.expectEqual(@as(?session_migrate.Token, carried), target.session_replica_orphan_revoke_cursor);
        } else {
            try std.testing.expectError(error.InvalidInheritedHandoff, target.adoptInheritedSessions());
            try std.testing.expectEqual(@as(?session_migrate.Token, boot), target.session_replica_orphan_revoke_cursor);
        }
        try std.testing.expectEqual(@as(?session_migrate.Token, carried), source.session_replica_orphan_revoke_cursor);
        try std.testing.expectEqual(@as(usize, 0), target.session_replica_store.entryCount());
        try std.testing.expectEqual(@as(usize, 0), target.reactors[0].clients.len());
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(target.reactors[0].listener_fd, posix.F.GETFD, 0)));
    }
}
/// Closed test-runner surface: all handoffs use performUpgrade and strict
/// adoptInheritedSessions; the Python peer can only send ordinary IRC canaries.
pub const SessionRetryExecFixture = if (builtin.is_test) struct {
    const realm = "session-retry.test";
    const deadline_ms = 90_000;
    const Fault = struct {
        child: std.mem.Allocator,
        all: bool = false,
        attempts: usize = 0,
        failures: usize = 0,
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = std.mem.Allocator.noResize, .remap = std.mem.Allocator.noRemap, .free = free } };
        }
        fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.attempts += 1;
            if (self.all or self.attempts == 1) {
                self.failures += 1;
                return null;
            }
            return self.child.rawAlloc(len, alignment, ra);
        }
        fn free(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ra: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.child.rawFree(bytes, alignment, ra);
        }
    };
    fn emit(text: []const u8) !void {
        const n = linux.write(1, text.ptr, text.len);
        if (linux.errno(n) != .SUCCESS or n != text.len) return error.FixtureOutput;
    }
    fn token(index: u8) session_migrate.Token {
        var result: session_migrate.Token = @splat(0);
        result[result.len - 1] = index;
        return result;
    }
    fn controlOwner(core: *LinuxServer) ?client_model.ClientId {
        var entries = core.reactors[0].clients.iterator();
        while (entries.next()) |entry| if (entry.value.session.registered() and std.mem.eql(u8, entry.value.session.displayName(), "RetryControlOwner")) return entry.id;
        return null;
    }
    fn owner(core: *LinuxServer) ?client_model.ClientId {
        var entries = core.reactors[0].clients.iterator();
        while (entries.next()) |entry| if (entry.value.session.registered() and std.mem.eql(u8, entry.value.session.displayName(), "RetryOwner")) return entry.id;
        return null;
    }
    fn peer(core: *LinuxServer) ?*ConnState {
        var entries = core.reactors[0].clients.iterator();
        while (entries.next()) |entry| if (entry.value.isActiveMeshPeer() and entry.value.s2s_secured != null and entry.value.s2s_secured.?.established()) return entry.value;
        return null;
    }
    fn turn(core: *LinuxServer, end: i64) !void {
        if (platform.monotonicMillis() >= end) return error.FixtureDeadline;
        try core.runOnce();
    }
    fn snapshot(core: *LinuxServer, nick: []const u8) ![]u8 {
        return (migration_relay.Snapshot{ .nick = nick, .account = "retry-account", .username = "retry", .host = "retry.example", .umodes = "+i", .channels = &.{} }).encode(core.allocator);
    }
    fn requireLiveTimes(core: *LinuxServer, origin: u64) !void {
        const now: i64 = @intCast(core.meshWallMs());
        for (1..18) |i| {
            const t = token(@intCast(i));
            if (core.session_replica_store.getOriginInventory(t, origin)) |entry| {
                if (entry.expires_at_ms <= now + 60_000) return error.FixtureExpiryCouldMaskCursor;
            } else if (core.session_replica_store.getOriginTombstone(t, origin)) |entry| {
                if (entry.offer_expires_at_ms <= now + 60_000) return error.FixtureExpiryCouldMaskCursor;
            } else return error.FixtureInventoryMissing;
        }
    }
    fn emitDigest(core: *LinuxServer, origin: u64, label: []const u8) !void {
        var hash = std.crypto.hash.Blake3.init(.{});
        for (1..18) |i| {
            const entry = core.session_replica_store.getOriginTombstone(token(@intCast(i)), origin) orelse return error.FixtureInventoryMissing;
            hash.update(entry.wire);
        }
        var digest: [32]u8 = undefined;
        hash.final(&digest);
        const hex = std.fmt.bytesToHex(digest, .lower);
        var output: [96]u8 = undefined;
        try emit(try std.fmt.bufPrint(&output, "{s}_DIGEST {s}\n", .{ label, hex }));
    }
    fn inspectPage(core: *LinuxServer, through: u8, first_pending: bool) !void {
        const origin = core.config.node_id;
        try requireLiveTimes(core, origin);
        for (1..18) |i| {
            const t = token(@intCast(i));
            if ((i == 1 and first_pending) or i > through) {
                if (core.session_replica_store.getOriginInventory(t, origin) == null or core.session_replica_store.getOriginTombstone(t, origin) != null) return error.FixtureRetryPageChanged;
            } else if (core.session_replica_store.getOriginInventory(t, origin) != null or core.session_replica_store.getOriginTombstone(t, origin) == null) return error.FixtureRetryPageChanged;
        }
        if (!core.sessions.containsToken(token(253))) return error.FixtureLiveControlLost;
        const control = core.session_replica_store.getOriginInventory(token(253), origin) orelse return error.FixtureLiveControlLost;
        const detached = core.sessions.findDetachedTokenInAccount("retry-control", token(253)) orelse return error.FixtureControlNotDetached;
        if (core.connFor(clientIdFromMonitor(detached)) != null) return error.FixtureDetachedControlStillPhysical;
        const retained_snapshot = (try core.sessions.copyDetachedSnapshotInAccount(core.allocator, "retry-control", token(253))) orelse return error.FixtureControlSnapshotMissing;
        defer core.allocator.free(retained_snapshot);
        const decoded_control = try session_replica_v2.decodeOffer(control.wire);
        if (retained_snapshot.len == 0 or !std.mem.eql(u8, decoded_control.offer.account, "retry-control") or
            !std.mem.eql(u8, retained_snapshot, decoded_control.offer.snapshot)) return error.FixtureControlSnapshotChanged;
        if (core.session_replica_store.getOriginTombstone(token(253), origin) != null) return error.FixtureLiveControlRevoked;
        const witness = try std.Io.Dir.cwd().readFileAlloc(core.config.crypto_io.?, "retry-witness.bin", core.allocator, .limited(77));
        defer core.allocator.free(witness);
        if (witness.len != 76) return error.FixtureBadWitness;
        var control_digest: [32]u8 = undefined;
        std.crypto.hash.Blake3.hash(control.wire, &control_digest, .{});
        if (!std.mem.eql(u8, &control_digest, witness[32..64])) return error.FixtureLiveControlChanged;
        const remote = peer(core) orelse return error.FixturePeerMissing;
        const remote_origin = remote.s2s_secured.?.peerShortId() orelse return error.FixturePeerMissing;
        if (core.session_replica_store.getOriginInventory(token(254), remote_origin) == null or
            core.session_replica_store.getOriginInventory(token(254), origin) != null) return error.FixtureForeignAuthorityChanged;
    }
    fn drivePage(core: *LinuxServer, fail_first: bool, pressure: bool) !void {
        const conn = peer(core) orelse return error.FixturePeerMissing;
        const inner = conn.s2s_secured.?.inner orelse return error.FixturePeerMissing;
        const original = core.allocator;
        const original_queue = inner.peer.allocator;
        var signing = Fault{ .child = original };
        var queue = Fault{ .child = original_queue, .all = true };
        if (fail_first) core.allocator = signing.allocator();
        if (pressure) inner.peer.allocator = queue.allocator();
        defer {
            core.allocator = original;
            inner.peer.allocator = original_queue;
        }
        core.world.lockWrite();
        defer core.world.unlockWrite();
        core.retryOrphanedLocalSessionReplicaRevokes();
        if (fail_first and signing.failures != 1) return error.FixtureFaultNotReached;
        if (pressure and (queue.failures == 0 or !conn.session_replica_replay_pending)) return error.FixtureQueueRefusalNotRetained;
        if (fail_first) try emit("FIRST_RETRY_FAILED\n");
        if (pressure) try emit("QUEUE_RETAINED\n");
        if (conn.closing or conn.delivery_gap.load(.acquire)) return error.FixtureHealthyPeerPoisoned;
    }
    fn waitCanary(core: *LinuxServer, generation: u8, end: i64) !void {
        var line_buffer: [32]u8 = undefined;
        try emit(try std.fmt.bufPrint(&line_buffer, "GEN {d}\n", .{generation}));
        while (true) {
            try turn(core, end);
            const id = owner(core) orelse return error.FixturePhysicalOwnerLost;
            const conn = core.connFor(id).?;
            if (core.test_session_retry_ping != generation + 1 or conn.send_armed or conn.send_zc_armed or LinuxServer.hasUnsentOutput(conn)) continue;
            if (!id.eql(idFromToken(conn.token)) or conn.closing) return error.FixturePhysicalGenerationLost;
            break;
        }
    }
    fn captureWitness(core: *LinuxServer, io: std.Io) !void {
        const id = owner(core) orelse return error.FixturePhysicalOwnerLost;
        const fd = core.connFor(id).?.fd;
        const cookie = (try stoppedAcceptSocketCookieForTest(fd)) orelse return error.FixturePhysicalOwnerLost;
        var bytes: [76]u8 = undefined;
        const first = core.session_replica_store.getOriginInventory(token(1), core.config.node_id) orelse return error.FixtureInventoryMissing;
        std.crypto.hash.Blake3.hash(first.wire, bytes[0..32], .{});
        const control = core.session_replica_store.getOriginInventory(token(253), core.config.node_id) orelse return error.FixtureLiveControlLost;
        std.crypto.hash.Blake3.hash(control.wire, bytes[32..64], .{});
        std.mem.writeInt(i32, bytes[64..68], fd, .big);
        std.mem.writeInt(u64, bytes[68..76], cookie, .big);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = "retry-witness.bin", .data = &bytes });
    }
    fn verifyWitness(core: *LinuxServer, io: std.Io) !void {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, "retry-witness.bin", core.allocator, .limited(77));
        defer core.allocator.free(bytes);
        if (bytes.len != 76) return error.FixtureBadWitness;
        const fd = std.mem.readInt(i32, bytes[64..68], .big);
        const id = owner(core) orelse return error.FixturePhysicalOwnerLost;
        const conn = core.connFor(id).?;
        if (conn.fd != fd or core.adoptedClientIdByFd(fd) != monitorIdFromClient(id) or !id.eql(idFromToken(conn.token))) return error.FixturePhysicalGenerationLost;
        if ((try stoppedAcceptSocketCookieForTest(fd)).? != std.mem.readInt(u64, bytes[68..76], .big)) return error.FixturePhysicalOwnerLost;
        const first = core.session_replica_store.getOriginInventory(token(1), core.config.node_id) orelse return error.FixtureInventoryMissing;
        var digest: [32]u8 = undefined;
        std.crypto.hash.Blake3.hash(first.wire, &digest, .{});
        if (!std.mem.eql(u8, &digest, bytes[0..32])) return error.FixtureFailedAuthorityChanged;
    }
    fn seed(core: *LinuxServer) !void {
        const id = owner(core) orelse return error.FixturePhysicalOwnerLost;
        const physical = monitorIdFromClient(id);
        core.world.lockWrite();
        defer core.world.unlockWrite();
        for (1..18) |i| {
            var nick_buffer: [32]u8 = undefined;
            const nick = try std.fmt.bufPrint(&nick_buffer, "RetryOrphan{d}", .{i});
            const t = token(@intCast(i));
            const bytes = try snapshot(core, nick);
            defer core.allocator.free(bytes);
            _ = try core.sessions.attach("retry-account", physical, t, core.nowMs());
            if (!core.publishSessionReplicaUpsert(t, "retry-account", nick, bytes, false, .resume_eligible)) return error.FixtureOfferNotAccepted;
            if (!core.sessions.remove("retry-account", physical)) return error.FixtureFinalRemovalFailed;
            const original = core.allocator;
            var refusal = Fault{ .child = original };
            core.allocator = refusal.allocator();
            core.publishSessionReplicaRevoke(t);
            core.allocator = original;
            if (refusal.failures != 1 or core.session_replica_store.getOriginInventory(t, core.config.node_id) == null) return error.FixtureOrphanNotRetained;
        }
    }
    // This allocator only refuses after the real OFFER Store commit. It is
    // installed on Core's temporary encoder path, not the Store allocator, so
    // inspecting the accepted Store cannot recurse into a mutating container.
    const PublicationFault = struct {
        core: *LinuxServer,
        child: std.mem.Allocator,
        failures: usize = 0,
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = std.mem.Allocator.noResize, .remap = std.mem.Allocator.noRemap, .free = free } };
        }
        fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (self.core.session_replica_store.getOriginInventory(token(250), self.core.config.node_id) != null) {
                self.failures += 1;
                return null;
            }
            return self.child.rawAlloc(len, alignment, ra);
        }
        fn free(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ra: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.child.rawFree(bytes, alignment, ra);
        }
    };
    fn publicationDigest(core: *LinuxServer, origin: u64, label: []const u8) !void {
        const offered = core.session_replica_store.getOriginInventory(token(250), origin) orelse return error.FixturePublicationMissing;
        const lease = core.session_replica_store.getAttachmentLease(token(250), origin) orelse return error.FixturePublicationLeaseMissing;
        if (lease.revision.compare(offered.revision) != .gt or lease.conflicted) return error.FixturePublicationLeaseStale;
        var hash = std.crypto.hash.Blake3.init(.{});
        hash.update(offered.wire);
        hash.update(lease.wire);
        var digest: [32]u8 = undefined;
        hash.final(&digest);
        var text: [96]u8 = undefined;
        try emit(try std.fmt.bufPrint(&text, "{s}_DIGEST {s}\n", .{ label, std.fmt.bytesToHex(digest, .lower) }));
    }
    fn publicationAttempt(core: *LinuxServer, id: client_model.ClientId, original_wire: *[]u8) !void {
        core.world.lockWrite();
        defer core.world.unlockWrite();
        const conn = core.connFor(id) orelse return error.FixturePhysicalOwnerLost;
        const account = conn.session.account() orelse return error.FixturePublicationNotAuthenticated;
        const handle = core.sessions.resumeHandleForClient(account, monitorIdFromClient(id)) orelse return error.FixturePublicationHandleMissing;
        if (!std.meta.eql(handle.token, token(250))) return error.FixturePublicationTokenChanged;
        if (!core.sessions.markPortableResumeIssued(account, monitorIdFromClient(id))) return error.FixturePublicationHandleMissing;
        const state = core.encodeMigrationSnapshot(id, conn) orelse return error.FixturePublicationSnapshotMissing;
        defer core.allocator.free(state);
        const peer_conn = peer(core) orelse return error.FixturePeerMissing;
        const link = peer_conn.s2s_secured.?;
        if (link.outbound().len != 0) return error.FixturePublicationPredecessorNotDrained;
        const inner = link.inner orelse return error.FixturePeerMissing;
        const queue_allocator = inner.peer.allocator;
        var queue_fault = Fault{ .child = queue_allocator, .all = true };
        inner.peer.allocator = queue_fault.allocator();
        defer inner.peer.allocator = queue_allocator;
        const original = core.allocator;
        var signing = PublicationFault{ .core = core, .child = original };
        core.allocator = signing.allocator();
        const complete = core.publishSessionReplicaUpsert(handle.token, account, conn.session.displayName(), state, true, .resume_eligible);
        core.allocator = original;
        if (complete or signing.failures == 0 or queue_fault.failures == 0 or
            core.session_replica_store.getAttachmentLease(handle.token, core.config.node_id) != null or
            !core.sessions.tokenReplicaDirty(handle.token) or !peer_conn.session_replica_replay_pending or
            link.outbound().len != 0) return error.FixturePublicationFaultBoundary;
        const offered = core.session_replica_store.getOriginInventory(handle.token, core.config.node_id) orelse return error.FixturePublicationMissing;
        original_wire.* = try original.dupe(u8, offered.wire);
        if (core.stats.sessionPublicationCount(.offer_mutation) != 1 or
            core.stats.sessionPublicationCount(.lease_accepted) != 0 or
            core.stats.sessionPublicationCount(.fanout_queued) != 0 or
            core.stats.sessionPublicationCount(.replay_queued) != 0) return error.FixturePublicationCounterMismatch;
        // Keep the genuine peer queue refusal active across the dirty retry.
        core.retryDirtySessionReplicaTokens();
        if (core.sessions.tokenReplicaDirty(handle.token) or !peer_conn.session_replica_replay_pending or
            !std.mem.eql(u8, original_wire.*, core.session_replica_store.getOriginInventory(handle.token, core.config.node_id).?.wire)) return error.FixturePublicationReuseLost;
        const replay_cursor = peer_conn.session_replica_replay_cursor;
        core.replaySessionReplicaStoreTo(peer_conn, link);
        if (!peer_conn.session_replica_replay_pending or peer_conn.session_replica_replay_cursor != replay_cursor or
            core.stats.sessionPublicationCount(.replay_queued) != 0 or
            core.stats.sessionPublicationCount(.fanout_queued) != 0 or
            core.stats.sessionPublicationCount(.offer_mutation) != 1 or
            core.stats.sessionPublicationCount(.offer_retry_new) != 0 or
            core.stats.sessionPublicationCount(.offer_retry_reused) != 1 or
            core.stats.sessionPublicationCount(.retry_attempt) != 1 or
            core.stats.sessionPublicationCount(.retry_completed) != 1 or
            core.stats.sessionPublicationCount(.lease_accepted) != 1) return error.FixturePublicationCounterMismatch;
        if (peer_conn.closing or peer_conn.delivery_gap.load(.acquire)) return error.FixtureHealthyPeerPoisoned;
    }
    fn runPublication(core: *LinuxServer, a: std.mem.Allocator, is_peer: bool, other_origin: u64, phase: *[]const u8) !void {
        const end = platform.monotonicMillis() + 20_000;
        if (is_peer) {
            try emit("PEER_READY\n");
            var empty_seen = false;
            var converged = false;
            while (true) {
                phase.* = "publication_peer";
                try turn(core, end);
                if (peer(core) == null) continue;
                const offered = core.session_replica_store.getOriginInventory(token(250), other_origin);
                const lease = core.session_replica_store.getAttachmentLease(token(250), other_origin);
                if (!empty_seen) {
                    if (offered != null or lease != null) return error.FixturePeerInitiallyAware;
                    try emit("PUBLICATION_EMPTY\n");
                    empty_seen = true;
                }
                if (!converged and offered != null and lease != null) {
                    try publicationDigest(core, other_origin, "PEER");
                    try emit("PUBLICATION_CONVERGED\n");
                    converged = true;
                }
            }
        }
        var text: [32]u8 = undefined;
        try emit(try std.fmt.bufPrint(&text, "PORT {d}\n", .{try core.boundPort()}));
        phase.* = "publication_registration";
        while (owner(core) == null or peer(core) == null) try turn(core, end);
        const id = owner(core).?;
        core.world.lockWrite();
        const attached = core.sessions.mintBootstrapAttachmentNoEvict("retry-control", monitorIdFromClient(id), token(250), core.nowMs(), core.config.crypto_io.?);
        core.world.unlockWrite();
        _ = try attached;
        try emit("PUBLICATION_BOUND\n");
        while (true) {
            try turn(core, end);
            const conn = core.connFor(id) orelse return error.FixturePhysicalOwnerLost;
            const account = conn.session.account() orelse continue;
            if (!std.ascii.eqlIgnoreCase(account, "retry-control")) return error.FixturePublicationNotAuthenticated;
            const peer_conn = peer(core) orelse continue;
            if (peer_conn.send_armed or peer_conn.send_zc_armed or LinuxServer.hasUnsentOutput(peer_conn) or peer_conn.s2s_secured.?.outbound().len != 0) continue;
            break;
        }
        const owner_fd = core.connFor(id).?.fd;
        const cookie = (try stoppedAcceptSocketCookieForTest(owner_fd)) orelse return error.FixturePhysicalOwnerLost;
        const before = core.sessions.resumeHandleForClient("retry-control", monitorIdFromClient(id)).?;
        var original_wire: []u8 = &.{};
        defer a.free(original_wire);
        phase.* = "publication_fault_retry";
        try publicationAttempt(core, id, &original_wire);
        try emit("PUBLICATION_REUSED\n");
        phase.* = "publication_owner_drain";
        while (true) {
            try turn(core, end);
            const peer_conn = peer(core) orelse return error.FixturePeerMissing;
            if (peer_conn.session_replica_replay_pending or peer_conn.send_armed or peer_conn.send_zc_armed or LinuxServer.hasUnsentOutput(peer_conn)) continue;
            break;
        }
        const after = core.sessions.resumeHandleForClient("retry-control", monitorIdFromClient(id)).?;
        if (!before.attachment_id.?.eql(after.attachment_id.?) or !std.meta.eql(before.token, after.token) or
            core.connFor(id).?.fd != owner_fd or (try stoppedAcceptSocketCookieForTest(owner_fd)).? != cookie or
            !id.eql(idFromToken(core.connFor(id).?.token)) or
            !std.mem.eql(u8, original_wire, core.session_replica_store.getOriginInventory(token(250), core.config.node_id).?.wire) or
            core.stats.sessionPublicationCount(.replay_queued) != 2 or
            core.stats.sessionPublicationCount(.offer_retry_reused) != 1 or
            core.stats.sessionPublicationCount(.lease_accepted) != 1) return error.FixturePublicationFinalMismatch;
        try publicationDigest(core, core.config.node_id, "SOURCE");
        try waitCanary(core, 0, end);
        try emit("PASS\n");
    }
    pub fn run(a: std.mem.Allocator, io: std.Io, mode: []const u8, peer_port: u16) !void {
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        const successor = std.mem.eql(u8, mode, "--supervisor");
        const publication = std.mem.startsWith(u8, mode, "publication-");
        const is_peer = std.mem.eql(u8, mode, "peer") or std.mem.eql(u8, mode, "publication-peer");
        var identity = try node_identity.fromSeed(@splat(if (is_peer) @as(u8, 0x86) else @as(u8, 0x85)), realm);
        defer identity.deinit();
        var other = try node_identity.fromSeed(@splat(if (is_peer) @as(u8, 0x85) else @as(u8, 0x86)), realm);
        defer other.deinit();
        var store = try services_mod.OroStore.open(a, io, std.Io.Dir.cwd(), "retry-control.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        if (!is_peer and !successor) {
            var scratch: [1024]u8 = undefined;
            _ = try services.registerAccount("retry-control", "Local-Fixture-Only-Password9!", &scratch);
        }
        const trust = std.fmt.bytesToHex(other.sign_kp.public_key, .lower);
        var dial_buffer: [64]u8 = undefined;
        const dial = try std.fmt.bufPrint(&dial_buffer, "127.0.0.1:{d}", .{peer_port});
        var config: Config = .{ .host = "127.0.0.1", .port = 0, .s2s_port = if (is_peer) peer_port else 0, .max_clients = 32, .server_name = if (is_peer) "retry-peer.test" else "retry-source.test", .node_id = identity.shortId(), .node_identity = &identity, .mesh_realm = realm, .mesh_pass = "fixture-only-retry", .require_secured = true, .mesh_trust_roots = &.{&trust}, .mesh_connect = if (is_peer) &.{} else &.{dial}, .crypto_io = io, .exe_path = "/proc/self/exe", .account_services = if (is_peer) null else &services, .sweep_interval_ms = 50 };
        const carry_env = helix_live.resumeFromEnv();
        if (carry_env) |*inherited| {
            if (!successor) return error.FixtureUnexpectedHandoff;
            config.inherited_listener_fd = inherited.listen_fd;
            config.resume_arena_fd = inherited.arena_fd;
            config.inherited_state_fds = inherited.stateFds();
            config.inherited_state_fd_manifest_present = inherited.state_fd_manifest_present;
            config.inherited_state_fd_manifest_valid = inherited.state_fd_manifest_valid;
        } else if (successor) return error.FixtureMissingHandoff;
        const core = try a.create(LinuxServer);
        defer a.destroy(core);
        var running: std.atomic.Value(bool) = .init(true);
        try core.initInPlace(a, config);
        core.shutdown = &running;
        defer core.deinit();
        const previous = server_mod.current_reactor;
        server_mod.current_reactor = &core.reactors[0];
        defer server_mod.current_reactor = previous;
        core.test_session_retry_fixture_active = true;
        var phase: []const u8 = "prepare";
        const result = if (publication) runPublication(core, a, is_peer, other.shortId(), &phase) else runWithCore(core, a, io, is_peer, successor, other.shortId(), &phase);
        return result catch |err| {
            var failure: [160]u8 = undefined;
            const text = std.fmt.bufPrint(&failure, "session-retry-failure stage={s} error={s}\n", .{ phase, @errorName(err) }) catch "session-retry-failure stage=report error=OutputFailed\n";
            _ = linux.write(2, text.ptr, text.len);
            return err;
        };
    }
    fn runWithCore(core: *LinuxServer, a: std.mem.Allocator, io: std.Io, is_peer: bool, successor: bool, other_origin: u64, phase: *[]const u8) !void {
        const end = platform.monotonicMillis() + deadline_ms;
        if (is_peer) {
            try emit("PEER_READY\n");
            var seeded = false;
            var seen = false;
            var converged = false;
            while (true) {
                phase.* = "peer_owner";
                try turn(core, end);
                if (peer(core) == null) continue;
                if (!seeded) {
                    const bytes = try snapshot(core, "ForeignControl");
                    defer a.free(bytes);
                    core.world.lockWrite();
                    const accepted = core.publishSessionReplicaUpsert(token(254), "retry-account", "ForeignControl", bytes, false, .resume_eligible);
                    core.world.unlockWrite();
                    if (!accepted) return error.FixtureForeignAuthorityChanged;
                    seeded = true;
                }
                var offers: usize = 0;
                var removed: usize = 0;
                for (1..18) |i| {
                    if (core.session_replica_store.getOriginInventory(token(@intCast(i)), other_origin) != null) offers += 1;
                    if (core.session_replica_store.getOriginTombstone(token(@intCast(i)), other_origin) != null) removed += 1;
                }
                if (offers == 17 and !seen) {
                    try emit("SEEN17\n");
                    seen = true;
                }
                if (removed == 17 and !converged) {
                    try emitDigest(core, other_origin, "PEER");
                    try emit("PEER_CONVERGED\n");
                    converged = true;
                }
            }
        }
        if (!successor) {
            var output: [32]u8 = undefined;
            try emit(try std.fmt.bufPrint(&output, "PORT {d}\n", .{try core.boundPort()}));
            phase.* = "source_registration";
            while (owner(core) == null or peer(core) == null or core.session_replica_store.getOriginInventory(token(254), other_origin) == null) try turn(core, end);
            phase.* = "control_registration";
            while (controlOwner(core) == null) try turn(core, end);
            const control_id = controlOwner(core).?;
            core.world.lockWrite();
            const control_attach = core.sessions.attach("retry-control", monitorIdFromClient(control_id), token(253), core.nowMs());
            core.world.unlockWrite();
            _ = try control_attach;
            try emit("CONTROL_BOUND\n");
            phase.* = "control_identify";
            while (true) {
                try turn(core, end);
                const control_conn = core.connFor(control_id) orelse return error.FixtureControlLostBeforeLogin;
                const account = control_conn.session.account() orelse continue;
                if (!std.ascii.eqlIgnoreCase(account, "retry-control")) return error.FixtureControlWrongAccount;
                const handle = core.sessions.resumeHandleForClient(account, monitorIdFromClient(control_id)) orelse return error.FixtureLiveControlLost;
                if (!std.meta.eql(handle.token, token(253))) return error.FixtureControlTokenChanged;
                break;
            }
            phase.* = "control_retirement";
            while (core.connFor(control_id) != null) try turn(core, end);
            if (core.world.findNick("RetryControlOwner") != null or controlOwner(core) != null) return error.FixtureControlNotRetired;
            const detached = core.sessions.findDetachedTokenInAccount("retry-control", token(253)) orelse return error.FixtureControlNotDetached;
            if (detached != monitorIdFromClient(control_id) or core.connFor(clientIdFromMonitor(detached)) != null) return error.FixtureDetachedControlStillPhysical;
            const control_snapshot = (try core.sessions.copyDetachedSnapshotInAccount(a, "retry-control", token(253))) orelse return error.FixtureControlSnapshotMissing;
            defer a.free(control_snapshot);
            core.world.lockWrite();
            const published_control = core.publishSessionReplicaUpsert(token(253), "retry-control", "RetryControlOwner", control_snapshot, false, .resume_eligible);
            core.world.unlockWrite();
            if (!published_control) return error.FixtureLiveControlLost;
            try emit("CONTROL_RETIRED\n");
            phase.* = "source_seed";
            try seed(core);
            try captureWitness(core, io);
            try inspectPage(core, 0, true);
            try waitCanary(core, 0, end);
            phase.* = "source_page8";
            try drivePage(core, true, true);
            if (core.session_replica_orphan_revoke_cursor == null or !std.meta.eql(core.session_replica_orphan_revoke_cursor.?, token(8))) return error.FixtureCursorWrong;
            try inspectPage(core, 8, true);
            try emit("PAGE 8\n");
            phase.* = "exec_first";
            try core.performUpgrade(.signal);
            return error.FixtureExecReturned;
        }
        phase.* = "target_adopt";
        try core.adoptInheritedSessions();
        // This assertion precedes every timer, retry and owner IO turn.
        const cursor = core.session_replica_orphan_revoke_cursor orelse return error.FixtureCursorLost;
        const generation: u8 = if (std.meta.eql(cursor, token(8))) 1 else if (std.meta.eql(cursor, token(16))) 2 else return error.FixtureCursorWrong;
        try verifyWitness(core, io);
        try inspectPage(core, if (generation == 1) 8 else 16, true);
        _ = try core.activatePendingSocketIo();
        try waitCanary(core, generation, end);
        if (generation == 1) {
            phase.* = "target_page16";
            try drivePage(core, false, true);
            if (core.session_replica_orphan_revoke_cursor == null or !std.meta.eql(core.session_replica_orphan_revoke_cursor.?, token(16))) return error.FixtureCursorWrong;
            try inspectPage(core, 16, true);
            try emit("PAGE 16\n");
            phase.* = "exec_second";
            try core.performUpgrade(.signal);
            return error.FixtureExecReturned;
        }
        phase.* = "target_tail";
        try drivePage(core, false, false);
        if (core.session_replica_orphan_revoke_cursor != null) return error.FixtureNaturalWrapLost;
        try inspectPage(core, 17, true);
        phase.* = "persistent_first_failure";
        try drivePage(core, true, false);
        try verifyWitness(core, io);
        try inspectPage(core, 17, true);
        // No cursor assignment: advance the actual two remaining pages to the
        // natural wrap, then release the first-token allocation fault.
        try drivePage(core, false, false);
        try inspectPage(core, 17, true);
        try drivePage(core, false, false);
        try inspectPage(core, 17, true);
        if (core.session_replica_orphan_revoke_cursor != null) return error.FixtureNaturalWrapLost;
        phase.* = "recovery";
        try drivePage(core, false, false);
        try inspectPage(core, 17, false);
        const first = core.session_replica_store.getOriginTombstone(token(1), core.config.node_id).?;
        const accepted = try a.dupe(u8, first.wire);
        defer a.free(accepted);
        for (0..3) |_| {
            try drivePage(core, false, false);
            try inspectPage(core, 17, false);
        }
        if (!std.mem.eql(u8, accepted, core.session_replica_store.getOriginTombstone(token(1), core.config.node_id).?.wire)) return error.FixtureRevokeRevisionChurn;
        phase.* = "final_peer_receipts";
        while (true) {
            try turn(core, end);
            const conn = peer(core) orelse return error.FixturePeerMissing;
            if (conn.session_replica_replay_pending or conn.send_armed or conn.send_zc_armed or LinuxServer.hasUnsentOutput(conn)) continue;
            break;
        }
        try emitDigest(core, core.config.node_id, "SOURCE");
        try emit("PASS\n");
    }
} else void;

test "session publication retry: accepted OFFER survives lease allocation cuts without redundant signing" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xb3)), "publication-retry.test");
    defer identity.deinit();
    for ([_]bool{ false, true }) |fail_store| {
        var found_split = false;
        var found_complete = false;
        for (0..128) |cut| {
            var core = try LinuxServer.init(a, .{
                .host = "127.0.0.1",
                .port = 0,
                .node_id = identity.shortId(),
                .node_identity = &identity,
                .crypto_io = std.testing.io,
            });
            defer core.deinit();
            server_mod.current_reactor = &core.reactors[0];
            const id = try addTestLocalClient(&core, "Alice", "alice");
            const conn = core.connFor(id).?;
            const before = core.sessions.resumeHandleForClient("alice", monitorIdFromClient(id)).?;
            try std.testing.expect(before.attachment_id != null);
            try std.testing.expect(core.sessions.markPortableResumeIssued("alice", monitorIdFromClient(id)));
            const snapshot = core.encodeMigrationSnapshot(id, conn) orelse return error.TestUnexpectedResult;
            defer a.free(snapshot);
            var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = cut });
            if (fail_store) core.session_replica_store.allocator = fault.allocator() else core.allocator = fault.allocator();
            const complete = core.publishSessionReplicaUpsert(before.token, "alice", "Alice", snapshot, true, .resume_eligible);
            core.allocator = a;
            core.session_replica_store.allocator = a;
            const after = core.sessions.resumeHandleForClient("alice", monitorIdFromClient(id)).?;
            try std.testing.expectEqualSlices(u8, &before.token, &after.token);
            try std.testing.expect(before.attachment_id.?.eql(after.attachment_id.?));
            try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.tracking_token_created));
            if (complete) {
                found_complete = true;
                break;
            }
            try std.testing.expect(core.sessions.tokenReplicaDirty(before.token));
            const offer = core.session_replica_store.getOrigin(before.token, identity.shortId()) orelse {
                try std.testing.expectEqual(@as(u64, 0), core.stats.sessionPublicationCount(.offer_mutation));
                try std.testing.expectEqual(@as(u64, 0), core.stats.sessionPublicationCount(.lease_accepted));
                continue;
            };
            // Reach the real two-stage boundary, not a synthetic dirty bit: OFFER
            // was accepted while its lease could not be encoded or accepted.
            if (core.session_replica_store.getAttachmentLease(before.token, identity.shortId()) != null) continue;
            found_split = true;
            const original_wire = try a.dupe(u8, offer.wire);
            defer a.free(original_wire);
            const original_revision = offer.revision;
            try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.offer_mutation));
            core.retryDirtySessionReplicaTokens();
            const recovered = core.session_replica_store.getOrigin(before.token, identity.shortId()).?;
            try std.testing.expectEqualSlices(u8, original_wire, recovered.wire);
            try std.testing.expect(original_revision.eql(recovered.revision));
            const lease = core.session_replica_store.getAttachmentLease(before.token, identity.shortId()).?;
            try std.testing.expect(lease.revision.compare(original_revision) == .gt);
            try std.testing.expect(!core.sessions.tokenReplicaDirty(before.token));
            try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.offer_retry_reused));
            try std.testing.expectEqual(@as(u64, 0), core.stats.sessionPublicationCount(.offer_retry_new));
            try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.lease_accepted));
            try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.retry_attempt));
            try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.retry_completed));
            core.retryDirtySessionReplicaTokens();
            try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.retry_attempt));
            try std.testing.expectEqualSlices(u8, original_wire, core.session_replica_store.getOrigin(before.token, identity.shortId()).?.wire);
        }
        try std.testing.expect(found_split);
        try std.testing.expect(found_complete);
    }
}

test "session publication retry: intervening snapshot mutation and required renewal publish newer authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var stage: []const u8 = "setup";
    errdefer std.debug.print("publication-mutation-failure stage={s}\n", .{stage});
    const a = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xb4)), "publication-mutation.test");
    defer identity.deinit();
    var core = try LinuxServer.init(a, .{ .host = "127.0.0.1", .port = 0, .node_id = identity.shortId(), .node_identity = &identity, .crypto_io = std.testing.io });
    defer core.deinit();
    server_mod.current_reactor = &core.reactors[0];
    const id = try addTestLocalClient(&core, "Alice", "alice");
    const conn = core.connFor(id).?;
    const handle = core.sessions.resumeHandleForClient("alice", monitorIdFromClient(id)).?;
    try std.testing.expect(core.sessions.markPortableResumeIssued("alice", monitorIdFromClient(id)));
    const snapshot = core.encodeMigrationSnapshot(id, conn) orelse return error.TestUnexpectedResult;
    defer a.free(snapshot);
    // Real Store acceptance followed by a real lease allocator failure leaves
    // the same retry obligation as the split publication tested above.
    try std.testing.expect(core.publishSessionReplicaUpsert(handle.token, "alice", "Alice", snapshot, false, .resume_eligible));
    const prior_revision = core.session_replica_store.getOrigin(handle.token, identity.shortId()).?.revision;
    stage = "initial_lease_refusal";
    var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    core.allocator = fault.allocator();
    try std.testing.expect(!core.publishSessionAttachmentLease(handle.token));
    core.allocator = a;
    try std.testing.expect(core.sessions.tokenReplicaDirty(handle.token));
    // The first two allocations collect the real logical audience; the next
    // publication allocation fails after SETNAME has accepted the new profile.
    stage = "accepted_setname";
    var mutation_fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 2 });
    core.allocator = mutation_fault.allocator();
    var setname = try irc_line.parseLine("SETNAME :Updated Person");
    try core.handleSetname(id, conn, &setname);
    core.allocator = a;
    try std.testing.expectEqualStrings("Updated Person", conn.session.realname());
    try std.testing.expect(core.session_replica_store.getOrigin(handle.token, identity.shortId()).?.revision.eql(prior_revision));
    try std.testing.expect(core.sessions.tokenReplicaDirty(handle.token));
    stage = "setname_retry";
    core.retryDirtySessionReplicaTokens();
    const retried = core.session_replica_store.getOrigin(handle.token, identity.shortId()).?;
    try std.testing.expect(retried.revision.compare(prior_revision) == .gt);
    var retried_snapshot = try migration_relay.Snapshot.decode(a, retried.snapshot);
    defer retried_snapshot.deinit(a);
    try std.testing.expectEqualStrings("Updated Person", retried_snapshot.realname);
    try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.offer_retry_new));
    try std.testing.expectEqual(@as(u64, 0), core.stats.sessionPublicationCount(.offer_retry_reused));
    stage = "nick_mutation";
    var parsed = try irc_line.parseLine("NICK AliceNew");
    try core.handleNickChange(id, conn, &parsed);
    const changed = core.session_replica_store.getOrigin(handle.token, identity.shortId()).?;
    try std.testing.expectEqualStrings("AliceNew", changed.nick);
    try std.testing.expect(changed.revision.compare(prior_revision) == .gt);
    var restored = try migration_relay.Snapshot.decode(a, changed.snapshot);
    defer restored.deinit(a);
    try std.testing.expectEqualStrings("AliceNew", restored.nick);
    try std.testing.expectEqual(@as(u64, 0), core.stats.sessionPublicationCount(.offer_retry_reused));
    try std.testing.expectEqual(@as(u64, 2), core.stats.sessionPublicationCount(.offer_mutation));
    const changed_revision = changed.revision;
    stage = "required_renewal";
    const updated_snapshot = core.encodeMigrationSnapshot(id, conn) orelse return error.TestUnexpectedResult;
    defer a.free(updated_snapshot);
    try std.testing.expect(core.publishSessionReplicaUpsertFor(handle.token, "alice", "AliceNew", updated_snapshot, true, .resume_eligible, .renewal));
    try std.testing.expect(core.session_replica_store.getOrigin(handle.token, identity.shortId()).?.revision.compare(changed_revision) == .gt);
    try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.offer_renewal));
    try std.testing.expectEqualSlices(u8, &handle.token, &core.sessions.resumeHandleForClient("alice", monitorIdFromClient(id)).?.token);
    stage = "origin_remove";
    const pre_remove_wire = try a.dupe(u8, core.session_replica_store.getOrigin(handle.token, identity.shortId()).?.wire);
    defer a.free(pre_remove_wire);
    core.publishSessionReplicaRevoke(handle.token);
    try std.testing.expect(core.session_replica_store.getOrigin(handle.token, identity.shortId()) == null);
    const removed = core.session_replica_store.getOriginTombstone(handle.token, identity.shortId()).?;
    const removed_revision = removed.revision;
    const tombstone_wire = try a.dupe(u8, removed.wire);
    defer a.free(tombstone_wire);
    try std.testing.expect(core.sessions.containsToken(handle.token));
    stage = "stale_offer_refusal";
    const stale = try core.session_replica_store.applySignedOffer(try session_replica_v2.decodeOffer(pre_remove_wire), 0, @intCast(core.meshWallMs()));
    try std.testing.expectEqual(session_replica_v2.ApplyDisposition.stale, stale.disposition);
    try std.testing.expect(core.session_replica_store.getOrigin(handle.token, identity.shortId()) == null);
    try std.testing.expectEqualSlices(u8, tombstone_wire, core.session_replica_store.getOriginTombstone(handle.token, identity.shortId()).?.wire);
    // Per-origin removal is a revision floor. The still-live local authority
    // may publish a genuinely newer fact; it must never reuse the stale OFFER.
    stage = "new_origin_publication";
    try std.testing.expect(core.publishSessionReplicaUpsertFor(handle.token, "alice", "AliceNew", updated_snapshot, true, .resume_eligible, .retry));
    const republished = core.session_replica_store.getOrigin(handle.token, identity.shortId()).?;
    try std.testing.expect(republished.revision.compare(removed_revision) == .gt);
    try std.testing.expectEqualStrings("AliceNew", republished.nick);
    try std.testing.expectEqualSlices(u8, updated_snapshot, republished.snapshot);
    try std.testing.expect(core.session_replica_store.getOriginTombstone(handle.token, identity.shortId()) == null);
    const new_lease = core.session_replica_store.getAttachmentLease(handle.token, identity.shortId()).?;
    try std.testing.expect(new_lease.revision.compare(republished.revision) == .gt);
    try std.testing.expect(!new_lease.conflicted);
    try std.testing.expectEqual(@as(u64, 0), core.stats.sessionPublicationCount(.offer_retry_reused));
    try std.testing.expectEqual(@as(u64, 2), core.stats.sessionPublicationCount(.offer_retry_new));
    try std.testing.expect(!core.sessions.tokenReplicaDirty(handle.token));
}

test "session publication retry: elapsed renewal expiry and changed signing authority never reuse an OFFER" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xb5)), "publication-clock.test");
    defer identity.deinit();
    var other = try node_identity.fromSeed(@as([32]u8, @splat(0xb6)), "publication-other.test");
    defer other.deinit();
    var core = try LinuxServer.init(a, .{ .host = "127.0.0.1", .port = 0, .node_id = identity.shortId(), .node_identity = &identity, .crypto_io = std.testing.io });
    defer core.deinit();
    server_mod.current_reactor = &core.reactors[0];
    const Clock = struct {
        wall_ms: i64,
        fn mono(_: *anyopaque) i64 {
            return 1_000;
        }
        fn wall(ctx: *anyopaque) i64 {
            return @as(*@This(), @ptrCast(@alignCast(ctx))).wall_ms;
        }
        const vtable = reactor_mod.Reactor.VTable{ .nowMillis = mono, .wallMillis = wall };
    };
    var clock = Clock{ .wall_ms = @intCast(core.meshWallMs()) };
    core.reactor = .{ .ptr = &clock, .vtable = &Clock.vtable };
    const id = try addTestLocalClient(&core, "Alice", "alice");
    const conn = core.connFor(id).?;
    const handle = core.sessions.resumeHandleForClient("alice", monitorIdFromClient(id)).?;
    try std.testing.expect(core.sessions.markPortableResumeIssued("alice", monitorIdFromClient(id)));
    const snapshot = core.encodeMigrationSnapshot(id, conn) orelse return error.TestUnexpectedResult;
    defer a.free(snapshot);
    for ([_]i64{ session_replica_refresh_interval_ms, @as(i64, @intCast(LinuxServer.mesh_reclaim_ttl_ms)) + 1 }) |elapsed| {
        try std.testing.expect(core.publishSessionReplicaUpsert(handle.token, "alice", "Alice", snapshot, false, .resume_eligible));
        const old = core.session_replica_store.getOrigin(handle.token, identity.shortId()).?.revision;
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        core.allocator = fault.allocator();
        try std.testing.expect(!core.publishSessionAttachmentLease(handle.token));
        core.allocator = a;
        // Authorization reads use the advanced wall directly; no maintenance,
        // Store rewriting, expiry pruning or cursor manipulation rescues this.
        clock.wall_ms += elapsed;
        core.retryDirtySessionReplicaTokens();
        const current = core.session_replica_store.getOrigin(handle.token, identity.shortId()).?;
        try std.testing.expect(current.revision.compare(old) == .gt);
        try std.testing.expectEqual(clock.wall_ms, current.issued_at_ms);
        try std.testing.expect(!core.sessions.tokenReplicaDirty(handle.token));
    }
    try std.testing.expectEqual(@as(u64, 0), core.stats.sessionPublicationCount(.offer_retry_reused));
    try std.testing.expectEqual(@as(u64, 2), core.stats.sessionPublicationCount(.offer_retry_new));
    const old_wire = try a.dupe(u8, core.session_replica_store.getOrigin(handle.token, identity.shortId()).?.wire);
    defer a.free(old_wire);
    const leases_before = core.stats.sessionPublicationCount(.lease_accepted);
    // A replacement runtime signing authority cannot finish the old origin's
    // operation. Restore configuration only after observing fail-closed refusal.
    core.config.node_identity = &other;
    try std.testing.expect(!core.publishSessionReplicaUpsertFor(handle.token, "alice", "Alice", snapshot, true, .resume_eligible, .retry));
    core.config.node_identity = &identity;
    try std.testing.expectEqualSlices(u8, old_wire, core.session_replica_store.getOrigin(handle.token, identity.shortId()).?.wire);
    try std.testing.expectEqual(leases_before, core.stats.sessionPublicationCount(.lease_accepted));
    try std.testing.expect(core.sessions.tokenReplicaDirty(handle.token));
}

test "session publication retry: OFFER stamps are forgotten when this node's own OFFER is tombstoned, quarantined or swept" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xb9)), "publication-forget.test");
    defer identity.deinit();
    var core = try LinuxServer.init(a, .{ .host = "127.0.0.1", .port = 0, .node_id = identity.shortId(), .node_identity = &identity, .crypto_io = std.testing.io });
    defer core.deinit();
    server_mod.current_reactor = &core.reactors[0];
    const Clock = struct {
        wall_ms: i64,
        fn mono(_: *anyopaque) i64 {
            return 1_000;
        }
        fn wall(ctx: *anyopaque) i64 {
            return @as(*@This(), @ptrCast(@alignCast(ctx))).wall_ms;
        }
        const vtable = reactor_mod.Reactor.VTable{ .nowMillis = mono, .wallMillis = wall };
    };
    var clock = Clock{ .wall_ms = @intCast(core.meshWallMs()) };
    core.reactor = .{ .ptr = &clock, .vtable = &Clock.vtable };
    const id = try addTestLocalClient(&core, "Alice", "alice");
    const conn = core.connFor(id).?;
    const handle = core.sessions.resumeHandleForClient("alice", monitorIdFromClient(id)).?;
    try std.testing.expect(core.sessions.markPortableResumeIssued("alice", monitorIdFromClient(id)));
    const snapshot = core.encodeMigrationSnapshot(id, conn) orelse return error.TestUnexpectedResult;
    defer a.free(snapshot);

    // Exact own revision still retained: the stamp is kept.
    try std.testing.expect(core.publishSessionReplicaUpsert(handle.token, "alice", "Alice", snapshot, false, .resume_eligible));
    const offered = core.session_replica_store.getOrigin(handle.token, identity.shortId()).?.revision;
    try std.testing.expect(core.offer_retry_stamps.lookup(handle.token).?.revision.eql(offered));
    core.forgetStaleOfferRetryStamp(handle.token);
    try std.testing.expect(core.offer_retry_stamps.lookup(handle.token) != null);

    // A peer replays this node's own newer REVOKE (e.g. one minted before a
    // restart): the tombstone ends the stamped authority.
    const now: i64 = clock.wall_ms;
    const revoke_wire = try session_replica_v2.encodeOffer(a, .{
        .operation = .remove,
        .token = handle.token,
        .revision = core.nextSessionReplicaRevision(),
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
    }, &identity.sign_kp);
    defer a.free(revoke_wire);
    const revoked = try core.session_replica_store.applySignedOffer(try session_replica_v2.decodeOffer(revoke_wire), 9, now);
    try std.testing.expect(revoked.disposition == .superseded or revoked.disposition == .tombstoned);
    core.forgetStaleOfferRetryStamp(handle.token);
    try std.testing.expect(core.offer_retry_stamps.lookup(handle.token) == null);

    // A newer own OFFER is stamped again; once its signed window lapses the
    // Store sweep removes it and the stamp goes with it.
    try std.testing.expect(core.publishSessionReplicaUpsertFor(handle.token, "alice", "Alice", snapshot, false, .resume_eligible, .mutation));
    try std.testing.expect(core.offer_retry_stamps.lookup(handle.token) != null);
    clock.wall_ms += @as(i64, @intCast(LinuxServer.mesh_reclaim_ttl_ms)) + 1;
    core.sweepSessionReplicaStore();
    if (core.session_replica_store.getOriginInventory(handle.token, identity.shortId())) |own| {
        // Allocation or projection retry kept the entry: the stamp must then
        // still describe exactly that retained revision.
        try std.testing.expect(core.offer_retry_stamps.lookup(handle.token).?.revision.eql(own.revision));
    } else try std.testing.expect(core.offer_retry_stamps.lookup(handle.token) == null);
}

test "session publication retry: declared cohort reuses a stamped OFFER and counts cohort change and lost stamps apart" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xb7)), "publication-cohort.test");
    defer identity.deinit();
    var peer = try node_identity.fromSeed(@as([32]u8, @splat(0xb8)), "publication-cohort.test");
    defer peer.deinit();
    const local_hex = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_hex = std.fmt.bytesToHex(peer.sign_kp.public_key, .lower);
    var core = try LinuxServer.init(a, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &.{&peer_hex},
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &.{ &local_hex, &peer_hex },
    });
    defer core.deinit();
    server_mod.current_reactor = &core.reactors[0];
    // Declared cohort without session groups: the stamp alone proves reuse.
    try std.testing.expect(core.hasSessionReplicaCohort());
    try std.testing.expect(!core.sessionGroupEnabled());
    const id = try addTestLocalClient(&core, "Alice", "alice");
    const conn = core.connFor(id).?;
    const handle = core.sessions.resumeHandleForClient("alice", monitorIdFromClient(id)).?;
    try std.testing.expect(core.sessions.markPortableResumeIssued("alice", monitorIdFromClient(id)));
    const snapshot = core.encodeMigrationSnapshot(id, conn) orelse return error.TestUnexpectedResult;
    defer a.free(snapshot);
    const Step = enum { reuse, cohort_changed, stamp_lost };
    for ([_]Step{ .reuse, .cohort_changed, .stamp_lost }) |step| {
        try std.testing.expect(core.publishSessionReplicaUpsert(handle.token, "alice", "Alice", snapshot, false, .resume_eligible));
        const old = core.session_replica_store.getOrigin(handle.token, identity.shortId()).?;
        const old_revision = old.revision;
        const old_wire = try a.dupe(u8, old.wire);
        defer a.free(old_wire);
        try std.testing.expect(core.offer_retry_stamps.lookup(handle.token).?.revision.eql(old_revision));
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        core.allocator = fault.allocator();
        try std.testing.expect(!core.publishSessionAttachmentLease(handle.token));
        core.allocator = a;
        const saved_digest = core.relay_v2_activation_state.roster_digest;
        switch (step) {
            .reuse => {},
            .cohort_changed => core.relay_v2_activation_state.roster_digest[0] ^= 1,
            // Exec and eviction lose the process-local stamp.
            .stamp_lost => core.offer_retry_stamps.reset(),
        }
        core.retryDirtySessionReplicaTokens();
        core.relay_v2_activation_state.roster_digest = saved_digest;
        const current = core.session_replica_store.getOrigin(handle.token, identity.shortId()).?;
        if (step == .reuse) {
            try std.testing.expectEqualSlices(u8, old_wire, current.wire);
            try std.testing.expect(current.revision.eql(old_revision));
        } else {
            try std.testing.expect(current.revision.compare(old_revision) == .gt);
        }
        try std.testing.expect(!core.sessions.tokenReplicaDirty(handle.token));
        // Every accepted publication restamps under the cohort it saw.
        try std.testing.expect(core.offer_retry_stamps.lookup(handle.token).?.revision.eql(current.revision));
    }
    try std.testing.expectEqual(@as(u64, 1), core.stats.sessionPublicationCount(.offer_retry_reused));
    try std.testing.expectEqual(@as(u64, 2), core.stats.sessionPublicationCount(.offer_retry_new));
    const reasons = core.offer_retry_reason_stats.snapshot();
    try std.testing.expectEqual(@as(u64, 1), reasons.reused_cohort);
    try std.testing.expectEqual(@as(u64, 0), reasons.reused_no_cohort);
    try std.testing.expectEqual(@as(u64, 1), reasons.count(.cohort_changed));
    try std.testing.expectEqual(@as(u64, 1), reasons.classTotal(.required_rotation));
    try std.testing.expectEqual(@as(u64, 1), reasons.count(.cohort_unstamped));
    try std.testing.expectEqual(@as(u64, 1), reasons.classTotal(.unproven));
    try std.testing.expectEqual(@as(u64, 0), reasons.classTotal(.duplicate_publication));
    var rendered: [offer_retry_reuse.RetryReasonStats.max_render_len]u8 = undefined;
    const metrics = try core.offer_retry_reason_stats.renderPrometheus(&rendered);
    try expectContains(metrics, "onyx_session_offer_retry_reused_cohort_total 1\n");
    try expectContains(metrics, "onyx_session_offer_retry_new_unproven_total 1\n");
    try expectContains(metrics, "onyx_session_offer_retry_new_required_total 1\n");

    // A revoke forgets the stamp, so no later retry can reuse across it.
    core.publishSessionReplicaRevoke(handle.token);
    try std.testing.expect(core.offer_retry_stamps.lookup(handle.token) == null);
}

// ---------------------------------------------------------------------------
// Armor wave 3 (integrator): [tls] groups, delegated credentials, TLS 1.2
// channel binding across Helix, per-node tickets, metrics.
// ---------------------------------------------------------------------------

fn armor3DelegationLeaf(buf: []u8, seed_byte: u8, delegation: bool) !struct { der: []const u8, kp: std.crypto.sign.Ed25519.KeyPair } {
    const Ed25519 = std.crypto.sign.Ed25519;
    const x509_selfsign = @import("../../proto/x509_selfsign.zig");
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(seed_byte)));
    const der = try x509_selfsign.buildSelfSigned(buf, .{
        .common_name = "dc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ seed_byte, 0x02 },
        .key_pair = kp,
        .dns_names = &.{"dc.test"},
        .delegation_usage = delegation,
        .key_usage_digital_signature = true,
    });
    return .{ .der = der, .kp = kp };
}

test "armor3: [tls] groups reach every TLS 1.3 listener config; the default is the engine default" {
    if (comptime !(builtin.os.tag == .linux or builtin.os.tag == .openbsd)) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var leaf_buf: [1024]u8 = undefined;
    const leaf = try mintRehashTlsLeaf(&leaf_buf, 0xa1, "groups.test");
    const chain = [_][]const u8{leaf.der};
    const plain = initTlsPolicyTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .tls_cert_chain = &chain, .tls_signing_key = leaf.kp }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        plain.deinit();
        allocator.destroy(plain);
    }
    try std.testing.expectEqualSlices(supported_groups.NamedGroup, &tls_server.default_groups, plain.tls13Config(false).groups);
    const plain_no_client_cert = plain.tls13Config(false);
    try std.testing.expect(!plain_no_client_cert.request_client_cert);
    try std.testing.expect(!plain_no_client_cert.allow_mldsa_client_cert);
    const plain_client_cert = plain.tls13Config(true);
    try std.testing.expect(plain_client_cert.request_client_cert);
    try std.testing.expect(!plain_client_cert.allow_mldsa_client_cert);
    const groups = [_]supported_groups.NamedGroup{ .secp256r1, .x25519 };
    const tuned = initTlsPolicyTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .tls_cert_chain = &chain, .tls_signing_key = leaf.kp, .tls_groups = &groups }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        tuned.deinit();
        allocator.destroy(tuned);
    }
    try std.testing.expectEqualSlices(supported_groups.NamedGroup, &groups, tuned.tls13Config(true).groups);
    try std.testing.expectEqualSlices(supported_groups.NamedGroup, &groups, tuned.wsTls13Config().groups);

    const mldsa_enabled = initTlsPolicyTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_cert_chain = &chain,
        .tls_signing_key = leaf.kp,
        .tls_allow_mldsa_client_cert = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        mldsa_enabled.deinit();
        allocator.destroy(mldsa_enabled);
    }
    const enabled_no_client_cert = mldsa_enabled.tls13Config(false);
    try std.testing.expect(!enabled_no_client_cert.request_client_cert);
    try std.testing.expect(!enabled_no_client_cert.allow_mldsa_client_cert);
    const enabled_client_cert = mldsa_enabled.tls13Config(true);
    try std.testing.expect(enabled_client_cert.request_client_cert);
    try std.testing.expect(enabled_client_cert.allow_mldsa_client_cert);
    const enabled_ws = mldsa_enabled.wsTls13Config();
    try std.testing.expect(!enabled_ws.request_client_cert);
    try std.testing.expect(!enabled_ws.allow_mldsa_client_cert);
    // The engine accepts the configured order.
    var probe = try tls_server.Server.init(allocator, tuned.tls13Config(false));
    probe.deinit();
}

test "armor3: delegated credentials rotate from the serving leaf, retire safely and expose expiry" {
    if (comptime !(builtin.os.tag == .linux or builtin.os.tag == .openbsd)) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var leaf_buf: [1024]u8 = undefined;
    const leaf = try armor3DelegationLeaf(&leaf_buf, 0xa2, true);
    const chain = [_][]const u8{leaf.der};
    const server = initTlsPolicyTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_cert_chain = &chain,
        .tls_signing_key = leaf.kp,
        .crypto_io = std.testing.io,
        .tls_delegated_credentials = .{ .valid_seconds = 7200, .renew_before_seconds = 3600 },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    const now = @divFloor(platform.realtimeMillis(), 1000);
    try std.testing.expect(server.tls13Config(false).delegated_credential == null);
    try std.testing.expect(server.delegatedCredentialSecondsLeft(now) == null);

    server.maybeRotateDelegatedCredential(now);
    const first = server.dc_active orelse return error.TestUnexpectedResult;
    const served = server.tls13Config(false).delegated_credential orelse return error.TestUnexpectedResult;
    try std.testing.expect(served.wire.ptr == first.wire.ptr);
    const left = server.delegatedCredentialSecondsLeft(now).?;
    try std.testing.expect(left > 7000 and left <= 7200);
    // A handshake engine accepts the installed credential.
    var engine = try tls_server.Server.init(allocator, server.tls13Config(false));
    engine.deinit();
    // Not yet due: no re-mint.
    server.maybeRotateDelegatedCredential(now + 10);
    try std.testing.expect(server.dc_active.? == first);
    // Inside the renewal window: a fresh credential, the old one retired and
    // freed once no incomplete handshake borrows it.
    server.maybeRotateDelegatedCredential(now + 3700);
    try std.testing.expect(server.dc_active.? != first);
    try std.testing.expectEqual(@as(usize, 1), server.dc_retired.items.len);
    server.pruneRetiredDelegatedCredentials();
    try std.testing.expectEqual(@as(usize, 0), server.dc_retired.items.len);
    // An expired credential is never presented.
    try std.testing.expect(server.servableDelegatedCredential(server.dc_active.?.expiry_unix) == null);

    // The serving leaf changed (ACME renewal): the old credential stops
    // immediately and one bound to the new leaf is minted.
    var leaf2_buf: [1024]u8 = undefined;
    const leaf2 = try armor3DelegationLeaf(&leaf2_buf, 0xa3, true);
    const chain2 = [_][]const u8{leaf2.der};
    server.config.tls_cert_chain = &chain2;
    server.config.tls_signing_key = leaf2.kp;
    try std.testing.expect(server.tls13Config(false).delegated_credential == null);
    const before_change = server.dc_active.?;
    server.maybeRotateDelegatedCredential(now);
    try std.testing.expect(server.dc_active.? != before_change);
    try std.testing.expect(server.tls13Config(false).delegated_credential != null);
    var engine2 = try tls_server.Server.init(allocator, server.tls13Config(false));
    engine2.deinit();

    // A leaf without DelegationUsage: rotation logs once and stays off.
    var plain_buf: [1024]u8 = undefined;
    const plain = try armor3DelegationLeaf(&plain_buf, 0xa4, false);
    const chain3 = [_][]const u8{plain.der};
    server.config.tls_cert_chain = &chain3;
    server.config.tls_signing_key = plain.kp;
    server.maybeRotateDelegatedCredential(now);
    try std.testing.expect(server.dc_active == null);
    try std.testing.expect(server.dc_refused_digest != null);
    try std.testing.expect(server.tls13Config(false).delegated_credential == null);
    try std.testing.expect(server.delegatedCredentialSecondsLeft(now) == null);
    server.pruneRetiredDelegatedCredentials();
}

test "armor3: RFC 8737 tls-alpn-01 store reaches the implicit-TLS listener through startAcceptedTls and driveTls" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const tls_client = @import("../../crypto/tls_client.zig");
    const acme_challenge = @import("../../proto/acme_challenge.zig");
    var leaf_buf: [1024]u8 = undefined;
    const leaf = try mintRehashTlsLeaf(&leaf_buf, 0xa6, "irc.example.test");
    const chain = [_][]const u8{leaf.der};
    const server = initTlsPolicyTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_cert_chain = &chain,
        .tls_signing_key = leaf.kp,
        .max_clones_per_ip = 8,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    // The renewal Service's store, filled with a live challenge certificate.
    var store: acme_runner.TlsAlpn01Store = .{};
    var challenge_buf: [acme_challenge.max_tls_alpn01_cert_len]u8 = undefined;
    var minted = try acme_runner.mintTlsAlpn01(std.testing.io, &challenge_buf, "irc.example.test", "token.thumbprint", 1_735_689_600);
    defer ecdsa_p256.wipeKeyPair(&minted.key_pair);
    try store.put("irc.example.test", minted.der, minted.key_pair);

    const Admit = struct {
        fn one(srv: *Server, addr_byte: u8) !struct { id: client_model.ClientId, conn: *ConnState } {
            const id = try srv.rx().clients.alloc(ConnState.init(-1));
            const conn = srv.rx().clients.get(id).?;
            conn.token = try tokenFromId(id);
            conn.overflow_allocator = std.testing.allocator;
            conn.peer_addr = .{ .ipv4 = .{ 198, 51, 100, addr_byte } };
            if (!try srv.startAcceptedTls(id, conn, false)) return error.TestUnexpectedResult;
            return .{ .id = id, .conn = conn };
        }
        fn drop(srv: *Server, id: client_model.ClientId, conn: *ConnState) void {
            if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
            conn.send_overflow = .empty;
            srv.rollbackAcceptedTransport(id, conn);
        }
    };

    // Not wired (no tls-alpn-01 renewal): the listener has no store.
    {
        const admitted = try Admit.one(server, 60);
        defer Admit.drop(server, admitted.id, admitted.conn);
        try std.testing.expect(admitted.conn.tls.?.acme_store == null);
    }

    // Wired the way main.zig does on every platform.
    server.acme_tls_alpn01_store = &store;
    defer server.acme_tls_alpn01_store = null;
    {
        const admitted = try Admit.one(server, 61);
        defer Admit.drop(server, admitted.id, admitted.conn);
        const conn = admitted.conn;
        try std.testing.expect(conn.tls.?.acme_store == &store);
        var client = try tls_client.Client.init(allocator, .{ .server_name = "irc.example.test", .trust_anchors = &.{}, .alpn_protocols = &.{acme_challenge.acme_tls_alpn_protocol}, .grease = false });
        defer client.deinit();
        client.disableServerCertVerification();
        const ch = try client.start();
        defer allocator.free(ch);
        const backlog_before = sendq.wireBacklog(conn);
        try server.driveTls(admitted.id, conn, ch);
        // The validation flight carries the challenge certificate, selects
        // acme-tls/1 and never reaches IRC registration.
        try std.testing.expect(conn.tls.?.isAcmeTlsAlpn01());
        try std.testing.expectEqualStrings(acme_challenge.acme_tls_alpn_protocol, conn.tls.?.selectedAlpn().?);
        try std.testing.expectEqualSlices(u8, minted.der, conn.tls.?.engine.tls13.config.cert_chain[0]);
        try std.testing.expect(sendq.wireBacklog(conn) > backlog_before);
    }

    // An ordinary IRC hello to the same listener is untouched.
    {
        const admitted = try Admit.one(server, 62);
        defer Admit.drop(server, admitted.id, admitted.conn);
        const conn = admitted.conn;
        var client = try tls_client.Client.init(allocator, .{ .server_name = "irc.example.test", .trust_anchors = &chain, .alpn_protocols = &.{"irc"} });
        defer client.deinit();
        client.disableServerCertVerification();
        const ch = try client.start();
        defer allocator.free(ch);
        try server.driveTls(admitted.id, conn, ch);
        try std.testing.expect(!conn.tls.?.isAcmeTlsAlpn01());
        try std.testing.expectEqualSlices(u8, leaf.der, conn.tls.?.engine.tls13.config.cert_chain[0]);
        try std.testing.expect(!conn.closing);
    }
}

test "armor3: a clock behind the leaf notBefore retries delegated-credential rotation instead of refusing the leaf" {
    if (comptime !(builtin.os.tag == .linux or builtin.os.tag == .openbsd)) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var leaf_buf: [1024]u8 = undefined;
    const leaf = try armor3DelegationLeaf(&leaf_buf, 0xa5, true);
    const chain = [_][]const u8{leaf.der};
    const server = initTlsPolicyTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_cert_chain = &chain,
        .tls_signing_key = leaf.kp,
        .crypto_io = std.testing.io,
        .tls_delegated_credentials = .{ .valid_seconds = 7200, .renew_before_seconds = 3600 },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    // The leaf's notBefore is 1_704_067_200 (armor3DelegationLeaf).
    const behind: i64 = 1_704_067_200 - 1000;
    server.maybeRotateDelegatedCredential(behind);
    try std.testing.expect(server.dc_active == null);
    try std.testing.expect(server.dc_refused_digest == null);
    try std.testing.expectEqual(behind + 60, server.dc_retry_after_unix);
    // Inside the back-off window nothing is attempted.
    server.maybeRotateDelegatedCredential(behind + 30);
    try std.testing.expect(server.dc_active == null);
    // Once the clock is corrected the same leaf gets a credential.
    const now = @divFloor(platform.realtimeMillis(), 1000);
    server.maybeRotateDelegatedCredential(now);
    try std.testing.expect(server.dc_active != null);
    try std.testing.expect(server.tls13Config(false).delegated_credential != null);
    server.pruneRetiredDelegatedCredentials();
}

test "armor3: TLS 1.2 RFC 9266 channel binding rides the tls_session row and is restored on adopt" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    const pair = try DaemonOutputTestPair.createSuite(.tls12, null);
    defer pair.destroy();
    const server = try createTestServer(a, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_cert_chain = &pair.chain13,
        .tls_signing_key = pair.tls.cfg13.signing_key,
        .tls12_cert_chain = &pair.chain12,
        .tls12_signing_key = pair.tls.cfg12.?.ecdsa_p256_signing_key,
    });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const sockets = try sameIPTestSocketPair();
    defer closeFd(sockets[1]);
    try os_runtime.setNonblocking(sockets[0]);
    const id = try addTestLocalClient(server, "Tls12Owner", null);
    const conn = server.rx().clients.get(id).?;
    conn.session.restore(.{ .nick = "Tls12Owner", .username = "owner", .realname = "TLS12 owner" });
    conn.test_sendq_capture = true;
    const owned = try a.create(tls_conn.TlsConn);
    owned.* = pair.tls;
    pair.tls = tls_conn.TlsConn.initDual(a, pair.tls.cfg13, pair.tls.cfg12.?);
    conn.fd = sockets[0];
    conn.tls = owned;
    conn.is_tls = true;

    // The live path derives the binding once the handshake is done.
    try server.driveTls(id, conn, &.{});
    const binding = conn.session.tls_exporter orelse return error.TestUnexpectedResult;
    var client_binding: [32]u8 = undefined;
    try pair.client.tls12.channelBindingTlsExporter(&client_binding);
    try std.testing.expectEqualSlices(u8, &client_binding, &binding);

    var capture = try conn.tls.?.prepareCapture(a, .{
        .fd = conn.fd,
        .tx_offloaded = false,
        .rx_offloaded = false,
        .wire_chunks = &.{},
        .deferred_plain = &.{},
        .deferred_ciphertext_charge = 0,
        .control_charge = 0,
        .queue_cap = conn.sendq_cap,
        .kernel_tx_prefix_remaining = 0,
    });
    defer capture.deinit();
    const row = Server.tlsCaptureSnapshot(conn, &capture);
    try std.testing.expectEqualSlices(u8, &binding, &row.tls12_channel_binding.?);
    const wire = try tls_snapshot.encode(a, row);
    defer a.free(wire);
    const decoded = try tls_snapshot.decode(wire, tls_snapshot.schema_version);

    const successor = try createTestServer(a, server.config);
    defer {
        successor.deinit();
        a.destroy(successor);
    }
    server_mod.current_reactor = &successor.reactors[0];
    var client = conn.session.snapshot();
    client.fd = conn.fd;
    client.was_secured = true;
    try std.testing.expect(successor.adoptInheritedClient(client, decoded, null, false));
    conn.fd = -1;
    var it = successor.reactors[0].clients.iterator();
    const adopted = it.next().?.value;
    try std.testing.expectEqualSlices(u8, &binding, &adopted.session.tls_exporter.?);
    // The resumed 1.2 engine itself cannot re-derive it.
    var scratch: [32]u8 = undefined;
    try std.testing.expectError(error.BadState, adopted.tls.?.channelBindingTlsExporter(&scratch));
}

/// Helix rollback fixture: one registered TLS 1.2 (EMS) client whose live
/// path has derived the RFC 9266 binding, on a real TCP socket so kTLS can be
/// attached. `exe_path` lets a test pin a fake probe target.
const HelixRollbackTls12Fixture = struct {
    server: *Server,
    pair: *DaemonOutputTestPair,
    id: client_model.ClientId,
    peer_fd: i32,
    binding: [32]u8,

    fn create(exe_path: ?[]const u8) !HelixRollbackTls12Fixture {
        if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
        const a = std.testing.allocator;
        const pair = try DaemonOutputTestPair.createSuite(.tls12, null);
        errdefer pair.destroy();
        const server = try createTestServer(a, .{
            .host = "127.0.0.1",
            .port = 0,
            .crypto_io = std.testing.io,
            .exe_path = exe_path,
            .tls_cert_chain = &pair.chain13,
            .tls_signing_key = pair.tls.cfg13.signing_key,
            .tls12_cert_chain = &pair.chain12,
            .tls12_signing_key = pair.tls.cfg12.?.ecdsa_p256_signing_key,
        });
        errdefer {
            server.deinit();
            a.destroy(server);
        }
        server_mod.current_reactor = &server.reactors[0];
        const peer = try connectLoopback(try server.boundPort());
        errdefer closeFd(peer);
        var ready = [_]posix.pollfd{.{ .fd = server.reactors[0].listener_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
        const accepted = linux.accept4(server.reactors[0].listener_fd, null, null, linux.SOCK.CLOEXEC);
        if (posix.errno(accepted) != .SUCCESS) return error.TestUnexpectedResult;
        const fd: i32 = @intCast(accepted);
        errdefer closeFd(fd);
        try os_runtime.setNonblocking(fd);
        const id = try addTestLocalClient(server, "Tls12Rollback", null);
        const conn = server.rx().clients.get(id).?;
        conn.session.restore(.{ .nick = "Tls12Rollback", .username = "owner", .realname = "TLS12 rollback" });
        conn.session.registration.registered = true;
        conn.test_sendq_capture = true;
        const owned = try a.create(tls_conn.TlsConn);
        owned.* = pair.tls;
        pair.tls = tls_conn.TlsConn.initDual(a, pair.tls.cfg13, pair.tls.cfg12.?);
        conn.fd = fd;
        conn.tls = owned;
        conn.is_tls = true;
        // The live path derives the binding once the handshake is done.
        try server.driveTls(id, conn, &.{});
        const binding = conn.session.tls_exporter orelse return error.TestUnexpectedResult;
        return .{ .server = server, .pair = pair, .id = id, .peer_fd = peer, .binding = binding };
    }

    fn connection(self: *HelixRollbackTls12Fixture) *ConnState {
        return self.server.reactors[0].clients.get(self.id).?;
    }

    fn deinit(self: *HelixRollbackTls12Fixture) void {
        self.server.deinit();
        std.testing.allocator.destroy(self.server);
        closeFd(self.peer_fd);
        self.pair.destroy();
    }
};

const HelixRollbackSeal = struct {
    pieces: std.ArrayList(helix_live.StatePiece) = .empty,
    blobs: std.ArrayList([]u8) = .empty,
    fds: [1]linux.fd_t = undefined,
    fd_count: usize = 0,
    counts: Server.SealCounts = .{},

    fn run(self: *HelixRollbackSeal, server: *Server) void {
        server.sealShardClients(&server.reactors[0], &self.pieces, &self.blobs, &self.fds, &self.fd_count, &self.counts);
    }

    fn tlsPiece(self: *const HelixRollbackSeal) ?helix_live.StatePiece {
        for (self.pieces.items) |piece| if (piece.kind == .tls_session) return piece;
        return null;
    }

    fn deinit(self: *HelixRollbackSeal) void {
        const a = std.testing.allocator;
        self.pieces.deinit(a);
        for (self.blobs.items) |blob| a.free(blob);
        self.blobs.deinit(a);
    }
};

/// 0.10.4 (e202c6cf) adopts `.tls_session` only when
/// `negotiate({3,3,3}, header) == header.version` and then decodes that exact
/// version (server.zig ~45034-45047 at that commit).
fn release_0_10_4_adoptsTlsSession(piece: helix_live.StatePiece) bool {
    var deployed = helix_capsule.descriptor(.tls_session);
    deployed.current_version = 3;
    deployed.min_supported = 3;
    deployed.max_supported = 3;
    const header = helix_live.pieceHeader(piece);
    const negotiated = helix_capsule.negotiate(deployed, header) catch return false;
    if (negotiated != header.version) return false;
    // Its handoff-relations pass additionally requires the canonical header.
    var canonical = helix_capsule.Header.init(.tls_session);
    canonical.version = 3;
    canonical.min_supported = 3;
    canonical.max_supported = 3;
    if (!std.meta.eql(canonical, header)) return false;
    const row = tls_snapshot.decode(piece.bytes, 3) catch return false;
    return tls_snapshot.representableAsV3(row);
}

test "Helix UPGRADE: a target config with enable_tls12 = false refuses the seal while a TLS 1.2 session is attached" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var fixture = try HelixRollbackTls12Fixture.create(null);
    defer fixture.deinit();
    fixture.server.helix_target_state_caps = .current;
    fixture.server.helix_target_tls12_disabled = true;
    {
        var seal: HelixRollbackSeal = .{};
        defer seal.deinit();
        seal.run(fixture.server);
        try std.testing.expectEqual(@as(usize, 1), seal.counts.tls12_disabled_refused);
        try std.testing.expect(seal.tlsPiece() == null);
    }
    try std.testing.expect(setCloexec(fixture.connection().fd, true));
    fixture.server.helix_target_tls12_disabled = false;
    var seal: HelixRollbackSeal = .{};
    defer seal.deinit();
    seal.run(fixture.server);
    try std.testing.expectEqual(@as(usize, 0), seal.counts.tls12_disabled_refused);
    try std.testing.expect(seal.tlsPiece() != null);
}

test "Helix rollback: a target without tls-session-v4 gets exact v3 TLS 1.2 rows; a current target keeps v4" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try HelixRollbackTls12Fixture.create(null);
    defer fixture.deinit();
    const conn = fixture.connection();

    // (c) Target advertises tls-session-v4: the binding rides a v4 row, which
    // 0.10.4 would reject (the confirmed rollback hazard).
    fixture.server.helix_target_state_caps = .current;
    {
        var seal: HelixRollbackSeal = .{};
        defer seal.deinit();
        seal.run(fixture.server);
        try std.testing.expectEqual(@as(usize, 1), seal.counts.clients_expected);
        try std.testing.expectEqual(@as(usize, 1), seal.counts.clients);
        try std.testing.expectEqual(@as(usize, 0), seal.counts.tls_rollback_downgraded);
        const piece = seal.tlsPiece() orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u16, 4), helix_live.pieceHeader(piece).version);
        const row = try tls_snapshot.decode(piece.bytes, 4);
        try std.testing.expectEqualSlices(u8, &fixture.binding, &row.tls12_channel_binding.?);
        try std.testing.expect(!release_0_10_4_adoptsTlsSession(piece));
    }
    try std.testing.expect(setCloexec(conn.fd, true));

    // (a) 0.10.4-class target: only the binding is v4 data, so the row is the
    // exact v3 form, adopted by a [3,3] reader and by this binary.
    fixture.server.helix_target_state_caps = .legacy;
    var seal: HelixRollbackSeal = .{};
    defer seal.deinit();
    seal.run(fixture.server);
    try std.testing.expectEqual(@as(usize, 1), seal.counts.clients);
    try std.testing.expectEqual(@as(usize, 1), seal.counts.tls_rollback_downgraded);
    try std.testing.expectEqual(@as(usize, 0), seal.counts.tls_rollback_refused);
    const piece = seal.tlsPiece() orelse return error.TestUnexpectedResult;
    try std.testing.expect(release_0_10_4_adoptsTlsSession(piece));
    const header = helix_live.pieceHeader(piece);
    try std.testing.expectEqual(@as(u16, 3), try helix_capsule.negotiate(helix_capsule.descriptor(.tls_session), header));
    const row = try tls_snapshot.decode(piece.bytes, header.version);
    try std.testing.expect(row.tls12_channel_binding == null);
    // The predecessor's own live binding is untouched (refusal stays lossless).
    try std.testing.expectEqualSlices(u8, &fixture.binding, &conn.session.tls_exporter.?);

    // (d) The v3 row a 0.10.4 predecessor writes is adopted by this binary.
    const successor = try createTestServer(a, fixture.server.config);
    defer {
        successor.deinit();
        a.destroy(successor);
    }
    server_mod.current_reactor = &successor.reactors[0];
    var client = conn.session.snapshot();
    client.fd = conn.fd;
    client.was_secured = true;
    try std.testing.expect(successor.adoptInheritedClient(client, row, null, false));
    conn.fd = -1; // the successor now owns the descriptor
    var it = successor.reactors[0].clients.iterator();
    const adopted = it.next().?.value;
    try std.testing.expect(adopted.tls != null);
    // No binding was carried, so -PLUS is simply not offered on it.
    try std.testing.expect(adopted.session.tls_exporter == null);
    server_mod.current_reactor = &fixture.server.reactors[0];
}

/// A tiny static x86-64 ELF whose only behaviour is write(stdout, reply) and
/// exit(0): a stand-in Helix probe target that stays executable through the
/// probe's pinned `/proc/self/fd` path.
fn writeProbeReplyElfForTest(dir: std.Io.Dir, name: []const u8, comptime reply: []const u8) !void {
    var image: [161 + reply.len]u8 = @splat(0);
    @memcpy(image[0..7], "\x7fELF\x02\x01\x01");
    std.mem.writeInt(u16, image[16..18], 2, .little); // ET_EXEC
    std.mem.writeInt(u16, image[18..20], 62, .little); // EM_X86_64
    std.mem.writeInt(u32, image[20..24], 1, .little);
    std.mem.writeInt(u64, image[24..32], 0x400080, .little);
    std.mem.writeInt(u64, image[32..40], 64, .little);
    std.mem.writeInt(u16, image[52..54], 64, .little);
    std.mem.writeInt(u16, image[54..56], 56, .little);
    std.mem.writeInt(u16, image[56..58], 1, .little);
    std.mem.writeInt(u32, image[64..68], 1, .little); // PT_LOAD
    std.mem.writeInt(u32, image[68..72], 5, .little); // read + execute
    std.mem.writeInt(u64, image[80..88], 0x400000, .little);
    std.mem.writeInt(u64, image[88..96], 0x400000, .little);
    std.mem.writeInt(u64, image[96..104], image.len, .little);
    std.mem.writeInt(u64, image[104..112], image.len, .little);
    std.mem.writeInt(u64, image[112..120], 4096, .little);
    @memcpy(image[128..161], &[_]u8{
        0xb8, 1, 0, 0, 0, // mov eax, SYS_write
        0xbf, 1, 0, 0, 0, // mov edi, stdout
        0x48, 0x8d, 0x35, 16, 0, 0, 0, // lea rsi, [rip + reply]
        0xba, 0, 0, 0, 0, // mov edx, reply length
        0x0f, 0x05, // syscall
        0xb8, 60, 0, 0, 0, // mov eax, SYS_exit
        0x31, 0xff, // xor edi, edi
        0x0f, 0x05, // syscall
    });
    std.mem.writeInt(u32, image[146..150], reply.len, .little);
    @memcpy(image[161..], reply);
    try dir.writeFile(std.testing.io, .{ .sub_path = name, .data = &image, .flags = .{ .permissions = .executable_file } });
}

/// Frozen 0.10.4 probe answer (base line only; boot-policy line on Linux).
const release_0_10_4_probe_reply = helix_live.upgrade_capability_token ++ "\n" ++ helix_live.boot_policy_capability_token ++ "\n";

test "Helix rollback: UPGRADE to a 0.10.4 target refuses before exec on a kTLS TLS 1.2 session, connection intact" {
    if (comptime builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeProbeReplyElfForTest(tmp.dir, "onyx-0.10.4", release_0_10_4_probe_reply);
    var path_buf: [256]u8 = undefined;
    const old_path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/onyx-0.10.4", .{tmp.sub_path});
    const probe = try std.process.run(alloc, std.testing.io, .{ .argv = &.{ old_path, helix_live.upgrade_capability_arg } });
    defer alloc.free(probe.stdout);
    defer alloc.free(probe.stderr);
    try std.testing.expectEqualStrings(release_0_10_4_probe_reply, probe.stdout);
    // The 0.10.4 base line still satisfies the exact probe ...
    try std.testing.expect(helix_live.hasUpgradeCapabilityLine(probe.stdout));
    // ... but it advertises no rolling state capability.
    try std.testing.expectEqual(helix_live.TargetStateCaps.legacy, helix_live.TargetStateCaps.fromOutput(probe.stdout));

    var fixture = try HelixRollbackTls12Fixture.create(old_path);
    defer fixture.deinit();
    const conn = fixture.connection();
    conn.tls.?.enableKtlsTx(conn.fd) catch return error.SkipZigTest;
    conn.tls_tx_offloaded = true;

    // The real probe pins the target and records it as a rollback image.
    const pinned = try fixture.server.openCompatibleUpgradeTarget(old_path);
    closeFd(pinned);
    try std.testing.expectEqual(helix_live.TargetStateCaps.legacy, fixture.server.helix_target_state_caps);

    // Seal level: the offloaded row has no v3 form, so the cut is incomplete.
    {
        var seal: HelixRollbackSeal = .{};
        defer seal.deinit();
        seal.run(fixture.server);
        try std.testing.expectEqual(@as(usize, 1), seal.counts.clients_expected);
        try std.testing.expectEqual(@as(usize, 0), seal.counts.clients);
        try std.testing.expectEqual(@as(usize, 1), seal.counts.tls_rollback_refused);
        try std.testing.expectEqual(@as(usize, 0), seal.fd_count);
        try std.testing.expect(seal.tlsPiece() == null);
    }
    // The same row against a current target still seals as v4.
    fixture.server.helix_target_state_caps = .current;
    {
        var seal: HelixRollbackSeal = .{};
        defer seal.deinit();
        seal.run(fixture.server);
        try std.testing.expectEqual(@as(usize, 1), seal.counts.clients);
        const piece = seal.tlsPiece() orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u16, 4), helix_live.pieceHeader(piece).version);
        try std.testing.expect((try tls_snapshot.decode(piece.bytes, 4)).tx_offloaded);
    }
    try std.testing.expect(setCloexec(conn.fd, true));

    // Full production path: probe -> quiesce -> seal -> refusal, never exec.
    const listener_fd = fixture.server.reactors[0].listener_fd;
    try std.testing.expect(setCloexec(listener_fd, true));
    // Reset so the post-condition proves performUpgrade's own probe passed
    // and re-learned the legacy target: the refusal then comes from the seal
    // (no WebTransport listener here), never from the probe.
    fixture.server.helix_target_state_caps = .current;
    try std.testing.expectError(error.UpgradeTargetIncompatible, fixture.server.performUpgrade(.signal));
    try std.testing.expectEqual(helix_live.TargetStateCaps.legacy, fixture.server.helix_target_state_caps);
    const client_flags = linux.fcntl(conn.fd, posix.F.GETFD, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(client_flags));
    try std.testing.expect((client_flags & posix.FD_CLOEXEC) != 0);
    try std.testing.expect((linux.fcntl(listener_fd, posix.F.GETFD, 0) & posix.FD_CLOEXEC) != 0);
    try std.testing.expectEqual(@as(usize, 1), fixture.server.reactors[0].clients.len());
    try std.testing.expect(fixture.connection() == conn and !conn.closing and conn.tls_tx_offloaded);
    try std.testing.expectEqualSlices(u8, &fixture.binding, &conn.session.tls_exporter.?);
}

test "armor3: TLS ticket keys are per node, so a foreign node's ticket never resumes or replays 0-RTT" {
    if (comptime !(builtin.os.tag == .linux or builtin.os.tag == .openbsd)) return error.SkipZigTest;
    const tls_client = @import("../../crypto/tls_client.zig");
    const allocator = std.testing.allocator;
    var leaf_buf: [1024]u8 = undefined;
    const leaf = try mintRehashTlsLeaf(&leaf_buf, 0xa5, "irc.test");
    const chain = [_][]const u8{leaf.der};
    const cfg: Config = .{ .host = "127.0.0.1", .port = 0, .tls_cert_chain = &chain, .tls_signing_key = leaf.kp, .tls_enable_resumption = true, .tls_early_data_max_size = 4096 };
    const node_a = initTlsPolicyTestServer(allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        node_a.deinit();
        allocator.destroy(node_a);
    }
    const node_b = try initTlsPolicyTestServer(allocator, cfg);
    defer {
        node_b.deinit();
        allocator.destroy(node_b);
    }
    // Each process draws its own random key; nothing in the mesh shares it.
    try std.testing.expect(!std.mem.eql(u8, &node_a.tls_ticket_key, &node_b.tls_ticket_key));

    var issuing = try tls_conn.TlsConn.init(allocator, node_a.tls13Config(false));
    defer issuing.deinit();
    var first = try tls_client.Client.init(allocator, .{ .server_name = "irc.test", .trust_anchors = &chain });
    defer first.deinit();
    const ch = try first.start();
    defer allocator.free(ch);
    const flight = try issuing.onInbound(ch);
    const fin = switch (try first.feed(flight.handshake_bytes)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer allocator.free(fin);
    const nst = try issuing.onInbound(fin);
    try std.testing.expectEqual(tls_client.AppRead.control, try first.decryptApp(nst.handshake_bytes));
    const ticket = first.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer allocator.free(ticket);

    // Node B: the ticket does not decrypt, so the handshake is a full one and
    // the 0-RTT flight is rejected (RFC 8446 §4.2.10, §8).
    var foreign = try tls_client.Client.init(allocator, .{ .server_name = "irc.test", .trust_anchors = &chain });
    defer foreign.deinit();
    try foreign.setSessionTicket(ticket, 1000);
    try foreign.setEarlyData("EARLY replay");
    const foreign_hello = try foreign.start();
    defer allocator.free(foreign_hello);
    var at_b = try tls_conn.TlsConn.init(allocator, node_b.tls13Config(false));
    defer at_b.deinit();
    const b_flight = try at_b.onInbound(foreign_hello);
    try std.testing.expect(b_flight.handshake_bytes.len != 0);
    try std.testing.expect(!at_b.engine.tls13.acceptedSessionTicket());
    try std.testing.expect(!at_b.engine.tls13.earlyDataAccepted());

    // Node A (the issuer) does resume the same hello.
    var at_a = try tls_conn.TlsConn.init(allocator, node_a.tls13Config(false));
    defer at_a.deinit();
    _ = try at_a.onInbound(foreign_hello);
    try std.testing.expect(at_a.engine.tls13.acceptedSessionTicket());
}

test "armor3: TLS metrics expose kTLS 1.2, delegated credential expiry and QUIC counters" {
    if (comptime !(builtin.os.tag == .linux or builtin.os.tag == .openbsd)) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var leaf_buf: [1024]u8 = undefined;
    const leaf = try mintRehashTlsLeaf(&leaf_buf, 0xa6, "metrics.test");
    const chain = [_][]const u8{leaf.der};
    const server = initTlsPolicyTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .tls_cert_chain = &chain, .tls_signing_key = leaf.kp }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    _ = server.tls_ktls12_active.fetchAdd(2, .monotonic);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try server.writeTlsPrometheus(allocator, &out, @divFloor(platform.realtimeMillis(), 1000));
    try std.testing.expect(std.mem.indexOf(u8, out.items, "onyx_tls_ktls12_active 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "onyx_tls_delegated_credential_expiry_seconds 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "# TYPE onyx_quic_resumptions_total counter\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "onyx_quic_early_data_accepted_total ") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "onyx_quic_early_data_rejected_total ") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "onyx_quic_stateless_resets_sent_total ") != null);
    _ = server.tls_ktls12_active.fetchSub(2, .monotonic);
}

/// Helix adoption fixture: one registered TLS client (1.3 or 1.2) on a real
/// loopback TCP socket, so kTLS can be attached when the kernel supports it.
const HelixAdoptTlsFixture = struct {
    server: *Server,
    pair: *DaemonOutputTestPair,
    id: client_model.ClientId,
    peer_fd: i32,

    fn create(version: tls_conn.Version) !HelixAdoptTlsFixture {
        if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
        const a = std.testing.allocator;
        const pair = try DaemonOutputTestPair.create(version);
        errdefer pair.destroy();
        const server = switch (version) {
            .tls13 => try createTestServer(a, .{
                .host = "127.0.0.1",
                .port = 0,
                .crypto_io = std.testing.io,
                .tls_cert_chain = &pair.chain13,
                .tls_signing_key = pair.tls.cfg13.signing_key,
            }),
            .tls12 => try createTestServer(a, .{
                .host = "127.0.0.1",
                .port = 0,
                .crypto_io = std.testing.io,
                .tls_cert_chain = &pair.chain13,
                .tls_signing_key = pair.tls.cfg13.signing_key,
                .tls12_cert_chain = &pair.chain12,
                .tls12_signing_key = pair.tls.cfg12.?.ecdsa_p256_signing_key,
            }),
        };
        errdefer {
            server.deinit();
            a.destroy(server);
        }
        server.helix_target_state_caps = .current;
        server_mod.current_reactor = &server.reactors[0];
        const peer = try connectLoopback(try server.boundPort());
        errdefer closeFd(peer);
        var ready = [_]posix.pollfd{.{ .fd = server.reactors[0].listener_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
        const accepted = linux.accept4(server.reactors[0].listener_fd, null, null, linux.SOCK.CLOEXEC);
        if (posix.errno(accepted) != .SUCCESS) return error.TestUnexpectedResult;
        const fd: i32 = @intCast(accepted);
        errdefer closeFd(fd);
        try os_runtime.setNonblocking(fd);
        const id = try addTestLocalClient(server, "Ariadne", null);
        const conn = server.rx().clients.get(id).?;
        conn.session.restore(.{ .nick = "Ariadne", .username = "ariadne", .realname = "Helix guest" });
        conn.session.registration.registered = true;
        conn.test_sendq_capture = true;
        const owned = try a.create(tls_conn.TlsConn);
        owned.* = pair.tls;
        pair.tls = switch (version) {
            .tls13 => try tls_conn.TlsConn.init(a, pair.tls.cfg13),
            .tls12 => tls_conn.TlsConn.initDual(a, pair.tls.cfg13, pair.tls.cfg12.?),
        };
        conn.fd = fd;
        conn.tls = owned;
        conn.is_tls = true;
        try server.driveTls(id, conn, &.{});
        return .{ .server = server, .pair = pair, .id = id, .peer_fd = peer };
    }

    fn connection(self: *HelixAdoptTlsFixture) *ConnState {
        return self.server.reactors[0].clients.get(self.id).?;
    }

    /// Attach kTLS TX+RX like `[tls] ktls = "txrx"`; false when unsupported.
    fn offload(self: *HelixAdoptTlsFixture) bool {
        if (!ktls.probeUlpSupport()) return false;
        const conn = self.connection();
        conn.tls.?.enableKtlsTx(conn.fd) catch return false;
        conn.tls_tx_offloaded = true;
        conn.tls.?.enableKtlsRx(conn.fd) catch return false;
        conn.tls_rx_offloaded = true;
        return true;
    }

    fn deinit(self: *HelixAdoptTlsFixture) void {
        self.server.deinit();
        std.testing.allocator.destroy(self.server);
        closeFd(self.peer_fd);
        self.pair.destroy();
    }
};

const HelixAdoptOutcome = struct {
    sealed: usize,
    expected: usize,
    adopted: bool,
    reason: Server.AdoptReject,
    guest_serial: u64 = 0,
    sendq_cap: usize = 0,
    backlog: u64 = 0,
};

/// Real predecessor seal -> exact successor adoption of the fixture client.
/// On success the successor owns the descriptor (the predecessor's is cleared).
fn helixSealThenAdoptForTest(fixture: *HelixAdoptTlsFixture) !HelixAdoptOutcome {
    const a = std.testing.allocator;
    const conn = fixture.connection();
    var seal: HelixRollbackSeal = .{};
    defer seal.deinit();
    seal.run(fixture.server);
    var outcome: HelixAdoptOutcome = .{ .sealed = seal.counts.clients, .expected = seal.counts.clients_expected, .adopted = false, .reason = .none };
    // A refused seal keeps the live connection exactly as it was.
    try std.testing.expect(setCloexec(conn.fd, true));
    if (seal.counts.clients != 1) return outcome;
    var client_piece: ?helix_live.StatePiece = null;
    for (seal.pieces.items) |piece| if (piece.kind == .clients) {
        client_piece = piece;
    };
    const tls_piece = seal.tlsPiece() orelse return error.TestUnexpectedResult;
    const snap = try session_snapshot.decodeCurrent((client_piece orelse return error.TestUnexpectedResult).bytes);
    const row = try tls_snapshot.decode(tls_piece.bytes, helix_live.pieceHeader(tls_piece).version);
    const successor = try createTestServer(a, fixture.server.config);
    defer {
        successor.deinit();
        a.destroy(successor);
    }
    server_mod.current_reactor = &successor.reactors[0];
    defer server_mod.current_reactor = &fixture.server.reactors[0];
    outcome.adopted = successor.adoptInheritedClient(snap, row, null, false);
    outcome.reason = successor.adopt_reject;
    outcome.guest_serial = successor.guest_serial;
    if (outcome.adopted) {
        conn.fd = -1; // the successor owns (and closes) the descriptor now
        var it = successor.reactors[0].clients.iterator();
        const adopted = it.next().?.value;
        try std.testing.expect(adopted.tls != null);
        outcome.sendq_cap = adopted.sendq_cap;
        outcome.backlog = sendq.backlog(adopted);
        // A published incarnation is kept; an unpublished one is dropped so
        // the first publish reserves a fresh (durable) id.
        const relation = Server.inheritedGuestRelation(snap.guest_incarnation, snap.guest_revision, snap.guest_claim_revision, snap.guest_claim_hlc, snap.account, snap.nick);
        if (relation == .published)
            try std.testing.expectEqualSlices(u8, &snap.guest_incarnation, &adopted.guest_id)
        else
            try std.testing.expect(std.mem.allEqual(u8, &adopted.guest_id, 0));
    }
    return outcome;
}

fn helixUnpublishedGuestAdoptCase(version: tls_conn.Version, offload: bool) !void {
    defer server_mod.current_reactor = null;
    var fixture = try HelixAdoptTlsFixture.create(version);
    defer fixture.deinit();
    if (offload and !fixture.offload()) return error.SkipZigTest;
    // 0.11.0 publishOrdinaryGuest committed the incarnation before admission
    // and returned early (colliding retained quit record, or an unencodable
    // presence field): guest id set, every presence metadata field zero.
    const conn = fixture.connection();
    conn.guest_id = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 4 });
    conn.guest_revision = 0;
    conn.guest_claim_revision = 0;
    conn.guest_claim_hlc = 0;
    const outcome = try helixSealThenAdoptForTest(&fixture);
    try std.testing.expectEqual(@as(usize, 1), outcome.expected);
    try std.testing.expectEqual(@as(usize, 1), outcome.sealed);
    try std.testing.expectEqual(Server.AdoptReject.none, outcome.reason);
    try std.testing.expect(outcome.adopted);
    // The successor never re-issues the carried incarnation to a new guest.
    try std.testing.expect(outcome.guest_serial >= 4);
}

test "Helix adopt: TLS 1.3 guest with an unpublished incarnation is adopted" {
    try helixUnpublishedGuestAdoptCase(.tls13, false);
}

test "Helix adopt: TLS 1.3 kTLS txrx guest with an unpublished incarnation is adopted" {
    try helixUnpublishedGuestAdoptCase(.tls13, true);
}

test "Helix adopt: TLS 1.2 kTLS txrx guest with an unpublished incarnation is adopted" {
    try helixUnpublishedGuestAdoptCase(.tls12, true);
}

test "Helix adopt: predecessor refuses the seal for a guest the successor would reject, connection intact" {
    defer server_mod.current_reactor = null;
    var fixture = try HelixAdoptTlsFixture.create(.tls13);
    defer fixture.deinit();
    const conn = fixture.connection();
    // Partial guest metadata: inadmissible on the successor (guest_relation).
    conn.guest_id = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 9 });
    conn.guest_revision = 5;
    conn.guest_claim_revision = 0;
    conn.guest_claim_hlc = 0;
    const outcome = try helixSealThenAdoptForTest(&fixture);
    try std.testing.expectEqual(@as(usize, 1), outcome.expected);
    try std.testing.expectEqual(@as(usize, 0), outcome.sealed);
    try std.testing.expect(!outcome.adopted);
    // Refusal is lossless: the live client keeps its socket and TLS engine.
    try std.testing.expect(conn.fd >= 0 and conn.tls != null);
    try std.testing.expectEqual(@as(usize, 1), fixture.server.reactors[0].clients.len());
    // And the successor's own check names the same invariant.
    var snap = conn.session.snapshot();
    snap.fd = conn.fd;
    snap.guest_incarnation = conn.guest_id;
    snap.guest_revision = conn.guest_revision;
    try std.testing.expectEqual(Server.InheritedGuestRelation.invalid, Server.inheritedGuestRelation(snap.guest_incarnation, snap.guest_revision, snap.guest_claim_revision, snap.guest_claim_hlc, snap.account, snap.nick));
    const successor = try createTestServer(std.testing.allocator, fixture.server.config);
    defer {
        successor.deinit();
        std.testing.allocator.destroy(successor);
    }
    server_mod.current_reactor = &successor.reactors[0];
    try std.testing.expect(!successor.adoptInheritedClient(snap, null, null, false));
    try std.testing.expectEqual(Server.AdoptReject.guest_relation, successor.adopt_reject);
}

test "Helix adopt: a TLS-matched connection class keeps its flood guard and SendQ cap across adoption" {
    defer server_mod.current_reactor = null;
    var builder = conn_class.Builder.init(std.testing.allocator);
    try builder.add(.{
        .name = "tlsonly",
        .policy = .{ .sendq = 4 << 20, .flood_lines = 50, .flood_window_ms = 10_000 },
        .tls_only = true,
    });
    var registry = try builder.finish();
    defer registry.deinit();
    var fixture = try HelixAdoptTlsFixture.create(.tls13);
    defer fixture.deinit();
    fixture.server.config.class_registry = registry;
    defer fixture.server.config.class_registry = null;
    const conn = fixture.connection();
    fixture.server.assignConnClass(conn);
    try std.testing.expectEqual(@as(usize, 4 << 20), conn.sendq_cap);
    try std.testing.expect(conn.flood_guard != null);
    _ = conn.flood_guard.?.classifyRaw(fixture.server.nowMs(), "PRIVMSG #room :hello\r\n");
    const outcome = try helixSealThenAdoptForTest(&fixture);
    try std.testing.expectEqual(@as(usize, 1), outcome.sealed);
    try std.testing.expectEqual(Server.AdoptReject.none, outcome.reason);
    try std.testing.expect(outcome.adopted);
}

const GuestPublishFixtureForTest = struct {
    server: *Server,
    identity: *node_identity.NodeIdentity,

    fn create() !@This() {
        const a = std.testing.allocator;
        const identity = try a.create(node_identity.NodeIdentity);
        errdefer a.destroy(identity);
        identity.* = try node_identity.fromSeed(@splat(0xA7), "guest-publish-test");
        errdefer identity.deinit();
        const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .node_identity = identity, .node_id = identity.shortId(), .crypto_io = std.testing.io });
        server_mod.current_reactor = &server.reactors[0];
        return .{ .server = server, .identity = identity };
    }

    fn guest(self: *@This(), nick: []const u8, realname: []const u8) !*ConnState {
        const id = try addTestLocalClient(self.server, nick, null);
        const conn = self.server.connFor(id).?;
        conn.session.restore(.{ .nick = nick, .username = "guest", .realname = realname });
        conn.session.registration.registered = true;
        return conn;
    }

    /// Admit a record under this node's origin, as an earlier incarnation of
    /// the process (or a peer replay) would have left it retained.
    fn retain(self: *@This(), counter: u64, operation: mesh_presence_v2.Operation, nick: []const u8) !void {
        return self.retainAt(counter, operation, nick, 2, 1, 1);
    }

    fn retainAt(self: *@This(), counter: u64, operation: mesh_presence_v2.Operation, nick: []const u8, revision: u64, claim_revision: u64, claim_hlc: u64) !void {
        const now = self.server.guestNowMs();
        var buffer: [mesh_presence_v2.max_wire_len]u8 = undefined;
        const encoded = try mesh_presence_v2.encode(.{
            .operation = operation,
            .origin = self.identity.sign_kp.public_key,
            .guest = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = counter }),
            .revision = revision,
            .routing_class = .true_guest,
            .class_revision = 1,
            .claim_hlc = claim_hlc,
            .claim_revision = claim_revision,
            .issued_ms = now,
            .expires_ms = now + 60_000,
            .nick = nick,
            .username = "old",
            .host = "old.host",
            .realname = "Old",
            .server = "here.example",
            .description = "",
        }, &self.identity.sign_kp, &buffer);
        const auth = try self.server.ensureGuestAuthority();
        const roots = try self.server.presenceApprovalRoots(null);
        defer std.testing.allocator.free(roots);
        _ = try auth.admit(encoded, roots, now, 0, true);
    }

    fn deinit(self: *@This()) void {
        self.server.deinit();
        std.testing.allocator.destroy(self.server);
        self.identity.deinit();
        std.testing.allocator.destroy(self.identity);
    }
};

test "Helix adopt: a guest id colliding with a retained quit record is never committed without presence metadata" {
    defer server_mod.current_reactor = null;
    var fixture = try GuestPublishFixtureForTest.create();
    defer fixture.deinit();
    // A Helix successor restarts guest_serial at 0 while the ids its adopted
    // guests carried (and retired here) stay retained: counter 1 is taken.
    try fixture.retain(1, .quit, "Gone");
    const conn = try fixture.guest("Ariadne", "Helix guest");
    fixture.server.publishOrdinaryGuest(conn, false);
    // 0.11.0 left guest_id = (1,1) with zero metadata here: exactly the
    // capsule its successor refused ("could not adopt client ... guest=true").
    const relation = Server.inheritedGuestRelation(conn.guest_id, conn.guest_revision, conn.guest_claim_revision, conn.guest_claim_hlc, "", "Ariadne");
    try std.testing.expectEqual(Server.InheritedGuestRelation.published, relation);
    try std.testing.expectEqualSlices(u8, &(try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 2 })), &conn.guest_id);
    // The retired record is untouched.
    const auth = fixture.server.guest_presence.?;
    const kept = auth.retainedByGuest(fixture.identity.sign_kp.public_key, try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 1 })).?;
    try std.testing.expectEqual(mesh_presence_v2.Operation.quit, kept.operation);
}

test "Helix adopt: a guest whose presence cannot be encoded keeps no incarnation" {
    defer server_mod.current_reactor = null;
    var fixture = try GuestPublishFixtureForTest.create();
    defer fixture.deinit();
    // A displayed host outside the presence host grammar fails the encode
    // after the id was reserved (any early return takes the same path).
    const conn = try fixture.guest("Oddhost", "Odd host guest");
    conn.session.restore(.{ .nick = "Oddhost", .username = "guest", .realname = "Odd host guest", .host = "odd*host.example" });
    conn.session.registration.registered = true;
    try std.testing.expectEqualStrings("odd*host.example", hostOf(conn));
    fixture.server.publishOrdinaryGuest(conn, false);
    try std.testing.expect(std.mem.allEqual(u8, &conn.guest_id, 0));
    try std.testing.expectEqual(Server.InheritedGuestRelation.none, Server.inheritedGuestRelation(conn.guest_id, conn.guest_revision, conn.guest_claim_revision, conn.guest_claim_hlc, "", "Oddhost"));
}

test "Helix adopt: an unpublished carried incarnation neither renews nor retires another guest's record" {
    defer server_mod.current_reactor = null;
    var fixture = try GuestPublishFixtureForTest.create();
    defer fixture.deinit();
    const owner = try fixture.guest("Owner", "Owner guest");
    fixture.server.publishOrdinaryGuest(owner, false);
    try std.testing.expect(owner.guest_revision != 0);
    const shared = owner.guest_id;
    // A carried 0.11.0 client that was handed the same id but never admitted.
    const carried = try fixture.guest("Carried", "Carried guest");
    carried.guest_id = shared;
    try std.testing.expect(fixture.server.retireOrdinaryGuestForAccountBind(carried));
    try std.testing.expect(std.mem.allEqual(u8, &carried.guest_id, 0));
    carried.guest_id = shared;
    fixture.server.publishOrdinaryGuest(carried, false);
    try std.testing.expect(!std.mem.eql(u8, &shared, &carried.guest_id));
    try std.testing.expect(carried.guest_revision != 0);
    const auth = fixture.server.guest_presence.?;
    const kept = auth.retainedByGuest(fixture.identity.sign_kp.public_key, shared).?;
    try std.testing.expectEqual(mesh_presence_v2.Operation.present, kept.operation);
    try std.testing.expectEqualStrings("Owner", kept.nick);
}

/// Builds the incident shape on a real test server: a remote departure image
/// holds an output barrier on a pressured observer, so the observer's output
/// is diverted into ADS; the observer then misses PING and the timeout sweep
/// marks it closing with its final ERROR diverted behind that barrier.
fn strandClosingDivertedObserverForTest(f: *RemoteHostNotifyFixtureForTest, channel: []const u8) !*ConnState {
    try f.deliver(channel, "old.public", 100);
    try f.join(f.observer, channel);
    const conn = f.server.connFor(f.observer).?;
    resetTestSendQ(conn);
    conn.sendq_cap = 1;
    conn.send_buf[0] = 'X';
    conn.send_len = 1;
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    try f.server.closeConn(f.server.connFor(f.peer).?.token, "peer drop under observer pressure");
    f.link = null;
    try std.testing.expect(conn.output_barrier_server != null);
    try std.testing.expect(f.server.attachment_delivery_spool.hasOutputBarrier(monitorIdFromClient(f.observer)));
    // The IRC-unresponsive client keeps its TCP endpoint alive: no PONG.
    conn.awaiting_pong = true;
    conn.ping_sent_ms = f.server.nowMs() - f.server.config.ping_timeout_ms - 1;
    f.server.sweepTimeouts();
    try std.testing.expect(conn.closing);
    try std.testing.expectEqualStrings("Ping timeout", conn.close_reason);
    // The kernel accepted the earlier byte; the SendQ is healthy again.
    resetTestSendQ(conn);
    conn.sendq_cap = default_sendq_cap;
    return conn;
}

test "Helix continuity: ping-timeout close with diverted output strands state until the stranded-close retirement" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    const conn = try strandClosingDivertedObserverForTest(&f, "#stranded-close");
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    // Every pre-existing owner turn runs many times; none makes progress.
    for (0..8) |_| {
        f.server.drainAttachmentSpoolForCurrentReactorDeep();
        f.server.sweepTimeouts();
        f.server.retryPreparedPeerCloses();
    }
    try std.testing.expect(f.server.connFor(f.observer) == conn and conn.closing);
    // The final ERROR never reached the SendQ: no SEND can complete, so the
    // send-drain close in handleSend can never run for this generation.
    try std.testing.expect(!LinuxServer.hasUnsentOutput(conn));
    var census = f.server.remoteVisibleContinuityCensus(true);
    try std.testing.expect(census.blocks());
    try std.testing.expectEqual(@as(usize, 1), census.remote_departure_images);
    try std.testing.expectEqual(@as(usize, 1), census.barrier_clients_closing);
    try std.testing.expect(census.non_irc_closing != 0);
    try std.testing.expectEqual(@as(usize, 0), census.non_irc_attached + census.non_irc_detached);
    try std.testing.expectEqual(LinuxServer.UpgradeContinuityBlocker.remote_visible_identity, f.server.upgradeContinuityBlockerLocked().?);
    // The bounded maintenance step finishes the close the SEND would have.
    f.server.retireStrandedClosingDiversions();
    try std.testing.expect(f.server.connFor(f.observer) == null);
    census = f.server.remoteVisibleContinuityCensus(true);
    try std.testing.expect(!census.blocks());
    f.server.drainAttachmentSpoolForCurrentReactorDeep();
    try std.testing.expect(f.server.remote_departures == null);
    try std.testing.expectEqual(@as(usize, 0), f.server.pendingRemoteHostRecordCount());
    try std.testing.expectEqual(@as(usize, 0), f.server.attachment_delivery_spool.len());
    try std.testing.expect(f.server.upgradeContinuityBlockerLocked() == null);
}

test "Helix continuity: remote visible identity refusal census reaches UPGRADE PLAN, log and metrics" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    {
        // Clean node: every sub-condition reads zero and nothing blocks.
        var clean: std.ArrayList(u8) = .empty;
        defer clean.deinit(a);
        try f.server.writeUpgradeContinuityPrometheus(a, &clean);
        try expectContains(clean.items, "onyx_helix_continuity_remote_visible_blocked 0\n");
        try expectContains(clean.items, "onyx_helix_continuity_spool_barriers 0\n");
    }
    _ = try strandClosingDivertedObserverForTest(&f, "#census-detail");
    const requester = f.server.connFor(f.negative).?;
    resetTestSendQ(requester);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        const census = f.server.remoteVisibleContinuityCensus(true);
        // The census is exactly the scan's sub-predicate disjunction.
        lockSpin(&f.server.attachment_delivery_mu);
        const spool_blocks = f.server.attachment_delivery_spool.hasUncheckpointedOutput();
        f.server.attachment_delivery_mu.unlock();
        try std.testing.expectEqual(f.server.hasLocalQuitCapture() or f.server.pendingRemoteHostRecordCount() != 0 or f.server.remote_departures != null or spool_blocks, census.blocks());
        try std.testing.expect(census.sample_len != 0);
        try std.testing.expectEqual(LinuxServer.PhysicalAttachmentState.closing, census.samples[0].state);
        try std.testing.expectEqual(monitorIdFromClient(f.observer), census.samples[0].client);
        var buf: [512]u8 = undefined;
        const line = LinuxServer.formatRemoteVisibleContinuityCensus(&census, &buf);
        try expectContains(line, "local_quit_captures=0 (recipients=0)");
        try expectContains(line, "departures=1 (records=");
        try expectContains(line, "spool_barriers=1 (clients=1: attached=0 closing=1 detached=0)");
        try expectContains(line, "detached=0)");
        f.server.logRemoteVisibleContinuityRefusal();
        try f.server.emitUpgradePlan(requester);
    }
    const plan = try copyTestSendQ(a, requester);
    defer a.free(plan);
    try expectContains(plan, "UPGRADE PLAN: remote visible identity detail: local_quit_captures=0 ");
    try expectContains(plan, "spool_barriers=1 (clients=1: attached=0 closing=1 detached=0)");
    var metrics: std.ArrayList(u8) = .empty;
    defer metrics.deinit(a);
    try f.server.writeUpgradeContinuityPrometheus(a, &metrics);
    try expectContains(metrics.items, "# TYPE onyx_helix_continuity_departure_images gauge\n");
    try expectContains(metrics.items, "onyx_helix_continuity_departure_images 1\n");
    try expectContains(metrics.items, "onyx_helix_continuity_spool_barriers 1\n");
    try expectContains(metrics.items, "onyx_helix_continuity_local_quit_captures 0\n");
    try expectContains(metrics.items, "onyx_helix_continuity_remote_visible_blocked 1\n");
    // The full scrape renders the same series.
    try f.server.refreshMetricsSnapshotFallible();
}

test "Helix continuity: owner quiesce drain moves transient diverted output into the carried SendQ" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var f = try RemoteHostNotifyFixtureForTest.create();
    defer f.deinit();
    try f.deliver("#quiesce-drain", "old.public", 100);
    try f.join(f.observer, "#quiesce-drain");
    const conn = f.server.connFor(f.observer).?;
    resetTestSendQ(conn);
    f.server.world.lockWrite();
    {
        defer f.server.world.unlockWrite();
        // Accepted moments before the cut: departure image, barrier and a
        // later diverted notice, with no owner drain turn in between.
        try f.server.closeConn(f.server.connFor(f.peer).?.token, "peer drop just before quiesce");
        f.link = null;
        try appendToConn(conn, ":server NOTICE HostObserver :accepted before cut\r\n");
        try std.testing.expectEqual(@as(usize, 0), conn.send_len);
        const census = f.server.remoteVisibleContinuityCensus(true);
        try std.testing.expect(census.blocks());
        try std.testing.expectEqual(@as(usize, 1), census.spool.plaintext_entries);
        try std.testing.expectEqual(LinuxServer.UpgradeContinuityBlocker.remote_visible_identity, f.server.upgradeContinuityBlockerLocked().?);
    }
    f.server.rx().socket_io_quiescing = true;
    defer f.server.rx().socket_io_quiescing = false;
    try f.server.drainUpgradeFabric();
    f.server.world.lockWrite();
    defer f.server.world.unlockWrite();
    try std.testing.expect(!f.server.remoteVisibleContinuityCensus(true).blocks());
    try std.testing.expect(f.server.upgradeContinuityBlockerLocked() == null);
    try std.testing.expect(conn.output_barrier_server == null and !conn.closing);
    // Exactly once, in accepted order, now in the SendQ Helix carries.
    const queued = try copyTestSendQ(a, conn);
    defer a.free(queued);
    try std.testing.expectEqualStrings(":RemoteHost!remote@old.public QUIT :replay-a.test replay-b.test\r\n" ++
        ":server NOTICE HostObserver :accepted before cut\r\n", queued);
}

test "Helix adopt: duplicate published guest ids keep the latest renewal and re-incarnate the rest" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0 });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const first = try sameIPTestSocketPair();
    defer closeFd(first[1]);
    const second = try sameIPTestSocketPair();
    defer closeFd(second[1]);
    const shared = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 3 });
    // 0.11.0: the adopted guest published (1,3) at revision 1; a guest born in
    // that successor reissued counter 3 and renewed the record under its nick.
    try std.testing.expect(server.adoptInheritedClient(.{ .nick = "Adopted", .realname = "A", .username = "a", .fd = first[0], .guest_incarnation = shared, .guest_revision = 1, .guest_claim_revision = 1, .guest_claim_hlc = 7 }, null, null, false));
    try std.testing.expect(server.adoptInheritedClient(.{ .nick = "Reissued", .realname = "R", .username = "r", .fd = second[0], .guest_incarnation = shared, .guest_revision = 2, .guest_claim_revision = 2, .guest_claim_hlc = 9 }, null, null, false));
    try std.testing.expectEqual(@as(usize, 1), server.dedupeAdoptedGuestIds());
    var kept: usize = 0;
    var it = server.reactors[0].clients.iterator();
    while (it.next()) |entry| {
        const conn = entry.value;
        if (std.mem.eql(u8, conn.session.displayName(), "Reissued")) {
            try std.testing.expectEqualSlices(u8, &shared, &conn.guest_id);
            try std.testing.expectEqual(@as(u64, 2), conn.guest_revision);
            kept += 1;
        } else {
            try std.testing.expect(std.mem.allEqual(u8, &conn.guest_id, 0));
            try std.testing.expectEqual(@as(u64, 0), conn.guest_revision);
            try std.testing.expectEqual(@as(u64, 0), conn.guest_claim_hlc);
        }
    }
    try std.testing.expectEqual(@as(usize, 1), kept);
    try std.testing.expectEqual(@as(usize, 0), server.dedupeAdoptedGuestIds());
}

test "Helix adopt: a carried unpublished id that a peer retired is replaced by a fresh durable id the peer admits" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const store_path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/presence.wal", .{tmp.sub_path});
    var ident = try node_identity.fromSeed(@splat(0xB3), "durable-guest-id-test");
    defer ident.deinit();
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .node_identity = &ident, .node_id = ident.shortId(), .crypto_io = std.testing.io, .mesh_presence_store_path = store_path });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const durable_epoch = (server.durable_guest_presence orelse return error.TestUnexpectedResult).metadata.epoch;
    const origin = ident.sign_kp.public_key;
    const roots = [_][32]u8{origin};
    const now = server.guestNowMs();

    // A peer retains this origin's quit for legacy subject (1,4) at revision 2.
    const peer = try guest_presence_route.Authority.create(a);
    defer peer.destroy();
    const retired = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 4 });
    var record: mesh_presence_v2.Record = .{
        .operation = .quit,
        .origin = origin,
        .guest = retired,
        .revision = 2,
        .routing_class = .true_guest,
        .class_revision = 1,
        .claim_hlc = 1,
        .claim_revision = 1,
        .issued_ms = now,
        .expires_ms = now + 60_000,
        .nick = "Gone",
        .username = "gone",
        .host = "gone.host",
        .realname = "Gone",
        .server = "here.example",
        .description = "",
    };
    var buffer: [mesh_presence_v2.max_wire_len]u8 = undefined;
    _ = try peer.admit(try mesh_presence_v2.encode(record, &ident.sign_kp, &buffer), &roots, now, 7, false);
    // What 0.11.0 published for the carried id: present at revision 1, which
    // the peer discards forever (guest invisible, remote DMs terminal).
    record.operation = .present;
    record.revision = 1;
    record.nick = "Ariadne";
    const stale = try peer.admit(try mesh_presence_v2.encode(record, &ident.sign_kp, &buffer), &roots, now, 7, false);
    try std.testing.expect(stale != .inserted and stale != .updated);
    try std.testing.expect(peer.liveByGuest(origin, retired, now) == null);

    // Successor (empty route authority) adopts the carried unpublished id.
    const sockets = try sameIPTestSocketPair();
    defer closeFd(sockets[1]);
    try std.testing.expect(server.adoptInheritedClient(.{ .nick = "Ariadne", .realname = "Helix guest", .username = "ariadne", .fd = sockets[0], .guest_incarnation = retired }, null, null, false));
    var it = server.reactors[0].clients.iterator();
    const conn = it.next().?.value;
    try std.testing.expect(std.mem.allEqual(u8, &conn.guest_id, 0));
    conn.session.registration.registered = true;
    server.publishOrdinaryGuest(conn, false);
    try std.testing.expect(conn.guest_revision != 0);
    const subject = try mesh_presence_v2.subject(conn.guest_id);
    try std.testing.expectEqual(durable_epoch, subject.epoch);
    if (durable_epoch == 1) try std.testing.expect(subject.counter > legacy_guest_counter_floor);
    // The durable issuer covers it: no later generation can reissue it.
    try std.testing.expect(server.durable_guest_presence.?.metadata.issued_through >= subject.counter);
    const published = server.guest_presence.?.retainedByGuest(origin, conn.guest_id) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(guest_presence_route.Disposition.inserted, try peer.admit(published.wire, &roots, now, 7, false));
    const seen = peer.liveByGuest(origin, conn.guest_id, now) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("Ariadne", seen.nick);
}

test "Helix adopt: a carried published durable guest continues its revision history so a peer updates it" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const store_path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/presence.wal", .{tmp.sub_path});
    var ident = try node_identity.fromSeed(@splat(0xB4), "carried-durable-guest-test");
    defer ident.deinit();
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .node_identity = &ident, .node_id = ident.shortId(), .crypto_io = std.testing.io, .mesh_presence_store_path = store_path });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const origin = ident.sign_kp.public_key;
    const roots = [_][32]u8{origin};
    const now = server.guestNowMs();
    const peer = try guest_presence_route.Authority.create(a);
    defer peer.destroy();

    const sockets = try sameIPTestSocketPair();
    defer closeFd(sockets[1]);
    try std.testing.expect(server.adoptInheritedClient(.{ .nick = "Ariadne", .realname = "Helix guest", .username = "ariadne", .fd = sockets[0] }, null, null, false));
    var it = server.reactors[0].clients.iterator();
    const conn = it.next().?.value;
    conn.session.registration.registered = true;
    server.publishOrdinaryGuest(conn, false);
    try std.testing.expectEqual(@as(u64, 1), conn.guest_revision);
    const first = server.guest_presence.?.retainedByGuest(origin, conn.guest_id) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(guest_presence_route.Disposition.inserted, try peer.admit(first.wire, &roots, now, 7, false));

    // Same-image Helix: the successor adopts the published incarnation with
    // an empty route authority (it is never carried).
    server.guest_presence.?.destroy();
    server.guest_presence = null;
    const carried_claim_hlc = conn.guest_claim_hlc;
    server.publishOrdinaryGuest(conn, false);
    try std.testing.expectEqual(@as(u64, 3), conn.guest_revision);
    try std.testing.expectEqual(@as(u64, 3), conn.guest_claim_revision);
    try std.testing.expect(conn.guest_claim_hlc > carried_claim_hlc);
    const continued = server.guest_presence.?.retainedByGuest(origin, conn.guest_id) orelse return error.TestUnexpectedResult;
    // Before the fix this was revision 1 with a fresh claim: quarantined.
    try std.testing.expectEqual(guest_presence_route.Disposition.updated, try peer.admit(continued.wire, &roots, now, 7, false));
    const seen = peer.liveByGuest(origin, conn.guest_id, now) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("Ariadne", seen.nick);

    // A NICK that was never published before the next Helix (the carried
    // claim names "Ariadne") must not be quarantined at the peer either.
    server.guest_presence.?.destroy();
    server.guest_presence = null;
    try conn.session.setNick("Theseus");
    server.publishOrdinaryGuest(conn, false);
    const renamed = server.guest_presence.?.retainedByGuest(origin, conn.guest_id) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(guest_presence_route.Disposition.updated, try peer.admit(renamed.wire, &roots, now, 7, false));
    const seen2 = peer.liveByGuest(origin, conn.guest_id, now) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("Theseus", seen2.nick);
}

test "Helix adopt: a password OPER's TLS backlog over the successor user cap is admitted, not refused" {
    defer server_mod.current_reactor = null;
    var builder = conn_class.Builder.init(std.testing.allocator);
    try builder.add(.{ .name = "opers", .policy = .{ .sendq = 8 << 20, .flood_exempt = true }, .oper_only = true });
    try builder.add(.{ .name = "user", .policy = .{ .sendq = 64 << 10 } });
    var registry = try builder.finish();
    defer registry.deinit();
    var fixture = try HelixAdoptTlsFixture.create(.tls13);
    defer fixture.deinit();
    fixture.server.config.class_registry = registry;
    defer fixture.server.config.class_registry = null;
    const conn = fixture.connection();
    // Password OPER: live oper, but no configured account binding survives
    // the successor's reconcileOperAuthority.
    conn.session.is_oper = true;
    fixture.server.assignConnClass(conn);
    try std.testing.expectEqual(@as(usize, 8 << 20), conn.sendq_cap);
    try std.testing.expect(!fixture.server.successorKeepsOper(conn));
    const backlog = try std.testing.allocator.alloc(u8, 100 << 10);
    defer std.testing.allocator.free(backlog);
    @memset(backlog, 0x17);
    try rawAppendToConn(conn, backlog);
    const outcome = try helixSealThenAdoptForTest(&fixture);
    try std.testing.expectEqual(@as(usize, 1), outcome.expected);
    try std.testing.expectEqual(@as(usize, 1), outcome.sealed);
    try std.testing.expectEqual(Server.AdoptReject.none, outcome.reason);
    try std.testing.expect(outcome.adopted);
    // The successor's class cap governs new appends; the carried backlog drains.
    try std.testing.expectEqual(@as(usize, 64 << 10), outcome.sendq_cap);
    try std.testing.expect(outcome.backlog >= 100 << 10);
}

test "Helix adopt: a user-class flood guard carried for an account the successor makes oper is dropped, not refused" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    // eshmaki shape: [class.opers] match_oper flood_exempt; [class.user]
    // flood_lines = 120; [[opers]] binds the account.
    var builder = conn_class.Builder.init(a);
    try builder.add(.{ .name = "opers", .policy = .{ .sendq = 8 << 20, .flood_exempt = true }, .oper_only = true });
    try builder.add(.{ .name = "user", .policy = .{ .sendq = 1 << 20, .flood_lines = 120, .flood_window_ms = 10_000, .flood_excess = 200, .flood_targets = 30 } });
    var registry = try builder.finish();
    defer registry.deinit();
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server.config.class_registry = registry;
    defer server.config.class_registry = null;
    server_mod.current_reactor = &server.reactors[0];
    // 0.11.0 predecessor: registered without SASL (class user, guard live),
    // then IDENTIFY elevated to oper without a class re-match, so it sealed
    // the user-class guard.
    var guard = flood_guard.FloodGuard.init(registry.byName("user").?.policy.floodGuardConfig(), server.nowMs());
    _ = guard.classifyRaw(server.nowMs(), "PRIVMSG #room :hello\r\n");
    const carry = try guard.exportCarry();
    const sockets = try sameIPTestSocketPair();
    defer closeFd(sockets[1]);
    try std.testing.expect(server.adoptInheritedClient(.{ .nick = "Kain", .realname = "K", .username = "kain", .account = "admin", .logged_in = true, .fd = sockets[0], .flood_guard = carry }, null, null, false));
    try std.testing.expectEqual(Server.AdoptReject.none, server.adopt_reject);
    var it = server.reactors[0].clients.iterator();
    const adopted = it.next().?.value;
    try std.testing.expect(adopted.session.isOper());
    try std.testing.expect(adopted.flood_guard == null);
    try std.testing.expectEqual(@as(usize, 8 << 20), adopted.sendq_cap);
    // The predecessor mirror no longer refuses this client either.
    try std.testing.expect(server.sealAdoptionRefusal(adopted, carry) == null);
}

test "Helix adopt: a carried flood guard under a different enabled policy is retuned, not refused" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var builder = conn_class.Builder.init(a);
    try builder.add(.{ .name = "user", .policy = .{ .flood_lines = 60, .flood_window_ms = 10_000 } });
    var registry = try builder.finish();
    defer registry.deinit();
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0 });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server.config.class_registry = registry;
    defer server.config.class_registry = null;
    server_mod.current_reactor = &server.reactors[0];
    const old_policy: conn_class.Policy = .{ .flood_lines = 120, .flood_window_ms = 10_000 };
    var guard = flood_guard.FloodGuard.init(old_policy.floodGuardConfig(), server.nowMs());
    var sent: usize = 0;
    while (sent < 100) : (sent += 1) _ = guard.classifyRaw(server.nowMs(), "JOIN #room\r\n");
    const carry = try guard.exportCarry();
    const sockets = try sameIPTestSocketPair();
    defer closeFd(sockets[1]);
    try std.testing.expect(server.adoptInheritedClient(.{ .nick = "Rehashed", .realname = "R", .username = "r", .fd = sockets[0], .flood_guard = carry }, null, null, false));
    var it = server.reactors[0].clients.iterator();
    const adopted = it.next().?.value;
    const live = adopted.flood_guard orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.meta.eql(live.config, registry.byName("user").?.policy.floodGuardConfig()));
    // Spent credit is clamped into the new policy, never pardoned.
    try std.testing.expect(live.snapshot().command_tokens <= guard.snapshot().command_tokens);
}

test "Helix adopt: a live guest whose own record is retained as QUIT re-incarnates instead of going silent" {
    defer server_mod.current_reactor = null;
    var fixture = try GuestPublishFixtureForTest.create();
    defer fixture.deinit();
    const conn = try fixture.guest("Ariadne", "Helix guest");
    fixture.server.publishOrdinaryGuest(conn, false);
    try std.testing.expect(conn.guest_revision != 0);
    const shared = conn.guest_id;
    const counter = (try mesh_presence_v2.subject(shared)).counter;
    // A 0.11.0-reissued holder of the same id renewed it under its nick
    // (new claim) and then disconnected: QUIT at the next revision.
    const claim = fixture.server.nextMeshHlc();
    try fixture.retainAt(counter, .present, "Reissued", 2, 2, claim);
    try fixture.retainAt(counter, .quit, "Reissued", 3, 2, claim);
    try std.testing.expectEqual(mesh_presence_v2.Operation.quit, fixture.server.guest_presence.?.retainedByGuest(fixture.identity.sign_kp.public_key, shared).?.operation);
    fixture.server.publishOrdinaryGuest(conn, false);
    try std.testing.expect(!std.mem.eql(u8, &shared, &conn.guest_id));
    try std.testing.expect(conn.guest_revision != 0);
    const auth = fixture.server.guest_presence.?;
    const live = auth.liveByGuest(fixture.identity.sign_kp.public_key, conn.guest_id, fixture.server.guestNowMs()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("Ariadne", live.nick);
    // A connection whose own quit was authored is never re-incarnated.
    const leaving = try fixture.guest("Leaving", "Leaving guest");
    fixture.server.publishOrdinaryGuest(leaving, false);
    const leaving_id = leaving.guest_id;
    try fixture.retainAt((try mesh_presence_v2.subject(leaving_id)).counter, .quit, "Leaving", leaving.guest_revision + 1, leaving.guest_claim_revision, leaving.guest_claim_hlc);
    leaving.guest_quit_authored = true;
    fixture.server.publishOrdinaryGuest(leaving, false);
    try std.testing.expectEqualSlices(u8, &leaving_id, &leaving.guest_id);
}

test "Helix adopt: an adopted legacy epoch-1 published id is retired and re-incarnated in the durable id space" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const store_path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/presence.wal", .{tmp.sub_path});
    var ident = try node_identity.fromSeed(@splat(0xB4), "legacy-guest-reincarnate-test");
    defer ident.deinit();
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .node_identity = &ident, .node_id = ident.shortId(), .crypto_io = std.testing.io, .mesh_presence_store_path = store_path });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const origin = ident.sign_kp.public_key;
    const roots = [_][32]u8{origin};
    const now = server.guestNowMs();
    const legacy = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 3 });
    // A peer holds the predecessor's present record for (1,3) at revision 2.
    const peer = try guest_presence_route.Authority.create(a);
    defer peer.destroy();
    var buffer: [mesh_presence_v2.max_wire_len]u8 = undefined;
    _ = try peer.admit(try mesh_presence_v2.encode(.{
        .operation = .present,
        .origin = origin,
        .guest = legacy,
        .revision = 2,
        .routing_class = .true_guest,
        .class_revision = 1,
        .claim_hlc = 5,
        .claim_revision = 2,
        .issued_ms = now,
        .expires_ms = now + 60_000,
        .nick = "Ariadne",
        .username = "ariadne",
        .host = "old.host",
        .realname = "Helix guest",
        .server = "here.example",
        .description = "",
    }, &ident.sign_kp, &buffer), &roots, now, 7, false);
    const sockets = try sameIPTestSocketPair();
    defer closeFd(sockets[1]);
    try std.testing.expect(server.adoptInheritedClient(.{ .nick = "Ariadne", .realname = "Helix guest", .username = "ariadne", .fd = sockets[0], .guest_incarnation = legacy, .guest_revision = 2, .guest_claim_revision = 2, .guest_claim_hlc = 5 }, null, null, false));
    var it = server.reactors[0].clients.iterator();
    const conn = it.next().?.value;
    try std.testing.expect(conn.guest_legacy_reincarnate);
    conn.session.registration.registered = true;
    server.publishOrdinaryGuest(conn, false);
    const fresh = try mesh_presence_v2.subject(conn.guest_id);
    try std.testing.expectEqual(server.durable_guest_presence.?.metadata.epoch, fresh.epoch);
    try std.testing.expect(!std.mem.eql(u8, &legacy, &conn.guest_id));
    // The old subject was retired at the next revision and peers accept it.
    const auth = server.guest_presence.?;
    const retired = auth.retainedByGuest(origin, legacy) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(mesh_presence_v2.Operation.quit, retired.operation);
    try std.testing.expectEqual(@as(u64, 3), retired.revision);
    try std.testing.expectEqual(guest_presence_route.Disposition.updated, try peer.admit(retired.wire, &roots, now, 7, false));
    const published = auth.retainedByGuest(origin, conn.guest_id) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(guest_presence_route.Disposition.inserted, try peer.admit(published.wire, &roots, now, 7, false));
}

test "Helix adopt: a refused durable guest-id reservation is logged, counted and gauged until it recovers" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const store_path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/presence.wal", .{tmp.sub_path});
    var ident = try node_identity.fromSeed(@splat(0xB5), "guest-reserve-failure-test");
    defer ident.deinit();
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .node_identity = &ident, .node_id = ident.shortId(), .crypto_io = std.testing.io, .mesh_presence_store_path = store_path });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const id = try addTestLocalClient(server, "Stuck", null);
    const conn = server.connFor(id).?;
    conn.session.restore(.{ .nick = "Stuck", .username = "stuck", .realname = "Stuck guest" });
    conn.session.registration.registered = true;
    server.durable_guest_presence.?.local_authoring_disabled = true;
    server.refreshOrdinaryGuests();
    try std.testing.expect(std.mem.allEqual(u8, &conn.guest_id, 0));
    try std.testing.expectEqual(@as(u64, 1), server.guest_unpublished_no_id.load(.acquire));
    try std.testing.expect(server.guest_id_reserve_failures.load(.monotonic) >= 1);
    try std.testing.expectEqual(@as(?anyerror, error.AuthoringDisabled), server.guest_id_reserve_logged);
    server.durable_guest_presence.?.local_authoring_disabled = false;
    server.refreshOrdinaryGuests();
    try std.testing.expect(conn.guest_revision != 0);
    try std.testing.expectEqual(@as(u64, 0), server.guest_unpublished_no_id.load(.acquire));
    try std.testing.expect(server.guest_id_reserve_logged == null);
}
