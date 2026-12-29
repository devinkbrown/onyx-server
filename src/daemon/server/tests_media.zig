// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Media WebRTC/native output, AKICK, CLOAK, and IRCX P11 integration tests
//! extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const linux = std.os.linux;

const server_mod = @import("../server.zig");
const createTestServer = server_mod.createTestServer;
const account_identity = @import("../../proto/account_identity.zig");
const acme_runner = @import("../acme_runner.zig");
const appeal = @import("../appeal.zig");
const attachment_delivery_spool = @import("../attachment_delivery_spool.zig");
const auditorium = @import("../../proto/auditorium.zig");
const bot_grant_snapshot = @import("../helix/bot_grant_snapshot.zig");
const cadence_frame = @import("../../substrate/cadence_frame.zig");
const challenge_mod = @import("../challenge.zig");
const chghost = @import("../../proto/chghost.zig");
const client_model = @import("../client.zig");
const cloak = @import("../../proto/cloak.zig");
const cron = @import("../../substrate/cron.zig");
const crypto_sign = @import("../../crypto/sign.zig");
const dispatch = @import("../dispatch.zig");
const dns = @import("../../proto/dns.zig");
const event_history_mod = @import("../event_history.zig");
const event_spine = @import("../event_spine.zig");
const event_spine_replay_guard = @import("../event_spine_replay_guard.zig");
const helix_capsule = @import("../helix/capsule.zig");
const helix_live = @import("../helix/live.zig");
const http_fetch = @import("../http_fetch.zig");
const invite = @import("../../proto/invite.zig");
const ircx_access_store = @import("../../proto/ircx_access_store.zig");
const ircx_prop_store = @import("../../proto/ircx_prop_store.zig");
const kick = @import("../../proto/kick.zig");
const labeled_response = @import("../../proto/labeled_response.zig");
const linux_wt_checkpoint = @import("../helix/linux_webtransport_checkpoint.zig");
const lotus = @import("../../proto/lotus.zig");
const media_record = @import("../media_record.zig");
const media_room = @import("../media_room.zig");
const media_routing = @import("../../substrate/media_routing.zig");
const message_relay = @import("../../substrate/undertow/message_relay.zig");
const migration_relay = @import("../helix/migration_relay.zig");
const module_manifest = @import("../modules/manifest.zig");
const monitor = @import("../../proto/monitor.zig");
const native_media_link = @import("../native_media_link.zig");
const native_media_mod = @import("../native_media_transport.zig");
const native_windows_config_proof = @import("../helix/native_windows_config_proof.zig");
const native_windows_tls_material = @import("../helix/native_windows_tls_material.zig");
const proxy_protocol = @import("../../proto/proxy_protocol.zig");
const rdns = @import("../rdns.zig");
const s2s_link = @import("../s2s_link.zig");
const s2s_peer_mod = @import("../../substrate/undertow/s2s_peer.zig");
const sasl = @import("../../proto/sasl.zig");
const schedule_snapshot = @import("../helix/schedule_snapshot.zig");
const sdp = @import("../../proto/sdp.zig");
const sealed_room = @import("../../proto/sealed_room.zig");
const session_attachment_revoke = @import("../session_attachment_revoke.zig");
const session_capsule = @import("../helix/session_capsule.zig");
const session_group_durable = @import("../session_group_revoke_durable.zig");
const session_group_retired_policy = @import("../session_group_retired_policy.zig");
const session_migrate = @import("../helix/session_migrate.zig");
const session_replica_v2 = @import("../helix/session_replica.zig");
const svc_operaudit = @import("../svc_operaudit.zig");
const thread_snapshot = @import("../helix/thread_snapshot.zig");
const tls_resumption = @import("../../crypto/tls_resumption.zig");
const tls_server = @import("../../crypto/tls_server.zig");
const unfurl = @import("../unfurl.zig");
const warden = @import("../warden.zig");
const websocket = @import("../../proto/websocket.zig");
const whois = @import("../whois.zig");
const world_model = @import("../world.zig");

const AtomicAkickCommandFixture = server_mod.AtomicAkickCommandFixture;
const Bridge = server_mod.Bridge;
const Config = server_mod.Config;
const ConnState = server_mod.ConnState;
const LinuxServer = server_mod.LinuxServer;
const LiveClient = server_mod.LiveClient;
const LiveUpgradeTestNode = server_mod.LiveUpgradeTestNode;
const ManagedCore = server_mod.ManagedCore;
const ManagedCoreFixture = server_mod.ManagedCoreFixture;
const MediaPhysicalAttachment = server_mod.MediaPhysicalAttachment;
const NativeCloakClock = server_mod.NativeCloakClock;
const NativeCloakPolicy = server_mod.NativeCloakPolicy;
const NativeUpgradeSnapshot = server_mod.NativeUpgradeSnapshot;
const OutboundWebhook = server_mod.OutboundWebhook;
const PreparedMediaAdvertisements = server_mod.PreparedMediaAdvertisements;
const PreparedMediaBrowserJoin = server_mod.PreparedMediaBrowserJoin;
const PreparedMediaNegotiation = server_mod.PreparedMediaNegotiation;
const PreparedMediaOutput = server_mod.PreparedMediaOutput;
const PreparedMediaPhysicalClientDeparture = server_mod.PreparedMediaPhysicalClientDeparture;
const PreparedMediaPhysicalJoin = server_mod.PreparedMediaPhysicalJoin;
const Reactor = server_mod.Reactor;
const ReplyCapture = server_mod.ReplyCapture;
const RetirementFaultFixture = server_mod.RetirementFaultFixture;
const RetirementPacketProof = server_mod.RetirementPacketProof;
const RetirementTlsPeer = server_mod.RetirementTlsPeer;
const RuntimePhase = server_mod.RuntimePhase;
const Server = server_mod.Server;
const ServerPeerTestBuffer = server_mod.ServerPeerTestBuffer;
const SessionGroupTrustContext = server_mod.SessionGroupTrustContext;
const SessionReplayTestPair = server_mod.SessionReplayTestPair;
const Tls3ServerFixture = server_mod.Tls3ServerFixture;
const TwoPersonKind = server_mod.TwoPersonKind;
const WebpushOverflowDelivery = server_mod.WebpushOverflowDelivery;
const WsState = server_mod.WsState;
const acquireHeavyMeshAcceptanceTestLock = server_mod.acquireHeavyMeshAcceptanceTestLock;
const addExactWsMembershipTest = server_mod.addExactWsMembershipTest;
const addTestLocalClient = server_mod.addTestLocalClient;
const adoptUpgradePiecesForTest = server_mod.adoptUpgradePiecesForTest;
const appendCurrentMandatoryUpgradeStateForTest = server_mod.appendCurrentMandatoryUpgradeStateForTest;
const applyTestRemoteSessionReplica = server_mod.applyTestRemoteSessionReplica;
const assignTestSessionAttachment = server_mod.assignTestSessionAttachment;
const bindLoopback = server_mod.bindLoopback;
const closeFd = server_mod.closeFd;
const closeListenerFd = server_mod.closeListenerFd;
const computeRelayV2ActivationState = server_mod.computeRelayV2ActivationState;
const config_format = server_mod.config_format;
const connSendBacklog = server_mod.connSendBacklog;
const conn_class = server_mod.conn_class;
const connectLoopback = server_mod.connectLoopback;
const copyTaggedValueForTest = server_mod.copyTaggedValueForTest;
const copyTestSendQ = server_mod.copyTestSendQ;
const countOccurrences = server_mod.countOccurrences;
const countSliceForTest = server_mod.countSliceForTest;
const daemonOutputQueued = server_mod.daemonOutputQueued;
const ecdsa_p256 = server_mod.ecdsa_p256;
const expectContains = server_mod.expectContains;
const expectMeshPeerVisible = server_mod.expectMeshPeerVisible;
const expectUpgradeAtomicPublicationSentinels = server_mod.expectUpgradeAtomicPublicationSentinels;
const gapA4HistoryId = server_mod.gapA4HistoryId;
const gapP4Send = server_mod.gapP4Send;
const gapP8Open = server_mod.gapP8Open;
const gapP8Pow = server_mod.gapP8Pow;
const holdTwoLoopbackListeners = server_mod.holdTwoLoopbackListeners;
const initServerTestPeer = server_mod.initServerTestPeer;
const irc_line = server_mod.irc_line;
const isPresenceChannel = server_mod.isPresenceChannel;
const list = server_mod.list;
const lockSpin = server_mod.lockSpin;
const managedBacking = server_mod.managedBacking;
const managedStopTestDeadline = server_mod.managedStopTestDeadline;
const managed_wt = server_mod.managed_wt;
const mediaKindBit = server_mod.mediaKindBit;
const mediaRoutingBacking = server_mod.mediaRoutingBacking;
const mintRehashTlsLeaf = server_mod.mintRehashTlsLeaf;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const nativeCloakConnect = server_mod.nativeCloakConnect;
const nativeCloakPing = server_mod.nativeCloakPing;
const node_identity = server_mod.node_identity;
const node_short_id = server_mod.node_short_id;
const ocg2_runtime_mod = server_mod.ocg2_runtime_mod;
const operTestConfig = server_mod.operTestConfig;
const oper_mod = server_mod.oper_mod;
const os_runtime = server_mod.os_runtime;
const outboundSignature = server_mod.outboundSignature;
const outbound_webhook_attempt_cap = server_mod.outbound_webhook_attempt_cap;
const pendingInbound = server_mod.pendingInbound;
const platform = server_mod.platform;
const prepareMediaIssuerBytes = server_mod.prepareMediaIssuerBytes;
const prepareMediaTransportIssuerOutput = server_mod.prepareMediaTransportIssuerOutput;
const pumpLinkPair = server_mod.pumpLinkPair;
const pumpServerTestPeers = server_mod.pumpServerTestPeers;
const raid_shield = server_mod.raid_shield;
const reactor_mod = server_mod.reactor_mod;
const reactor_pool_mod = server_mod.reactor_pool_mod;
const readFd = server_mod.readFd;
const recvUntil = server_mod.recvUntil;
const rehashTmpPath = server_mod.rehashTmpPath;
const rejectUpgradePiecesForTest = server_mod.rejectUpgradePiecesForTest;
const resetTestSendQ = server_mod.resetTestSendQ;
const runNativeCloakPolicyJourney = server_mod.runNativeCloakPolicyJourney;
const sameIPTestSocketPair = server_mod.sameIPTestSocketPair;
const saslAdminPrelude = server_mod.saslAdminPrelude;
const secured_s2s_link = server_mod.secured_s2s_link;
const seedUpgradeAtomicPublicationSentinels = server_mod.seedUpgradeAtomicPublicationSentinels;
const sendq = server_mod.sendq;
const server_name = server_mod.server_name;
const services_mod = server_mod.services_mod;
const session_sid = server_mod.session_sid;
const sessions_mod = server_mod.sessions_mod;
const setCloexec = server_mod.setCloexec;
const setsockopt = server_mod.setsockopt;
const sign_mod = server_mod.sign_mod;
const sockaddrIn = server_mod.sockaddrIn;
const socketPort = server_mod.socketPort;
const socketTcp = server_mod.socketTcp;
const socket_system = server_mod.socket_system;
const stopThreadedServer = server_mod.stopThreadedServer;
const testSleepMs = server_mod.testSleepMs;
const tls3ServerDrain = server_mod.tls3ServerDrain;
const tokenFromId = server_mod.tokenFromId;
const totpAtomicClientForTest = server_mod.totpAtomicClientForTest;
const totpAtomicLineForTest = server_mod.totpAtomicLineForTest;
const totpAtomicServerForTest = server_mod.totpAtomicServerForTest;
const upgradeBotGrantBytesForTest = server_mod.upgradeBotGrantBytesForTest;
const upgradeScheduleBytesForTest = server_mod.upgradeScheduleBytesForTest;
const upgradeThreadBytesForTest = server_mod.upgradeThreadBytesForTest;
const webpush_mod = server_mod.webpush_mod;
const who = server_mod.who;
const worldIdFromClient = server_mod.worldIdFromClient;
const writeAllFd = server_mod.writeAllFd;

test "GAP-P0c KNOCK sends 711 only after local operator notification" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const op_id = try addTestLocalClient(&server, "Operator", null);
    const op_conn = server.connFor(op_id).?;
    const member_id = try addTestLocalClient(&server, "Member", null);
    const caller_id = try addTestLocalClient(&server, "Knocker", null);
    const caller_conn = server.connFor(caller_id).?;

    _ = try server.world.join("#with-op", worldIdFromClient(op_id));
    _ = try server.world.setMemberMode("#with-op", worldIdFromClient(op_id), .op, true);
    _ = try server.world.setChannelFlag("#with-op", .invite_only, true);
    var with_op = try irc_line.parseLine("KNOCK #with-op :please invite me");
    try server.handleKnock(caller_id, caller_conn, &with_op);
    try expectContains(op_conn.send_buf[0..op_conn.send_len], " 710 Operator #with-op ");
    try expectContains(caller_conn.send_buf[0..caller_conn.send_len], " 711 Knocker #with-op ");

    _ = try server.world.join("#without-op", worldIdFromClient(member_id));
    _ = try server.world.setMemberMode("#without-op", worldIdFromClient(member_id), .founder, false);
    _ = try server.world.setChannelFlag("#without-op", .invite_only, true);
    caller_conn.send_len = 0;
    var without_op = try irc_line.parseLine("KNOCK #without-op :please invite me");
    try server.handleKnock(caller_id, caller_conn, &without_op);
    try std.testing.expect(std.mem.indexOf(u8, caller_conn.send_buf[0..caller_conn.send_len], " 711 ") == null);
    std.debug.print("GAP-P0c branch=knock 711 only after a local op is notified\n", .{});
}

test "remote MEMBER KNOCK event synthesizes 710 for local channel operators" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const op_id = try addTestLocalClient(&server, "RemoteOp", null);
    const op_conn = server.connFor(op_id).?;
    const member_id = try addTestLocalClient(&server, "PlainMember", null);
    const member_conn = server.connFor(member_id).?;
    _ = try server.world.join("#gated", worldIdFromClient(op_id));
    _ = try server.world.setMemberMode("#gated", worldIdFromClient(op_id), .op, true);
    _ = try server.world.join("#gated", worldIdFromClient(member_id));
    _ = try server.world.setChannelFlag("#gated", .invite_only, true);

    // Non-KNOCK member events and malformed shapes synthesize nothing.
    server.synthesizeRemoteKnock("MEMBER JOIN #gated FarKnocker");
    server.synthesizeRemoteKnock("MEMBER KNOCK");
    server.synthesizeRemoteKnock("MEMBER KNOCK #gated");
    server.synthesizeRemoteKnock("MEMBER KNOCK #missing FarKnocker :please");
    try std.testing.expect(std.mem.indexOf(u8, op_conn.send_buf[0..op_conn.send_len], " 710 ") == null);

    // A peer-authored knock reaches the local op (bare-nick mask: no mesh
    // peer roster row in this harness), never a plain member.
    server.synthesizeRemoteKnock("MEMBER KNOCK #gated FarKnocker :please invite me");
    try expectContains(op_conn.send_buf[0..op_conn.send_len], " 710 RemoteOp #gated FarKnocker :please invite me");
    try std.testing.expect(std.mem.indexOf(u8, member_conn.send_buf[0..member_conn.send_len], " 710 ") == null);
}

test "WHOWAS privacy: departing account retains visible host and account only" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const gone_id = try addTestLocalClient(&server, "Gone", "alice");
    const gone = server.connFor(gone_id).?;
    gone.session.registration.registered = true;
    gone.session.setRealHost("203.0.113.10");
    gone.session.setVisibleHost("cloak.users.example");
    try server.closeConn(gone.token, "connection reset");

    const asker_id = try addTestLocalClient(&server, "Asker", null);
    const asker = server.connFor(asker_id).?;
    var query = try irc_line.parseLine("WHOWAS Gone");
    try server.handleWhowas(asker, &query);
    const out = asker.send_buf[0..asker.send_len];
    try expectContains(out, " 314 Asker Gone alice cloak.users.example * :Gone");
    try expectContains(out, " 330 Asker Gone alice :is logged in as");
    try std.testing.expect(std.mem.indexOf(u8, out, "203.0.113.10") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "localhost") == null);
    std.debug.print("WHOWAS privacy: public visible host with account retained\n", .{});
}

test "media recorder lifecycle: journal finalizes with manifest at 0600" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const rec_dir = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/recordings", .{tmp.sub_path});
    defer std.testing.allocator.free(rec_dir);
    server.config.crypto_io = std.testing.io;
    server.config.media_recording_dir = rec_dir;

    // The minimum accepted total quota must support a real recording, even
    // though it is smaller than the normal 64 MiB segment target.
    server.config.media_recording_max_total_bytes = 64 * 1024;

    // Disabled by default: no journal is created.
    try std.testing.expect(!server.startMediaRecorder("#rec"));
    server.config.media_recording_enabled = true;
    try std.testing.expect(server.startMediaRecorder("#rec"));
    try std.testing.expect(server.startMediaRecorder("#rec")); // idempotent

    const active = server.media_recorders.get("#rec").?;
    try std.testing.expect(server.media_rooms.upgradeContinuityReady());
    const active_file = active.writer.file;
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.media_recording, server.upgradeContinuityBlockerLocked().?);
    try std.testing.expectEqual(active_file, active.writer.file);
    try std.testing.expect(server.media_recorders.get("#rec") == active and !active.retired);
    const tap = native_media_link.TapEvent{
        .transport = .native_cadence,
        .channel = "#rec",
        .participant = "alice",
        .kind = .voice,
        .codec = .cadencevox,
        .timestamp = 0xfffffff0,
        .payload = "audio-0",
    };
    LinuxServer.mediaRecordTap(&server, tap);
    // The actual pump callback only owns queued memory: even the first track
    // declaration waits for maintenance, and a contended lock drops promptly.
    try std.testing.expectEqual(@as(usize, 0), active.writer.track_count);
    lockSpin(&server.media_recorder_mu);
    LinuxServer.mediaRecordTap(&server, tap);
    server.media_recorder_mu.unlock();
    server.drainMediaRecorders();
    try std.testing.expectEqual(@as(usize, 1), active.writer.track_count);
    try std.testing.expectEqual(@as(u64, 1), active.writer.stats.packets_written);

    // A late caption has a different producer clock and a new track. It must
    // rotate and progress rather than poison the queue behind an epoch PTS.
    server.recordMediaPacket("#rec", "bob", .caption, "text", 0, 0, 0, platform.realtimeMillis() * 1000, 0, false, "hello captions");
    server.recordMediaPacket("#other", "alice", .audio, "cadencevox", 48000, 0, 0, 0, 20000, false, "not-recorded");
    server.drainMediaRecorders();
    try std.testing.expectEqual(@as(u64, 2), active.writer.stats.packets_written);
    try std.testing.expectEqual(@as(usize, 2), active.writer.track_count);
    try std.testing.expect(server.stopMediaRecorder("#rec"));
    try std.testing.expect(!server.stopMediaRecorder("#rec"));
    try std.testing.expect(active.retired);
    try std.testing.expect(active.writer.file != null); // no file I/O in stop
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.media_recording, server.upgradeContinuityBlockerLocked().?);
    LinuxServer.mediaRecordTap(&server, tap); // producer authority is gone
    server.drainMediaRecorders();
    try std.testing.expect(server.media_recorder_head == null);
    try std.testing.expect(server.upgradeContinuityBlockerLocked() == null);

    var dir = try tmp.dir.openDir(std.testing.io, "recordings", .{ .iterate = true });
    defer dir.close(std.testing.io);
    var total_bytes: u64 = 0;
    var segments: usize = 0;
    var manifests: usize = 0;
    var packets: u64 = 0;
    var max_tracks: usize = 0;
    var it = dir.iterate();
    while (try it.next(std.testing.io)) |entry| {
        total_bytes += (try dir.statFile(std.testing.io, entry.name, .{})).size;
        if (std.mem.endsWith(u8, entry.name, ".manifest.json")) manifests += 1;
        try std.testing.expect(!std.mem.endsWith(u8, entry.name, ".part"));
        if (!std.mem.endsWith(u8, entry.name, ".onyxrec")) continue;
        segments += 1;
        try std.testing.expect(media_record.isOwnedSegmentName(entry.name));
        const bytes = try dir.readFileAlloc(std.testing.io, entry.name, std.testing.allocator, .limited(1 << 20));
        defer std.testing.allocator.free(bytes);
        const scanned = media_record.scan(bytes, null);
        try std.testing.expect(scanned.finalized);
        packets += scanned.packet_count;
        max_tracks = @max(max_tracks, scanned.track_count);
        try std.testing.expect((scanned.first_pts_us orelse return error.TestUnexpectedResult) < 60_000_000);
        const stat = try dir.statFile(std.testing.io, entry.name, .{});
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), stat.permissions.toMode() & 0o7777);
    }
    try std.testing.expect(total_bytes > 0 and total_bytes <= server.config.media_recording_max_total_bytes);
    try std.testing.expectEqual(@as(usize, 2), segments);
    try std.testing.expectEqual(segments, manifests);
    try std.testing.expectEqual(@as(u64, 2), packets);
    try std.testing.expectEqual(@as(usize, 2), max_tracks);
}

test "media recorder retirement retains pending and final manifests across allocation failure" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const Fault = enum { end_frame, pending_rotation, final_manifest };
    for ([_]Fault{ .end_frame, .pending_rotation, .final_manifest }) |fault| {
        const pending_rotation = fault == .pending_rotation;
        var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        server_mod.current_reactor = &server.reactors[0];
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const rec_dir = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/recordings", .{tmp.sub_path});
        defer alloc.free(rec_dir);
        server.config.crypto_io = std.testing.io;
        server.config.media_recording_dir = rec_dir;
        server.config.media_recording_enabled = true;
        try std.testing.expect(server.startMediaRecorder("#retry"));
        const active = server.media_recorders.get("#retry").?;
        server.recordMediaPacket("#retry", "alice", .audio, "opus", 48000, 0, 0, 0, 20000, false, "accepted-payload");
        server.drainMediaRecorders();
        if (pending_rotation) {
            active.writer.pending_manifest = try active.writer.rotate();
            server.recordMediaPacket("#retry", "alice", .audio, "opus", 48000, 0, 0, 1, 20000, false, "queued-before-stop");
        }
        try std.testing.expect(server.stopMediaRecorder("#retry"));
        var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
        server.allocator = failing.allocator();
        // Keep the writer allocator healthy when targeting the server's final
        // sidecar; otherwise its earlier end-frame allocation fails first.
        if (fault != .final_manifest) active.writer.allocator = failing.allocator();
        server.drainMediaRecorders();
        server.allocator = alloc;
        active.writer.allocator = alloc;
        try std.testing.expect(failing.has_induced_failure);
        try std.testing.expect(server.media_recorders.get("#retry") == null);
        try std.testing.expect(server.media_recorder_head == active);
        try std.testing.expect(active.retired);
        try std.testing.expectEqual(Server.UpgradeContinuityBlocker.media_recording, server.upgradeContinuityBlockerLocked().?);
        if (pending_rotation) {
            try std.testing.expect(active.writer.pending_manifest != null);
            try std.testing.expect(!active.queue.isEmpty());
        } else if (fault == .final_manifest) {
            try std.testing.expect(active.final_manifest != null);
        } else {
            try std.testing.expect(active.final_manifest == null and active.writer.file != null);
            try std.testing.expectEqual(@as(u64, 1), active.writer.stats.packets_written);
        }
        server.drainMediaRecorders();
        try std.testing.expect(server.media_recorder_head == null);
        try std.testing.expect(server.upgradeContinuityBlockerLocked() == null);
        var dir = try tmp.dir.openDir(std.testing.io, "recordings", .{ .iterate = true });
        defer dir.close(std.testing.io);
        var segments: usize = 0;
        var manifests: usize = 0;
        var packets: u64 = 0;
        var it = dir.iterate();
        while (try it.next(std.testing.io)) |entry| {
            if (std.mem.endsWith(u8, entry.name, ".manifest.json")) manifests += 1;
            if (!std.mem.endsWith(u8, entry.name, ".onyxrec")) continue;
            segments += 1;
            const scanned = try media_record.scanFile(alloc, std.testing.io, dir, entry.name, null, 1 << 20);
            try std.testing.expect(scanned.finalized);
            packets += scanned.packet_count;
        }
        try std.testing.expectEqual(@as(usize, if (pending_rotation) 2 else 1), segments);
        try std.testing.expectEqual(segments, manifests);
        try std.testing.expectEqual(@as(u64, if (pending_rotation) 2 else 1), packets);
    }
}

test "rotateTicketKey moves current to previous and generates a fresh key" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const allocator = std.testing.allocator;
        var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const key_a = @as([@sizeOf(tls_resumption.TicketKey)]u8, @splat(0xAA));
        server.tls_ticket_key = key_a;
        server.tls_previous_ticket_key = null;

        // First rotation: A becomes previous, a fresh current is generated.
        server.rotateTicketKey();
        try std.testing.expect(server.tls_previous_ticket_key != null);
        try std.testing.expectEqualSlices(u8, &key_a, &server.tls_previous_ticket_key.?);
        try std.testing.expect(!std.mem.eql(u8, &key_a, &server.tls_ticket_key));

        // Second rotation: A is fully retired; the first-generated key becomes previous.
        const key_b = server.tls_ticket_key;
        server.rotateTicketKey();
        try std.testing.expectEqualSlices(u8, &key_b, &server.tls_previous_ticket_key.?);
        try std.testing.expect(!std.mem.eql(u8, &key_b, &server.tls_ticket_key));
    } else return error.SkipZigTest;
}

test "REHASH applyReloadedLimits: swaps class registry + throttle without double-free" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const allocator = std.testing.allocator;
        var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit(); // testing allocator fails on any leak / double-free below

        try std.testing.expect(server.conn_throttle == null);

        // First reload: enable the throttle + a custom class with a per-account cap.
        // node.id + listen.irc are required for parseToml to validate.
        const toml1 =
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[limits]
            \\throttle_connects = 5
            \\throttle_window = "10s"
            \\[class.vip]
            \\match_account = true
            \\max_per_account = 3
            \\
        ;
        var p1 = try config_format.parseToml(allocator, toml1, .{});
        try server.applyReloadedLimits(&p1);
        p1.deinit(allocator); // the registry duped everything; freeing parsed is safe
        try std.testing.expect(server.conn_throttle != null);
        try std.testing.expectEqual(@as(u32, 5), server.config.throttle_connects);
        try std.testing.expect(server.reload_class_registry != null);
        try std.testing.expectEqual(@as(u32, 3), server.config.class_registry.?.byName("vip").?.policy.max_per_account);

        // Second reload: disable the throttle + change the class — frees gen 1.
        const toml2 =
            \\[node]
            \\id = 1
            \\[listen]
            \\irc = 6680
            \\[limits]
            \\throttle_connects = 0
            \\[class.vip]
            \\match_account = true
            \\max_per_account = 7
            \\
        ;
        var p2 = try config_format.parseToml(allocator, toml2, .{});
        try server.applyReloadedLimits(&p2);
        p2.deinit(allocator);
        try std.testing.expect(server.conn_throttle == null); // throttle disabled
        try std.testing.expectEqual(@as(u32, 7), server.config.class_registry.?.byName("vip").?.policy.max_per_account);
    } else return error.SkipZigTest;
}

test "REHASH class registry OOM aborts staged config and retries cleanly" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var failing = std.testing.FailingAllocator.init(allocator, .{});
    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const old_text =
        \\[node]
        \\id = 1
        \\[listen]
        \\host = "127.0.0.1"
        \\irc = 6680
        \\[limits]
        \\throttle_connects = 4
        \\throttle_window = "10s"
        \\[class.user]
        \\require_sasl = false
        \\[class.trusted]
        \\match = ["10.0.0.0/8"]
        \\match_ident = "trusted*"
        \\match_host = "*.example.test"
        \\[[oper_groups]]
        \\name = "netadmin"
        \\privileges = ["server_rehash"]
        \\[[opers]]
        \\account = "old-admin"
        \\class = "netadmin"
    ;
    const new_text =
        \\[node]
        \\id = 1
        \\[listen]
        \\host = "127.0.0.1"
        \\irc = 6680
        \\[limits]
        \\max_clones_per_ip = 9
        \\nick_delay = "3s"
        \\throttle_connects = 8
        \\throttle_window = "20s"
        \\[class.user]
        \\require_sasl = true
        \\[class.trusted]
        \\match = ["10.0.0.0/8"]
        \\match_ident = "trusted*"
        \\match_host = "*.example.test"
        \\[[oper_groups]]
        \\name = "netadmin"
        \\privileges = ["server_rehash"]
        \\[[opers]]
        \\account = "new-admin"
        \\class = "netadmin"
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rehash-atomic.toml", .data = old_text });
    const path = try rehashTmpPath(allocator, tmp, "rehash-atomic.toml");
    defer allocator.free(path);
    server.config.config_path = path;
    server.config.crypto_io = std.testing.io;

    var old_parsed = try config_format.parseToml(allocator, old_text, .{});
    try server.applyReloadedLimits(&old_parsed);
    const old_bindings = try server.operBindingsFromConfig(old_parsed);
    server.reload_bindings = old_bindings;
    server.oper_registry = try oper_mod.OperRegistry.init(old_bindings);
    server.reload_parsed = old_parsed;
    old_parsed = undefined;

    const old_registry = server.oper_registry.?;
    const old_class_generation = server.policy_gen_class;
    const old_oper_bindings_ptr = server.reload_bindings.ptr;
    const old_parsed_opers_ptr = server.reload_parsed.?.opers.ptr;
    const old_class_registry_ptr = server.config.class_registry.?.classes.ptr;
    const old_modules_ptr = &module_manifest.Live.modules;
    const old_command_table_ptr = &module_manifest.Live.commands;
    const old_command_table_len = module_manifest.Live.commands.len;
    const old_rehash_handler = module_manifest.Live.lookupCommand("REHASH").?.spec.handler;

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rehash-atomic.toml", .data = new_text });
    const invocation = try irc_line.parseLine("REHASH");
    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.send_armed = true;
    conn.test_sendq_capture = true;
    defer {
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(allocator);
        if (server.rx().clients.get(id)) |live| {
            live.send_armed = false;
            _ = server.rx().clients.free(id);
        }
    }
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_rehash});
    try conn.session.setNick("RehashOp");

    var injected_failures: usize = 0;
    var allocation_offset: usize = 0;
    while (allocation_offset < 128) : (allocation_offset += 1) {
        failing.fail_index = failing.alloc_index + allocation_offset;
        failing.resize_fail_index = std.math.maxInt(usize);
        failing.has_induced_failure = false;
        conn.send_len = 0;
        try server.handleRehashParsedWithClassAllocator(conn, &invocation, failing.allocator());

        if (!failing.has_induced_failure) {
            const success_reply = conn.send_buf[0..conn.send_len];
            try std.testing.expect(std.mem.indexOf(u8, success_reply, "Configuration reloaded") != null);
            try std.testing.expectEqual(@as(u32, 9), server.config.max_clones_per_ip);
            try std.testing.expectEqual(@as(u64, 3000), server.config.nick_delay_ms);
            try std.testing.expectEqual(@as(u32, 8), server.config.throttle_connects);
            try std.testing.expectEqual(@as(u64, 20_000), server.config.throttle_window_ms);
            try std.testing.expectEqual(@as(usize, 8), server.conn_throttle.?.params.max_connects_per_window);
            try std.testing.expectEqual(@as(u64, 20_000), server.conn_throttle.?.params.window_ms);
            try std.testing.expect(server.config.class_registry.?.byName("user").?.policy.require_sasl);
            try std.testing.expectEqualStrings("new-admin", server.oper_registry.?.bindings[0].account_name);
            try std.testing.expect(server.reload_bindings.ptr != old_oper_bindings_ptr);
            try std.testing.expect(server.reload_parsed.?.opers.ptr != old_parsed_opers_ptr);
            try std.testing.expectEqual(old_modules_ptr, &module_manifest.Live.modules);
            try std.testing.expectEqual(old_command_table_ptr, &module_manifest.Live.commands);
            try std.testing.expectEqual(old_command_table_len, module_manifest.Live.commands.len);
            try std.testing.expectEqual(@intFromPtr(old_rehash_handler), @intFromPtr(module_manifest.Live.lookupCommand("REHASH").?.spec.handler));

            var admission_probe = ConnState.init(-1);
            admission_probe.overflow_allocator = allocator;
            admission_probe.test_sendq_capture = true;
            defer if (admission_probe.send_overflow.capacity > 0) admission_probe.send_overflow.deinit(allocator);
            server.assignConnClass(&admission_probe);
            try std.testing.expect(server.enforceClassAdmission(&admission_probe));
            break;
        }

        injected_failures += 1;
        const failure_reply = conn.send_buf[0..conn.send_len];
        try std.testing.expect(std.mem.indexOf(u8, failure_reply, "REHASH: out of memory; keeping current config") != null);
        try std.testing.expect(std.mem.indexOf(u8, failure_reply, "Configuration reloaded") == null);
        try std.testing.expectEqual(@as(u32, 0), server.config.max_clones_per_ip);
        try std.testing.expectEqual(@as(u64, 0), server.config.nick_delay_ms);
        try std.testing.expectEqual(@as(u32, 4), server.config.throttle_connects);
        try std.testing.expectEqual(@as(u64, 10_000), server.config.throttle_window_ms);
        try std.testing.expectEqual(@as(usize, 4), server.conn_throttle.?.params.max_connects_per_window);
        try std.testing.expectEqual(@as(u64, 10_000), server.conn_throttle.?.params.window_ms);
        try std.testing.expectEqual(old_class_generation, server.policy_gen_class);
        try std.testing.expectEqual(old_class_registry_ptr, server.config.class_registry.?.classes.ptr);
        try std.testing.expect(!server.config.class_registry.?.byName("user").?.policy.require_sasl);
        try std.testing.expect(server.conn_throttle != null);
        try std.testing.expect(server.reload_parsed.?.opers.ptr == old_parsed_opers_ptr);
        try std.testing.expectEqual(old_oper_bindings_ptr, server.reload_bindings.ptr);
        try std.testing.expectEqualStrings("old-admin", server.oper_registry.?.bindings[0].account_name);
        try std.testing.expectEqual(old_registry.bindings.ptr, server.oper_registry.?.bindings.ptr);
        try std.testing.expectEqual(old_modules_ptr, &module_manifest.Live.modules);
        try std.testing.expectEqual(old_command_table_ptr, &module_manifest.Live.commands);
        try std.testing.expectEqual(old_command_table_len, module_manifest.Live.commands.len);
        try std.testing.expectEqual(@intFromPtr(old_rehash_handler), @intFromPtr(module_manifest.Live.lookupCommand("REHASH").?.spec.handler));

        var admission_probe = ConnState.init(-1);
        admission_probe.overflow_allocator = allocator;
        admission_probe.test_sendq_capture = true;
        defer if (admission_probe.send_overflow.capacity > 0) admission_probe.send_overflow.deinit(allocator);
        server.assignConnClass(&admission_probe);
        try std.testing.expect(!server.enforceClassAdmission(&admission_probe));
    }
    try std.testing.expect(injected_failures > 0);
    try std.testing.expect(allocation_offset < 128);
    std.debug.print("REHASH class-policy allocation failpoints exercised: {d}\n", .{injected_failures});
}

test "same-nick atomic restore sends only safe deferred mesh departures" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    const CaptureLink = struct {
        offer_count: usize = 0,
        negative_count: usize = 0,
        negative_channel_len: u8 = 0,
        negative_channel: [64]u8 = undefined,
        negative_nick_len: u8 = 0,
        negative_nick: [64]u8 = undefined,

        pub fn supportsSessionReplicaV2(_: *const @This()) bool {
            return true;
        }

        pub fn sendSessionReplica(
            self: *@This(),
            kind: s2s_link.SessionReplicaKind,
            signed_payload: []const u8,
        ) !void {
            try std.testing.expect(signed_payload.len != 0);
            if (kind == .offer) self.offer_count += 1;
        }

        pub fn sendMembership(
            self: *@This(),
            channel: []const u8,
            nick: []const u8,
            status: u4,
            hlc: u64,
            present: bool,
            identity: s2s_link.S2sLink.MemberIdentity,
            setter: []const u8,
        ) !void {
            _ = status;
            _ = hlc;
            _ = identity;
            _ = setter;
            if (present) return;
            self.negative_count += 1;
            self.negative_channel_len = @intCast(@min(channel.len, self.negative_channel.len));
            @memcpy(
                self.negative_channel[0..self.negative_channel_len],
                channel[0..self.negative_channel_len],
            );
            self.negative_nick_len = @intCast(@min(nick.len, self.negative_nick.len));
            @memcpy(
                self.negative_nick[0..self.negative_nick_len],
                nick[0..self.negative_nick_len],
            );
        }

        pub fn sendNickChange(
            _: *@This(),
            old_nick: []const u8,
            new_nick: []const u8,
            identity: s2s_link.S2sLink.MemberIdentity,
            hlc: u64,
        ) !void {
            _ = old_nick;
            _ = new_nick;
            _ = identity;
            _ = hlc;
            return error.UnexpectedNickChange;
        }

        pub fn outbound(_: *const @This()) []const u8 {
            return "";
        }

        pub fn clearOutbound(_: *@This()) void {}
    };

    const Scenario = struct {
        fn run(portable: bool) !void {
            var ident = try node_identity.fromSeed(
                @as([32]u8, @splat(if (portable) 0xC7 else 0xC8)),
                if (portable) "same-nick-portable" else "same-nick-local",
            );
            defer ident.deinit();
            var server = Server.init(std.testing.allocator, .{
                .host = "127.0.0.1",
                .port = 0,
                .node_id = ident.shortId(),
                .node_identity = &ident,
                .crypto_io = std.testing.io,
                .session_migrate_on_detach = true,
            }) catch |err| switch (err) {
                error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
                else => return err,
            };
            defer server.deinit();

            const account = if (portable) "portable-same" else "local-same";
            const claimant_id = try addTestLocalClient(&server, "Shared", account);
            const target_id = try addTestLocalClient(&server, "Target", account);
            const claimant = server.connFor(claimant_id).?;
            const target_token: sessions_mod.Token = @splat(if (portable) 0xD7 else 0xD8);
            try std.testing.expect(server.sessions.adoptTokenGroup(
                account,
                monitorIdFromClient(target_id),
                target_token,
                portable,
            ));
            try server.world.restoreMember(
                "#same-nick-old",
                worldIdFromClient(claimant_id),
                world_model.MemberModes.fromModes(&.{.op}),
            );
            const snapshot = migration_relay.Snapshot{
                .nick = "Shared",
                .umodes = "+i",
                .channels = &.{},
                .account = account,
            };
            try std.testing.expect(server.restoreAndBindMigrationSnapshot(
                claimant_id,
                claimant,
                account,
                target_token,
                .join_existing,
                &snapshot,
            ));
            try std.testing.expectEqual(@as(usize, 0), claimant.session.sasl_server_nonce.len);
            try std.testing.expectEqual(
                @intFromPtr(&claimant.session.sasl_server_nonce_buf[0]),
                @intFromPtr(claimant.session.sasl_server_nonce.ptr),
            );
            try std.testing.expect(!claimant.session_mesh_announce_nick_change);
            try std.testing.expectEqual(@as(usize, 1), claimant.session_mesh_announce_parts.len);
            try std.testing.expectEqualStrings(
                "#same-nick-old",
                claimant.session_mesh_announce_parts[0].channel(),
            );
            try std.testing.expectEqual(portable, claimant.session_mesh_announce_requires_authority);

            if (portable) {
                try std.testing.expect(server.shipSessionMigration(
                    claimant_id,
                    claimant,
                    account,
                    target_token,
                ));
            }
            var capture = CaptureLink{};
            try std.testing.expect(server.queueDeferredSessionMeshAnnouncementsTo(
                claimant_id,
                &capture,
                claimant_id,
                claimant,
            ));
            if (portable) {
                // The signed exact snapshot is authoritative. A tokenless same-nick
                // PART could evict an independent survivor, so only OFFER is sent.
                try std.testing.expectEqual(@as(usize, 1), capture.offer_count);
                try std.testing.expectEqual(@as(usize, 0), capture.negative_count);
            } else {
                // Local TOKEN restores have no signed exact reconciliation. Their
                // unambiguous local predecessor must therefore send the retained
                // compatibility departure even though its display nick is stable.
                try std.testing.expectEqual(@as(usize, 0), capture.offer_count);
                try std.testing.expectEqual(@as(usize, 1), capture.negative_count);
                try std.testing.expectEqualStrings(
                    "#same-nick-old",
                    capture.negative_channel[0..capture.negative_channel_len],
                );
                try std.testing.expectEqualStrings(
                    "Shared",
                    capture.negative_nick[0..capture.negative_nick_len],
                );
            }
        }
    };

    try Scenario.run(false);
    try Scenario.run(true);
}

test "same-nick exact sibling close keeps restored mesh membership live" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = 2,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "same-nick-close";
    const claimant_id = try addTestLocalClient(&server, "Shared", account);
    const sibling_id = try addTestLocalClient(&server, "Sibling", account);
    const claimant = server.connFor(claimant_id).?;
    const sibling = server.connFor(sibling_id).?;
    server.world.unregisterNick(worldIdFromClient(sibling_id));
    try sibling.session.setNick("Shared");

    const target_token = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(sibling_id),
    ).?.token;
    try server.world.restoreMember(
        "#predecessor-only",
        worldIdFromClient(claimant_id),
        world_model.MemberModes.fromModes(&.{.op}),
    );
    const snapshot = migration_relay.Snapshot{
        .nick = "Shared",
        .umodes = "+i",
        .channels = &.{"#restored-current"},
        .account = account,
    };
    try std.testing.expect(server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        account,
        target_token,
        .join_existing,
        &snapshot,
    ));
    try std.testing.expect(!claimant.session_mesh_announce_nick_change);
    try std.testing.expect(!claimant.session_mesh_announce_requires_authority);
    try std.testing.expectEqual(@as(usize, 1), claimant.session_mesh_announce_parts.len);
    try std.testing.expect(server.world.isMember(
        "#restored-current",
        worldIdFromClient(claimant_id),
    ));
    // The survivor may legitimately join the restored image and rejoin a channel
    // that was old-only when restore staged the claimant's retained departure. A
    // later same-nick PART for either entry would now evict live sibling state.
    try server.world.restoreMember(
        "#restored-current",
        worldIdFromClient(sibling_id),
        world_model.MemberModes.fromModes(&.{.op}),
    );
    try server.world.restoreMember(
        "#predecessor-only",
        worldIdFromClient(sibling_id),
        world_model.MemberModes.fromModes(&.{.voice}),
    );
    try server.monitor.restoreOnline("Shared");
    try server.monitor.restoreTarget(monitorIdFromClient(claimant_id), "WatchedTarget");
    try std.testing.expectEqual(@as(usize, 1), server.monitor.watcherCount("WatchedTarget"));

    // Attach a real established peer so closeConn exercises the production
    // retraction fan-out and the receiver decodes exactly what crossed the wire.
    var remote: s2s_link.S2sLink = undefined;
    try remote.init(.{
        .allocator = allocator,
        .local_node_id = 1,
        .remote_node_id = 2,
        .local_epoch_ms = 1000,
        .server_name = "remote.test",
        .config = .{ .require_signed_frames = false },
    });
    defer remote.deinit();
    const local_link = try allocator.create(s2s_link.S2sLink);
    try local_link.init(.{
        .allocator = allocator,
        .local_node_id = 2,
        .remote_node_id = 1,
        .local_epoch_ms = 1001,
        .server_name = "local.test",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    const link_conn = server.rx().clients.get(link_id).?;
    link_conn.s2s = local_link;
    link_conn.send_armed = true;
    link_conn.overflow_allocator = allocator;

    try remote.start(50);
    try pumpLinkPair(&remote, local_link, allocator);
    try std.testing.expect(local_link.established());
    remote.clearOutbound();
    local_link.clearOutbound();
    resetTestSendQ(link_conn);

    // Allocating the peer link above may relocate the client slot array. Do not
    // dereference the earlier claimant pointer across that allocation boundary.
    const pending_claimant = server.connFor(claimant_id).?;
    const claimant_token = pending_claimant.token;
    if (comptime builtin.os.tag == .openbsd) {
        try std.testing.expect(pending_claimant.test_sendq_capture);
        try std.testing.expect(pending_claimant.send_len > pending_claimant.send_offset);
        // Capture owns no kernel operation. Explicitly stage the in-flight
        // SEND this close/CQE fixture models, then release it below.
        pending_claimant.send_armed = true;
    }
    try server.closeConn(claimant_token, "transport lost");
    const retained_claimant = server.connFor(claimant_id) orelse return error.TestUnexpectedResult;
    try std.testing.expect(retained_claimant.closing);
    try std.testing.expect(retained_claimant.send_armed);
    try server.handleSend(.{
        .token = claimant_token,
        .res = -@as(i32, @backingInt(linux.E.CANCELED)),
        .more = false,
        .notif = false,
    });
    try std.testing.expect(server.connFor(claimant_id) == null);
    try std.testing.expect(server.monitor.isOnline("Shared"));
    try std.testing.expectEqual(@as(usize, 0), server.monitor.watcherCount("WatchedTarget"));
    try std.testing.expectEqual(@as(usize, 0), server.monitor.monitorCount(monitorIdFromClient(claimant_id)));
    try std.testing.expectEqual(
        @as(?world_model.ClientId, worldIdFromClient(sibling_id)),
        server.world.findNick("Shared"),
    );
    try std.testing.expect(server.world.isMember(
        "#restored-current",
        worldIdFromClient(sibling_id),
    ));
    try std.testing.expect(server.world.isMember(
        "#predecessor-only",
        worldIdFromClient(sibling_id),
    ));

    const wire = try copyTestSendQ(allocator, server.connFor(link_id).?);
    defer allocator.free(wire);
    try remote.feed(wire, 500, 9);
    remote.processDeferredResidenceFrames(500);
    const changes = try remote.takeMembershipChanges();
    defer {
        for (changes) |*change| change.deinit(allocator);
        allocator.free(changes);
    }

    var predecessor_negatives: usize = 0;
    var current_negatives: usize = 0;
    var presence_negatives: usize = 0;
    for (changes) |change| {
        try std.testing.expectEqual(
            s2s_peer_mod.S2sPeer.MembershipDelta.Kind.parted,
            change.kind,
        );
        try std.testing.expectEqualStrings("Shared", change.nick);
        if (std.mem.eql(u8, change.channel, "#predecessor-only")) predecessor_negatives += 1;
        if (std.mem.eql(u8, change.channel, "#restored-current")) current_negatives += 1;
        if (isPresenceChannel(change.channel)) presence_negatives += 1;
    }
    try std.testing.expectEqual(@as(usize, 0), predecessor_negatives);
    try std.testing.expectEqual(@as(usize, 0), current_negatives);
    try std.testing.expectEqual(@as(usize, 0), presence_negatives);
}

test "atomic session restore and token bind preserve every component on allocation failure" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var fail_offset: usize = 0;
    while (fail_offset < 256) : (fail_offset += 1) {
        const completed = blk: {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
            var server = Server.init(failing.allocator(), .{
                .host = "127.0.0.1",
                .port = 0,
                .crypto_io = std.testing.io,
            }) catch |err| switch (err) {
                error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
                else => return err,
            };
            defer {
                failing.fail_index = std.math.maxInt(usize);
                server.deinit();
            }

            const account = "alloc-restore";
            const sibling_id = try addTestLocalClient(&server, "Restored", account);
            const claimant_id = try addTestLocalClient(&server, "DeviceB", account);
            const sibling = server.connFor(sibling_id).?;
            const claimant = server.connFor(claimant_id).?;

            try claimant.session.setRealname("Device B");
            claimant.session.setVisibleHost("old.example");
            claimant.session.setAway("old away");
            _ = claimant.session.setUmode(.bot, true);
            claimant.session.addCap(.echo_message);
            const original_nonce = "0123456789abcdef0123456789abcdef";
            claimant.session.setSaslServerNonce(original_nonce);

            const target_token: sessions_mod.Token = @splat(0xA5);
            const old_token: sessions_mod.Token = @splat(0xB6);
            try std.testing.expect(server.sessions.adoptTokenGroup(
                account,
                monitorIdFromClient(sibling_id),
                target_token,
                true,
            ));
            try std.testing.expect(server.sessions.adoptTokenGroup(
                account,
                monitorIdFromClient(claimant_id),
                old_token,
                false,
            ));
            const target_handle = server.sessions.resumeHandleForClient(
                account,
                monitorIdFromClient(sibling_id),
            ).?;
            const old_handle = server.sessions.resumeHandleForClient(
                account,
                monitorIdFromClient(claimant_id),
            ).?;
            try std.testing.expectEqualSlices(u8, &target_token, &target_handle.token);
            try std.testing.expectEqualSlices(u8, &old_token, &old_handle.token);
            try std.testing.expect(target_handle.portable);
            try std.testing.expect(!old_handle.portable);
            try std.testing.expect(server.sessions.markTokenReplicaDirty(target_token));
            try std.testing.expect(server.sessions.markTokenReplicaProjectionDirty(target_token));
            try std.testing.expect(server.sessions.markTokenReplicaProjectionDirty(old_token));
            const target_projection = try server.sessions.armTokenLocalChannelProjection(
                target_token,
                "#target-journal",
                true,
                world_model.MemberModes.fromModes(&.{.op}).bits,
            );
            const old_projection = try server.sessions.armTokenLocalChannelProjection(
                old_token,
                "#old-journal",
                false,
                world_model.MemberModes.fromModes(&.{.voice}).bits,
            );

            const sibling_common_modes = world_model.MemberModes.fromModes(&.{.op});
            const sibling_target_modes = world_model.MemberModes.fromModes(&.{.voice});
            const claimant_old_modes = world_model.MemberModes.fromModes(&.{.op});
            const claimant_common_modes = world_model.MemberModes.fromModes(&.{.voice});
            try server.world.restoreMember("#common", worldIdFromClient(sibling_id), sibling_common_modes);
            try server.world.restoreMember("#target", worldIdFromClient(sibling_id), sibling_target_modes);
            try server.world.restoreMember("#old", worldIdFromClient(claimant_id), claimant_old_modes);
            try server.world.restoreMember("#common", worldIdFromClient(claimant_id), claimant_common_modes);

            const desired_common_modes = world_model.MemberModes.fromModes(&.{ .op, .voice });
            const desired_target_modes = world_model.MemberModes.fromModes(&.{.op});
            const snapshot = migration_relay.Snapshot{
                .nick = "Restored",
                .umodes = "+i-B",
                .channels = &.{ "#common", "#target" },
                .channel_modes = &.{
                    @truncate(desired_common_modes.bits),
                    @truncate(desired_target_modes.bits),
                },
                .realname = "Restored Session",
                .host = "restored.example",
                .account = account,
                .away = "restored away",
                .username = "restored-user",
            };

            const claimant_send_len = claimant.send_len;
            const claimant_send_offset = claimant.send_offset;
            const sibling_send_len = sibling.send_len;
            const sibling_send_offset = sibling.send_offset;

            failing.fail_index = failing.alloc_index + fail_offset;
            const restored = server.restoreAndBindMigrationSnapshot(
                claimant_id,
                claimant,
                account,
                target_handle.token,
                .join_existing,
                &snapshot,
            );
            failing.fail_index = std.math.maxInt(usize);

            if (!restored) {
                try std.testing.expect(failing.has_induced_failure);

                // World and its exact membership modes remain byte-for-byte
                // equivalent to the preflight image.
                try std.testing.expectEqual(
                    @as(?world_model.ClientId, worldIdFromClient(sibling_id)),
                    server.world.findNick("Restored"),
                );
                try std.testing.expectEqual(
                    @as(?world_model.ClientId, worldIdFromClient(claimant_id)),
                    server.world.findNick("DeviceB"),
                );
                try std.testing.expectEqualStrings("Restored", server.world.nickOf(worldIdFromClient(sibling_id)).?);
                try std.testing.expectEqualStrings("DeviceB", server.world.nickOf(worldIdFromClient(claimant_id)).?);
                try std.testing.expectEqual(
                    sibling_common_modes.bits,
                    server.world.memberModes("#common", worldIdFromClient(sibling_id)).?.bits,
                );
                try std.testing.expectEqual(
                    sibling_target_modes.bits,
                    server.world.memberModes("#target", worldIdFromClient(sibling_id)).?.bits,
                );
                try std.testing.expectEqual(
                    claimant_old_modes.bits,
                    server.world.memberModes("#old", worldIdFromClient(claimant_id)).?.bits,
                );
                try std.testing.expectEqual(
                    claimant_common_modes.bits,
                    server.world.memberModes("#common", worldIdFromClient(claimant_id)).?.bits,
                );
                try std.testing.expect(!server.world.isMember("#target", worldIdFromClient(claimant_id)));

                // SessionStore keeps both authority domains and all mergeable
                // flags/journals untouched until both tickets can commit.
                const retained_old = server.sessions.resumeHandleForClient(
                    account,
                    monitorIdFromClient(claimant_id),
                ).?;
                const retained_target = server.sessions.resumeHandleForClient(
                    account,
                    monitorIdFromClient(sibling_id),
                ).?;
                try std.testing.expectEqualSlices(u8, &old_handle.token, &retained_old.token);
                try std.testing.expect(!retained_old.portable);
                try std.testing.expectEqualSlices(u8, &target_handle.token, &retained_target.token);
                try std.testing.expect(retained_target.portable);
                try std.testing.expect(!server.sessions.tokenReplicaDirty(old_handle.token));
                try std.testing.expect(server.sessions.tokenReplicaProjectionDirty(old_handle.token));
                try std.testing.expect(server.sessions.tokenReplicaDirty(target_handle.token));
                try std.testing.expect(server.sessions.tokenReplicaProjectionDirty(target_handle.token));
                const retained_old_projection = server.sessions.tokenLocalChannelProjection(
                    old_handle.token,
                    "#OLD-JOURNAL",
                ).?;
                const retained_target_projection = server.sessions.tokenLocalChannelProjection(
                    target_handle.token,
                    "#TARGET-JOURNAL",
                ).?;
                try std.testing.expectEqual(old_projection.generation, retained_old_projection.generation);
                try std.testing.expectEqual(old_projection.present, retained_old_projection.present);
                try std.testing.expectEqual(old_projection.member_mode_bits, retained_old_projection.member_mode_bits);
                try std.testing.expectEqual(target_projection.generation, retained_target_projection.generation);
                try std.testing.expectEqual(target_projection.present, retained_target_projection.present);
                try std.testing.expectEqual(target_projection.member_mode_bits, retained_target_projection.member_mode_bits);

                // The live profile, deferred sidecar journal, and every local
                // SendQ are still the exact pre-call connection image.
                try std.testing.expectEqualStrings("DeviceB", claimant.session.displayName());
                try std.testing.expectEqualStrings(account, claimant.session.account().?);
                try std.testing.expectEqualStrings("Device B", claimant.session.realname());
                try std.testing.expectEqualStrings("old.example", claimant.session.host());
                try std.testing.expectEqualStrings("old away", claimant.session.awayMessage().?);
                try std.testing.expect(claimant.session.hasUmode(.bot));
                try std.testing.expect(!claimant.session.hasUmode(.invisible));
                try std.testing.expect(claimant.session.hasCap(.echo_message));
                try std.testing.expectEqualStrings(original_nonce, claimant.session.sasl_server_nonce);
                try std.testing.expectEqual(
                    @intFromPtr(&claimant.session.sasl_server_nonce_buf[0]),
                    @intFromPtr(claimant.session.sasl_server_nonce.ptr),
                );
                try std.testing.expect(!claimant.session_mesh_announce_pending);
                try std.testing.expect(!claimant.session_mesh_announce_token_bound);
                try std.testing.expect(!claimant.session_mesh_announce_requires_authority);
                try std.testing.expect(std.mem.allEqual(
                    u8,
                    &claimant.session_mesh_announce_token,
                    0,
                ));
                try std.testing.expect(!claimant.session_mesh_announce_old_retracted);
                try std.testing.expect(!claimant.session_mesh_announce_nick_change);
                try std.testing.expectEqual(@as(u8, 0), claimant.session_mesh_announce_old_nick_len);
                try std.testing.expect(std.mem.allEqual(
                    u8,
                    &claimant.session_mesh_announce_old_nick,
                    0,
                ));
                try std.testing.expectEqual(@as(u8, 0), claimant.session_mesh_announce_old_identity.username_len);
                try std.testing.expectEqual(@as(u16, 0), claimant.session_mesh_announce_old_identity.realname_len);
                try std.testing.expectEqual(@as(u8, 0), claimant.session_mesh_announce_old_identity.host_len);
                try std.testing.expectEqual(@as(u8, 0), claimant.session_mesh_announce_old_identity.account_len);
                try std.testing.expectEqual(@as(u8, 0), claimant.session_mesh_announce_old_identity.real_host_len);
                try std.testing.expectEqual(@as(u8, 0), claimant.session_mesh_announce_old_identity.certfp_len);
                try std.testing.expectEqual(@as(usize, 0), claimant.session_mesh_announce_parts.len);
                try std.testing.expectEqual(claimant_send_len, claimant.send_len);
                try std.testing.expectEqual(claimant_send_offset, claimant.send_offset);
                try std.testing.expectEqual(sibling_send_len, sibling.send_len);
                try std.testing.expectEqual(sibling_send_offset, sibling.send_offset);
                break :blk false;
            }

            // The first allocation-complete pass installs the entire World,
            // SessionStore, profile, and deferred compatibility image together.
            try std.testing.expectEqual(
                @as(?world_model.ClientId, worldIdFromClient(sibling_id)),
                server.world.findNick("Restored"),
            );
            try std.testing.expect(server.world.findNick("DeviceB") == null);
            try std.testing.expect(server.world.nickOf(worldIdFromClient(claimant_id)) == null);
            try std.testing.expect(!server.world.isMember("#old", worldIdFromClient(claimant_id)));
            try std.testing.expectEqual(
                desired_common_modes.bits,
                server.world.memberModes("#common", worldIdFromClient(claimant_id)).?.bits,
            );
            try std.testing.expectEqual(
                desired_target_modes.bits,
                server.world.memberModes("#target", worldIdFromClient(claimant_id)).?.bits,
            );
            try std.testing.expectEqual(
                sibling_common_modes.bits,
                server.world.memberModes("#common", worldIdFromClient(sibling_id)).?.bits,
            );
            try std.testing.expectEqual(
                sibling_target_modes.bits,
                server.world.memberModes("#target", worldIdFromClient(sibling_id)).?.bits,
            );

            const rebound = server.sessions.resumeHandleForClient(
                account,
                monitorIdFromClient(claimant_id),
            ).?;
            try std.testing.expectEqualSlices(u8, &target_handle.token, &rebound.token);
            try std.testing.expect(rebound.portable);
            try std.testing.expect(server.sessions.tokenReplicaDirty(target_handle.token));
            try std.testing.expect(server.sessions.tokenReplicaProjectionDirty(target_handle.token));
            try std.testing.expect(server.sessions.tokenLocalChannelProjection(
                target_handle.token,
                "#old-journal",
            ) != null);
            try std.testing.expect(server.sessions.tokenLocalChannelProjection(
                target_handle.token,
                "#target-journal",
            ) != null);

            try std.testing.expectEqualStrings("Restored", claimant.session.displayName());
            try std.testing.expectEqualStrings(account, claimant.session.account().?);
            try std.testing.expectEqualStrings("Restored Session", claimant.session.realname());
            try std.testing.expectEqualStrings("restored-user", claimant.session.username());
            try std.testing.expectEqualStrings("restored.example", claimant.session.host());
            try std.testing.expectEqualStrings("restored away", claimant.session.awayMessage().?);
            try std.testing.expect(claimant.session.hasUmode(.invisible));
            try std.testing.expect(!claimant.session.hasUmode(.bot));
            try std.testing.expect(claimant.session.hasCap(.echo_message));
            try std.testing.expectEqualStrings(original_nonce, claimant.session.sasl_server_nonce);
            try std.testing.expectEqual(
                @intFromPtr(&claimant.session.sasl_server_nonce_buf[0]),
                @intFromPtr(claimant.session.sasl_server_nonce.ptr),
            );
            try std.testing.expect(claimant.session_mesh_announce_pending);
            try std.testing.expect(claimant.session_mesh_announce_token_bound);
            try std.testing.expect(claimant.session_mesh_announce_requires_authority);
            try std.testing.expectEqualSlices(u8, &target_handle.token, &claimant.session_mesh_announce_token);
            // The target sibling already owns the restored nick. This is a
            // non-exclusive attachment transition, so the claimant must not
            // publish a tokenless NICK that could rename the shared identity.
            try std.testing.expect(!claimant.session_mesh_announce_nick_change);
            try std.testing.expectEqualStrings(
                "DeviceB",
                claimant.session_mesh_announce_old_nick[0..claimant.session_mesh_announce_old_nick_len],
            );
            // DeviceB's rendered identity leaves both its old-only channel and
            // the common channel before this transport attaches to Restored's
            // already-live identity. Preserve both mesh negatives; suppressing
            // #common merely because the target sibling remains would strand a
            // stale DeviceB membership on peers.
            try std.testing.expectEqual(@as(usize, 2), claimant.session_mesh_announce_parts.len);
            var saw_old = false;
            var saw_common = false;
            for (claimant.session_mesh_announce_parts) |part| {
                saw_old = saw_old or std.ascii.eqlIgnoreCase(part.channel(), "#old");
                saw_common = saw_common or std.ascii.eqlIgnoreCase(part.channel(), "#common");
            }
            try std.testing.expect(saw_old);
            try std.testing.expect(saw_common);
            try std.testing.expect(claimant.send_len > claimant_send_len);
            try std.testing.expect(sibling.send_len > sibling_send_len);
            break :blk true;
        };
        if (completed) break;
    } else return error.TestUnexpectedResult;
}

test "session-foundation adversarial: rejected ordinary JOIN OOM restores the exact prior local projection" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var server = Server.init(failing.allocator(), .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        failing.fail_index = std.math.maxInt(usize);
        server.deinit();
    }

    const id = try addTestLocalClient(&server, "Joiner", "join-rollback");
    const conn = server.connFor(id).?;
    const handle = server.sessions.resumeHandleForClient(
        "join-rollback",
        monitorIdFromClient(id),
    ).?;
    const prior = try server.sessions.armTokenLocalChannelProjection(
        handle.token,
        "#join-rollback",
        true,
        world_model.MemberModes.fromModes(&.{.op}).bits,
    );

    conn.send_len = 0;
    conn.send_offset = 0;
    failing.fail_index = failing.alloc_index;
    var parsed = try irc_line.parseLine("JOIN #join-rollback");
    try server.handleJoin(id, conn, &parsed);
    failing.fail_index = std.math.maxInt(usize);

    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expect(!server.world.channelExists("#join-rollback"));
    try std.testing.expect(!server.world.isMember("#join-rollback", worldIdFromClient(id)));
    const retained = server.sessions.tokenLocalChannelProjection(
        handle.token,
        "#JOIN-ROLLBACK",
    ).?;
    try std.testing.expectEqual(prior.generation, retained.generation);
    try std.testing.expect(retained.present);
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{.op}).bits,
        retained.member_mode_bits,
    );
    try std.testing.expectEqual(
        @as(usize, 0),
        countOccurrences(conn.send_buf[0..conn.send_len], " JOIN #join-rollback\r\n"),
    );

    // A clean retry may supersede the retained producer and complete normally;
    // the rejected attempt must not create an extra logical JOIN.
    conn.send_len = 0;
    conn.send_offset = 0;
    try server.handleJoin(id, conn, &parsed);
    try std.testing.expect(server.world.isMember("#join-rollback", worldIdFromClient(id)));
    try std.testing.expect(server.sessions.tokenLocalChannelProjection(
        handle.token,
        "#join-rollback",
    ) == null);
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(conn.send_buf[0..conn.send_len], " JOIN #join-rollback\r\n"),
    );
}

test "session-foundation adversarial: rejected auto-clone prepare and seated commit OOM restore the prior projection" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    const Scenario = struct {
        fn run(fail_offset: usize) !void {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
            var server = Server.init(failing.allocator(), .{
                .host = "127.0.0.1",
                .port = 0,
                .crypto_io = std.testing.io,
            }) catch |err| switch (err) {
                error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
                else => return err,
            };
            defer {
                failing.fail_index = std.math.maxInt(usize);
                server.deinit();
            }

            const owner_id = try addTestLocalClient(&server, "Owner", "clone-owner");
            const joiner_id = try addTestLocalClient(&server, "Joiner", "clone-joiner");
            const joiner = server.connFor(joiner_id).?;
            try server.world.restoreMember(
                "#clone-pool",
                worldIdFromClient(owner_id),
                world_model.MemberModes.fromModes(&.{.founder}),
            );
            try server.world.setChannelLimit("#clone-pool", 1);
            _ = try server.world.setChannelExtFlag("#clone-pool", .cloneable, true);

            const handle = server.sessions.resumeHandleForClient(
                "clone-joiner",
                monitorIdFromClient(joiner_id),
            ).?;
            const prior = try server.sessions.armTokenLocalChannelProjection(
                handle.token,
                "#clone-pool1",
                true,
                world_model.MemberModes.fromModes(&.{.voice}).bits,
            );

            joiner.send_len = 0;
            joiner.send_offset = 0;
            failing.fail_index = failing.alloc_index + fail_offset;
            var parsed = try irc_line.parseLine("JOIN #clone-pool");
            const result = server.handleJoin(joiner_id, joiner, &parsed);
            failing.fail_index = std.math.maxInt(usize);
            if (result) |_| {
                // The clone commit catches World JOIN OOM and renders a retryable
                // command failure. Template preparation propagates its OOM.
                try std.testing.expect(fail_offset == 1);
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expectEqual(@as(usize, 0), fail_offset);
            }

            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expect(!server.world.channelExists("#clone-pool1"));
            try std.testing.expect(!server.world.isMember(
                "#clone-pool1",
                worldIdFromClient(joiner_id),
            ));
            const retained = server.sessions.tokenLocalChannelProjection(
                handle.token,
                "#CLONE-POOL1",
            ).?;
            try std.testing.expectEqual(prior.generation, retained.generation);
            try std.testing.expect(retained.present);
            try std.testing.expectEqual(
                world_model.MemberModes.fromModes(&.{.voice}).bits,
                retained.member_mode_bits,
            );
            try std.testing.expectEqual(
                @as(usize, 0),
                countOccurrences(joiner.send_buf[0..joiner.send_len], " JOIN #clone-pool1\r\n"),
            );
        }
    };

    // A minimal template owns only its destination-name allocation before the
    // seated World JOIN, so offsets zero and one hit the two rejection legs.
    try Scenario.run(0);
    try Scenario.run(1);
}

test "session-foundation adversarial: rejected clone CREATE seated commit OOM restores the prior projection" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var server = Server.init(failing.allocator(), .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        failing.fail_index = std.math.maxInt(usize);
        server.deinit();
    }

    const id = try addTestLocalClient(&server, "Creator", "create-rollback");
    const conn = server.connFor(id).?;
    try server.world.restoreMember(
        "#create-source",
        worldIdFromClient(id),
        world_model.MemberModes.fromModes(&.{.founder}),
    );
    const handle = server.sessions.resumeHandleForClient(
        "create-rollback",
        monitorIdFromClient(id),
    ).?;
    const prior = try server.sessions.armTokenLocalChannelProjection(
        handle.token,
        "#create-target",
        true,
        world_model.MemberModes.fromModes(&.{.op}).bits,
    );

    conn.send_len = 0;
    conn.send_offset = 0;
    // The minimal prepared template first duplicates the destination. The next
    // allocation belongs to commitSeated's absent-channel World JOIN.
    failing.fail_index = failing.alloc_index + 1;
    var parsed = try irc_line.parseLine("CREATE #create-target +nt #create-source");
    try server.handleCreate(id, conn, &parsed);
    failing.fail_index = std.math.maxInt(usize);

    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expect(!server.world.channelExists("#create-target"));
    try std.testing.expect(!server.world.isMember("#create-target", worldIdFromClient(id)));
    const retained = server.sessions.tokenLocalChannelProjection(
        handle.token,
        "#CREATE-TARGET",
    ).?;
    try std.testing.expectEqual(prior.generation, retained.generation);
    try std.testing.expect(retained.present);
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{.op}).bits,
        retained.member_mode_bits,
    );
    try std.testing.expectEqual(
        @as(usize, 0),
        countOccurrences(conn.send_buf[0..conn.send_len], " JOIN #create-target\r\n"),
    );
}

test "session-foundation adversarial: detached RESUME overlays absent present and status journals before any output" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "resume-overlay";
    const ghost_id = try addTestLocalClient(&server, "Restored", account);
    const claimant_id = try addTestLocalClient(&server, "DeviceB", account);
    const claimant = server.connFor(claimant_id).?;
    const target = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(ghost_id),
    ).?;

    // Model a detached token owner without leaving a live World lookup behind.
    try std.testing.expect(server.sessions.markDetached(account, monitorIdFromClient(ghost_id)));
    server.world.removeClient(worldIdFromClient(ghost_id));

    const absent = try server.sessions.armTokenLocalChannelProjection(
        target.token,
        "#snapshot-stale",
        false,
        0,
    );
    const present = try server.sessions.armTokenLocalChannelProjection(
        target.token,
        "#journal-fresh",
        true,
        world_model.MemberModes.fromModes(&.{.voice}).bits,
    );
    const status = try server.sessions.armTokenLocalChannelProjection(
        target.token,
        "#status-overlay",
        true,
        world_model.MemberModes.fromModes(&.{ .op, .voice }).bits,
    );
    const snapshot = migration_relay.Snapshot{
        .nick = "Restored",
        .umodes = "+i",
        .channels = &.{ "#snapshot-stale", "#status-overlay" },
        .channel_modes = &.{ 0, world_model.MemberModes.fromModes(&.{.voice}).bits },
        .account = account,
    };

    claimant.send_len = 0;
    claimant.send_offset = 0;
    try std.testing.expect(server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        account,
        target.token,
        .join_existing,
        &snapshot,
    ));

    try std.testing.expect(!server.world.isMember(
        "#snapshot-stale",
        worldIdFromClient(claimant_id),
    ));
    const journal_fresh_modes = server.world.memberModes(
        "#journal-fresh",
        worldIdFromClient(claimant_id),
    ) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{.voice}).bits,
        journal_fresh_modes.bits,
    );
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{ .op, .voice }).bits,
        server.world.memberModes("#status-overlay", worldIdFromClient(claimant_id)).?.bits,
    );
    const output = claimant.send_buf[0..claimant.send_len];
    try std.testing.expect(std.mem.indexOf(u8, output, " JOIN #snapshot-stale") == null);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(output, " JOIN #journal-fresh\r\n"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(output, " JOIN #status-overlay\r\n"));

    // The merged retry image remains durable because the target token still has
    // a detached row. RESUME must bind the claimant without consuming it.
    const rebound = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(claimant_id),
    ).?;
    try std.testing.expectEqualSlices(u8, &target.token, &rebound.token);
    try std.testing.expectEqual(absent.generation, server.sessions.tokenLocalChannelProjection(
        target.token,
        "#SNAPSHOT-STALE",
    ).?.generation);
    try std.testing.expectEqual(present.generation, server.sessions.tokenLocalChannelProjection(
        target.token,
        "#JOURNAL-FRESH",
    ).?.generation);
    try std.testing.expectEqual(status.generation, server.sessions.tokenLocalChannelProjection(
        target.token,
        "#STATUS-OVERLAY",
    ).?.generation);
}

test "session-foundation adversarial: detached RESUME overlays the full journal capacity with case-insensitive collisions" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "resume-overlay-capacity";
    const ghost_id = try addTestLocalClient(&server, "Capacity", account);
    const claimant_id = try addTestLocalClient(&server, "Device", account);
    const claimant = server.connFor(claimant_id).?;
    const target = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(ghost_id),
    ).?;
    try std.testing.expect(server.sessions.markDetached(account, monitorIdFromClient(ghost_id)));
    server.world.removeClient(worldIdFromClient(ghost_id));

    const Cases = struct {
        channel: []const u8,
        present: bool,
        bits: u8,
    };
    const cases = [_]Cases{
        .{ .channel = "#c0", .present = false, .bits = 0 },
        .{ .channel = "#C1", .present = true, .bits = world_model.MemberModes.fromModes(&.{.op}).bits },
        .{ .channel = "#c2", .present = true, .bits = world_model.MemberModes.fromModes(&.{.voice}).bits },
        .{ .channel = "#c3", .present = true, .bits = world_model.MemberModes.fromModes(&.{ .op, .voice }).bits },
        .{ .channel = "#c4", .present = false, .bits = 0 },
        .{ .channel = "#c5", .present = true, .bits = 0 },
        .{ .channel = "#c6", .present = true, .bits = world_model.MemberModes.fromModes(&.{.voice}).bits },
        .{ .channel = "#c7", .present = true, .bits = world_model.MemberModes.fromModes(&.{.op}).bits },
    };
    for (cases) |case| _ = try server.sessions.armTokenLocalChannelProjection(
        target.token,
        case.channel,
        case.present,
        case.bits,
    );

    const snapshot = migration_relay.Snapshot{
        .nick = "Capacity",
        .umodes = "+i",
        .channels = &.{ "#C0", "#c1", "#snapshot-only" },
        .channel_modes = &.{ 0, world_model.MemberModes.fromModes(&.{.voice}).bits, 0 },
        .account = account,
    };
    claimant.send_len = 0;
    claimant.send_offset = 0;
    try std.testing.expect(server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        account,
        target.token,
        .join_existing,
        &snapshot,
    ));

    const wid = worldIdFromClient(claimant_id);
    try std.testing.expect(!server.world.isMember("#c0", wid));
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{.op}).bits,
        server.world.memberModes("#c1", wid).?.bits,
    );
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{.voice}).bits,
        server.world.memberModes("#c2", wid).?.bits,
    );
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{ .op, .voice }).bits,
        server.world.memberModes("#c3", wid).?.bits,
    );
    try std.testing.expect(!server.world.isMember("#c4", wid));
    try std.testing.expectEqual(@as(u8, 0), server.world.memberModes("#c5", wid).?.bits);
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{.voice}).bits,
        server.world.memberModes("#c6", wid).?.bits,
    );
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{.op}).bits,
        server.world.memberModes("#c7", wid).?.bits,
    );
    try std.testing.expect(server.world.isMember("#snapshot-only", wid));
    try std.testing.expectEqual(@as(usize, 7), server.world.channelCountOf(wid));
    try std.testing.expect(std.mem.indexOf(
        u8,
        claimant.send_buf[0..claimant.send_len],
        " JOIN #C0",
    ) == null);

    var retained_buf: [sessions_mod.local_channel_projection_capacity]sessions_mod.LocalChannelProjection = undefined;
    try std.testing.expectEqual(
        sessions_mod.local_channel_projection_capacity,
        server.sessions.tokenLocalChannelProjectionsInto(target.token, &retained_buf).len,
    );
}

test "session-foundation adversarial: KICK privately reaches every exact attachment while a same-nick token survives" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const actor_id = try addTestLocalClient(&server, "Actor", "actor");
    const primary_id = try addTestLocalClient(&server, "Shared", "shared-kick");
    const exact_id = try addTestLocalClient(&server, "Exact", "shared-kick");
    const survivor_id = try addTestLocalClient(&server, "Survivor", "shared-kick");
    const actor = server.connFor(actor_id).?;
    const primary = server.connFor(primary_id).?;
    const exact = server.connFor(exact_id).?;
    const survivor = server.connFor(survivor_id).?;

    server.world.unregisterNick(worldIdFromClient(exact_id));
    server.world.unregisterNick(worldIdFromClient(survivor_id));
    try exact.session.setNick("Shared");
    try survivor.session.setNick("Shared");
    const exact_token = server.sessions.resumeHandleForClient(
        "shared-kick",
        monitorIdFromClient(primary_id),
    ).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup(
        "shared-kick",
        monitorIdFromClient(exact_id),
        exact_token,
    ));
    const survivor_token = server.sessions.resumeHandleForClient(
        "shared-kick",
        monitorIdFromClient(survivor_id),
    ).?.token;
    try std.testing.expect(!std.crypto.timing_safe.eql(
        sessions_mod.Token,
        exact_token,
        survivor_token,
    ));

    try server.world.restoreMember(
        "#private-kick",
        worldIdFromClient(actor_id),
        world_model.MemberModes.fromModes(&.{.founder}),
    );
    try server.world.restoreMember("#private-kick", worldIdFromClient(primary_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#private-kick", worldIdFromClient(exact_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#private-kick", worldIdFromClient(survivor_id), world_model.MemberModes.empty());

    for ([_]*ConnState{ actor, primary, exact, survivor }) |conn| {
        conn.send_len = 0;
        conn.send_offset = 0;
    }
    var parsed = try irc_line.parseLine("KICK #private-kick Shared :one token only");
    try server.handleKick(actor_id, actor, &parsed);

    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(primary.send_buf[0..primary.send_len], " KICK #private-kick Shared"),
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(exact.send_buf[0..exact.send_len], " KICK #private-kick Shared"),
    );
    try std.testing.expectEqual(
        @as(usize, 0),
        countOccurrences(actor.send_buf[0..actor.send_len], " KICK #private-kick Shared"),
    );
    try std.testing.expectEqual(
        @as(usize, 0),
        countOccurrences(survivor.send_buf[0..survivor.send_len], " KICK #private-kick Shared"),
    );
    try std.testing.expect(!server.world.isMember("#private-kick", worldIdFromClient(primary_id)));
    try std.testing.expect(!server.world.isMember("#private-kick", worldIdFromClient(exact_id)));
    try std.testing.expect(server.world.isMember("#private-kick", worldIdFromClient(survivor_id)));
    try std.testing.expect(server.sessions.tokenLocalChannelProjection(
        exact_token,
        "#private-kick",
    ) == null);
}

test "session-foundation adversarial: absent projector converges live exact rows but retains work for a detached sibling" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "projector-detached";
    const primary_id = try addTestLocalClient(&server, "Shared", account);
    const ghost_id = try addTestLocalClient(&server, "Ghost", account);
    const survivor_id = try addTestLocalClient(&server, "Survivor", account);
    const primary = server.connFor(primary_id).?;
    const ghost = server.connFor(ghost_id).?;
    const survivor = server.connFor(survivor_id).?;
    server.world.unregisterNick(worldIdFromClient(ghost_id));
    server.world.unregisterNick(worldIdFromClient(survivor_id));
    try ghost.session.setNick("Shared");
    try survivor.session.setNick("Shared");

    const exact_token = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(primary_id),
    ).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup(
        account,
        monitorIdFromClient(ghost_id),
        exact_token,
    ));
    const survivor_token = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(survivor_id),
    ).?.token;
    try std.testing.expect(!std.crypto.timing_safe.eql(
        sessions_mod.Token,
        exact_token,
        survivor_token,
    ));

    try server.world.restoreMember("#project-absent", worldIdFromClient(primary_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#project-absent", worldIdFromClient(ghost_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#project-absent", worldIdFromClient(survivor_id), world_model.MemberModes.empty());
    try std.testing.expect(server.sessions.markDetached(account, monitorIdFromClient(ghost_id)));
    for ([_]*ConnState{ primary, ghost, survivor }) |conn| {
        conn.send_len = 0;
        conn.send_offset = 0;
    }

    const projection = try server.sessions.armTokenLocalChannelProjection(
        exact_token,
        "#project-absent",
        false,
        0,
    );
    try std.testing.expect(!server.projectLocalChannelProjection(.{
        .token = exact_token,
        .projection = projection,
    }, false));

    try std.testing.expect(!server.world.isMember("#project-absent", worldIdFromClient(primary_id)));
    try std.testing.expect(server.world.isMember("#project-absent", worldIdFromClient(ghost_id)));
    try std.testing.expect(server.world.isMember("#project-absent", worldIdFromClient(survivor_id)));
    try std.testing.expectEqual(projection.generation, server.sessions.tokenLocalChannelProjection(
        exact_token,
        "#PROJECT-ABSENT",
    ).?.generation);
    try std.testing.expectEqual(@as(usize, 0), primary.send_len);
    try std.testing.expectEqual(@as(usize, 0), ghost.send_len);
    try std.testing.expectEqual(@as(usize, 0), survivor.send_len);
}

test "session-foundation locked rows: folded exact owner survives while a current detached sibling is excluded" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const owner_id = try addTestLocalClient(&server, "Shared", "Alice");
    const detached_id = try addTestLocalClient(&server, "Retired", "ALICE");
    const claimant_id = try addTestLocalClient(&server, "Device", "aLiCe");
    const claimant = server.connFor(claimant_id).?;
    const target = server.sessions.resumeHandleForClient(
        "Alice",
        monitorIdFromClient(owner_id),
    ).?;
    try std.testing.expect(server.sessions.joinTokenGroup(
        "ALICE",
        monitorIdFromClient(detached_id),
        target.token,
    ));
    try std.testing.expect(server.sessions.markDetached(
        "ALICE",
        monitorIdFromClient(detached_id),
    ));
    server.world.removeClient(worldIdFromClient(detached_id));
    try server.world.restoreMember(
        "#folded-current",
        worldIdFromClient(owner_id),
        world_model.MemberModes.fromModes(&.{.op}),
    );

    const snapshot = migration_relay.Snapshot{
        .nick = "Shared",
        .umodes = "+i",
        .channels = &.{"#folded-current"},
        .channel_modes = &.{world_model.MemberModes.fromModes(&.{.voice}).bits},
        .account = "ALICE",
    };
    claimant.send_len = 0;
    claimant.send_offset = 0;
    try std.testing.expect(server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        "aLiCe",
        target.token,
        .join_existing,
        &snapshot,
    ));

    // The attached exact owner in another folded map keeps the rendered nick.
    // The detached exact sibling is part of the frozen row image but must not be
    // treated as a live World participant.
    try std.testing.expectEqual(
        @as(?world_model.ClientId, worldIdFromClient(owner_id)),
        server.world.findNick("Shared"),
    );
    try std.testing.expect(server.world.nickOf(worldIdFromClient(claimant_id)) == null);
    try std.testing.expect(server.world.nickOf(worldIdFromClient(detached_id)) == null);
    try std.testing.expect(server.world.isMember("#folded-current", worldIdFromClient(owner_id)));
    try std.testing.expect(server.world.isMember("#folded-current", worldIdFromClient(claimant_id)));
    try std.testing.expect(!server.world.isMember("#folded-current", worldIdFromClient(detached_id)));
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{.voice}).bits,
        server.world.memberModes("#folded-current", worldIdFromClient(claimant_id)).?.bits,
    );
    try std.testing.expectEqualStrings("Shared", claimant.session.displayName());
    const rebound = server.sessions.resumeHandleForClient(
        "aLiCe",
        monitorIdFromClient(claimant_id),
    ).?;
    try std.testing.expectEqualSlices(u8, &target.token, &rebound.token);
    const detached_rows = try server.sessions.copySessionsAlloc(server.allocator, "ALICE");
    defer server.allocator.free(detached_rows);
    try std.testing.expectEqual(@as(usize, 1), detached_rows.len);
    try std.testing.expect(!detached_rows[0].attached);
    try std.testing.expectEqualSlices(u8, &target.token, &detached_rows[0].token);
}

test "session-foundation locked rows: duplicate client across folded accounts fails closed and clean retry succeeds" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const owner_id = try addTestLocalClient(&server, "Owner", "Dupe");
    const claimant_id = try addTestLocalClient(&server, "Claimant", "dupe");
    const claimant = server.connFor(claimant_id).?;
    const target = server.sessions.resumeHandleForClient(
        "Dupe",
        monitorIdFromClient(owner_id),
    ).?;
    const prior = server.sessions.resumeHandleForClient(
        "dupe",
        monitorIdFromClient(claimant_id),
    ).?;
    const conflicting: sessions_mod.Token = @splat(0xD7);
    _ = try server.sessions.attach(
        "DUPE",
        monitorIdFromClient(claimant_id),
        conflicting,
        3,
    );
    const snapshot = migration_relay.Snapshot{
        .nick = "Owner",
        .umodes = "+i",
        .channels = &.{"#dupe-safe"},
        .channel_modes = &.{0},
        .account = "dupe",
    };

    const claimant_send_len = claimant.send_len;
    const claimant_send_offset = claimant.send_offset;
    try std.testing.expect(!server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        "dupe",
        target.token,
        .join_existing,
        &snapshot,
    ));
    try std.testing.expectEqualStrings("Claimant", claimant.session.displayName());
    try std.testing.expectEqual(
        @as(?world_model.ClientId, worldIdFromClient(claimant_id)),
        server.world.findNick("Claimant"),
    );
    try std.testing.expectEqual(
        @as(?world_model.ClientId, worldIdFromClient(owner_id)),
        server.world.findNick("Owner"),
    );
    try std.testing.expect(!server.world.channelExists("#dupe-safe"));
    try std.testing.expectEqual(claimant_send_len, claimant.send_len);
    try std.testing.expectEqual(claimant_send_offset, claimant.send_offset);
    const retained = server.sessions.resumeHandleForClient(
        "dupe",
        monitorIdFromClient(claimant_id),
    ).?;
    try std.testing.expectEqualSlices(u8, &prior.token, &retained.token);

    // Removing the corrupt duplicate and retrying also proves the failed ticket
    // released its exclusive lock and left every authority row reusable.
    try std.testing.expect(server.sessions.remove("DUPE", monitorIdFromClient(claimant_id)));
    try std.testing.expect(server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        "dupe",
        target.token,
        .join_existing,
        &snapshot,
    ));
    const rebound = server.sessions.resumeHandleForClient(
        "dupe",
        monitorIdFromClient(claimant_id),
    ).?;
    try std.testing.expectEqualSlices(u8, &target.token, &rebound.token);
}

test "session-foundation locked rows: retained ticket blocks detach drift until abort" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "ticket-drift";
    const owner_id = try addTestLocalClient(&server, "Owner", account);
    const claimant_id = try addTestLocalClient(&server, "Claimant", account);
    const target = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(owner_id),
    ).?;
    var prepared = server.sessions.prepareTokenBind(
        account,
        monitorIdFromClient(claimant_id),
        target.token,
        .join_existing,
    ) orelse return error.TestUnexpectedResult;
    defer prepared.deinit();
    try std.testing.expectEqual(@as(usize, 2), prepared.accountRows().len);

    const DetachCtx = struct {
        store: *sessions_mod.SessionStore,
        account: []const u8,
        client: sessions_mod.ClientId,
        started: *std.atomic.Value(bool),
        done: *std.atomic.Value(bool),
        changed: *std.atomic.Value(bool),

        fn run(ctx: *@This()) void {
            ctx.started.store(true, .release);
            const result = ctx.store.markDetached(ctx.account, ctx.client);
            ctx.changed.store(result, .release);
            ctx.done.store(true, .release);
        }
    };
    var started = std.atomic.Value(bool).init(false);
    var done = std.atomic.Value(bool).init(false);
    var changed = std.atomic.Value(bool).init(false);
    var ctx = DetachCtx{
        .store = &server.sessions,
        .account = account,
        .client = monitorIdFromClient(owner_id),
        .started = &started,
        .done = &done,
        .changed = &changed,
    };
    var thread = std.Thread.spawn(.{}, DetachCtx.run, .{&ctx}) catch return error.SkipZigTest;
    var joined = false;
    defer if (!joined) {
        prepared.abort();
        thread.join();
    };

    var spins: usize = 0;
    while (!started.load(.acquire) and spins < 100_000) : (spins += 1)
        std.Thread.yield() catch {};
    try std.testing.expect(started.load(.acquire));
    try std.testing.expect(!done.load(.acquire));
    // The snapshot cannot drift while World/output planning consumes it.
    try std.testing.expect(prepared.accountRows()[0].attached);

    prepared.abort();
    thread.join();
    joined = true;
    try std.testing.expect(done.load(.acquire));
    try std.testing.expect(changed.load(.acquire));
    const rows = try server.sessions.copySessionsAlloc(server.allocator, account);
    defer server.allocator.free(rows);
    var owner_attached = true;
    for (rows) |row| if (row.client == monitorIdFromClient(owner_id)) {
        owner_attached = row.attached;
    };
    try std.testing.expect(!owner_attached);
}

test "session-foundation locked rows: capture OOM is failure-atomic and retryable through RESUME" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var server = Server.init(failing.allocator(), .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        failing.fail_index = std.math.maxInt(usize);
        server.deinit();
    }

    const account = "row-alloc";
    const owner_id = try addTestLocalClient(&server, "Owner", account);
    const claimant_id = try addTestLocalClient(&server, "Claimant", account);
    const claimant = server.connFor(claimant_id).?;
    const target = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(owner_id),
    ).?;
    const prior = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(claimant_id),
    ).?;
    const snapshot = migration_relay.Snapshot{
        .nick = "Owner",
        .umodes = "+i",
        .channels = &.{"#row-alloc"},
        .channel_modes = &.{0},
        .account = account,
    };

    const claimant_send_len = claimant.send_len;
    const claimant_send_offset = claimant.send_offset;
    failing.fail_index = failing.alloc_index;
    try std.testing.expect(!server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        account,
        target.token,
        .join_existing,
        &snapshot,
    ));
    failing.fail_index = std.math.maxInt(usize);
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqualStrings("Claimant", claimant.session.displayName());
    try std.testing.expectEqual(
        @as(?world_model.ClientId, worldIdFromClient(claimant_id)),
        server.world.findNick("Claimant"),
    );
    try std.testing.expect(!server.world.channelExists("#row-alloc"));
    try std.testing.expectEqual(claimant_send_len, claimant.send_len);
    try std.testing.expectEqual(claimant_send_offset, claimant.send_offset);
    const retained = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(claimant_id),
    ).?;
    try std.testing.expectEqualSlices(u8, &prior.token, &retained.token);

    try std.testing.expect(server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        account,
        target.token,
        .join_existing,
        &snapshot,
    ));
    const rebound = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(claimant_id),
    ).?;
    try std.testing.expectEqualSlices(u8, &target.token, &rebound.token);
    try std.testing.expect(server.world.isMember("#row-alloc", worldIdFromClient(claimant_id)));
}

test "OCG2 server runtime requires an exact paired monotonic origin" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(
        std.testing.allocator,
        std.testing.io,
        tmp.dir,
        "server-ocg2-clock-pair.wal",
    );
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    const runtime = try ocg2_runtime_mod.createObserve(std.testing.allocator, &services);
    defer ocg2_runtime_mod.destroy(runtime);

    const missing_origin = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(missing_origin);
    try std.testing.expectError(error.InvalidOcg2RuntimeClock, missing_origin.initInPlace(
        std.testing.allocator,
        .{ .host = "127.0.0.1", .port = 0, .ocg2_runtime = runtime },
    ));

    const server_missing_runtime = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server_missing_runtime);
    try std.testing.expectError(error.InvalidOcg2RuntimeClock, server_missing_runtime.initInPlace(
        std.testing.allocator,
        .{ .host = "127.0.0.1", .port = 0, .ocg2_runtime_monotonic_origin_ms = 1 },
    ));
}

test "OCG2 REHASH reports every restart-only authority intent" {
    try std.testing.expect(!LinuxServer.ocg2RehashHasRestartOnlyIntent(false, .{}));
    try std.testing.expect(LinuxServer.ocg2RehashHasRestartOnlyIntent(true, .{}));
    try std.testing.expect(LinuxServer.ocg2RehashHasRestartOnlyIntent(false, .{ .enabled = true }));
    try std.testing.expect(LinuxServer.ocg2RehashHasRestartOnlyIntent(false, .{ .projection_enabled = true }));
    try std.testing.expect(LinuxServer.ocg2RehashHasRestartOnlyIntent(false, .{ .minting_enabled = true }));
    try std.testing.expect(LinuxServer.ocg2RehashHasRestartOnlyIntent(false, .{ .authority_node_id = 1 }));
    try std.testing.expect(LinuxServer.ocg2RehashHasRestartOnlyIntent(false, .{
        .authority_public_key = @as([crypto_sign.public_key_len]u8, @splat(1)),
    }));
    try std.testing.expect(!LinuxServer.ocg2RehashHasUnsupportedRuntimeMode(.{}));
    try std.testing.expect(!LinuxServer.ocg2RehashHasUnsupportedRuntimeMode(.{ .enabled = true }));
    try std.testing.expect(!LinuxServer.ocg2RehashHasUnsupportedRuntimeMode(.{ .projection_enabled = true }));
    try std.testing.expect(!LinuxServer.ocg2RehashHasUnsupportedRuntimeMode(.{ .minting_enabled = true }));
}

test "Windows REHASH proof admits only a safe per-IP clone cap projection" {
    var boot = config_format.Config{};
    boot.network.name = "Onyx";
    boot.limits.max_clones_per_ip = 2;
    boot.limits.num_shards = 2;
    boot.listen.irc = 6680;
    var same = boot;
    same.network.name = "Onyx"[0..];
    try std.testing.expect(LinuxServer.windowsRehashEligibleParsed(&boot, &same));

    var live = same;
    live.limits.max_clones_per_ip = 9;
    try std.testing.expect(LinuxServer.windowsRehashEligibleParsed(&boot, &live));
    try std.testing.expect(LinuxServer.windowsRehashIpCapSafe(2, 9));
    try std.testing.expect(LinuxServer.windowsRehashIpCapSafe(2, 2));
    try std.testing.expect(!LinuxServer.windowsRehashIpCapSafe(0, 9));
    try std.testing.expect(!LinuxServer.windowsRehashIpCapSafe(9, 2));

    var excluded = live;
    excluded.limits.max_clones_per_net = 12;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &excluded));
    excluded = live;
    excluded.limits.max_clones_per_ip_net = 7;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &excluded));
    excluded = live;
    excluded.limits.throttle_connects = 5;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &excluded));
    excluded = live;
    excluded.limits.throttle_window_ms = 20_000;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &excluded));
    excluded = live;
    excluded.limits.nick_delay_ms = 3_000;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &excluded));
    excluded = live;
    excluded.limits.raid_joins = 4;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &excluded));
    excluded = live;
    excluded.limits.raid_window_ms = 30_000;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &excluded));

    var restart_only = live;
    restart_only.limits.num_shards = 3;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &restart_only));
    restart_only = live;
    restart_only.listen.irc = 6681;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &restart_only));
    restart_only = live;
    var changed_opers = [_]config_format.Config.Oper{.{ .account = "a", .class = "network" }};
    restart_only.opers = &changed_opers;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &restart_only));
    restart_only = live;
    restart_only.tls.enabled = true;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &restart_only));
}

test "Windows REHASH advances proven clone cap and permanently disqualifies later static drift" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const boot_text = "[node]\nid = 1\n[listen]\nirc = 6680\n[limits]\nmax_clones_per_ip = 2\n";
    const live_text = "[node]\nid = 1\n[listen]\nirc = 6680\n[limits]\nmax_clones_per_ip = 9\n";
    const static_text = "[node]\nid = 1\n[listen]\nirc = 6681\n[limits]\nmax_clones_per_ip = 11\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rehash.toml", .data = boot_text });
    const path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/rehash.toml", .{tmp.sub_path[0..]});
    defer allocator.free(path);
    const canonical = try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, path, allocator);
    defer allocator.free(canonical);
    var source_proof = try native_windows_config_proof.Builder.initCanonical(canonical, boot_text);
    const boot_source = try source_proof.finish();
    var boot = try config_format.parseToml(allocator, boot_text, .{});
    defer boot.deinit(allocator);

    var server = try Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const material: [32]u8 = @splat(0x71);
    const Hooks = struct {
        digest: [32]u8,
        sets: usize = 0,
        fn begin(_: *anyopaque, _: []const u8) anyerror!void {
            return error.Unused;
        }
        fn transfer(_: *anyopaque, _: NativeUpgradeSnapshot) anyerror!noreturn {
            return error.Unused;
        }
        fn abort(_: *anyopaque) void {}
        fn set(ctx: *anyopaque, digest: [32]u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.digest = digest;
            self.sets += 1;
        }
    };
    var legacy = native_windows_config_proof.EffectiveBuilder.init(boot_source);
    const legacy_effective = try legacy.finish();
    var hooks = Hooks{ .digest = legacy_effective };
    server.config.config_path = path;
    server.config.crypto_io = std.testing.io;
    server.config.max_clones_per_ip = 2;
    server.clone_limit.config.max_per_ip = 2;
    server.config.windows_helix_raw_source_digest = boot_source;
    server.config.windows_helix_source_digest = hooks.digest;
    server.config.windows_helix_static_material_digest = material;
    server.config.windows_helix_boot_parsed = &boot;
    server.config.native_upgrade_hooks = .{
        .ctx = &hooks,
        .begin = Hooks.begin,
        .transferAndCommit = Hooks.transfer,
        .abort = Hooks.abort,
        .setSourceDigest = Hooks.set,
    };
    server.windows_helix_source_valid.store(true, .release);

    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.send_armed = true;
    defer {
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(allocator);
        if (server.rx().clients.get(id)) |live| {
            live.send_armed = false;
            _ = server.rx().clients.free(id);
        }
    }
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_rehash});
    try conn.session.setNick("oper");

    try server.handleRehash(conn);
    try std.testing.expect(server.windows_helix_source_valid.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), hooks.sets);
    try std.testing.expectEqual(legacy_effective, server.config.windows_helix_source_digest.?);

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rehash.toml", .data = live_text });
    try server.handleRehash(conn);
    try std.testing.expectEqual(@as(u32, 9), server.config.max_clones_per_ip);
    try std.testing.expect(server.windows_helix_source_valid.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), hooks.sets);
    try std.testing.expectEqual(hooks.digest, server.config.windows_helix_source_digest.?);
    try std.testing.expect(!std.mem.eql(u8, &boot_source, &server.config.windows_helix_raw_source_digest.?));

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rehash.toml", .data = static_text });
    try server.handleRehash(conn);
    try std.testing.expectEqual(@as(u32, 11), server.config.max_clones_per_ip);
    try std.testing.expect(!server.windows_helix_source_valid.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), hooks.sets);
    try std.testing.expectEqual(hooks.digest, server.config.windows_helix_source_digest.?);

    // Once an earlier partial REHASH has disqualified the source, a later
    // matching file must not silently reauthorize the already-diverged runtime.
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rehash.toml", .data = live_text });
    try server.handleRehash(conn);
    try std.testing.expect(!server.windows_helix_source_valid.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), hooks.sets);
}

test "Windows REHASH failed TLS reload keeps a live limit but refuses proof advance" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const common = "[node]\nid = 1\n[listen]\nirc = 6680\n[tls]\nenabled = true\ncert_path = \"missing-leaf.pem\"\nkey_path = \"missing-key.pem\"\n[limits]\n";
    const boot_text = common ++ "max_clones_per_ip = 2\n";
    const live_text = common ++ "max_clones_per_ip = 9\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rehash.toml", .data = boot_text });
    const path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/rehash.toml", .{tmp.sub_path[0..]});
    defer allocator.free(path);
    const canonical = try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, path, allocator);
    defer allocator.free(canonical);
    var proof = try native_windows_config_proof.Builder.initCanonical(canonical, boot_text);
    const boot_source = try proof.finish();
    var boot = try config_format.parseToml(allocator, boot_text, .{});
    defer boot.deinit(allocator);

    var server = try Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const Hooks = struct {
        sets: usize = 0,
        fn begin(_: *anyopaque, _: []const u8) anyerror!void {
            return error.Unused;
        }
        fn transfer(_: *anyopaque, _: NativeUpgradeSnapshot) anyerror!noreturn {
            return error.Unused;
        }
        fn abort(_: *anyopaque) void {}
        fn set(ctx: *anyopaque, _: [32]u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.sets += 1;
        }
    };
    var hooks = Hooks{};
    server.config.config_path = path;
    server.config.crypto_io = std.testing.io;
    server.config.max_clones_per_ip = 2;
    server.clone_limit.config.max_per_ip = 2;
    server.config.tls_cert_chain = &.{"previous-serving-leaf"};
    server.config.windows_helix_raw_source_digest = boot_source;
    server.config.windows_helix_static_material_digest = @splat(0x31);
    server.config.windows_helix_boot_parsed = &boot;
    server.config.native_upgrade_hooks = .{
        .ctx = &hooks,
        .begin = Hooks.begin,
        .transferAndCommit = Hooks.transfer,
        .abort = Hooks.abort,
        .setSourceDigest = Hooks.set,
    };
    server.windows_helix_source_valid.store(true, .release);

    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.send_armed = true;
    defer {
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(allocator);
        if (server.rx().clients.get(id)) |live| {
            live.send_armed = false;
            _ = server.rx().clients.free(id);
        }
    }
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_rehash});
    try conn.session.setNick("oper");

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rehash.toml", .data = live_text });
    try server.handleRehash(conn);
    try std.testing.expectEqual(@as(u32, 9), server.config.max_clones_per_ip);
    try std.testing.expect(!server.windows_helix_source_valid.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), hooks.sets);
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "TLS cert reload failed") != null);
}

test "OCG2 server runtime is inert by default and reactor zero owns terminal cadence" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    const defaults = Config{ .host = "127.0.0.1", .port = 0 };
    try std.testing.expectEqual(@as(?*ocg2_runtime_mod.Runtime, null), defaults.ocg2_runtime);
    try std.testing.expectEqual(@as(?u64, null), defaults.ocg2_runtime_monotonic_origin_ms);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(
        std.testing.allocator,
        std.testing.io,
        tmp.dir,
        "server-ocg2-terminal.wal",
    );
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    const runtime = try ocg2_runtime_mod.createObserve(std.testing.allocator, &services);
    defer ocg2_runtime_mod.destroy(runtime);
    try std.testing.expectEqual(
        ocg2_runtime_mod.Failure.authority_disabled,
        runtime.tick(1, 0).failed,
    );
    const origin_ms: u64 = @intCast(@max(@as(i64, 0), platform.monotonicMillis()));

    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .account_services = &services,
        .ocg2_runtime = runtime,
        .ocg2_runtime_monotonic_origin_ms = origin_ms,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    if (server.reactors.len < 2) return error.SkipZigTest;

    server_mod.current_reactor = &server.reactors[1];
    try std.testing.expect(!server.tickOcg2Runtime());
    try std.testing.expect(!server.ocg2_runtime_terminal_logged);

    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.tickOcg2Runtime());
    try std.testing.expect(server.ocg2_runtime_terminal_logged);
    try std.testing.expect(!server.tickOcg2Runtime());
}

test "GAP-P0c reaction tally is readable after a late subscribe" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const channel = "#p0c";
    const target = "msg-stable-1";
    const alice = try addTestLocalClient(&server, "Alice", null);
    const bob = try addTestLocalClient(&server, "Bob", null);
    const alice_conn = server.connFor(alice).?;
    const bob_conn = server.connFor(bob).?;

    // The shipped writer must store the tally while the subscriber set is empty.
    try std.testing.expectEqual(@as(usize, 0), server.activity_subs.subscribers(channel).len);
    try server.pushReactionActivity(alice, alice_conn, channel, "fire", target, .add);
    try server.pushReactionActivity(bob, bob_conn, channel, "fire", target, .add);
    try server.pushReactionActivity(alice, alice_conn, channel, "fire", target, .remove);
    try std.testing.expectEqual(@as(usize, 0), server.activity_subs.subscribers(channel).len);

    const late = try addTestLocalClient(&server, "Late", null);
    const late_conn = server.connFor(late).?;
    _ = try server.world.join(channel, worldIdFromClient(late));
    var denied = try irc_line.parseLine("ACTIVITY TALLY #p0c msg-stable-1");
    try server.handleActivity(late, late_conn, &denied);
    try expectContains(late_conn.send_buf[0..late_conn.send_len], "ACTIVITY: not subscribed");

    late_conn.send_len = 0;
    var sub = try irc_line.parseLine("ACTIVITY SUBSCRIBE #p0c");
    try server.handleActivity(late, late_conn, &sub);
    late_conn.send_len = 0;
    var query = try irc_line.parseLine("ACTIVITY TALLY #p0c msg-stable-1");
    try server.handleActivity(late, late_conn, &query);
    const out = late_conn.send_buf[0..late_conn.send_len];
    try expectContains(out, "target=msg-stable-1 fire=1");
    std.debug.print("GAP-P0c branch=reaction tally a late subscriber can read\n", .{});
}

test "GAP-O9 DIE, RESTART, and mesh bans wait for a second operator" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;

    var sim = reactor_mod.SimReactor.init(1_000_000);
    var shutdown = std.atomic.Value(bool).init(true);
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "two-person.test",
        .crypto_io = std.testing.io,
        .reactor = sim.reactor(),
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server_mod.current_reactor = null;
        server.deinit();
    }
    server_mod.current_reactor = &server.reactors[0];
    server.shutdown = &shutdown;

    var op1 = ConnState.init(-1);
    var op2 = ConnState.init(-1);
    var op3 = ConnState.init(-1);
    op1.overflow_allocator = allocator;
    op2.overflow_allocator = allocator;
    op3.overflow_allocator = allocator;
    op1.send_armed = true;
    op2.send_armed = true;
    op3.send_armed = true;
    defer if (op1.send_overflow.capacity > 0) op1.send_overflow.deinit(allocator);
    defer if (op2.send_overflow.capacity > 0) op2.send_overflow.deinit(allocator);
    defer if (op3.send_overflow.capacity > 0) op3.send_overflow.deinit(allocator);

    const privs = oper_mod.OperPrivileges.initMany(&.{ .server_shutdown, .server_restart, .client_moderate });
    try op1.session.setNick("op1");
    try op2.session.setNick("op2");
    try op3.session.setNick("op3");
    op1.session.is_oper = true;
    op2.session.is_oper = true;
    op3.session.is_oper = true;
    op1.session.oper_priv = privs;
    op2.session.oper_priv = privs;
    op3.session.oper_priv = privs;

    const AuditScan = struct {
        fn count(audit: *const svc_operaudit.OperAudit, action: svc_operaudit.Action, reason: []const u8) usize {
            var n: usize = 0;
            var i: usize = 0;
            while (i < audit.len()) : (i += 1) {
                const row = audit.at(i).?;
                if (row.action == action and std.mem.eql(u8, row.reason, reason)) n += 1;
            }
            return n;
        }
    };

    // Flag off: DIE stops the process and writes no die audit.
    const before_die = server.oper_audit.len();
    try server.handleDie(&op1, "DIE");
    try std.testing.expect(!shutdown.load(.acquire));
    try std.testing.expectEqual(before_die, server.oper_audit.len());
    try std.testing.expect(server.two_person_pending == null);
    shutdown.store(true, .release);

    // Flag off: a mesh ban installs on the first oper.
    try server.addWardLive(&op1, .address, "203.0.113.9", .mesh, .refuse, 0, "net", .ward_add);
    try std.testing.expect(server.warden.find(.address, "203.0.113.9") != null);
    try std.testing.expectEqual(@as(usize, 0), AuditScan.count(&server.oper_audit, .ward_add, "two-person approval"));

    server.config.two_person_rule = true;

    // RESTART waits. The test must return before upgradeListenerOnly execs.
    const before_restart = server.oper_audit.len();
    try server.handleDie(&op1, "RESTART");
    try std.testing.expect(shutdown.load(.acquire));
    try std.testing.expect(server.two_person_pending != null);
    try std.testing.expectEqual(TwoPersonKind.restart, server.two_person_pending.?.kind);
    try std.testing.expectEqual(before_restart + 1, server.oper_audit.len());
    const opened_at = server.two_person_pending.?.at_ms;

    // The same oper does not confirm and does not extend the window.
    sim.advance(1_000);
    try server.handleDie(&op1, "RESTART");
    try std.testing.expect(shutdown.load(.acquire));
    try std.testing.expectEqual(opened_at, server.two_person_pending.?.at_ms);
    try std.testing.expectEqual(before_restart + 1, server.oper_audit.len());

    // DIE does not confirm a pending RESTART. It replaces that approval.
    try server.handleDie(&op2, "DIE");
    try std.testing.expect(shutdown.load(.acquire));
    try std.testing.expectEqual(TwoPersonKind.die, server.two_person_pending.?.kind);
    try std.testing.expectEqualStrings("op2", server.two_person_pending.?.identitySlice());

    // A second distinct oper confirms DIE. The action is the extra audit row.
    try server.handleDie(&op1, "DIE");
    try std.testing.expect(!shutdown.load(.acquire));
    try std.testing.expect(server.two_person_pending == null);
    try std.testing.expectEqual(@as(usize, 2), AuditScan.count(&server.oper_audit, .die, "two-person approval"));
    try std.testing.expectEqual(@as(usize, 1), AuditScan.count(&server.oper_audit, .die, "two-person action"));
    try std.testing.expectEqual(@as(usize, 1), AuditScan.count(&server.oper_audit, .restart, "two-person approval"));
    shutdown.store(true, .release);

    // Mesh ban: logged-in account is the identity, so a second nick on the
    // same account is not a second operator.
    try op1.session.setNick("alpha-nick");
    op1.session.loginAs("alpha");
    op1.session.is_oper = true;
    op1.session.oper_priv = privs;
    try op2.session.setNick("alpha-other");
    op2.session.loginAs("alpha");
    op2.session.is_oper = true;
    op2.session.oper_priv = privs;
    try server.addWardLive(&op1, .host, "evil.example", .mesh, .expel, 0, "raid", .ward_add);
    try std.testing.expect(server.warden.find(.host, "evil.example") == null);
    try server.addWardLive(&op2, .host, "evil.example", .mesh, .expel, 0, "raid", .ward_add);
    try std.testing.expect(server.warden.find(.host, "evil.example") == null);
    try std.testing.expect(server.two_person_pending != null);

    try op3.session.setNick("beta-nick");
    op3.session.loginAs("beta");
    op3.session.is_oper = true;
    op3.session.oper_priv = privs;
    try server.addWardLive(&op3, .host, "evil.example", .mesh, .expel, 0, "raid", .ward_add);
    const installed = server.warden.find(.host, "evil.example") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(warden.Scope.mesh, installed.scope);
    try std.testing.expect(server.two_person_pending == null);

    // Node scope stays single-oper while the flag is on.
    const approvals_before_node = AuditScan.count(&server.oper_audit, .ward_add, "two-person approval");
    try server.addWardLive(&op1, .host, "local.example", .node, .expel, 0, "local", .ward_add);
    const local = server.warden.find(.host, "local.example") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(warden.Scope.node, local.scope);
    try std.testing.expectEqual(approvals_before_node, AuditScan.count(&server.oper_audit, .ward_add, "two-person approval"));

    // Past the window, the other oper's repeat is a new proposal, not a confirm.
    try server.addWardLive(&op1, .address, "198.51.100.7", .mesh, .refuse, 0, "later", .ward_add);
    try std.testing.expect(server.warden.find(.address, "198.51.100.7") == null);
    const expiry_at = server.two_person_pending.?.at_ms;
    const approvals_at_proposal = AuditScan.count(&server.oper_audit, .ward_add, "two-person approval");
    sim.advance(60_001);
    try server.addWardLive(&op3, .address, "198.51.100.7", .mesh, .refuse, 0, "later", .ward_add);
    try std.testing.expect(server.warden.find(.address, "198.51.100.7") == null);
    try std.testing.expect(server.two_person_pending.?.at_ms != expiry_at);
    try std.testing.expectEqual(approvals_at_proposal + 1, AuditScan.count(&server.oper_audit, .ward_add, "two-person approval"));
    try server.addWardLive(&op1, .address, "198.51.100.7", .mesh, .refuse, 0, "later", .ward_add);
    try std.testing.expect(server.warden.find(.address, "198.51.100.7") != null);

    // Mesh delete waits, then the second oper removes it.
    try server.deleteWardLive(&op1, .address, "198.51.100.7");
    try std.testing.expect(server.warden.find(.address, "198.51.100.7") != null);
    try server.deleteWardLive(&op3, .address, "198.51.100.7");
    try std.testing.expect(server.warden.find(.address, "198.51.100.7") == null);
    try std.testing.expectEqual(@as(usize, 2), AuditScan.count(&server.oper_audit, .ward_del, "two-person approval"));
    try std.testing.expectEqual(@as(usize, 1), AuditScan.count(&server.oper_audit, .ward_del, "removed"));

    std.debug.print("GAP-O9 branch=two-person rule waits for a second distinct operator; flag off is unchanged\n", .{});
}

test "GAP-O10 policy rollback restores the last ward, filter, class, and ban generation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;

    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x51)), "policy-rollback.test");
    defer ident.deinit();
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "policy.test",
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server_mod.current_reactor = null;
        server.deinit();
    }
    server_mod.current_reactor = &server.reactors[0];

    const id = try addTestLocalClient(&server, "op1", null);
    const conn = server.connFor(id).?;
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{ .client_moderate, .server_admin });

    const expectProof = struct {
        fn check(audit: *const svc_operaudit.OperAudit, action: svc_operaudit.Action, reason: []const u8, version: u32) !void {
            var i = audit.len();
            while (i > 0) {
                i -= 1;
                const row = audit.at(i).?;
                if (row.action == action and std.mem.eql(u8, row.reason, reason)) {
                    try std.testing.expectEqual(version, row.proof_policy_version);
                    try std.testing.expect(LinuxServer.auditProofVerified(row));
                    return;
                }
            }
            return error.TestUnexpectedResult;
        }
    }.check;

    try std.testing.expectEqual(@as(u32, 1), server.policy_gen_ward);
    try std.testing.expectEqual(@as(u32, 1), server.policy_gen_filter);
    try std.testing.expectEqual(@as(u32, 1), server.policy_gen_class);
    try std.testing.expectEqual(@as(u32, 1), server.policy_gen_ban);

    try server.addWardLive(conn, .host, "evil.example", .node, .expel, 0, "policy-ward", .ward_add);
    try std.testing.expect(server.warden.find(.host, "evil.example") != null);
    try std.testing.expectEqual(@as(u32, 2), server.policy_gen_ward);
    try expectProof(&server.oper_audit, .ward_add, "policy-ward", 2);

    var rollback = try irc_line.parseLine("POLICY ROLLBACK");
    try server.handlePolicy(conn, &rollback);
    try std.testing.expect(server.warden.find(.host, "evil.example") == null);
    try std.testing.expectEqual(@as(u32, 1), server.policy_gen_ward);
    try expectProof(&server.oper_audit, .other, "policy rollback", 1);

    conn.send_len = 0;
    try server.handlePolicy(conn, &rollback);
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "nothing to roll back") != null);
    try std.testing.expectEqual(@as(u32, 1), server.policy_gen_ward);

    var filter_add = try irc_line.parseLine("FILTER ADD spamword");
    try server.handleFilter(conn, &filter_add);
    try std.testing.expect(server.content_filter.matches("buy spamword now"));
    try std.testing.expectEqual(@as(u32, 2), server.policy_gen_filter);
    try expectProof(&server.oper_audit, .other, "filter add", 2);
    try server.handlePolicy(conn, &rollback);
    try std.testing.expect(!server.content_filter.matches("buy spamword now"));
    try std.testing.expectEqual(@as(u32, 1), server.policy_gen_filter);
    try expectProof(&server.oper_audit, .other, "policy rollback", 1);

    var builder = conn_class.Builder.init(allocator);
    defer builder.deinit();
    try builder.add(.{ .name = "vip", .policy = .{ .max_per_account = 9 } });
    try server.installClassRegistry(try builder.finish());
    try std.testing.expectEqual(@as(u32, 9), server.config.class_registry.?.byName("vip").?.policy.max_per_account);
    try std.testing.expectEqual(@as(u32, 2), server.policy_gen_class);
    try expectProof(&server.oper_audit, .other, "class replace", 2);
    try server.handlePolicy(conn, &rollback);
    try std.testing.expect(server.config.class_registry == null);
    try std.testing.expectEqual(@as(u32, 1), server.policy_gen_class);

    _ = try server.world.join("#pol", worldIdFromClient(id));
    var mode = try irc_line.parseLine("MODE #pol +b *!*@banned.example");
    try server.handleMode(id, conn, &mode);
    const bans = server.world.bansOf("#pol") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 1), bans.len);
    try std.testing.expectEqualStrings("*!*@banned.example", bans[0].mask);
    try std.testing.expectEqual(@as(u32, 2), server.policy_gen_ban);
    try expectProof(&server.oper_audit, .other, "ban change", 2);
    try server.handlePolicy(conn, &rollback);
    const after = server.world.bansOf("#pol") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 0), after.len);
    try std.testing.expectEqual(@as(u32, 1), server.policy_gen_ban);
    try expectProof(&server.oper_audit, .other, "policy rollback", 1);

    std.debug.print("GAP-O10 branch=policy rollback restores the last numbered generation and the proof version matches it\n", .{});
}

fn pinOutboundLoopbackForTest(_: []const u8, port: u16) anyerror!std.Io.net.IpAddress {
    return .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
}

const OutboundHookProbe = struct {
    stop: std.atomic.Value(bool) = .init(false),
    listen_fd: linux.fd_t = -1,
    mu: std.atomic.Mutex = .unlocked,
    hits: usize = 0,
    req: [2][1500]u8 = undefined,
    req_len: [2]usize = .{ 0, 0 },
    responses: [2]?[]const u8 = @splat(null),
    started: bool = false,
    thread: std.Thread = undefined,
    ready_pause: ?struct { arrived: *std.Io.Event, proceed: *std.Io.Event, returned: *std.Io.Event } = null,
    accept_wouldblock: bool = false,

    fn headerContentLength(head: []const u8) ?usize {
        var it = std.mem.splitScalar(u8, head, '\n');
        while (it.next()) |raw| {
            const line = std.mem.trim(u8, raw, " \t\r");
            const key = "content-length:";
            if (line.len < key.len) continue;
            if (!std.ascii.eqlIgnoreCase(line[0..key.len], key)) continue;
            const v = std.mem.trim(u8, line[key.len..], " \t");
            return std.fmt.parseInt(usize, v, 10) catch null;
        }
        return null;
    }

    fn serve(self: *OutboundHookProbe, fd: linux.fd_t) void {
        if (comptime builtin.os.tag == .openbsd) {
            // The native listener is nonblocking. This newly accepted probe
            // connection has no other owner; give its bounded reads/writes
            // blocking semantics rather than inheriting listener flags.
            const old = socket_system.fcntl(fd, posix.F.GETFL, @as(c_int, 0));
            if (posix.errno(old) != .SUCCESS) return;
            var flags: posix.O = @bitCast(@as(u32, @intCast(old)));
            flags.NONBLOCK = false;
            if (posix.errno(socket_system.fcntl(fd, posix.F.SETFL, @as(usize, @as(u32, @bitCast(flags))))) != .SUCCESS) return;
        }
        const tv = socket_system.timeval{ .sec = 1, .usec = 0 };
        if (posix.errno(socket_system.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(@TypeOf(tv)))) != .SUCCESS or
            posix.errno(socket_system.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv), @sizeOf(@TypeOf(tv)))) != .SUCCESS) return;
        var buf: [1500]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const rc = socket_system.read(fd, buf[n..].ptr, buf.len - n);
            switch (posix.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                else => break,
            }
            const got: usize = @intCast(rc);
            if (got == 0) break;
            n += got;
            if (std.mem.indexOf(u8, buf[0..n], "\r\n\r\n")) |head| {
                const want = headerContentLength(buf[0..head]) orelse 0;
                if (n >= head + 4 + want) break;
            }
        }
        lockSpin(&self.mu);
        const hit = self.hits;
        if (hit < self.req.len and n > 0) {
            const copy = @min(n, self.req[hit].len);
            @memcpy(self.req[hit][0..copy], buf[0..copy]);
            self.req_len[hit] = copy;
        }
        self.hits += 1;
        self.mu.unlock();
        const resp = if (hit < self.responses.len and self.responses[hit] != null)
            self.responses[hit].?
        else if (hit == 0)
            "HTTP/1.1 500 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        else
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        var off: usize = 0;
        while (off < resp.len) {
            const rc = if (comptime builtin.os.tag == .openbsd)
                socket_system.send(fd, resp[off..].ptr, resp.len - off, posix.MSG.NOSIGNAL)
            else
                linux.sendto(fd, resp[off..].ptr, resp.len - off, posix.MSG.NOSIGNAL, null, 0);
            switch (posix.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                else => break,
            }
            const wrote: usize = @intCast(rc);
            if (wrote == 0) break;
            off += wrote;
        }
    }

    fn run(self: *OutboundHookProbe) void {
        defer if (self.ready_pause) |pause| pause.returned.set(std.testing.io);
        while (!self.stop.load(.acquire)) {
            var ready = [_]posix.pollfd{.{ .fd = self.listen_fd, .events = posix.POLL.IN, .revents = 0 }};
            const count = posix.poll(&ready, 100) catch return;
            if (self.stop.load(.acquire)) return;
            if (count == 0) continue;
            if (ready[0].revents & posix.POLL.IN == 0) return;
            if (self.ready_pause) |pause| {
                pause.arrived.set(std.testing.io);
                pause.proceed.waitUncancelable(std.testing.io);
            }
            const rc = if (comptime builtin.os.tag == .openbsd)
                socket_system.accept(self.listen_fd, null, null)
            else
                linux.accept4(self.listen_fd, null, null, posix.SOCK.CLOEXEC);
            switch (posix.errno(rc)) {
                .SUCCESS => {},
                .AGAIN => {
                    self.accept_wouldblock = true;
                    continue;
                },
                .INTR => continue,
                else => return,
            }
            const fd: linux.fd_t = @intCast(rc);
            if (comptime builtin.os.tag == .openbsd) os_runtime.setCloexec(fd, true) catch {
                closeFd(fd);
                continue;
            };
            self.serve(fd);
            closeFd(fd);
        }
    }
};

const ProbeCleanupObservation = struct { woke_and_joined: bool = false, hits: usize = 0 };

fn connectProbeWakeUntil(port: u16, deadline: std.Io.Clock.Timestamp) !linux.fd_t {
    const fd = try socketTcp();
    errdefer closeFd(fd);
    try os_runtime.setNonblocking(fd);
    const addr = try sockaddrIn("127.0.0.1", port);
    const rc = socket_system.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.in));
    switch (posix.errno(rc)) {
        .SUCCESS => return fd,
        .INPROGRESS, .ALREADY => {},
        else => return error.ProbeWakeFailed,
    }
    while (true) {
        if (std.Io.Clock.Timestamp.compare(std.Io.Clock.Timestamp.now(std.testing.io, .awake), .gte, deadline)) return error.Timeout;
        var ready = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
        if (try posix.poll(&ready, 20) == 0) continue;
        var pending: c_int = 0;
        var pending_len: posix.socklen_t = @sizeOf(c_int);
        if (posix.errno(socket_system.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ERROR, @ptrCast(&pending), &pending_len)) != .SUCCESS or
            pending_len != @sizeOf(c_int) or pending != 0) return error.ProbeWakeFailed;
        return fd;
    }
}

fn wakeAndJoinProbe(probe: *OutboundHookProbe, port: u16, proceed: *std.Io.Event, returned: *std.Io.Event, thread: std.Thread) !void {
    probe.stop.store(true, .release);
    proceed.set(std.testing.io);
    const deadline = managedStopTestDeadline();
    // A blocking accept needs a real pending connection. Keep this owned peer
    // alive through the probe's bounded I/O and actual return, then join. A
    // failure to prove return must abort this fixture, never blindly join or
    // let a thread retain references into a returned stack frame.
    const wake = try connectProbeWakeUntil(port, deadline);
    defer closeFd(wake);
    try returned.waitTimeout(std.testing.io, .{ .deadline = deadline });
    thread.join();
}

fn exerciseDrainedProbeReadiness(force_blocking: bool, cleanup: *ProbeCleanupObservation) !void {
    const listener = try bindLoopback(true);
    defer closeListenerFd(listener.fd);
    if (force_blocking) {
        const old = socket_system.fcntl(listener.fd, posix.F.GETFL, @as(c_int, 0));
        if (posix.errno(old) != .SUCCESS) return error.Unexpected;
        var flags: posix.O = @bitCast(@as(u32, @intCast(old)));
        flags.NONBLOCK = false;
        if (posix.errno(socket_system.fcntl(listener.fd, posix.F.SETFL, @as(usize, @as(u32, @bitCast(flags))))) != .SUCCESS) return error.Unexpected;
    }
    const client = try connectLoopback(listener.port);
    defer closeFd(client);
    var arrived: std.Io.Event = .unset;
    var proceed: std.Io.Event = .unset;
    var returned: std.Io.Event = .unset;
    var probe: OutboundHookProbe = .{ .listen_fd = listener.fd, .ready_pause = .{ .arrived = &arrived, .proceed = &proceed, .returned = &returned } };
    const thread = try std.Thread.spawn(.{}, OutboundHookProbe.run, .{&probe});
    var joined = false;
    defer if (!joined) {
        wakeAndJoinProbe(&probe, listener.port, &proceed, &returned, thread) catch |err|
            std.debug.panic("outbound probe could not prove bounded cleanup return: {s}", .{@errorName(err)});
        cleanup.* = .{ .woke_and_joined = true, .hits = probe.hits };
    };
    const deadline = managedStopTestDeadline();
    try arrived.waitTimeout(std.testing.io, .{ .deadline = deadline });
    // A second actual accept consumes the sole pending connection while the
    // original probe is stopped exactly between readiness and its own accept.
    const drained = if (comptime builtin.os.tag == .openbsd)
        socket_system.accept(listener.fd, null, null)
    else
        linux.accept4(listener.fd, null, null, posix.SOCK.CLOEXEC);
    try std.testing.expectEqual(posix.E.SUCCESS, posix.errno(drained));
    defer closeFd(@intCast(drained));
    probe.stop.store(true, .release);
    proceed.set(std.testing.io);
    const return_deadline = if (force_blocking)
        std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(100) })
    else
        deadline;
    try returned.waitTimeout(std.testing.io, .{ .deadline = return_deadline });
    thread.join();
    joined = true;
    try std.testing.expect(probe.accept_wouldblock);
    try std.testing.expectEqual(@as(usize, 0), probe.hits);
    try std.testing.expect(os_runtime.fdValid(listener.fd));
    try std.testing.expectEqual(listener.port, try socketPort(listener.fd));
}

test "webpush consumer: actual drained probe readiness returns before listener closes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var cleanup: ProbeCleanupObservation = .{};
    try exerciseDrainedProbeReadiness(false, &cleanup);
    try std.testing.expect(!cleanup.woke_and_joined);
}

test "webpush consumer: blocking accept fault has bounded real connection cleanup" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var cleanup: ProbeCleanupObservation = .{};
    try std.testing.expectError(error.Timeout, exerciseDrainedProbeReadiness(true, &cleanup));
    try std.testing.expect(cleanup.woke_and_joined);
    try std.testing.expectEqual(@as(usize, 1), cleanup.hits);
}

fn outboundRequestBody(raw: []const u8) ?[]const u8 {
    const mark = "\r\n\r\n";
    const at = std.mem.indexOf(u8, raw, mark) orelse return null;
    return raw[at + mark.len ..];
}

fn outboundRequestSigned(secret: []const u8, raw: []const u8) bool {
    const body = outboundRequestBody(raw) orelse return false;
    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return false;
    const head = raw[0..head_end];
    const prefix = "X-Onyx-Signature: ";
    const at = std.mem.indexOf(u8, head, prefix) orelse return false;
    const rest = head[at + prefix.len ..];
    const end = std.mem.indexOfAny(u8, rest, "\r\n") orelse rest.len;
    const got = std.mem.trim(u8, rest[0..end], " \t");
    var expect: [71]u8 = undefined;
    const want = outboundSignature(secret, body, &expect);
    return std.mem.eql(u8, got, want);
}

test "GAP-O11 outbound webhooks sign retries and refuse loopback" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "hook.test",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server_mod.current_reactor = null;
        server.deinit();
    }
    server_mod.current_reactor = &server.reactors[0];

    var probe = OutboundHookProbe{};
    defer {
        probe.stop.store(true, .release);
        if (probe.listen_fd >= 0) closeFd(probe.listen_fd);
        if (probe.started) probe.thread.join();
    }
    const listener = bindLoopback(true) catch return error.SkipZigTest;
    probe.listen_fd = listener.fd;
    probe.thread = std.Thread.spawn(.{}, OutboundHookProbe.run, .{&probe}) catch return error.SkipZigTest;
    probe.started = true;

    const dead = bindLoopback(false) catch return error.SkipZigTest;
    defer closeFd(dead.fd);

    const user_id = try addTestLocalClient(&server, "user", null);
    const user = server.connFor(user_id).?;
    const oper_id = try addTestLocalClient(&server, "oper", null);
    const oper = server.connFor(oper_id).?;
    oper.session.is_oper = true;
    oper.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_admin});

    var denied = try irc_line.parseLine("OUTHOOK ADD http://203.0.113.5/hook secret KILL");
    try server.handleOutboundWebhook(user, &denied);
    try std.testing.expect(std.mem.indexOf(u8, user.send_buf[0..user.send_len], "not an IRC operator") != null);
    try std.testing.expectEqual(@as(usize, 0), server.outboundWebhookCount());

    var live_url: [96]u8 = undefined;
    const live = std.fmt.bufPrint(&live_url, "http://127.0.0.1:{d}/hook", .{listener.port}) catch unreachable;
    var refuse_live: [160]u8 = undefined;
    const refuse_line = std.fmt.bufPrint(&refuse_live, "OUTHOOK ADD {s} s3cret-token KILL", .{live}) catch unreachable;
    var refuse_cmd = try irc_line.parseLine(refuse_line);
    oper.send_len = 0;
    try server.handleOutboundWebhook(oper, &refuse_cmd);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "refusing private or local") != null);
    try std.testing.expectEqual(@as(usize, 0), server.outboundWebhookCount());
    try std.testing.expectEqual(@as(u64, 0), server.outbound_webhook_attempts.load(.monotonic));
    lockSpin(&probe.mu);
    try std.testing.expectEqual(@as(usize, 0), probe.hits);
    probe.mu.unlock();

    const private_urls = [_][]const u8{
        "http://127.0.0.8/hook",
        "http://localhost/hook",
        "http://LOCALHOST:8080/hook",
        "http://169.254.1.1/hook",
        "http://[::1]/hook",
        "http://[fe80::1]/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "http://10.1.2.3/hook",
        "http://172.16.1.2/hook",
        "http://192.168.0.2/hook",
        "http://[fd00::1]/hook",
        "http://203.0.113.5/hook",
    };
    for (private_urls) |url| {
        var line_buf: [192]u8 = undefined;
        const line = std.fmt.bufPrint(&line_buf, "OUTHOOK ADD {s} s3cret-token KILL", .{url}) catch unreachable;
        var cmd = try irc_line.parseLine(line);
        oper.send_len = 0;
        try server.handleOutboundWebhook(oper, &cmd);
        try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "refusing private or local") != null);
    }
    try std.testing.expectEqual(@as(usize, 0), server.outboundWebhookCount());

    var public_cmd = try irc_line.parseLine("OUTHOOK ADD http://1.1.1.1/hook s3cret-token KILL,POLICY");
    oper.send_len = 0;
    try server.handleOutboundWebhook(oper, &public_cmd);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "OUTHOOK: registered") != null);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "s3cret-token") == null);
    var public_v6 = try irc_line.parseLine("OUTHOOK ADD http://[2606:4700:4700::1111]/hook s3cret-token KILL");
    try server.handleOutboundWebhook(oper, &public_v6);
    try std.testing.expectEqual(@as(usize, 2), server.outboundWebhookCount());
    var list_cmd = try irc_line.parseLine("OUTHOOK LIST");
    oper.send_len = 0;
    try server.handleOutboundWebhook(oper, &list_cmd);
    const listed = oper.send_buf[0..oper.send_len];
    try std.testing.expect(std.mem.indexOf(u8, listed, "1.1.1.1") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed, "KILL") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed, "POLICY") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed, "s3cret-token") == null);
    var bad_cat = try irc_line.parseLine("OUTHOOK ADD http://1.1.1.9/hook s3cret-token NOTACAT");
    oper.send_len = 0;
    try server.handleOutboundWebhook(oper, &bad_cat);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "unknown category") != null);
    try std.testing.expectEqual(@as(usize, 2), server.outboundWebhookCount());
    var del_public = try irc_line.parseLine("OUTHOOK DEL http://1.1.1.1/hook");
    try server.handleOutboundWebhook(oper, &del_public);
    var del_v6 = try irc_line.parseLine("OUTHOOK DEL http://[2606:4700:4700::1111]/hook");
    try server.handleOutboundWebhook(oper, &del_v6);
    try std.testing.expectEqual(@as(usize, 0), server.outboundWebhookCount());

    server.config.webhook_allow_private = true;
    var dead_url: [96]u8 = undefined;
    const dead_target = std.fmt.bufPrint(&dead_url, "http://127.0.0.1:{d}/dead", .{dead.port}) catch unreachable;
    var dead_line: [160]u8 = undefined;
    const dead_text = std.fmt.bufPrint(&dead_line, "OUTHOOK ADD {s} s3cret-token KILL", .{dead_target}) catch unreachable;
    var dead_cmd = try irc_line.parseLine(dead_text);
    oper.send_len = 0;
    try server.handleOutboundWebhook(oper, &dead_cmd);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "OUTHOOK: registered") != null);
    try server.publishOperEvent(.flood, .warn, "flood-ignored");
    try std.testing.expectEqual(@as(u64, 0), server.outbound_webhook_attempts.load(.monotonic));
    try server.publishOperEvent(.kill, .warn, "dead-port-kill");
    try std.testing.expectEqual(@as(u64, outbound_webhook_attempt_cap), server.outbound_webhook_attempts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), server.outbound_webhook_delivered.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), server.outbound_webhook_dropped.load(.monotonic));
    var del_dead = try irc_line.parseLine(dead_text);
    // DEL needs the stored URL, which is the ADD argument, not the whole line.
    var del_dead_line: [160]u8 = undefined;
    const del_dead_text = std.fmt.bufPrint(&del_dead_line, "OUTHOOK DEL {s}", .{dead_target}) catch unreachable;
    del_dead = try irc_line.parseLine(del_dead_text);
    try server.handleOutboundWebhook(oper, &del_dead);
    try std.testing.expectEqual(@as(usize, 0), server.outboundWebhookCount());

    server.outbound_resolve_for_test = pinOutboundLoopbackForTest;
    var pinned_url: [96]u8 = undefined;
    const pinned = try std.fmt.bufPrint(&pinned_url, "http://pinned.invalid:{d}/hook", .{listener.port});
    var pinned_line: [160]u8 = undefined;
    const pinned_text = try std.fmt.bufPrint(&pinned_line, "OUTHOOK ADD {s} s3cret-token KILL", .{pinned});
    var add_live = try irc_line.parseLine(pinned_text);
    oper.send_len = 0;
    try server.handleOutboundWebhook(oper, &add_live);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "OUTHOOK: registered") != null);
    const attempts_before = server.outbound_webhook_attempts.load(.monotonic);
    try server.publishOperEvent(.flood, .warn, "flood-still-ignored");
    try std.testing.expectEqual(attempts_before, server.outbound_webhook_attempts.load(.monotonic));
    try server.publishOperEvent(.kill, .warn, "live-kill");
    try std.testing.expectEqual(attempts_before + 2, server.outbound_webhook_attempts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), server.outbound_webhook_delivered.load(.monotonic));
    lockSpin(&probe.mu);
    try std.testing.expectEqual(@as(usize, 2), probe.hits);
    try std.testing.expect(probe.req_len[0] > 0);
    try std.testing.expect(probe.req_len[1] > 0);
    const first = probe.req[0][0..probe.req_len[0]];
    const second = probe.req[1][0..probe.req_len[1]];
    try std.testing.expect(std.mem.indexOf(u8, first, "Host: pinned.invalid") != null);
    try std.testing.expect(outboundRequestSigned("s3cret-token", first));
    try std.testing.expect(outboundRequestSigned("s3cret-token", second));
    const body = outboundRequestBody(first) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, body, "\"category\":\"KILL\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "live-kill") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "hook.test") != null);
    probe.mu.unlock();

    try std.testing.expect(!server.config.webhook_enabled);
    var inbound = try irc_line.parseLine("WEBHOOK LIST #hooks");
    oper.send_len = 0;
    try server.handleWebhook(oper_id, oper, &inbound);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "not enabled") != null);

    std.debug.print("GAP-O11 branch=outbound webhooks sign and retry with a cap; private and local targets stay refused unless config allows them\n", .{});
}

test "outbound webhook forwards screened address and fails closed" {
    if (comptime builtin.os.tag != .windows and builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();

    const Fixture = struct {
        var selected: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 1, 1, 1, 7 }, .port = 443 } };
        var fail: bool = false;
        var resolutions: usize = 0;
        fn resolve(host: []const u8, port: u16) anyerror!std.Io.net.IpAddress {
            try std.testing.expectEqualStrings("public.example", host);
            try std.testing.expectEqual(@as(u16, 443), port);
            resolutions += 1;
            if (fail) return error.TestDnsFailure;
            return selected;
        }
    };
    Fixture.resolutions = 0;
    Fixture.fail = false;
    server.outbound_resolve_for_test = Fixture.resolve;
    const public = try server.resolveOutboundWebhookAddress("public.example", 443);
    try std.testing.expectEqualDeep(Fixture.selected, public);
    try std.testing.expectEqual(@as(usize, 1), Fixture.resolutions);

    const denied = [_][]const u8{ "10.1.2.3", "172.16.1.2", "192.168.0.2", "169.254.169.254", "fd00::1", "fe80::1", "::ffff:10.1.2.3" };
    for (denied) |raw| {
        Fixture.selected = try std.Io.net.IpAddress.parse(raw, 443);
        try std.testing.expectError(error.PrivateOutboundAddress, server.resolveOutboundWebhookAddress("public.example", 443));
    }
    try std.testing.expectEqual(@as(usize, 1 + denied.len), Fixture.resolutions);
    Fixture.fail = true;
    try std.testing.expectError(error.TestDnsFailure, server.resolveOutboundWebhookAddress("public.example", 443));
    Fixture.fail = false;
    server.config.webhook_allow_private = true;
    try std.testing.expectEqualDeep(Fixture.selected, try server.resolveOutboundWebhookAddress("public.example", 443));
}

test "Windows pinned webhook failover screens AAAA and stops after connection" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    defer allocator.destroy(server);
    defer server.deinit();
    const IpAddress = std.Io.net.IpAddress;
    const Fixture = struct {
        var aaaa: IpAddress = undefined;
        var aaaa_calls: usize = 0;
        var posts: usize = 0;
        var post_addrs: [2]IpAddress = undefined;
        var connected_on_failure: bool = false;

        fn resolveA(host: []const u8, port: u16) anyerror!IpAddress {
            try std.testing.expectEqualStrings("hook.test", host);
            return IpAddress.parse("1.1.1.7", port);
        }
        fn resolveAAAA(host: []const u8, port: u16) anyerror!IpAddress {
            try std.testing.expectEqualStrings("hook.test", host);
            try std.testing.expectEqual(@as(u16, 8443), port);
            aaaa_calls += 1;
            return aaaa;
        }
        fn post(a: std.mem.Allocator, url: http_fetch.Url, body: []const u8, signature: []const u8, addr: IpAddress, opts: http_fetch.Options) anyerror![]u8 {
            try std.testing.expectEqualStrings("hook.test", url.host);
            try std.testing.expectEqualStrings("{}", body);
            try std.testing.expect(std.mem.startsWith(u8, signature, "sha256="));
            try std.testing.expect(opts.connect_established != null);
            if (posts >= post_addrs.len) return error.TestUnexpectedPost;
            post_addrs[posts] = addr;
            posts += 1;
            if (posts == 1) {
                opts.connect_established.?.* = connected_on_failure;
                return if (connected_on_failure) error.ConnectionClosed else error.ConnectFailed;
            }
            opts.connect_established.?.* = true;
            return a.dupe(u8, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    };
    server.outbound_resolve_for_test = Fixture.resolveA;
    server.outbound_resolve_aaaa_for_test = Fixture.resolveAAAA;
    server.outbound_post_at_address_for_test = Fixture.post;
    server.outbound_trust_anchors_for_test = &.{};
    var url = "https://hook.test:8443/hook".*;
    var secret = "secret".*;
    const sub = OutboundWebhook{ .url = &url, .secret = &secret, .mask = event_spine.CategoryMask.all() };
    Fixture.aaaa = try IpAddress.parse("2606:4700:4700::1111", 8443);
    Fixture.aaaa_calls = 0;
    Fixture.posts = 0;
    Fixture.connected_on_failure = false;
    server.postOutboundWebhook(sub, "{}");
    try std.testing.expectEqual(@as(usize, 2), Fixture.posts);
    try std.testing.expectEqual(@as(usize, 1), Fixture.aaaa_calls);
    try std.testing.expectEqualDeep(try IpAddress.parse("1.1.1.7", 8443), Fixture.post_addrs[0]);
    try std.testing.expectEqualDeep(Fixture.aaaa, Fixture.post_addrs[1]);
    try std.testing.expectEqual(@as(u64, 2), server.outbound_webhook_attempts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), server.outbound_webhook_delivered.load(.monotonic));

    Fixture.aaaa = try IpAddress.parse("fd00::1", 8443);
    Fixture.aaaa_calls = 0;
    Fixture.posts = 0;
    server.postOutboundWebhook(sub, "{}");
    try std.testing.expectEqual(@as(usize, 1), Fixture.posts);
    try std.testing.expectEqual(@as(usize, 1), Fixture.aaaa_calls);
    try std.testing.expectEqual(@as(u64, 3), server.outbound_webhook_attempts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), server.outbound_webhook_dropped.load(.monotonic));

    Fixture.aaaa = try IpAddress.parse("2606:4700:4700::1111", 8443);
    Fixture.aaaa_calls = 0;
    Fixture.posts = 0;
    Fixture.connected_on_failure = true;
    server.postOutboundWebhook(sub, "{}");
    try std.testing.expectEqual(@as(usize, 1), Fixture.posts);
    try std.testing.expectEqual(@as(usize, 0), Fixture.aaaa_calls);
    try std.testing.expectEqual(@as(u64, 4), server.outbound_webhook_attempts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 2), server.outbound_webhook_dropped.load(.monotonic));

    Fixture.posts = 0;
    Fixture.connected_on_failure = false;
    var retained = WebpushOverflowDelivery{
        .origin = try allocator.dupe(u8, "origin.test"),
        .origin_node = 1,
        .hlc = 1,
        .fanout_published = true,
    };
    @memcpy(retained.body[0..2], "{}");
    retained.body_len = 2;
    retained.destinations[0] = .{
        .url = try allocator.dupe(u8, &url),
        .secret = try allocator.dupe(u8, &secret),
        .mask = event_spine.CategoryMask.all(),
    };
    server.webpush_overflow_deliveries[0] = retained;
    server.retryWebpushOverflowOutputsLocked();
    try std.testing.expectEqual(@as(usize, 2), Fixture.posts);
    try std.testing.expectEqualDeep(try IpAddress.parse("1.1.1.7", 8443), Fixture.post_addrs[0]);
    try std.testing.expectEqualDeep(Fixture.aaaa, Fixture.post_addrs[1]);
    try std.testing.expect(!server.hasRetainedWebpushOverflow());
    try std.testing.expectEqual(@as(u64, 6), server.outbound_webhook_attempts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 2), server.outbound_webhook_delivered.load(.monotonic));
}

test "HTTPS webhook and UNFURL refuse when trust roots cannot load" {
    if (comptime builtin.os.tag != .windows and builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();

    const Resolver = struct {
        fn resolve(_: []const u8, port: u16) anyerror!std.Io.net.IpAddress {
            return .{ .ip4 = .{ .bytes = .{ 1, 1, 1, 7 }, .port = port } };
        }
    };
    server.outbound_resolve_for_test = Resolver.resolve;
    var url = "https://public.example/hook".*;
    var secret = "test-secret".*;
    const original_allocator = server.allocator;
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    server.allocator = failing.allocator();
    server.postOutboundWebhook(.{ .url = &url, .secret = &secret, .mask = event_spine.CategoryMask.all() }, "{}");
    server.allocator = original_allocator;
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(@as(u64, 0), server.outbound_webhook_attempts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), server.outbound_webhook_dropped.load(.monotonic));

    const target = try unfurl.parseHttps("https://public.example/a");
    const addr = try std.Io.net.IpAddress.parse("1.1.1.7", target.port);
    var request_buf: [512]u8 = undefined;
    const request = try unfurl.buildTargetRequest(&request_buf, target);
    var body_buf: [unfurl.max_body]u8 = undefined;
    failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    server.allocator = failing.allocator();
    const result = server.unfurlBody(request, target, addr, &body_buf);
    server.allocator = original_allocator;
    try std.testing.expectError(error.OutOfMemory, result);
    try std.testing.expect(failing.has_induced_failure);
}

test "HTTPS outbound webhook reaches pinned address with injected trust anchor" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x79));
    var cert_buf: [2048]u8 = undefined;
    const cert = try @import("../../proto/x509_selfsign.zig").buildSelfSigned(&cert_buf, .{
        .common_name = "hook.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x79, 1 },
        .key_pair = kp,
        .dns_names = &.{"hook.test"},
        .is_ca = true,
    });
    const chain = [_][]const u8{cert};
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .webhook_allow_private = true }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    server.outbound_resolve_for_test = pinOutboundLoopbackForTest;
    server.outbound_trust_anchors_for_test = &chain;

    const Probe = struct {
        listener: linux.fd_t,
        chain: []const []const u8,
        key_pair: std.crypto.sign.Ed25519.KeyPair,
        request: [2048]u8 = undefined,
        request_len: usize = 0,
        failure: ?anyerror = null,

        fn readExact(fd: linux.fd_t, bytes: []u8) !void {
            var offset: usize = 0;
            while (offset < bytes.len) {
                const rc = linux.read(fd, bytes[offset..].ptr, bytes.len - offset);
                switch (posix.errno(rc)) {
                    .SUCCESS => {
                        if (rc == 0) return error.TestConnectionClosed;
                        offset += @intCast(rc);
                    },
                    .INTR => continue,
                    else => return error.TestReadFailed,
                }
            }
        }

        fn record(fd: linux.fd_t, buffer: []u8) ![]u8 {
            try readExact(fd, buffer[0..5]);
            const len = 5 + @as(usize, std.mem.readInt(u16, buffer[3..5], .big));
            if (len > buffer.len) return error.TestRecordTooLarge;
            try readExact(fd, buffer[5..len]);
            return buffer[0..len];
        }

        fn run(self: *@This()) void {
            self.exchange() catch |err| {
                self.failure = err;
            };
        }

        fn exchange(self: *@This()) !void {
            var ready = [_]posix.pollfd{.{ .fd = self.listener, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&ready, 2000) == 0) return error.TestNoConnection;
            const accepted = linux.accept4(self.listener, null, null, posix.SOCK.CLOEXEC);
            if (posix.errno(accepted) != .SUCCESS) return error.TestAcceptFailed;
            const fd: linux.fd_t = @intCast(accepted);
            defer closeFd(fd);
            const tv = linux.timeval{ .sec = 2, .usec = 0 };
            try setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv));
            var engine = try tls_server.Server.init(std.heap.page_allocator, .{ .cert_chain = self.chain, .signing_key = self.key_pair });
            defer engine.deinit();
            var buffer: [17 * 1024]u8 = undefined;
            while (!engine.handshakeDone()) {
                switch (try engine.feed(try record(fd, &buffer))) {
                    .bytes_to_send => |bytes| {
                        defer std.heap.page_allocator.free(bytes);
                        try writeAllFd(fd, bytes);
                    },
                    .need_more => {},
                }
            }
            const plaintext = try engine.decrypt(try record(fd, &buffer));
            defer std.heap.page_allocator.free(plaintext);
            if (plaintext.len > self.request.len) return error.TestRequestTooLarge;
            @memcpy(self.request[0..plaintext.len], plaintext);
            self.request_len = plaintext.len;
            const response = try engine.encrypt("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            defer std.heap.page_allocator.free(response);
            try writeAllFd(fd, response);
        }
    };
    const listener = try bindLoopback(true);
    defer closeListenerFd(listener.fd);
    var probe = Probe{ .listener = listener.fd, .chain = &chain, .key_pair = kp };
    const thread = try std.Thread.spawn(.{}, Probe.run, .{&probe});
    var joined = false;
    defer if (!joined) thread.join();

    var url_buf: [96]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "https://hook.test:{d}/signed", .{listener.port});
    var secret = "live-secret".*;
    server.postOutboundWebhook(.{ .url = url, .secret = &secret, .mask = event_spine.CategoryMask.all() }, "{\"live\":true}");
    thread.join();
    joined = true;
    if (probe.failure) |err| return err;
    try std.testing.expectEqual(@as(u64, 1), server.outbound_webhook_attempts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), server.outbound_webhook_delivered.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), server.outbound_webhook_dropped.load(.monotonic));
    const request = probe.request[0..probe.request_len];
    try std.testing.expect(std.mem.startsWith(u8, request, "POST /signed HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, request, "Host: hook.test:") != null);
    try std.testing.expect(outboundRequestSigned("live-secret", request));
}

test "GAP-O12 scoped expiring bot grants survive USR2 and are not an oper bit" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "grant.test" };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    server.config.webhook_enabled = true;

    const human_id = try addTestLocalClient(server, "human", "human");
    const human = server.connFor(human_id).?;
    const oper_id = try addTestLocalClient(server, "oper", "operacct");
    const oper = server.connFor(oper_id).?;
    oper.session.is_oper = true;
    oper.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_admin});
    const bot_id = try addTestLocalClient(server, "newsbot", "newsbot");
    const bot = server.connFor(bot_id).?;
    const peer_id = try addTestLocalClient(server, "peer", "peer");
    const peer = server.connFor(peer_id).?;

    try std.testing.expect(!bot.session.isOper());
    try std.testing.expectEqual(@as(usize, 0), bot.session.oper_priv.count());
    try std.testing.expect(!server.accountIsGatedBot("newsbot"));

    _ = try server.world.join("#room", worldIdFromClient(human_id));
    _ = try server.world.join("#room", worldIdFromClient(bot_id));
    _ = try server.world.join("#room", worldIdFromClient(peer_id));
    _ = try server.world.join("#hooks", worldIdFromClient(human_id));
    _ = try server.world.join("#hooks", worldIdFromClient(bot_id));
    _ = try server.history.append("#room", .{ .msgid = "m1", .sender = "a!u@h", .text = "planted-history-line", .timestamp = 5 });

    var denied = try irc_line.parseLine("BOTGRANT ADD newsbot speak #room 3600");
    try server.handleBotGrant(human, &denied);
    try std.testing.expect(std.mem.indexOf(u8, human.send_buf[0..human.send_len], "not an IRC operator") != null);
    try std.testing.expectEqual(@as(usize, 0), server.bot_grants.grantCount());

    var bad_kind = try irc_line.parseLine("BOTGRANT ADD newsbot dance #room 3600");
    oper.send_len = 0;
    try server.handleBotGrant(oper, &bad_kind);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "kind must be speak") != null);
    try std.testing.expectEqual(@as(usize, 0), server.bot_grants.grantCount());
    try std.testing.expect(!server.bot_registry.isBot("newsbot"));

    var bad_ttl = try irc_line.parseLine("BOTGRANT ADD newsbot speak #room 0");
    oper.send_len = 0;
    try server.handleBotGrant(oper, &bad_ttl);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "positive number") != null);
    try std.testing.expect(!server.accountIsGatedBot("newsbot"));

    // An ordinary logged-in user still speaks with no grant.
    var human_msg = try irc_line.parseLine("PRIVMSG #room :human-still-speaks");
    peer.send_len = 0;
    try server.handleMessage(human_id, human, &human_msg, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, peer.send_buf[0..peer.send_len], "human-still-speaks") != null);

    var add_speak = try irc_line.parseLine("BOTGRANT ADD newsbot speak #room 3600");
    oper.send_len = 0;
    try server.handleBotGrant(oper, &add_speak);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "BOTGRANT: added") != null);
    try std.testing.expect(server.bot_registry.isBot("newsbot"));
    try std.testing.expect(server.bot_grants.isBot("newsbot"));
    try std.testing.expect(!bot.session.isOper());
    try std.testing.expectEqual(@as(usize, 0), bot.session.oper_priv.count());

    var list_cmd = try irc_line.parseLine("BOTGRANT LIST newsbot");
    oper.send_len = 0;
    try server.handleBotGrant(oper, &list_cmd);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "newsbot speak #room") != null);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "privilege") == null);

    // The speak grant is for #room only. #hooks is a different scope.
    var wrong_chan = try irc_line.parseLine("PRIVMSG #hooks :should-not-land");
    human.send_len = 0;
    bot.send_len = 0;
    try server.handleMessage(bot_id, bot, &wrong_chan, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "bot grant") != null);
    try std.testing.expect(std.mem.indexOf(u8, human.send_buf[0..human.send_len], "should-not-land") == null);

    var ok_msg = try irc_line.parseLine("PRIVMSG #room :hello-from-bot");
    peer.send_len = 0;
    bot.send_len = 0;
    try server.handleMessage(bot_id, bot, &ok_msg, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, peer.send_buf[0..peer.send_len], "hello-from-bot") != null);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "bot grant") == null);
    try std.testing.expect(!bot.session.isOper());

    var quiet = try irc_line.parseLine("NOTICE #hooks :notice-dropped");
    bot.send_len = 0;
    human.send_len = 0;
    try server.handleMessage(bot_id, bot, &quiet, "NOTICE");
    try std.testing.expectEqual(@as(usize, 0), bot.send_len);
    try std.testing.expect(std.mem.indexOf(u8, human.send_buf[0..human.send_len], "notice-dropped") == null);

    bot.session.addCap(.chathistory);
    var hist_denied = try irc_line.parseLine("CHATHISTORY LATEST #room * 10");
    bot.send_len = 0;
    try server.handleChathistory(bot_id, bot, &hist_denied, hist_denied.raw);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "history refused") != null);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "planted-history-line") == null);

    var add_hist = try irc_line.parseLine("BOTGRANT ADD newsbot history #room 3600");
    oper.send_len = 0;
    try server.handleBotGrant(oper, &add_hist);
    bot.send_len = 0;
    try server.handleChathistory(bot_id, bot, &hist_denied, hist_denied.raw);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "planted-history-line") != null);
    try std.testing.expect(!bot.session.isOper());

    var del_hist = try irc_line.parseLine("BOTGRANT DEL newsbot history #room");
    oper.send_len = 0;
    try server.handleBotGrant(oper, &del_hist);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "BOTGRANT: revoked") != null);
    bot.send_len = 0;
    try server.handleChathistory(bot_id, bot, &hist_denied, hist_denied.raw);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "history refused") != null);
    try std.testing.expect(server.bot_registry.isBot("newsbot"));

    // A channel founder who is not a bot still creates a webhook with no grant.
    var human_hook = try irc_line.parseLine("WEBHOOK CREATE #hooks humanhook");
    human.send_len = 0;
    try server.handleWebhook(human_id, human, &human_hook);
    try std.testing.expect(std.mem.indexOf(u8, human.send_buf[0..human.send_len], "WEBHOOK: created") != null);

    var bot_hook = try irc_line.parseLine("WEBHOOK CREATE #hooks bothook");
    bot.send_len = 0;
    try server.handleWebhook(bot_id, bot, &bot_hook);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "webhook refused") != null);

    var add_hook = try irc_line.parseLine("BOTGRANT ADD newsbot webhook #hooks 3600");
    oper.send_len = 0;
    try server.handleBotGrant(oper, &add_hook);
    bot.send_len = 0;
    try server.handleWebhook(bot_id, bot, &bot_hook);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "WEBHOOK: created") != null);
    try std.testing.expect(!bot.session.isOper());
    try std.testing.expectEqual(@as(usize, 0), bot.session.oper_priv.count());

    // Expiry refuses without deleting the bot identity. Re-add the speak grant
    // afterwards so the sealed image still carries a live one.
    try std.testing.expect(server.bot_grants.expire("newsbot", .speak, "#room"));
    var expired_msg = try irc_line.parseLine("PRIVMSG #room :expired-speak");
    peer.send_len = 0;
    bot.send_len = 0;
    try server.handleMessage(bot_id, bot, &expired_msg, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "bot grant") != null);
    try std.testing.expect(std.mem.indexOf(u8, peer.send_buf[0..peer.send_len], "expired-speak") == null);
    try std.testing.expect(server.accountIsGatedBot("newsbot"));

    try std.testing.expect(server.bot_grants.expire("newsbot", .webhook, "#hooks"));
    bot.send_len = 0;
    try server.handleWebhook(bot_id, bot, &bot_hook);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "webhook refused") != null);

    oper.send_len = 0;
    try server.handleBotGrant(oper, &add_speak);
    try std.testing.expect(server.bot_grants.allows("newsbot", .speak, "#room", server.grantNowU64()));
    try std.testing.expect(!server.bot_grants.allows("newsbot", .history, "#room", server.grantNowU64()));
    try std.testing.expect(!server.bot_grants.allows("newsbot", .webhook, "#hooks", server.grantNowU64()));

    // Test clients use fd -1. A world checkpoint refuses a member with no
    // live socket, so drop the memberships after the behavior checks. The
    // grants themselves are not channel state.
    try server.world.part("#room", worldIdFromClient(human_id));
    try server.world.part("#room", worldIdFromClient(bot_id));
    try server.world.part("#room", worldIdFromClient(peer_id));
    try server.world.part("#hooks", worldIdFromClient(human_id));
    try server.world.part("#hooks", worldIdFromClient(bot_id));

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(server, &pieces, &blobs);
    try std.testing.expect(upgradeBotGrantBytesForTest(pieces.items) != null);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-bot-grants");
    server_mod.current_reactor = &successor.reactors[0];

    try std.testing.expect(successor.bot_registry.isBot("newsbot"));
    try std.testing.expect(successor.bot_grants.isBot("newsbot"));
    try std.testing.expect(successor.bot_grants.allows("newsbot", .speak, "#room", successor.grantNowU64()));
    try std.testing.expect(!successor.bot_grants.allows("newsbot", .history, "#room", successor.grantNowU64()));
    try std.testing.expect(!successor.bot_grants.allows("newsbot", .webhook, "#hooks", successor.grantNowU64()));

    const bot2_id = try addTestLocalClient(successor, "newsbot", "newsbot");
    const bot2 = successor.connFor(bot2_id).?;
    const peer2_id = try addTestLocalClient(successor, "peer2", "peer2");
    const peer2 = successor.connFor(peer2_id).?;
    try std.testing.expect(!bot2.session.isOper());
    try std.testing.expectEqual(@as(usize, 0), bot2.session.oper_priv.count());
    _ = try successor.world.join("#room", worldIdFromClient(bot2_id));
    _ = try successor.world.join("#room", worldIdFromClient(peer2_id));
    _ = try successor.history.append("#room", .{ .msgid = "m2", .sender = "a!u@h", .text = "successor-planted", .timestamp = 9 });

    var kept = try irc_line.parseLine("PRIVMSG #room :kept-across-usr2");
    peer2.send_len = 0;
    try successor.handleMessage(bot2_id, bot2, &kept, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, peer2.send_buf[0..peer2.send_len], "kept-across-usr2") != null);
    try std.testing.expect(!bot2.session.isOper());

    bot2.session.addCap(.chathistory);
    var hist2 = try irc_line.parseLine("CHATHISTORY LATEST #room * 10");
    bot2.send_len = 0;
    try successor.handleChathistory(bot2_id, bot2, &hist2, hist2.raw);
    try std.testing.expect(std.mem.indexOf(u8, bot2.send_buf[0..bot2.send_len], "history refused") != null);
    try std.testing.expect(std.mem.indexOf(u8, bot2.send_buf[0..bot2.send_len], "successor-planted") == null);

    successor.config.webhook_enabled = true;
    var hook2 = try irc_line.parseLine("WEBHOOK CREATE #room bothook");
    bot2.send_len = 0;
    try successor.handleWebhook(bot2_id, bot2, &hook2);
    try std.testing.expect(std.mem.indexOf(u8, bot2.send_buf[0..bot2.send_len], "webhook refused") != null);
    try std.testing.expectEqual(@as(usize, 0), bot2.session.oper_priv.count());

    const plain_id = try addTestLocalClient(successor, "plain", "plain");
    const plain = successor.connFor(plain_id).?;
    plain.session.addCap(.chathistory);
    _ = try successor.world.join("#room", worldIdFromClient(plain_id));
    plain.send_len = 0;
    try successor.handleChathistory(plain_id, plain, &hist2, hist2.raw);
    try std.testing.expect(std.mem.indexOf(u8, plain.send_buf[0..plain.send_len], "successor-planted") != null);

    server_mod.current_reactor = null;
    std.debug.print("GAP-O12 branch=scoped expiring bot grants survive USR2 and are not an oper bit\n", .{});
}

test "GAP-O12 missing bot-grant checkpoint still adopts" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0 };
    const predecessor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();
    server_mod.current_reactor = &predecessor.reactors[0];
    const oper_id = try addTestLocalClient(predecessor, "oper", "operacct");
    const oper = predecessor.connFor(oper_id).?;
    oper.session.is_oper = true;
    oper.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_admin});
    var add_speak = try irc_line.parseLine("BOTGRANT ADD newsbot speak #room 3600");
    try predecessor.handleBotGrant(oper, &add_speak);
    try std.testing.expect(predecessor.bot_grants.isBot("newsbot"));

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    var legacy: std.ArrayList(helix_live.StatePiece) = .empty;
    defer legacy.deinit(alloc);
    for (pieces.items) |piece| {
        if (piece.kind == .mesh_checkpoint and bot_grant_snapshot.isCheckpoint(piece.bytes)) continue;
        try legacy.append(alloc, piece);
    }
    try std.testing.expectEqual(pieces.items.len - 1, legacy.items.len);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, legacy.items, "onyx-test-bot-grants-legacy");
    server_mod.current_reactor = null;
    try std.testing.expect(!successor.bot_grants.isBot("newsbot"));
    try std.testing.expect(!successor.bot_registry.isBot("newsbot"));
    try std.testing.expectEqual(@as(usize, 0), successor.bot_grants.grantCount());
    std.debug.print("GAP-O12 branch=a predecessor arena without BGNT adopts an empty bot-grant table\n", .{});
}

test "GAP-O12 malformed bot-grant checkpoint rejects the handoff" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0 };
    const predecessor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    var corrupted = false;
    for (blobs.items) |blob| {
        if (!bot_grant_snapshot.isCheckpoint(blob) or blob.len <= bot_grant_snapshot.magic.len) continue;
        blob[bot_grant_snapshot.magic.len] = 0xff;
        corrupted = true;
    }
    try std.testing.expect(corrupted);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try rejectUpgradePiecesForTest(successor, pieces.items, "onyx-test-bot-grants-bad");
    server_mod.current_reactor = null;
    try std.testing.expect(!successor.bot_grants.isBot("newsbot"));
    std.debug.print("GAP-O12 branch=a malformed BGNT image rejects the whole handoff\n", .{});
}

test "GAP-P1 threads keep a stable id, a bounded reply list, and the reply tag across USR2" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "thread.test" };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const alice_id = try addTestLocalClient(server, "alice", "alice");
    const bob_id = try addTestLocalClient(server, "bob", "bob");
    const carol_id = try addTestLocalClient(server, "carol", "carol");
    const dave_id = try addTestLocalClient(server, "dave", "dave");
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    const carol = server.connFor(carol_id).?;
    const dave = server.connFor(dave_id).?;
    bob.session.addCap(.message_tags);
    carol.session.addCap(.reply);
    _ = try server.world.join("#room", worldIdFromClient(alice_id));
    _ = try server.world.join("#room", worldIdFromClient(bob_id));
    _ = try server.world.join("#room", worldIdFromClient(carol_id));
    _ = try server.world.join("#room", worldIdFromClient(dave_id));

    bob.send_len = 0;
    var root_line = try irc_line.parseLine("PRIVMSG #room :root-body");
    try server.handleMessage(alice_id, alice, &root_line, "PRIVMSG");
    var root_buf: [thread_snapshot.max_msgid]u8 = undefined;
    const root = copyTaggedValueForTest(bob.send_buf[0..bob.send_len], "msgid=", &root_buf) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(server.threads.count() == 0);

    var reply_a_buf: [160]u8 = undefined;
    const reply_a_wire = std.fmt.bufPrint(&reply_a_buf, "@+draft/reply={s} PRIVMSG #room :reply-a", .{root}) catch
        return error.TestUnexpectedResult;
    var reply_a = try irc_line.parseLine(reply_a_wire);
    bob.send_len = 0;
    carol.send_len = 0;
    dave.send_len = 0;
    try server.handleMessage(alice_id, alice, &reply_a, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, carol.send_buf[0..carol.send_len], "reply-a") != null);
    var carol_tag: [96]u8 = undefined;
    const carol_expect = std.fmt.bufPrint(&carol_tag, "+draft/reply={s}", .{root}) catch return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, carol.send_buf[0..carol.send_len], carol_expect) != null);
    try std.testing.expect(std.mem.indexOf(u8, dave.send_buf[0..dave.send_len], "+draft/reply=") == null);
    try std.testing.expect(std.mem.indexOf(u8, dave.send_buf[0..dave.send_len], "reply-a") != null);
    var reply_a_id_buf: [thread_snapshot.max_msgid]u8 = undefined;
    const reply_a_id = copyTaggedValueForTest(bob.send_buf[0..bob.send_len], "msgid=", &reply_a_id_buf) orelse
        return error.TestUnexpectedResult;

    var bad_buf: [160]u8 = undefined;
    const bad_wire = std.fmt.bufPrint(&bad_buf, "@+draft/reply={s}\\x PRIVMSG #room :not-a-thread", .{root}) catch
        return error.TestUnexpectedResult;
    var bad_line = try irc_line.parseLine(bad_wire);
    carol.send_len = 0;
    try server.handleMessage(alice_id, alice, &bad_line, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, carol.send_buf[0..carol.send_len], "+draft/reply=") != null);
    try std.testing.expectEqual(@as(usize, 1), server.threads.count());

    var reply_b_buf: [180]u8 = undefined;
    const reply_b_wire = std.fmt.bufPrint(&reply_b_buf, "@+draft/reply={s} PRIVMSG #room :reply-b", .{reply_a_id}) catch
        return error.TestUnexpectedResult;
    var reply_b = try irc_line.parseLine(reply_b_wire);
    bob.send_len = 0;
    try server.handleMessage(alice_id, alice, &reply_b, "PRIVMSG");

    const slot = server.threads.findByRoot(root) orelse return error.TestUnexpectedResult;
    var expect_id: [thread_snapshot.id_len]u8 = undefined;
    const stable_id = thread_snapshot.idFromRoot(root, &expect_id);
    try std.testing.expectEqualStrings(stable_id, server.threads.idAt(slot));
    try std.testing.expect(!std.mem.eql(u8, stable_id, root));
    try std.testing.expectEqual(@as(usize, 2), server.threads.replyCountAt(slot));
    try std.testing.expect(server.threads.containsReply(slot, reply_a_id));

    var first_flood: [thread_snapshot.max_msgid]u8 = undefined;
    var first_flood_len: usize = 0;
    var last_flood: [thread_snapshot.max_msgid]u8 = undefined;
    var last_flood_len: usize = 0;
    var n: usize = 0;
    while (n < thread_snapshot.max_replies) : (n += 1) {
        var line_buf: [180]u8 = undefined;
        const wire = std.fmt.bufPrint(&line_buf, "@+draft/reply={s} PRIVMSG #room :reply-{d}", .{ root, n }) catch
            return error.TestUnexpectedResult;
        var line = try irc_line.parseLine(wire);
        bob.send_len = 0;
        try server.handleMessage(alice_id, alice, &line, "PRIVMSG");
        const copied = copyTaggedValueForTest(bob.send_buf[0..bob.send_len], "msgid=", &last_flood) orelse
            return error.TestUnexpectedResult;
        last_flood_len = copied.len;
        if (n == 0) {
            @memcpy(first_flood[0..copied.len], copied);
            first_flood_len = copied.len;
        }
    }
    try std.testing.expectEqual(thread_snapshot.max_replies, server.threads.replyCountAt(slot));
    try std.testing.expectEqualStrings(stable_id, server.threads.idAt(slot));
    try std.testing.expect(!server.threads.containsReply(slot, reply_a_id));
    try std.testing.expect(server.threads.containsReply(slot, first_flood[0..first_flood_len]));
    try std.testing.expect(server.threads.containsReply(slot, last_flood[0..last_flood_len]));
    try std.testing.expectEqual(@as(usize, 1), server.threads.count());

    try server.world.part("#room", worldIdFromClient(alice_id));
    try server.world.part("#room", worldIdFromClient(bob_id));
    try server.world.part("#room", worldIdFromClient(carol_id));
    try server.world.part("#room", worldIdFromClient(dave_id));

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(server, &pieces, &blobs);
    try std.testing.expect(upgradeThreadBytesForTest(pieces.items) != null);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-threads");
    server_mod.current_reactor = &successor.reactors[0];

    const kept = successor.threads.findByRoot(root) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(stable_id, successor.threads.idAt(kept));
    try std.testing.expectEqualStrings(root, successor.threads.rootAt(kept));
    try std.testing.expectEqual(thread_snapshot.max_replies, successor.threads.replyCountAt(kept));
    try std.testing.expect(successor.threads.containsReply(kept, last_flood[0..last_flood_len]));
    try std.testing.expect(!successor.threads.containsReply(kept, reply_a_id));

    const alice2_id = try addTestLocalClient(successor, "alice", "alice");
    const carol2_id = try addTestLocalClient(successor, "carol", "carol");
    const alice2 = successor.connFor(alice2_id).?;
    const carol2 = successor.connFor(carol2_id).?;
    carol2.session.addCap(.reply);
    _ = try successor.world.join("#room", worldIdFromClient(alice2_id));
    _ = try successor.world.join("#room", worldIdFromClient(carol2_id));
    var again_buf: [160]u8 = undefined;
    const again_wire = std.fmt.bufPrint(&again_buf, "@+draft/reply={s} PRIVMSG #room :after-usr2", .{root}) catch
        return error.TestUnexpectedResult;
    var again = try irc_line.parseLine(again_wire);
    carol2.send_len = 0;
    try successor.handleMessage(alice2_id, alice2, &again, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, carol2.send_buf[0..carol2.send_len], "+draft/reply=") != null);
    try std.testing.expect(std.mem.indexOf(u8, carol2.send_buf[0..carol2.send_len], root) != null);
    try std.testing.expect(std.mem.indexOf(u8, carol2.send_buf[0..carol2.send_len], "after-usr2") != null);
    try std.testing.expectEqualStrings(stable_id, successor.threads.idAt(kept));
    try std.testing.expectEqual(thread_snapshot.max_replies, successor.threads.replyCountAt(kept));

    server_mod.current_reactor = null;
    std.debug.print("GAP-P1 branch=stable thread id, bounded replies, and the reply tag survive USR2\n", .{});
}

test "GAP-P1 cold start rebuilds the thread from durable history" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-p1.wal");
    var services = services_mod.Services.init(&store, null);
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "thread.test",
        .account_services = &services,
        .crypto_io = std.testing.io,
    };
    const first = createTestServer(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    server_mod.current_reactor = &first.reactors[0];
    const alice_id = try addTestLocalClient(first, "alice", "alice");
    const bob_id = try addTestLocalClient(first, "bob", "bob");
    const alice = first.connFor(alice_id).?;
    const bob = first.connFor(bob_id).?;
    bob.session.addCap(.message_tags);
    bob.session.addCap(.reply);
    _ = try first.world.join("#room", worldIdFromClient(alice_id));
    _ = try first.world.join("#room", worldIdFromClient(bob_id));

    bob.send_len = 0;
    var root_line = try irc_line.parseLine("PRIVMSG #room :cold-root");
    try first.handleMessage(alice_id, alice, &root_line, "PRIVMSG");
    var root_buf: [thread_snapshot.max_msgid]u8 = undefined;
    const root_view = copyTaggedValueForTest(bob.send_buf[0..bob.send_len], "msgid=", &root_buf) orelse
        return error.TestUnexpectedResult;
    var root_keep: [thread_snapshot.max_msgid]u8 = undefined;
    @memcpy(root_keep[0..root_view.len], root_view);
    const root = root_keep[0..root_view.len];

    var reply_buf: [160]u8 = undefined;
    const reply_wire = std.fmt.bufPrint(&reply_buf, "@+draft/reply={s} PRIVMSG #room :cold-reply", .{root}) catch
        return error.TestUnexpectedResult;
    var reply_line = try irc_line.parseLine(reply_wire);
    bob.send_len = 0;
    try first.handleMessage(alice_id, alice, &reply_line, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "+draft/reply=") != null);
    const slot = first.threads.findByRoot(root) orelse return error.TestUnexpectedResult;
    var id_buf: [thread_snapshot.id_len]u8 = undefined;
    const stable_id = thread_snapshot.idFromRoot(root, &id_buf);
    try std.testing.expectEqualStrings(stable_id, first.threads.idAt(slot));
    var id_keep: [thread_snapshot.id_len]u8 = undefined;
    @memcpy(&id_keep, stable_id);

    server_mod.current_reactor = null;
    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-p1.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    const kept = second.threads.findByRoot(root) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(&id_keep, second.threads.idAt(kept));
    try std.testing.expectEqualStrings(root, second.threads.rootAt(kept));
    try std.testing.expectEqual(@as(usize, 1), second.threads.replyCountAt(kept));
    var hist: [4]lotus.Message = undefined;
    const rows = try second.history.latest("#room", 4, &hist);
    try std.testing.expect(rows.len >= 1);
    const tags = rows[0].client_tags orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, tags, "+draft/reply=") != null);
    std.debug.print("GAP-P1 branch=cold start rebuilds the thread from durable history\n", .{});
}

test "GAP-P1 missing thread checkpoint still adopts" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0 };
    const predecessor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();
    try predecessor.threads.noteReply("rootmsgid1", "replymsgid1");
    try std.testing.expectEqual(@as(usize, 1), predecessor.threads.count());

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    var legacy: std.ArrayList(helix_live.StatePiece) = .empty;
    defer legacy.deinit(alloc);
    for (pieces.items) |piece| {
        if (piece.kind == .mesh_checkpoint and thread_snapshot.isCheckpoint(piece.bytes)) continue;
        try legacy.append(alloc, piece);
    }
    try std.testing.expectEqual(pieces.items.len - 1, legacy.items.len);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, legacy.items, "onyx-test-threads-legacy");
    try std.testing.expectEqual(@as(usize, 0), successor.threads.count());
    std.debug.print("GAP-P1 branch=a predecessor arena without THRD adopts an empty thread table\n", .{});
}

test "GAP-P1 malformed thread checkpoint rejects the handoff" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0 };
    const predecessor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    var corrupted = false;
    for (blobs.items) |blob| {
        if (!thread_snapshot.isCheckpoint(blob) or blob.len <= thread_snapshot.magic.len) continue;
        blob[thread_snapshot.magic.len] = 0xff;
        corrupted = true;
    }
    try std.testing.expect(corrupted);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try rejectUpgradePiecesForTest(successor, pieces.items, "onyx-test-threads-bad");
    try std.testing.expectEqual(@as(usize, 0), successor.threads.count());
    std.debug.print("GAP-P1 branch=a malformed THRD image rejects the whole handoff\n", .{});
}

test "GAP-P3 reactor 0 fires a deferred channel message and oper mode once" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-p3.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    const config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "sched.test",
        .account_services = &services,
        .crypto_io = std.testing.io,
    };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const alice_id = try addTestLocalClient(server, "alice", "alice");
    const bob_id = try addTestLocalClient(server, "bob", "bob");
    const carol_id = try addTestLocalClient(server, "carol", "carol");
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    const carol = server.connFor(carol_id).?;
    alice.session.registration.registered = true;
    bob.session.registration.registered = true;
    carol.session.registration.registered = true;
    carol.session.is_oper = true;
    _ = try server.world.join("#room", worldIdFromClient(alice_id));
    _ = try server.world.join("#room", worldIdFromClient(bob_id));

    const due: i64 = @as(i64, @intCast(server.meshWallMs())) - 1;
    var msg_buf: [160]u8 = undefined;
    const msg_wire = std.fmt.bufPrint(&msg_buf, "DEFER AT {d} #room :deferred-body", .{due}) catch
        return error.TestUnexpectedResult;
    var msg_line = try irc_line.parseLine(msg_wire);
    try server.handleDefer(alice_id, alice, &msg_line);
    try std.testing.expectEqual(@as(usize, 1), server.schedules.pendingCount());
    const msg_slot = server.schedules.find(schedule_snapshot.kind_channel, "#room") orelse
        return error.TestUnexpectedResult;
    const msg_key = server.schedules.memoKeyAt(msg_slot);
    var key_keep: [schedule_snapshot.max_key]u8 = undefined;
    const key_len = msg_key.len;
    @memcpy(key_keep[0..key_len], msg_key);
    const staged = server.memo.pending(msg_key);
    try std.testing.expectEqual(@as(usize, 1), staged.len);
    try std.testing.expectEqualStrings("deferred-body", staged[0].text);

    var mode_buf: [160]u8 = undefined;
    const mode_wire = std.fmt.bufPrint(&mode_buf, "DEFER AT {d} OPER #room m", .{due}) catch
        return error.TestUnexpectedResult;
    var mode_line = try irc_line.parseLine(mode_wire);
    try server.handleDefer(carol_id, carol, &mode_line);
    try std.testing.expectEqual(@as(usize, 2), server.schedules.pendingCount());
    const mode_slot = server.schedules.find(schedule_snapshot.kind_oper, "#room") orelse
        return error.TestUnexpectedResult;
    const staged_mode = server.memo.pending(server.schedules.memoKeyAt(mode_slot));
    try std.testing.expectEqual(@as(usize, 1), staged_mode.len);
    try std.testing.expectEqualStrings("+m", staged_mode[0].text);

    bob.send_len = 0;
    server_mod.current_reactor = null;
    server.onTimerTick();
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(bob.send_buf[0..bob.send_len], "deferred-body"));
    try std.testing.expectEqual(@as(usize, 2), server.schedules.pendingCount());

    server_mod.current_reactor = &server.reactors[0];
    server.onTimerTick();
    try std.testing.expectEqual(@as(usize, 1), countSliceForTest(bob.send_buf[0..bob.send_len], "deferred-body"));
    try std.testing.expectEqual(@as(usize, 1), countSliceForTest(bob.send_buf[0..bob.send_len], "MODE #room +m"));
    try std.testing.expect(server.world.channelHasFlag("#room", .moderated));
    try std.testing.expectEqual(@as(usize, 0), server.schedules.pendingCount());
    server.onTimerTick();
    try std.testing.expectEqual(@as(usize, 1), countSliceForTest(bob.send_buf[0..bob.send_len], "deferred-body"));
    try std.testing.expectEqual(@as(usize, 1), countSliceForTest(bob.send_buf[0..bob.send_len], "MODE #room +m"));

    var hist: [8]lotus.Message = undefined;
    const rows = try server.history.latest("#room", 8, &hist);
    var saw_body = false;
    var saw_mode = false;
    for (rows) |row| {
        if (std.mem.eql(u8, row.text, "deferred-body")) saw_body = true;
        if (std.mem.eql(u8, row.text, "+m")) saw_mode = true;
    }
    try std.testing.expect(saw_body);
    try std.testing.expect(saw_mode);

    try server.world.part("#room", worldIdFromClient(alice_id));
    try server.world.part("#room", worldIdFromClient(bob_id));
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(server, &pieces, &blobs);
    try std.testing.expect(upgradeScheduleBytesForTest(pieces.items) != null);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-schedules");
    server_mod.current_reactor = &successor.reactors[0];
    const kept = successor.schedules.find(schedule_snapshot.kind_channel, "#room") orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(successor.schedules.firedAt(kept));
    try std.testing.expectEqual(@as(usize, 0), successor.schedules.pendingCount());
    const restored_memo = successor.memo.pending(key_keep[0..key_len]);
    try std.testing.expectEqual(@as(usize, 1), restored_memo.len);
    try std.testing.expectEqualStrings("deferred-body", restored_memo[0].text);
    var hist2: [8]lotus.Message = undefined;
    const rows2 = try successor.history.latest("#room", 8, &hist2);
    var saw_again = false;
    for (rows2) |row| {
        if (std.mem.eql(u8, row.text, "deferred-body")) saw_again = true;
    }
    try std.testing.expect(saw_again);

    const bob2_id = try addTestLocalClient(successor, "bob", "bob");
    const bob2 = successor.connFor(bob2_id).?;
    bob2.session.registration.registered = true;
    _ = try successor.world.join("#room", worldIdFromClient(bob2_id));
    bob2.send_len = 0;
    successor.onTimerTick();
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(bob2.send_buf[0..bob2.send_len], "deferred-body"));
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(bob2.send_buf[0..bob2.send_len], "MODE #room +m"));
    try std.testing.expectEqual(@as(usize, 0), successor.schedules.pendingCount());
    server_mod.current_reactor = null;
    std.debug.print("GAP-P3 branch=reactor 0 fires a deferred channel message and oper mode once; USR2 does not send either again\n", .{});
}

test "GAP-P3 a cron fire is delivered once by reactor 0" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var sim_time = reactor_mod.SimReactor.init(1_700_000_000_000);
    const config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "sched.test",
        .reactor = sim_time.reactor(),
        .ping_interval_ms = 3_600_000,
        .ping_timeout_ms = 3_600_000,
        .registration_timeout_ms = 3_600_000,
        .nick_grace_ms = 3_600_000,
    };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const alice_id = try addTestLocalClient(server, "alice", "alice");
    const bob_id = try addTestLocalClient(server, "bob", "bob");
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    alice.session.registration.registered = true;
    bob.session.registration.registered = true;
    _ = try server.world.join("#room", worldIdFromClient(alice_id));
    _ = try server.world.join("#room", worldIdFromClient(bob_id));

    var line = try irc_line.parseLine("DEFER CRON * * * * * #room :cron-body");
    try server.handleDefer(alice_id, alice, &line);
    const slot = server.schedules.find(schedule_snapshot.kind_channel, "#room") orelse
        return error.TestUnexpectedResult;
    const unix_secs: i64 = @divFloor(sim_time.clock_ms, 1000);
    const parsed = try cron.parse("* * * * *");
    const next = cron.nextAfter(parsed, unix_secs) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(try std.math.mul(i64, next, 1000), server.schedules.dueMsAt(slot));
    const staged = server.memo.pending(server.schedules.memoKeyAt(slot));
    try std.testing.expectEqual(@as(usize, 1), staged.len);
    try std.testing.expectEqualStrings("cron-body", staged[0].text);

    bob.send_len = 0;
    server.onTimerTick();
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(bob.send_buf[0..bob.send_len], "cron-body"));
    try std.testing.expectEqual(@as(usize, 1), server.schedules.pendingCount());

    sim_time.clock_ms = try std.math.mul(i64, next, 1000);
    server.onTimerTick();
    try std.testing.expectEqual(@as(usize, 1), countSliceForTest(bob.send_buf[0..bob.send_len], "cron-body"));
    var hist: [4]lotus.Message = undefined;
    const rows = try server.history.latest("#room", 4, &hist);
    try std.testing.expect(rows.len >= 1);
    try std.testing.expectEqualStrings("cron-body", rows[0].text);

    sim_time.clock_ms += 120_000;
    server.onTimerTick();
    try std.testing.expectEqual(@as(usize, 1), countSliceForTest(bob.send_buf[0..bob.send_len], "cron-body"));
    try std.testing.expectEqual(@as(usize, 0), server.schedules.pendingCount());
    server_mod.current_reactor = null;
    std.debug.print("GAP-P3 branch=a cron expression fires once on reactor 0\n", .{});
}

test "GAP-P3 missing schedule checkpoint still adopts" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "sched.test" };
    const predecessor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();
    server_mod.current_reactor = &predecessor.reactors[0];
    const alice_id = try addTestLocalClient(predecessor, "alice", "alice");
    const alice = predecessor.connFor(alice_id).?;
    alice.session.registration.registered = true;
    _ = try predecessor.world.join("#room", worldIdFromClient(alice_id));
    var line = try irc_line.parseLine("DEFER AT 1 #room :kept-off-the-wire");
    try predecessor.handleDefer(alice_id, alice, &line);
    try std.testing.expectEqual(@as(usize, 1), predecessor.schedules.pendingCount());
    try predecessor.world.part("#room", worldIdFromClient(alice_id));

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    var legacy: std.ArrayList(helix_live.StatePiece) = .empty;
    defer legacy.deinit(alloc);
    for (pieces.items) |piece| {
        if (piece.kind == .mesh_checkpoint and schedule_snapshot.isCheckpoint(piece.bytes)) continue;
        try legacy.append(alloc, piece);
    }
    try std.testing.expectEqual(pieces.items.len - 1, legacy.items.len);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, legacy.items, "onyx-test-schedules-legacy");
    try std.testing.expectEqual(@as(usize, 0), successor.schedules.count());
    server_mod.current_reactor = null;
    std.debug.print("GAP-P3 branch=a predecessor arena without SCHD adopts an empty schedule table\n", .{});
}

test "GAP-P3 malformed schedule checkpoint rejects the handoff" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0 };
    const predecessor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    var corrupted = false;
    for (blobs.items) |blob| {
        if (!schedule_snapshot.isCheckpoint(blob) or blob.len <= schedule_snapshot.magic.len) continue;
        blob[schedule_snapshot.magic.len] = 0xff;
        corrupted = true;
    }
    try std.testing.expect(corrupted);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try rejectUpgradePiecesForTest(successor, pieces.items, "onyx-test-schedules-bad");
    try std.testing.expectEqual(@as(usize, 0), successor.schedules.count());
    server_mod.current_reactor = null;
    std.debug.print("GAP-P3 branch=a malformed SCHD image rejects the whole handoff\n", .{});
}

test "GAP-P5 a search on one node returns an authorized hit from another node" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "search.test" };
    const asker = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(asker);
    defer asker.deinit();
    const peer = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(peer);
    defer peer.deinit();

    const alice_id = try addTestLocalClient(asker, "alice", "alice");
    const alice = asker.connFor(alice_id).?;
    alice.session.registration.registered = true;
    alice.session.addCap(.search);
    _ = try asker.world.join("#room", worldIdFromClient(alice_id));

    peer.recordHistoryRelayAt("#room", "bob!bob@peer", "plain-1", "PRIVMSG", "meshonlyphrase", null, 1_700_000_000_000);
    peer.recordHistoryRelayAt("#room", "bob!bob@peer", "cipher-1", "PRIVMSG", "ONYXROOM1 meshonlyphrase", null, 1_700_000_000_100);
    try peer.search_index.index("cipher-1", "ONYXROOM1 meshonlyphrase");
    peer.recordHistoryRelayAt("#hidden", "bob!bob@peer", "secret-1", "PRIVMSG", "secretleak", null, 1_700_000_000_200);

    alice.send_len = 0;
    try asker.handleSearch(alice_id, alice, "SEARCH #room :meshonlyphrase");
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(alice.send_buf[0..alice.send_len], "meshonlyphrase"));

    alice.last_search_ms = 0;
    alice.send_len = 0;
    try asker.attachMeshSearchPeer(peer);
    try asker.handleSearch(alice_id, alice, "SEARCH #room :meshonlyphrase");
    const got = alice.send_buf[0..alice.send_len];
    try std.testing.expectEqual(@as(usize, 1), countSliceForTest(got, "meshonlyphrase"));
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(got, "ONYXROOM1"));
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(got, "secretleak"));

    alice.last_search_ms = 0;
    alice.send_len = 0;
    try asker.handleSearch(alice_id, alice, "SEARCH #hidden :secretleak");
    const denied = alice.send_buf[0..alice.send_len];
    try std.testing.expect(std.mem.indexOf(u8, denied, "INVALID_TARGET") != null);
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(denied, "secretleak"));
    server_mod.current_reactor = null;
    std.debug.print("GAP-P5 branch=a search on one node returns an authorized peer hit and skips ciphertext\n", .{});
}

test "GAP-P5 merged search stays inside the hard cap" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "search.test" };
    const asker = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(asker);
    defer asker.deinit();
    const peer = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(peer);
    defer peer.deinit();

    const alice_id = try addTestLocalClient(asker, "alice", "alice");
    const alice = asker.connFor(alice_id).?;
    alice.session.registration.registered = true;
    alice.session.addCap(.search);
    _ = try asker.world.join("#room", worldIdFromClient(alice_id));
    try asker.attachMeshSearchPeer(peer);

    var i: usize = 0;
    while (i < 40) : (i += 1) {
        var id_buf: [16]u8 = undefined;
        var text_buf: [64]u8 = undefined;
        const id = std.fmt.bufPrint(&id_buf, "L{d}", .{i}) catch return error.TestUnexpectedResult;
        const text = std.fmt.bufPrint(&text_buf, "capword fromlocal {d}", .{i}) catch return error.TestUnexpectedResult;
        asker.recordHistoryRelayAt("#room", "alice!alice@asker", id, "PRIVMSG", text, null, 1_700_000_000_000 + i);
        const peer_id = std.fmt.bufPrint(&id_buf, "R{d}", .{i}) catch return error.TestUnexpectedResult;
        const peer_text = std.fmt.bufPrint(&text_buf, "capword frompeer {d}", .{i}) catch return error.TestUnexpectedResult;
        peer.recordHistoryRelayAt("#room", "bob!bob@peer", peer_id, "PRIVMSG", peer_text, null, 1_700_000_100_000 + i);
    }

    alice.send_len = 0;
    try asker.handleSearch(alice_id, alice, "SEARCH #room :capword");
    const got = alice.send_buf[0..alice.send_len];
    try std.testing.expectEqual(@as(usize, 50), countSliceForTest(got, "capword"));
    try std.testing.expectEqual(@as(usize, 40), countSliceForTest(got, "frompeer"));
    try std.testing.expectEqual(@as(usize, 10), countSliceForTest(got, "fromlocal"));
    server_mod.current_reactor = null;
    std.debug.print("GAP-P5 branch=local and peer hits share one hard cap and each hit stays authorized\n", .{});
}

test "GAP-P5 a mesh link returns an authorized hit from the other node" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "search.test" };
    const asker = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(asker);
    defer asker.deinit();
    const remote = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(remote);
    defer remote.deinit();

    const alice_id = try addTestLocalClient(asker, "alice", "alice");
    const alice = asker.connFor(alice_id).?;
    alice.session.registration.registered = true;
    alice.session.addCap(.search);
    _ = try asker.world.join("#room", worldIdFromClient(alice_id));

    remote.recordHistoryRelayAt("#room", "bob!bob@peer", "plain-1", "PRIVMSG", "meshonlyphrase", null, 1_700_000_000_000);
    remote.recordHistoryRelayAt("#room", "bob!bob@peer", "cipher-1", "PRIVMSG", "ONYXROOM1 meshonlyphrase", null, 1_700_000_000_100);
    try remote.search_index.index("cipher-1", "ONYXROOM1 meshonlyphrase");
    remote.recordHistoryRelayAt("#hidden", "bob!bob@peer", "secret-1", "PRIVMSG", "secretleak", null, 1_700_000_000_200);

    var now_ms: u64 = 10;
    var asker_state = s2s_peer_mod.ChannelCrdt.init(alloc, 0x51);
    defer asker_state.deinit();
    var remote_state = s2s_peer_mod.ChannelCrdt.init(alloc, 0x52);
    defer remote_state.deinit();
    var to_remote = ServerPeerTestBuffer{};
    defer to_remote.deinit();
    var to_asker = ServerPeerTestBuffer{};
    defer to_asker.deinit();

    const asker_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x51)));
    const remote_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x52)));
    var asker_peer = try initServerTestPeer(&asker_state, &now_ms, asker_kp, message_relay.originShortId(remote_kp.public_key), 1000, "asker.test", false);
    defer asker_peer.deinit();
    var remote_peer = try initServerTestPeer(&remote_state, &now_ms, remote_kp, message_relay.originShortId(asker_kp.public_key), 2000, "remote.test", false);
    defer remote_peer.deinit();
    try asker.noteMeshSearchLink(&asker_peer, to_remote.sink());

    alice.send_len = 0;
    try asker.handleSearch(alice_id, alice, "SEARCH #room :meshonlyphrase");
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(alice.send_buf[0..alice.send_len], "meshonlyphrase"));
    try std.testing.expect(!asker_peer.peer_supports_search);

    try asker_peer.startHandshake(to_remote.sink());
    try remote_peer.startHandshake(to_asker.sink());
    try pumpServerTestPeers(&asker_peer, &remote_peer, &to_remote, &to_asker, now_ms, 0x5EED);
    try std.testing.expect(asker_peer.peer_supports_search);
    try std.testing.expect(remote_peer.peer_supports_search);
    try std.testing.expectEqual(@as(usize, 0), asker_peer.search_queries.items.len);
    try std.testing.expectEqual(@as(usize, 0), remote_peer.search_queries.items.len);

    alice.last_search_ms = 0;
    alice.send_len = 0;
    try asker.handleSearch(alice_id, alice, "SEARCH #room :meshonlyphrase");
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(alice.send_buf[0..alice.send_len], "meshonlyphrase"));
    try pumpServerTestPeers(&asker_peer, &remote_peer, &to_remote, &to_asker, now_ms, 0x5EEE);
    try std.testing.expectEqual(@as(usize, 1), remote_peer.search_queries.items.len);
    remote.drainMeshSearchPeer(&remote_peer, to_asker.sink());
    try pumpServerTestPeers(&asker_peer, &remote_peer, &to_remote, &to_asker, now_ms, 0x5EEF);
    asker.drainMeshSearchPeer(&asker_peer, to_remote.sink());
    const got = alice.send_buf[0..alice.send_len];
    try std.testing.expectEqual(@as(usize, 1), countSliceForTest(got, "meshonlyphrase"));
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(got, "ONYXROOM1"));
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(got, "secretleak"));

    alice.last_search_ms = 0;
    alice.send_len = 0;
    try asker.handleSearch(alice_id, alice, "SEARCH #hidden :secretleak");
    const denied = alice.send_buf[0..alice.send_len];
    try std.testing.expect(std.mem.indexOf(u8, denied, "INVALID_TARGET") != null);
    try std.testing.expectEqual(@as(usize, 0), countSliceForTest(denied, "secretleak"));
    server_mod.current_reactor = null;
    std.debug.print("GAP-P5 branch=mesh link returns one authorized hit and skips ciphertext\n", .{});
}

test "GAP-P5 a mesh link keeps the hard cap across both nodes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "search.test" };
    const asker = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(asker);
    defer asker.deinit();
    const remote = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(remote);
    defer remote.deinit();

    const alice_id = try addTestLocalClient(asker, "alice", "alice");
    const alice = asker.connFor(alice_id).?;
    alice.session.registration.registered = true;
    alice.session.addCap(.search);
    _ = try asker.world.join("#room", worldIdFromClient(alice_id));

    var i: usize = 0;
    while (i < 40) : (i += 1) {
        var id_buf: [16]u8 = undefined;
        var text_buf: [64]u8 = undefined;
        const id = std.fmt.bufPrint(&id_buf, "L{d}", .{i}) catch return error.TestUnexpectedResult;
        const text = std.fmt.bufPrint(&text_buf, "capword fromlocal {d}", .{i}) catch return error.TestUnexpectedResult;
        asker.recordHistoryRelayAt("#room", "alice!alice@asker", id, "PRIVMSG", text, null, 1_700_000_000_000 + i);
        const peer_id = std.fmt.bufPrint(&id_buf, "R{d}", .{i}) catch return error.TestUnexpectedResult;
        const peer_text = std.fmt.bufPrint(&text_buf, "capword frompeer {d}", .{i}) catch return error.TestUnexpectedResult;
        remote.recordHistoryRelayAt("#room", "bob!bob@peer", peer_id, "PRIVMSG", peer_text, null, 1_700_000_100_000 + i);
    }

    var now_ms: u64 = 20;
    var asker_state = s2s_peer_mod.ChannelCrdt.init(alloc, 0x61);
    defer asker_state.deinit();
    var remote_state = s2s_peer_mod.ChannelCrdt.init(alloc, 0x62);
    defer remote_state.deinit();
    var to_remote = ServerPeerTestBuffer{};
    defer to_remote.deinit();
    var to_asker = ServerPeerTestBuffer{};
    defer to_asker.deinit();
    const asker_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x61)));
    const remote_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x62)));
    var asker_peer = try initServerTestPeer(&asker_state, &now_ms, asker_kp, message_relay.originShortId(remote_kp.public_key), 3000, "asker-cap.test", false);
    defer asker_peer.deinit();
    var remote_peer = try initServerTestPeer(&remote_state, &now_ms, remote_kp, message_relay.originShortId(asker_kp.public_key), 4000, "remote-cap.test", false);
    defer remote_peer.deinit();
    try asker_peer.startHandshake(to_remote.sink());
    try remote_peer.startHandshake(to_asker.sink());
    try pumpServerTestPeers(&asker_peer, &remote_peer, &to_remote, &to_asker, now_ms, 0xCA90);
    try std.testing.expect(asker_peer.supportsMeshSearch());
    try asker.noteMeshSearchLink(&asker_peer, to_remote.sink());

    alice.send_len = 0;
    try asker.handleSearch(alice_id, alice, "SEARCH #room :capword");
    try pumpServerTestPeers(&asker_peer, &remote_peer, &to_remote, &to_asker, now_ms, 0xCA91);
    remote.drainMeshSearchPeer(&remote_peer, to_asker.sink());
    try pumpServerTestPeers(&asker_peer, &remote_peer, &to_remote, &to_asker, now_ms, 0xCA92);
    asker.drainMeshSearchPeer(&asker_peer, to_remote.sink());
    const got = alice.send_buf[0..alice.send_len];
    try std.testing.expectEqual(@as(usize, 50), countSliceForTest(got, "capword"));
    try std.testing.expectEqual(@as(usize, 40), countSliceForTest(got, "fromlocal"));
    try std.testing.expectEqual(@as(usize, 10), countSliceForTest(got, "frompeer"));
    server_mod.current_reactor = null;
    std.debug.print("GAP-P5 branch=mesh link local batch plus peer hits stay inside the hard cap\n", .{});
}

var gap_p6_fetches: usize = 0;
var gap_p6_resolves: usize = 0;

fn gapP6Fetch(request: []const u8, dest: []u8) anyerror!usize {
    if (std.mem.indexOf(u8, request, "Cookie") != null) return error.Cookie;
    if (std.mem.indexOf(u8, request, "cookie") != null) return error.Cookie;
    gap_p6_fetches += 1;
    const html = "<html><title>Hello Title</title><meta property=\"og:description\" content=\"A description\"><meta property=\"og:image\" content=\"https://cdn.example/a.png\"></html>";
    if (html.len > dest.len) return error.TooBig;
    @memcpy(dest[0..html.len], html);
    return html.len;
}

fn gapP6Resolve(host: []const u8) anyerror!std.Io.net.IpAddress {
    _ = host;
    gap_p6_resolves += 1;
    return .{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 443 } };
}

test "GAP-P6 unfurl is opt-in, bounded, and refuses private addresses" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    gap_p6_fetches = 0;
    gap_p6_resolves = 0;

    const off_config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "unfurl.test" };
    const off = createTestServer(alloc, off_config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(off);
    defer off.deinit();
    off.unfurl_fetch_for_test = gapP6Fetch;
    off.unfurl_resolve_for_test = gapP6Resolve;
    const off_id = try addTestLocalClient(off, "alice", "alice");
    const off_alice = off.connFor(off_id).?;
    off_alice.session.registration.registered = true;
    off_alice.send_len = 0;
    var off_line = try irc_line.parseLine("UNFURL https://example.com/a");
    try off.handleUnfurl(off_alice, &off_line);
    try std.testing.expect(std.mem.indexOf(u8, off_alice.send_buf[0..off_alice.send_len], "disabled") != null);
    try std.testing.expectEqual(@as(usize, 0), gap_p6_fetches);

    var on_config = off_config;
    on_config.unfurl_enabled = true;
    const server = createTestServer(alloc, on_config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server.unfurl_fetch_for_test = gapP6Fetch;
    server.unfurl_resolve_for_test = gapP6Resolve;
    const alice_id = try addTestLocalClient(server, "alice", "alice");
    const alice = server.connFor(alice_id).?;
    alice.session.registration.registered = true;

    alice.send_len = 0;
    var refused = try irc_line.parseLine("UNFURL https://example.com/a");
    try server.handleUnfurl(alice, &refused);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "client refused") != null);
    try std.testing.expectEqual(@as(usize, 0), gap_p6_fetches);

    var on_line = try irc_line.parseLine("UNFURL ON");
    try server.handleUnfurl(alice, &on_line);

    const denied = [_][]const u8{
        "UNFURL https://127.0.0.1/secret",
        "UNFURL https://10.1.2.3/a",
        "UNFURL https://192.168.0.2/a",
        "UNFURL https://169.254.169.254/latest",
        "UNFURL https://[::1]/a",
        "UNFURL https://[fe80::1]/a",
        "UNFURL http://1.1.1.1/a",
    };
    for (denied) |raw| {
        alice.send_len = 0;
        var line = try irc_line.parseLine(raw);
        try server.handleUnfurl(alice, &line);
        const got = alice.send_buf[0..alice.send_len];
        try std.testing.expect(std.mem.indexOf(u8, got, "Hello Title") == null);
    }
    try std.testing.expectEqual(@as(usize, 0), gap_p6_fetches);
    try std.testing.expectEqual(@as(usize, 0), gap_p6_resolves);

    alice.send_len = 0;
    var ok_line = try irc_line.parseLine("UNFURL https://example.com/a");
    try server.handleUnfurl(alice, &ok_line);
    const preview = alice.send_buf[0..alice.send_len];
    try std.testing.expectEqual(@as(usize, 1), gap_p6_fetches);
    try std.testing.expectEqual(@as(usize, 1), gap_p6_resolves);
    try std.testing.expect(std.mem.indexOf(u8, preview, "Hello Title") != null);
    try std.testing.expect(std.mem.indexOf(u8, preview, "A description") != null);
    try std.testing.expect(std.mem.indexOf(u8, preview, "https://cdn.example/a.png") != null);

    var off_again = try irc_line.parseLine("UNFURL OFF");
    try server.handleUnfurl(alice, &off_again);
    alice.send_len = 0;
    var after = try irc_line.parseLine("UNFURL https://example.com/b");
    try server.handleUnfurl(alice, &after);
    try std.testing.expectEqual(@as(usize, 1), gap_p6_fetches);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "client refused") != null);
    server_mod.current_reactor = null;
    std.debug.print("GAP-P6 branch=unfurl defaults off, the client can refuse, and private addresses are not fetched\n", .{});
}

test "UNFURL forwards the screened address to its fetch" {
    if (comptime builtin.os.tag != .windows and builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .unfurl_enabled = true, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = &server.reactors[0];

    const Fixture = struct {
        var answer: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 1, 1, 1, 9 }, .port = 443 } };
        var fail: bool = false;
        var resolves: usize = 0;
        var fetches: usize = 0;
        fn resolve(host: []const u8) anyerror!std.Io.net.IpAddress {
            try std.testing.expectEqualStrings("preview.invalid", host);
            resolves += 1;
            if (fail) return error.TestDnsFailure;
            return answer;
        }
        fn fetch(request: []const u8, addr: std.Io.net.IpAddress, dest: []u8) anyerror!usize {
            try std.testing.expect(std.mem.indexOf(u8, request, "Host: preview.invalid") != null);
            try std.testing.expectEqualDeep(answer, addr);
            fetches += 1;
            const html = "<title>Pinned preview</title>";
            @memcpy(dest[0..html.len], html);
            return html.len;
        }
    };
    Fixture.resolves = 0;
    Fixture.fetches = 0;
    Fixture.fail = false;
    server.unfurl_resolve_for_test = Fixture.resolve;
    server.unfurl_fetch_at_address_for_test = Fixture.fetch;
    const target = try unfurl.parseHttps("https://preview.invalid/a");
    const addr = try server.resolveUnfurlAddress(target);
    var request_buf: [512]u8 = undefined;
    const request = try unfurl.buildTargetRequest(&request_buf, target);
    var body_buf: [unfurl.max_body]u8 = undefined;
    const body = try server.unfurlBody(request, target, addr, &body_buf);
    try std.testing.expectEqualStrings("<title>Pinned preview</title>", body);
    try std.testing.expectEqual(@as(usize, 1), Fixture.resolves);
    try std.testing.expectEqual(@as(usize, 1), Fixture.fetches);

    Fixture.answer = try std.Io.net.IpAddress.parse("fd00::1", 443);
    try std.testing.expectError(error.PrivateUnfurlAddress, server.resolveUnfurlAddress(target));
    try std.testing.expectEqual(@as(usize, 1), Fixture.fetches);
    Fixture.fail = true;
    try std.testing.expectError(error.TestDnsFailure, server.resolveUnfurlAddress(target));
    try std.testing.expectEqual(@as(usize, 1), Fixture.fetches);
}

test "Windows UNFURL hostname lookup uses AAAA only after missing A" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const IpAddress = std.Io.net.IpAddress;
    const Fixture = struct {
        var a_answer: IpAddress = undefined;
        var a_failure: ?anyerror = null;
        var aaaa_answer: IpAddress = undefined;
        var aaaa_failure: ?anyerror = null;
        var a_calls: usize = 0;
        var aaaa_calls: usize = 0;

        fn a(host: []const u8, port: u16, timeout_ms: u31) anyerror!IpAddress {
            try std.testing.expectEqualStrings("preview.invalid", host);
            try std.testing.expectEqual(@as(u16, 8443), port);
            try std.testing.expectEqual(@as(u31, 2000), timeout_ms);
            a_calls += 1;
            if (a_failure) |err| return err;
            return a_answer;
        }

        fn aaaa(host: []const u8, port: u16, timeout_ms: u31) anyerror!IpAddress {
            try std.testing.expectEqualStrings("preview.invalid", host);
            try std.testing.expectEqual(@as(u16, 8443), port);
            try std.testing.expectEqual(@as(u31, 2000), timeout_ms);
            aaaa_calls += 1;
            if (aaaa_failure) |err| return err;
            return aaaa_answer;
        }
    };
    Fixture.a_answer = try IpAddress.parse("1.1.1.9", 8443);
    Fixture.aaaa_answer = try IpAddress.parse("2606:4700:4700::1111", 8443);
    Fixture.a_failure = null;
    Fixture.aaaa_failure = null;
    Fixture.a_calls = 0;
    Fixture.aaaa_calls = 0;
    const host = "preview.invalid";
    try std.testing.expectEqualDeep(Fixture.a_answer, try LinuxServer.resolveUnfurlHostname(host, 8443, Fixture.a, Fixture.aaaa));
    try std.testing.expectEqual(@as(usize, 1), Fixture.a_calls);
    try std.testing.expectEqual(@as(usize, 0), Fixture.aaaa_calls);

    Fixture.a_failure = error.HostNotFound;
    try std.testing.expectEqualDeep(Fixture.aaaa_answer, try LinuxServer.resolveUnfurlHostname(host, 8443, Fixture.a, Fixture.aaaa));
    try std.testing.expectEqual(@as(usize, 2), Fixture.a_calls);
    try std.testing.expectEqual(@as(usize, 1), Fixture.aaaa_calls);

    Fixture.a_failure = error.TestDnsFailure;
    try std.testing.expectError(error.TestDnsFailure, LinuxServer.resolveUnfurlHostname(host, 8443, Fixture.a, Fixture.aaaa));
    try std.testing.expectEqual(@as(usize, 3), Fixture.a_calls);
    try std.testing.expectEqual(@as(usize, 1), Fixture.aaaa_calls);

    Fixture.a_failure = error.HostNotFound;
    Fixture.aaaa_failure = error.TestAAAAFailure;
    try std.testing.expectError(error.TestAAAAFailure, LinuxServer.resolveUnfurlHostname(host, 8443, Fixture.a, Fixture.aaaa));
    try std.testing.expectEqual(@as(usize, 4), Fixture.a_calls);
    try std.testing.expectEqual(@as(usize, 2), Fixture.aaaa_calls);
}

test "Windows pinned UNFURL failover screens AAAA and stops after connection" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    defer allocator.destroy(server);
    defer server.deinit();
    const IpAddress = std.Io.net.IpAddress;
    const Fixture = struct {
        var aaaa: IpAddress = undefined;
        var aaaa_calls: usize = 0;
        var gets: usize = 0;
        var get_addrs: [2]IpAddress = undefined;
        var connected_on_failure: bool = false;
        var first_error: anyerror = error.ConnectTimeout;

        fn resolveA(host: []const u8) anyerror!IpAddress {
            try std.testing.expectEqualStrings("preview.test", host);
            return IpAddress.parse("1.1.1.7", 8443);
        }
        fn resolveAAAA(host: []const u8) anyerror!IpAddress {
            try std.testing.expectEqualStrings("preview.test", host);
            aaaa_calls += 1;
            return aaaa;
        }
        fn get(a: std.mem.Allocator, _: []const u8, port: u16, request: []const u8, addr: IpAddress, opts: http_fetch.Options) anyerror![]u8 {
            try std.testing.expectEqual(@as(u16, 8443), port);
            try std.testing.expect(std.mem.startsWith(u8, request, "GET "));
            try std.testing.expect(opts.connect_established != null);
            if (gets >= get_addrs.len) return error.TestUnexpectedGet;
            get_addrs[gets] = addr;
            gets += 1;
            if (gets == 1) {
                opts.connect_established.?.* = connected_on_failure;
                return first_error;
            }
            opts.connect_established.?.* = true;
            return a.dupe(u8, "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n<title>IPv6</title>");
        }
    };
    server.unfurl_resolve_for_test = Fixture.resolveA;
    server.unfurl_resolve_aaaa_for_test = Fixture.resolveAAAA;
    server.unfurl_get_at_address_for_test = Fixture.get;
    server.outbound_trust_anchors_for_test = &.{};
    const target = try unfurl.parseHttps("https://preview.test:8443/preview");
    const addr = try server.resolveUnfurlAddress(target);
    var request_buf: [512]u8 = undefined;
    const request = try unfurl.buildTargetRequest(&request_buf, target);
    var body_buf: [unfurl.max_body]u8 = undefined;
    Fixture.aaaa = try IpAddress.parse("2606:4700:4700::1111", 8443);
    Fixture.aaaa_calls = 0;
    Fixture.gets = 0;
    Fixture.connected_on_failure = false;
    Fixture.first_error = error.ConnectTimeout;
    const body = try server.unfurlBody(request, target, addr, &body_buf);
    try std.testing.expectEqualStrings("<title>IPv6</title>", body);
    try std.testing.expectEqual(@as(usize, 2), Fixture.gets);
    try std.testing.expectEqual(@as(usize, 1), Fixture.aaaa_calls);
    try std.testing.expectEqualDeep(addr, Fixture.get_addrs[0]);
    try std.testing.expectEqualDeep(Fixture.aaaa, Fixture.get_addrs[1]);

    Fixture.aaaa = try IpAddress.parse("fd00::1", 8443);
    Fixture.aaaa_calls = 0;
    Fixture.gets = 0;
    try std.testing.expectError(error.PrivateUnfurlAddress, server.unfurlBody(request, target, addr, &body_buf));
    try std.testing.expectEqual(@as(usize, 1), Fixture.gets);
    try std.testing.expectEqual(@as(usize, 1), Fixture.aaaa_calls);

    Fixture.aaaa = try IpAddress.parse("2606:4700:4700::1111", 8443);
    Fixture.aaaa_calls = 0;
    Fixture.gets = 0;
    Fixture.connected_on_failure = true;
    Fixture.first_error = error.ConnectionClosed;
    try std.testing.expectError(error.ConnectionClosed, server.unfurlBody(request, target, addr, &body_buf));
    try std.testing.expectEqual(@as(usize, 1), Fixture.gets);
    try std.testing.expectEqual(@as(usize, 0), Fixture.aaaa_calls);

    Fixture.connected_on_failure = false;
    Fixture.first_error = error.ConnectTimeout;
    Fixture.gets = 0;
    const literal = try unfurl.parseHttps("https://1.1.1.7:8443/preview");
    const literal_addr = try server.resolveUnfurlAddress(literal);
    const literal_request = try unfurl.buildTargetRequest(&request_buf, literal);
    try std.testing.expectError(error.ConnectTimeout, server.unfurlBody(literal_request, literal, literal_addr, &body_buf));
    try std.testing.expectEqual(@as(usize, 1), Fixture.gets);
    try std.testing.expectEqual(@as(usize, 0), Fixture.aaaa_calls);
}

test "GAP-P7 a banned connection files one appeal and the oper answer is audited" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "appeal.test" };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    var sim = reactor_mod.SimReactor.init(1_700_000_000_000);
    server.reactor = sim.reactor();

    try server.warden.add(.{
        .match = .host,
        .pattern = "banned.example",
        .scope = .node,
        .action = .refuse,
        .reason = "network ban",
        .set_by = "carol",
    });

    const bob_id = try addTestLocalClient(server, "bob", "bob");
    const bob = server.connFor(bob_id).?;
    _ = try server.world.join("#room", worldIdFromClient(bob_id));
    bob.send_len = 0;

    const alice_id = try gapP8Open(server);
    const alice = server.connFor(alice_id).?;
    alice.session.setRealHost("banned.example");
    try gapP8Feed(server, alice_id, alice, "NICK alice\r\n");
    const banned = server.wardMatch(alice) orelse return error.TestUnexpectedResult;
    try std.testing.expect(banned.action == .refuse);
    try std.testing.expect(!alice.session.registered());
    try std.testing.expect(server.world.findNick("alice") == null);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], " 001 ") == null);

    try gapP8Feed(server, alice_id, alice, "APPEAL :please review the ban\r\n");
    const filed_note = alice.send_buf[0..alice.send_len];
    try std.testing.expect(std.mem.indexOf(u8, filed_note, "APPEAL filed 1") != null);
    try std.testing.expect(!alice.session.registered());
    try std.testing.expect(server.world.findNick("alice") == null);
    try std.testing.expect(!server.world.isMember("#room", worldIdFromClient(alice_id)));
    try std.testing.expectEqual(@as(usize, 0), bob.send_len);

    try gapP8Feed(server, alice_id, alice, "APPEAL :please review again\r\n");
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "already filed") != null);
    try std.testing.expectEqual(@as(usize, 1), server.appeals.count());

    sim.advance(appeal.window_ms - 1);
    try gapP8Feed(server, alice_id, alice, "APPEAL :still this window\r\n");
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "already filed") != null);
    try std.testing.expectEqual(@as(usize, 1), server.appeals.count());

    sim.advance(1);
    try gapP8Feed(server, alice_id, alice, "APPEAL :the next window\r\n");
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "APPEAL filed 2") != null);
    try std.testing.expectEqual(@as(usize, 2), server.appeals.count());
    try std.testing.expect(!alice.session.registered());
    try std.testing.expect(server.world.findNick("alice") == null);

    try gapP8Feed(server, alice_id, alice, "PRIVMSG #room :please review the ban\r\n");
    try gapP8Feed(server, alice_id, alice, "JOIN #room\r\n");
    try std.testing.expect(!server.world.isMember("#room", worldIdFromClient(alice_id)));
    try std.testing.expectEqual(@as(usize, 0), bob.send_len);

    const carol_id = try addTestLocalClient(server, "carol", "carol");
    const carol = server.connFor(carol_id).?;
    carol.session.registration.registered = true;
    carol.session.is_oper = true;
    try gapP8Feed(server, carol_id, carol, "APPEAL LIST\r\n");
    const listed = carol.send_buf[0..carol.send_len];
    try std.testing.expect(std.mem.indexOf(u8, listed, "please review the ban") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed, "the next window") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed, "open") != null);

    try gapP8Feed(server, carol_id, carol, "APPEAL ANSWER 1 :reviewed tomorrow\r\n");
    try std.testing.expect(std.mem.indexOf(u8, carol.send_buf[0..carol.send_len], "APPEAL answered") != null);
    try std.testing.expectEqual(@as(usize, 0), bob.send_len);
    try std.testing.expect(server.world.findNick("alice") == null);

    var audited = false;
    var i: usize = 0;
    while (i < server.oper_audit.len()) : (i += 1) {
        const entry = server.oper_audit.at(i) orelse continue;
        if (std.mem.indexOf(u8, entry.reason, "appeal answer") != null and
            std.mem.indexOf(u8, entry.reason, "reviewed tomorrow") != null)
        {
            audited = true;
        }
    }
    try std.testing.expect(audited);

    var hist: [16]lotus.Message = undefined;
    if (server.history.latest("#room", hist.len, &hist)) |rows| {
        for (rows) |row| {
            try std.testing.expect(std.mem.indexOf(u8, row.text, "please review") == null);
            try std.testing.expect(std.mem.indexOf(u8, row.text, "the next window") == null);
            try std.testing.expect(std.mem.indexOf(u8, row.text, "reviewed tomorrow") == null);
        }
    } else |_| {}
    server_mod.current_reactor = null;
    std.debug.print("GAP-P7 branch=a network-banned new connection files one appeal per window without joining\n", .{});
}

fn gapP8Feed(server: *Server, id: client_model.ClientId, conn: *ConnState, line: []const u8) !void {
    conn.send_len = 0;
    conn.send_offset = 0;
    try server.feedBytes(id, conn, line);
}

test "GAP-P8 a tripped connection answers a challenge before 001" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "p8.test",
        .challenge_enabled = true,
        .reputation_refuse_threshold = 1,
    };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    var sim = reactor_mod.SimReactor.init(1_000_000);
    server.reactor = sim.reactor();

    const clean_id = try gapP8Open(server);
    const clean = server.connFor(clean_id).?;
    try gapP8Feed(server, clean_id, clean, "NICK p8clean\r\nUSER p8clean 0 * :Clean\r\n");
    const clean_sent = clean.send_buf[0..clean.send_len];
    try std.testing.expect(std.mem.indexOf(u8, clean_sent, " 001 ") != null);
    try std.testing.expect(clean.session.registered());
    try std.testing.expect(!clean.session.logged_in);
    try std.testing.expect(clean.session.account() == null);

    const bad_addr: dns.Address = .{ .ipv4 = .{ 203, 0, 113, 9 } };
    _ = try server.reputation.penalize(bad_addr, 5, server.nowU64());
    const bad_id = try gapP8Open(server);
    const bad = server.connFor(bad_id).?;
    bad.peer_addr = bad_addr;
    try gapP8Feed(server, bad_id, bad, "NICK p8bad\r\nUSER p8bad 0 * :Bad\r\n");
    const held = bad.send_buf[0..bad.send_len];
    try std.testing.expect(std.mem.indexOf(u8, held, " 001 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, held, "CHALLENGE pow ") != null);
    try std.testing.expect(!bad.session.registered());
    try std.testing.expect(!bad.session.logged_in);
    try std.testing.expect(bad.session.account() == null);
    var hex_buf: [32]u8 = undefined;
    const hex = challenge_mod.hexEncode(bad.challenge_seed[0..bad.challenge_seed_len], &hex_buf);
    try std.testing.expect(std.mem.indexOf(u8, held, hex) != null);

    try gapP8Feed(server, bad_id, bad, "CHALLENGE nope\r\n");
    try std.testing.expect(std.mem.indexOf(u8, bad.send_buf[0..bad.send_len], "CHALLENGE failed") != null);
    try std.testing.expect(!bad.session.registered());

    var nonce_buf: [8]u8 = undefined;
    const nonce = gapP8Pow(bad.challenge_seed[0..bad.challenge_seed_len], &nonce_buf) orelse return error.TestUnexpectedResult;
    var answer_buf: [64]u8 = undefined;
    const too_soon = std.fmt.bufPrint(&answer_buf, "CHALLENGE {s}\r\n", .{nonce}) catch return error.TestUnexpectedResult;
    try gapP8Feed(server, bad_id, bad, too_soon);
    try std.testing.expect(std.mem.indexOf(u8, bad.send_buf[0..bad.send_len], "CHALLENGE wait") != null);
    try std.testing.expect(!bad.session.registered());

    sim.advance(challenge_mod.fail_delay_ms);
    try gapP8Feed(server, bad_id, bad, too_soon);
    try std.testing.expect(std.mem.indexOf(u8, bad.send_buf[0..bad.send_len], " 001 ") != null);
    try std.testing.expect(bad.session.registered());
    try std.testing.expect(!bad.session.logged_in);
    try std.testing.expect(bad.session.account() == null);
    try std.testing.expect(!bad.closing);

    const oper_id = try addTestLocalClient(server, "p8oper", null);
    const oper = server.connFor(oper_id).?;
    oper.session.registration.registered = true;
    oper.session.is_oper = true;
    oper.send_len = 0;
    var question = try irc_line.parseLine("CHALLENGE QUESTION mascot :onyx");
    try server.handleChallenge(oper_id, oper, &question);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "question set") != null);
    try std.testing.expectEqual(challenge_mod.Method.question, server.challenge_method);

    var n: usize = 0;
    while (n < 6) : (n += 1) server.noteRaidJoin("#p8raid", "peer-a.test");
    server.noteRaidJoin("#p8raid", "peer-b.test");
    server.noteRaidJoin("#p8raid", "peer-c.test");
    server_mod.current_reactor = &server.reactors[0];
    server.evaluateRaidShield();
    server_mod.current_reactor = null;
    try std.testing.expect(server.raid_shield.engaged());

    const raid_id = try gapP8Open(server);
    const raid = server.connFor(raid_id).?;
    try gapP8Feed(server, raid_id, raid, "NICK p8raid\r\nUSER p8raid 0 * :Raid\r\n");
    const asked = raid.send_buf[0..raid.send_len];
    try std.testing.expect(std.mem.indexOf(u8, asked, " 001 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, asked, "CHALLENGE question mascot") != null);
    try std.testing.expect(!raid.session.registered());
    try gapP8Feed(server, raid_id, raid, "CHALLENGE nope\r\n");
    try std.testing.expect(!raid.session.registered());
    sim.advance(challenge_mod.fail_delay_ms);
    try gapP8Feed(server, raid_id, raid, "CHALLENGE onyx\r\n");
    try std.testing.expect(std.mem.indexOf(u8, raid.send_buf[0..raid.send_len], " 001 ") != null);
    try std.testing.expect(raid.session.registered());
    try std.testing.expect(!raid.session.logged_in);
    try std.testing.expect(raid.session.account() == null);
    server_mod.current_reactor = null;
    std.debug.print("GAP-P8 branch=reputation or raid shield holds 001 until a pluggable challenge admits and success is not an account\n", .{});
}

fn gapP9HistoryHas(server: *Server, channel: []const u8, needle: []const u8) bool {
    var hist: [16]lotus.Message = undefined;
    const rows = server.history.latest(channel, hist.len, &hist) catch return false;
    for (rows) |row| if (std.mem.indexOf(u8, row.text, needle) != null) return true;
    return false;
}

test "GAP-P9 a channel prop holds first messages and quarantine is audited" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "p9.test" };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();

    const alice_id = try addTestLocalClient(server, "alice", null);
    const bob_id = try addTestLocalClient(server, "bob", null);
    const eve_id = try addTestLocalClient(server, "eve", null);
    const dave_id = try addTestLocalClient(server, "dave", null);
    const oper_id = try addTestLocalClient(server, "p9oper", null);
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    const eve = server.connFor(eve_id).?;
    const dave = server.connFor(dave_id).?;
    const oper = server.connFor(oper_id).?;
    alice.session.registration.registered = true;
    bob.session.registration.registered = true;
    eve.session.registration.registered = true;
    dave.session.registration.registered = true;
    oper.session.registration.registered = true;
    oper.session.is_oper = true;
    _ = try server.world.join("#room", worldIdFromClient(alice_id));
    _ = try server.world.join("#room", worldIdFromClient(bob_id));
    _ = try server.world.join("#room", worldIdFromClient(eve_id));
    _ = try server.world.join("#room", worldIdFromClient(dave_id));
    _ = try server.world.join("#other", worldIdFromClient(dave_id));
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = "#room" };
    _ = try server.props.setProp(entity, "HOLD", "1", .{ .id = "p9oper", .access = .host });

    bob.send_len = 0;
    var held = try irc_line.parseLine("PRIVMSG #room :hello held");
    try server.handleMessage(alice_id, alice, &held, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "HOLD stored") != null);
    try std.testing.expectEqual(@as(usize, 0), bob.send_len);
    try std.testing.expect(!gapP9HistoryHas(server, "#room", "hello held"));

    bob.send_len = 0;
    var second = try irc_line.parseLine("PRIVMSG #room :second flows");
    try server.handleMessage(alice_id, alice, &second, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "second flows") != null);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "hello held") == null);

    bob.send_len = 0;
    var release = try irc_line.parseLine("HOLD RELEASE #room alice");
    try server.handleHold(oper, &release);
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "HOLD released 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "hello held") != null);
    try std.testing.expect(gapP9HistoryHas(server, "#room", "hello held"));

    bob.send_len = 0;
    var secret = try irc_line.parseLine("PRIVMSG #room :secret drop");
    try server.handleMessage(eve_id, eve, &secret, "PRIVMSG");
    try std.testing.expectEqual(@as(usize, 0), bob.send_len);
    var drop = try irc_line.parseLine("HOLD DROP #room eve");
    try server.handleHold(oper, &drop);
    try std.testing.expect(!gapP9HistoryHas(server, "#room", "secret drop"));
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "secret drop") == null);

    var move = try irc_line.parseLine("QUARANTINE dave #pen :review the join");
    try server.handleQuarantine(oper, &move);
    try std.testing.expect(!server.world.isMember("#room", worldIdFromClient(dave_id)));
    try std.testing.expect(!server.world.isMember("#other", worldIdFromClient(dave_id)));
    try std.testing.expect(server.world.isMember("#pen", worldIdFromClient(dave_id)));
    var audited = false;
    var ai: usize = 0;
    while (ai < server.oper_audit.len()) : (ai += 1) {
        const entry = server.oper_audit.at(ai) orelse continue;
        if (std.mem.indexOf(u8, entry.reason, "quarantine") != null and
            std.mem.indexOf(u8, entry.reason, "review the join") != null)
        {
            audited = true;
        }
    }
    try std.testing.expect(audited);
    server_mod.current_reactor = null;
    std.debug.print("GAP-P9 branch=a channel HOLD prop keeps the first messages for release or drop and quarantine audits the reason\n", .{});
}

test "GAP-P10 a speak grant registers a command and a run is not an oper bit" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "p10.test" };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();

    try server.bot_registry.register("helper", .{});
    const now = server.grantNowU64();
    try server.bot_grants.upsert("helper", .speak, "#room", now + 60_000, now);
    const bot_id = try addTestLocalClient(server, "helper", "helper");
    const bot = server.connFor(bot_id).?;
    bot.session.registration.registered = true;
    try std.testing.expect(!bot.session.isOper());

    bot.send_len = 0;
    var add = try irc_line.parseLine("BOTCMD ADD ping 2 :say hello");
    try server.handleBotCmd(bot, &add);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "BOTCMD added") != null);
    const stored = server.slash_cmds.find("helper", "ping").?;
    try std.testing.expectEqualStrings("say hello", stored.help);
    try std.testing.expectEqual(@as(u8, 2), stored.argc);

    bot.send_len = 0;
    var short = try irc_line.parseLine("BOTCMD RUN ping only");
    try server.handleBotCmd(bot, &short);
    try std.testing.expect(std.mem.indexOf(u8, bot.send_buf[0..bot.send_len], "BOTCMD args") != null);

    bot.send_len = 0;
    var run = try irc_line.parseLine("BOTCMD RUN ping one two");
    try server.handleBotCmd(bot, &run);
    const ran = bot.send_buf[0..bot.send_len];
    try std.testing.expect(std.mem.indexOf(u8, ran, "BOTCMD ok") != null);
    try std.testing.expect(std.mem.indexOf(u8, ran, "one") != null);
    try std.testing.expect(!bot.session.isOper());

    const plain_id = try addTestLocalClient(server, "alice", "alice");
    const plain = server.connFor(plain_id).?;
    plain.session.registration.registered = true;
    plain.send_len = 0;
    var denied = try irc_line.parseLine("BOTCMD ADD ping 0 :nope");
    try server.handleBotCmd(plain, &denied);
    try std.testing.expect(std.mem.indexOf(u8, plain.send_buf[0..plain.send_len], "BOTCMD denied") != null);
    try std.testing.expect(server.slash_cmds.find("alice", "ping") == null);
    try std.testing.expect(!plain.session.isOper());
    server_mod.current_reactor = null;
    std.debug.print("GAP-P10 branch=a speak grant registers a bounded command and running it is not an oper bit\n", .{});
}

test "GAP-P11 IRCX screens name a handler or a divergence" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "p11.test" };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();

    const hide_id = try addTestLocalClient(server, "HideNick", null);
    const peek_id = try addTestLocalClient(server, "Peek", null);
    const hide = server.connFor(hide_id).?;
    const peek = server.connFor(peek_id).?;
    _ = try server.world.join("#hid", worldIdFromClient(hide_id));
    _ = try server.world.setHidden("#hid", true);

    peek.send_len = 0;
    var peek_names = try irc_line.parseLine("NAMES #hid");
    try server.handleNames(peek, &peek_names);
    const peek_names_out = peek.send_buf[0..peek.send_len];
    try std.testing.expect(std.mem.indexOf(u8, peek_names_out, " 366 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, peek_names_out, "HideNick") == null);

    hide.send_len = 0;
    var member_names = try irc_line.parseLine("NAMES #hid");
    try server.handleNames(hide, &member_names);
    try std.testing.expect(std.mem.indexOf(u8, hide.send_buf[0..hide.send_len], "HideNick") != null);

    peek.send_len = 0;
    var peek_who = try irc_line.parseLine("WHO #hid");
    try server.handleWho(peek, &peek_who);
    try std.testing.expect(std.mem.indexOf(u8, peek.send_buf[0..peek.send_len], "HideNick") == null);

    peek.send_len = 0;
    var peek_listx = try irc_line.parseLine("LISTX");
    try server.handleListx(peek, &peek_listx);
    try std.testing.expect(std.mem.indexOf(u8, peek.send_buf[0..peek.send_len], "#hid") == null);

    const op_id = try addTestLocalClient(server, "AudOp", null);
    const reg_id = try addTestLocalClient(server, "AudReg", null);
    const see_id = try addTestLocalClient(server, "AudSee", null);
    const see = server.connFor(see_id).?;
    _ = try server.world.join("#aud", worldIdFromClient(op_id));
    _ = try server.world.join("#aud", worldIdFromClient(reg_id));
    _ = try server.world.join("#aud", worldIdFromClient(see_id));
    _ = try server.world.setChannelExtFlag("#aud", .auditorium, true);
    see.send_len = 0;
    var aud_names = try irc_line.parseLine("NAMES #aud");
    try server.handleNames(see, &aud_names);
    const aud_out = see.send_buf[0..see.send_len];
    try std.testing.expect(std.mem.indexOf(u8, aud_out, "AudOp") != null);
    try std.testing.expect(std.mem.indexOf(u8, aud_out, "AudSee") != null);
    try std.testing.expect(std.mem.indexOf(u8, aud_out, "AudReg") == null);

    const mem_id = try addTestLocalClient(server, "EvMem", null);
    const out_id = try addTestLocalClient(server, "EvOut", null);
    const mem = server.connFor(mem_id).?;
    const outsider = server.connFor(out_id).?;
    _ = try server.world.join("#ev", worldIdFromClient(mem_id));
    mem.send_len = 0;
    var add_chan = try irc_line.parseLine("EVENT ADD CHANNEL *");
    try server.handleEvent(mem, &add_chan);
    try std.testing.expect(std.mem.indexOf(u8, mem.send_buf[0..mem.send_len], " 806 ") != null);
    try std.testing.expect(!mem.session.isOper());

    mem.send_len = 0;
    var add_user = try irc_line.parseLine("EVENT ADD USER *");
    try server.handleEvent(mem, &add_user);
    try std.testing.expect(std.mem.indexOf(u8, mem.send_buf[0..mem.send_len], " 481 ") != null);
    try std.testing.expect(!mem.session.subscribesToIrcxEvent(.user));

    outsider.send_len = 0;
    var out_add = try irc_line.parseLine("EVENT ADD CHANNEL *");
    try server.handleEvent(outsider, &out_add);
    mem.send_len = 0;
    outsider.send_len = 0;
    try server.publishChannelEvent("MODE", "#ev");
    try std.testing.expect(std.mem.indexOf(u8, mem.send_buf[0..mem.send_len], "CHANNEL MODE #ev") != null);
    try std.testing.expect(std.mem.indexOf(u8, outsider.send_buf[0..outsider.send_len], "CHANNEL MODE #ev") == null);
    try std.testing.expect(!outsider.session.isOper());

    const src = try gapP11ReadSource(alloc);
    defer alloc.free(src);
    const channel_src = @embedFile("channel_core_cmd.zig");
    const query_src = @embedFile("query_who_cmd.zig");
    const event_src = @embedFile("event_cmd.zig");
    const names_src = @embedFile("names_projection.zig");
    const listx_line = gapP11HandlerLine(query_src, "pub fn handleListx(", "pub fn handleListx(") orelse return error.TestUnexpectedResult;
    const auditorium_line = gapP11HandlerLine(names_src, "pub fn sendNamesWithProjection(", "auditorium.visibleTo") orelse return error.TestUnexpectedResult;
    const hidden_line = gapP11HandlerLine(channel_src, "pub fn handleNames(", "isHidden(channel)") orelse return error.TestUnexpectedResult;
    const event_line = gapP11HandlerLine(event_src, "pub fn handleEvent(", "IrcxEventType.parse(params[1])") orelse return error.TestUnexpectedResult;
    const data_line = gapP11HandlerLine(src, "    pub fn handleData(", "pub fn handleData(") orelse return error.TestUnexpectedResult;
    const created_line = gapP11HandlerLine(query_src, "pub fn handleListx(", "created_unix > 0") orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, src, "fn handle" ++ "Taccess") == null);
    try std.testing.expect(std.mem.indexOf(u8, src, "fn handle" ++ "Btprop") == null);
    try std.testing.expect(std.mem.indexOf(u8, src, "fn handle" ++ "Opforce") == null);

    server_mod.current_reactor = null;
    std.debug.print("GAP-P11 row=LISTX handler=src/daemon/server/query_who_cmd.zig:{d} test=GAP-P0c remote LISTX carries the peer topic\n", .{listx_line});
    std.debug.print("GAP-P11 row=NAMES +x handler=src/daemon/server/names_projection.zig:{d} test=threaded server: +x auditorium hides regular members in NAMES\n", .{auditorium_line});
    std.debug.print("GAP-P11 row=NAMES +h handler=src/daemon/server/channel_core_cmd.zig:{d} test=GAP-P11 IRCX screens name a handler or a divergence\n", .{hidden_line});
    std.debug.print("GAP-P11 row=EVENT CHANNEL handler=src/daemon/server/event_cmd.zig:{d} test=GAP-P11 IRCX screens name a handler or a divergence\n", .{event_line});
    std.debug.print("GAP-P11 row=DATA handler=src/daemon/server.zig:{d} test=threaded server: +V NOCOMICDATA refuses non-op DATA with 531\n", .{data_line});
    std.debug.print("GAP-P11 divergence=USER events stay operator-only because a connect line names every user\n", .{});
    std.debug.print("GAP-P11 divergence=remote LISTX creation time stays 0 when the peer did not replicate created_unix handler=src/daemon/server/query_who_cmd.zig:{d}\n", .{created_line});
    std.debug.print("GAP-P11 divergence=TACCESS, BTPROP, OPFORCE, and Comic Chat avatar payloads stay unwired\n", .{});
    std.debug.print("GAP-P11 branch=handlers at file:line or an explicit divergence and the client stays in the Onyx repo\n", .{});
}

fn gapP11ReadSource(allocator: std.mem.Allocator) ![]u8 {
    // Bind each handler witness to the source compiled into this test, even
    // when the artifact runs on another host or outside its build checkout.
    return try allocator.dupe(u8, @embedFile("../server.zig"));
}

fn gapP11HandlerLine(text: []const u8, declaration: []const u8, needle: []const u8) ?usize {
    // Restrict each witness to its actual method, so the test's own string
    // literals cannot satisfy the contract after a handler is removed.
    const closing = if (std.mem.startsWith(u8, declaration, "    ")) "    }" else "}";
    var lines = std.mem.splitScalar(u8, text, '\n');
    var line_no: usize = 0;
    var in_handler = false;
    while (lines.next()) |line| {
        line_no += 1;
        if (!in_handler) {
            if (!std.mem.startsWith(u8, line, declaration)) continue;
            in_handler = true;
        }
        if (std.mem.eql(u8, line, closing)) return null;
        if (std.mem.indexOf(u8, line, needle) != null) return line_no;
    }
    return null;
}

fn gapP12HttpReady(buf: []const u8) bool {
    const split = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse return false;
    const head = buf[0..split];
    const body = buf[split + 4 ..];
    var it = std.mem.splitScalar(u8, head, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r");
        const prefix = "Content-Length:";
        if (line.len <= prefix.len) continue;
        if (!std.ascii.eqlIgnoreCase(line[0..prefix.len], prefix)) continue;
        const n = std.fmt.parseInt(usize, std.mem.trim(u8, line[prefix.len..], " \t"), 10) catch return false;
        return body.len >= n;
    }
    return false;
}

fn gapP12Https(alloc: std.mem.Allocator, port: u16, anchor: []const u8, request: []const u8, out: []u8) ![]const u8 {
    const tls_client = @import("../../crypto/tls_client.zig");
    const fd = try connectLoopback(port);
    defer closeFd(fd);
    const nodelay: u32 = 1;
    _ = linux.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&nodelay), @sizeOf(u32));
    const tv = linux.timeval{ .sec = 5, .usec = 0 };
    _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(linux.timeval));

    var client = try tls_client.Client.init(alloc, .{ .server_name = "p12.test", .trust_anchors = &.{anchor} });
    defer client.deinit();
    const hello = try client.start();
    defer alloc.free(hello);
    try writeAllFd(fd, hello);

    var rbuf: [8192]u8 = undefined;
    var guard: usize = 0;
    while (!client.handshakeDone()) : (guard += 1) {
        if (guard > 32) return error.TestUnexpectedResult;
        const n = try readFd(fd, &rbuf);
        if (n == 0) return error.TestUnexpectedResult;
        switch (try client.feed(rbuf[0..n])) {
            .bytes_to_send => |b| {
                defer alloc.free(b);
                try writeAllFd(fd, b);
            },
            .need_more => {},
        }
    }
    try std.testing.expect(client.handshakeDone());

    const sealed = try client.encrypt(request);
    defer alloc.free(sealed);
    try writeAllFd(fd, sealed);

    var plain: std.ArrayList(u8) = .empty;
    defer plain.deinit(alloc);
    var cipher: std.ArrayList(u8) = .empty;
    defer cipher.deinit(alloc);
    guard = 0;
    while (!gapP12HttpReady(plain.items)) : (guard += 1) {
        if (guard > 32) return error.TestUnexpectedResult;
        const n = try readFd(fd, &rbuf);
        if (n == 0) break;
        try cipher.appendSlice(alloc, rbuf[0..n]);
        while (cipher.items.len >= 5) {
            const body_len = std.mem.readInt(u16, cipher.items[3..5], .big);
            if (body_len > 18432) return error.TestUnexpectedResult;
            const wire_len = 5 + @as(usize, body_len);
            if (cipher.items.len < wire_len) break;
            switch (try client.decryptApp(cipher.items[0..wire_len])) {
                .application_data => |pt| {
                    defer alloc.free(pt);
                    try plain.appendSlice(alloc, pt);
                },
                .control => {},
            }
            std.mem.copyForwards(u8, cipher.items[0 .. cipher.items.len - wire_len], cipher.items[wire_len..]);
            cipher.shrinkRetainingCapacity(cipher.items.len - wire_len);
        }
    }
    if (!gapP12HttpReady(plain.items)) return error.TestUnexpectedResult;
    if (plain.items.len > out.len) return error.TestUnexpectedResult;
    @memcpy(out[0..plain.items.len], plain.items);
    return out[0..plain.items.len];
}

test "GAP-P12 a loopback history read matches CHATHISTORY visibility" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const x509_selfsign = @import("../../proto/x509_selfsign.zig");
    const Ed25519 = std.crypto.sign.Ed25519;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .server_name = "p12.test", .crypto_io = std.testing.io };
    const server = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();

    const member_id = try addTestLocalClient(server, "member", "member");
    const outsider_id = try addTestLocalClient(server, "outsider", "outsider");
    const member_tok: [16]u8 = @splat(0xaa);
    const outsider_tok: [16]u8 = @splat(0xbb);
    const member_hex = std.fmt.bytesToHex(member_tok, .lower);
    const outsider_hex = std.fmt.bytesToHex(outsider_tok, .lower);
    _ = try server.sessions.attach("member", monitorIdFromClient(member_id), member_tok, 1_700_000_000);
    _ = try server.sessions.attach("outsider", monitorIdFromClient(outsider_id), outsider_tok, 1_700_000_000);
    _ = try server.world.join("#room", worldIdFromClient(member_id));
    _ = try server.world.setChannelFlag("#room", .secret, true);
    server.recordHistoryRelayAt("#room", "member!member@localhost", "m1", "PRIVMSG", "visible line", null, server.meshWallMs());
    try std.testing.expect(!server.connFor(member_id).?.session.isOper());
    try std.testing.expect(!server.connFor(outsider_id).?.session.isOper());

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x12)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "p12.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x12},
        .key_pair = kp,
        .dns_names = &.{"p12.test"},
        .is_ca = true,
    });
    const chain = [_][]const u8{der};
    const tls_cfg = tls_server.Config{ .cert_chain = &chain, .signing_key = kp };
    try std.testing.expectError(error.PublicBind, server.openHistoryHttps("0.0.0.0", 0, tls_cfg));
    const v6_port = try server.openHistoryHttps("::1", 0, tls_cfg);
    try std.testing.expect(v6_port != 0);
    const port = try server.openHistoryHttps("127.0.0.1", 0, tls_cfg);
    try std.testing.expect(port != 0);

    var out: [2048]u8 = undefined;
    var req_buf: [256]u8 = undefined;
    const member_req = try std.fmt.bufPrint(&req_buf, "GET /history?target=%23room HTTP/1.1\r\nHost: p12.test\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n", .{member_hex});
    const allowed = try gapP12Https(alloc, port, der, member_req, &out);
    try std.testing.expect(std.mem.indexOf(u8, allowed, " 200 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, allowed, "visible line") != null);

    const outsider_req = try std.fmt.bufPrint(&req_buf, "GET /history?target=%23room HTTP/1.1\r\nHost: p12.test\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n", .{outsider_hex});
    const denied = try gapP12Https(alloc, port, der, outsider_req, &out);
    try std.testing.expect(std.mem.indexOf(u8, denied, " 403 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, denied, "visible line") == null);

    // Raw account name must NOT authenticate without a valid session token.
    const spoofed = try gapP12Https(alloc, port, der, "GET /history?target=%23room HTTP/1.1\r\nHost: p12.test\r\nAuthorization: Bearer member\r\nConnection: close\r\n\r\n", &out);
    try std.testing.expect(std.mem.indexOf(u8, spoofed, " 403 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, spoofed, "visible line") == null);

    // Compatibility-only all-zero sentinel tokens must never authenticate.
    const zero_tok = try gapP12Https(alloc, port, der, "GET /history?target=%23room HTTP/1.1\r\nHost: p12.test\r\nAuthorization: Bearer 00000000000000000000000000000000\r\nConnection: close\r\n\r\n", &out);
    try std.testing.expect(std.mem.indexOf(u8, zero_tok, " 403 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, zero_tok, "visible line") == null);

    const ghost = try gapP12Https(alloc, port, der, "GET /history?target=%23room HTTP/1.1\r\nHost: p12.test\r\nAuthorization: Bearer ghost\r\nConnection: close\r\n\r\n", &out);
    try std.testing.expect(std.mem.indexOf(u8, ghost, " 403 ") != null);

    const admin = try gapP12Https(alloc, port, der, "GET /admin HTTP/1.1\r\nHost: p12.test\r\nAuthorization: Bearer member\r\nConnection: close\r\n\r\n", &out);
    try std.testing.expect(std.mem.indexOf(u8, admin, " 404 ") != null);
    const posted = try gapP12Https(alloc, port, der, "POST /history?target=%23room HTTP/1.1\r\nHost: p12.test\r\nAuthorization: Bearer member\r\nConnection: close\r\n\r\n", &out);
    try std.testing.expect(std.mem.indexOf(u8, posted, " 405 ") != null);

    server_mod.current_reactor = null;
    std.debug.print("GAP-P12 branch=loopback HTTPS GET /history requires valid bearer token, matches CHATHISTORY visibility, rejects raw account names, and refuses public bind\n", .{});
}

test "wasmReplyCb drops CRLF and NUL injection payloads while emitting clean replies" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const server = createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const id = try addTestLocalClient(server, "alice", "alice");
    const conn = server.connFor(id).?;
    conn.send_armed = true;
    const parsed = try server_mod.irc_line.parseLine("PING");
    var core = server_mod.module_core.Core{
        .services = .{ .allocator = alloc, .config = &server.config },
        .server = server,
        .id = id,
        .conn = conn,
        .parsed = &parsed,
        .line = "PING",
    };
    conn.send_len = 0;
    server_mod.wasmReplyCb(&core, "ok\r\nPRIVMSG #ops :pwned");
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    server_mod.wasmReplyCb(&core, "ok\nPRIVMSG #ops :pwned");
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    server_mod.wasmReplyCb(&core, "ok\x00smuggled");
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    server_mod.wasmReplyCb(&core, "hello");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "NOTICE alice :hello\r\n") != null);
}

test "GAP-K4 a sealed room refuses the clear roster and an ordinary room still lists it" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const founder_id = try addTestLocalClient(server, "Founder", "founder");
    const member_id = try addTestLocalClient(server, "Member", "member");
    const founder = server.connFor(founder_id).?;
    const member = server.connFor(member_id).?;
    founder.ircx = true;
    member.ircx = true;

    _ = try server.world.join("#open", worldIdFromClient(founder_id));
    _ = try server.world.join("#sealed", worldIdFromClient(founder_id));
    _ = try server.world.join("#open", worldIdFromClient(member_id));
    _ = try server.world.join("#sealed", worldIdFromClient(member_id));

    resetTestSendQ(founder);
    var names_open = try irc_line.parseLine("NAMES #open");
    try server.handleNames(founder, &names_open);
    const open_roster = founder.send_buf[0..founder.send_len];
    try expectContains(open_roster, " 353 ");
    try expectContains(open_roster, "Member");

    resetTestSendQ(founder);
    var bad_vis = try irc_line.parseLine("PROP #sealed membership-visibility :hidden");
    try server.handleProp(founder_id, founder, &bad_vis);
    try expectContains(founder.send_buf[0..founder.send_len], "Invalid property value");
    const sealed_entity = ircx_prop_store.Entity{ .kind = .channel, .id = "#sealed" };
    try std.testing.expectError(error.PropMissing, server.props.getProp(sealed_entity, sealed_room.prop_key));

    resetTestSendQ(founder);
    var set_vis = try irc_line.parseLine("PROP #sealed membership-visibility :sealed");
    try server.handleProp(founder_id, founder, &set_vis);
    try std.testing.expectEqualStrings("sealed", (try server.props.getProp(sealed_entity, sealed_room.prop_key)).value);
    try std.testing.expectEqual(sealed_room.Visibility.sealed, server.channelMembershipVisibility("#sealed"));
    try std.testing.expectEqual(sealed_room.Visibility.ordinary, server.channelMembershipVisibility("#open"));
    try std.testing.expect(!sealed_room.helixPublishesClearRoster(server.channelMembershipVisibility("#sealed")));
    try std.testing.expect(sealed_room.helixPublishesClearRoster(server.channelMembershipVisibility("#open")));
    try std.testing.expect(server.world.memberCount("#sealed") >= 2);

    resetTestSendQ(founder);
    var names_open_again = try irc_line.parseLine("NAMES #open");
    try server.handleNames(founder, &names_open_again);
    try expectContains(founder.send_buf[0..founder.send_len], " 353 ");
    try expectContains(founder.send_buf[0..founder.send_len], "Member");

    resetTestSendQ(founder);
    var names_sealed = try irc_line.parseLine("NAMES #sealed");
    try server.handleNames(founder, &names_sealed);
    const sealed_names = founder.send_buf[0..founder.send_len];
    try expectContains(sealed_names, "MEMBERSHIP_SEALED");
    try std.testing.expect(std.mem.indexOf(u8, sealed_names, " 353 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, sealed_names, "Member") == null);

    resetTestSendQ(founder);
    var names_bare = try irc_line.parseLine("NAMES");
    try server.handleNames(founder, &names_bare);
    const bare_names = founder.send_buf[0..founder.send_len];
    try expectContains(bare_names, " 353 ");
    try expectContains(bare_names, "#open");
    try expectContains(bare_names, "Member");
    try std.testing.expect(std.mem.indexOf(u8, bare_names, "#sealed") == null);

    resetTestSendQ(founder);
    var who_sealed = try irc_line.parseLine("WHO #sealed");
    try server.handleWho(founder, &who_sealed);
    const sealed_who = founder.send_buf[0..founder.send_len];
    try expectContains(sealed_who, "MEMBERSHIP_SEALED");
    try std.testing.expect(std.mem.indexOf(u8, sealed_who, " 352 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, sealed_who, "Member") == null);

    resetTestSendQ(founder);
    var who_open = try irc_line.parseLine("WHO #open");
    try server.handleWho(founder, &who_open);
    try expectContains(founder.send_buf[0..founder.send_len], "Member");

    resetTestSendQ(founder);
    var whox_sealed = try irc_line.parseLine("WHO #sealed %n");
    try server.handleWho(founder, &whox_sealed);
    const sealed_whox = founder.send_buf[0..founder.send_len];
    try expectContains(sealed_whox, "MEMBERSHIP_SEALED");
    try std.testing.expect(std.mem.indexOf(u8, sealed_whox, " 354 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, sealed_whox, "Member") == null);

    resetTestSendQ(founder);
    resetTestSendQ(member);
    try gapP4Send(server, founder_id, founder, "PRIVMSG #sealed :k4routeword");
    try expectContains(member.send_buf[0..member.send_len], "k4routeword");

    resetTestSendQ(founder);
    resetTestSendQ(member);
    var kick_line = try irc_line.parseLine("KICK #sealed Member :sealed-room abuse");
    try server.handleKick(founder_id, founder, &kick_line);
    const kicked = member.send_buf[0..member.send_len];
    try expectContains(kicked, "KICK #sealed Member");
    try std.testing.expect(std.mem.indexOf(u8, kicked, " 353 ") == null);

    resetTestSendQ(founder);
    var set_ordinary = try irc_line.parseLine("PROP #sealed membership-visibility :ordinary");
    try server.handleProp(founder_id, founder, &set_ordinary);
    try std.testing.expectEqual(sealed_room.Visibility.ordinary, server.channelMembershipVisibility("#sealed"));
    resetTestSendQ(founder);
    var names_restored = try irc_line.parseLine("NAMES #sealed");
    try server.handleNames(founder, &names_restored);
    const restored = founder.send_buf[0..founder.send_len];
    try expectContains(restored, " 353 ");
    try expectContains(restored, "Founder");
    try std.testing.expect(std.mem.indexOf(u8, restored, "MEMBERSHIP_SEALED") == null);

    std.debug.print("GAP-K4 branch=sealed room refuses NAMES WHO and WHOX; ordinary room still lists members; routing and KICK keep their targets\n", .{});
}

test {
    std.testing.refAllDecls(@This());
}

test "dormant runtime actual fabric OOM never admits an inherited candidate while OLD remains serving" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    const old = try createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    defer alloc.destroy(old);
    defer old.deinit();
    var old_run: reactor_pool_mod.RunFlag = .init(true);
    const old_thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ old, &old_run });
    defer stopThreadedServer(old, &old_run, old_thread);
    const old_fd = try connectLoopback(try old.boundPort());
    defer closeFd(old_fd);
    var original: LiveClient = .{ .fd = old_fd };
    try writeAllFd(old_fd, "NICK Original\r\nUSER original 0 * :Original\r\n");
    try recvUntil(&original, " 001 Original ", 200);
    original.reset();
    try writeAllFd(old_fd, "PING :old-before-candidate\r\n");
    try recvUntil(&original, "old-before-candidate", 200);

    const candidate = try createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .crypto_io = std.testing.io });
    defer alloc.destroy(candidate);
    defer candidate.deinit();
    try std.testing.expectEqual(@as(usize, 2), candidate.reactors.len);
    const sockets = try sameIPTestSocketPair();
    defer closeFd(sockets[1]);
    try os_runtime.setNonblocking(sockets[0]);
    const physical = try candidate.reactors[0].clients.alloc(ConnState.init(sockets[0]));
    const conn = candidate.reactors[0].clients.get(physical).?;
    conn.token = try tokenFromId(physical);
    conn.overflow_allocator = alloc;
    try conn.session.setNick("InheritedCandidate");
    try std.testing.expect(candidate.fabric == null);
    try std.testing.expect(!conn.recv_armed);
    // Input is already kernel-owned on one inherited physical socket before
    // attempting the actual old runThreaded resource/preparation boundary.
    try writeAllFd(sockets[1], "PING :candidate-must-stay-inert\r\n");
    var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    candidate.allocator = failing.allocator();
    defer candidate.allocator = alloc;
    var candidate_run: reactor_pool_mod.RunFlag = .init(true);
    var returned: std.atomic.Value(bool) = .init(false);
    const Runner = struct {
        fn run(server_value: *Server, flag: *reactor_pool_mod.RunFlag, done: *std.atomic.Value(bool)) void {
            server_value.runThreaded(flag);
            done.store(true, .release);
        }
    };
    const candidate_thread = try std.Thread.spawn(.{}, Runner.run, .{ candidate, &candidate_run, &returned });
    defer stopThreadedServer(candidate, &candidate_run, candidate_thread);
    var inherited: LiveClient = .{ .fd = sockets[1] };
    const deadline = platform.monotonicMillis() + 10_000;
    while (!returned.load(.acquire) and inherited.len == 0) {
        if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
        var fds = [_]posix.pollfd{.{ .fd = inherited.fd, .events = posix.POLL.IN, .revents = 0 }};
        _ = try posix.poll(&fds, 10);
        try inherited.readAvailable();
    }
    try std.testing.expect(failing.has_induced_failure);
    original.reset();
    try writeAllFd(old_fd, "PING :old-after-candidate\r\n");
    try recvUntil(&original, "old-after-candidate", 200);
    try std.testing.expect(old_run.load(.acquire));
    // The causal OLD path emits this PONG after fabric OOM and silently runs
    // only shard0. A rejected candidate must not consume any buffered command.
    try std.testing.expectEqual(@as(usize, 0), inherited.len);
    try std.testing.expect(returned.load(.acquire));
    try std.testing.expect(candidate.runtimeFailure() != null);
    try std.testing.expect(candidate.fabric == null);
}

fn exercisePreparedCoreRuntime(comptime count: usize) !void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    const gate_mod = reactor_pool_mod.runtime_start_gate;
    var gate: ?gate_mod.Created = null;
    // Gate owns every handle and must outlive both the Server and its pool.
    defer if (gate) |g| g.control.destroyJoined();
    var run: reactor_pool_mod.RunFlag = .init(true);
    const server = try createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .num_shards = count, .max_clients = 16, .crypto_io = std.testing.io });
    defer alloc.destroy(server);
    defer {
        if (gate) |g| {
            if (g.view.inspect().phase == .preparing) g.control.cancelAllAndJoin() else {
                server.requestStop(&run);
                g.control.joinAll();
            }
        }
        server.deinit();
    }
    try std.testing.expectEqual(count, server.reactors.len);
    const clients = try alloc.alloc(LiveClient, count);
    defer alloc.free(clients);
    for (clients) |*c| c.* = .{ .fd = -1 };
    defer for (clients) |c| if (c.fd >= 0) closeFd(c.fd);
    for (server.reactors, clients, 0..) |*reactor, *c, index| {
        const sockets = try sameIPTestSocketPair();
        c.fd = sockets[1];
        errdefer closeFd(sockets[0]);
        try os_runtime.setNonblocking(sockets[0]);
        const id = try reactor.clients.alloc(ConnState.init(sockets[0]));
        const conn = reactor.clients.get(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = alloc;
        // Match actual inert adoption: the first owner turn must acquire RECV
        // before output, and the retained admission clock is already valid.
        conn.io_activation_pending = true;
        conn.activation_recv_required = true;
        conn.connected_at_ms = server.nowMs();
        conn.last_activity_ms = conn.connected_at_ms;
        var name: [32]u8 = undefined;
        try conn.session.setNick(try std.fmt.bufPrint(&name, "Prepared{d}", .{index}));
        try writeAllFd(c.fd, "PING :parked-all-shards\r\n");
    }
    try server.prepareRuntimeResources(std.testing.io, &run);
    const workers = if (count == 1) 0 else count;
    var specs: [count]gate_mod.ParticipantSpec = undefined;
    var slots: [count]gate_mod.Slot = undefined;
    for (specs[0..workers], 0..) |*spec, index| spec.* = .{ .kind = .reactor, .instance = @intCast(index), .owner_identity = server };
    gate = try gate_mod.create(alloc, std.testing.io, specs[0..workers]);
    for (slots[0..workers], 0..) |*slot, index| slot.* = try gate.?.view.slot(.reactor, @intCast(index), server);
    try server.prepareRuntimeWorkers(gate.?.control, gate.?.view, slots[0..workers]);
    try gate.?.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(3000) }));
    try server.requirePreparedRuntime();
    try std.testing.expectEqual(workers, gate.?.view.inspect().arrived);
    try std.testing.expectEqual(workers, server.pool.count());
    try std.testing.expectEqual(count != 1, server.fabric != null);
    for (server.reactors, clients) |*reactor, *c| {
        try std.testing.expect(!reactor.runtime_activated.load(.acquire));
        for (reactor.clients.slots.items) |slot| if (slot.occupied) {
            try std.testing.expect(!slot.value.recv_armed and !slot.value.send_armed);
            try std.testing.expectEqual(@as(usize, 0), slot.value.send_len);
        };
        try c.readAvailable();
        try std.testing.expectEqual(@as(usize, 0), c.len);
    }
    try std.testing.expectError(error.RuntimeNotPublished, server.requireActivatedRuntime());
    server.publishPreparedRuntime();
    try std.testing.expectEqual(gate_mod.Phase.preparing, gate.?.view.inspect().phase);
    try std.testing.expectError(error.RuntimeNotPublished, server.requireActivatedRuntime());
    // Publication alone does not dispatch even one already-buffered command.
    for (clients) |*c| {
        try c.readAvailable();
        try std.testing.expectEqual(@as(usize, 0), c.len);
    }
    gate.?.control.releaseAll();
    const thread = try std.Thread.spawn(.{}, Server.runPreparedRuntime, .{ server, gate.?.control, &run });
    var joined = false;
    defer if (!joined) stopThreadedServer(server, &run, thread);
    for (clients) |*c| try recvUntil(c, "parked-all-shards", 200);
    const deadline = platform.monotonicMillis() + 3000;
    while (true) {
        server.requireActivatedRuntime() catch |err| {
            if (err != error.RuntimeNotActivated) return err;
            if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
            os_runtime.sleepMillis(1);
            continue;
        };
        break;
    }
    try std.testing.expect(run.load(.acquire));
    server.requestStop(&run);
    try std.testing.expectError(error.RuntimeStopped, server.requireActivatedRuntime());
    stopThreadedServer(server, &run, thread);
    joined = true;
    try std.testing.expectEqual(workers, gate.?.view.inspect().joined);
    try std.testing.expectEqual(RuntimePhase.joined, server.runtime_phase.load(.acquire));
    try std.testing.expectError(error.RuntimeStopped, server.requireActivatedRuntime());
}

test "dormant runtime actual single shard stays inline and inert until shared release" {
    try exercisePreparedCoreRuntime(1);
}

test "dormant runtime actual every configured shard stays parked and dispatches after one release" {
    try exercisePreparedCoreRuntime(3);
}

test "dormant runtime actual fabric allocation sweep leaves candidate unchanged until complete" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = fail_index });
        const server = try createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .max_clients = 16, .crypto_io = std.testing.io });
        defer alloc.destroy(server);
        defer server.deinit();
        const original_port = try server.boundPort();
        const original_listener = server.reactors[0].listener_fd;
        const original_reactor = &server.reactors[0];
        var run: reactor_pool_mod.RunFlag = .init(true);
        server.allocator = failing.allocator();
        const result = server.prepareRuntimeResources(std.testing.io, &run);
        server.allocator = alloc;
        if (result) |_| {
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expect(fail_index > 0);
            try std.testing.expect(server.fabric != null);
            try std.testing.expectEqual(@as(usize, 2), server.fabric.?.inboxes.len);
            try std.testing.expectEqual(RuntimePhase.resources, server.runtime_phase.load(.acquire));
            try std.testing.expect(server.shutdown == &run);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expect(server.fabric == null);
            try std.testing.expect(server.runtime_io == null and server.shutdown == null);
            try std.testing.expectEqual(RuntimePhase.idle, server.runtime_phase.load(.acquire));
            try std.testing.expect(run.load(.acquire));
            try std.testing.expectEqual(@as(usize, 0), server.pool.count());
            try std.testing.expectEqual(original_port, try server.boundPort());
            // Retry the SAME candidate after each allocation failure. The
            // listener, final owner address and reactor remain the original
            // resources; only the previously absent fabric is published.
            try server.prepareRuntimeResources(std.testing.io, &run);
            try std.testing.expectEqual(original_port, try server.boundPort());
            try std.testing.expectEqual(original_listener, server.reactors[0].listener_fd);
            try std.testing.expect(original_reactor == &server.reactors[0]);
            try std.testing.expectEqual(@as(usize, 2), server.fabric.?.inboxes.len);
            try std.testing.expectEqual(RuntimePhase.resources, server.runtime_phase.load(.acquire));
            try std.testing.expect(server.shutdown == &run and run.load(.acquire));
        }
    }
}

test "dormant runtime actual second spawn failure joins first parked owner without dispatch" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const gate_mod = reactor_pool_mod.runtime_start_gate;
    var gate: ?gate_mod.Created = null;
    defer if (gate) |g| g.control.destroyJoined();
    var run: reactor_pool_mod.RunFlag = .init(true);
    const server = try createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .max_clients = 16, .crypto_io = std.testing.io });
    defer alloc.destroy(server);
    defer server.deinit();
    try server.prepareRuntimeResources(std.testing.io, &run);
    var specs: [2]gate_mod.ParticipantSpec = undefined;
    var slots: [2]gate_mod.Slot = undefined;
    for (&specs, 0..) |*spec, index| spec.* = .{ .kind = .reactor, .instance = @intCast(index), .owner_identity = server };
    gate = try gate_mod.create(alloc, std.testing.io, &specs);
    for (&slots, 0..) |*slot, index| slot.* = try gate.?.view.slot(.reactor, @intCast(index), server);
    gate_mod.Fixture.failSpawn(gate.?.control, 1);
    try std.testing.expectError(error.SystemResources, server.prepareRuntimeWorkers(gate.?.control, gate.?.view, &slots));
    try std.testing.expectEqual(gate_mod.Phase.canceled, gate.?.view.inspect().phase);
    try std.testing.expectEqual(@as(usize, 1), gate.?.view.inspect().spawned);
    try std.testing.expectEqual(@as(usize, 1), gate.?.view.inspect().joined);
    try std.testing.expect(run.load(.acquire));
    try std.testing.expectEqual(RuntimePhase.resources, server.runtime_phase.load(.acquire));
    for (server.reactors) |*reactor| try std.testing.expect(!reactor.runtime_activated.load(.acquire));
}

test "dormant runtime actual runtime owner abort joins parked Gate before Server destruction" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const gate_mod = reactor_pool_mod.runtime_start_gate;
    var gate: ?gate_mod.Created = null;
    defer if (gate) |g| g.control.destroyJoined();
    var run: reactor_pool_mod.RunFlag = .init(true);
    const server = try createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .max_clients = 16, .crypto_io = std.testing.io });
    defer alloc.destroy(server);
    var destroyed = false;
    defer if (!destroyed) {
        if (gate) |g| g.control.cancelAllAndJoin();
        server.deinit();
    };
    try server.prepareRuntimeResources(std.testing.io, &run);
    var specs: [2]gate_mod.ParticipantSpec = undefined;
    var slots: [2]gate_mod.Slot = undefined;
    for (&specs, 0..) |*spec, index| spec.* = .{ .kind = .reactor, .instance = @intCast(index), .owner_identity = server };
    gate = try gate_mod.create(alloc, std.testing.io, &specs);
    for (&slots, 0..) |*slot, index| slot.* = try gate.?.view.slot(.reactor, @intCast(index), server);
    try server.prepareRuntimeWorkers(gate.?.control, gate.?.view, &slots);
    try gate.?.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(3000) }));
    try server.requirePreparedRuntime();
    gate.?.control.cancelAllAndJoin();
    server.deinit();
    destroyed = true;
    try std.testing.expectEqual(gate_mod.Phase.canceled, gate.?.view.inspect().phase);
    try std.testing.expectEqual(@as(usize, 2), gate.?.view.inspect().joined);
    try std.testing.expect(!run.load(.acquire));
}

test "protected MEDIA output: final labeled batch has actual TLS custody before sequence publication" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| {
        var fixture = try Tls3ServerFixture.create(suite);
        defer fixture.deinit();
        server_mod.current_reactor = &fixture.server.reactors[0];
        const conn = fixture.connection();
        _ = try fixture.server.world.join("#protected", worldIdFromClient(fixture.id));
        var storage: [1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &storage);
        var capture: ReplyCapture = .{ .buf = &storage };
        conn.reply_capture = &capture;
        errdefer conn.reply_capture = null;
        try fixture.server.sendMediaEventReply(conn, "NATIVE-MACKEY", "#protected", "stream=19 key=fixture-owned-secret");
        try fixture.server.sendMediaEventReply(conn, "OFFER-ACK", "#protected", "cadencevox");
        conn.reply_capture = null;
        const before = conn.tls.?.engine.tls13.app_write_seq;
        const final_bytes = try prepareMediaIssuerBytes(a, &capture, "media-proof");
        defer {
            std.crypto.secureZero(u8, final_bytes);
            a.free(final_bytes);
        }
        try std.testing.expect(std.mem.indexOf(u8, final_bytes, "label=media-proof") != null);
        var output = try PreparedMediaOutput.prepare(fixture.server, fixture.id, conn, "#protected", final_bytes);
        defer output.deinit();
        try output.validate();
        try std.testing.expectEqual(before, conn.tls.?.engine.tls13.app_write_seq);
        try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
        try std.testing.expect(conn.tls.?.hasPreparedWrite());
        output.commit();
        try std.testing.expect(conn.tls.?.engine.tls13.app_write_seq > before);
        const actual = try tls3ServerDrain(&fixture, conn);
        defer a.free(actual);
        try std.testing.expectEqualSlices(u8, final_bytes, actual);
    }
}

test "protected MEDIA output: queue refusal and abort preserve actual TLS sequence and owner" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    _ = try fixture.server.world.join("#protected", worldIdFromClient(fixture.id));
    const before = conn.tls.?.engine.tls13.app_write_seq;
    const old_cap = conn.sendq_cap;
    conn.sendq_cap = 0;
    try std.testing.expectError(error.OutputTooSmall, PreparedMediaOutput.prepare(fixture.server, fixture.id, conn, "#protected", ":proof EVENT Tls3Owner :MEDIA MACKEY #protected owned-fixture-secret\r\n"));
    try std.testing.expectEqual(before, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expect(!conn.tls.?.hasPreparedWrite());
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    conn.sendq_cap = old_cap;
    var retry = try PreparedMediaOutput.prepare(fixture.server, fixture.id, conn, "#protected", ":proof EVENT Tls3Owner :MEDIA MACKEY #protected owned-fixture-secret\r\n");
    try retry.validate();
    retry.deinit();
    try std.testing.expectEqual(before, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expect(!conn.tls.?.hasPreparedWrite());
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    try std.testing.expect(fixture.server.connFor(fixture.id) == conn);
    const tls_owner = conn.tls;
    conn.tls = null;
    // The real descriptor/current row plus is_tls label is insufficient without
    // the actual connected crypto source. Restore custody before fixture teardown.
    const missing = PreparedMediaOutput.prepare(fixture.server, fixture.id, conn, "#protected", "secret\r\n");
    conn.tls = tls_owner;
    try std.testing.expectError(error.BadState, missing);
}

test "protected MEDIA caller: OFFER refuses another physical selector before profile publication" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    _ = try fixture.server.world.join("#physical", worldIdFromClient(fixture.id));
    const foreign = try addTestLocalClient(fixture.server, "OtherPhysical", null);
    _ = try fixture.server.world.join("#physical", worldIdFromClient(foreign));
    try std.testing.expect(fixture.server.connFor(foreign) != conn);
    try std.testing.expectError(error.BadState, fixture.server.mediaOffer(foreign, conn, "#physical", "cadencevox", &.{}));
    try std.testing.expect(fixture.server.media_rooms.profileOf("#physical") == null);
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    const stale = client_model.ClientId{ .shard = fixture.id.shard, .slot = fixture.id.slot, .gen = fixture.id.gen + 1 };
    try std.testing.expectError(error.BadState, fixture.server.mediaOffer(stale, conn, "#physical", "cadencevox", &.{}));
    try std.testing.expect(fixture.server.media_rooms.profileOf("#physical") == null);
    try fixture.server.requireMediaCaller(fixture.id, conn, "#physical");
}

test "protected MEDIA physical JOIN: abort preserves attachment and browser binding; retry commits one kind" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    _ = try fixture.server.world.join("#browser", worldIdFromClient(fixture.id));
    fixture.server.config.ws_media_relay = true;
    conn.ws = try std.testing.allocator.create(WsState);
    conn.ws.?.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    const old_attachment = @as([LinuxServer.media_e2ee_attachment_bytes]u8, @splat(0x3c));
    try conn.bindMediaE2eeAttachment("#browser", conn.session.displayName(), old_attachment);
    var aborted = try PreparedMediaPhysicalJoin.prepare(fixture.server, fixture.id, conn, "#browser", .voice);
    try aborted.validate();
    try std.testing.expect(aborted.changed and aborted.first_kind);
    try std.testing.expectEqual(@as(usize, 0), fixture.server.media_physical_attachments.items.len);
    try std.testing.expect(conn.mediaCallChannel() == null);
    aborted.deinit();
    try std.testing.expect(conn.mediaE2eeAttachmentMatches(old_attachment));
    try std.testing.expectEqual(@as(usize, 0), fixture.server.media_physical_attachments.items.len);
    var retry = try PreparedMediaPhysicalJoin.prepare(fixture.server, fixture.id, conn, "#browser", .voice);
    defer retry.deinit();
    try retry.validate();
    retry.commit();
    try std.testing.expectEqual(@as(usize, 1), fixture.server.media_physical_attachments.items.len);
    try std.testing.expectEqualStrings("#browser", conn.mediaCallChannel().?);
    try std.testing.expect(!conn.media_e2ee_scope.bound);
    var duplicate = try PreparedMediaPhysicalJoin.prepare(fixture.server, fixture.id, conn, "#browser", .voice);
    defer duplicate.deinit();
    try std.testing.expect(!duplicate.changed and !duplicate.first_kind);
    duplicate.commit();
    try std.testing.expectEqual(@as(usize, 1), fixture.server.media_physical_attachments.items.len);
    var second_kind = try PreparedMediaPhysicalJoin.prepare(fixture.server, fixture.id, conn, "#browser", .video);
    defer second_kind.deinit();
    try std.testing.expect(second_kind.changed and second_kind.first_kind);
    second_kind.commit();
    try std.testing.expectEqual(@as(usize, 1), fixture.server.media_physical_attachments.items.len);
    try std.testing.expect(fixture.server.mediaPhysicalCanPublish(fixture.id, "#browser", conn.session.displayName(), .voice));
    try std.testing.expect(fixture.server.mediaPhysicalCanPublish(fixture.id, "#browser", conn.session.displayName(), .video));
}

test "protected MEDIA physical JOIN: changed original binding refuses before membership mutation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    _ = try fixture.server.world.join("#browser", worldIdFromClient(fixture.id));
    var plan = try PreparedMediaPhysicalJoin.prepare(fixture.server, fixture.id, conn, "#browser", .voice);
    defer plan.deinit();
    try conn.bindMediaE2eeAttachment("#browser", conn.session.displayName(), @splat(0x5d));
    try std.testing.expectError(error.BadState, plan.validate());
    try std.testing.expectEqual(@as(usize, 0), fixture.server.media_physical_attachments.items.len);
    try std.testing.expect(conn.mediaE2eeAttachmentMatches(@splat(0x5d)));
}

const BrowserJoinMembershipRetirementForTest = struct {
    domain: *media_routing.Domain,
    membership: media_routing.MembershipPreview,
    fn run(scope: *media_routing.Locked, self: @This()) media_routing.Error!void {
        try self.domain.revokeMembershipLocked(scope, self.membership.call, self.membership.client);
    }
};

fn prepareBrowserJoinConnectionForTest(fixture: *Tls3ServerFixture, channel: []const u8) !*ConnState {
    const conn = fixture.connection();
    _ = try fixture.server.world.join(channel, worldIdFromClient(fixture.id));
    fixture.server.config.ws_media_relay = true;
    conn.ws = try std.testing.allocator.create(WsState);
    conn.ws.?.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    return conn;
}

test "protected MEDIA browser JOIN: joined source plans publish only final labeled WS TLS custody" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| {
        var fixture = try Tls3ServerFixture.create(suite);
        defer fixture.deinit();
        server_mod.current_reactor = &fixture.server.reactors[0];
        const conn = try prepareBrowserJoinConnectionForTest(&fixture, "#joined-browser");
        try conn.bindMediaE2eeAttachment("#joined-browser", conn.session.displayName(), @splat(0x4c));
        const domain = try media_routing.Domain.create(a);
        defer domain.destroyQuiesced() catch @panic("test retained actual Domain membership");
        var plan = (try PreparedMediaBrowserJoin.prepare(fixture.server, domain, fixture.id, conn, "#joined-browser", .voice, "joined-proof")).?;
        defer plan.deinit();
        defer if (plan.done) domain.withLocked(BrowserJoinMembershipRetirementForTest{ .domain = domain, .membership = plan.membership.preview() }, BrowserJoinMembershipRetirementForTest.run) catch @panic("test membership retirement failed");
        const before = conn.tls.?.engine.tls13.app_write_seq;
        try std.testing.expect(conn.mediaCallChannel() == null);
        try std.testing.expect(conn.mediaE2eeAttachmentMatches(@splat(0x4c)));
        try std.testing.expect(fixture.server.media_rooms.room("#joined-browser") == null);
        try std.testing.expectEqual(@as(usize, 0), fixture.server.media_physical_attachments.items.len);
        try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
        try std.testing.expectEqual(before, conn.tls.?.engine.tls13.app_write_seq);
        try domain.withLocked(&plan, PreparedMediaBrowserJoin.publishLocked);
        try std.testing.expectEqualStrings("#joined-browser", conn.mediaCallChannel().?);
        try std.testing.expect(!conn.media_e2ee_scope.bound);
        try std.testing.expect(fixture.server.media_rooms.isParticipant("#joined-browser", conn.session.displayName()));
        try std.testing.expectEqual(@as(usize, 1), fixture.server.media_physical_attachments.items.len);
        try std.testing.expect(conn.tls.?.engine.tls13.app_write_seq > before);
        const actual = try tls3ServerDrain(&fixture, conn);
        defer {
            std.crypto.secureZero(u8, actual);
            a.free(actual);
        }
        const frame = try websocket.decodeFrame(WsState.max_frame, .server_to_client, actual, &.{});
        try std.testing.expectEqual(websocket.Opcode.text, frame.frame.opcode);
        try std.testing.expectEqual(actual.len, frame.consumed);
        try std.testing.expect(std.mem.indexOf(u8, frame.frame.payload, "label=joined-proof") != null);
        var key: [cadence_frame.MAC_KEY_BYTES]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        cadence_frame.deriveNativeMediaMacKey(&fixture.server.native_stream_key, "#joined-browser", conn.session.displayName(), &key);
        var b64: [std.base64.standard.Encoder.calcSize(cadence_frame.MAC_KEY_BYTES)]u8 = undefined;
        defer std.crypto.secureZero(u8, &b64);
        const encoded = std.base64.standard.Encoder.encode(&b64, &key);
        try std.testing.expect(std.mem.indexOf(u8, frame.frame.payload, "MEDIA MACKEY #joined-browser ") != null);
        try std.testing.expect(std.mem.indexOf(u8, frame.frame.payload, encoded) != null);
    }
}

test "protected MEDIA browser JOIN: protected queue refusal leaves all original authority retryable" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = try prepareBrowserJoinConnectionForTest(&fixture, "#joined-browser");
    try conn.bindMediaE2eeAttachment("#joined-browser", conn.session.displayName(), @splat(0x7a));
    const domain = try media_routing.Domain.create(a);
    defer domain.destroyQuiesced() catch @panic("test retained actual Domain membership");
    const before = conn.tls.?.engine.tls13.app_write_seq;
    const old_cap = conn.sendq_cap;
    conn.sendq_cap = 0;
    const refused = PreparedMediaBrowserJoin.prepare(fixture.server, domain, fixture.id, conn, "#joined-browser", .voice, null);
    conn.sendq_cap = old_cap;
    try std.testing.expectError(error.OutputTooSmall, refused);
    try std.testing.expectEqual(before, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expect(!conn.tls.?.hasPreparedWrite());
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    try std.testing.expect(conn.mediaCallChannel() == null);
    try std.testing.expect(conn.mediaE2eeAttachmentMatches(@splat(0x7a)));
    try std.testing.expect(fixture.server.media_rooms.room("#joined-browser") == null);
    try std.testing.expectEqual(@as(usize, 0), fixture.server.media_physical_attachments.items.len);
    var retry = (try PreparedMediaBrowserJoin.prepare(fixture.server, domain, fixture.id, conn, "#joined-browser", .voice, null)).?;
    defer retry.deinit();
    defer if (retry.done) domain.withLocked(BrowserJoinMembershipRetirementForTest{ .domain = domain, .membership = retry.membership.preview() }, BrowserJoinMembershipRetirementForTest.run) catch @panic("test membership retirement failed");
    try std.testing.expectEqual(@as(u64, 1), retry.membership.preview().call.serial);
    try domain.withLocked(&retry, PreparedMediaBrowserJoin.publishLocked);
    const actual = try tls3ServerDrain(&fixture, conn);
    defer {
        std.crypto.secureZero(u8, actual);
        a.free(actual);
    }
    const frame = try websocket.decodeFrame(WsState.max_frame, .server_to_client, actual, &.{});
    try std.testing.expect(std.mem.indexOf(u8, frame.frame.payload, "MEDIA MACKEY #joined-browser ") != null);
    try std.testing.expectEqual(@as(usize, 1), fixture.server.media_physical_attachments.items.len);
}

test "protected MEDIA browser JOIN: changed Room or foreign Domain refuses before output and physical publication" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = try prepareBrowserJoinConnectionForTest(&fixture, "#joined-browser");
    const domain = try media_routing.Domain.create(a);
    defer domain.destroyQuiesced() catch @panic("test retained actual Domain membership");
    const foreign = try media_routing.Domain.create(a);
    defer foreign.destroyQuiesced() catch @panic("test changed foreign Domain");
    const before = conn.tls.?.engine.tls13.app_write_seq;
    var plan = (try PreparedMediaBrowserJoin.prepare(fixture.server, domain, fixture.id, conn, "#joined-browser", .voice, null)).?;
    defer plan.deinit();
    try std.testing.expectError(error.InvalidScope, foreign.withLocked(&plan, PreparedMediaBrowserJoin.publishLocked));
    try fixture.server.media_rooms.join("#joined-browser", "existing", .video);
    try std.testing.expectError(error.StaleCandidate, domain.withLocked(&plan, PreparedMediaBrowserJoin.publishLocked));
    try std.testing.expectEqual(before, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    try std.testing.expect(conn.mediaCallChannel() == null);
    try std.testing.expectEqual(@as(usize, 0), fixture.server.media_physical_attachments.items.len);
    try std.testing.expect(!fixture.server.media_rooms.isParticipant("#joined-browser", conn.session.displayName()));
    try std.testing.expect(fixture.server.media_rooms.isParticipant("#joined-browser", "existing"));
}

test "protected MEDIA negotiation: offered capability is separate from agreement and no authority publishes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    _ = try fixture.server.world.join("#negotiation", worldIdFromClient(fixture.id));
    const sequence = conn.tls.?.engine.tls13.app_write_seq;
    const plan = try PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#negotiation", .offer, "cadencevox,cadencevis,raw", &.{});
    try plan.validate();
    try std.testing.expectEqual(@as(u8, 3), plan.offered.codec_count);
    try std.testing.expectEqual(sdp.CodecTag.raw, plan.offered.slice()[2].tag);
    try std.testing.expectEqual(@as(u8, 2), plan.agreed.codec_count);
    try std.testing.expectEqual(sdp.CodecTag.cadencevox, plan.agreed.slice()[0].tag);
    try std.testing.expectEqual(sdp.CodecTag.cadencevis, plan.agreed.slice()[1].tag);
    try std.testing.expectEqual(sdp.FecScheme.none, plan.offered.fec.scheme);
    try std.testing.expectEqual(@as(u8, 0), plan.offered.fec.redundancy);
    try std.testing.expect(PreparedMediaNegotiation.sameProfile(plan.agreed, plan.agreed));
    try std.testing.expect(!PreparedMediaNegotiation.sameProfile(plan.offered, plan.agreed));
    try std.testing.expect(fixture.server.media_rooms.transportProfileOf("#negotiation") == null);
    try std.testing.expectEqual(@as(usize, 0), fixture.server.media_physical_attachments.items.len);
    try std.testing.expectEqual(sequence, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    // This is command-data preparation only. No credential candidate, protected
    // reply, transport/Room/Bridge or Domain publication is installed here.
}

test "protected MEDIA negotiation: opus and vp8 parse and negotiate with fec=none" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var parsed_codecs: [media_room.max_profile_codecs]sdp.Codec = undefined;
    const count = Server.parseCodecCsv(&parsed_codecs, "opus,vp8");
    try std.testing.expectEqual(@as(usize, 2), count);
    try std.testing.expectEqual(sdp.CodecTag.opus, parsed_codecs[0].tag);
    try std.testing.expectEqual(@as(u32, 48000), parsed_codecs[0].clock_rate);
    try std.testing.expectEqual(sdp.CodecTag.vp8, parsed_codecs[1].tag);
    try std.testing.expectEqual(@as(u32, 90000), parsed_codecs[1].clock_rate);

    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    _ = try fixture.server.world.join("#gw-codecs", worldIdFromClient(fixture.id));
    const plan = try PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#gw-codecs", .offer, "opus,vp8", &.{});
    try plan.validate();
    try std.testing.expectEqual(@as(u8, 2), plan.agreed.codec_count);
    try std.testing.expectEqual(sdp.CodecTag.opus, plan.agreed.slice()[0].tag);
    try std.testing.expectEqual(sdp.CodecTag.vp8, plan.agreed.slice()[1].tag);
    try std.testing.expectEqual(sdp.FecScheme.none, plan.agreed.fec.scheme);
    try std.testing.expectEqual(@as(u8, 0), plan.agreed.fec.redundancy);
}

test "protected MEDIA negotiation: actual shared profile rejects changed used values and ignores unused codec tails" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    _ = try fixture.server.world.join("#agreement", worldIdFromClient(fixture.id));
    const shared = [_]sdp.Codec{.{ .tag = .cadencevox, .clock_rate = 48000, .params = 0 }};
    try fixture.server.media_rooms.setProfile("#agreement", &shared, .{ .scheme = .rs_block, .redundancy = 1 });
    const plan = try PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#agreement", .answer, "cadencevox,cadencevis,raw", &.{});
    try std.testing.expectEqual(@as(u8, 3), plan.offered.codec_count);
    try std.testing.expectEqual(@as(u8, 1), plan.agreed.codec_count);
    try std.testing.expectEqual(sdp.CodecTag.cadencevox, plan.agreed.slice()[0].tag);
    try plan.validate();
    const current = fixture.server.media_rooms.profiles.getPtr("#agreement").?;
    // Both values are valid CallProfiles. Unused initialized tails deliberately
    // differ, so equality cannot depend on padding or unused array elements.
    var same = plan.shared_before.?;
    same.codecs[1] = .{ .tag = .raw, .clock_rate = 3, .params = 19 };
    same.codecs[2] = .{ .tag = .cadencevis, .clock_rate = 17, .params = 21 };
    same.codecs[3] = .{ .tag = .cadencevox, .clock_rate = 31, .params = 43 };
    current.codecs[1] = .{ .tag = .cadencevox, .clock_rate = 500, .params = 700 };
    current.codecs[2] = .{ .tag = .raw, .clock_rate = 900, .params = 1100 };
    current.codecs[3] = .{ .tag = .cadencevis, .clock_rate = 1300, .params = 1500 };
    try std.testing.expect(PreparedMediaNegotiation.sameProfile(same, current.*));
    try plan.validate();
    current.codecs[0].clock_rate += 1;
    try std.testing.expectError(error.BadState, plan.validate());
    current.codecs[0].clock_rate -= 1;
    current.fec.redundancy += 1;
    try std.testing.expectError(error.BadState, plan.validate());
    current.fec.redundancy -= 1;
    try plan.validate();
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
}

test "protected MEDIA negotiation: exact caller membership config and malformed input refuse before output" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    _ = try fixture.server.world.join("#policy", worldIdFromClient(fixture.id));
    try std.testing.expectError(error.NoOffer, PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#policy", .answer, "cadencevox", &.{}));
    try std.testing.expectError(error.NoCodecs, PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#policy", .offer, "unknown", &.{}));
    try std.testing.expectError(error.NoCommonCodec, PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#policy", .offer, "raw", &.{}));
    try std.testing.expectError(error.BadFingerprint, PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#policy", .offer, "cadencevox", &.{"fingerprint=bad"}));
    const plan = try PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#policy", .offer, "cadencevox", &.{"transport=webrtc"});
    try std.testing.expect(plan.wants_webrtc);
    try std.testing.expect(plan.expected_fp == null);
    const old_host = fixture.server.config.media_host;
    fixture.server.config.media_host = "other.example.test";
    try std.testing.expectError(error.BadState, plan.validate());
    fixture.server.config.media_host = old_host;
    try plan.validate();
    try fixture.server.world.part("#policy", worldIdFromClient(fixture.id));
    try std.testing.expectError(error.BadState, plan.validate());
    _ = try fixture.server.world.join("#policy", worldIdFromClient(fixture.id));
    try plan.validate();
    conn.closing = true;
    try std.testing.expectError(error.BadState, plan.validate());
    conn.closing = false;
    try plan.validate();
    try std.testing.expect(fixture.server.media_rooms.transportProfileOf("#policy") == null);
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
}

test "protected MEDIA negotiation: every actual agreement OOM keeps source and retries on the same owner" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    _ = try fixture.server.world.join("#oom-agreement", worldIdFromClient(fixture.id));
    const original_allocator = fixture.server.allocator;
    var census = std.testing.FailingAllocator.init(original_allocator, .{});
    fixture.server.allocator = census.allocator();
    {
        defer fixture.server.allocator = original_allocator;
        const plan = try PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#oom-agreement", .offer, "cadencevox,cadencevis,raw", &.{});
        try plan.validate();
    }
    try std.testing.expect(census.allocations != 0);
    try std.testing.expectEqual(census.allocations, census.deallocations);
    for (0..census.allocations) |fail_index| {
        var failing = std.testing.FailingAllocator.init(original_allocator, .{ .fail_index = fail_index });
        fixture.server.allocator = failing.allocator();
        {
            defer fixture.server.allocator = original_allocator;
            try std.testing.expectError(error.OutOfMemory, PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#oom-agreement", .offer, "cadencevox,cadencevis,raw", &.{}));
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
            try std.testing.expect(fixture.server.media_rooms.transportProfileOf("#oom-agreement") == null);
            try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
            failing.fail_index = std.math.maxInt(usize);
            const retry = try PreparedMediaNegotiation.prepare(fixture.server, fixture.id, conn, "#oom-agreement", .offer, "cadencevox,cadencevis,raw", &.{});
            try retry.validate();
            try std.testing.expect(fixture.server.connFor(fixture.id) == conn);
            try std.testing.expectEqual(@as(u8, 2), retry.agreed.codec_count);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
        }
    }
    try std.testing.expectEqual(@as(usize, 0), fixture.server.media_physical_attachments.items.len);
}

/// Test-only source fixture. The native UDP resource is real and no pump or
/// Reactor/companion activation is claimed. It publishes no physical endpoint.
const MediaAdvertisementsTestFixture = struct {
    tls: Tls3ServerFixture,
    domain: *media_routing.Domain,
    native_binding: *media_routing.NativeBinding,
    webrtc_binding: *media_routing.WebrtcBinding,

    fn create() !MediaAdvertisementsTestFixture {
        if (!builtin.is_test) @compileError("MEDIA advertisement fixture is test-only");
        var tls = try Tls3ServerFixture.create(0x1301);
        errdefer tls.deinit();
        tls.server.config.media_host = "native.example.test";
        tls.server.config.media_enabled = true;
        try tls.server.native_media.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
        const domain = try media_routing.Domain.create(std.testing.allocator);
        errdefer domain.destroyQuiesced() catch @panic("advertisement fixture retained failed Domain");
        const native_binding = try domain.bindNative(&tls.server.native_media);
        errdefer domain.releaseNative(native_binding) catch @panic("advertisement fixture retained failed Native binding");
        const webrtc_binding = try domain.bindWebrtc(&tls.server.media_plane);
        return .{ .tls = tls, .domain = domain, .native_binding = native_binding, .webrtc_binding = webrtc_binding };
    }

    fn deinit(self: *MediaAdvertisementsTestFixture) void {
        self.domain.releaseWebrtc(self.webrtc_binding) catch @panic("advertisement fixture retained actual Plane source custody");
        self.domain.releaseNative(self.native_binding) catch @panic("advertisement fixture retained actual Native source custody");
        self.domain.destroyQuiesced() catch @panic("advertisement fixture published an endpoint");
        self.tls.deinit();
    }
};

const MediaAdvertisementsValidationTest = struct {
    advertisements: *const PreparedMediaAdvertisements,
    output: ?*const PreparedMediaOutput = null,
    fn run(scope: *media_routing.Locked, self: @This()) !void {
        try self.advertisements.validateLocked(scope);
        if (self.output) |output| try output.validate();
    }
};

test "protected MEDIA advertisement: actual native-only resource host and labeled secret bytes stage without RTC or authority publication" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try MediaAdvertisementsTestFixture.create();
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    _ = try server.world.join("#native-ad", worldIdFromClient(fixture.tls.id));
    const negotiation = try PreparedMediaNegotiation.prepare(server, fixture.tls.id, conn, "#native-ad", .offer, "cadencevox", &.{});
    const offers = try fixture.domain.prepareOffers("#native-ad", fixture.tls.id, &.{.{ .leg = .native, .mode = .legacy_group }});
    defer offers.deinit();
    const native = try server.native_media.prepareOffer(fixture.domain, offers, "#native-ad", conn.session.displayName(), negotiation.agreed, 1);
    defer native.deinit();
    var advertisements = try PreparedMediaAdvertisements.prepare(&negotiation, fixture.domain, offers, native, null, 1);
    defer advertisements.deinit();
    try std.testing.expectEqualStrings("native.example.test", advertisements.hostSlice());
    try std.testing.expectEqual(server.native_media.port, advertisements.native_ad.?.port);
    try std.testing.expect(server.native_media.port != 0);
    try std.testing.expect(server.media_plane.socket == null);
    try std.testing.expectEqual(@as(u32, 0), server.media_plane.physical_rows.count());
    try std.testing.expectEqual(@as(u32, 0), server.media_plane.physical_groups.count());
    const sequence = conn.tls.?.engine.tls13.app_write_seq;
    var output = try prepareMediaTransportIssuerOutput(&advertisements, "native-proof");
    defer output.deinit();
    try fixture.domain.withLocked(MediaAdvertisementsValidationTest{ .advertisements = &advertisements, .output = &output }, MediaAdvertisementsValidationTest.run);
    var encoded_key: [std.base64.standard.Encoder.calcSize(32)]u8 = undefined;
    defer std.crypto.secureZero(u8, &encoded_key);
    const encoded = std.base64.standard.Encoder.encode(&encoded_key, native.preview().master);
    try std.testing.expect(std.mem.indexOf(u8, output.plaintext, "NATIVE-MACKEY") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.plaintext, encoded) != null);
    try std.testing.expect(std.mem.indexOf(u8, output.plaintext, "native.example.test:") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.plaintext, "label=native-proof") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.plaintext, "TRANSPORT") == null);
    try std.testing.expect(std.mem.indexOf(u8, output.plaintext, "ufrag=") == null);
    try std.testing.expectEqual(sequence, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    try std.testing.expectEqual(@as(u32, 0), server.native_media.physical_endpoints.count());
    try std.testing.expect(server.media_rooms.transportProfileOf("#native-ad") == null);
    // Actual source capture and encrypted output preparation are exercised;
    // no dispatch, endpoint/Room/Bridge/FIFO commit, peer delivery or runtime
    // activation is performed or accepted by this fixture.
}

test "protected MEDIA advertisement: missing actual TLS refuses before capture and original owner retries" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try MediaAdvertisementsTestFixture.create();
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    _ = try server.world.join("#protected-ad", worldIdFromClient(fixture.tls.id));
    const negotiation = try PreparedMediaNegotiation.prepare(server, fixture.tls.id, conn, "#protected-ad", .offer, "cadencevox", &.{});
    const offers = try fixture.domain.prepareOffers("#protected-ad", fixture.tls.id, &.{.{ .leg = .native, .mode = .legacy_group }});
    defer offers.deinit();
    const native = try server.native_media.prepareOffer(fixture.domain, offers, "#protected-ad", conn.session.displayName(), negotiation.agreed, 1);
    defer native.deinit();
    {
        const adapter = conn.tls;
        conn.tls = null;
        defer conn.tls = adapter;
        try std.testing.expectError(error.BadState, PreparedMediaAdvertisements.prepare(&negotiation, fixture.domain, offers, native, null, 1));
        try std.testing.expectError(error.NotPrepared, native.advertisement());
        try std.testing.expectEqual(@as(usize, 0), server.media_plane.physical_pending);
        try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    }
    var retry = try PreparedMediaAdvertisements.prepare(&negotiation, fixture.domain, offers, native, null, 1);
    defer retry.deinit();
    try fixture.domain.withLocked(MediaAdvertisementsValidationTest{ .advertisements = &retry }, MediaAdvertisementsValidationTest.run);
    try std.testing.expect(server.connFor(fixture.tls.id) == conn);
    try std.testing.expectEqual(@as(u32, 0), server.native_media.physical_endpoints.count());
}

test "protected MEDIA advertisement: actual held port discovery and config changes refuse final relation then original plans retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try MediaAdvertisementsTestFixture.create();
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    _ = try server.world.join("#changing-ad", worldIdFromClient(fixture.tls.id));
    const negotiation = try PreparedMediaNegotiation.prepare(server, fixture.tls.id, conn, "#changing-ad", .offer, "cadencevox", &.{});
    const offers = try fixture.domain.prepareOffers("#changing-ad", fixture.tls.id, &.{.{ .leg = .native, .mode = .legacy_group }});
    defer offers.deinit();
    const native = try server.native_media.prepareOffer(fixture.domain, offers, "#changing-ad", conn.session.displayName(), negotiation.agreed, 1);
    defer native.deinit();
    var advertisements = try PreparedMediaAdvertisements.prepare(&negotiation, fixture.domain, offers, native, null, 1);
    defer advertisements.deinit();
    const cut = MediaAdvertisementsValidationTest{ .advertisements = &advertisements };
    {
        const port = server.native_media.port;
        server.native_media.port = if (port == std.math.maxInt(u16)) port - 1 else port + 1;
        defer server.native_media.port = port;
        try std.testing.expectError(error.StaleCandidate, fixture.domain.withLocked(cut, MediaAdvertisementsValidationTest.run));
    }
    try fixture.domain.withLocked(cut, MediaAdvertisementsValidationTest.run);
    {
        const address = server.media_plane.discovered;
        server.media_plane.discovered = .{ .ip = .{ 203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, .ip_len = 4, .port = 9 };
        defer server.media_plane.discovered = address;
        try std.testing.expectError(error.StaleCandidate, fixture.domain.withLocked(cut, MediaAdvertisementsValidationTest.run));
    }
    try fixture.domain.withLocked(cut, MediaAdvertisementsValidationTest.run);
    {
        const host = server.config.media_host;
        server.config.media_host = "foreign.example.test";
        defer server.config.media_host = host;
        try std.testing.expectError(error.BadState, fixture.domain.withLocked(cut, MediaAdvertisementsValidationTest.run));
    }
    try fixture.domain.withLocked(cut, MediaAdvertisementsValidationTest.run);
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    try std.testing.expectEqual(@as(u32, 0), server.native_media.physical_endpoints.count());
}

test "protected MEDIA advertisement: independently valid foreign agreed FEC refuses before output or route publishes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try MediaAdvertisementsTestFixture.create();
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    _ = try server.world.join("#foreign-ad", worldIdFromClient(fixture.tls.id));
    const negotiation = try PreparedMediaNegotiation.prepare(server, fixture.tls.id, conn, "#foreign-ad", .offer, "cadencevox", &.{});
    const offers = try fixture.domain.prepareOffers("#foreign-ad", fixture.tls.id, &.{.{ .leg = .native, .mode = .legacy_group }});
    defer offers.deinit();
    var foreign = negotiation.agreed;
    foreign.fec = .{ .scheme = .rs_block, .redundancy = 1 };
    const native = try server.native_media.prepareOffer(fixture.domain, offers, "#foreign-ad", conn.session.displayName(), foreign, 1);
    defer native.deinit();
    var advertisements = try PreparedMediaAdvertisements.prepare(&negotiation, fixture.domain, offers, native, null, 1);
    defer advertisements.deinit();
    var output = try prepareMediaTransportIssuerOutput(&advertisements, null);
    defer output.deinit();
    try std.testing.expectError(error.InvalidProfile, fixture.domain.withLocked(MediaAdvertisementsValidationTest{ .advertisements = &advertisements, .output = &output }, MediaAdvertisementsValidationTest.run));
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    try std.testing.expectEqual(@as(u32, 0), server.native_media.physical_endpoints.count());
    try std.testing.expect(server.media_rooms.transportProfileOf("#foreign-ad") == null);
}

const PhysicalDepartureMembershipForTest = struct {
    domain: *media_routing.Domain,
    plan: *media_routing.PreparedMembership,
    fn run(scope: *media_routing.Locked, self: @This()) !void {
        try self.plan.validateLocked(self.domain, scope);
        self.plan.commitLocked(self.domain, scope);
    }
};

fn physicalDepartureAddMembershipForTest(domain: *media_routing.Domain, id: client_model.ClientId, channel: []const u8, kind: media_room.MediaKind) !void {
    const plan = try domain.prepareMembership(channel, id, mediaKindBit(kind));
    defer plan.deinit();
    try domain.withLocked(PhysicalDepartureMembershipForTest{ .domain = domain, .plan = plan }, PhysicalDepartureMembershipForTest.run);
}

const PhysicalDepartureOnlyForTest = struct {
    domain: *media_routing.Domain,
    plan: *media_routing.PreparedClientDeparture,
    fn run(scope: *media_routing.Locked, self: @This()) !void {
        try self.plan.validateLocked(self.domain, scope);
        self.plan.commitLocked(self.domain, scope);
    }
};

fn physicalDepartureRetireDomainForTest(domain: *media_routing.Domain, id: client_model.ClientId) !void {
    const plan = try domain.prepareClientDeparture(id);
    defer plan.deinit();
    try domain.withLocked(PhysicalDepartureOnlyForTest{ .domain = domain, .plan = plan }, PhysicalDepartureOnlyForTest.run);
}

const PhysicalDeparturePairForTest = struct {
    physical: *PreparedMediaPhysicalClientDeparture,
    domain: *media_routing.Domain,
    actual: *media_routing.PreparedClientDeparture,
    fn run(scope: *media_routing.Locked, self: @This()) !void {
        try self.physical.validateLocked(self.domain, scope, self.actual);
        self.physical.commit();
        self.actual.commitLocked(self.domain, scope);
    }
};

fn physicalDepartureSiblingForTest(fixture: *Tls3ServerFixture) !client_model.ClientId {
    const sibling_id = try addTestLocalClient(fixture.server, "DepartureSibling", null);
    const sibling = fixture.server.connFor(sibling_id).?;
    fixture.server.world.unregisterNick(worldIdFromClient(sibling_id));
    sibling.session.restore(.{ .nick = fixture.connection().session.displayName(), .username = "sibling", .realname = "Same nick physical sibling" });
    return sibling_id;
}

fn physicalDepartureRowsForTest(fixture: *Tls3ServerFixture, sibling_id: client_model.ClientId) !void {
    const conn = fixture.connection();
    const sibling = fixture.server.connFor(sibling_id).?;
    // These metadata rows pair with the separate Domain installed by each test.
    // The live add helper would fund unrelated credits in the actual Server Domain.
    const rows = [_]MediaPhysicalAttachment{
        MediaPhysicalAttachment.init(fixture.id, "#departure-one", conn.session.displayName(), .voice) orelse return error.TestUnexpectedResult,
        MediaPhysicalAttachment.init(sibling_id, "#departure-one", sibling.session.displayName(), .video) orelse return error.TestUnexpectedResult,
        MediaPhysicalAttachment.init(fixture.id, "#departure-two", conn.session.displayName(), .voice) orelse return error.TestUnexpectedResult,
        MediaPhysicalAttachment.init(sibling_id, "#departure-two", sibling.session.displayName(), .video) orelse return error.TestUnexpectedResult,
    };
    try fixture.server.media_physical_attachments.ensureUnusedCapacity(fixture.server.allocator, rows.len);
    inline for (.{ "#departure-one", "#departure-two" }) |channel| {
        _ = try fixture.server.world.join(channel, worldIdFromClient(fixture.id));
        try fixture.server.world.restoreMember(channel, worldIdFromClient(sibling_id), world_model.MemberModes.empty());
    }
    fixture.server.media_physical_attachments.appendSliceAssumeCapacity(&rows);
    conn.setMediaCall("#departure-one", conn.session.displayName());
    try conn.bindMediaE2eeAttachment("#departure-one", conn.session.displayName(), @splat(0x45));
    sibling.setMediaCall("#departure-one", sibling.session.displayName());
    try sibling.bindMediaE2eeAttachment("#departure-one", sibling.session.displayName(), @splat(0x87));
}

// These bounded Server+separate-Domain fixtures deliberately install a browser
// binding to test exact preservation/clearing. After their assertions, discard
// only that synthetic route before the actual Server's terminal Domain census.
fn clearPhysicalDepartureBrowserBindingsForTest(fixture: *Tls3ServerFixture, sibling_id: client_model.ClientId) void {
    if (fixture.server.connFor(fixture.id)) |conn| conn.clearMediaCall();
    if (fixture.server.connFor(sibling_id)) |conn| conn.clearMediaCall();
}

test "protected MEDIA complete departure: all actual physical rows retire in one cut and same-nick sibling survives" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const sibling_id = try physicalDepartureSiblingForTest(&fixture);
    try physicalDepartureRowsForTest(&fixture, sibling_id);
    defer clearPhysicalDepartureBrowserBindingsForTest(&fixture, sibling_id);
    const conn = fixture.connection();
    const sibling = fixture.server.connFor(sibling_id).?;
    const domain = try media_routing.Domain.create(std.testing.allocator);
    defer domain.destroyQuiesced() catch @panic("test retained real Domain state");
    defer physicalDepartureRetireDomainForTest(domain, sibling_id) catch @panic("test sibling Domain cleanup failed");
    defer physicalDepartureRetireDomainForTest(domain, fixture.id) catch @panic("test owner Domain cleanup failed");
    inline for (.{ "#departure-one", "#departure-two" }) |channel| {
        try physicalDepartureAddMembershipForTest(domain, fixture.id, channel, .voice);
        try physicalDepartureAddMembershipForTest(domain, sibling_id, channel, .video);
    }
    conn.closing = true; // Normal close retirement still owns the original row.
    const old_sequence = conn.tls.?.engine.tls13.app_write_seq;
    const sibling_binding = PreparedMediaPhysicalJoin.Binding.capture(sibling);
    const old_pointer = PreparedMediaPhysicalJoin.arrayPtr(&fixture.server.media_physical_attachments);
    const actual = try domain.prepareClientDeparture(fixture.id);
    defer actual.deinit();
    try std.testing.expectEqual(@as(usize, 2), actual.count());
    var plan = try PreparedMediaPhysicalClientDeparture.prepare(fixture.server, fixture.id, conn);
    defer plan.deinit();
    try std.testing.expectEqual(@as(usize, 2), plan.removed);
    try std.testing.expectEqual(@as(usize, 4), fixture.server.media_physical_attachments.items.len);
    try std.testing.expectEqual(old_pointer, PreparedMediaPhysicalJoin.arrayPtr(&fixture.server.media_physical_attachments));
    try std.testing.expect(conn.mediaE2eeAttachmentMatches(@splat(0x45)));
    // Bounded Server+Domain membership proof only: no transport/Room/Bridge/FIFO
    // owner is installed by this fixture, and no live handler calls this helper.
    try domain.withLocked(PhysicalDeparturePairForTest{ .physical = &plan, .domain = domain, .actual = actual }, PhysicalDeparturePairForTest.run);
    try std.testing.expectEqual(@as(usize, 2), fixture.server.media_physical_attachments.items.len);
    for (fixture.server.media_physical_attachments.items) |row| try std.testing.expect(row.client.eql(sibling_id));
    try std.testing.expect(conn.mediaCallChannel() == null);
    try std.testing.expect(!conn.media_e2ee_scope.bound);
    try std.testing.expect(std.meta.eql(sibling_binding, PreparedMediaPhysicalJoin.Binding.capture(sibling)));
    try std.testing.expectEqual(old_sequence, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
    try std.testing.expect(fixture.server.world.isMember("#departure-two", worldIdFromClient(sibling_id)));
}

test "protected MEDIA complete departure: changed sibling row or original attachment refuses before any retirement" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const sibling_id = try physicalDepartureSiblingForTest(&fixture);
    try physicalDepartureRowsForTest(&fixture, sibling_id);
    defer clearPhysicalDepartureBrowserBindingsForTest(&fixture, sibling_id);
    const conn = fixture.connection();
    const domain = try media_routing.Domain.create(std.testing.allocator);
    defer domain.destroyQuiesced() catch @panic("test retained real Domain state");
    defer physicalDepartureRetireDomainForTest(domain, fixture.id) catch @panic("test owner Domain cleanup failed");
    inline for (.{ "#departure-one", "#departure-two" }) |channel| try physicalDepartureAddMembershipForTest(domain, fixture.id, channel, .voice);
    const actual = try domain.prepareClientDeparture(fixture.id);
    defer actual.deinit();
    var plan = try PreparedMediaPhysicalClientDeparture.prepare(fixture.server, fixture.id, conn);
    defer plan.deinit();
    const context = PhysicalDeparturePairForTest{ .physical = &plan, .domain = domain, .actual = actual };
    const sibling_index = fixture.server.mediaPhysicalIndex(sibling_id, "#departure-two", conn.session.displayName()).?;
    const old_bits = fixture.server.media_physical_attachments.items[sibling_index].kind_bits;
    fixture.server.media_physical_attachments.items[sibling_index].kind_bits |= mediaKindBit(.voice);
    try std.testing.expectError(error.BadState, domain.withLocked(context, PhysicalDeparturePairForTest.run));
    fixture.server.media_physical_attachments.items[sibling_index].kind_bits = old_bits;
    try conn.bindMediaE2eeAttachment("#departure-one", conn.session.displayName(), @splat(0x24));
    try std.testing.expectError(error.BadState, domain.withLocked(context, PhysicalDeparturePairForTest.run));
    try std.testing.expectEqual(@as(usize, 4), fixture.server.media_physical_attachments.items.len);
    try std.testing.expect(conn.mediaE2eeAttachmentMatches(@splat(0x24)));
    try std.testing.expect(!plan.done);
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
}

test "protected MEDIA complete departure: mismatched genuine Domain census refuses Server row removal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const sibling_id = try physicalDepartureSiblingForTest(&fixture);
    try physicalDepartureRowsForTest(&fixture, sibling_id);
    defer clearPhysicalDepartureBrowserBindingsForTest(&fixture, sibling_id);
    const conn = fixture.connection();
    const domain = try media_routing.Domain.create(std.testing.allocator);
    defer domain.destroyQuiesced() catch @panic("test retained real Domain state");
    defer physicalDepartureRetireDomainForTest(domain, fixture.id) catch @panic("test owner Domain cleanup failed");
    try physicalDepartureAddMembershipForTest(domain, fixture.id, "#departure-one", .voice);
    const actual = try domain.prepareClientDeparture(fixture.id);
    defer actual.deinit();
    var plan = try PreparedMediaPhysicalClientDeparture.prepare(fixture.server, fixture.id, conn);
    defer plan.deinit();
    try std.testing.expectError(error.BadState, domain.withLocked(PhysicalDeparturePairForTest{ .physical = &plan, .domain = domain, .actual = actual }, PhysicalDeparturePairForTest.run));
    try std.testing.expectEqual(@as(usize, 4), fixture.server.media_physical_attachments.items.len);
    try std.testing.expect(conn.mediaE2eeAttachmentMatches(@splat(0x45)));
    try std.testing.expect(!plan.done);
}

test "protected MEDIA complete departure: every metadata OOM keeps exact original row and same-owner retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const sibling_id = try physicalDepartureSiblingForTest(&fixture);
    try physicalDepartureRowsForTest(&fixture, sibling_id);
    defer clearPhysicalDepartureBrowserBindingsForTest(&fixture, sibling_id);
    const conn = fixture.connection();
    const original_allocator = fixture.server.allocator;
    const old_pointer = PreparedMediaPhysicalJoin.arrayPtr(&fixture.server.media_physical_attachments);
    const old_capacity = fixture.server.media_physical_attachments.capacity;
    const old_binding = PreparedMediaPhysicalJoin.Binding.capture(conn);
    var census = std.testing.FailingAllocator.init(original_allocator, .{});
    fixture.server.allocator = census.allocator();
    {
        defer fixture.server.allocator = original_allocator;
        var plan = try PreparedMediaPhysicalClientDeparture.prepare(fixture.server, fixture.id, conn);
        defer plan.deinit();
        try plan.validate();
    }
    try std.testing.expect(census.allocations >= 2);
    try std.testing.expectEqual(census.allocations, census.deallocations);
    for (0..census.allocations) |fail_index| {
        var failing = std.testing.FailingAllocator.init(original_allocator, .{ .fail_index = fail_index });
        fixture.server.allocator = failing.allocator();
        {
            defer fixture.server.allocator = original_allocator;
            if (PreparedMediaPhysicalClientDeparture.prepare(fixture.server, fixture.id, conn)) |unexpected| {
                var owned = unexpected;
                defer owned.deinit();
                return error.TestExpectedOutOfMemory;
            } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
            try std.testing.expectEqual(old_pointer, PreparedMediaPhysicalJoin.arrayPtr(&fixture.server.media_physical_attachments));
            try std.testing.expectEqual(old_capacity, fixture.server.media_physical_attachments.capacity);
            try std.testing.expectEqual(@as(usize, 4), fixture.server.media_physical_attachments.items.len);
            try std.testing.expect(std.meta.eql(old_binding, PreparedMediaPhysicalJoin.Binding.capture(conn)));
            failing.fail_index = std.math.maxInt(usize);
            var retry = try PreparedMediaPhysicalClientDeparture.prepare(fixture.server, fixture.id, conn);
            {
                defer retry.deinit();
                try retry.validate();
                try std.testing.expectEqual(@as(usize, 2), retry.removed);
                try std.testing.expect(fixture.server.connFor(fixture.id) == conn);
            }
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
        }
    }
    try std.testing.expectEqual(old_pointer, PreparedMediaPhysicalJoin.arrayPtr(&fixture.server.media_physical_attachments));
    try std.testing.expectEqual(old_capacity, fixture.server.media_physical_attachments.capacity);
    try std.testing.expect(std.meta.eql(old_binding, PreparedMediaPhysicalJoin.Binding.capture(conn)));
    try std.testing.expectEqual(@as(u64, 0), sendq.wireBacklog(conn));
}

test "protected MEDIA dispatch: actual disabled module retains label and refuses before handler authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    const server = fixture.server;
    server_mod.current_reactor = &server.reactors[0];
    try server.ensureModuleRuntime();
    const conn = fixture.connection();
    conn.session.addCap(.labeled_response);
    server.config.disabled_features = &.{"media"};
    _ = try server.world.join("#turn-gate", worldIdFromClient(fixture.id));
    const line = "@label=source-gate MEDIA OFFER #turn-gate cadencevox";
    var parsed = try irc_line.parseLine(line);
    try server.dispatchRegistered(fixture.id, conn, &parsed, line);
    try std.testing.expect(server_mod.current_media_authority_turn == null and conn.reply_capture == null);
    const plaintext = try tls3ServerDrain(&fixture, conn);
    defer std.testing.allocator.free(plaintext);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, plaintext, "label=source-gate"));
    try std.testing.expect(std.mem.indexOf(u8, plaintext, "MEDIA") != null);
    try std.testing.expect(std.mem.indexOf(u8, plaintext, "MACKEY") == null);
    try std.testing.expect(server.media_rooms.transportProfileOf("#turn-gate") == null);
    try std.testing.expectEqual(@as(usize, 0), server.media_physical_attachments.items.len);
}

test "protected MEDIA dispatch: malformed real OFFER uses actual spine with one labeled or unlabeled TLS reply and restores turn" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    for ([_]bool{ false, true }) |labeled| {
        var fixture = try Tls3ServerFixture.create(0x1301);
        defer fixture.deinit();
        const server = fixture.server;
        server_mod.current_reactor = &server.reactors[0];
        try server.ensureModuleRuntime();
        const conn = fixture.connection();
        if (labeled) conn.session.addCap(.labeled_response);
        _ = try server.world.join("#turn-refusal", worldIdFromClient(fixture.id));
        const line = if (labeled) "@label=source-refusal MEDIA OFFER #turn-refusal unknown" else "MEDIA OFFER #turn-refusal unknown";
        var parsed = try irc_line.parseLine(line);
        try server.dispatchRegistered(fixture.id, conn, &parsed, line);
        try std.testing.expect(server_mod.current_media_authority_turn == null and conn.reply_capture == null);
        const plaintext = try tls3ServerDrain(&fixture, conn);
        defer std.testing.allocator.free(plaintext);
        try std.testing.expect(std.mem.indexOf(u8, plaintext, "NO_CODECS") != null);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, plaintext, "\r\n"));
        try std.testing.expectEqual(@as(usize, if (labeled) 1 else 0), std.mem.count(u8, plaintext, "label=source-refusal"));
        try std.testing.expect(std.mem.indexOf(u8, plaintext, "MACKEY") == null);
        try std.testing.expect(server.media_rooms.transportProfileOf("#turn-refusal") == null);
    }
}

// These fixtures use the actual registered dispatch, real authenticated TLS
// adapters/socket pairs, and held UDP resources. They never claim worker
// activation, configured-runtime readiness or network delivery of UDP media.
const RegisteredMediaCallerFixture = struct {
    tls: Tls3ServerFixture,

    fn create(native_udp: bool) !RegisteredMediaCallerFixture {
        if (!builtin.is_test) @compileError("registered MEDIA fixture is test-only");
        var tls = try Tls3ServerFixture.create(0x1301);
        errdefer tls.deinit();
        tls.server.config.media_host = "media.example.test";
        tls.server.config.media_enabled = native_udp;
        tls.server.config.crypto_io = std.testing.io;
        if (native_udp) {
            try tls.server.configureMediaColdPolicy();
            try tls.server.native_media.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
        }
        try tls.server.prepareMediaRoutingOwner();
        try tls.server.ensureModuleRuntime();
        return .{ .tls = tls };
    }

    fn dispatch(self: *RegisteredMediaCallerFixture, line: []const u8) !void {
        var parsed = try irc_line.parseLine(line);
        try self.tls.server.dispatchRegistered(self.tls.id, self.tls.connection(), &parsed, line);
    }

    fn joinChannel(self: *RegisteredMediaCallerFixture, channel: []const u8) !void {
        _ = try self.tls.server.world.join(channel, worldIdFromClient(self.tls.id));
    }

    fn deinit(self: *RegisteredMediaCallerFixture) void {
        self.tls.deinit();
    }
};

fn drainActualPlainMediaForTest(fixture: *Tls3ServerFixture, conn: *ConnState) ![]u8 {
    try std.testing.expect(conn.tls == null and !conn.send_armed);
    const bytes = try daemonOutputQueued(std.testing.allocator, conn);
    errdefer std.testing.allocator.free(bytes);
    try std.testing.expect(bytes.len != 0);
    try writeAllFd(conn.fd, bytes);
    const received = try std.testing.allocator.alloc(u8, bytes.len);
    defer std.testing.allocator.free(received);
    var offset: usize = 0;
    while (offset < bytes.len) {
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
        const count = try readFd(fixture.peer_fd, received[offset..]);
        if (count == 0) return error.TestUnexpectedResult;
        offset += count;
    }
    try std.testing.expectEqualSlices(u8, bytes, received);
    conn.send_len = 0;
    conn.send_offset = 0;
    conn.send_overflow.clearRetainingCapacity();
    return bytes;
}

fn decodeMediaWsForTest(bytes: []const u8) ![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(std.testing.allocator);
    var offset: usize = 0;
    while (offset < bytes.len) {
        const decoded = try websocket.decodeFrame(WsState.max_frame, .server_to_client, bytes[offset..], &.{});
        try std.testing.expect(decoded.frame.opcode == .text);
        try std.testing.expect(decoded.consumed != 0);
        try text.appendSlice(std.testing.allocator, decoded.frame.payload);
        offset += decoded.consumed;
    }
    return text.toOwnedSlice(std.testing.allocator);
}

test "protected MEDIA caller: registered OFFER and reduced ANSWER publish exact encrypted native credentials without JOIN" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try RegisteredMediaCallerFixture.create(true);
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    conn.session.addCap(.labeled_response);
    try fixture.joinChannel("#actual-offer");
    try fixture.dispatch("@label=offer-owner MEDIA OFFER #actual-offer cadencevox,cadencevis,raw");
    try std.testing.expect(server_mod.current_media_authority_turn == null and conn.reply_capture == null);
    try std.testing.expectEqual(@as(u32, 1), server.native_media.physical_endpoints.count());
    try std.testing.expectEqual(@as(usize, 0), server.media_physical_attachments.items.len);
    var first_iterator = server.native_media.physical_endpoints.valueIterator();
    var first = first_iterator.next().?.*;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&first));
    try std.testing.expect(first.identity.reference.offering_client.eql(fixture.tls.id));
    try std.testing.expectEqual(@as(u8, 7), first.kind_bits);
    try std.testing.expectEqual(@as(u8, 2), first.profile.codec_count);
    const plaintext = try tls3ServerDrain(&fixture.tls, conn);
    defer {
        std.crypto.secureZero(u8, plaintext);
        std.testing.allocator.free(plaintext);
    }
    var b64: [std.base64.standard.Encoder.calcSize(32)]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64);
    const key = std.base64.standard.Encoder.encode(&b64, &first.master);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, plaintext, "MEDIA NATIVE-MACKEY #actual-offer "));
    try std.testing.expect(std.mem.indexOf(u8, plaintext, key) != null);
    try std.testing.expect(std.mem.indexOf(u8, plaintext, "label=offer-owner") != null);
    try std.testing.expect(std.mem.indexOf(u8, plaintext, "MEDIA TRANSPORT") == null);
    try fixture.dispatch("MEDIA ANSWER #actual-offer cadencevox,raw");
    var second_iterator = server.native_media.physical_endpoints.valueIterator();
    var second = second_iterator.next().?.*;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&second));
    try std.testing.expectEqual(@as(u32, 1), server.native_media.physical_endpoints.count());
    try std.testing.expectEqual(@as(u8, 1), second.kind_bits);
    try std.testing.expectEqual(@as(u8, 1), second.profile.codec_count);
    try std.testing.expect(!std.meta.eql(first.identity.reference.endpoint, second.identity.reference.endpoint));
    try std.testing.expect(first.identity.stream_id != second.identity.stream_id);
    try std.testing.expect(!std.mem.eql(u8, &first.master, &second.master));
    const answer = try tls3ServerDrain(&fixture.tls, conn);
    defer {
        std.crypto.secureZero(u8, answer);
        std.testing.allocator.free(answer);
    }
    const answer_key = std.base64.standard.Encoder.encode(&b64, &second.master);
    try std.testing.expect(std.mem.indexOf(u8, answer, "ANSWER-ACK") != null);
    try std.testing.expect(std.mem.indexOf(u8, answer, answer_key) != null);
    try std.testing.expectEqual(@as(u8, 2), server.media_rooms.transportProfileOf("#actual-offer").?.codec_count);
}

test "protected MEDIA caller: actual plaintext OFFER refuses native publication despite TLS label then same owner succeeds" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try RegisteredMediaCallerFixture.create(true);
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    try fixture.joinChannel("#plain-native");
    {
        const adapter = conn.tls;
        conn.tls = null;
        defer conn.tls = adapter;
        try std.testing.expect(conn.is_tls);
        try fixture.dispatch("MEDIA OFFER #plain-native cadencevox");
        const bytes = try drainActualPlainMediaForTest(&fixture.tls, conn);
        defer std.testing.allocator.free(bytes);
        try std.testing.expect(std.mem.indexOf(u8, bytes, "SECURE_SIGNALING_REQUIRED") != null);
        try std.testing.expect(std.mem.indexOf(u8, bytes, "NATIVE-MACKEY") == null);
        try std.testing.expect(std.mem.indexOf(u8, bytes, "OFFER-ACK") == null);
        try std.testing.expectEqual(@as(u32, 0), server.native_media.physical_endpoints.count());
        try std.testing.expect(server.media_rooms.transportProfileOf("#plain-native") == null);
    }
    try fixture.dispatch("MEDIA OFFER #plain-native cadencevox");
    const actual = try tls3ServerDrain(&fixture.tls, conn);
    defer {
        std.crypto.secureZero(u8, actual);
        std.testing.allocator.free(actual);
    }
    try std.testing.expectEqual(@as(u32, 1), server.native_media.physical_endpoints.count());
    try std.testing.expect(std.mem.indexOf(u8, actual, "NATIVE-MACKEY") != null);
}

test "protected MEDIA caller: late real protected queue refusal leaves route profile TLS and label retryable" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try RegisteredMediaCallerFixture.create(true);
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    conn.session.addCap(.labeled_response);
    try fixture.joinChannel("#queue-refusal");
    const sequence = conn.tls.?.engine.tls13.app_write_seq;
    const cap = conn.sendq_cap;
    conn.sendq_cap = 1;
    defer conn.sendq_cap = cap;
    try std.testing.expectError(error.OutputTooSmall, fixture.dispatch("@label=retry-owner MEDIA OFFER #queue-refusal cadencevox"));
    try std.testing.expect(server_mod.current_media_authority_turn == null and conn.reply_capture == null);
    try std.testing.expectEqual(sequence, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expect(!conn.tls.?.hasPreparedWrite());
    try std.testing.expectEqual(@as(u64, 0), sendq.backlog(conn));
    try std.testing.expectEqual(@as(u32, 0), server.native_media.physical_endpoints.count());
    try std.testing.expectEqual(@as(usize, 0), server.native_media.physical_pending);
    try std.testing.expectEqual(@as(usize, 0), server.media_plane.physical_pending);
    try std.testing.expect(server.media_rooms.transportProfileOf("#queue-refusal") == null);
    conn.sendq_cap = cap;
    try fixture.dispatch("@label=retry-owner MEDIA OFFER #queue-refusal cadencevox");
    const actual = try tls3ServerDrain(&fixture.tls, conn);
    defer {
        std.crypto.secureZero(u8, actual);
        std.testing.allocator.free(actual);
    }
    try std.testing.expect(std.mem.indexOf(u8, actual, "label=retry-owner") != null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, actual, "NATIVE-MACKEY"));
}

test "protected MEDIA caller: actual browser JOIN refuses plaintext before physical Room E2EE and MACKEY then retries securely" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try RegisteredMediaCallerFixture.create(false);
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = try prepareBrowserJoinConnectionForTest(&fixture.tls, "#actual-browser");
    conn.session.addCap(.labeled_response);
    try conn.bindMediaE2eeAttachment("#actual-browser", conn.session.displayName(), @splat(0x65));
    {
        const adapter = conn.tls;
        conn.tls = null;
        defer conn.tls = adapter;
        try fixture.dispatch("@label=browser-owner MEDIA JOIN #actual-browser voice");
        const raw = try drainActualPlainMediaForTest(&fixture.tls, conn);
        defer std.testing.allocator.free(raw);
        const text = try decodeMediaWsForTest(raw);
        defer std.testing.allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "SECURE_SIGNALING_REQUIRED") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "MEDIA MACKEY") == null);
        try std.testing.expectEqual(@as(usize, 0), server.media_physical_attachments.items.len);
        try std.testing.expect(server.media_rooms.room("#actual-browser") == null);
        try std.testing.expect(conn.mediaCallChannel() == null and conn.mediaE2eeAttachmentMatches(@splat(0x65)));
    }
    try fixture.dispatch("@label=browser-owner MEDIA JOIN #actual-browser voice");
    const raw = try tls3ServerDrain(&fixture.tls, conn);
    defer {
        std.crypto.secureZero(u8, raw);
        std.testing.allocator.free(raw);
    }
    const text = try decodeMediaWsForTest(raw);
    defer {
        std.crypto.secureZero(u8, text);
        std.testing.allocator.free(text);
    }
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, text, "MEDIA MACKEY #actual-browser "));
    try std.testing.expect(std.mem.indexOf(u8, text, "label=browser-owner") != null);
    try std.testing.expectEqual(@as(usize, 1), server.media_physical_attachments.items.len);
    try std.testing.expect(server.media_physical_attachments.items[0].client.eql(fixture.tls.id));
    try std.testing.expectEqualStrings("#actual-browser", conn.mediaCallChannel().?);
    try std.testing.expect(!conn.media_e2ee_scope.bound);
}

test "protected MEDIA caller: public plaintext negotiation retains exact agreement without endpoint secrets or UDP authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try RegisteredMediaCallerFixture.create(false);
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    conn.session.addCap(.labeled_response);
    try fixture.joinChannel("#public-only");
    const adapter = conn.tls;
    conn.tls = null;
    defer conn.tls = adapter;
    try fixture.dispatch("@label=public-owner MEDIA OFFER #public-only cadencevox,raw");
    const raw = try drainActualPlainMediaForTest(&fixture.tls, conn);
    defer std.testing.allocator.free(raw);
    try std.testing.expect(std.mem.indexOf(u8, raw, "OFFER-ACK") != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "label=public-owner") != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "MACKEY") == null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "ufrag=") == null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "srtp=") == null);
    try std.testing.expectEqual(@as(u8, 1), server.media_rooms.transportProfileOf("#public-only").?.codec_count);
    try std.testing.expectEqual(@as(u32, 0), server.native_media.physical_endpoints.count());
    try std.testing.expectEqual(@as(u32, 0), server.media_plane.physical_rows.count());
    try std.testing.expectEqual(@as(usize, 0), server.media_physical_attachments.items.len);
    try fixture.dispatch("MEDIA OFFER #public-only raw");
    const denied = try drainActualPlainMediaForTest(&fixture.tls, conn);
    defer std.testing.allocator.free(denied);
    try std.testing.expect(std.mem.indexOf(u8, denied, "NO_COMMON_CODEC") != null);
    try std.testing.expectEqual(@as(u8, 1), server.media_rooms.transportProfileOf("#public-only").?.codec_count);
}

test "protected MEDIA caller: real logical JOIN binds exact physical membership without MACKEY or transport offer" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try RegisteredMediaCallerFixture.create(false);
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    conn.session.addCap(.labeled_response);
    try fixture.joinChannel("#logical-join");
    try fixture.dispatch("@label=logical-owner MEDIA JOIN #logical-join video");
    const bytes = try tls3ServerDrain(&fixture.tls, conn);
    defer std.testing.allocator.free(bytes);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "label=logical-owner") != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "MACKEY") == null);
    try std.testing.expectEqual(@as(usize, 1), server.media_physical_attachments.items.len);
    try std.testing.expect(server.media_physical_attachments.items[0].client.eql(fixture.tls.id));
    try std.testing.expectEqual(mediaKindBit(.video), server.media_physical_attachments.items[0].kind_bits);
    try std.testing.expect(server.media_rooms.isParticipant("#logical-join", conn.session.displayName()));
    try std.testing.expectEqual(@as(u32, 0), server.native_media.physical_endpoints.count());
    try std.testing.expectEqual(@as(u32, 0), server.media_plane.physical_rows.count());
}

test "protected MEDIA caller: actual command allocation refusal publishes nothing and retries on the original source" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var fixture = try RegisteredMediaCallerFixture.create(true);
    defer fixture.deinit();
    const server = fixture.tls.server;
    server_mod.current_reactor = &server.reactors[0];
    const conn = fixture.tls.connection();
    try fixture.joinChannel("#command-oom");
    const sequence = conn.tls.?.engine.tls13.app_write_seq;
    const original = server.allocator;
    var failing = std.testing.FailingAllocator.init(original, .{ .fail_index = 0 });
    server.allocator = failing.allocator();
    {
        defer server.allocator = original;
        try std.testing.expectError(error.OutOfMemory, fixture.dispatch("MEDIA OFFER #command-oom cadencevox"));
    }
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(failing.allocations, failing.deallocations);
    try std.testing.expect(server_mod.current_media_authority_turn == null and conn.reply_capture == null);
    try std.testing.expectEqual(sequence, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expectEqual(@as(u64, 0), sendq.backlog(conn));
    try std.testing.expectEqual(@as(u32, 0), server.native_media.physical_endpoints.count());
    try std.testing.expect(server.media_rooms.transportProfileOf("#command-oom") == null);
    try fixture.dispatch("MEDIA OFFER #command-oom cadencevox");
    const bytes = try tls3ServerDrain(&fixture.tls, conn);
    defer {
        std.crypto.secureZero(u8, bytes);
        std.testing.allocator.free(bytes);
    }
    try std.testing.expect(server.connFor(fixture.tls.id) == conn);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "NATIVE-MACKEY") != null);
}

test "durable revocation recovery CLEAR retains usable codes on every persistence allocation failure then retries" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var failures: usize = 0;
    var succeeded = false;
    for (0..64) |cut| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var failing = std.testing.FailingAllocator.init(a, .{});
        var store = try services_mod.OroStore.open(failing.allocator(), std.testing.io, tmp.dir, "recovery-clear.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
        try services.recoveryCodesReplace("kain", &.{ "FIRSTCODE1", "SECONDCODE" });
        const server = try totpAtomicServerForTest(&services);
        defer a.destroy(server);
        defer server.deinit();
        const id = try totpAtomicClientForTest(server);
        const conn = server.connFor(id).?;
        conn.session.auth_factor = .passkey;
        conn.test_sendq_capture = true;
        conn.session.addCap(.standard_replies);
        const before = try tmp.dir.readFileAlloc(std.testing.io, "recovery-clear.wal", a, .limited(1 << 20));
        defer a.free(before);
        const sequence = store.next_seq;
        failing.fail_index = failing.alloc_index + cut;
        try totpAtomicLineForTest(server, id, "RECOVERYCODES CLEAR");
        failing.fail_index = std.math.maxInt(usize);
        if (services.recoveryCodesRemaining("kain") != 0) {
            failures += 1;
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expectEqualStrings("FAIL RECOVERYCODES INTERNAL_ERROR :Could not clear recovery codes\r\n", conn.send_buf[0..conn.send_len]);
            try std.testing.expectEqual(@as(usize, 2), services.recoveryCodesRemaining("kain"));
            try std.testing.expectEqual(sequence, store.next_seq);
            const after = try tmp.dir.readFileAlloc(std.testing.io, "recovery-clear.wal", a, .limited(1 << 20));
            defer a.free(after);
            try std.testing.expectEqualSlices(u8, before, after);
            // A real consume proves the old credential still works, rather
            // than merely counting a stale digest. Its sibling is then cleared.
            try services.recoveryCodeConsume("kain", "FIRSTCODE1");
            try totpAtomicLineForTest(server, id, "RECOVERYCODES CLEAR");
        } else succeeded = true;
        try expectContains(conn.send_buf[0..conn.send_len], "RECOVERYCODES: all recovery codes cleared");
        try std.testing.expectEqual(@as(usize, 0), services.recoveryCodesRemaining("kain"));
        try std.testing.expectError(error.AuthFailed, services.recoveryCodeConsume("kain", "SECONDCODE"));
        if (succeeded) break;
    }
    try std.testing.expect(succeeded and failures != 0);
}

test "durable revocation recovery CLEAR ambiguous IO reports failure retains live state and cold retry clears" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const faults = [_]@import("../store.zig").PreparedIoFault{ .{ .write = .failed }, .{ .write = .short }, .{ .sync = true } };
    for (faults) |fault| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "recovery-clear-io.wal");
            defer store.deinit();
            var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
            var scratch: [1024]u8 = undefined;
            _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
            try services.recoveryCodesReplace("kain", &.{"SECONDCODE"});
            const server = try totpAtomicServerForTest(&services);
            defer a.destroy(server);
            defer server.deinit();
            const id = try totpAtomicClientForTest(server);
            const conn = server.connFor(id).?;
            conn.session.auth_factor = .passkey;
            conn.test_sendq_capture = true;
            conn.session.addCap(.standard_replies);
            store.setPreparedIoFault(fault);
            try totpAtomicLineForTest(server, id, "RECOVERYCODES CLEAR");
            try std.testing.expectEqualStrings("FAIL RECOVERYCODES INTERNAL_ERROR :Could not clear recovery codes\r\n", conn.send_buf[0..conn.send_len]);
            try std.testing.expectEqual(@as(usize, 1), services.recoveryCodesRemaining("kain"));
            try std.testing.expect(!services.authenticationAvailable());
            store.setPreparedIoFault(.{});
            try totpAtomicLineForTest(server, id, "RECOVERYCODES CLEAR");
            try std.testing.expectEqualStrings("FAIL RECOVERYCODES TEMPORARILY_UNAVAILABLE :Account storage requires recovery\r\n", conn.send_buf[0..conn.send_len]);
        }
        var reopened = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "recovery-clear-io.wal");
        defer reopened.deinit();
        var services = services_mod.Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
        try std.testing.expectEqual(@as(usize, if (fault.sync) 0 else 1), services.recoveryCodesRemaining("kain"));
        const server = try totpAtomicServerForTest(&services);
        defer a.destroy(server);
        defer server.deinit();
        const id = try totpAtomicClientForTest(server);
        const conn = server.connFor(id).?;
        conn.session.auth_factor = .passkey;
        conn.test_sendq_capture = true;
        try totpAtomicLineForTest(server, id, "RECOVERYCODES CLEAR");
        try expectContains(conn.send_buf[0..conn.send_len], "RECOVERYCODES: all recovery codes cleared");
        try std.testing.expectError(error.AuthFailed, services.recoveryCodeConsume("kain", "SECONDCODE"));
    }
}

const WebpushConsumerFixture = if (builtin.is_test) struct {
    const accounts = [_][]const u8{ "alpha", "beta", "gamma", "delta", "epsilon", "theta", "zeta" };
    const gone = "https://gone.push.invalid/shared";
    const live = "https://live.push.invalid/remaining";

    fn worker(allocator: std.mem.Allocator, resolver: *@import("../acme_runner.zig").SystemResolver) !webpush_mod.Worker {
        const secret = try ecdsa_p256.SecretKey.fromBytes(@splat(1));
        return .{ .allocator = allocator, .vapid = try ecdsa_p256.KeyPair.fromSecretKey(secret), .subject = "mailto:source-consumer@example.invalid", .resolver = resolver.resolver(), .trust_anchors = &.{} };
    }
    fn seed(services: *services_mod.Services, owner: *webpush_mod.Worker) !void {
        const subs = [_]webpush_mod.Subscription{
            .{ .endpoint = @constCast(gone), .ua_public = owner.vapid.public_key.toUncompressedSec1(), .auth = @splat(1) },
            .{ .endpoint = @constCast(live), .ua_public = owner.vapid.public_key.toUncompressedSec1(), .auth = @splat(2) },
        };
        const blob = try webpush_mod.encodeList(std.testing.allocator, &subs);
        defer std.testing.allocator.free(blob);
        for (accounts) |account| try services.webpushPut(account, blob);
        // Seed a native delivery outcome, not an HTTP 410 receipt. Ownership
        // follows the real Worker allocator and real reconciliation methods.
        const endpoint = try owner.allocator.dupe(u8, gone);
        errdefer owner.allocator.free(endpoint);
        try owner.dead.append(owner.allocator, endpoint);
    }
    fn expectRows(services: *services_mod.Services, pruned: bool) !void {
        for (accounts) |account| {
            const blob = services.webpushGetAlloc(std.testing.allocator, account) orelse return error.MissingWebpushSubscription;
            defer std.testing.allocator.free(blob);
            const subs = try webpush_mod.decodeList(std.testing.allocator, blob);
            defer webpush_mod.freeList(std.testing.allocator, subs);
            try std.testing.expectEqual(@as(usize, if (pruned) 1 else 2), subs.len);
            try std.testing.expectEqualStrings(live, subs[subs.len - 1].endpoint);
            if (!pruned) try std.testing.expectEqualStrings(gone, subs[0].endpoint);
        }
    }
    fn fillAndDrop(owner: *webpush_mod.Worker) !void {
        const key = owner.vapid.public_key.toUncompressedSec1();
        for (0..webpush_mod.max_queued_jobs) |_| try std.testing.expectEqual(webpush_mod.Worker.EnqueueResult.queued, owner.enqueue(live, key, @splat(1), "queued push"));
        try std.testing.expectEqual(webpush_mod.Worker.EnqueueResult.dropped, owner.enqueue(live, key, @splat(1), "overflow push"));
    }
    fn reconcile(server: *Server, deadline: ?std.Io.Clock.Timestamp) !void {
        server.world.lockWrite();
        defer server.world.unlockWrite();
        const previous = server_mod.current_reactor;
        defer server_mod.current_reactor = previous;
        server_mod.current_reactor = &server.reactors[0];
        try server.reconcileWebpushOutcomesLocked(deadline);
    }
    fn historyCount(server: *Server) usize {
        var records: [512]event_history_mod.StoredEvent = undefined;
        const count = server.event_history.collect(null, 0, &records);
        var matched: usize = 0;
        for (records[0..count]) |record| if (std.mem.eql(u8, record.message(), webpush_mod.overflow_oper_message)) {
            matched += 1;
        };
        return matched;
    }
} else void;

test "durable revocation managed WEBPUSH mutations retain prior subscriptions across allocation cuts and retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const Operation = enum { remove, refresh, add };
    for (std.meta.tags(Operation)) |operation| {
        for ([_]bool{ false, true }) |store_failure| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var failing_store = std.testing.FailingAllocator.init(a, .{});
            var store = try services_mod.OroStore.open(failing_store.allocator(), std.testing.io, tmp.dir, "webpush-command.wal");
            defer store.deinit();
            var resolver = try rdns.Resolver.initConfigured(a, std.testing.io, .{});
            defer resolver.deinit();
            var http_resolver: @import("../acme_runner.zig").SystemResolver = .{ .allocator = a, .io = std.testing.io };
            var worker = try WebpushConsumerFixture.worker(a, &http_resolver);
            defer worker.shutdown();
            var identity = try node_identity.fromSeed(@splat(0x52), "revocation-command.test");
            defer identity.deinit();
            const core = try ManagedCore.createCold(a, std.testing.io, .{
                .config = .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .node_identity = &identity, .sasl_enabled = true, .crypto_io = std.testing.io },
                .parsed = .{ .sasl = .{ .enabled = true, .account_db = "webpush-command.wal" }, .accounts = .{ .pbkdf2_rounds = 1 }, .webpush = .{ .enabled = true } },
                .accounts = .{ .store = &store },
            }, .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = &worker });
            defer core.destroyDetached();
            const b = managedBacking(core);
            const server = b.server.?;
            const services = &b.services.?;
            var scratch: [1024]u8 = undefined;
            _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
            server_mod.current_reactor = &server.reactors[0];
            const id = try totpAtomicClientForTest(server);
            const conn = server.connFor(id).?;
            conn.session.auth_factor = .passkey;
            conn.test_sendq_capture = true;
            conn.session.addCap(.standard_replies);
            const endpoint = "https://push.example.invalid/original";
            const added = "https://push.example.invalid/new";
            const old_subs = [_]webpush_mod.Subscription{.{ .endpoint = @constCast(endpoint), .ua_public = worker.vapid.public_key.toUncompressedSec1(), .auth = @splat(1) }};
            const original = try webpush_mod.encodeList(a, &old_subs);
            defer a.free(original);
            var key_buffer: [std.base64.url_safe_no_pad.Encoder.calcSize(65)]u8 = undefined;
            const key = std.base64.url_safe_no_pad.Encoder.encode(&key_buffer, &old_subs[0].ua_public);
            const auth_bytes: [16]u8 = @splat(2);
            var auth_buffer: [std.base64.url_safe_no_pad.Encoder.calcSize(16)]u8 = undefined;
            const auth = std.base64.url_safe_no_pad.Encoder.encode(&auth_buffer, &auth_bytes);
            var command_buffer: [1024]u8 = undefined;
            const command = if (operation == .remove)
                try std.fmt.bufPrint(&command_buffer, "WEBPUSH UNSUBSCRIBE {s}", .{endpoint})
            else
                try std.fmt.bufPrint(&command_buffer, "WEBPUSH SUBSCRIBE {s} {s} {s}", .{ if (operation == .add) added else endpoint, key, auth });
            const success = if (operation == .remove) "WEBPUSH: subscription removed" else "WEBPUSH: subscription stored";
            var failures: usize = 0;
            var succeeded = false;
            for (0..128) |cut| {
                try services.webpushPutStrict("kain", original);
                const sequence = store.next_seq;
                const before = try tmp.dir.readFileAlloc(std.testing.io, "webpush-command.wal", a, .limited(1 << 20));
                defer a.free(before);
                var failing_render = std.testing.FailingAllocator.init(a, .{ .fail_index = cut });
                if (store_failure) {
                    // Reuse the managed fixture's exact original Store check.
                    try ManagedCoreFixture.setWebpushStoreFailure(core, &failing_store, true);
                    failing_store.fail_index += cut;
                } else server.allocator = failing_render.allocator();
                try totpAtomicLineForTest(server, id, command);
                server.allocator = a;
                try ManagedCoreFixture.setWebpushStoreFailure(core, &failing_store, false);
                const reply = conn.send_buf[0..conn.send_len];
                if (std.mem.indexOf(u8, reply, success) == null) {
                    failures += 1;
                    try std.testing.expect(if (store_failure) failing_store.has_induced_failure else failing_render.has_induced_failure);
                    const load_failure = "FAIL WEBPUSH TEMPORARILY_UNAVAILABLE :Could not load push subscriptions\r\n";
                    const write_failure = if (operation == .remove) "FAIL WEBPUSH TEMPORARILY_UNAVAILABLE :Could not remove push subscription\r\n" else "FAIL WEBPUSH TEMPORARILY_UNAVAILABLE :Could not store push subscription\r\n";
                    try std.testing.expect(std.mem.eql(u8, reply, load_failure) or std.mem.eql(u8, reply, write_failure));
                    const retained = (try services.webpushGetAllocStrict(a, "kain")).?;
                    defer a.free(retained);
                    try std.testing.expectEqualSlices(u8, original, retained);
                    try std.testing.expectEqual(sequence, store.next_seq);
                    const after = try tmp.dir.readFileAlloc(std.testing.io, "webpush-command.wal", a, .limited(1 << 20));
                    defer a.free(after);
                    try std.testing.expectEqualSlices(u8, before, after);
                    try totpAtomicLineForTest(server, id, command);
                } else succeeded = true;
                try expectContains(conn.send_buf[0..conn.send_len], success);
                const after_subs = try server.webpushLoadStrict(services, "kain");
                defer webpush_mod.freeList(a, after_subs);
                try std.testing.expectEqual(@as(usize, if (operation == .remove) 0 else if (operation == .add) 2 else 1), after_subs.len);
                if (operation != .remove) {
                    try std.testing.expectEqualStrings(if (operation == .add) added else endpoint, after_subs[after_subs.len - 1].endpoint);
                    try std.testing.expectEqualSlices(u8, &auth_bytes, &after_subs[after_subs.len - 1].auth);
                }
                if (succeeded) break;
            }
            try std.testing.expect(succeeded and failures != 0);
        }
    }
}

test "durable revocation WEBPUSH rejects invalid persisted lists without truncation or lifecycle success" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const Case = enum { four_rows, blank, duplicate, invalid_endpoint, malformed };
    for (std.meta.tags(Case)) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "webpush-invalid.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
        var resolver: @import("../acme_runner.zig").SystemResolver = .{ .allocator = a, .io = std.testing.io };
        var worker = try WebpushConsumerFixture.worker(a, &resolver);
        defer worker.shutdown();
        var subs: [4]webpush_mod.Subscription = undefined;
        const endpoints = [_][]const u8{ "https://push.invalid/A", "https://push.invalid/B", "https://push.invalid/C", "https://push.invalid/D" };
        for (&subs, endpoints) |*sub, endpoint| sub.* = .{ .endpoint = @constCast(endpoint), .ua_public = worker.vapid.public_key.toUncompressedSec1(), .auth = @splat(1) };
        if (case == .duplicate) subs[1].endpoint = subs[0].endpoint;
        if (case == .invalid_endpoint) subs[0].endpoint = @constCast("http://push.invalid/unsafe");
        const original = switch (case) {
            .four_rows => try webpush_mod.encodeList(a, &subs),
            .duplicate => try webpush_mod.encodeList(a, subs[0..2]),
            .invalid_endpoint => try webpush_mod.encodeList(a, subs[0..1]),
            .blank => try a.dupe(u8, "\n\n"),
            .malformed => try a.dupe(u8, "malformed original record\n"),
        };
        defer a.free(original);
        try services.webpushPutStrict("kain", original);
        const server = try totpAtomicServerForTest(&services);
        defer a.destroy(server);
        defer server.deinit();
        server.webpush_worker = &worker;
        const id = try totpAtomicClientForTest(server);
        const conn = server.connFor(id).?;
        conn.session.auth_factor = .passkey;
        conn.test_sendq_capture = true;
        conn.session.addCap(.standard_replies);
        var key_buffer: [std.base64.url_safe_no_pad.Encoder.calcSize(65)]u8 = undefined;
        const key = std.base64.url_safe_no_pad.Encoder.encode(&key_buffer, &subs[0].ua_public);
        var auth_buffer: [std.base64.url_safe_no_pad.Encoder.calcSize(16)]u8 = undefined;
        const auth = std.base64.url_safe_no_pad.Encoder.encode(&auth_buffer, &subs[0].auth);
        var line_buffer: [1024]u8 = undefined;
        const subscribe = try std.fmt.bufPrint(&line_buffer, "WEBPUSH SUBSCRIBE https://push.invalid/new {s} {s}", .{ key, auth });
        const before_wal = try tmp.dir.readFileAlloc(std.testing.io, "webpush-invalid.wal", a, .limited(1 << 20));
        defer a.free(before_wal);
        const sequence = store.next_seq;
        const changes = store.changeCount();
        var events: [512]event_history_mod.StoredEvent = undefined;
        const event_count = server.event_history.collect(null, 0, &events);
        for ([_][]const u8{ "WEBPUSH UNSUBSCRIBE https://push.invalid/absent", subscribe }) |command| {
            try totpAtomicLineForTest(server, id, command);
            try std.testing.expectEqualStrings("FAIL WEBPUSH TEMPORARILY_UNAVAILABLE :Could not load push subscriptions\r\n", conn.send_buf[0..conn.send_len]);
            const retained = (try services.webpushGetAllocStrict(a, "kain")).?;
            defer a.free(retained);
            try std.testing.expectEqualSlices(u8, original, retained);
            try std.testing.expectEqual(sequence, store.next_seq);
            try std.testing.expectEqual(changes, store.changeCount());
            const after_wal = try tmp.dir.readFileAlloc(std.testing.io, "webpush-invalid.wal", a, .limited(1 << 20));
            defer a.free(after_wal);
            try std.testing.expectEqualSlices(u8, before_wal, after_wal);
            try std.testing.expectEqual(event_count, server.event_history.collect(null, 0, &events));
        }
    }
}

test "durable revocation WEBPUSH unsubscribe ambiguous IO keeps live subscription and requires cold retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const faults = [_]@import("../store.zig").PreparedIoFault{ .{ .write = .failed }, .{ .write = .short }, .{ .sync = true } };
    for (faults) |fault| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var resolver: @import("../acme_runner.zig").SystemResolver = .{ .allocator = a, .io = std.testing.io };
        var worker = try WebpushConsumerFixture.worker(a, &resolver);
        defer worker.shutdown();
        const original = try webpush_mod.encodeList(a, &.{.{ .endpoint = @constCast(WebpushConsumerFixture.live), .ua_public = worker.vapid.public_key.toUncompressedSec1(), .auth = @splat(1) }});
        defer a.free(original);
        const command = "WEBPUSH UNSUBSCRIBE " ++ WebpushConsumerFixture.live;
        {
            var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "webpush-clear-io.wal");
            defer store.deinit();
            var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
            var scratch: [1024]u8 = undefined;
            _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
            try services.webpushPutStrict("kain", original);
            const server = try totpAtomicServerForTest(&services);
            defer a.destroy(server);
            defer server.deinit();
            server.webpush_worker = &worker;
            const id = try totpAtomicClientForTest(server);
            const conn = server.connFor(id).?;
            conn.session.auth_factor = .passkey;
            conn.test_sendq_capture = true;
            conn.session.addCap(.standard_replies);
            store.setPreparedIoFault(fault);
            try totpAtomicLineForTest(server, id, command);
            try std.testing.expectEqualStrings("FAIL WEBPUSH TEMPORARILY_UNAVAILABLE :Could not remove push subscription\r\n", conn.send_buf[0..conn.send_len]);
            const retained = services.webpushGetAlloc(a, "kain").?;
            defer a.free(retained);
            try std.testing.expectEqualSlices(u8, original, retained);
            try std.testing.expect(!services.authenticationAvailable());
            store.setPreparedIoFault(.{});
            try totpAtomicLineForTest(server, id, command);
            try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "subscription removed") == null);
        }
        var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "webpush-clear-io.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        const server = try totpAtomicServerForTest(&services);
        defer a.destroy(server);
        defer server.deinit();
        server.webpush_worker = &worker;
        const id = try totpAtomicClientForTest(server);
        const conn = server.connFor(id).?;
        conn.session.auth_factor = .passkey;
        conn.test_sendq_capture = true;
        const subs = try server.webpushLoadStrict(&services, "kain");
        defer webpush_mod.freeList(a, subs);
        try std.testing.expectEqual(@as(usize, if (fault.sync) 0 else 1), subs.len);
        // An ambiguous sync may already have removed the row on disk; absence
        // is the durable result, never a reason to fabricate another removal.
        if (subs.len != 0) {
            try totpAtomicLineForTest(server, id, command);
            try expectContains(conn.send_buf[0..conn.send_len], "WEBPUSH: subscription removed");
        }
        const cleared = try server.webpushLoadStrict(&services, "kain");
        defer webpush_mod.freeList(a, cleared);
        try std.testing.expectEqual(@as(usize, 0), cleared.len);
    }
}

test "webpush consumer: original dead outcome survives every staging OOM and prunes all actual accounts" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "source-webpush.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var resolver: @import("../acme_runner.zig").SystemResolver = .{ .allocator = allocator, .io = std.testing.io };
    var worker = try WebpushConsumerFixture.worker(allocator, &resolver);
    defer worker.shutdown();
    try WebpushConsumerFixture.seed(&services, &worker);
    const original = worker.dead.items[0].ptr;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .account_services = &services, .crypto_io = std.testing.io });
    defer allocator.destroy(server);
    defer server.deinit();
    server.webpush_worker = &worker;
    var succeeded = false;
    for (0..512) |fail_index| {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index });
        server.allocator = failing.allocator();
        const result = WebpushConsumerFixture.reconcile(server, null);
        server.allocator = allocator;
        if (result) |_| {
            succeeded = true;
            try std.testing.expect(fail_index > 0);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 1), worker.dead.items.len);
            try std.testing.expect(worker.dead.items[0].ptr == original);
            try WebpushConsumerFixture.expectRows(&services, false);
        }
    }
    try std.testing.expect(succeeded);
    try std.testing.expectEqual(@as(usize, 0), worker.dead.items.len);
    try WebpushConsumerFixture.expectRows(&services, true);
    try WebpushConsumerFixture.reconcile(server, null);
    try WebpushConsumerFixture.expectRows(&services, true);
}

test "webpush consumer: accepted signed overflow retains exact downstream body and secret until real HTTP receipt" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x3b)), "webpush-consumer");
    defer identity.deinit();
    var resolver: @import("../acme_runner.zig").SystemResolver = .{ .allocator = allocator, .io = std.testing.io };
    var worker = try WebpushConsumerFixture.worker(allocator, &resolver);
    defer worker.shutdown();
    try WebpushConsumerFixture.fillAndDrop(&worker);
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .node_identity = &identity, .crypto_io = std.testing.io, .webhook_allow_private = true });
    defer allocator.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    server.webpush_worker = &worker;

    var probe: OutboundHookProbe = .{};
    defer {
        probe.stop.store(true, .release);
        if (probe.listen_fd >= 0) closeFd(probe.listen_fd);
        if (probe.started) probe.thread.join();
    }
    const listener = try bindLoopback(true);
    probe.listen_fd = listener.fd;
    probe.thread = try std.Thread.spawn(.{}, OutboundHookProbe.run, .{&probe});
    probe.started = true;
    var url_buffer: [96]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buffer, "http://retained.invalid:{d}/retained", .{listener.port});
    server.outbound_resolve_for_test = pinOutboundLoopbackForTest;
    const url_copy = try allocator.dupe(u8, url);
    errdefer if (server.outbound_webhooks[0] == null) allocator.free(url_copy);
    server.outbound_webhooks[0] = .{ .url = url_copy, .secret = try allocator.dupe(u8, "original-output-secret"), .mask = event_spine.CategoryMask.all() };
    const guard_before = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_before);
    var succeeded = false;
    var failing = std.testing.FailingAllocator.init(allocator, .{});
    for (0..128) |fail_index| {
        failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index });
        server.allocator = failing.allocator();
        const result = WebpushConsumerFixture.reconcile(server, managedStopTestDeadline());
        server.allocator = allocator;
        if (result) |_| {
            succeeded = true;
            try std.testing.expect(fail_index > 0);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 1), worker.overflow_events);
            try std.testing.expectEqual(@as(usize, 0), WebpushConsumerFixture.historyCount(server));
            const guard_after = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
            defer allocator.free(guard_after);
            try std.testing.expectEqualSlices(u8, guard_before, guard_after);
            try std.testing.expect(!server.hasRetainedWebpushOverflow());
        }
    }
    try std.testing.expect(succeeded);
    try std.testing.expectEqual(@as(usize, 0), worker.overflow_events);
    try std.testing.expectEqual(@as(usize, 1), WebpushConsumerFixture.historyCount(server));
    try std.testing.expect(server.hasRetainedWebpushOverflow());
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.webpush_overflow_delivery, server.upgradeContinuityBlockerLocked().?);
    lockSpin(&probe.mu);
    const hits_before = probe.hits;
    probe.mu.unlock();
    try std.testing.expectEqual(@as(usize, 0), hits_before); // reconciliation performed no HTTP
    const original_id = gapA4HistoryId(server, webpush_mod.overflow_oper_message).?;
    // Removing/replacing a live subscription must not change accepted outputs.
    server.clearOutboundSlot(&server.outbound_webhooks[0]);
    const retained = &server.webpush_overflow_deliveries[0].?;
    try std.testing.expectEqualStrings(url, retained.destinations[0].?.url);
    try std.testing.expectEqualStrings("original-output-secret", retained.destinations[0].?.secret);
    const original_body = try allocator.dupe(u8, retained.body[0..retained.body_len]);
    defer allocator.free(original_body);
    const expired: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = .{ .nanoseconds = 0 } };
    try std.testing.expectError(error.Timeout, WebpushConsumerFixture.reconcile(server, expired));
    try std.testing.expect(server.hasRetainedWebpushOverflow());
    server.retryWebpushOverflowOutputsLocked(); // actual 500
    try std.testing.expect(server.hasRetainedWebpushOverflow());
    try std.testing.expectEqual(@as(usize, 0), retained.next_destination);
    try std.testing.expectEqualSlices(u8, original_body, retained.body[0..retained.body_len]);
    try WebpushConsumerFixture.reconcile(server, managedStopTestDeadline());
    try std.testing.expectEqual(@as(usize, 1), WebpushConsumerFixture.historyCount(server));
    server.retryWebpushOverflowOutputsLocked(); // actual 200
    try std.testing.expect(!server.hasRetainedWebpushOverflow());
    try std.testing.expectEqual(@as(u64, 2), server.outbound_webhook_attempts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), server.outbound_webhook_delivered.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), server.outbound_webhook_dropped.load(.monotonic));
    try std.testing.expectEqualSlices(u8, &original_id, &(gapA4HistoryId(server, webpush_mod.overflow_oper_message).?));
    lockSpin(&probe.mu);
    defer probe.mu.unlock();
    try std.testing.expectEqual(@as(usize, 2), probe.hits);
    for (0..2) |index| {
        const request = probe.req[index][0..probe.req_len[index]];
        try std.testing.expect(std.mem.indexOf(u8, request, "Host: retained.invalid") != null);
        try std.testing.expect(outboundRequestSigned("original-output-secret", request));
        try std.testing.expectEqualSlices(u8, original_body, outboundRequestBody(request).?);
    }
}

test "webpush consumer: real IRC oper receives one maintenance notice while all accounts reconcile" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "live-source-webpush.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var resolver: @import("../acme_runner.zig").SystemResolver = .{ .allocator = allocator, .io = std.testing.io };
    var worker = try WebpushConsumerFixture.worker(allocator, &resolver);
    defer worker.shutdown();
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x3c)), "live-webpush-consumer");
    defer identity.deinit();
    var config = operTestConfig(0);
    config.max_clients = 16;
    config.account_services = &services;
    config.crypto_io = std.testing.io;
    config.node_identity = &identity;
    const server = try createTestServer(allocator, config);
    defer allocator.destroy(server);
    defer server.deinit();
    server.webpush_worker = &worker;
    const port = try server.boundPort();
    var run: std.atomic.Value(bool) = .init(true);
    const thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
    defer stopThreadedServer(server, &run, thread);
    const fd = try connectLoopback(port);
    defer closeFd(fd);
    var client: LiveClient = .{ .fd = fd };
    try saslAdminPrelude(fd);
    try writeAllFd(fd, "NICK PushOper\r\nUSER push 0 * :Push Oper\r\n");
    try recvUntil(&client, " 001 PushOper ", 200);
    try writeAllFd(fd, "EVENT +SERVICE\r\nPING :push-registered\r\n");
    try recvUntil(&client, "push-registered", 200);
    client.reset();
    // Worker is dormant, but real queue pressure generates the source notice;
    // the reactor timer performs the production consumer and real IRC delivery.
    lockSpin(&worker.mutex);
    const seeded = WebpushConsumerFixture.seed(&services, &worker);
    worker.mutex.unlock();
    try seeded;
    try WebpushConsumerFixture.fillAndDrop(&worker);
    try recvUntil(&client, webpush_mod.overflow_oper_message, 200);
    try writeAllFd(fd, "PING :push-after-output\r\n");
    try recvUntil(&client, "push-after-output", 200);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(client.written(), webpush_mod.overflow_oper_message));
    try WebpushConsumerFixture.expectRows(&services, true);
    lockSpin(&worker.mutex);
    const dead_count = worker.dead.items.len;
    const notice_count = worker.overflow_events;
    worker.mutex.unlock();
    try std.testing.expectEqual(@as(usize, 0), dead_count);
    try std.testing.expectEqual(@as(usize, 0), notice_count);
    server.world.lockWrite();
    const accepted = WebpushConsumerFixture.historyCount(server);
    server.world.unlockWrite();
    try std.testing.expectEqual(@as(usize, 1), accepted);
}

test "webpush consumer: held real World times out with original output intact then retries" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "held-webpush-world.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var resolver: @import("../acme_runner.zig").SystemResolver = .{ .allocator = allocator, .io = std.testing.io };
    var worker = try WebpushConsumerFixture.worker(allocator, &resolver);
    defer worker.shutdown();
    try WebpushConsumerFixture.seed(&services, &worker);
    const original = worker.dead.items[0].ptr;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .account_services = &services, .crypto_io = std.testing.io });
    defer allocator.destroy(server);
    defer server.deinit();
    server.webpush_worker = &worker;
    const Holder = struct {
        fn hold(source: *Server, entered: *std.Io.Event, release: *std.Io.Event) void {
            source.world.lockWrite();
            defer source.world.unlockWrite();
            entered.set(std.testing.io);
            release.waitUncancelable(std.testing.io);
        }
    };
    var entered: std.Io.Event = .unset;
    var release: std.Io.Event = .unset;
    var holder: ?std.Thread = try std.Thread.spawn(.{}, Holder.hold, .{ server, &entered, &release });
    defer if (holder) |thread| {
        release.set(std.testing.io);
        thread.join();
    };
    try entered.waitTimeout(std.testing.io, .{ .deadline = managedStopTestDeadline() });
    const short = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(10) });
    try std.testing.expectError(error.Timeout, server.lockWorldUntil(short));
    try std.testing.expectEqual(@as(usize, 1), worker.dead.items.len);
    try std.testing.expect(worker.dead.items[0].ptr == original);
    try WebpushConsumerFixture.expectRows(&services, false);
    release.set(std.testing.io);
    holder.?.join();
    holder = null;
    try server.lockWorldUntil(managedStopTestDeadline());
    const previous = server_mod.current_reactor;
    server_mod.current_reactor = &server.reactors[0];
    const reconciled = server.reconcileWebpushOutcomesLocked(managedStopTestDeadline());
    server_mod.current_reactor = previous;
    server.world.unlockWrite();
    try reconciled;
    try std.testing.expectEqual(@as(usize, 0), worker.dead.items.len);
    try WebpushConsumerFixture.expectRows(&services, true);
}

test "webpush consumer: never accepted notice retries after later source events retire its failed candidate" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x3d)), "late-webpush-consumer");
    defer identity.deinit();
    var resolver: @import("../acme_runner.zig").SystemResolver = .{ .allocator = allocator, .io = std.testing.io };
    var worker = try WebpushConsumerFixture.worker(allocator, &resolver);
    defer worker.shutdown();
    try WebpushConsumerFixture.fillAndDrop(&worker);
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .node_identity = &identity, .crypto_io = std.testing.io });
    defer allocator.destroy(server);
    defer server.deinit();
    server.webpush_worker = &worker;
    server_mod.current_reactor = &server.reactors[0];
    // Candidate origin allocated; source replay checkpoint staging fails after
    // HLC minting. No accepted history, downstream outbox or count publication.
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 1 });
    server.allocator = failing.allocator();
    const failed = WebpushConsumerFixture.reconcile(server, null);
    server.allocator = allocator;
    try std.testing.expectError(error.OutOfMemory, failed);
    try std.testing.expectEqual(@as(usize, 1), worker.overflow_events);
    try std.testing.expectEqual(@as(usize, 0), WebpushConsumerFixture.historyCount(server));
    try std.testing.expect(!server.hasRetainedWebpushOverflow());
    for (0..65) |_| try server.publishOperEvent(.service, .warn, "later accepted source notice");
    var records: [512]event_history_mod.StoredEvent = undefined;
    try std.testing.expectEqual(@as(usize, 65), server.event_history.collect(null, 0, &records));
    try WebpushConsumerFixture.reconcile(server, managedStopTestDeadline());
    try std.testing.expectEqual(@as(usize, 0), worker.overflow_events);
    try std.testing.expectEqual(@as(usize, 1), WebpushConsumerFixture.historyCount(server));
    try std.testing.expect(!server.hasRetainedWebpushOverflow());
    try WebpushConsumerFixture.reconcile(server, managedStopTestDeadline());
    try std.testing.expectEqual(@as(usize, 1), WebpushConsumerFixture.historyCount(server));
}

test "webpush consumer: malformed and truncated apparent HTTP receipts retain exact destination until complete response" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    for ([_][]const u8{
        "junk 200 anything\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200",
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx",
    }) |malformed| {
        var resolver: @import("../acme_runner.zig").SystemResolver = .{ .allocator = allocator, .io = std.testing.io };
        var worker = try WebpushConsumerFixture.worker(allocator, &resolver);
        defer worker.shutdown();
        try WebpushConsumerFixture.fillAndDrop(&worker);
        const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .crypto_io = std.testing.io, .webhook_allow_private = true });
        defer allocator.destroy(server);
        defer server.deinit();
        server_mod.current_reactor = &server.reactors[0];
        server.webpush_worker = &worker;
        var probe: OutboundHookProbe = .{ .responses = .{ malformed, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" } };
        defer {
            probe.stop.store(true, .release);
            if (probe.listen_fd >= 0) closeFd(probe.listen_fd);
            if (probe.started) probe.thread.join();
        }
        const listener = try bindLoopback(true);
        probe.listen_fd = listener.fd;
        probe.thread = try std.Thread.spawn(.{}, OutboundHookProbe.run, .{&probe});
        probe.started = true;
        var url_buffer: [96]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buffer, "http://127.0.0.1:{d}/framed", .{listener.port});
        const copied_url = try allocator.dupe(u8, url);
        errdefer if (server.outbound_webhooks[0] == null) allocator.free(copied_url);
        server.outbound_webhooks[0] = .{ .url = copied_url, .secret = try allocator.dupe(u8, "retained-framing-secret"), .mask = event_spine.CategoryMask.all() };
        try WebpushConsumerFixture.reconcile(server, managedStopTestDeadline());
        const delivery = &server.webpush_overflow_deliveries[0].?;
        const original_url = delivery.destinations[0].?.url.ptr;
        const original_secret = delivery.destinations[0].?.secret.ptr;
        const body = try allocator.dupe(u8, delivery.body[0..delivery.body_len]);
        defer allocator.free(body);
        server.retryWebpushOverflowOutputsLocked();
        try std.testing.expect(server.hasRetainedWebpushOverflow());
        try std.testing.expectEqual(@as(usize, 0), delivery.next_destination);
        try std.testing.expect(delivery.destinations[0].?.url.ptr == original_url);
        try std.testing.expect(delivery.destinations[0].?.secret.ptr == original_secret);
        try std.testing.expectEqualSlices(u8, body, delivery.body[0..delivery.body_len]);
        try std.testing.expectEqual(@as(u64, 0), server.outbound_webhook_delivered.load(.monotonic));
        server.retryWebpushOverflowOutputsLocked();
        try std.testing.expect(!server.hasRetainedWebpushOverflow());
        try std.testing.expectEqual(@as(u64, 1), server.outbound_webhook_delivered.load(.monotonic));
        try std.testing.expectEqual(@as(usize, 1), WebpushConsumerFixture.historyCount(server));
    }
}

test "privacy modes gate direct messages joins kicks whois and invites" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const Gate = struct {
        server: *Server,

        fn say(self: @This(), id: client_model.ClientId, conn: *ConnState, command: []const u8, line: []const u8) !void {
            var parsed = try irc_line.parseLine(line);
            if (std.ascii.eqlIgnoreCase(command, "PRIVMSG") or std.ascii.eqlIgnoreCase(command, "NOTICE")) {
                try self.server.handleMessage(id, conn, &parsed, command);
            } else if (std.ascii.eqlIgnoreCase(command, "JOIN")) {
                try self.server.handleJoin(id, conn, &parsed);
            } else if (std.ascii.eqlIgnoreCase(command, "KICK")) {
                try self.server.handleKick(id, conn, &parsed);
            } else if (std.ascii.eqlIgnoreCase(command, "WHOIS")) {
                try self.server.handleWhois(conn, &parsed);
            } else if (std.ascii.eqlIgnoreCase(command, "INVITE")) {
                try self.server.handleInvite(id, conn, &parsed);
            } else if (std.ascii.eqlIgnoreCase(command, "ACCEPT")) {
                try self.server.handleAcceptCmd(conn, &parsed);
            } else unreachable;
        }

        fn has(conn: *ConnState, needle: []const u8) !void {
            try expectContains(conn.send_buf[0..conn.send_len], needle);
        }

        fn missing(conn: *ConnState, needle: []const u8) !void {
            try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], needle) == null);
        }

        fn clear(conns: []const *ConnState) void {
            for (conns) |conn| resetTestSendQ(conn);
        }
    };

    const ann_id = try addTestLocalClient(server, "Ann", null);
    const bob_id = try addTestLocalClient(server, "Bob", null);
    const sam_id = try addTestLocalClient(server, "Sam", null);
    const ann = server.connFor(ann_id) orelse return error.TestUnexpectedResult;
    const bob = server.connFor(bob_id) orelse return error.TestUnexpectedResult;
    const sam = server.connFor(sam_id) orelse return error.TestUnexpectedResult;
    ann.test_sendq_capture = true;
    bob.test_sendq_capture = true;
    sam.test_sendq_capture = true;
    ann.overflow_allocator = alloc;
    bob.overflow_allocator = alloc;
    sam.overflow_allocator = alloc;
    ann.session.registration.registered = true;
    bob.session.registration.registered = true;
    sam.session.registration.registered = true;
    const gate = Gate{ .server = server };
    const all = [_]*ConnState{ ann, bob, sam };
    const ann_wid = worldIdFromClient(ann_id);
    const bob_wid = worldIdFromClient(bob_id);
    const sam_wid = worldIdFromClient(sam_id);

    // +Z: cleartext PRIVMSG is 716, NOTICE is silent, TLS delivers.
    bob.session.umodes.add(.tls_only_pm);
    ann.is_tls = false;
    Gate.clear(&all);
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG Bob :hello-z");
    try Gate.has(ann, "is in +Z mode (TLS required)");
    try Gate.has(ann, " 716 ");
    try Gate.missing(bob, "hello-z");
    Gate.clear(&all);
    try gate.say(ann_id, ann, "NOTICE", "NOTICE Bob :quiet-z");
    try Gate.missing(ann, " 716 ");
    try Gate.missing(bob, "quiet-z");
    Gate.clear(&all);
    ann.is_tls = true;
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG Bob :hello-tls");
    try Gate.has(bob, "hello-tls");
    try Gate.missing(ann, " 716 ");
    Gate.clear(&all);
    try gate.say(ann_id, ann, "WHOIS", "WHOIS Bob");
    try Gate.has(ann, "is only accepting private messages over TLS");
    bob.session.umodes.remove(.tls_only_pm);
    ann.is_tls = false;

    // +G: no shared channel is 716. A shared channel delivers. After parting,
    // ACCEPT delivers, and ACCEPT still does not bypass +Z.
    bob.session.umodes.add(.common_chan);
    Gate.clear(&all);
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG Bob :hello-g");
    try Gate.has(ann, "is in +G mode (share a channel or ACCEPT)");
    try Gate.missing(bob, "hello-g");
    _ = try server.world.join("#share", ann_wid);
    _ = try server.world.join("#share", bob_wid);
    try std.testing.expect(server.clientsShareChannel(ann_wid, bob_wid));
    Gate.clear(&all);
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG Bob :hello-share");
    try Gate.has(bob, "hello-share");
    try server.world.part("#share", ann_wid);
    try server.world.part("#share", bob_wid);
    try std.testing.expect(!server.clientsShareChannel(ann_wid, bob_wid));
    Gate.clear(&all);
    try gate.say(bob_id, bob, "ACCEPT", "ACCEPT +Ann");
    Gate.clear(&all);
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG Bob :hello-accept");
    try Gate.has(bob, "hello-accept");
    bob.session.umodes.add(.tls_only_pm);
    ann.is_tls = false;
    Gate.clear(&all);
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG Bob :hello-z-accept");
    try Gate.has(ann, "is in +Z mode (TLS required)");
    try Gate.missing(ann, "is in +G mode");
    try Gate.missing(bob, "hello-z-accept");
    Gate.clear(&all);
    try gate.say(ann_id, ann, "WHOIS", "WHOIS Bob");
    try Gate.has(ann, "is only accepting private messages from users who share a channel");
    bob.session.umodes.remove(.tls_only_pm);
    bob.session.umodes.remove(.common_chan);

    // +c: a non-op is rejected, including hex colour. NOTICE stays silent.
    // A channel op bypasses the check.
    _ = try server.world.join("#color", ann_wid);
    _ = try server.world.join("#color", bob_wid);
    _ = try server.world.setChannelExtFlag("#color", .nocolor, true);
    Gate.clear(&all);
    try gate.say(bob_id, bob, "PRIVMSG", "PRIVMSG #color :\x02bold-c");
    try Gate.has(bob, "Cannot send to channel (+c: no color or formatting)");
    try Gate.missing(ann, "bold-c");
    Gate.clear(&all);
    try gate.say(bob_id, bob, "NOTICE", "NOTICE #color :\x02notice-color");
    try Gate.missing(bob, "no color or formatting");
    try Gate.missing(bob, " 404 ");
    try Gate.missing(ann, "notice-color");
    Gate.clear(&all);
    try gate.say(bob_id, bob, "PRIVMSG", "PRIVMSG #color :hex\x04mark");
    try Gate.has(bob, "Cannot send to channel (+c: no color or formatting)");
    try Gate.missing(ann, "hex\x04mark");
    Gate.clear(&all);
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG #color :\x02op-bold");
    try Gate.has(bob, "op-bold");

    // +B: a new channel is not blocked. An existing +B channel refuses a bot,
    // including one who holds an invite. A server operator can join.
    bob.session.umodes.add(.bot);
    Gate.clear(&all);
    try gate.say(bob_id, bob, "JOIN", "JOIN #botnew");
    try std.testing.expect(server.world.isMember("#botnew", bob_wid));
    _ = try server.world.join("#bots", ann_wid);
    _ = try server.world.setChannelExtFlag("#bots", .nobot, true);
    try server.world.addInvite("#bots", bob_wid);
    try std.testing.expect(server.world.hasInvite("#bots", bob_wid));
    Gate.clear(&all);
    try gate.say(bob_id, bob, "JOIN", "JOIN #bots");
    try Gate.has(bob, "Cannot join channel (+B) - bots are not allowed");
    try std.testing.expect(!server.world.isMember("#bots", bob_wid));
    bob.session.is_oper = true;
    Gate.clear(&all);
    try gate.say(bob_id, bob, "JOIN", "JOIN #bots");
    try Gate.missing(bob, "bots are not allowed");
    try std.testing.expect(server.world.isMember("#bots", bob_wid));
    bob.session.is_oper = false;
    bob.session.umodes.remove(.bot);

    // +K: an op cannot kick a regular member. The founder can.
    _ = try server.world.join("#kick", ann_wid);
    _ = try server.world.join("#kick", bob_wid);
    _ = try server.world.join("#kick", sam_wid);
    _ = try server.world.setMemberMode("#kick", bob_wid, .op, true);
    _ = try server.world.setChannelExtFlag("#kick", .founderkick, true);
    Gate.clear(&all);
    try gate.say(bob_id, bob, "KICK", "KICK #kick Sam :not-founder");
    try Gate.has(bob, "Cannot kick (+K: founder only)");
    try std.testing.expect(server.world.isMember("#kick", sam_wid));
    Gate.clear(&all);
    try gate.say(ann_id, ann, "KICK", "KICK #kick Sam :founder-kick");
    try Gate.missing(ann, "Cannot kick (+K: founder only)");
    try std.testing.expect(!server.world.isMember("#kick", sam_wid));

    // +D hides channel PRIVMSG and still shows JOIN. -D delivers the next PRIVMSG.
    // +T hides channel NOTICE and still shows a PRIVMSG whose text mentions NOTICE.
    _ = try server.world.join("#deaf", ann_wid);
    _ = try server.world.join("#deaf", bob_wid);
    bob.session.umodes.add(.deaf);
    Gate.clear(&all);
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG #deaf :deaf-secret");
    try Gate.missing(bob, "deaf-secret");
    try Gate.missing(bob, "PRIVMSG");
    Gate.clear(&all);
    try gate.say(sam_id, sam, "JOIN", "JOIN #deaf");
    try Gate.has(bob, "JOIN #deaf");
    bob.session.umodes.remove(.deaf);
    Gate.clear(&all);
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG #deaf :hearing-again");
    try Gate.has(bob, "hearing-again");
    bob.session.umodes.add(.no_chan_notice);
    Gate.clear(&all);
    try gate.say(ann_id, ann, "NOTICE", "NOTICE #deaf :hidden-notice");
    try Gate.missing(bob, "hidden-notice");
    try Gate.missing(ann, " 404 ");
    Gate.clear(&all);
    try gate.say(ann_id, ann, "PRIVMSG", "PRIVMSG #deaf :see NOTICE inside");
    try Gate.has(bob, "see NOTICE inside");
    bob.session.umodes.remove(.no_chan_notice);

    // +I hides idle from other users. Self and a server operator still see 317.
    bob.session.umodes.add(.hide_idle);
    Gate.clear(&all);
    try gate.say(ann_id, ann, "WHOIS", "WHOIS Bob");
    try Gate.has(ann, " 311 ");
    try Gate.missing(ann, " 317 ");
    Gate.clear(&all);
    try gate.say(bob_id, bob, "WHOIS", "WHOIS Bob");
    try Gate.has(bob, " 317 ");
    ann.session.is_oper = true;
    Gate.clear(&all);
    try gate.say(ann_id, ann, "WHOIS", "WHOIS Bob");
    try Gate.has(ann, " 317 ");
    ann.session.is_oper = false;

    // +W notifies the target of a non-self, non-oper WHOIS only.
    bob.session.umodes.add(.whois_notify);
    Gate.clear(&all);
    try gate.say(ann_id, ann, "WHOIS", "WHOIS Bob");
    try Gate.has(bob, "is doing a /whois on you");
    ann.session.is_oper = true;
    Gate.clear(&all);
    try gate.say(ann_id, ann, "WHOIS", "WHOIS Bob");
    try Gate.missing(bob, "is doing a /whois on you");
    ann.session.is_oper = false;
    Gate.clear(&all);
    try gate.say(bob_id, bob, "WHOIS", "WHOIS Bob");
    try Gate.missing(bob, "is doing a /whois on you");

    // +V refuses an invite. A server operator and the same account can invite.
    bob.session.umodes.add(.no_invite);
    _ = try server.world.join("#hall", ann_wid);
    try std.testing.expect(!server.world.isMember("#hall", bob_wid));
    Gate.clear(&all);
    try gate.say(ann_id, ann, "WHOIS", "WHOIS Bob");
    try Gate.has(ann, "is not accepting invites");
    Gate.clear(&all);
    try gate.say(ann_id, ann, "INVITE", "INVITE Bob #hall");
    try Gate.has(ann, "is in +V mode (not accepting invites)");
    try Gate.missing(bob, "INVITE");
    try std.testing.expect(!server.world.isMember("#hall", bob_wid));
    ann.session.is_oper = true;
    Gate.clear(&all);
    try gate.say(ann_id, ann, "INVITE", "INVITE Bob #hall");
    try Gate.missing(ann, "is in +V mode");
    try Gate.has(bob, "INVITE Bob :#hall");
    ann.session.is_oper = false;
    ann.session.loginAs("shared");
    bob.session.loginAs("shared");
    try std.testing.expect(bob.session.umodes.contains(.no_invite));
    try std.testing.expect(!ann.session.isOper());
    Gate.clear(&all);
    try gate.say(ann_id, ann, "INVITE", "INVITE Bob #hall");
    try Gate.missing(ann, "is in +V mode");
    try Gate.has(bob, "INVITE Bob :#hall");
}

test "knock on a hidden channel matches a missing channel" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const Gate = struct {
        server: *Server,

        fn say(self: @This(), id: client_model.ClientId, conn: *ConnState, command: []const u8, line: []const u8) !void {
            var parsed = try irc_line.parseLine(line);
            if (std.ascii.eqlIgnoreCase(command, "KNOCK")) {
                try self.server.handleKnock(id, conn, &parsed);
            } else if (std.ascii.eqlIgnoreCase(command, "TOPIC")) {
                try self.server.handleTopic(id, conn, &parsed);
            } else if (std.ascii.eqlIgnoreCase(command, "MODE")) {
                try self.server.handleMode(id, conn, &parsed);
            } else if (std.ascii.eqlIgnoreCase(command, "NICK")) {
                try self.server.handleNickChange(id, conn, &parsed);
            } else if (std.ascii.eqlIgnoreCase(command, "JOIN")) {
                try self.server.handleJoin(id, conn, &parsed);
            } else unreachable;
        }

        fn has(conn: *ConnState, needle: []const u8) !void {
            try expectContains(conn.send_buf[0..conn.send_len], needle);
        }

        fn missing(conn: *ConnState, needle: []const u8) !void {
            try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], needle) == null);
        }

        fn clear(conns: []const *ConnState) void {
            for (conns) |conn| resetTestSendQ(conn);
        }

        fn historyHits(server_ptr: *Server, needle: []const u8) usize {
            var records: [128]event_history_mod.StoredEvent = undefined;
            const n = server_ptr.event_history.collect(null, 0, &records);
            var hits: usize = 0;
            for (records[0..n]) |*ev| {
                if (std.mem.indexOf(u8, ev.message(), needle) != null) hits += 1;
            }
            return hits;
        }
    };

    const ann_id = try addTestLocalClient(server, "Ann", null);
    const bob_id = try addTestLocalClient(server, "Bob", null);
    const ann = server.connFor(ann_id) orelse return error.TestUnexpectedResult;
    const bob = server.connFor(bob_id) orelse return error.TestUnexpectedResult;
    ann.test_sendq_capture = true;
    bob.test_sendq_capture = true;
    ann.overflow_allocator = alloc;
    bob.overflow_allocator = alloc;
    ann.session.registration.registered = true;
    bob.session.registration.registered = true;
    const gate = Gate{ .server = server };
    const all = [_]*ConnState{ ann, bob };
    const ann_wid = worldIdFromClient(ann_id);
    const bob_wid = worldIdFromClient(bob_id);

    _ = try server.world.join("#sec", ann_wid);
    _ = try server.world.setChannelFlag("#sec", .invite_only, true);
    _ = try server.world.setChannelFlag("#sec", .secret, true);
    try server.world.setTopic("#sec", "secret-topic-text", "Ann", 10);
    _ = try server.world.join("#priv", ann_wid);
    _ = try server.world.setPrivate("#priv", true);
    _ = try server.world.join("#hid", ann_wid);
    _ = try server.world.setHidden("#hid", true);
    _ = try server.world.setChannelExtFlag("#hid", .knock, true);
    _ = try server.world.join("#door", ann_wid);
    _ = try server.world.join("#open", ann_wid);
    _ = try server.world.setChannelFlag("#open", .invite_only, true);
    try std.testing.expect(!server.world.isMember("#sec", bob_wid));

    // Missing, secret, private, and hidden share one 403. Probing them does
    // not notify the founder and does not spend the knock budget.
    const hidden = [_][]const u8{ "#missing", "#sec", "#priv", "#hid" };
    for (hidden) |name| {
        var line_buf: [64]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buf, "KNOCK {s} :outside", .{name});
        Gate.clear(&all);
        try gate.say(bob_id, bob, "KNOCK", line);
        try Gate.has(bob, " 403 ");
        try Gate.has(bob, "No such channel");
        try Gate.has(bob, name);
        try Gate.missing(bob, "Channel is open");
        try Gate.missing(bob, " 710 ");
        try Gate.missing(bob, " 711 ");
        try Gate.missing(bob, " 713 ");
        try Gate.missing(ann, " 710 ");
        var needle_buf: [64]u8 = undefined;
        const needle = try std.fmt.bufPrint(&needle_buf, "KNOCK {s}", .{name});
        try std.testing.expectEqual(@as(usize, 0), Gate.historyHits(server, needle));
    }
    try std.testing.expectEqual(@as(u8, 0), bob.knock_count);

    bob.session.is_oper = true;
    Gate.clear(&all);
    try gate.say(bob_id, bob, "KNOCK", "KNOCK #sec :oper");
    try Gate.has(bob, " 403 ");
    try Gate.has(bob, "No such channel");
    try Gate.missing(ann, " 710 ");
    bob.session.is_oper = false;
    try std.testing.expectEqual(@as(u8, 0), bob.knock_count);

    // A visible open channel is 713. A visible +i channel delivers 710 and 711.
    Gate.clear(&all);
    try gate.say(bob_id, bob, "KNOCK", "KNOCK #door :open");
    try Gate.has(bob, " 713 ");
    try Gate.has(bob, "Channel is open");
    try Gate.missing(bob, "No such channel");
    try Gate.missing(ann, " 710 ");
    try std.testing.expectEqual(@as(u8, 0), bob.knock_count);

    Gate.clear(&all);
    try gate.say(ann_id, ann, "KNOCK", "KNOCK #open :member");
    try Gate.has(ann, " 714 ");
    try Gate.missing(ann, " 710 ");
    try std.testing.expectEqual(@as(u8, 0), ann.knock_count);

    var open_hits: usize = 0;
    for (0..3) |_| {
        Gate.clear(&all);
        try gate.say(bob_id, bob, "KNOCK", "KNOCK #open :please");
        try Gate.has(ann, " 710 ");
        try Gate.has(ann, "#open");
        try Gate.has(bob, " 711 ");
        try Gate.missing(bob, " 712 ");
        open_hits = Gate.historyHits(server, "KNOCK #open");
    }
    try std.testing.expect(open_hits >= 1);
    try std.testing.expectEqual(@as(u8, 3), bob.knock_count);
    Gate.clear(&all);
    try gate.say(bob_id, bob, "KNOCK", "KNOCK #open :again");
    try Gate.has(bob, " 712 ");
    try Gate.has(bob, "Too many KNOCKs for this channel");
    try Gate.missing(bob, " 711 ");
    try Gate.missing(ann, " 710 ");
    try std.testing.expectEqual(open_hits, Gate.historyHits(server, "KNOCK #open"));
    try std.testing.expectEqual(@as(u8, 3), bob.knock_count);

    // TOPIC and MODE on a hidden channel use the same 403. A public channel
    // still answers.
    Gate.clear(&all);
    try gate.say(bob_id, bob, "TOPIC", "TOPIC #sec");
    try Gate.has(bob, " 403 ");
    try Gate.has(bob, "No such channel");
    try Gate.missing(bob, "secret-topic-text");
    Gate.clear(&all);
    try gate.say(bob_id, bob, "TOPIC", "TOPIC #sec :hijack");
    try Gate.has(bob, " 403 ");
    try Gate.missing(bob, "hijack");
    try std.testing.expectEqualStrings("secret-topic-text", server.world.topicInfo("#sec").?.text);
    Gate.clear(&all);
    try gate.say(bob_id, bob, "TOPIC", "TOPIC #open");
    try Gate.has(bob, " 331 ");
    try Gate.has(bob, "No topic is set");
    Gate.clear(&all);
    try gate.say(bob_id, bob, "MODE", "MODE #sec");
    try Gate.has(bob, " 403 ");
    try Gate.has(bob, "No such channel");
    try Gate.missing(bob, " 324 ");
    Gate.clear(&all);
    try gate.say(bob_id, bob, "MODE", "MODE #open");
    try Gate.has(bob, " 324 ");
    try Gate.missing(bob, "No such channel");

    // Bidi and mixed-script names are rejected. The nick does not change.
    Gate.clear(&all);
    try gate.say(ann_id, ann, "NICK", "NICK A\u{0430}lice");
    try Gate.has(ann, " 432 ");
    try Gate.has(ann, "Erroneous nickname");
    try std.testing.expectEqualStrings("Ann", ann.session.displayName());
    Gate.clear(&all);
    try gate.say(ann_id, ann, "NICK", "NICK Ann\u{202E}");
    try Gate.has(ann, " 432 ");
    try std.testing.expectEqualStrings("Ann", ann.session.displayName());
    Gate.clear(&all);
    try gate.say(bob_id, bob, "JOIN", "JOIN #\u{202E}hid");
    try Gate.has(bob, "No such channel");
    try std.testing.expect(!server.world.channelExists("#\u{202E}hid"));
    try std.testing.expect(world_model.isChannelName("%#room"));
    try std.testing.expect(!world_model.isChannelName("#A\u{0430}"));
}

test "server DATA origin is the server name and client DATA keeps its nick" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const Gate = struct {
        server: *Server,

        fn say(self: @This(), id: client_model.ClientId, conn: *ConnState, command: []const u8, line: []const u8) !void {
            var parsed = try irc_line.parseLine(line);
            if (std.ascii.eqlIgnoreCase(command, "DATA") or
                std.ascii.eqlIgnoreCase(command, "REQUEST") or
                std.ascii.eqlIgnoreCase(command, "REPLY"))
            {
                try self.server.handleData(id, conn, &parsed);
            } else if (std.ascii.eqlIgnoreCase(command, "NICK")) {
                try self.server.handleNickChange(id, conn, &parsed);
            } else unreachable;
        }

        fn has(conn: *ConnState, needle: []const u8) !void {
            try expectContains(conn.send_buf[0..conn.send_len], needle);
        }

        fn missing(conn: *ConnState, needle: []const u8) !void {
            try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], needle) == null);
        }

        fn clear(conns: []const *ConnState) void {
            for (conns) |conn| resetTestSendQ(conn);
        }
    };

    const ann_id = try addTestLocalClient(server, "Ann", null);
    const bob_id = try addTestLocalClient(server, "Bob", null);
    const ann = server.connFor(ann_id) orelse return error.TestUnexpectedResult;
    const bob = server.connFor(bob_id) orelse return error.TestUnexpectedResult;
    ann.test_sendq_capture = true;
    bob.test_sendq_capture = true;
    ann.overflow_allocator = alloc;
    bob.overflow_allocator = alloc;
    ann.session.registration.registered = true;
    bob.session.registration.registered = true;
    ann.ircx = true;
    bob.ircx = true;
    const gate = Gate{ .server = server };
    const all = [_]*ConnState{ ann, bob };
    const ann_wid = worldIdFromClient(ann_id);
    const bob_wid = worldIdFromClient(bob_id);
    _ = try server.world.join("#room", ann_wid);
    _ = try server.world.join("#room", bob_wid);
    const origin = server.serverName();
    try std.testing.expect(std.mem.indexOfScalar(u8, origin, '!') == null);

    Gate.clear(&all);
    try gate.say(ann_id, ann, "DATA", "DATA #room app.status :hello");
    try Gate.has(bob, ":Ann!user@localhost DATA #room app.status :hello\r\n");
    try Gate.has(ann, ":Ann!user@localhost DATA #room app.status :hello\r\n");
    try Gate.missing(bob, ":onyx.local DATA");
    try Gate.missing(ann, ":onyx.local DATA");

    Gate.clear(&all);
    try gate.say(ann_id, ann, "REQUEST", "REQUEST #room app.ping :ping");
    try Gate.has(bob, ":Ann!user@localhost REQUEST #room app.ping :ping\r\n");
    try Gate.missing(bob, ":onyx.local ");

    // A client-supplied prefix is not the origin. The rendered line stays the nick.
    Gate.clear(&all);
    try gate.say(bob_id, bob, "DATA", ":onyx.local DATA #room app.status :forged");
    try Gate.has(ann, ":Bob!user@localhost DATA #room app.status :forged\r\n");
    try Gate.missing(ann, ":onyx.local DATA");
    try Gate.missing(bob, ":onyx.local DATA");

    Gate.clear(&all);
    try gate.say(ann_id, ann, "DATA", "DATA #room SYS.notice :no");
    try Gate.has(ann, " 913 ");
    try Gate.has(ann, "Reserved DATA tag (operator only)");
    try Gate.missing(bob, "SYS.notice");
    try Gate.missing(ann, ":onyx.local DATA");
    Gate.clear(&all);
    try gate.say(ann_id, ann, "DATA", "DATA #room ADM.alert :no");
    try Gate.has(ann, " 913 ");
    try Gate.has(ann, "Reserved DATA tag (operator only)");
    try Gate.missing(bob, "ADM.alert");

    Gate.clear(&all);
    try gate.say(bob_id, bob, "DATA", "DATA #room OWN.state :no");
    try Gate.has(bob, " 913 ");
    try Gate.has(bob, "Reserved DATA tag (channel owner/host only)");
    try Gate.missing(ann, "OWN.state");
    Gate.clear(&all);
    try gate.say(bob_id, bob, "DATA", "DATA #room HST.state :no");
    try Gate.has(bob, " 913 ");
    try Gate.has(bob, "Reserved DATA tag (channel owner/host only)");
    try Gate.missing(ann, "HST.state");

    // A channel operator may still send OWN. The prefix stays the nick.
    Gate.clear(&all);
    try gate.say(ann_id, ann, "DATA", "DATA #room OWN.state :owner-line");
    try Gate.has(bob, ":Ann!user@localhost DATA #room OWN.state :owner-line\r\n");
    try Gate.missing(bob, ":onyx.local DATA");

    bob.session.is_oper = true;
    Gate.clear(&all);
    try gate.say(bob_id, bob, "DATA", "DATA #room SYS.notice :oper-line");
    try Gate.has(ann, ":Bob!user@localhost DATA #room SYS.notice :oper-line\r\n");
    try Gate.missing(ann, ":onyx.local DATA");
    bob.session.is_oper = false;

    Gate.clear(&all);
    server.deliverServerOriginData("#room", "SYS.notice", "from-server");
    try Gate.has(ann, ":onyx.local DATA #room SYS.notice :from-server\r\n");
    try Gate.has(bob, ":onyx.local DATA #room SYS.notice :from-server\r\n");
    try Gate.missing(ann, "!");
    try Gate.missing(bob, "!");

    Gate.clear(&all);
    server.deliverServerOriginData("Bob", "SYS.notice", "direct");
    try Gate.has(bob, ":onyx.local DATA Bob SYS.notice :direct\r\n");
    try Gate.missing(ann, "direct");
    try Gate.missing(bob, "!");

    const bob_len = bob.send_len;
    const ann_len = ann.send_len;
    server.deliverServerOriginData("#missing", "SYS.notice", "nope");
    server.deliverServerOriginData("#room", "9bad", "nope");
    server.deliverServerOriginData("#room", "SYS.notice", "");
    try std.testing.expectEqual(bob_len, bob.send_len);
    try std.testing.expectEqual(ann_len, ann.send_len);

    Gate.clear(&all);
    try gate.say(ann_id, ann, "NICK", "NICK onyx.local");
    try Gate.has(ann, " 432 ");
    try std.testing.expectEqualStrings("Ann", ann.session.displayName());
    try std.testing.expect(!std.mem.eql(u8, ann.session.displayName(), origin));
}

test "Linux WebTransport Helix carries QUIC ticket keys strictly and keeps the fresh key without them" {
    const allocator = std.testing.allocator;
    var cert_buf: [2048]u8 = undefined;
    const keys = try mintRehashTlsLeaf(&cert_buf, 0x5a, "wt-ticket.test");
    const chain = [_][]const u8{keys.der};
    const tls: managed_wt.TlsConfig = .{ .cert_chain = &chain, .signing_key = .{ .ed25519 = keys.kp } };
    // Predecessor: resumption on, rotated once.
    var source = managed_wt.WebTransportListener.init(allocator, tls, 6667);
    defer source.deinit();
    try source.applyQuicPolicy(.{ .resumption = true });
    source.quic_previous_ticket_key = @splat(0x77);
    const carried = Server.quicTicketKeysOf(&source);
    try std.testing.expectEqualSlices(u8, &source.quic_ticket_key.?, &carried.current.?);
    try std.testing.expectEqualSlices(u8, &source.quic_previous_ticket_key.?, &carried.previous.?);
    // Successor: its fresh boot key is replaced by the carried keys, so a
    // ticket sealed before the upgrade opens afterwards.
    var successor = managed_wt.WebTransportListener.init(allocator, tls, 6667);
    defer successor.deinit();
    try successor.applyQuicPolicy(.{ .resumption = true });
    try Server.adoptQuicTicketKeys(&successor, true, carried);
    try std.testing.expectEqualSlices(u8, &carried.current.?, &successor.quic_ticket_key.?);
    try std.testing.expectEqualSlices(u8, &carried.previous.?, &successor.quic_previous_ticket_key.?);
    // A v2 predecessor (no keys) keeps the successor's fresh key.
    var fresh = managed_wt.WebTransportListener.init(allocator, tls, 6667);
    defer fresh.deinit();
    try fresh.applyQuicPolicy(.{ .resumption = true });
    const boot_key = fresh.quic_ticket_key.?;
    try Server.adoptQuicTicketKeys(&fresh, true, .{});
    try std.testing.expectEqualSlices(u8, &boot_key, &fresh.quic_ticket_key.?);
    // Strict: carried keys into a resumption-disabled successor, or an orphan
    // previous key, refuse the handoff.
    var disabled = managed_wt.WebTransportListener.init(allocator, tls, 6667);
    defer disabled.deinit();
    try disabled.applyQuicPolicy(.{});
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.adoptQuicTicketKeys(&disabled, false, carried));
    try std.testing.expect(disabled.quic_ticket_key == null);
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.adoptQuicTicketKeys(&fresh, true, .{ .previous = @splat(1) }));
    // Resumption off on the predecessor: nothing to carry (v2 frame).
    try std.testing.expect(Server.quicTicketKeysOf(&disabled).current == null);
}

test "Linux WebTransport Helix server adoption requires exact configured custody and preserves idle owner" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var cert_buf: [2048]u8 = undefined;
    const keys = try mintRehashTlsLeaf(&cert_buf, 0x59, "wt-helix.test");
    const chain = [_][]const u8{keys.der};
    const tls: managed_wt.TlsConfig = .{ .cert_chain = &chain, .signing_key = .{ .ed25519 = keys.kp } };
    const Scenario = enum { missing, missing_tls, duplicate, unexpected, wrong_port, rotated_tls, success };
    for ([_]Scenario{ .missing, .missing_tls, .duplicate, .unexpected, .wrong_port, .rotated_tls, .success }) |scenario| {
        const server = createTestServer(allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .crypto_io = std.testing.io,
            .tls_cert_chain = &chain,
            .tls_signing_key = keys.kp,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer allocator.destroy(server);
        defer server.deinit();
        var slot: ?managed_wt.WebTransportListener = null;
        try server.setLinuxWebTransportSlot(&slot);
        defer {
            server.stopLinuxWebTransportWorker();
            if (slot) |*owner| owner.deinit();
            server.setLinuxWebTransportSlot(null) catch unreachable;
        }
        var source = managed_wt.WebTransportListener.init(allocator, tls, try server.boundPort());
        defer source.deinit();
        try source.prepareColdResources(std.testing.io, .{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
        source.scid_counter = 71;
        source.reset_tokens = 3.5;
        var body: linux_wt_checkpoint.Body = .{
            .snapshot = try source.captureUnstartedActive(allocator),
            .udp_fd = try os_runtime.duplicate(source.socket.?.fd),
            .bridges = try allocator.alloc(linux_wt_checkpoint.BridgeFd, 0),
            .accepted = try allocator.alloc(linux_wt_checkpoint.AcceptedIrcSocket, 0),
        };
        defer body.deinit(allocator);
        var inherited_fd_open = true;
        defer if (inherited_fd_open) closeFd(body.udp_fd);
        const wire = try linux_wt_checkpoint.encode(allocator, &body, tls);
        defer linux_wt_checkpoint.freeEncoded(allocator, wire);
        var blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (blobs.items) |blob| allocator.free(blob);
            blobs.deinit(allocator);
        }
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(allocator);
        try appendCurrentMandatoryUpgradeStateForTest(server, &pieces, &blobs);
        server.config.webtransport_port = switch (scenario) {
            .unexpected => 0,
            .wrong_port => if (source.port == 65535) source.port - 1 else source.port + 1,
            else => source.port,
        };
        const tls_wire = try Server.encodeWebTransportTls(allocator, tls);
        defer native_windows_tls_material.freeEncoded(allocator, tls_wire);
        var rotated_buf: [2048]u8 = undefined;
        const rotated = try mintRehashTlsLeaf(&rotated_buf, 0x5b, "wt-helix.test");
        const rotated_chain = [_][]const u8{rotated.der};
        if (scenario == .rotated_tls) {
            server.config.tls_cert_chain = &rotated_chain;
            server.config.tls_signing_key = rotated.kp;
        }
        var manifest = [_]linux.fd_t{body.udp_fd};
        if (scenario != .missing) {
            if (scenario != .missing_tls) try pieces.append(allocator, .{ .kind = .mesh_checkpoint, .bytes = tls_wire, .min_supported = 2 });
            try pieces.append(allocator, .{ .kind = .mesh_checkpoint, .bytes = wire, .min_supported = 2 });
            if (scenario == .duplicate) try pieces.append(allocator, .{ .kind = .mesh_checkpoint, .bytes = wire, .min_supported = 2 });
            server.config.inherited_state_fds = &manifest;
            server.config.inherited_state_fd_manifest_present = true;
            server.config.inherited_state_fd_manifest_valid = true;
        }
        _ = try server.world.markRegistered("#sentinel", true);
        if (scenario == .success or scenario == .rotated_tls) {
            _ = try adoptUpgradePiecesForTest(server, pieces.items, "onyx-linux-wt-adopt");
            inherited_fd_open = false;
            try std.testing.expect(slot != null and server.linux_webtransport.gate != null);
            try std.testing.expectEqual(source.port, slot.?.port);
            try std.testing.expectEqual(source.scid_counter, slot.?.scid_counter);
            try std.testing.expectEqual(source.reset_tokens, slot.?.reset_tokens);
            try std.testing.expectEqualDeep(source.retry_secret, slot.?.retry_secret);
            try std.testing.expect(server.linux_webtransport.tls != null);
            try std.testing.expectEqualSlices(u8, keys.der, slot.?.tls.cert_chain[0]);
            const resealed_tls = try Server.encodeWebTransportTls(allocator, slot.?.tls);
            defer native_windows_tls_material.freeEncoded(allocator, resealed_tls);
            try std.testing.expectEqualSlices(u8, tls_wire, resealed_tls);
            try std.testing.expect(slot.?.socket.?.fd != body.udp_fd);
            try std.testing.expect(!os_runtime.fdValid(body.udp_fd));
            const token = try slot.?.requestPause(1);
            try slot.?.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
            try slot.?.requireActivated();
            try slot.?.resumePaused(token);
        } else {
            const arena_fd = try rejectUpgradePiecesForTest(server, pieces.items, "onyx-linux-wt-reject");
            if (server.config.resume_arena_fd != null) {
                closeFd(arena_fd);
                server.config.resume_arena_fd = null;
            }
            inherited_fd_open = os_runtime.fdValid(body.udp_fd);
            try std.testing.expect(slot == null and server.linux_webtransport.gate == null);
            try std.testing.expect(server.world.channelExists("#sentinel"));
        }
        try std.testing.expect(os_runtime.fdValid(source.socket.?.fd));
        server_mod.current_reactor = null;
    }
}

test "Linux WebTransport Helix dormant worker allocation failures retract the candidate before publication" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var cert_buf: [2048]u8 = undefined;
    const keys = try mintRehashTlsLeaf(&cert_buf, 0x5a, "wt-stage.test");
    const chain = [_][]const u8{keys.der};
    const tls: managed_wt.TlsConfig = .{ .cert_chain = &chain, .signing_key = .{ .ed25519 = keys.kp } };
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .tls_cert_chain = &chain,
        .tls_signing_key = keys.kp,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    var slot: ?managed_wt.WebTransportListener = null;
    try server.setLinuxWebTransportSlot(&slot);
    defer server.setLinuxWebTransportSlot(null) catch unreachable;
    var source = managed_wt.WebTransportListener.init(allocator, tls, try server.boundPort());
    defer source.deinit();
    try source.prepareColdResources(std.testing.io, .{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
    server.config.webtransport_port = source.port;
    var body: linux_wt_checkpoint.Body = .{
        .snapshot = try source.captureUnstartedActive(allocator),
        .udp_fd = source.socket.?.fd,
        .bridges = try allocator.alloc(linux_wt_checkpoint.BridgeFd, 0),
        .accepted = try allocator.alloc(linux_wt_checkpoint.AcceptedIrcSocket, 0),
    };
    defer body.deinit(allocator);
    const before = try linux_wt_checkpoint.encode(allocator, &body, tls);
    defer linux_wt_checkpoint.freeEncoded(allocator, before);
    var failures: usize = 0;
    var succeeded = false;
    for (0..128) |fail_index| {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index });
        server.allocator = failing.allocator();
        const result = server.prepareLinuxWebTransportCandidate(&body, tls);
        server.allocator = allocator;
        if (result) |_| {
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expect(slot != null and server.linux_webtransport.gate != null);
            try std.testing.expectEqual(@import("../runtime_start_gate.zig").Phase.preparing, server.linux_webtransport.gate.?.view.inspect().phase);
            try std.testing.expect(!slot.?.runtime.entered.load(.acquire));
            server.stopLinuxWebTransportWorker();
            slot.?.deinit();
            slot = null;
            succeeded = true;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            failures += 1;
            try std.testing.expect(slot == null and server.linux_webtransport.gate == null);
        }
        const after = try linux_wt_checkpoint.encode(allocator, &body, tls);
        defer linux_wt_checkpoint.freeEncoded(allocator, after);
        try std.testing.expectEqualSlices(u8, before, after);
        try std.testing.expect(os_runtime.fdValid(source.socket.?.fd));
        if (succeeded) break;
    }
    try std.testing.expect(succeeded and failures > 0);
}

test "Linux WebTransport Helix reference retirement preserves real TCP and UDP duplicate traffic" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .num_shards = 1 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    const source_bridge = try connectLoopback(try server.boundPort());
    var original_bridge_owned = true;
    defer if (original_bridge_owned) os_runtime.close(source_bridge);
    const accepted_rc = linux.accept4(server.reactors[0].listener_fd, null, null, posix.SOCK.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(accepted_rc));
    const accepted: linux.fd_t = @intCast(accepted_rc);
    defer os_runtime.close(accepted);
    const candidate_bridge = try os_runtime.duplicate(source_bridge);
    defer os_runtime.close(candidate_bridge);
    const bridge = try managed_wt.observeInheritedBridge(0, source_bridge);

    var original_udp = try managed_wt.DualStackUdpSocket.bind(.{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
    var original_udp_owned = true;
    defer if (original_udp_owned) original_udp.deinit();
    original_udp.setRecvTimeoutMs(1000);
    const udp_snapshot = try original_udp.capture();
    const candidate_udp_rc = linux.fcntl(original_udp.fd, posix.F.DUPFD_CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(candidate_udp_rc));
    var candidate_udp = try managed_wt.DualStackUdpSocket.initInherited(@intCast(candidate_udp_rc), null, &udp_snapshot);
    defer candidate_udp.deinit();
    var sender = try managed_wt.DualStackUdpSocket.bind(.{ .v4_mapped = .{ 127, 0, 0, 1 } }, 0);
    defer sender.deinit();
    sender.setRecvTimeoutMs(1000);
    const address = try managed_wt.TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, try candidate_udp.localPort());

    Server.retireLinuxWebTransportReferences(original_udp.fd, &.{bridge});
    original_bridge_owned = false;
    original_udp_owned = false;
    try std.testing.expect(!os_runtime.fdValid(source_bridge));
    try std.testing.expect(!os_runtime.fdValid(original_udp.fd));
    try writeAllFd(candidate_bridge, "held-bridge");
    var buf: [64]u8 = undefined;
    const n = try readFd(accepted, &buf);
    try std.testing.expectEqualStrings("held-bridge", buf[0..n]);
    try writeAllFd(accepted, "reply-on-same-bridge");
    const reply_n = try readFd(candidate_bridge, &buf);
    try std.testing.expectEqualStrings("reply-on-same-bridge", buf[0..reply_n]);
    sender.sendTo(address, "held-quic-udp");
    const datagram = candidate_udp.recvFrom(&buf) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("held-quic-udp", datagram.data);
    candidate_udp.sendTo(datagram.from, "reply-on-same-udp");
    const reply = sender.recvFrom(&buf) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("reply-on-same-udp", reply.data);
}

test "copy RECV allocation failure never leaves a live unarmed attachment" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer allocator.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    server.rx().ring.features.multishot_recv = false;

    var healthy_sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0, &healthy_sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(healthy_sockets[1]);
    const healthy_id = try addTestLocalClient(server, "healthy", null);
    const healthy = server.connFor(healthy_id).?;
    healthy.fd = healthy_sockets[0];
    healthy.session.registration.registered = true;
    try server.armRecv(healthy);

    for ([_]bool{ false, true }) |dispatch_failure| {
        var sockets: [2]linux.fd_t = undefined;
        if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0, &sockets)) != .SUCCESS)
            return error.SkipZigTest;
        defer closeFd(sockets[1]);
        const id = try addTestLocalClient(server, "pressure", null);
        const conn = server.connFor(id).?;
        conn.fd = sockets[0];
        conn.session.registration.registered = true;
        conn.diagnostics_owner = &server.diagnostics;
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
        conn.overflow_allocator = failing.allocator();
        if (dispatch_failure) {
            // The parser completes a real command whose reply must allocate.
            // A consumed command cannot safely be replayed after this failure.
            @memset(&conn.send_buf, 'x');
            conn.send_len = conn.send_buf.len;
        } else {
            // A previously accepted prefix fills the inline accumulator. The
            // next real kernel RECV allocates before any command is complete.
            conn.recvq_cap = conn.line_buf.len + 64;
            @memset(&conn.line_buf, 'a');
            conn.line_len = conn.line_buf.len;
        }
        try server.armRecv(conn);
        try writeAllFd(sockets[1], if (dispatch_failure) "PING :pressure\r\n" else "b");
        var turns: usize = 0;
        while (!failing.has_induced_failure and turns < 10) : (turns += 1) server.runOnce() catch |err| {
            const live = server.connFor(id).?;
            std.debug.print("copy RECV failure escaped={s} closing={} recv_armed={} activation_pending={} buffered={d}\n", .{ @errorName(err), live.closing, live.recv_armed, live.io_activation_pending, pendingInbound(live) });
            return err;
        };
        try std.testing.expect(failing.has_induced_failure);
        try std.testing.expectEqual(@as(u64, if (dispatch_failure) 2 else 1), server.diagnostics.count(.parser_error));
        if (server.connFor(id)) |live| try std.testing.expect(live.closing);
        failing.fail_index = std.math.maxInt(usize);
        // The dispatch case seeded an accepted SendQ prefix. A genuine SEND
        // may already own it when the consumed input fails; drive its terminal
        // CQE before expecting descriptor retirement, without accepting a
        // quiet unarmed row as a valid closing state.
        const retirement_deadline = platform.monotonicMillis() + 2000;
        var terminal_turns: usize = 0;
        while (server.connFor(id)) |live| {
            try std.testing.expect(live.closing);
            try std.testing.expect(live.recv_armed or live.send_armed or live.recv_cancel_pending or live.send_cancel_pending);
            const remaining = retirement_deadline - platform.monotonicMillis();
            if (remaining <= 0 or terminal_turns >= 16) return error.TestTimeout;
            terminal_turns += 1;
            _ = try server.rx().ring.submit();
            var ready = [_]posix.pollfd{.{ .fd = server.rx().ring.inner.fd, .events = posix.POLL.IN, .revents = 0 }};
            if ((try posix.poll(&ready, @intCast(remaining))) == 0) return error.TestTimeout;
            try server.runOnce();
        }
        var drained: usize = 0;
        while (true) {
            const remaining = retirement_deadline - platform.monotonicMillis();
            if (remaining <= 0) return error.TestTimeout;
            var ready = [_]posix.pollfd{.{ .fd = sockets[1], .events = posix.POLL.IN, .revents = 0 }};
            if ((try posix.poll(&ready, @intCast(remaining))) == 0) return error.TestTimeout;
            var output: [1024]u8 = undefined;
            const count = try readFd(sockets[1], &output);
            if (count == 0) break; // Real peer EOF, after every accepted byte.
            drained += count;
            try std.testing.expect(dispatch_failure);
            try std.testing.expect(drained <= @sizeOf(@FieldType(ConnState, "send_buf")));
            for (output[0..count]) |byte| try std.testing.expectEqual(@as(u8, 'x'), byte);
        }
        try std.testing.expect(server.connFor(id) == null);

        // The same sibling's physical identity remains live and participatory
        // after each independent parser/command allocation failure.
        try writeAllFd(healthy_sockets[1], "PING :survivor\r\n");
        var healthy_poll = [_]posix.pollfd{.{ .fd = healthy_sockets[1], .events = posix.POLL.IN, .revents = 0 }};
        turns = 0;
        while ((try posix.poll(&healthy_poll, 0)) == 0 and turns < 10) : (turns += 1) try server.runOnce();
        try std.testing.expect(healthy_poll[0].revents & posix.POLL.IN != 0);
        var response: [1024]u8 = undefined;
        const n = try readFd(healthy_sockets[1], &response);
        try std.testing.expect(std.mem.indexOf(u8, response[0..n], "PONG") != null);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, response[0..n], "survivor"));
        try std.testing.expect(server.connFor(healthy_id).? == healthy);
        try std.testing.expect(healthy.recv_armed and !healthy.closing);
    }
    try std.testing.expectEqual(@as(u64, 2), server.diagnostics.count(.parser_error));
}

test "module runtime server instances preserve independent admission and health" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const first = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer allocator.destroy(first);
    defer first.deinit();
    const second = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer allocator.destroy(second);
    defer second.deinit();
    try first.ensureModuleRuntime();
    try std.testing.expect(first.module_runtime.engaged());
    try std.testing.expect(!second.module_runtime.engaged());
    try second.ensureModuleRuntime();
    first.module_runtime.stop(first);
    try std.testing.expectError(error.ModuleStartupFailed, first.ensureModuleRuntime());
    inline for (module_manifest.enabled, 0..) |_, index| {
        try std.testing.expect(!first.module_runtime.available(index));
        try std.testing.expect(second.module_runtime.available(index));
    }
    server_mod.current_reactor = &second.reactors[0];
    const id = try addTestLocalClient(second, "runtime", null);
    const conn = second.connFor(id).?;
    conn.session.registration.registered = true;
    try second.processLiveLine(id, conn, "PING :instance-owned\r\n");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "instance-owned") != null);
    try std.testing.expectEqual(@as(usize, 0), second.module_runtime.degradedCount());
}

test "session group: signed roster context and OOM preserve authority until durable physical denial" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var database = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "group-authority.wal");
    defer database.deinit();
    var services = services_mod.Services.init(&database, null);
    var local = try node_identity.fromSeed(@splat(0xD8), "group-denial-test");
    defer local.deinit();
    var remote = try node_identity.fromSeed(@splat(0xD9), "group-denial-test");
    defer remote.deinit();
    const local_hex = std.fmt.bytesToHex(local.sign_kp.public_key, .lower);
    const remote_hex = std.fmt.bytesToHex(remote.sign_kp.public_key, .lower);
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 1,
        .node_id = local.shortId(),
        .node_identity = &local,
        .require_secured = true,
        .crypto_io = std.testing.io,
        .account_services = &services,
        .mesh_trust_roots = &.{&remote_hex},
        .relay_v2_activation_epoch = 7,
        .relay_v2_roster = &.{ &local_hex, &remote_hex },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const first = try addTestLocalClient(&server, "GroupFirst", "alice");
    const second = try addTestLocalClient(&server, "GroupSecond", "alice");
    const unrelated = try addTestLocalClient(&server, "Unrelated", "bob");
    const token = server.sessions.resumeHandleForClient("alice", monitorIdFromClient(first)).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("alice", monitorIdFromClient(second), token));
    const now: i64 = @intCast(server.meshWallMs());
    const revision = server.nextSessionReplicaRevision();
    // Full digest and epoch are signed, and BOTH must match before any receipt
    // can count; a valid configured signer does not override cohort disagreement.
    for (0..3) |variant| {
        var digest = server.relay_v2_activation_state.roster_digest;
        if (variant == 0) digest[31] ^= 1;
        const wire = try session_replica_v2.encodeAck(allocator, .{
            .status = .current_ready,
            .token = token,
            .offered_revision = revision,
            .observed_revision = revision,
            .ack_node = remote.shortId(),
            .issued_at_ms = now,
            .expires_at_ms = now + 10_000,
            .membership_epoch = if (variant == 1) 8 else 7,
            .roster_digest = digest,
        }, &remote.sign_kp);
        defer allocator.free(wire);
        server.acceptSessionGroupReceipt(wire, now, null);
        try std.testing.expectEqual(variant == 2, server.sessionGroupCoverage(token, .current_ready, null, now));
    }
    const wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .group_revoke,
        .token = token,
        .account = "alice",
        .revision = revision,
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
    }, &local.sign_kp);
    defer allocator.free(wire);
    const signed = try session_replica_v2.decodeOffer(wire);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    server.allocator = failing.allocator();
    const failed = server.installSessionGroupFence(signed, wire, now);
    server.allocator = allocator;
    try std.testing.expectError(error.OutOfMemory, failed);
    try std.testing.expect(server.session_replica_store.groupRevokeForToken(token) == null);
    try std.testing.expect(!server.connFor(first).?.delivery_gap.load(.acquire));
    try std.testing.expect(!server.connFor(second).?.delivery_gap.load(.acquire));
    try std.testing.expect(server.sessions.containsClient("alice", monitorIdFromClient(first)));
    try std.testing.expect(server.sessions.containsClient("alice", monitorIdFromClient(second)));
    const wrong_account_wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .group_revoke,
        .token = token,
        .account = "bob",
        .revision = revision,
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
    }, &local.sign_kp);
    defer allocator.free(wrong_account_wire);
    try std.testing.expectError(error.AccountMismatch, server.installSessionGroupFence(try session_replica_v2.decodeOffer(wrong_account_wire), wrong_account_wire, now));
    try std.testing.expect(server.session_replica_store.groupRevokeForToken(token) == null);
    try server.installSessionGroupFence(signed, wire, now);
    try std.testing.expect(server.session_replica_store.groupRevokeForToken(token) != null);
    try std.testing.expect(server.connFor(first).?.delivery_gap.load(.acquire));
    try std.testing.expect(server.connFor(second).?.delivery_gap.load(.acquire));
    try std.testing.expect(!server.connFor(unrelated).?.delivery_gap.load(.acquire));
    try std.testing.expect(!server.sessions.containsToken(token));
    try std.testing.expect(!server.connFor(unrelated).?.closing);
    // A wall-clock correction cannot pin or prematurely reopen request routing;
    // retry suppression belongs solely to this process's monotonic clock.
    const Clock = struct {
        mono_ms: i64 = 1_000,
        wall_ms: i64 = 1_000_000,
        fn mono(ctx: *anyopaque) i64 {
            return @as(*@This(), @ptrCast(@alignCast(ctx))).mono_ms;
        }
        fn wall(ctx: *anyopaque) i64 {
            return @as(*@This(), @ptrCast(@alignCast(ctx))).wall_ms;
        }
        const vtable = reactor_mod.Reactor.VTable{ .nowMillis = mono, .wallMillis = wall };
    };
    var clock = Clock{};
    server.reactor = .{ .ptr = &clock, .vtable = &Clock.vtable };
    try std.testing.expect(server.forwardSessionGroupRequestDue(wire));
    clock.wall_ms = 1;
    clock.mono_ms = 1_249;
    try std.testing.expect(!server.forwardSessionGroupRequestDue(wire));
    clock.mono_ms = 1_250;
    try std.testing.expect(server.forwardSessionGroupRequestDue(wire));
    // Readiness is singleton-origin capability coverage, not a new credential.
    // Healthy leases at 30s do not trigger signatures while >halfTTL remains.
    const singleton = server.sessions.resumeHandleForClient("bob", monitorIdFromClient(unrelated)).?.token;
    const request = session_replica_v2.Offer{ .operation = .upsert, .token = singleton, .account = "bob", .nick = "Unrelated", .revision = revision, .issued_at_ms = now, .expires_at_ms = now + 60_000 };
    clock.wall_ms = now;
    const before_ready = server.session_group_receipt_next;
    server.sendSessionGroupReceipt(.current_ready, request, clock.wall_ms);
    try std.testing.expectEqual((before_ready + 1) % server.session_group_receipts.len, server.session_group_receipt_next);
    const while_fresh = server.session_group_receipt_next;
    clock.wall_ms = now + 30_000;
    for (0..10) |_| server.sendSessionGroupReceipt(.current_ready, request, clock.wall_ms);
    try std.testing.expectEqual(while_fresh, server.session_group_receipt_next);
    var remote_ready = session_replica_v2.Ack{ .status = .current_ready, .token = singleton, .offered_revision = revision, .observed_revision = revision, .ack_node = remote.shortId(), .issued_at_ms = clock.wall_ms, .expires_at_ms = clock.wall_ms + 90_000, .membership_epoch = 7, .roster_digest = server.relay_v2_activation_state.roster_digest };
    const healthy_remote = try session_replica_v2.encodeAck(allocator, remote_ready, &remote.sign_kp);
    defer allocator.free(healthy_remote);
    server.acceptSessionGroupReceipt(healthy_remote, clock.wall_ms, null);
    try std.testing.expect(server.sessionGroupCoverage(singleton, .current_ready, null, clock.wall_ms));
    clock.wall_ms = now + 46_000;
    const before_refresh = server.session_group_receipt_next;
    server.sendSessionGroupReceipt(.current_ready, request, clock.wall_ms);
    try std.testing.expectEqual((before_refresh + 1) % server.session_group_receipts.len, server.session_group_receipt_next);
    try std.testing.expect(server.sessionGroupCoverage(singleton, .current_ready, null, clock.wall_ms));
    // A lost refreshed remote proof is not guessed. Expiry becomes PENDING;
    // the next authenticated renewal restores coverage without authority changes.
    clock.wall_ms = now + 120_001;
    try std.testing.expect(!server.sessionGroupCoverage(singleton, .current_ready, null, clock.wall_ms));
    remote_ready.issued_at_ms = clock.wall_ms;
    remote_ready.expires_at_ms = clock.wall_ms + 90_000;
    const lost = try session_replica_v2.encodeAck(allocator, remote_ready, &remote.sign_kp);
    defer allocator.free(lost);
    try std.testing.expect(!server.sessionGroupCoverage(singleton, .current_ready, null, clock.wall_ms));
    clock.wall_ms += 45_000;
    remote_ready.issued_at_ms = clock.wall_ms;
    remote_ready.expires_at_ms = clock.wall_ms + 90_000;
    const retry = try session_replica_v2.encodeAck(allocator, remote_ready, &remote.sign_kp);
    defer allocator.free(retry);
    server.acceptSessionGroupReceipt(retry, clock.wall_ms, null);
    try std.testing.expect(server.sessionGroupCoverage(singleton, .current_ready, null, clock.wall_ms));
    try std.testing.expect(!server.sessions.resumeHandleForClient("bob", monitorIdFromClient(unrelated)).?.portable);
    server.reactor = null;
    // Duplicate admission cannot create a new authority or unpoison a physical
    // generation; retry remains durable and exact-account bound.
    try server.installSessionGroupFence(signed, wire, now);
    var trust = server.sessionGroupTrustContext();
    try std.testing.expectEqual(@as(usize, 1), try session_group_durable.verifyRetained(&database, &server.session_replica_store, trust.trust()));
}

test "session group: contradictory detached HSSN is rejected before whole-adopt publication" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var database = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "detached-fence.wal");
    defer database.deinit();
    var services = services_mod.Services.init(&database, null);
    var identity = try node_identity.fromSeed(@splat(0xE8), "detached-fence-adopt");
    defer identity.deinit();
    const token: sessions_mod.Token = @splat(0xE9);
    const now: i64 = @max(@as(i64, 1), platform.realtimeMillis());
    const wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .group_revoke,
        .token = token,
        .account = "alice",
        .revision = .{ .epoch = @intCast(now), .sequence = @as(u64, @intCast(now)) << 16, .origin_node = identity.shortId() },
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
    }, &identity.sign_kp);
    defer allocator.free(wire);
    try session_group_durable.persist(&database, wire);
    const config = Config{ .host = "127.0.0.1", .port = 0, .num_shards = 1, .node_id = identity.shortId(), .node_identity = &identity, .crypto_io = std.testing.io, .account_services = &services };
    var predecessor = try Server.init(allocator, config);
    defer predecessor.deinit();
    try std.testing.expect(predecessor.session_replica_store.groupRevokeForToken(token) != null);
    const ghost_snapshot = try (migration_relay.Snapshot{
        .nick = "DeniedGhost",
        .umodes = "+i",
        .channels = &.{},
        .account = "alice",
        .username = "alice",
        .host = "private.example",
    }).encode(allocator);
    defer allocator.free(ghost_snapshot);
    const denied_entries = [_]session_capsule.SessionEntry{.{ .token = &token, .attachment_id = @splat(0xEA), .signon_unix = 1, .detached = true, .client = 99, .fd = -1, .snapshot = ghost_snapshot }};
    var encoded_buf: [2048]u8 = undefined;
    const encoded = try (session_capsule.SessionCapsule{ .account = "alice", .sessions = &denied_entries }).encode(&encoded_buf);
    var fields = [_]helix_capsule.Field{.{ .ordinal = 1, .bytes = encoded }};
    const cap = helix_capsule.make(.sessions, &fields);
    try std.testing.expectError(error.RevokedInheritedSession, predecessor.validateInheritedSessionFenceRelation(&.{cap}, &predecessor.session_replica_store));
    var sequence: u64 = 0;
    var remaps: std.ArrayList(attachment_delivery_spool.AttachmentRemap) = .empty;
    defer remaps.deinit(allocator);
    const epoch = predecessor.session_list_epoch;
    try std.testing.expectEqual(@as(usize, 0), predecessor.adoptSessionRegistryAccount(.{ .account = "mallory", .sessions = &denied_entries }, &sequence, &.{}, &.{}, &remaps));
    try std.testing.expectEqual(epoch, predecessor.session_list_epoch);
    try std.testing.expectEqual(@as(u64, 0), sequence);
    try std.testing.expect(predecessor.restoreInheritedSessionAttachment("mallory", 100, token, @splat(0xEB), 1) == null);

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| allocator.free(blob);
        blobs.deinit(allocator);
    }
    try appendCurrentMandatoryUpgradeStateForTest(&predecessor, &pieces, &blobs);
    try pieces.append(allocator, .{ .kind = .sessions, .bytes = encoded, .min_supported = 1 });
    var prepared = try helix_live.prepare(allocator, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1_000, .arena_name = "onyx-fenced-detached-hssn", .pieces = pieces.items, .fds = &.{} });
    defer prepared.deinit();
    const duplicate = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(duplicate) != .SUCCESS) return error.SkipZigTest;
    const arena_fd: linux.fd_t = @intCast(duplicate);
    var owns_arena = true;
    defer if (owns_arena) closeFd(arena_fd);
    var successor = try Server.init(allocator, config);
    defer successor.deinit();
    try seedUpgradeAtomicPublicationSentinels(&successor);
    const generation = successor.session_replica_store_generation;
    const epoch_before = successor.session_list_epoch;
    const checkpoint_before = try successor.session_replica_store.encodeUpgradeCheckpoint(allocator, now);
    defer allocator.free(checkpoint_before);
    const listener = successor.reactors[0].listener_fd;
    successor.config.resume_arena_fd = arena_fd;
    try std.testing.expectError(error.InvalidInheritedHandoff, successor.adoptInheritedSessions());
    owns_arena = false;
    server_mod.current_reactor = null;
    try std.testing.expectEqual(epoch_before, successor.session_list_epoch);
    try expectUpgradeAtomicPublicationSentinels(&successor, generation);
    const checkpoint_after = try successor.session_replica_store.encodeUpgradeCheckpoint(allocator, now);
    defer allocator.free(checkpoint_after);
    try std.testing.expectEqualSlices(u8, checkpoint_before, checkpoint_after);
    try std.testing.expect(!successor.sessions.containsToken(token));
    try std.testing.expect(successor.session_replica_store.groupRevokeForToken(token) != null);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(listener, posix.F.GETFD, 0)));
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(arena_fd, posix.F.GETFD, 0)));
}

test "session group: valid MAC WS media cannot cross producer recipient or same-RECV retirement cuts" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var database = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "ws-group-fence.wal");
    defer database.deinit();
    var services = services_mod.Services.init(&database, null);
    var identity = try node_identity.fromSeed(@splat(0xF1), "ws-group-fence");
    defer identity.deinit();
    var remote = try node_identity.fromSeed(@splat(0xF2), "ws-group-fence");
    defer remote.deinit();
    const local_hex = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const remote_hex = std.fmt.bytesToHex(remote.sign_kp.public_key, .lower);
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .node_id = identity.shortId(), .node_identity = &identity, .crypto_io = std.testing.io, .account_services = &services, .require_secured = true, .mesh_trust_roots = &.{&remote_hex}, .relay_v2_activation_epoch = 1, .relay_v2_roster = &.{ &local_hex, &remote_hex }, .num_shards = 1, .ws_media_relay = true, .ws_media_require_mac = true });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const alice_id = try addTestLocalClient(server, "Alice", "alice");
    const bob_id = try addTestLocalClient(server, "Bob", "bob");
    const charlie_id = try addTestLocalClient(server, "Charlie", "charlie");
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    const charlie = server.connFor(charlie_id).?;
    inline for (.{ alice, bob, charlie }) |conn| {
        conn.session.registration.registered = true;
        conn.test_sendq_capture = true; // explicit fd=-1 sink, no fabricated armed CQE
        const ws = try allocator.create(WsState);
        ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
        conn.ws = ws;
    }
    try server.prepareMediaRoutingOwner();
    const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
    const channel = "#group-media";
    inline for (.{ .{ alice_id, alice, "Alice" }, .{ bob_id, bob, "Bob" }, .{ charlie_id, charlie, "Charlie" } }) |row| {
        try server.world.restoreMember(channel, worldIdFromClient(row[0]), world_model.MemberModes.empty());
        _ = try server.addMediaPhysicalAttachment(row[0], channel, row[2], .voice);
        // Use the same prepared Domain+Room membership transaction as actual
        // MEDIA JOIN; legacy room/registry rows alone cannot admit recipients.
        try addExactWsMembershipTest(server, row[0], channel, row[2]);
        try std.testing.expect(try domain.hasCurrentMembership(channel, row[0]));
        row[1].setMediaCall(channel, row[2]);
    }
    const aid: [Server.media_e2ee_attachment_bytes]u8 = @splat(0xA1);
    try alice.bindMediaE2eeAttachment(channel, "Alice", aid);
    var payload: [Server.media_e2ee_attachment_bytes + 1 + account_identity.signature_len]u8 = @splat(0x5A);
    @memcpy(payload[0..aid.len], &aid);
    var clear: [256]u8 = undefined;
    const clear_len = try cadence_frame.encode(.{ .band_id = cadence_frame.MEDIA_BAND_FLOOR, .stream_id = Server.browserMediaStreamId(channel, "Alice", "audio"), .sequence = 1, .timestamp = 1, .keyframe = false, .codec = .cadencevox_audio, .payload = &payload }, &clear);
    var tagged: [256 + cadence_frame.MAC_TAG_BYTES]u8 = undefined;
    const good = try cadence_frame.appendNativeMediaMac(&server.native_stream_key, channel, "Alice", clear[0..clear_len], &tagged);
    var binary_buf: [512]u8 = undefined;
    const binary = try websocket.encodeFrame(WsState.max_media_frame, .{ .opcode = .binary, .mask_key = .{ 1, 2, 3, 4 } }, good, &binary_buf);
    try server.driveWs(alice_id, alice, binary);
    try std.testing.expect(bob.send_len != 0 and charlie.send_len != 0);
    bob.send_len = 0;
    bob.send_offset = 0;
    charlie.send_len = 0;
    charlie.send_offset = 0;
    const now: i64 = @intCast(server.meshWallMs());
    const bob_token = server.sessions.resumeHandleForClient("bob", monitorIdFromClient(bob_id)).?.token;
    const bob_fence = try session_replica_v2.encodeOffer(allocator, .{ .operation = .group_revoke, .token = bob_token, .account = "bob", .revision = server.nextSessionReplicaRevision(), .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &identity.sign_kp);
    defer allocator.free(bob_fence);
    try server.installSessionGroupFence(try session_replica_v2.decodeOffer(bob_fence), bob_fence, now);
    try std.testing.expect(bob.delivery_gap.load(.acquire) and !bob.closing);
    // Bob remains a physical media recipient until owner cleanup; the common
    // same-owner admission must observe the atomic before appending any frame.
    try server.driveWs(alice_id, alice, binary);
    try std.testing.expectEqual(@as(usize, 0), bob.send_len);
    try std.testing.expect(charlie.send_len != 0);
    charlie.send_len = 0;
    charlie.send_offset = 0;
    const alice_token = server.sessions.resumeHandleForClient("alice", monitorIdFromClient(alice_id)).?.token;
    try std.testing.expect(server.publishCurrentSessionReplicaToken(alice_token));
    const origin = server.session_replica_store.getOriginInventory(alice_token, identity.shortId()).?;
    const ready = try session_replica_v2.encodeAck(allocator, .{ .status = .current_ready, .token = alice_token, .offered_revision = origin.revision, .observed_revision = origin.revision, .ack_node = remote.shortId(), .issued_at_ms = now, .expires_at_ms = now + 90_000, .membership_epoch = 1, .roster_digest = server.relay_v2_activation_state.roster_digest }, &remote.sign_kp);
    defer allocator.free(ready);
    server.acceptSessionGroupReceipt(ready, now, null);
    const group = session_sid.formatSid(session_sid.deriveGroup(alice_token));
    var command_buf: [96]u8 = undefined;
    const command = try std.fmt.bufPrint(&command_buf, "SESSION REVOKE group={s}\r\n", .{group});
    var text_buf: [256]u8 = undefined;
    const text = try websocket.encodeFrame(WsState.max_media_frame, .{ .opcode = .text, .mask_key = .{ 4, 3, 2, 1 } }, command, &text_buf);
    var coalesced: [1024]u8 = undefined;
    @memcpy(coalesced[0..text.len], text);
    @memcpy(coalesced[text.len..][0..binary.len], binary);
    // One actual deframer/command turn: valid TEXT revokes self, followed by the
    // already-proven valid MAC BINARY frame in the SAME received byte slice.
    try server.driveWs(alice_id, alice, coalesced[0 .. text.len + binary.len]);
    try std.testing.expect(server.session_replica_store.groupRevokeForToken(alice_token) != null);
    try std.testing.expect(alice.delivery_gap.load(.acquire) and alice.closing);
    try std.testing.expectEqual(@as(usize, 0), charlie.send_len);
    try std.testing.expect(!charlie.delivery_gap.load(.acquire) and !charlie.closing);
}

test "session group: real native UDP workers deny retired producer and recipient while healthy peers continue" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var database = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "native-group-fence.wal");
    defer database.deinit();
    var services = services_mod.Services.init(&database, null);
    var identity = try node_identity.fromSeed(@splat(0xD1), "native-group-fence");
    defer identity.deinit();
    var remote = try node_identity.fromSeed(@splat(0xD2), "native-group-fence");
    defer remote.deinit();
    const local_hex = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const remote_hex = std.fmt.bytesToHex(remote.sign_kp.public_key, .lower);
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .node_id = identity.shortId(), .node_identity = &identity, .crypto_io = std.testing.io, .account_services = &services, .require_secured = true, .mesh_trust_roots = &.{&remote_hex}, .relay_v2_activation_epoch = 1, .relay_v2_roster = &.{ &local_hex, &remote_hex }, .num_shards = 1 });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.config.media_enabled = true;
    try server.configureMediaColdPolicy();
    try server.native_media.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
    try server.media_plane.prepareColdResources(std.testing.io, native_media_mod.loopback_be, 0);
    try server.prepareMediaRoutingOwner();
    const alice_id = try addTestLocalClient(server, "NativeAlice", "alice");
    const bob_id = try addTestLocalClient(server, "NativeBob", "bob");
    const charlie_id = try addTestLocalClient(server, "NativeCharlie", "charlie");
    const Proof = struct {
        const capability = @import("../../substrate/media_capability.zig");
        const Peer = struct { identity: media_routing.EndpointObservation, keys: capability.Keys };
        fn offer(owner: *Server, id: client_model.ClientId) !Peer {
            const domain = owner.media_plane.routing_domain.?;
            const offers = try domain.prepareOffers("#native-group-cut", id, &.{.{ .leg = .native, .mode = .legacy_group }});
            defer offers.deinit();
            var profile = media_room.CallProfile{};
            profile.codecs[0] = .{ .tag = .cadencevox, .clock_rate = 48000, .params = 0 };
            profile.codec_count = 1;
            const candidate = try owner.native_media.prepareOffer(domain, offers, "#native-group-cut", "native-peer", profile, 1);
            defer candidate.deinit();
            const bridge = try domain.preparePhysicalBridge(offers, "#native-group-cut", candidate, null);
            defer bridge.deinit();
            const preview = candidate.preview();
            var peer = Peer{ .identity = preview.identity, .keys = try capability.derive(preview.master, preview.identity.stream_id) };
            errdefer peer.keys.wipe();
            const Publish = struct {
                domain: *media_routing.Domain,
                offers: *media_routing.PreparedOffers,
                candidate: *native_media_mod.PreparedNativeOffer,
                bridge: *media_routing.PreparedPhysicalBridge,
                fn run(scope: *media_routing.Locked, ctx: @This()) !void {
                    try ctx.offers.validateLocked(ctx.domain, scope);
                    try ctx.candidate.validateLocked(ctx.domain, scope, ctx.offers);
                    try ctx.bridge.validateLocked(ctx.domain, scope, ctx.offers, ctx.candidate, null);
                    ctx.candidate.commitLocked(ctx.domain, scope);
                    ctx.bridge.commitLocked(ctx.domain, scope);
                    ctx.offers.commitLocked(ctx.domain, scope);
                }
            };
            try domain.withLocked(Publish{ .domain = domain, .offers = offers, .candidate = candidate, .bridge = bridge }, Publish.run);
            return peer;
        }
        fn frame(peer: *const Peer, sequence: u32, output: []u8) ![]const u8 {
            var clear: [128]u8 = undefined;
            const size = try cadence_frame.encode(.{ .band_id = cadence_frame.MEDIA_BAND_FLOOR, .stream_id = peer.identity.stream_id, .sequence = sequence, .timestamp = sequence, .keyframe = false, .codec = .cadencevox_audio, .payload = "group-cut-valid-native-payload" }, &clear);
            return cadence_frame.appendNativeMediaMacWithKey(&peer.keys.c2s_frame, clear[0..size], output);
        }
        fn awaitAccepted(owner: *Server, count: u64) !void {
            for (0..200) |_| {
                if (owner.native_media.routed_accepted.load(.acquire) >= count) return;
                testSleepMs(10);
            }
            return error.TestTimeout;
        }
        fn receive(socket: *native_media_mod.MediaSocket, peer: *const Peer, sender: *const Peer) !void {
            var wire: [1024]u8 = undefined;
            const packet = socket.recvFrom(&wire) orelse return error.TestTimeout;
            const clear = try cadence_frame.verifyNativeMediaMacWithKey(&peer.keys.s2c_frame, packet.data);
            const decoded = try cadence_frame.decode(clear);
            try std.testing.expectEqual(sender.identity.stream_id, decoded.stream_id);
            try std.testing.expectEqualStrings("group-cut-valid-native-payload", decoded.payload);
        }
    };
    var alice = try Proof.offer(server, alice_id);
    defer alice.keys.wipe();
    var bob = try Proof.offer(server, bob_id);
    defer bob.keys.wipe();
    var charlie = try Proof.offer(server, charlie_id);
    defer charlie.keys.wipe();
    var a_socket = try native_media_mod.MediaSocket.bind(native_media_mod.loopback_be, 0);
    defer a_socket.deinit();
    var b_socket = try native_media_mod.MediaSocket.bind(native_media_mod.loopback_be, 0);
    defer b_socket.deinit();
    var c_socket = try native_media_mod.MediaSocket.bind(native_media_mod.loopback_be, 0);
    defer c_socket.deinit();
    a_socket.setRecvTimeoutMs(250);
    b_socket.setRecvTimeoutMs(1000);
    c_socket.setRecvTimeoutMs(1000);
    const destination = try native_media_mod.TransportAddress.fromBytes(&.{ 127, 0, 0, 1 }, server.native_media.port);
    try server.media_plane.startPreparedLegacyWorker();
    try server.native_media.startPreparedLegacyWorker();
    var frame: [256]u8 = undefined;
    b_socket.sendTo(destination, try Proof.frame(&bob, 1, &frame));
    try Proof.awaitAccepted(server, 1);
    c_socket.sendTo(destination, try Proof.frame(&charlie, 1, &frame));
    try Proof.receive(&b_socket, &bob, &charlie);
    a_socket.sendTo(destination, try Proof.frame(&alice, 1, &frame));
    try Proof.receive(&b_socket, &bob, &alice);
    try Proof.receive(&c_socket, &charlie, &alice);
    try Proof.awaitAccepted(server, 6);
    const accepted_before = server.native_media.routed_accepted.load(.acquire);
    const token = server.sessions.resumeHandleForClient("alice", monitorIdFromClient(alice_id)).?.token;
    const now: i64 = @intCast(server.meshWallMs());
    const wire = try session_replica_v2.encodeOffer(allocator, .{ .operation = .group_revoke, .token = token, .account = "alice", .revision = server.nextSessionReplicaRevision(), .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &identity.sign_kp);
    defer allocator.free(wire);
    try server.installSessionGroupFence(try session_replica_v2.decodeOffer(wire), wire, now);
    try std.testing.expect(server.connFor(alice_id).?.delivery_gap.load(.acquire));
    try std.testing.expect(!server.connFor(alice_id).?.closing);
    // The owner has not processed the gap or disconnected. Valid credentialed
    // native ingress must already be denied by the same group linearization.
    a_socket.sendTo(destination, try Proof.frame(&alice, 2, &frame));
    testSleepMs(100);
    try std.testing.expectEqual(accepted_before, server.native_media.routed_accepted.load(.acquire));
    b_socket.sendTo(destination, try Proof.frame(&bob, 2, &frame));
    try Proof.receive(&c_socket, &charlie, &bob);
    var received: [1024]u8 = undefined;
    try std.testing.expect(a_socket.recvFrom(&received) == null);
    try std.testing.expect(b_socket.recvFrom(&received) == null);
    // Both healthy producer and recipient remain independently usable.
    c_socket.sendTo(destination, try Proof.frame(&charlie, 2, &frame));
    try Proof.receive(&b_socket, &bob, &charlie);
}

test "inventory eligibility: replayed legacy migration cannot promote retained private authority" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.pending_migrations = session_migrate.PendingMigrations.init(allocator);
    const claimant_id = try addTestLocalClient(server, "BeforePrivateReplay", "alice");
    const claimant = server.connFor(claimant_id).?;
    const original = server.sessions.resumeHandleForClient("alice", monitorIdFromClient(claimant_id)).?;
    const token: session_migrate.Token = @splat(0xA5);
    const key = try migration_relay.KeyPair.generateDeterministic(@splat(0x91));
    var origin = migration_relay.MigrationOrigin.init(allocator, key);
    defer origin.deinit();
    const snapshot = migration_relay.Snapshot{ .nick = "PrivateReplay", .umodes = "+i", .channels = &.{}, .account = "alice" };
    var prepared = try origin.prepare("alice", snapshot, 1, 100);
    defer prepared.deinit(allocator);
    const legacy = try session_migrate.encode(allocator, .{ .token = token, .account = "alice", .snapshot = prepared.frame_bytes });
    defer allocator.free(legacy);
    server.stageSessionMigration(&server.pending_migrations.?, key.public_key.toBytes(), legacy);
    try std.testing.expect(server.pending_migrations.?.has(token));
    const now: i64 = @intCast(server.meshWallMs());
    var signer = try sign_mod.KeyPair.fromSeed(@splat(0x92));
    defer signer.deinit();
    const private = try session_replica_v2.encodeOffer(allocator, .{ .operation = .inventory_upsert, .resume_eligible = false, .token = token, .account = "alice", .revision = .{ .epoch = @intCast(now), .sequence = @as(u64, @intCast(now)) << 16, .origin_node = @import("../../substrate/undertow/signed_frame.zig").originShortId(signer.public_key) }, .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &signer);
    defer allocator.free(private);
    _ = try server.session_replica_store.applySignedOffer(try session_replica_v2.decodeOffer(private), 0, now);
    try std.testing.expect(server.projectBestSessionReplicaV2(token));
    // A compatibility row can predate the signed observation. Its bytes may
    // remain retained, but the signed denial must make it inert at restore.
    const retained_before = try allocator.dupe(u8, server.pending_migrations.?.getLive(token, now).?.snapshot);
    defer allocator.free(retained_before);
    var changed = try origin.prepare("alice", .{ .nick = "ReplayMustNotReplace", .umodes = "+i", .channels = &.{}, .account = "alice" }, 2, 101);
    defer changed.deinit(allocator);
    const changed_legacy = try session_migrate.encode(allocator, .{ .token = token, .account = "alice", .snapshot = changed.frame_bytes });
    defer allocator.free(changed_legacy);
    server.stageSessionMigration(&server.pending_migrations.?, key.public_key.toBytes(), changed_legacy);
    try std.testing.expectEqualSlices(u8, retained_before, server.pending_migrations.?.getLive(token, now).?.snapshot);
    // Defence against stale inherited/independently staged sidecars: even a
    // valid legacy snapshot in PM is insufficient over explicit signed denial.
    const encoded = try snapshot.encode(allocator);
    defer allocator.free(encoded);
    try server.pending_migrations.?.put(.{ .token = token, .account = "alice", .snapshot = encoded }, now);
    try std.testing.expect(!server.restoreStagedMigration(claimant_id, claimant, "alice", token, .{ .adopt_verified = true }, null));
    try std.testing.expectEqual(original.token, server.sessions.resumeHandleForClient("alice", monitorIdFromClient(claimant_id)).?.token);
    try std.testing.expectEqualStrings("BeforePrivateReplay", claimant.session.displayName());
    try std.testing.expect(server.world.findNick("PrivateReplay") == null);
}

const SessionMeshPagingFixture = struct {
    temporary: std.testing.TmpDir,
    database: services_mod.OroStore,
    services: services_mod.Services,
    identity: node_identity.NodeIdentity,
    remote: node_identity.NodeIdentity,
    local_hex: [64]u8,
    remote_hex: [64]u8,
    roots: [1][]const u8,
    roster: [2][]const u8,
    server: *Server,
    owner: client_model.ClientId,
    foreign: client_model.ClientId,
    const token: sessions_mod.Token = @splat(0xE8);

    fn init(self: *@This()) !void {
        self.temporary = std.testing.tmpDir(.{});
        errdefer self.temporary.cleanup();
        self.database = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, self.temporary.dir, "inventory-page.wal");
        errdefer self.database.deinit();
        self.services = services_mod.Services.init(&self.database, null);
        self.identity = try node_identity.fromSeed(@splat(0xB3), "inventory-page");
        errdefer self.identity.deinit();
        self.remote = try node_identity.fromSeed(@splat(0xB4), "inventory-page");
        errdefer self.remote.deinit();
        self.local_hex = std.fmt.bytesToHex(self.identity.sign_kp.public_key, .lower);
        self.remote_hex = std.fmt.bytesToHex(self.remote.sign_kp.public_key, .lower);
        self.roots = .{&self.remote_hex};
        self.roster = .{ &self.local_hex, &self.remote_hex };
        self.server = try createTestServer(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .node_id = self.identity.shortId(), .node_identity = &self.identity, .crypto_io = std.testing.io, .account_services = &self.services, .require_secured = true, .mesh_trust_roots = &self.roots, .relay_v2_activation_epoch = 1, .relay_v2_roster = &self.roster, .num_shards = 1 });
        errdefer {
            self.server.deinit();
            std.testing.allocator.destroy(self.server);
        }
        server_mod.current_reactor = &self.server.reactors[0];
        try self.server.ensureModuleRuntime();
        self.owner = try addTestLocalClient(self.server, "PageOwner", "alice");
        self.foreign = try addTestLocalClient(self.server, "PageForeign", "bob");
        inline for (.{ self.owner, self.foreign }) |id| {
            const conn = self.server.connFor(id).?;
            conn.session.registration.registered = true;
            conn.test_sendq_capture = true;
        }
        try self.publish(40, 0);
    }
    fn deinit(self: *@This()) void {
        self.server.deinit();
        std.testing.allocator.destroy(self.server);
        self.remote.deinit();
        self.identity.deinit();
        self.database.deinit();
        self.temporary.cleanup();
    }
    fn publish(self: *@This(), count: usize, changed: i64) !void {
        var rows: [64]session_replica_v2.AttachmentMetadata = undefined;
        for (rows[0..count], 0..) |*row, i| row.* = .{ .attachment_id = @splat(@intCast(i + 1)), .signon_ms = @as(i64, @intCast(i)) + changed, .attached = true };
        var bytes: [64 * session_replica_v2.inventory_row_len]u8 = undefined;
        const inventory = try session_replica_v2.encodeInventory(&bytes, rows[0..count]);
        const now: i64 = @intCast(self.server.meshWallMs());
        var revision = self.server.nextSessionReplicaRevision();
        revision.origin_node = self.remote.shortId();
        const wire = try session_replica_v2.encodeOffer(std.testing.allocator, .{ .operation = .inventory_upsert, .resume_eligible = false, .token = token, .account = "alice", .inventory = inventory, .revision = revision, .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &self.remote.sign_kp);
        defer std.testing.allocator.free(wire);
        const result = try self.server.session_replica_store.applySignedOffer(try session_replica_v2.decodeOffer(wire), self.remote.shortId(), now);
        try std.testing.expect(result.disposition == .inserted or result.disposition == .superseded);
    }
    fn dispatch(self: *@This(), id: client_model.ClientId, wire: []const u8) !void {
        var parsed = try irc_line.parseLine(wire);
        try self.server.dispatchRegistered(id, self.server.connFor(id).?, &parsed, wire);
    }
    fn nextCommand(nonce: session_sid.Sid, out: []u8) ![]const u8 {
        return std.fmt.bufPrint(out, "SESSION LIST MESH cursor={s}", .{session_sid.formatSid(nonce)});
    }
};

test "inventory paging: bounded next final replay and scope guards use the registered spine" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var fixture: SessionMeshPagingFixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const conn = fixture.server.connFor(fixture.owner).?;
    try fixture.dispatch(fixture.owner, "SESSION LIST MESH");
    const first = try daemonOutputQueued(std.testing.allocator, conn);
    defer std.testing.allocator.free(first);
    try std.testing.expectEqual(@as(usize, 32), std.mem.count(u8, first, "SESSION MESH group="));
    try expectContains(first, "rows=32 complete=0 cursor=");
    try std.testing.expect(std.mem.indexOf(u8, first, &std.fmt.bytesToHex(SessionMeshPagingFixture.token, .lower)) == null);
    const nonce = conn.session_mesh_page_cache.next_nonce.?;
    const initial_payload = try std.testing.allocator.dupe(u8, conn.session_mesh_page_cache.payload);
    defer std.testing.allocator.free(initial_payload);
    var command_buf: [128]u8 = undefined;
    const command = try SessionMeshPagingFixture.nextCommand(nonce, &command_buf);
    resetTestSendQ(conn);
    try fixture.dispatch(fixture.foreign, command);
    const foreign = fixture.server.connFor(fixture.foreign).?;
    try expectContains(foreign.send_buf[0..foreign.send_len], "STALE_LIST");
    try std.testing.expect(foreign.session_mesh_page_cache.owner == null);
    conn.session.loginAs("bob");
    try fixture.dispatch(fixture.owner, command);
    try expectContains(conn.send_buf[0..conn.send_len], "STALE_LIST");
    conn.session.loginAs("alice");
    resetTestSendQ(conn);
    var forged_nonce = nonce;
    forged_nonce[0] ^= 1;
    var forged_buffer: [128]u8 = undefined;
    try fixture.dispatch(fixture.owner, try SessionMeshPagingFixture.nextCommand(forged_nonce, &forged_buffer));
    try expectContains(conn.send_buf[0..conn.send_len], "STALE_LIST");
    resetTestSendQ(conn);
    var stale_owner = fixture.owner;
    stale_owner.gen +%= 1;
    conn.session_mesh_page_cache.owner = stale_owner;
    try fixture.dispatch(fixture.owner, command);
    try expectContains(conn.send_buf[0..conn.send_len], "STALE_LIST");
    conn.session_mesh_page_cache.owner = fixture.owner;
    resetTestSendQ(conn);
    const expires = conn.session_mesh_page_cache.expires_at_ms;
    conn.session_mesh_page_cache.expires_at_ms = -1;
    try fixture.dispatch(fixture.owner, command);
    try expectContains(conn.send_buf[0..conn.send_len], "STALE_LIST");
    conn.session_mesh_page_cache.expires_at_ms = expires;
    resetTestSendQ(conn);
    server_mod.test_session_mesh_nonce_override = @splat(0);
    try fixture.dispatch(fixture.owner, "SESSION LIST MESH");
    server_mod.test_session_mesh_nonce_override = null;
    try std.testing.expectEqualSlices(u8, initial_payload, conn.session_mesh_page_cache.payload);
    try expectContains(conn.send_buf[0..conn.send_len], "TEMPORARILY_UNAVAILABLE");
    resetTestSendQ(conn);
    server_mod.test_session_mesh_nonce_override = nonce;
    defer server_mod.test_session_mesh_nonce_override = null;
    try fixture.dispatch(fixture.owner, "SESSION LIST MESH");
    server_mod.test_session_mesh_nonce_override = null;
    try std.testing.expect(session_sid.eql(nonce, conn.session_mesh_page_cache.next_nonce.?));
    try std.testing.expectEqualSlices(u8, initial_payload, conn.session_mesh_page_cache.payload);
    try expectContains(conn.send_buf[0..conn.send_len], "TEMPORARILY_UNAVAILABLE");
    resetTestSendQ(conn);
    try fixture.dispatch(fixture.owner, command);
    const last = try daemonOutputQueued(std.testing.allocator, conn);
    defer std.testing.allocator.free(last);
    try std.testing.expectEqual(@as(usize, 8), std.mem.count(u8, last, "SESSION MESH group="));
    try expectContains(last, "rows=8 complete=1 cursor=none observed_at=");
    const final_payload = try std.testing.allocator.dupe(u8, conn.session_mesh_page_cache.payload);
    defer std.testing.allocator.free(final_payload);
    resetTestSendQ(conn);
    try fixture.dispatch(fixture.owner, command);
    const replay = try daemonOutputQueued(std.testing.allocator, conn);
    defer std.testing.allocator.free(replay);
    try std.testing.expectEqualSlices(u8, last, replay);
    try std.testing.expectEqualSlices(u8, final_payload, conn.session_mesh_page_cache.payload);
    resetTestSendQ(conn);
    try fixture.publish(40, 1);
    try fixture.dispatch(fixture.owner, command);
    try expectContains(conn.send_buf[0..conn.send_len], "STALE_LIST");
    try std.testing.expectEqualSlices(u8, final_payload, conn.session_mesh_page_cache.payload);
}

test "session attachment revoke: one listed device is fenced or closed while sibling attachments stay live" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var fixture: SessionMeshPagingFixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const server = fixture.server;
    const conn = server.connFor(fixture.owner).?;
    const remote_token = SessionMeshPagingFixture.token;
    const group = session_sid.formatSid(session_sid.deriveGroup(remote_token));

    // Remote-held device: the requester fences the exact pair and refuses a
    // bare-token rejoin locally, then retains one signed SAR1 for its peers.
    var command_buf: [160]u8 = undefined;
    const target_hex = std.fmt.bytesToHex(@as([16]u8, @splat(3)), .lower);
    resetTestSendQ(conn);
    try fixture.dispatch(fixture.owner, try std.fmt.bufPrint(&command_buf, "SESSION REVOKE group={s} attachment={s}", .{ group, target_hex }));
    try expectContains(conn.send_buf[0..conn.send_len], "SESSION REVOKE SENT scope=attachment attachment=");
    try std.testing.expect(server.sessionAttachmentFenced(remote_token, @splat(3)));
    try std.testing.expect(!server.sessionAttachmentFenced(remote_token, @splat(4)));
    try std.testing.expect(server.sessionAttachmentFenced(remote_token, null));
    try std.testing.expect(server.session_replica_store.groupRevokeForToken(remote_token) == null);
    const state = server.session_attachment_revoke_state.?;
    var retained: usize = 0;
    const now: i64 = server.sessionAttachmentRevokeNow();
    for (0..session_attachment_revoke.Retained.capacity) |i| retained += @intFromBool(state.retained.liveAt(i, now) != null);
    try std.testing.expectEqual(@as(usize, 1), retained);
    // An id that no listed row carries changes nothing.
    const absent_hex = std.fmt.bytesToHex(@as([16]u8, @splat(0x77)), .lower);
    resetTestSendQ(conn);
    try fixture.dispatch(fixture.owner, try std.fmt.bufPrint(&command_buf, "SESSION REVOKE group={s} attachment={s}", .{ group, absent_hex }));
    try expectContains(conn.send_buf[0..conn.send_len], "NO_SUCH_SESSION");
    try std.testing.expect(!server.sessionAttachmentFenced(remote_token, @splat(0x77)));

    // Locally held devices: a peer's signed SAR1 closes exactly the named
    // attachment, and its retry is an idempotent duplicate.
    const dev_a = try addTestLocalClient(server, "DevA", "alice");
    const dev_b = try addTestLocalClient(server, "DevB", "alice");
    try assignTestSessionAttachment(server, "alice", dev_a, 0xd1);
    try assignTestSessionAttachment(server, "alice", dev_b, 0xd2);
    const a_cid = monitorIdFromClient(dev_a);
    const b_cid = monitorIdFromClient(dev_b);
    const local_token = server.sessions.resumeHandleForClient("alice", a_cid).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("alice", b_cid, local_token));
    // Same-token siblings render one shared identity (see SESSION DROP sid).
    server.world.unregisterNick(worldIdFromClient(dev_b));
    try server.connFor(dev_b).?.session.setNick("DevA");
    const wire = try session_attachment_revoke.encodeRequest(std.testing.allocator, .{
        .account = "ALICE",
        .token = local_token,
        .attachment_id = @splat(0xd1),
        .target_origin = server.config.node_id,
        .requester_node = fixture.remote.shortId(),
        .requester_sequence = 1,
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
    }, &fixture.remote.sign_kp);
    defer std.testing.allocator.free(wire);
    server.acceptSessionAttachmentRevoke(wire, fixture.remote.shortId());
    try std.testing.expect(!server.sessions.containsClient("alice", a_cid));
    try std.testing.expect(server.sessions.containsClient("alice", b_cid));
    try std.testing.expect(server.sessions.containsClient("alice", monitorIdFromClient(fixture.owner)));
    try std.testing.expect(server.sessionAttachmentFenced(local_token, @splat(0xd1)));
    try std.testing.expect(!server.sessionAttachmentFenced(local_token, @splat(0xd2)));
    server.acceptSessionAttachmentRevoke(wire, fixture.remote.shortId());
    try std.testing.expect(server.sessions.containsClient("alice", b_cid));

    // A request this node signed never acts on its own echo, and an
    // untrusted signer is ignored before any table changes.
    var stranger = try node_identity.fromSeed(@splat(0xB9), "inventory-page");
    defer stranger.deinit();
    const forged = try session_attachment_revoke.encodeRequest(std.testing.allocator, .{
        .account = "alice",
        .token = local_token,
        .attachment_id = @splat(0xd2),
        .target_origin = server.config.node_id,
        .requester_node = stranger.shortId(),
        .requester_sequence = 1,
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
    }, &stranger.sign_kp);
    defer std.testing.allocator.free(forged);
    server.acceptSessionAttachmentRevoke(forged, stranger.shortId());
    try std.testing.expect(server.sessions.containsClient("alice", b_cid));
    try std.testing.expect(!server.sessionAttachmentFenced(local_token, @splat(0xd2)));

    // A device held here is closed through the local DROP path and its fence
    // is still offered mesh-wide (target = this node), so the closed holder
    // cannot rejoin elsewhere with the shared bearer token.
    server.connFor(dev_b).?.session.registration.registered = true;
    try std.testing.expect(server.publishCurrentSessionReplicaToken(local_token));
    const local_group = session_sid.formatSid(session_sid.deriveGroup(local_token));
    const dev_b_hex = std.fmt.bytesToHex(@as([16]u8, @splat(0xd2)), .lower);
    resetTestSendQ(conn);
    try fixture.dispatch(fixture.owner, try std.fmt.bufPrint(&command_buf, "SESSION REVOKE group={s} attachment={s}", .{ local_group, dev_b_hex }));
    try expectContains(conn.send_buf[0..conn.send_len], "SESSION REVOKE OK scope=attachment");
    try std.testing.expect(!server.sessions.containsClient("alice", b_cid));
    try std.testing.expect(server.sessions.containsClient("alice", monitorIdFromClient(fixture.owner)));
    try std.testing.expect(server.sessionAttachmentFenced(local_token, null));
    retained = 0;
    var local_published = false;
    for (0..session_attachment_revoke.Retained.capacity) |i| {
        const retained_wire = state.retained.liveAt(i, now) orelse continue;
        const decoded = try session_attachment_revoke.decodeRequest(retained_wire);
        if (std.mem.eql(u8, &decoded.request.attachment_id, &@as([16]u8, @splat(0xd2)))) {
            try std.testing.expectEqualSlices(u8, &local_token, &decoded.request.token);
            try std.testing.expectEqual(server.config.node_id, decoded.request.target_origin);
            try std.testing.expectEqual(server.config.node_id, decoded.request.requester_node);
            local_published = true;
        }
        retained += 1;
    }
    // The remote-target request, the relayed peer request, and this one.
    try std.testing.expect(local_published);
    try std.testing.expectEqual(@as(usize, 3), retained);
}

test "inventory paging: labeled lost reply uses current label and WS custody owns the complete page" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var fixture: SessionMeshPagingFixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const conn = fixture.server.connFor(fixture.owner).?;
    conn.session.addCap(.labeled_response);
    try fixture.dispatch(fixture.owner, "@label=first-page SESSION LIST MESH");
    const nonce = conn.session_mesh_page_cache.next_nonce.?;
    const first = try daemonOutputQueued(std.testing.allocator, conn);
    defer std.testing.allocator.free(first);
    try expectContains(first, "label=first-page");
    try std.testing.expect(std.mem.indexOf(u8, conn.session_mesh_page_cache.payload, "label=") == null);
    resetTestSendQ(conn);
    var command: [160]u8 = undefined;
    try fixture.dispatch(fixture.owner, try std.fmt.bufPrint(&command, "@label=next-page SESSION LIST MESH cursor={s}", .{session_sid.formatSid(nonce)}));
    const payload = try std.testing.allocator.dupe(u8, conn.session_mesh_page_cache.payload);
    defer std.testing.allocator.free(payload);
    resetTestSendQ(conn);
    try fixture.dispatch(fixture.owner, try std.fmt.bufPrint(&command, "@label=lost-page-retry SESSION LIST MESH cursor={s}", .{session_sid.formatSid(nonce)}));
    const replay = try daemonOutputQueued(std.testing.allocator, conn);
    defer std.testing.allocator.free(replay);
    try expectContains(replay, "label=lost-page-retry");
    try std.testing.expect(std.mem.indexOf(u8, replay, "label=next-page") == null);
    try std.testing.expectEqualSlices(u8, payload, conn.session_mesh_page_cache.payload);
    resetTestSendQ(conn);
    const ws = try std.testing.allocator.create(WsState);
    ws.* = .{ .phase = .open };
    conn.ws = ws;
    try fixture.dispatch(fixture.owner, "SESSION LIST MESH");
    const framed = try daemonOutputQueued(std.testing.allocator, conn);
    defer std.testing.allocator.free(framed);
    const text = try decodeMediaWsForTest(framed);
    defer std.testing.allocator.free(text);
    try std.testing.expectEqual(@as(usize, 32), std.mem.count(u8, text, "SESSION MESH group="));
    try expectContains(text, "rows=32 complete=0");
    try std.testing.expect(conn.session_mesh_page_cache.next_nonce != null);
}

test "inventory paging: all allocation failures and exact SendQ boundary preserve the previous cursor" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var fixture: SessionMeshPagingFixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const server = fixture.server;
    const conn = server.connFor(fixture.owner).?;
    try fixture.dispatch(fixture.owner, "SESSION LIST MESH");
    const nonce = conn.session_mesh_page_cache.next_nonce.?;
    const before = try allocator.dupe(u8, conn.session_mesh_page_cache.payload);
    defer allocator.free(before);
    var command_buffer: [128]u8 = undefined;
    const command = try SessionMeshPagingFixture.nextCommand(nonce, &command_buffer);
    resetTestSendQ(conn);
    conn.send_overflow.clearAndFree(allocator);
    var fail_index: usize = 0;
    var last_length: usize = 0;
    while (true) : (fail_index += 1) {
        if (fail_index > 256) return error.TestUnexpectedResult;
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index });
        @memset(&conn.send_buf, 'q');
        conn.send_len = conn.send_buf.len;
        server.allocator = failing.allocator();
        conn.overflow_allocator = failing.allocator();
        const result = fixture.dispatch(fixture.owner, command);
        server.allocator = allocator;
        conn.overflow_allocator = allocator;
        defer {
            server.allocator = allocator;
            conn.overflow_allocator = allocator;
        }
        if (result) |_| {} else |err| switch (err) {
            error.OutputTooSmall, error.OutOfMemory => {},
            else => return err,
        }
        try std.testing.expect(!conn.closing and !conn.delivery_gap.load(.acquire));
        try std.testing.expect(std.mem.allEqual(u8, &conn.send_buf, 'q'));
        if (failing.has_induced_failure) {
            try std.testing.expect(session_sid.eql(nonce, conn.session_mesh_page_cache.next_nonce.?));
            try std.testing.expectEqualSlices(u8, before, conn.session_mesh_page_cache.payload);
            try std.testing.expect(std.mem.indexOf(u8, conn.send_overflow.items, "SESSION MESH group=") == null);
        } else {
            try result;
            try std.testing.expect(conn.session_mesh_page_cache.next_nonce == null);
            try std.testing.expectEqual(@as(usize, 8), std.mem.count(u8, conn.session_mesh_page_cache.payload, "SESSION MESH group="));
            last_length = conn.session_mesh_page_cache.payload.len;
            // The successful cache owns allocations made through this exact
            // failing wrapper, whose lifetime ends at the iteration boundary.
            conn.session_mesh_page_cache.reset();
        }
        conn.send_overflow.clearAndFree(failing.allocator());
        resetTestSendQ(conn);
        if (!failing.has_induced_failure) break;
    }
    try std.testing.expect(fail_index > 0);
    std.debug.print("inventory paging allocation sweep: {d} injected indices then one clean commit\n", .{fail_index});
    try fixture.dispatch(fixture.owner, "SESSION LIST MESH");
    const next = conn.session_mesh_page_cache.next_nonce.?;
    const prior = try allocator.dupe(u8, conn.session_mesh_page_cache.payload);
    defer allocator.free(prior);
    const next_command = try SessionMeshPagingFixture.nextCommand(next, &command_buffer);
    resetTestSendQ(conn);
    const old_cap = conn.sendq_cap;
    defer conn.sendq_cap = old_cap;
    conn.sendq_cap = last_length - 1;
    try fixture.dispatch(fixture.owner, next_command);
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);
    try std.testing.expect(session_sid.eql(next, conn.session_mesh_page_cache.next_nonce.?));
    try std.testing.expectEqualSlices(u8, prior, conn.session_mesh_page_cache.payload);
    conn.sendq_cap = last_length;
    try fixture.dispatch(fixture.owner, next_command);
    try std.testing.expectEqual(last_length, @as(usize, @intCast(connSendBacklog(conn))));
    try std.testing.expect(conn.session_mesh_page_cache.next_nonce == null);
}

test "retired fence required pins refuse daemon startup without the durable account owner" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const grants = [_]session_group_retired_policy.Grant{.{ .group_key = @splat(1), .issuer_key = @splat(2), .fact_digest = @splat(3) }};
    try std.testing.expectError(error.MissingRetiredFenceStore, Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .retired_session_group_fences = &grants,
    }));
}

test "retired fence daemon cold restore admits only exact facts and never retired ACK authority" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var database = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "retired-daemon.wal");
    defer database.deinit();
    var services = services_mod.Services.init(&database, null);
    var current_identity = try node_identity.fromSeed(@splat(0xE1), "retired-daemon");
    defer current_identity.deinit();
    var retired_identity = try node_identity.fromSeed(@splat(0xE2), "retired-daemon");
    defer retired_identity.deinit();
    var active_peer_identity = try node_identity.fromSeed(@splat(0xE3), "retired-daemon");
    defer active_peer_identity.deinit();
    const now: i64 = @max(@as(i64, 0), platform.realtimeMillis());
    const token: session_replica_v2.Token = @splat(0xA8);
    const revision = session_replica_v2.Revision{ .epoch = @intCast(now), .sequence = @as(u64, @intCast(now)) << 16, .origin_node = retired_identity.shortId() };
    const wire = try session_replica_v2.encodeOffer(allocator, .{ .operation = .group_revoke, .token = token, .account = "alice", .revision = revision, .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &retired_identity.sign_kp);
    defer allocator.free(wire);
    try session_group_durable.persist(&database, wire);
    const grants = [_]session_group_retired_policy.Grant{.{ .group_key = session_group_durable.groupKeyFor(token), .issuer_key = retired_identity.sign_kp.public_key, .fact_digest = session_group_durable.factDigest(wire) }};
    const local_hex = std.fmt.bytesToHex(current_identity.sign_kp.public_key, .lower);
    const active_peer_hex = std.fmt.bytesToHex(active_peer_identity.sign_kp.public_key, .lower);
    const config = Config{ .host = "127.0.0.1", .port = 0, .node_id = current_identity.shortId(), .node_identity = &current_identity, .crypto_io = std.testing.io, .account_services = &services, .require_secured = true, .relay_v2_activation_epoch = 1, .mesh_trust_roots = &.{&active_peer_hex}, .relay_v2_roster = &.{ &local_hex, &active_peer_hex }, .retired_session_group_fences = &grants };
    const server = try createTestServer(allocator, config);
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.session_replica_store.groupRevokeForToken(token) != null);
    const trust = server.sessionGroupTrustContext();
    try std.testing.expect(!SessionGroupTrustContext.allows(&trust, retired_identity.sign_kp.public_key, retired_identity.shortId()));
    try server.installSessionGroupFence(try session_replica_v2.decodeOffer(wire), wire, now);
    const ack = try session_replica_v2.encodeAck(allocator, .{ .status = .current_ready, .token = token, .offered_revision = revision, .observed_revision = revision, .ack_node = retired_identity.shortId(), .issued_at_ms = now, .expires_at_ms = now + 60_000, .membership_epoch = 1, .roster_digest = server.relay_v2_activation_state.roster_digest }, &retired_identity.sign_kp);
    defer allocator.free(ack);
    const receipts_before = server.session_group_receipts;
    server.acceptSessionGroupReceipt(ack, now, null);
    try std.testing.expectEqualDeep(receipts_before, server.session_group_receipts);
    const other = try session_replica_v2.encodeOffer(allocator, .{ .operation = .group_revoke, .token = @splat(0xA9), .account = "alice", .revision = revision, .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &retired_identity.sign_kp);
    defer allocator.free(other);
    try std.testing.expectError(error.UntrustedOrigin, server.installSessionGroupFence(try session_replica_v2.decodeOffer(other), other, now));
    try std.testing.expect(server.session_replica_store.groupRevokeForToken(@splat(0xA9)) == null);
    var wrong_grants = grants;
    wrong_grants[0].fact_digest[0] ^= 1;
    var wrong_config = config;
    wrong_config.retired_session_group_fences = &wrong_grants;
    try std.testing.expectError(error.UntrustedOrigin, Server.init(allocator, wrong_config));
}

// Transport fixture: starts with an UNESTABLISHED real secured handshake and
// obtains semantic admission only through driveS2sSecured. Captured SendQ bytes
// replace the socket backend, not authentication or protocol state. This is an
// authenticated transport proof, not a native TCP/Helix-exec acceptance claim.
const OfferMemoTransportFixtureForTest = struct {
    server: *Server = undefined,
    pair: *SessionReplayTestPair = undefined,
    clock: *reactor_mod.SimReactor = undefined,
    peer: client_model.ClientId = undefined,
    prior: ?*Reactor = null,
    a_hex: [64]u8 = undefined,
    b_hex: [64]u8 = undefined,
    trust: [1][]const u8 = undefined,
    roster: [2][]const u8 = undefined,

    fn create() !*@This() {
        const a = std.testing.allocator;
        const f = try a.create(@This());
        errdefer a.destroy(f);
        f.* = .{ .prior = server_mod.current_reactor };
        errdefer server_mod.current_reactor = f.prior;
        f.clock = try a.create(reactor_mod.SimReactor);
        errdefer a.destroy(f.clock);
        f.clock.* = reactor_mod.SimReactor.init(100);
        f.pair = try a.create(SessionReplayTestPair);
        errdefer a.destroy(f.pair);
        f.pair.* = try SessionReplayTestPair.initUnpumpedWithSeedsNamesAndGroup(a, 0x31, 0x32, "replay-a.test", "replay-b.test", false);
        f.pair.rebindIdentities();
        errdefer f.pair.deinit();
        f.a_hex = std.fmt.bytesToHex(f.pair.ida.sign_kp.public_key, .lower);
        f.b_hex = std.fmt.bytesToHex(f.pair.idb.sign_kp.public_key, .lower);
        f.trust = .{&f.b_hex};
        f.roster = .{ &f.a_hex, &f.b_hex };
        f.server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .server_name = "replay-a.test", .max_clients = 16, .node_identity = &f.pair.ida, .node_id = f.pair.ida.shortId(), .crypto_io = std.testing.io, .reactor = f.clock.reactor(), .require_secured = true, .mesh_pass = "session-replay-secret", .mesh_trust_roots = &f.trust, .relay_v2_activation_epoch = 1, .relay_v2_roster = &f.roster });
        errdefer {
            f.server.deinit();
            a.destroy(f.server);
            server_mod.current_reactor = f.prior;
        }
        server_mod.current_reactor = &f.server.reactors[0];
        f.server.pending_migrations = session_migrate.PendingMigrations.init(a);
        f.peer = try f.server.rx().clients.alloc(ConnState.init(-1));
        const conn = f.server.connFor(f.peer).?;
        conn.token = try tokenFromId(f.peer);
        conn.overflow_allocator = a;
        conn.test_sendq_capture = true;
        conn.s2s_initiator = true;
        const owned = try a.create(secured_s2s_link.SecuredLink);
        var owned_transferred = false;
        errdefer if (!owned_transferred) a.destroy(owned);
        const empty = try secured_s2s_link.SecuredLink.init(.{ .allocator = a, .role = .initiator, .identity = &f.pair.ida, .local_prekey = f.pair.a.local_prekey, .cfg = f.pair.a.cfg, .rng = std.testing.io, .server_name = "retired-memo-handle.test" });
        owned.* = f.pair.a;
        f.pair.a = empty;
        SessionReplayTestPair.rebindLinkIdentity(owned, &f.pair.ida);
        conn.s2s_secured = owned;
        owned_transferred = true;
        owned.setLocalNickResolver(f.server.localNickResolver());
        owned.setResidenceVerifier(f.server.residenceVerifier());
        owned.setSessionTokenResolver(f.server.sessionTokenResolver());
        owned.setSessionTokenNickAuthorizer(f.server.sessionTokenNickAuthorizer());
        owned.setMembershipIdentityPreparer(f.server.remoteMembershipIdentityPreparerFor(conn, owned));
        try std.testing.expect(!owned.established());
        try std.testing.expect(conn.s2s_semantic_admission == null);
        try f.pump();
        try std.testing.expect(owned.established() and f.pair.b.established());
        try std.testing.expect(conn.s2s_semantic_admission != null);
        try std.testing.expect(owned.peerShortId().? == f.pair.idb.shortId());
        try std.testing.expectEqual(@as(usize, 0), f.server.session_offer_signature_memo.test_signature_checks);
        return f;
    }

    fn pump(f: *@This()) !void {
        const a = std.testing.allocator;
        server_mod.current_reactor = &f.server.reactors[0];
        const conn = f.server.connFor(f.peer).?;
        const link = conn.s2s_secured.?;
        for (0..64) |round| {
            var outgoing: std.ArrayList(u8) = .empty;
            defer outgoing.deinit(a);
            try outgoing.appendSlice(a, link.outbound());
            link.clearOutbound();
            const queued = try copyTestSendQ(a, conn);
            defer a.free(queued);
            try outgoing.appendSlice(a, queued);
            resetTestSendQ(conn);
            if (outgoing.items.len != 0) try f.pair.b.feed(outgoing.items, @intCast(round + 101));
            const incoming = try a.dupe(u8, f.pair.b.outbound());
            defer a.free(incoming);
            f.pair.b.clearOutbound();
            if (incoming.len != 0) {
                f.server.world.lockWrite();
                f.server.driveS2sSecured(conn, link, incoming);
                f.server.world.unlockWrite();
            }
            if (conn.closing) return error.MeshPeerClosed;
            if (outgoing.items.len == 0 and incoming.len == 0) return;
        }
        return error.TestUnexpectedResult;
    }

    fn send(f: *@This(), kind: s2s_link.SessionReplicaKind, wire: []const u8) !void {
        try f.pair.b.sendSessionReplica(kind, wire);
        try f.pump();
    }

    fn offer(f: *@This(), key: *const sign_mod.KeyPair, token: session_replica_v2.Token, operation: session_replica_v2.OfferOperation, sequence: u64) ![]u8 {
        _ = f;
        const snapshot = try (migration_relay.Snapshot{ .nick = "MemoSubject", .account = "alice", .username = "alice", .host = "hidden.invalid", .realname = "Memo transport control", .umodes = "+i", .channels = &.{} }).encode(std.testing.allocator);
        defer std.testing.allocator.free(snapshot);
        return session_replica_v2.encodeOffer(std.testing.allocator, .{ .operation = operation, .token = token, .account = if (operation == .upsert) "alice" else "", .nick = if (operation == .upsert) "MemoSubject" else "", .snapshot = if (operation == .upsert) snapshot else "", .revision = .{ .epoch = 100, .sequence = sequence, .origin_node = node_short_id.shortId(node_identity.nodeIdFromPublicKey(key.public_key)) }, .issued_at_ms = 100, .expires_at_ms = 1100 }, key);
    }

    fn destroy(f: *@This()) void {
        const a = std.testing.allocator;
        server_mod.current_reactor = &f.server.reactors[0];
        f.server.deinit();
        a.destroy(f.server);
        f.pair.deinit();
        a.destroy(f.pair);
        a.destroy(f.clock);
        server_mod.current_reactor = f.prior;
        a.destroy(f);
    }
};

test "T05 OFFER memo authenticated transport reuses exact signature but retains tombstone checks" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const f = try OfferMemoTransportFixtureForTest.create();
    defer f.destroy();
    const token: session_replica_v2.Token = @splat(0xA1);
    const wire = try f.offer(&f.pair.idb.sign_kp, token, .upsert, (@as(u64, 100) << 16) + 1);
    defer a.free(wire);
    try f.send(.offer, wire);
    try std.testing.expectEqual(@as(usize, 1), f.server.session_offer_signature_memo.test_signature_checks);
    try std.testing.expectEqualSlices(u8, wire, f.server.sessionReplicaTrustedOrigin(token, f.pair.idb.shortId()).?.wire);
    for (0..3) |_| try f.send(.offer, wire);
    try std.testing.expectEqual(@as(usize, 1), f.server.session_offer_signature_memo.test_signature_checks);
    try std.testing.expectEqualSlices(u8, wire, f.server.sessionReplicaTrustedOrigin(token, f.pair.idb.shortId()).?.wire);
    const revoke = try f.offer(&f.pair.idb.sign_kp, token, .remove, (@as(u64, 100) << 16) + 2);
    defer a.free(revoke);
    try f.send(.revoke, revoke);
    try f.send(.offer, wire);
    try std.testing.expect(f.server.session_replica_store.getTombstone(token) != null);
    try std.testing.expect(f.server.sessionReplicaTrustedOrigin(token, f.pair.idb.shortId()) == null);
    try std.testing.expectEqual(@as(usize, 1), f.server.session_offer_signature_memo.test_signature_checks);
}

test "T05 OFFER memo warm admission rechecks issuer cohort current transport and expiry" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const f = try OfferMemoTransportFixtureForTest.create();
    defer f.destroy();
    const token: session_replica_v2.Token = @splat(0xA2);
    const wire = try f.offer(&f.pair.idb.sign_kp, token, .upsert, (@as(u64, 100) << 16) + 1);
    defer a.free(wire);
    try f.send(.offer, wire);
    const roots = f.server.session_group_roster_keys;
    f.server.session_group_roster_keys = &.{};
    defer f.server.session_group_roster_keys = roots;
    try f.send(.offer, wire);
    try std.testing.expectEqual(@as(usize, 1), f.server.session_offer_signature_memo.test_signature_checks);
    try std.testing.expect(!f.server.sessionReplicaIssuerAllowed(f.pair.idb.sign_kp.public_key, f.pair.idb.shortId()));
    f.server.session_group_roster_keys = roots;
    var retired = try node_identity.fromSeed(@splat(0x33), "session-replay-test");
    defer retired.deinit();
    const outside = try f.offer(&retired.sign_kp, @splat(0xA3), .upsert, (@as(u64, 100) << 16) + 2);
    defer a.free(outside);
    try f.send(.offer, outside);
    try std.testing.expect(f.server.session_replica_store.getOrigin(@splat(0xA3), retired.shortId()) == null);
    try std.testing.expectEqual(@as(usize, 1), f.server.session_offer_signature_memo.test_signature_checks);
    // Commit a new normalized epoch using the exact production validator,
    // while the same issuer remains a member. The old signature hint must miss.
    var config = f.server.config;
    config.relay_v2_activation_epoch = 2;
    f.server.relay_v2_activation_state = try computeRelayV2ActivationState(a, config, f.server.mesh_trusted_node_keys);
    try f.send(.offer, wire);
    try std.testing.expectEqual(@as(usize, 2), f.server.session_offer_signature_memo.test_signature_checks);
    const retired_hex = std.fmt.bytesToHex(retired.sign_kp.public_key, .lower);
    config.relay_v2_roster = &.{ &f.a_hex, &f.b_hex, &retired_hex };
    const changed_roster = try computeRelayV2ActivationState(a, config, f.server.mesh_trusted_node_keys);
    try std.testing.expect(!std.mem.eql(u8, &changed_roster.roster_digest, &f.server.relay_v2_activation_state.roster_digest));
    f.server.relay_v2_activation_state = changed_roster;
    try f.send(.offer, wire);
    try std.testing.expectEqual(@as(usize, 3), f.server.session_offer_signature_memo.test_signature_checks);
    f.clock.advance(1001);
    try f.send(.offer, wire);
    try std.testing.expectEqual(@as(usize, 4), f.server.session_offer_signature_memo.test_signature_checks);
    try std.testing.expect(f.server.sessionReplicaTrustedLiveIdentity(token, 1101) == null);
    // A terminal old transport cannot spend a warmed memo entry. No state is
    // reset to manufacture progress; the fixture tears this owner down normally.
    f.server.connFor(f.peer).?.closing = true;
    try std.testing.expectError(error.MeshPeerClosed, f.send(.offer, wire));
    try std.testing.expectEqual(@as(usize, 4), f.server.session_offer_signature_memo.test_signature_checks);
}

test "T05 OFFER memo stays cold across checkpoint restoration and lifecycle wipe" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const f = try OfferMemoTransportFixtureForTest.create();
    defer f.destroy();
    const token: session_replica_v2.Token = @splat(0xA4);
    const wire = try f.offer(&f.pair.idb.sign_kp, token, .upsert, (@as(u64, 100) << 16) + 1);
    defer a.free(wire);
    try f.send(.offer, wire);
    const checkpoint = try f.server.session_replica_store.encodeUpgradeCheckpoint(a, 100);
    defer a.free(checkpoint);
    const cold = try OfferMemoTransportFixtureForTest.create();
    defer cold.destroy();
    try cold.server.session_replica_store.replaceFromUpgradeCheckpoint(checkpoint, 100);
    try std.testing.expectEqual(@as(usize, 0), cold.server.session_offer_signature_memo.test_signature_checks);
    try cold.send(.offer, wire);
    try std.testing.expectEqual(@as(usize, 1), cold.server.session_offer_signature_memo.test_signature_checks);
    const before_wipe = try cold.server.session_replica_store.encodeUpgradeCheckpoint(a, 100);
    defer a.free(before_wipe);
    cold.server.session_offer_signature_memo.deinit();
    try std.testing.expectEqual(@as(i64, -1), cold.server.session_offer_signature_memo.last_now_ms);
    try std.testing.expectEqual(@as(usize, 0), cold.server.session_offer_signature_memo.test_signature_checks);
    for (cold.server.session_offer_signature_memo.slots) |slot| {
        try std.testing.expect(!slot.valid and slot.len == 0 and slot.expires_ms == 0);
        try std.testing.expect(std.mem.allEqual(u8, &slot.transcript, 0));
        try std.testing.expect(std.mem.allEqual(u8, &slot.signer, 0));
        try std.testing.expect(std.mem.allEqual(u8, &slot.signature, 0));
        try std.testing.expect(std.mem.allEqual(u8, &slot.authority.roster_digest, 0));
    }
    const after = try cold.server.session_replica_store.encodeUpgradeCheckpoint(a, 100);
    defer a.free(after);
    try std.testing.expectEqualSlices(u8, before_wipe, after);
    try cold.send(.offer, wire);
    try std.testing.expectEqual(@as(usize, 1), cold.server.session_offer_signature_memo.test_signature_checks);
}

test "replica issuer cohort: active secured relay cannot promote a retired signer into resume authority" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.initWithSeedsNamesAndGroup(allocator, 0x31, 0x32, "replay-a.test", "replay-b.test", true);
    defer pair.deinit();
    try std.testing.expect(pair.a.supportsSessionGroupV4() and pair.b.supportsSessionGroupV4());
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    var retired = try node_identity.fromSeed(@splat(0x33), "session-replay-test");
    defer retired.deinit();
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var database = try services_mod.OroStore.open(allocator, std.testing.io, temporary.dir, "issuer-cohort.wal");
    defer database.deinit();
    var services = services_mod.Services.init(&database, null);
    const now: i64 = @max(@as(i64, 0), platform.realtimeMillis());
    const denied_token: session_replica_v2.Token = @splat(0xC0);
    const retired_token: session_replica_v2.Token = @splat(0xC1);
    const active_token: session_replica_v2.Token = @splat(0xC2);
    const terminal = try session_replica_v2.encodeOffer(allocator, .{ .operation = .group_revoke, .token = denied_token, .account = "alice", .revision = .{ .epoch = @intCast(now), .sequence = @as(u64, @intCast(now)) << 16, .origin_node = retired.shortId() }, .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &retired.sign_kp);
    defer allocator.free(terminal);
    try session_group_durable.persist(&database, terminal);
    const grants = [_]session_group_retired_policy.Grant{.{ .group_key = session_group_durable.groupKeyFor(denied_token), .issuer_key = retired.sign_kp.public_key, .fact_digest = session_group_durable.factDigest(terminal) }};
    const a_hex = std.fmt.bytesToHex(pair.ida.sign_kp.public_key, .lower);
    const b_hex = std.fmt.bytesToHex(pair.idb.sign_kp.public_key, .lower);
    const config = Config{ .host = "127.0.0.1", .port = 0, .node_id = pair.ida.shortId(), .node_identity = &pair.ida, .crypto_io = std.testing.io, .account_services = &services, .require_secured = true, .mesh_pass = "session-replay-secret", .mesh_trust_roots = &.{&b_hex}, .relay_v2_activation_epoch = 1, .relay_v2_roster = &.{ &a_hex, &b_hex }, .retired_session_group_fences = &grants };
    const server = try createTestServer(allocator, config);
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.pending_migrations = session_migrate.PendingMigrations.init(allocator);
    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer = server.connFor(peer_id).?;
    peer.token = try tokenFromId(peer_id);
    peer.overflow_allocator = allocator;
    peer.test_sendq_capture = true;
    peer.s2s_secured = &pair.a;
    defer peer.s2s_secured = null;
    const claimant_id = try addTestLocalClient(server, "Applicant", null);
    const claimant = server.connFor(claimant_id).?;
    claimant.session.loginAs("alice");
    claimant.session.registration.registered = true;
    claimant.sasl_external_authenticated = true;
    claimant.test_sendq_capture = true;
    const Relay = struct {
        fn send(owner: *Server, socket: *ConnState, links: *SessionReplayTestPair, kind: s2s_link.SessionReplicaKind, wire: []const u8) !bool {
            try links.b.sendSessionReplica(kind, wire);
            const ciphertext = try std.testing.allocator.dupe(u8, links.b.outbound());
            defer std.testing.allocator.free(ciphertext);
            links.b.clearOutbound();
            try links.a.feed(ciphertext, 100);
            return owner.drainSessionReplicaV2(socket, &links.a);
        }
        fn offer(key: *const sign_mod.KeyPair, token: session_replica_v2.Token, issuer: u64, clock: i64, sequence: u64, nick: []const u8, current: bool) ![]u8 {
            const snapshot = try (migration_relay.Snapshot{ .nick = nick, .account = "alice", .username = "alice", .host = "hidden.invalid", .realname = "Signed cohort control", .umodes = "+i", .channels = &.{"#issuer-control"} }).encode(std.testing.allocator);
            defer std.testing.allocator.free(snapshot);
            return session_replica_v2.encodeOffer(std.testing.allocator, .{ .operation = if (current) .inventory_upsert else .upsert, .resume_eligible = if (current) true else null, .token = token, .account = "alice", .nick = nick, .snapshot = snapshot, .revision = .{ .epoch = @intCast(clock), .sequence = sequence, .origin_node = issuer }, .issued_at_ms = clock, .expires_at_ms = clock + 60_000 }, key);
        }
    };
    const baseline = try server.session_replica_store.encodeUpgradeCheckpoint(allocator, now);
    defer allocator.free(baseline);
    const bad_legacy = try Relay.offer(&retired.sign_kp, retired_token, retired.shortId(), now, (@as(u64, @intCast(now)) << 16) + 1, "RetiredEscape", false);
    defer allocator.free(bad_legacy);
    const bad_current = try Relay.offer(&retired.sign_kp, retired_token, retired.shortId(), now, (@as(u64, @intCast(now)) << 16) + 2, "RetiredEscape", true);
    defer allocator.free(bad_current);
    server.session_group_restart_required = true;
    try std.testing.expect(!try Relay.send(server, peer, &pair, .offer, bad_legacy));
    server.session_group_restart_required = false;
    try std.testing.expect(!try Relay.send(server, peer, &pair, .offer, bad_current));
    const bad_lease = try session_replica_v2.encodeAttachmentLease(allocator, .{ .token = retired_token, .revision = .{ .epoch = @intCast(now), .sequence = (@as(u64, @intCast(now)) << 16) + 3, .origin_node = retired.shortId() }, .issued_at_ms = now, .expires_at_ms = now + 30_000 }, &retired.sign_kp);
    defer allocator.free(bad_lease);
    try std.testing.expect(!try Relay.send(server, peer, &pair, .attachment_lease, bad_lease));
    const after_bad = try server.session_replica_store.encodeUpgradeCheckpoint(allocator, now);
    defer allocator.free(after_bad);
    try std.testing.expectEqualSlices(u8, baseline, after_bad);
    try std.testing.expect(server.pending_migrations.?.getLive(retired_token, now) == null);
    try std.testing.expect(server.world.findNick("RetiredEscape") == null);
    try std.testing.expect(server.externalResumeCandidate(monitorIdFromClient(claimant_id), "alice", "RetiredEscape") == .none);
    const good_legacy = try Relay.offer(&pair.idb.sign_kp, active_token, pair.idb.shortId(), now, (@as(u64, @intCast(now)) << 16) + 4, "EligibleCurrent", false);
    defer allocator.free(good_legacy);
    try std.testing.expect(try Relay.send(server, peer, &pair, .offer, good_legacy));
    try std.testing.expect(server.sessionReplicaTrustedOrigin(active_token, pair.idb.shortId()) != null);
    try std.testing.expect(server.pending_migrations.?.getLive(active_token, now) != null);
    const good_current = try Relay.offer(&pair.idb.sign_kp, active_token, pair.idb.shortId(), now, (@as(u64, @intCast(now)) << 16) + 5, "EligibleCurrent", true);
    defer allocator.free(good_current);
    try std.testing.expect(try Relay.send(server, peer, &pair, .offer, good_current));
    const chosen = server.externalResumeCandidate(monitorIdFromClient(claimant_id), "alice", "EligibleCurrent");
    try std.testing.expect(chosen == .mesh);
    try std.testing.expectEqual(active_token, chosen.mesh);
    try std.testing.expectEqual(LinuxServer.ExternalResumeOutcome.resumed, try server.autoResumeExternalSession(claimant_id, claimant, chosen));
    try std.testing.expect(server.world.isMember("#issuer-control", worldIdFromClient(claimant_id)));
    const current_handle = server.sessions.resumeHandleForClient("alice", monitorIdFromClient(claimant_id)).?;
    try std.testing.expectEqual(active_token, current_handle.token);
    try std.testing.expect(try Relay.send(server, peer, &pair, .revoke, terminal));
    var receipt = false;
    for (server.session_group_receipts) |slot| if (slot) |value| {
        if (value.status == .group_revoked and std.crypto.timing_safe.eql(session_replica_v2.Token, value.token, denied_token)) receipt = true;
    };
    try std.testing.expect(receipt);
    const altered = try session_replica_v2.encodeOffer(allocator, .{ .operation = .group_revoke, .token = denied_token, .account = "alice", .revision = .{ .epoch = @intCast(now), .sequence = (@as(u64, @intCast(now)) << 16) + 6, .origin_node = retired.shortId() }, .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &retired.sign_kp);
    defer allocator.free(altered);
    try std.testing.expect(!try Relay.send(server, peer, &pair, .revoke, altered));
    try std.testing.expectEqualSlices(u8, terminal, server.session_replica_store.groupRevokeForToken(denied_token).?.wire);
    const bad_signed = try session_replica_v2.decodeOffer(bad_current);
    _ = try server.session_replica_store.applySignedOffer(bad_signed, pair.idb.shortId(), now);
    const bad_entry = server.session_replica_store.getOriginInventory(retired_token, retired.shortId()).?;
    try std.testing.expect(!server.stageSessionReplicaV2Entry(retired_token, bad_entry));
    try server.pending_migrations.?.putReplica(.{ .token = retired_token, .account = "alice", .snapshot = bad_signed.offer.snapshot }, server.nowMs(), bad_signed.offer.revision, bad_signed.offer.expires_at_ms);
    try std.testing.expect(server.externalResumeCandidate(monitorIdFromClient(claimant_id), "alice", "RetiredEscape") == .none);
    try std.testing.expectEqual(LinuxServer.ExternalResumeOutcome.blocked, try server.autoResumeExternalSession(claimant_id, claimant, .{ .mesh = retired_token }));
    try std.testing.expectEqual(active_token, server.sessions.resumeHandleForClient("alice", monitorIdFromClient(claimant_id)).?.token);
    try std.testing.expectEqualStrings("EligibleCurrent", claimant.session.displayName());
    try std.testing.expectError(error.UntrustedInheritedSessionIssuer, server.validateInheritedReplicaIssuerTrust(&server.session_replica_store, &server.pending_migrations.?));
    const saved_roots = server.session_group_roster_keys;
    server.session_group_roster_keys = &.{};
    try std.testing.expect(!server.sessionReplicaIssuerAllowed(pair.idb.sign_kp.public_key, pair.idb.shortId()));
    server.session_group_roster_keys = saved_roots;
    const legacy = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io });
    defer {
        legacy.deinit();
        allocator.destroy(legacy);
    }
    try std.testing.expect(legacy.sessionReplicaIssuerAllowed(retired.sign_kp.public_key, retired.shortId()));
}

test "replica issuer cohort: current Helix rejects retired positive and orphan PM before any swap" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var identity = try node_identity.fromSeed(@splat(0xA4), "issuer-adopt");
    defer identity.deinit();
    var active_peer = try node_identity.fromSeed(@splat(0xA5), "issuer-adopt");
    defer active_peer.deinit();
    var retired = try node_identity.fromSeed(@splat(0xA6), "issuer-adopt");
    defer retired.deinit();
    const a_hex = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const b_hex = std.fmt.bytesToHex(active_peer.sign_kp.public_key, .lower);
    const config = Config{ .host = "127.0.0.1", .port = 0, .node_id = identity.shortId(), .node_identity = &identity, .crypto_io = std.testing.io, .require_secured = true, .mesh_trust_roots = &.{&b_hex}, .relay_v2_activation_epoch = 1, .relay_v2_roster = &.{ &a_hex, &b_hex } };
    const Transfer = struct {
        fn run(source: *Server, target: *Server, name: []const u8) !void {
            var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
            defer pieces.deinit(std.testing.allocator);
            var blobs: std.ArrayList([]u8) = .empty;
            defer {
                for (blobs.items) |blob| std.testing.allocator.free(blob);
                blobs.deinit(std.testing.allocator);
            }
            try appendCurrentMandatoryUpgradeStateForTest(source, &pieces, &blobs);
            var prepared = try helix_live.prepare(std.testing.allocator, .{ .epoch = 1, .now_ms = 1, .timeout_ms = 1_000, .arena_name = name, .pieces = pieces.items, .fds = &.{} });
            defer prepared.deinit();
            const duplicate = linux.dup(prepared.runtime.arena.?.fd);
            if (linux.errno(duplicate) != .SUCCESS) return error.TestUnexpectedResult;
            target.config.resume_arena_fd = @intCast(duplicate);
            try target.adoptInheritedSessions();
        }
    };
    const now: i64 = @max(@as(i64, 0), platform.realtimeMillis());
    const token: session_replica_v2.Token = @splat(0xE9);
    const snapshot = try (migration_relay.Snapshot{ .nick = "InheritedCurrent", .account = "alice", .username = "alice", .host = "hidden.invalid", .umodes = "+i", .channels = &.{} }).encode(allocator);
    defer allocator.free(snapshot);
    for (0..3) |variant| {
        const source = try createTestServer(allocator, config);
        defer {
            server_mod.current_reactor = null;
            source.deinit();
            server_mod.current_reactor = null;
            allocator.destroy(source);
        }
        const target = try createTestServer(allocator, config);
        defer {
            server_mod.current_reactor = null;
            target.deinit();
            server_mod.current_reactor = null;
            allocator.destroy(target);
        }
        const signer = if (variant == 0) &active_peer else &retired;
        const wire = try session_replica_v2.encodeOffer(allocator, .{ .operation = .inventory_upsert, .resume_eligible = true, .token = token, .account = "alice", .nick = "InheritedCurrent", .snapshot = snapshot, .revision = .{ .epoch = @intCast(now), .sequence = @as(u64, @intCast(now)) << 16, .origin_node = signer.shortId() }, .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &signer.sign_kp);
        defer allocator.free(wire);
        const signed = try session_replica_v2.decodeOffer(wire);
        if (variant != 2) _ = try source.session_replica_store.applySignedOffer(signed, active_peer.shortId(), now) else {
            source.pending_migrations = session_migrate.PendingMigrations.init(allocator);
            try source.pending_migrations.?.putReplica(.{ .token = token, .account = "alice", .snapshot = snapshot }, source.nowMs(), signed.offer.revision, signed.offer.expires_at_ms);
        }
        if (variant == 0) {
            try Transfer.run(source, target, "onyx-active-issuer-adopt");
            try std.testing.expect(target.sessionReplicaTrustedOrigin(token, active_peer.shortId()) != null);
        } else {
            try seedUpgradeAtomicPublicationSentinels(target);
            const generation = target.session_replica_store_generation;
            const before = try target.session_replica_store.encodeUpgradeCheckpoint(allocator, now);
            defer allocator.free(before);
            try std.testing.expectError(error.InvalidInheritedHandoff, Transfer.run(source, target, "onyx-retired-issuer-adopt"));
            try expectUpgradeAtomicPublicationSentinels(target, generation);
            const after = try target.session_replica_store.encodeUpgradeCheckpoint(allocator, now);
            defer allocator.free(after);
            try std.testing.expectEqualSlices(u8, before, after);
        }
    }
}

test "config budget: real REHASH and warm listener comparison accept over one MiB and refuse pin transitions" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const path = try rehashTmpPath(allocator, temporary, "large-live.toml");
    defer allocator.free(path);
    const prefix = "[node]\nid=1\n[listen]\nirc=6667\nwebtransport=0\n[limits]\nmax_clones_per_ip=7\n";
    const text = try allocator.alloc(u8, (1 << 20) + 1024);
    defer allocator.free(text);
    @memcpy(text[0..prefix.len], prefix);
    text[prefix.len] = '#';
    @memset(text[prefix.len + 1 .. text.len - 1], 'x');
    text[text.len - 1] = '\n';
    try temporary.dir.writeFile(std.testing.io, .{ .sub_path = "large-live.toml", .data = text });
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .config_path = path, .max_clones_per_ip = 2 });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.config.port = 6667;
    const id = try addTestLocalClient(server, "BudgetOper", null);
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_rehash});
    conn.test_sendq_capture = true;
    try std.testing.expect(!try server.upgradeRefusedForListenerChange(conn));
    try server.handleRehash(conn);
    try std.testing.expectEqual(@as(u32, 7), server.config.max_clones_per_ip);
    try std.testing.expect(server.reload_parsed != null);
    const applied = server.reload_parsed;
    const modified = try allocator.dupe(u8, text);
    defer allocator.free(modified);
    const limit_offset = std.mem.indexOf(u8, modified, "max_clones_per_ip=7").?;
    modified[limit_offset + "max_clones_per_ip=".len] = '9';
    const policy = "\n[[mesh.retired_session_group_fences]]\ngroup_key=\"1111111111111111111111111111111111111111111111111111111111111111\"\nissuer_key=\"2222222222222222222222222222222222222222222222222222222222222222\"\nfact_digest=\"3333333333333333333333333333333333333333333333333333333333333333\"\n";
    const changed = try std.mem.concat(allocator, u8, &.{ modified, policy });
    defer allocator.free(changed);
    try temporary.dir.writeFile(std.testing.io, .{ .sub_path = "large-live.toml", .data = changed });
    resetTestSendQ(conn);
    try std.testing.expect(try server.upgradeRefusedForListenerChange(conn));
    try expectContains(conn.send_buf[0..conn.send_len], "retired session fence policy changed");
    resetTestSendQ(conn);
    try server.handleRehash(conn);
    try std.testing.expectEqual(@as(u32, 7), server.config.max_clones_per_ip);
    try std.testing.expect(std.meta.eql(server.reload_parsed, applied));
    try std.testing.expectEqual(@as(usize, 0), server.config.retired_session_group_fences.len);
    try expectContains(conn.send_buf[0..conn.send_len], "cold");
    resetTestSendQ(conn);
    var dry = try irc_line.parseLine("REHASH DRY");
    try server.handleRehashParsed(conn, &dry);
    try std.testing.expectEqual(@as(u32, 7), server.config.max_clones_per_ip);
    try std.testing.expect(std.meta.eql(server.reload_parsed, applied));
    try expectContains(conn.send_buf[0..conn.send_len], "cold");
}

test "replica issuer cohort: prospective warm config preserves extensions and refuses retained removed issuers before exec" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var a = try node_identity.fromSeed(@splat(0xB1), "local");
    defer a.deinit();
    var b = try node_identity.fromSeed(@splat(0xB2), "local");
    defer b.deinit();
    var removed = try node_identity.fromSeed(@splat(0xB3), "local");
    defer removed.deinit();
    var added = try node_identity.fromSeed(@splat(0xB4), "local");
    defer added.deinit();
    const ah = std.fmt.bytesToHex(a.sign_kp.public_key, .lower);
    const bh = std.fmt.bytesToHex(b.sign_kp.public_key, .lower);
    const rh = std.fmt.bytesToHex(removed.sign_kp.public_key, .lower);
    const ch = std.fmt.bytesToHex(added.sign_kp.public_key, .lower);
    const seed = std.fmt.bytesToHex(@as([32]u8, @splat(0xB1)), .lower);
    const other_seed = std.fmt.bytesToHex(@as([32]u8, @splat(0xB2)), .lower);
    const now = @max(@as(i64, 0), platform.realtimeMillis());
    const fence_wire = try session_replica_v2.encodeOffer(allocator, .{ .operation = .group_revoke, .token = @splat(0xF1), .account = "alice", .nick = "", .snapshot = "", .revision = .{ .epoch = @intCast(now), .sequence = @as(u64, @intCast(now)) << 16, .origin_node = removed.shortId() }, .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &removed.sign_kp);
    defer allocator.free(fence_wire);
    const pins = [_]session_group_retired_policy.Grant{.{ .group_key = session_group_durable.groupKeyFor(@splat(0xF1)), .issuer_key = removed.sign_kp.public_key, .fact_digest = session_group_durable.factDigest(fence_wire) }};
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const path = try rehashTmpPath(allocator, temporary, "prospective.toml");
    defer allocator.free(path);
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .node_identity = &a, .crypto_io = std.testing.io, .config_path = path, .require_secured = true, .mesh_trust_roots = &.{&bh}, .relay_v2_activation_epoch = 1, .relay_v2_roster = &.{ &ah, &bh, &rh } });
    defer {
        server_mod.current_reactor = null;
        server.deinit();
        allocator.destroy(server);
    }
    server.config.port = 6667;
    server.config.retired_session_group_fences = &pins;
    server_mod.current_reactor = &server.reactors[0];
    const id = try addTestLocalClient(server, "ProspectiveOper", null);
    const conn = server.connFor(id).?;
    conn.test_sendq_capture = true;
    const snapshot = try (migration_relay.Snapshot{ .nick = "Carried", .account = "alice", .username = "alice", .host = "hidden.invalid", .umodes = "+i", .channels = &.{} }).encode(allocator);
    defer allocator.free(snapshot);
    const token: session_replica_v2.Token = @splat(0xF2);
    const wire = try session_replica_v2.encodeOffer(allocator, .{ .operation = .upsert, .token = token, .account = "alice", .nick = "Carried", .snapshot = snapshot, .revision = .{ .epoch = @intCast(now), .sequence = (@as(u64, @intCast(now)) << 16) + 1, .origin_node = removed.shortId() }, .issued_at_ms = now, .expires_at_ms = now + 60_000 }, &removed.sign_kp);
    defer allocator.free(wire);
    _ = try server.session_replica_store.applySignedOffer(try session_replica_v2.decodeOffer(wire), removed.shortId(), now);
    var ticket = try server.session_replica_store.prepareGroupRevoke(try session_replica_v2.decodeOffer(fence_wire), now);
    _ = ticket.commit();
    const before = try server.session_replica_store.encodeUpgradeCheckpoint(allocator, now);
    defer allocator.free(before);
    const Writer = struct {
        fn put(dir: std.Io.Dir, text_path: []const u8, local_seed: []const u8, realm: []const u8, keys: []const []const u8, pin: session_group_retired_policy.Grant, direct: []const u8) !void {
            var text: std.ArrayList(u8) = .empty;
            defer text.deinit(std.testing.allocator);
            try text.print(std.testing.allocator, "[node]\nid=1\nsecret_key=\"{s}\"\n[listen]\nirc=6667\nwebtransport=0\n[mesh]\nrealm=\"{s}\"\nrequire_secured=true\nrequire_signed_frames=true\ntrust_roots=[\"{s}\"]\nrelay_v2_activation_epoch=2\nrelay_v2_roster=[", .{ local_seed, realm, direct });
            for (keys, 0..) |key, index| try text.print(std.testing.allocator, "{s}\"{s}\"", .{ if (index == 0) "" else ",", key });
            const group = std.fmt.bytesToHex(pin.group_key, .lower);
            const issuer = std.fmt.bytesToHex(pin.issuer_key, .lower);
            const fact = std.fmt.bytesToHex(pin.fact_digest, .lower);
            try text.print(std.testing.allocator, "]\n[[mesh.retired_session_group_fences]]\ngroup_key=\"{s}\"\nissuer_key=\"{s}\"\nfact_digest=\"{s}\"\n", .{ group, issuer, fact });
            try dir.writeFile(std.testing.io, .{ .sub_path = text_path, .data = text.items });
        }
    };
    // Higher compat epoch and an added member remain a permitted warm transition.
    try Writer.put(temporary.dir, "prospective.toml", &seed, "local", &.{ &ah, &bh, &rh, &ch }, pins[0], &bh);
    try std.testing.expect(!try server.upgradeRefusedForListenerChange(conn));
    // Identical exact deny pins do not grant positive authority to removed R.
    try Writer.put(temporary.dir, "prospective.toml", &seed, "local", &.{ &ah, &bh, &ch }, pins[0], &bh);
    resetTestSendQ(conn);
    try std.testing.expect(try server.upgradeRefusedForListenerChange(conn));
    try expectContains(conn.send_buf[0..conn.send_len], "carried session authority");
    // The signal execution route refuses before even probing this unavailable
    // executable. Its deferred queue is consumed without pausing any owner.
    server.config.exe_path = "/nonexistent-onyx-prospective-test";
    try std.testing.expectError(error.UntrustedInheritedSessionIssuer, server.performUpgrade(.signal));
    server.deferUpgrade(.signal);
    try std.testing.expect(server.rx().deferred_upgrade != null);
    server.runDeferredUpgrade();
    try std.testing.expect(server.rx().deferred_upgrade == null);
    try std.testing.expect(!conn.closing);
    // A command admitted against the extension must be revalidated after an
    // on-disk edit before its deferred execution can launch a candidate.
    try Writer.put(temporary.dir, "prospective.toml", &seed, "local", &.{ &ah, &bh, &rh, &ch }, pins[0], &bh);
    try std.testing.expect(!try server.upgradeRefusedForListenerChange(conn));
    server.deferUpgrade(.{ .client = id });
    try Writer.put(temporary.dir, "prospective.toml", &seed, "local", &.{ &ah, &bh, &ch }, pins[0], &bh);
    try std.testing.expectError(error.UntrustedInheritedSessionIssuer, server.performUpgrade(.{ .client = id }));
    resetTestSendQ(conn);
    server.runDeferredUpgrade();
    try expectContains(conn.send_buf[0..conn.send_len], "target config cannot preserve carried authority");
    try std.testing.expect(server.rx().deferred_upgrade == null);
    // The final locked cut also refuses a change made after the initial
    // execution check (for example while a capability probe was running).
    server.world.lockWrite();
    const final_cut = server.validateExecutionUpgradeConfigLocked();
    server.world.unlockWrite();
    try std.testing.expectError(error.UntrustedInheritedSessionIssuer, final_cut);
    // Explicit empty is a distinct keyed realm, whereas omission is local.
    try Writer.put(temporary.dir, "prospective.toml", &seed, "", &.{ &ah, &bh, &rh, &ch }, pins[0], &bh);
    try std.testing.expect(try server.upgradeRefusedForListenerChange(conn));
    try std.testing.expectError(error.ChangedNodeRealm, server.performUpgrade(.signal));
    const explicit = try temporary.dir.readFileAlloc(std.testing.io, "prospective.toml", allocator, .limited(config_format.max_config_bytes));
    defer allocator.free(explicit);
    const realm_offset = std.mem.indexOf(u8, explicit, "realm=\"\"\n").?;
    const omitted = try std.mem.concat(allocator, u8, &.{ explicit[0..realm_offset], explicit[realm_offset + "realm=\"\"\n".len ..] });
    defer allocator.free(omitted);
    try temporary.dir.writeFile(std.testing.io, .{ .sub_path = "prospective.toml", .data = omitted });
    try std.testing.expect(!try server.upgradeRefusedForListenerChange(conn));
    // Realm and seed changes are also refused while the predecessor still serves.
    try Writer.put(temporary.dir, "prospective.toml", &seed, "changed", &.{ &ah, &bh, &rh, &ch }, pins[0], &bh);
    try std.testing.expect(try server.upgradeRefusedForListenerChange(conn));
    try Writer.put(temporary.dir, "prospective.toml", &other_seed, "local", &.{ &ah, &bh, &rh, &ch }, pins[0], &ah);
    try std.testing.expect(try server.upgradeRefusedForListenerChange(conn));
    const after = try server.session_replica_store.encodeUpgradeCheckpoint(allocator, now);
    defer allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
    try std.testing.expect(server.sessionReplicaTrustedIdentity(token) != null);
}

// Uses real accepted TCP clients and native threaded authenticated S2S.
test "cloak native acceptance: real two-node anonymous rotation preserves channel policy scope" {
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
    var a_identity = try node_identity.fromSeed(@splat(0xD1), "cloak-native");
    defer a_identity.deinit();
    var b_identity = try node_identity.fromSeed(@splat(0xD2), "cloak-native");
    defer b_identity.deinit();
    const ah = std.fmt.bytesToHex(a_identity.sign_kp.public_key, .lower);
    const bh = std.fmt.bytesToHex(b_identity.sign_kp.public_key, .lower);
    const key = cloak.SecretKey.init(@splat(0xD3));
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
    var owner = try nativeCloakConnect(try a.server.boundPort(), "CloakOwner", "owner", "203.0.113.1", false);
    defer closeFd(owner.fd);
    var target = try nativeCloakConnect(try b.server.boundPort(), "Returner", "returner", "203.0.113.9", false);
    defer closeFd(target.fd);
    var control = try nativeCloakConnect(try b.server.boundPort(), "Neighbor", "neighbor", "203.0.113.10", true);
    defer closeFd(control.fd);
    try expectMeshPeerVisible(&owner, "cloak-b.test", 100);
    try expectMeshPeerVisible(&target, "cloak-a.test", 100);
    try writeAllFd(owner.fd, "JOIN #native-cloak\r\n");
    try recvUntil(&owner, " 366 CloakOwner #native-cloak ", 300);
    try writeAllFd(target.fd, "JOIN #native-cloak\r\n");
    try recvUntil(&target, " 366 Returner #native-cloak ", 300);
    try writeAllFd(control.fd, "JOIN #native-cloak\r\n");
    try recvUntil(&control, " 366 Neighbor #native-cloak ", 300);
    owner.reset();
    try writeAllFd(target.fd, "PRIVMSG #native-cloak :native-cloak-before\r\n");
    try recvUntil(&owner, "PRIVMSG #native-cloak :native-cloak-before", 300);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, owner.written(), "native-cloak-before"));
    const probes = struct {
        const Subject = struct {
            user: [64]u8 = undefined,
            user_len: usize = 0,
            host: [cloak.max_cloak_len]u8 = undefined,
            host_len: usize = 0,
            ip: [64]u8 = undefined,
            ip_len: usize = 0,
            idle: bool = false,
        };
        fn subject(server: *Server, nick: []const u8) !Subject {
            server.world.lockWrite();
            defer server.world.unlockWrite();
            for (server.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
                if (!slot.occupied or !std.mem.eql(u8, slot.value.session.displayName(), nick)) continue;
                var copy = Subject{};
                const user = slot.value.session.username();
                const host = slot.value.session.host();
                if (user.len > copy.user.len or host.len > copy.host.len) return error.TestUnexpectedResult;
                @memcpy(copy.user[0..user.len], user);
                copy.user_len = user.len;
                @memcpy(copy.host[0..host.len], host);
                copy.host_len = host.len;
                const address = slot.value.peer_addr orelse return error.TestUnexpectedResult;
                const ip = Server.addrText(address, &copy.ip) orelse return error.TestUnexpectedResult;
                copy.ip_len = ip.len;
                copy.idle = !slot.value.send_armed and !Server.hasUnsentOutput(&slot.value);
                return copy;
            };
            return error.TestUnexpectedResult;
        }
        fn privacy(bytes: []const u8) !void {
            for ([_][]const u8{ "203.0.113.1", "203.0.113.9", "203.0.113.10" }) |ip| try std.testing.expect(std.mem.indexOf(u8, bytes, ip) == null);
            try std.testing.expect(std.mem.indexOf(u8, bytes, "203.0.113.11") == null);
        }
        fn speech(sender: *LiveClient, remote: *LiveClient, local: *LiveClient, text: []const u8, allowed: bool) !void {
            try remote.readAvailable();
            try local.readAvailable();
            try privacy(remote.written());
            try privacy(local.written());
            remote.reset();
            local.reset();
            var command: [1024]u8 = undefined;
            try writeAllFd(sender.fd, try std.fmt.bufPrint(&command, "PRIVMSG #native-cloak :{s}\r\nNOTICE CloakOwner :{s}-remote-barrier\r\nNOTICE Neighbor :{s}-local-barrier\r\n", .{ text, text, text }));
            var marker: [256]u8 = undefined;
            try recvUntil(remote, try std.fmt.bufPrint(&marker, "NOTICE CloakOwner :{s}-remote-barrier", .{text}), 300);
            try recvUntil(local, try std.fmt.bufPrint(&marker, "NOTICE Neighbor :{s}-local-barrier", .{text}), 300);
            const message = try std.fmt.bufPrint(&marker, "PRIVMSG #native-cloak :{s}\r\n", .{text});
            try std.testing.expectEqual(@as(usize, if (allowed) 1 else 0), std.mem.count(u8, remote.written(), message));
            try std.testing.expectEqual(@as(usize, if (allowed) 1 else 0), std.mem.count(u8, local.written(), message));
            try privacy(remote.written());
            try privacy(local.written());
        }
        fn mode(author: *LiveClient, target_client: *LiveClient, change: []const u8, mask: []const u8) !void {
            target_client.reset();
            var command: [1024]u8 = undefined;
            try writeAllFd(author.fd, try std.fmt.bufPrint(&command, "MODE #native-cloak {s} {s}\r\n", .{ change, mask }));
            var marker: [128]u8 = undefined;
            try recvUntil(target_client, try std.fmt.bufPrint(&marker, " MODE #native-cloak {s}", .{change}), 300);
            try privacy(target_client.written());
        }
        fn nativePeer(server: *Server) !void {
            server.world.lockWrite();
            defer server.world.unlockWrite();
            var count: usize = 0;
            for (server.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
                if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
                const secured = slot.value.s2s_secured orelse return error.TestUnexpectedResult;
                try std.testing.expect(slot.value.fd >= 0);
                try std.testing.expect(secured.established() and secured.supportsMemberOperInfo());
                count += 1;
            };
            try std.testing.expectEqual(@as(usize, 1), count);
        }
        fn expectHost(client: *LiveClient, host: []const u8, public_view: bool) !void {
            client.reset();
            try writeAllFd(client.fd, "WHOIS Returner\r\n");
            try recvUntil(client, " 318 ", 300);
            try expectContains(client.written(), host);
            // Self-WHOIS intentionally permits the private actual-host numeric;
            // the independent public requester must see only the cloak.
            if (public_view) try privacy(client.written());
        }
    };
    try probes.nativePeer(a.server);
    try probes.nativePeer(b.server);
    try probes.privacy(owner.written());
    try probes.privacy(target.written());
    try probes.privacy(control.written());
    const old_epoch = @as(u64, @intCast(clock_b.wall_ms.load(.acquire))) / 1000 / b_config.cloak_anon_epoch_secs;
    var old_buffer: [cloak.max_cloak_len]u8 = undefined;
    const old_host = try cloak.cloakOpaqueEpochV4(&old_buffer, &key, "203.0.113.9", old_epoch, b_config.cloak_anon_epoch_secs, .{});
    try probes.expectHost(&owner, old_host, true);
    try probes.expectHost(&target, old_host, false);
    // Preserve the real USER/ident component, including the daemon's normal
    // unverified-ident spelling; only read the owning connection under World.
    var username: [64]u8 = undefined;
    var user_len: usize = 0;
    b.server.world.lockWrite();
    for (b.server.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
        if (!slot.occupied or !std.mem.eql(u8, slot.value.session.displayName(), "Returner")) continue;
        const user = slot.value.session.username();
        user_len = user.len;
        @memcpy(username[0..user.len], user);
    };
    b.server.world.unlockWrite();
    try std.testing.expect(user_len != 0);
    var mask_buffer: [512]u8 = undefined;
    const mask = try std.fmt.bufPrint(&mask_buffer, "Returner!{s}@{s}", .{ username[0..user_len], old_host });
    try probes.mode(&owner, &target, "+b", mask);
    try probes.speech(&target, &owner, &control, "native-old-ban", false);
    // Advancing within the current 14-day epoch must keep the host unchanged.
    const boundary_ms: i64 = @intCast((old_epoch + 1) * b_config.cloak_anon_epoch_secs * 1000);
    clock_a.wall_ms.store(boundary_ms - 1000, .release);
    clock_b.wall_ms.store(boundary_ms - 1000, .release);
    try nativeCloakPing(&target, "native-before-boundary");
    try probes.expectHost(&target, old_host, false);
    // Cross the boundary through the existing maintenance timer, with no direct
    // call to the rotation helper and no synthetic S2S frame delivery.
    target.reset();
    owner.reset();
    control.reset();
    // Drain earlier command output and wait for its actual SEND completion.
    // An unrelated pending CQE must not arm the next self notification either.
    const idle_deadline = platform.monotonicMillis() + 5_000;
    var owner_before = try probes.subject(a.server, "CloakOwner");
    while (!owner_before.idle and platform.monotonicMillis() < idle_deadline) {
        try owner.readAvailable();
        try probes.privacy(owner.written());
        testSleepMs(1);
        owner_before = try probes.subject(a.server, "CloakOwner");
    }
    try std.testing.expect(owner_before.idle);
    try owner.readAvailable();
    try probes.privacy(owner.written());
    owner.reset();
    var owner_next_buffer: [cloak.max_cloak_len]u8 = undefined;
    const owner_next_host = try cloak.cloakOpaqueEpochV4(&owner_next_buffer, &key, "203.0.113.1", old_epoch + 1, a_config.cloak_anon_epoch_secs, .{});
    var owner_change_buffer: [512]u8 = undefined;
    const owner_change = try std.fmt.bufPrint(&owner_change_buffer, ":CloakOwner!{s}@{s} CHGHOST {s} {s}\r\n", .{ owner_before.user[0..owner_before.user_len], owner_before.host[0..owner_before.host_len], owner_before.user[0..owner_before.user_len], owner_next_host });
    // Advance A alone. B cannot generate another local subject's CHGHOST and
    // thereby wake the sole-local owner's previously unarmed self output.
    // No client writes occur between this jump and the exact own-line receipt.
    clock_a.wall_ms.store(boundary_ms + 1000, .release);
    try recvUntil(&owner, owner_change, 300);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, owner.written(), owner_change));
    try recvUntil(&target, owner_change, 300);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, target.written(), owner_change));
    try probes.privacy(target.written());
    try probes.privacy(owner.written());
    try std.testing.expectEqual(boundary_ms - 1000, clock_b.wall_ms.load(.acquire));
    const target_before = try probes.subject(b.server, "Returner");
    try std.testing.expectEqualStrings(old_host, target_before.host[0..target_before.host_len]);
    var next_buffer: [cloak.max_cloak_len]u8 = undefined;
    const next_host = try cloak.cloakOpaqueEpochV4(&next_buffer, &key, "203.0.113.9", old_epoch + 1, b_config.cloak_anon_epoch_secs, .{});
    var target_change_buffer: [512]u8 = undefined;
    const target_change = try std.fmt.bufPrint(&target_change_buffer, ":Returner!{s}@{s} CHGHOST {s} {s}\r\n", .{ username[0..user_len], old_host, username[0..user_len], next_host });
    clock_b.wall_ms.store(boundary_ms + 1000, .release);
    try recvUntil(&target, target_change, 300);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, target.written(), target_change));
    try recvUntil(&owner, target_change, 300);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, owner.written(), target_change));
    try probes.privacy(owner.written());
    try probes.privacy(target.written());
    try std.testing.expect(!std.mem.eql(u8, old_host, next_host));
    try probes.expectHost(&target, next_host, false);
    try probes.expectHost(&owner, next_host, true);
    try probes.speech(&target, &owner, &control, "native-new-host-old-ban", false);
    try probes.mode(&owner, &target, "+e", mask);
    try probes.speech(&target, &owner, &control, "native-old-exemption", true);
    try probes.mode(&owner, &target, "-e", mask);
    try probes.mode(&owner, &target, "-b", mask);
    try probes.speech(&target, &owner, &control, "native-ban-removed", true);
    // A first local joiner can receive a local channel tier before remote
    // creation converges. Quiet deliberately exempts voice/operator members;
    // exercise the ordinary-user contract by dropping tiers over real IRC.
    b.server.world.lockWrite();
    const target_wid = b.server.world.findNick("Returner").?;
    const before_quiet = b.server.world.memberModes("#native-cloak", target_wid).?;
    b.server.world.unlockWrite();
    if (before_quiet.canSpeakModerated()) {
        target.reset();
        try writeAllFd(target.fd, "MODE #native-cloak -ov Returner Returner\r\n");
        try recvUntil(&target, " MODE #native-cloak -", 300);
    }
    b.server.world.lockWrite();
    const ordinary_target = !b.server.world.memberModes("#native-cloak", target_wid).?.canSpeakModerated();
    b.server.world.unlockWrite();
    try std.testing.expect(ordinary_target);
    try probes.speech(&target, &owner, &control, "native-ordinary-before-quiet", true);
    try probes.mode(&owner, &target, "+Z", mask);
    try probes.speech(&target, &owner, &control, "native-old-quiet", false);
    try probes.mode(&owner, &target, "-Z", mask);
    try probes.speech(&target, &owner, &control, "native-quiet-removed", true);
    // A separate admission channel keeps the original speech/quiet policy
    // controls independent. Keep a genuine local owner/member on BOTH nodes.
    owner.reset();
    try writeAllFd(owner.fd, "JOIN #native-ban-admission\r\n");
    try recvUntil(&owner, " 366 CloakOwner #native-ban-admission ", 300);
    control.reset();
    try writeAllFd(control.fd, "JOIN #native-ban-admission\r\n");
    try recvUntil(&control, " 366 Neighbor #native-ban-admission ", 300);
    var admission_mask_buffer: [512]u8 = undefined;
    const admission_mask = try std.fmt.bufPrint(&admission_mask_buffer, "*!{s}@{s}", .{ username[0..user_len], old_host });
    try std.testing.expect(std.mem.startsWith(u8, admission_mask, "*!"));
    var admission_command: [1024]u8 = undefined;
    owner.reset();
    try writeAllFd(owner.fd, try std.fmt.bufPrint(&admission_command, "MODE #native-ban-admission +b {s}\r\n", .{admission_mask}));
    try recvUntil(&owner, " MODE #native-ban-admission +b", 300);
    var admission_ban_ready = false;
    for (0..100) |_| {
        b.server.world.lockWrite();
        const entries = b.server.world.bansOf("#native-ban-admission");
        admission_ban_ready = if (entries) |rules|
            rules.len == 1 and std.mem.eql(u8, rules[0].mask, admission_mask)
        else
            false;
        b.server.world.unlockWrite();
        if (admission_ban_ready) break;
        try nativeCloakPing(&target, "native-fresh-ban-progress");
    }
    try std.testing.expect(admission_ban_ready);
    const target_admission = try probes.subject(b.server, "Returner");
    try std.testing.expectEqualStrings(username[0..user_len], target_admission.user[0..target_admission.user_len]);
    try std.testing.expectEqualStrings("203.0.113.9", target_admission.ip[0..target_admission.ip_len]);
    try std.testing.expectEqualStrings(next_host, target_admission.host[0..target_admission.host_len]);
    target.reset();
    try writeAllFd(target.fd, "JOIN #native-ban-admission\r\n");
    try recvUntil(&target, " 474 Returner #native-ban-admission ", 300);
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, target.written(), " 366 Returner #native-ban-admission "));
    b.server.world.lockWrite();
    const target_denied_fresh = !b.server.world.isMember("#native-ban-admission", b.server.world.findNick("Returner").?);
    const member_keeps_b = b.server.world.isMember("#native-ban-admission", b.server.world.findNick("Neighbor").?);
    b.server.world.unlockWrite();
    a.server.world.lockWrite();
    const owner_keeps_a = a.server.world.isMember("#native-ban-admission", a.server.world.findNick("CloakOwner").?);
    a.server.world.unlockWrite();
    try std.testing.expect(target_denied_fresh and member_keeps_b and owner_keeps_a);
    try probes.privacy(target.written());

    // The wildcard nick and identical full USER/ident ensure the positive
    // control differs only in its genuine trusted-PROXY source address/cloak.
    var isolated = try nativeCloakConnect(try b.server.boundPort(), "IPIsolate", "returner", "203.0.113.11", false);
    defer closeFd(isolated.fd);
    const isolated_admission = try probes.subject(b.server, "IPIsolate");
    try std.testing.expectEqualStrings(target_admission.user[0..target_admission.user_len], isolated_admission.user[0..isolated_admission.user_len]);
    try std.testing.expectEqualStrings("203.0.113.11", isolated_admission.ip[0..isolated_admission.ip_len]);
    try std.testing.expect(!std.mem.eql(u8, target_admission.ip[0..target_admission.ip_len], isolated_admission.ip[0..isolated_admission.ip_len]));
    var isolated_expected_buffer: [cloak.max_cloak_len]u8 = undefined;
    const isolated_expected = try cloak.cloakOpaqueEpochV4(&isolated_expected_buffer, &key, "203.0.113.11", old_epoch + 1, b_config.cloak_anon_epoch_secs, .{});
    try std.testing.expectEqualStrings(isolated_expected, isolated_admission.host[0..isolated_admission.host_len]);
    try std.testing.expect(!std.mem.eql(u8, target_admission.host[0..target_admission.host_len], isolated_admission.host[0..isolated_admission.host_len]));
    try std.testing.expect(!std.mem.eql(u8, old_host, isolated_expected));
    try probes.privacy(isolated.written());
    isolated.reset();
    try writeAllFd(isolated.fd, "JOIN #native-ban-admission\r\n");
    try recvUntil(&isolated, " 366 IPIsolate #native-ban-admission ", 300);
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, isolated.written(), " 474 IPIsolate #native-ban-admission "));
    b.server.world.lockWrite();
    const isolated_joined = b.server.world.isMember("#native-ban-admission", b.server.world.findNick("IPIsolate").?);
    const ban_still_present = if (b.server.world.bansOf("#native-ban-admission")) |rules|
        rules.len == 1 and std.mem.eql(u8, rules[0].mask, admission_mask)
    else
        false;
    b.server.world.unlockWrite();
    try std.testing.expect(isolated_joined and ban_still_present);
    try probes.privacy(isolated.written());
    owner.reset();
    try writeAllFd(isolated.fd, "NOTICE CloakOwner :native-ip-isolation-joined\r\n");
    try recvUntil(&owner, "NOTICE CloakOwner :native-ip-isolation-joined", 300);
    try probes.privacy(owner.written());
    owner.reset();
    try writeAllFd(owner.fd, "WHOIS IPIsolate\r\n");
    try recvUntil(&owner, " 318 ", 300);
    try expectContains(owner.written(), isolated_expected);
    try probes.privacy(owner.written());

    owner.reset();
    try writeAllFd(owner.fd, try std.fmt.bufPrint(&admission_command, "MODE #native-ban-admission -b {s}\r\n", .{admission_mask}));
    try recvUntil(&owner, " MODE #native-ban-admission -b", 300);
    var admission_ban_removed = false;
    for (0..100) |_| {
        b.server.world.lockWrite();
        admission_ban_removed = if (b.server.world.bansOf("#native-ban-admission")) |rules| rules.len == 0 else false;
        b.server.world.unlockWrite();
        if (admission_ban_removed) break;
        try nativeCloakPing(&target, "native-fresh-unban-progress");
    }
    try std.testing.expect(admission_ban_removed);
    target.reset();
    try writeAllFd(target.fd, "JOIN #native-ban-admission\r\n");
    try recvUntil(&target, " 366 Returner #native-ban-admission ", 300);
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, target.written(), " 474 Returner #native-ban-admission "));
    b.server.world.lockWrite();
    const target_joined_after_unban = b.server.world.isMember("#native-ban-admission", b.server.world.findNick("Returner").?);
    b.server.world.unlockWrite();
    try std.testing.expect(target_joined_after_unban);
    try probes.privacy(target.written());
    try probes.privacy(control.written());
    // Invite exemption uses a separate channel: no ban/exempt ordering can
    // accidentally make the allow or denial assertion vacuous.
    owner.reset();
    try writeAllFd(owner.fd, "JOIN #native-invite\r\n");
    try recvUntil(&owner, " 366 CloakOwner #native-invite ", 300);
    // Keep a local member on each node while applying the policy. Remote-only
    // empty-channel construction is a separate mesh ordering contract.
    control.reset();
    try writeAllFd(control.fd, "JOIN #native-invite\r\n");
    try recvUntil(&control, " 366 Neighbor #native-invite ", 300);
    var invite_command: [1024]u8 = undefined;
    owner.reset();
    try writeAllFd(owner.fd, try std.fmt.bufPrint(&invite_command, "MODE #native-invite +iI {s}\r\n", .{mask}));
    try recvUntil(&owner, " MODE #native-invite +iI", 300);
    // Ping the remote policy observer before JOIN so the test never relies on
    // a guessed mesh convergence delay. Inspect exact retained mode under lock.
    var invite_ready = false;
    for (0..100) |_| {
        b.server.world.lockWrite();
        const entries = b.server.world.invexOf("#native-invite");
        invite_ready = b.server.world.channelHasFlag("#native-invite", .invite_only) and
            (if (entries) |rules| rules.len == 1 and std.mem.eql(u8, rules[0].mask, mask) else false);
        b.server.world.unlockWrite();
        if (invite_ready) break;
        try nativeCloakPing(&target, "native-invex-progress");
    }
    try std.testing.expect(invite_ready);
    target.reset();
    control.reset();
    try writeAllFd(target.fd, "JOIN #native-invite\r\n");
    try recvUntil(&target, " 366 Returner #native-invite ", 300);
    try writeAllFd(control.fd, "PART #native-invite :exercise fresh admission\r\n");
    try recvUntil(&control, " PART #native-invite ", 300);
    control.reset();
    try writeAllFd(control.fd, "JOIN #native-invite\r\n");
    try recvUntil(&control, " 473 Neighbor #native-invite ", 300);
    try probes.privacy(target.written());
    try probes.privacy(control.written());
    // The independent source remains able to publish accepted traffic after
    // every target denial, on the same original TCP connection.
    owner.reset();
    try writeAllFd(control.fd, "PRIVMSG #native-cloak :native-unrelated-still-live\r\n");
    try recvUntil(&owner, "PRIVMSG #native-cloak :native-unrelated-still-live", 300);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, owner.written(), "native-unrelated-still-live"));
    try probes.privacy(owner.written());
    try nativeCloakPing(&target, "native-target-still-live");
    try probes.nativePeer(a.server);
    try probes.nativePeer(b.server);
}

// Each policy gets a fresh native mesh, directory and independent wall-clock
// boundary. Channel ACCESS/AKICK and SACCESS are installed at B's actual local
// admission authority; only WARD claims A-to-B policy distribution.
fn runNativeCloakPolicy(kind: NativeCloakPolicy.Kind) !void {
    return runNativeCloakPolicyJourney(kind, false);
}

test "cloak native moderation: local ACCESS historical grant preserves exact returning scope" {
    try runNativeCloakPolicy(.access);
}

test "cloak native moderation: local Services AKICK historical denial preserves exact returning scope" {
    try runNativeCloakPolicy(.akick);
}

test "cloak native moderation: local SACCESS historical denial and exact grant preserve returning scope" {
    try runNativeCloakPolicy(.saccess);
}

test "cloak native moderation: signed mesh WARD historical denial preserves exact returning scope" {
    try runNativeCloakPolicy(.ward);
}

test "cloak native PROXY admission: coalesced v1 application bytes and fragmented signature retain exact client identity" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const input = "PROXY TCP4 203.0.113.9 127.0.0.1 12345 6667\r\n" ++
        "CAP LS 302\r\nCAP REQ :chghost\r\nCAP END\r\nNICK ProxySubject\r\nUSER proxy 0 * :Coalesced native proxy subject\r\n";
    try std.testing.expect(input.len > proxy_protocol.v1_max_line_len);
    for (0..7) |split| {
        const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .cloak_key = cloak.SecretKey.init(@splat(0xD4)), .cloak_anon_epoch_secs = 1209600 });
        defer {
            server_mod.current_reactor = null;
            server.deinit();
            allocator.destroy(server);
        }
        try server.ensureModuleRuntime();
        server_mod.current_reactor = &server.reactors[0];
        const id = try server.rx().clients.alloc(ConnState.init(-1));
        const conn = server.connFor(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = allocator;
        conn.test_sendq_capture = true;
        conn.proxy_pending = true;
        conn.accept_kind = .plain;
        server.world.lockWrite();
        defer server.world.unlockWrite();
        if (split != 0) {
            try std.testing.expect(try server.driveProxyHeader(id, conn, input[0..split]));
            try std.testing.expect(!conn.closing and conn.proxy_pending);
            try std.testing.expect(!conn.session.registered());
        }
        try std.testing.expect(try server.driveProxyHeader(id, conn, input[split..]));
        try std.testing.expect(!conn.closing and !conn.proxy_pending);
        try std.testing.expect(conn.session.registered());
        try std.testing.expect(conn.peer_addr.? == .ipv4);
        try std.testing.expectEqualStrings("203.0.113.9", conn.session.realHost());
        try std.testing.expect(std.mem.endsWith(u8, conn.session.host(), ".opq4.onyx"));
        try expectContains(conn.send_buf[0..conn.send_len], " 001 ProxySubject ");
        if (split == 0) {
            const invalid_inputs = [_][]const u8{
                "BROXY TCP4 203.0.113.9 127.0.0.1 12345 6667\r\nNICK NeverAdmitted\r\n",
                "PROXY UNKNOWN " ++ "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" ++ "\r\nNICK NeverAdmitted\r\n",
                "PROXY TCP4 invalid 127.0.0.1 12345 6667\r\nNICK NeverAdmitted\r\n",
            };
            for (invalid_inputs) |bad| {
                const bad_id = try server.rx().clients.alloc(ConnState.init(-1));
                const rejected = server.connFor(bad_id).?;
                rejected.token = try tokenFromId(bad_id);
                rejected.overflow_allocator = allocator;
                rejected.test_sendq_capture = true;
                rejected.proxy_pending = true;
                rejected.accept_kind = .plain;
                try std.testing.expect(try server.driveProxyHeader(bad_id, rejected, bad));
                try std.testing.expect(rejected.closing and rejected.proxy_pending);
                try std.testing.expect(!rejected.session.registered());
                try std.testing.expectEqualStrings("*", rejected.session.displayName());
            }
        }
    }
}

test "cloak continuity: committed host change retains self notification when watcher allocation fails and poisons local reply loss" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    for ([_]bool{ false, true }) |has_chghost| {
        const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
        defer {
            server_mod.current_reactor = null;
            server.deinit();
            allocator.destroy(server);
        }
        server_mod.current_reactor = &server.reactors[0];
        const id = try addTestLocalClient(server, "RotationSubject", null);
        const conn = server.connFor(id).?;
        conn.session.registration.registered = true;
        conn.test_sendq_capture = true;
        if (has_chghost) conn.session.addCap(.chghost);
        for (0..129) |index| {
            var replies: [2]monitor.MonitorReply = undefined;
            var storage: [128]u8 = undefined;
            var sink = monitor.MonitorReplySink{ .replies = &replies, .storage = &storage };
            try server.monitor.addTargets(10_000 + index, "RotationSubject", &sink);
        }
        try std.testing.expectEqual(@as(usize, 129), server.monitor.watcherCount("RotationSubject"));
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
        server.allocator = failing.allocator();
        const outcome = server.applyVhostLine(id, conn, "rotated.example");
        server.allocator = allocator;
        try std.testing.expectError(error.OutOfMemory, outcome);
        try std.testing.expectEqualStrings("rotated.example", conn.session.host());
        try std.testing.expect(failing.has_induced_failure);
        try std.testing.expect(!conn.delivery_gap.load(.acquire));
        try expectContains(conn.send_buf[0..conn.send_len], "NOTICE RotationSubject :Your host is now rotated.example");
        try std.testing.expectEqual(@as(usize, if (has_chghost) 1 else 0), std.mem.count(u8, conn.send_buf[0..conn.send_len], " CHGHOST "));
        // With no negotiated CHGHOST, the labeled NOTICE is the only own
        // notification. A full queue must poison rather than silently lose it.
        conn.session.setAvailableCapabilities(&.{});
        resetTestSendQ(conn);
        conn.sendq_cap = 1;
        try std.testing.expectError(error.OutputTooSmall, server.applyVhostLine(id, conn, "another.example"));
        try std.testing.expectEqualStrings("another.example", conn.session.host());
        try std.testing.expect(conn.delivery_gap.load(.acquire));
        try std.testing.expect(conn.closing);
    }
}

test "cloak native MODE dispatch: redundant voice changes preserve live membership and never crash" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer {
        server_mod.current_reactor = null;
        server.deinit();
        allocator.destroy(server);
    }
    try server.ensureModuleRuntime();
    server_mod.current_reactor = &server.reactors[0];
    const id = try addTestLocalClient(server, "VoiceOwner", null);
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    conn.test_sendq_capture = true;
    server.world.lockWrite();
    defer server.world.unlockWrite();
    _ = try server.world.join("#voice-noop", worldIdFromClient(id));
    const original = server.world.memberModes("#voice-noop", worldIdFromClient(id)).?;
    try std.testing.expect(!original.contains(.voice));
    const inputs = [_][]const u8{
        "MODE #voice-noop -v VoiceOwner",
        "MODE #voice-noop +v VoiceOwner",
        "MODE #voice-noop +v VoiceOwner",
        "MODE #voice-noop -v VoiceOwner",
        "MODE #voice-noop -v VoiceOwner",
    };
    const voiced = [_]bool{ false, true, true, false, false };
    for (inputs, voiced) |line, expected_voice| {
        resetTestSendQ(conn);
        try server.processLiveLine(id, conn, line);
        try std.testing.expect(!conn.closing);
        const modes = server.world.memberModes("#voice-noop", worldIdFromClient(id)).?;
        try std.testing.expectEqual(original.rank(), modes.rank());
        try std.testing.expectEqual(expected_voice, modes.contains(.voice));
    }
}

test "EXTERNAL causal lease ranking: detached updates retire older liveness without discarding other origin witnesses" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var origin_a = try node_identity.fromSeed(@splat(0xE1), "external-causal-lease");
    defer origin_a.deinit();
    var origin_b = try node_identity.fromSeed(@splat(0xE2), "external-causal-lease");
    defer origin_b.deinit();
    var retired = try node_identity.fromSeed(@splat(0xE3), "external-causal-lease");
    defer retired.deinit();
    const a_hex = std.fmt.bytesToHex(origin_a.sign_kp.public_key, .lower);
    const b_hex = std.fmt.bytesToHex(origin_b.sign_kp.public_key, .lower);
    var rank_clock = NativeCloakClock{ .wall_ms = .init(100) };
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .node_identity = &origin_a, .mesh_realm = "external-causal-lease", .require_secured = true, .mesh_trust_roots = &.{&b_hex}, .relay_v2_activation_epoch = 1, .relay_v2_roster = &.{ &a_hex, &b_hex }, .reactor = .{ .ptr = &rank_clock, .vtable = &NativeCloakClock.vtable } });
    defer {
        server_mod.current_reactor = null;
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.pending_migrations = session_migrate.PendingMigrations.init(allocator);
    const claimant_id = try addTestLocalClient(server, "RankClaimant", null);
    const original: sessions_mod.Token = @splat(0xE4);
    const competing: sessions_mod.Token = @splat(0xE5);
    try applyTestRemoteSessionReplica(server, &origin_a.sign_kp, original, "nova", "OtherGroup", 1);
    rank_clock.wall_ms.store(110, .release);
    try applyTestRemoteSessionReplica(server, &origin_a.sign_kp, competing, "nova", "OtherGroup", 3);
    const RankFixture = struct {
        fn update(server_ptr: *Server, signing_key: *const sign_mod.KeyPair, token: sessions_mod.Token, issue: i64, eligible: bool) !void {
            const old = server_ptr.session_replica_store.bestIdentity(token);
            var metadata_buffer: [session_replica_v2.inventory_row_len]u8 = undefined;
            const metadata = try session_replica_v2.encodeInventory(&metadata_buffer, &.{.{ .attachment_id = @splat(0xE9), .signon_ms = 100, .attached = false }});
            const snapshot = if (eligible) old.?.snapshot else "";
            const wire = try session_replica_v2.encodeOffer(std.testing.allocator, .{ .operation = .inventory_upsert, .resume_eligible = eligible, .token = token, .account = "nova", .nick = if (eligible) "OtherGroup" else "", .snapshot = snapshot, .inventory = metadata, .revision = .{ .epoch = @intCast(issue), .sequence = @as(u64, @intCast(issue)) << 16, .origin_node = message_relay.originShortId(signing_key.public_key) }, .issued_at_ms = issue, .expires_at_ms = issue + 60_000 }, signing_key);
            defer std.testing.allocator.free(wire);
            _ = try server_ptr.session_replica_store.applySignedOffer(try session_replica_v2.decodeOffer(wire), message_relay.originShortId(signing_key.public_key), issue);
        }
        fn stage(server_ptr: *Server, token: sessions_mod.Token) !void {
            const entry = server_ptr.sessionReplicaTrustedLiveIdentity(token, @intCast(server_ptr.meshWallMs())) orelse return error.TestUnexpectedResult;
            try std.testing.expect(server_ptr.stageSessionReplicaV2Entry(token, entry));
        }
        fn expectPick(server_ptr: *Server, claimant: client_model.ClientId, expected: sessions_mod.Token) !void {
            switch (server_ptr.externalResumeCandidate(monitorIdFromClient(claimant), "nova", "OtherGroup")) {
                .mesh => |picked| try std.testing.expect(std.crypto.timing_safe.eql(sessions_mod.Token, expected, picked)),
                else => return error.TestUnexpectedResult,
            }
        }
        fn lease(server_ptr: *Server, signing_key: *const sign_mod.KeyPair, token: sessions_mod.Token, issue: i64) !void {
            const wire = try session_replica_v2.encodeAttachmentLease(std.testing.allocator, .{ .token = token, .revision = .{ .epoch = @intCast(issue), .sequence = (@as(u64, @intCast(issue)) << 16) + 1, .origin_node = message_relay.originShortId(signing_key.public_key) }, .issued_at_ms = issue, .expires_at_ms = issue + 60_000 }, signing_key);
            defer std.testing.allocator.free(wire);
            _ = try server_ptr.session_replica_store.applySignedAttachmentLease(try session_replica_v2.decodeAttachmentLease(wire), issue);
        }
    };
    // The competing origin publishes a newer detached snapshot after its lease.
    // Both snapshots/PMs are authorized/current; only one liveness proof is causal.
    rank_clock.wall_ms.store(120, .release);
    try RankFixture.update(server, &origin_a.sign_kp, competing, 120, true);
    rank_clock.wall_ms.store(130, .release);
    try RankFixture.stage(server, original);
    try RankFixture.stage(server, competing);
    try std.testing.expect(server.tokenHasLiveMeshAttachmentLease(original, 130));
    try RankFixture.expectPick(server, claimant_id, original);
    try std.testing.expect(!server.tokenHasLiveMeshAttachmentLease(competing, 130));
    // A more recent offer from B must not erase A's still-causal witness for
    // the original group: liveness is checked per origin, not only bestIdentity.
    rank_clock.wall_ms.store(140, .release);
    try RankFixture.update(server, &origin_b.sign_kp, original, 140, true);
    rank_clock.wall_ms.store(150, .release);
    try RankFixture.update(server, &origin_a.sign_kp, competing, 150, true);
    rank_clock.wall_ms.store(160, .release);
    try RankFixture.stage(server, original);
    try RankFixture.stage(server, competing);
    try std.testing.expect(server.tokenHasLiveMeshAttachmentLease(original, 160));
    try RankFixture.expectPick(server, claimant_id, original);
    // A newer signed lease is legitimate evidence of reattachment after the
    // detached image; it may restore the competing group's live rank.
    rank_clock.wall_ms.store(170, .release);
    try RankFixture.lease(server, &origin_a.sign_kp, competing, 170);
    try std.testing.expect(server.tokenHasLiveMeshAttachmentLease(competing, 170));
    try RankFixture.expectPick(server, claimant_id, competing);
    // Inventory-only and retired-issuer records never become positive liveness
    // merely because a self-certified retained lease exists for their token.
    const inventory_only: sessions_mod.Token = @splat(0xE6);
    const retired_only: sessions_mod.Token = @splat(0xE7);
    rank_clock.wall_ms.store(180, .release);
    try RankFixture.update(server, &origin_a.sign_kp, inventory_only, 180, false);
    try RankFixture.lease(server, &origin_a.sign_kp, inventory_only, 181);
    try std.testing.expect(!server.tokenHasLiveMeshAttachmentLease(inventory_only, 181));
    rank_clock.wall_ms.store(190, .release);
    try applyTestRemoteSessionReplica(server, &retired.sign_kp, retired_only, "nova", "OtherGroup", 1);
    try std.testing.expect(!server.tokenHasLiveMeshAttachmentLease(retired_only, 190));
}

test "prefix policy: valid long DNS cloak and supported nickname cannot bypass wildcard SACCESS" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const suffix = ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") ++ "." ++ ("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") ++ "." ++ ("cccccccccccccccccccccccccccccccccccccccccccccc") ++ ".test";
    try std.testing.expectEqual(@as(usize, 179), suffix.len);
    const server = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .cloak_key = cloak.SecretKey.init(@splat(0xa3)),
        .cloak_suffix = suffix,
        .cloak_anon_epoch_secs = 1_209_600,
    });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const nick = "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN";
    const user = "uuuuuuuuuuuuuuuu";
    const id = try addTestLocalClient(server, nick, null);
    const conn = server.connFor(id).?;
    conn.session.restore(.{ .nick = nick, .username = user, .realname = "Prefix policy fixture" });
    server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    var full: [512]u8 = undefined;
    const identity = try std.fmt.bufPrint(&full, "{s}!{s}@{s}", .{ conn.session.displayName(), conn.session.username(), conn.session.host() });
    try std.testing.expect(identity.len > 256);
    try std.testing.expectEqualStrings(nick, conn.session.displayName());
    try std.testing.expectEqualStrings(user, conn.session.username());
    try std.testing.expect(std.mem.endsWith(u8, conn.session.host(), suffix));
    // A deliberately SHORT legal stored glob, not an oversized rule or an
    // invalid synthetic visible host. No requirement for exact cloak metadata.
    try server.saccess.add(.{ .entry_type = .deny, .mask = "*!*@*", .reason = "long identity must remain denied" });
    try std.testing.expect(try server.enforceServerAccess(conn)); // BASELINE RED
    try std.testing.expect(conn.closing);
    try expectContains(conn.send_buf[0..conn.send_len], "ERROR :long identity must remain denied");
}

// Additional independently named red cases: SACCESS GAG, scoped nick!USER@*
// positive/negative identity pairs, empty/live-channel AKICK, IRCX DENY/VOICE,
// SHUN/WARD/+b/+Z,64account fallback (>320), full-capacity exact output. Keep
// all wildcard stored patterns under their existing128/256 pattern budgets.
// Use separate cases so a first DENYred doesn't conceal independent bugs.
// Native terminal DM/EOF proof is supporting admission integration, not a
// replacement for deterministic exact source-reproducing helper failures.

// Independent query red covers a legal DEFAULT short cloak >128 as well as the
//179suffix >256; no oversized persisted glob is needed in either case.
test "prefix policy: IRCX lookup accepts complete generated short and long cloak identities" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const long_suffix = ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") ++ "." ++ ("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") ++ "." ++ ("cccccccccccccccccccccccccccccccccccccccccccccc") ++ ".test";
    for ([_][]const u8{ "onyx", long_suffix }) |suffix| {
        const server = try createTestServer(allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .cloak_key = cloak.SecretKey.init(@splat(0xa3)),
            .cloak_suffix = suffix,
            .cloak_anon_epoch_secs = 1_209_600,
        });
        defer {
            server_mod.current_reactor = null;
            server.deinit();
            allocator.destroy(server);
        }
        server_mod.current_reactor = &server.reactors[0];
        const id = try addTestLocalClient(server, "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN", null);
        const conn = server.connFor(id).?;
        conn.session.restore(.{ .nick = "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN", .username = "uuuuuuuuuuuuuuuu", .realname = "Prefix policy fixture" });
        server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 9 } });
        const full_len = conn.session.displayName().len + conn.session.username().len + conn.session.host().len + 2;
        try std.testing.expect(full_len > 128);
        if (suffix.len == 179) try std.testing.expect(full_len > 256);
        try server.access.add("#prefix", .deny, ("NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN") ++ "!" ++ ("uuuuuuuuuuuuuuuu") ++ "@*", "Owner", null);
        const entry = try server.ircxAccessJoinEntry("#prefix", conn);
        try std.testing.expect(entry != null);
        try std.testing.expectEqual(ircx_access_store.Level.deny, entry.?.level);
        try conn.session.setNick("OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO");
        try std.testing.expect((try server.ircxAccessJoinEntry("#prefix", conn)) == null);
    }
}

test "prefix policy: actual USER wildcard cannot bypass broad IRCX DENY or create before query validation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    try server.ensureModuleRuntime();
    const owner_id = try addTestLocalClient(server, "Owner", null);
    _ = try server.world.join("#blocked", worldIdFromClient(owner_id));
    try server.access.add("#blocked", .deny, "*!*@*", "Owner", null);
    for ([_][]const u8{ "star*", "quest?" }, 0..) |user, ordinal| {
        const id = try server.rx().clients.alloc(ConnState.init(-1));
        const conn = server.connFor(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = allocator;
        server.injectSessionState(conn);
        var line: [256]u8 = undefined;
        try server.processLiveLine(id, conn, try std.fmt.bufPrint(&line, "NICK Wild{d}", .{ordinal}));
        try server.processLiveLine(id, conn, try std.fmt.bufPrint(&line, "USER {s} 0 * :Query guard", .{user}));
        try std.testing.expect(std.mem.indexOfScalar(u8, conn.session.username(), if (ordinal == 0) @as(u8, '*') else @as(u8, '?')) != null);
        conn.send_len = 0;
        conn.send_offset = 0;
        try server.processLiveLine(id, conn, "JOIN #blocked");
        try std.testing.expect(!server.world.isMember("#blocked", worldIdFromClient(id))); // BASELINE RED
        try expectContains(conn.send_buf[0..conn.send_len], " 474 ");
        try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], " 366 ") == null);
        // A brand-new channel must not accept the same invalid query either.
        try server.processLiveLine(id, conn, try std.fmt.bufPrint(&line, "JOIN #fresh{d}", .{ordinal}));
        try std.testing.expect(!server.world.channelExists(try std.fmt.bufPrint(&line, "#fresh{d}", .{ordinal})));
        // CREATE clone must validate before its prepared World seating cut.
        try server.processLiveLine(id, conn, "IRCX");
        try server.processLiveLine(id, conn, try std.fmt.bufPrint(&line, "CREATE #clone{d} +m #blocked", .{ordinal}));
        try std.testing.expect(!server.world.channelExists(try std.fmt.bufPrint(&line, "#clone{d}", .{ordinal})));
    }
    const good_id = try server.rx().clients.alloc(ConnState.init(-1));
    const good = server.connFor(good_id).?;
    good.token = try tokenFromId(good_id);
    good.overflow_allocator = allocator;
    server.injectSessionState(good);
    try server.processLiveLine(good_id, good, "NICK NormalSubject");
    try server.processLiveLine(good_id, good, "USER regular 0 * :Normal query control");
    good.send_len = 0;
    good.send_offset = 0;
    try server.processLiveLine(good_id, good, "JOIN #allowed");
    try std.testing.expect(server.world.isMember("#allowed", worldIdFromClient(good_id)));
    try expectContains(good.send_buf[0..good.send_len], " 366 NormalSubject #allowed ");
    good.send_len = 0;
    good.send_offset = 0;
    try server.processLiveLine(good_id, good, "JOIN #blocked");
    try std.testing.expect(!server.world.isMember("#blocked", worldIdFromClient(good_id)));
    try expectContains(good.send_buf[0..good.send_len], " 474 NormalSubject #blocked ");
}

// Previous key mask needs its alternate FULL identity, not only currentV4
// matching context. Short storedglob, valid179suffix,64nick+16USER.
test "prefix policy: long previous-key WARD mask retains scoped legacy cloak match" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const suffix = ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") ++ "." ++ ("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") ++ "." ++ ("cccccccccccccccccccccccccccccccccccccccccccccc") ++ ".test";
    const server = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .cloak_suffix = suffix,
        .cloak_key = cloak.SecretKey.init(@splat(0xa3)),
        .cloak_prev_key = cloak.SecretKey.init(@splat(0xa4)),
        .cloak_anon_epoch_secs = 1_209_600,
    });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const id = try addTestLocalClient(server, "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN", null);
    const conn = server.connFor(id).?;
    conn.session.restore(.{ .nick = "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN", .username = "uuuuuuuuuuuuuuuu", .realname = "Previous-key fixture" });
    server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    var previous_host: [cloak.max_cloak_len]u8 = undefined;
    const host = server.prevKeyCloakHost(conn, &previous_host).?;
    const digest_len = std.mem.indexOfScalar(u8, host, '.').?;
    var rule: [256]u8 = undefined;
    const mask = try std.fmt.bufPrint(&rule, "{s}!{s}@{s}.*", .{ conn.session.displayName(), conn.session.username(), host[0..digest_len] });
    try std.testing.expect(conn.session.displayName().len + conn.session.username().len + host.len + 2 > 256);
    try server.warden.add(.{ .match = .mask, .pattern = mask, .action = .expel, .reason = "previous key", .set_by = "Owner" });
    try std.testing.expect(server.wardMatch(conn) != null); // BASELINE RED
    try conn.session.setNick("Different");
    try std.testing.expect(server.wardMatch(conn) == null);
    try conn.session.setNick("NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN");
    conn.session.restore(.{ .nick = "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN", .username = "different", .realname = "Previous-key fixture" });
    server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    try std.testing.expect(server.wardMatch(conn) == null);
    conn.session.restore(.{ .nick = "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN", .username = "uuuuuuuuuuuuuuuu", .realname = "Previous-key fixture" });
    server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 10 } });
    try std.testing.expect(server.wardMatch(conn) == null);
}

test "prefix policy: account username fallback beyond320 retains scoped SACCESS GAG" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const suffix = ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") ++ "." ++ ("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") ++ "." ++ ("cccccccccccccccccccccccccccccccccccccccccccccc") ++ ".test";
    const server = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .cloak_suffix = suffix,
        .cloak_key = cloak.SecretKey.init(@splat(0xa3)),
        .cloak_account = false,
    });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const id = try addTestLocalClient(server, "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN", null);
    const conn = server.connFor(id).?;
    conn.session.loginAs("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    try std.testing.expectEqual(@as(usize, 64), conn.session.username().len);
    try std.testing.expect(conn.session.displayName().len + conn.session.username().len + conn.session.host().len + 2 > 320);
    try server.saccess.add(.{ .entry_type = .gag, .mask = ("NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN") ++ "!a*@*" });
    try std.testing.expect(!try server.enforceServerAccess(conn));
    try std.testing.expect(conn.gagged);
    conn.gagged = false;
    conn.session.loginAs("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    try std.testing.expect(!try server.enforceServerAccess(conn));
    try std.testing.expect(!conn.gagged);
}

// Unit precondition for the existing MAC/stream admission fixture: actual
// Domain/Room membership must accompany its already-owned physical row.
test "AKICK command: duplicate refuses reason replacement and cold replays original exact rule" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try AtomicAkickCommandFixture.create(std.testing.allocator, tmp.dir);
    defer fixture.deinit();
    try fixture.command("CHANNEL AKICK #atomic ADD Bad!*@* original", "AKICK added on #atomic:");
    const before = try fixture.snapshot();
    defer before.deinit(std.testing.allocator);
    try fixture.command("CHANNEL AKICK #atomic ADD BAD!*@* replacement", "FAIL CHANNEL AKICK_EXISTS");
    const after = try fixture.snapshot();
    defer after.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.eql(u8, before.live, after.live));
    try std.testing.expect(std.mem.eql(u8, before.wal, after.wal)); // ORIGINAL COMMAND BASELINE RED
    try fixture.coldReopen();
    const rows = fixture.server.chan_akick.list("#atomic");
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    try std.testing.expectEqualStrings("original", rows[0].reason);
    try fixture.command("CHANNEL AKICK #atomic LIST", "End of AKICK list for #atomic");
}

test "AKICK command: 65th rule cannot poison strict cold replay" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try AtomicAkickCommandFixture.create(std.testing.allocator, tmp.dir);
    defer fixture.deinit();
    var line: [256]u8 = undefined;
    for (0..64) |index| try fixture.command(try std.fmt.bufPrint(&line, "CHANNEL AKICK #atomic ADD Bad{d}!*@* reason", .{index}), "AKICK added on #atomic:");
    const before = try fixture.snapshot();
    defer before.deinit(std.testing.allocator);
    try fixture.command("CHANNEL AKICK #atomic ADD Overflow!*@* overflow", "FAIL CHANNEL LIST_FULL");
    const after = try fixture.snapshot();
    defer after.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.eql(u8, before.live, after.live));
    try std.testing.expect(std.mem.eql(u8, before.wal, after.wal)); // ORIGINAL COMMAND BASELINE RED
    try fixture.coldReopen();
    try std.testing.expectEqual(@as(usize, 64), fixture.server.chan_akick.count("#atomic"));
}

test "AKICK command: sync ambiguity requires actual cold WAL outcome without invented rollback" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try AtomicAkickCommandFixture.create(std.testing.allocator, tmp.dir);
    defer fixture.deinit();
    try fixture.command("CHANNEL AKICK #atomic ADD Existing!*@* original", "AKICK added on #atomic:");
    fixture.store.setPreparedIoFault(.{ .sync = true });
    try fixture.command("CHANNEL AKICK #atomic ADD New!*@* uncertain", "FAIL CHANNEL TEMPORARILY_UNAVAILABLE");
    try std.testing.expect(fixture.store.preparedWritesPoisoned());
    try std.testing.expectEqual(@as(usize, 1), fixture.server.chan_akick.count("#atomic"));
    // Do not retry writes in the poisoned process; fully written uncertain group
    // is recovered from actual file bytes by the real Store decoder.
    try fixture.coldReopen();
    try std.testing.expectEqual(@as(usize, 2), fixture.server.chan_akick.count("#atomic"));
}

const AtomicAkickVictims = struct {
    member: client_model.ClientId,
    sibling: client_model.ClientId,
    anonymous: client_model.ClientId,
    healthy: client_model.ClientId,
    fn prepare(fixture: *AtomicAkickCommandFixture) !@This() {
        const member = try fixture.addRegistered("BadMember", "member");
        const sibling = try fixture.addRegistered("SiblingBootstrap", "member");
        const anonymous = try fixture.addRegistered("BadAnon", null);
        const healthy = try fixture.addRegistered("Healthy", "member");
        // Already independently authenticated to the same canonical account.
        // This unit setup supplies the known bearer through SessionStore's real
        // attach API; wire reusable-session acceptance is a separate fixture.
        const handle = fixture.server.sessions.resumeHandleForClient("member", monitorIdFromClient(member)).?;
        try std.testing.expect(fixture.server.removeTrackedSession("member", monitorIdFromClient(sibling)));
        _ = try fixture.server.sessions.attach("member", monitorIdFromClient(sibling), handle.token, 1_000);
        return .{ .member = member, .sibling = sibling, .anonymous = anonymous, .healthy = healthy };
    }
    fn assertCut(self: @This(), fixture: *AtomicAkickCommandFixture) !void {
        for ([_]client_model.ClientId{ self.member, self.sibling, self.anonymous }) |id| {
            if (fixture.server.connFor(id)) |conn| {
                if (fixture.server.world.isMember("#atomic", worldIdFromClient(id)))
                    try std.testing.expect(conn.delivery_gap.load(.acquire));
                // A queued post-cut command must never author to the healthy
                // physical connection, even if World cleanup remains pending.
                const healthy = fixture.server.connFor(self.healthy).?;
                healthy.send_len = 0;
                healthy.send_offset = 0;
                try fixture.server.processLiveLine(id, conn, "PRIVMSG #atomic :forbidden-after-accepted-akick");
                try std.testing.expect(std.mem.indexOf(u8, healthy.send_buf[0..healthy.send_len], "forbidden-after-accepted-akick") == null);
            }
        }
        try std.testing.expect(fixture.server.world.isMember("#atomic", worldIdFromClient(self.healthy)));
        try std.testing.expect(!fixture.server.connFor(self.healthy).?.delivery_gap.load(.acquire));
        const healthy = fixture.server.connFor(self.healthy).?;
        healthy.send_len = 0;
        healthy.send_offset = 0;
        try fixture.server.processLiveLine(self.healthy, healthy, "PING :healthy-after-akick");
        try expectContains(healthy.send_buf[0..healthy.send_len], "PONG");
    }
};

test "AKICK command: every allocator cut preserves old policy or complete accepted local denial" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    // Census includes postcommit retire/projection/delivery work. Every observed
    // index is faulted using a fresh consistently-owned fixture, not guessed OOM.
    var census = std.testing.FailingAllocator.init(allocator, .{ .resize_fail_index = 0 });
    var allocation_count: usize = 0;
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const fixture = try AtomicAkickCommandFixture.create(census.allocator(), tmp.dir);
        defer fixture.deinit();
        const victims = try AtomicAkickVictims.prepare(fixture);
        const start = census.alloc_index;
        try fixture.command("CHANNEL AKICK #atomic ADD Bad*!*@* staged", "AKICK added on #atomic:");
        allocation_count = census.alloc_index - start;
        try victims.assertCut(fixture);
    }
    try std.testing.expect(allocation_count != 0);
    for (0..allocation_count) |cut| {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .resize_fail_index = 0 });
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const fixture = try AtomicAkickCommandFixture.create(failing.allocator(), tmp.dir);
        defer fixture.deinit();
        const victims = try AtomicAkickVictims.prepare(fixture);
        const before = try fixture.snapshot();
        defer before.deinit(allocator);
        const member_handle = fixture.server.sessions.resumeHandleForClient("member", monitorIdFromClient(victims.member)).?;
        const previous = fixture.server.sessions.tokenLocalChannelProjection(member_handle.token, "#atomic");
        const actor = fixture.server.connFor(fixture.actor_id).?;
        actor.send_len = 0;
        actor.send_offset = 0;
        failing.fail_index = failing.alloc_index + cut;
        const result = fixture.dispatch("CHANNEL AKICK #atomic ADD Bad*!*@* staged");
        failing.fail_index = std.math.maxInt(usize);
        const committed = fixture.server.chan_akick.count("#atomic") != 0;
        if (!committed) {
            _ = result catch {};
            const after = try fixture.snapshot();
            defer after.deinit(allocator);
            try std.testing.expect(std.mem.eql(u8, before.live, after.live));
            try std.testing.expect(std.mem.eql(u8, before.wal, after.wal));
            for ([_]client_model.ClientId{ victims.member, victims.sibling, victims.anonymous, victims.healthy }) |id|
                try std.testing.expect(fixture.server.world.isMember("#atomic", worldIdFromClient(id)));
            const restored = fixture.server.sessions.tokenLocalChannelProjection(member_handle.token, "#atomic");
            if (previous) |old| {
                try std.testing.expect(restored != null);
                try std.testing.expectEqual(old.present, restored.?.present);
                try std.testing.expectEqual(old.member_mode_bits, restored.?.member_mode_bits);
            } else try std.testing.expect(restored == null);
        } else {
            try result;
            try std.testing.expect(std.mem.indexOf(u8, actor.send_buf[0..actor.send_len], "FAIL CHANNEL") == null);
            // If final queue admission failed, the requester must have an exact
            // physical abort obligation rather than a false ADD failure.
            if (std.mem.indexOf(u8, actor.send_buf[0..actor.send_len], "AKICK added on #atomic:") == null)
                try std.testing.expect(actor.delivery_gap.load(.acquire));
            try victims.assertCut(fixture);
            var rows: [64]services_mod.AkickInfo = undefined;
            try std.testing.expectEqual(@as(usize, 1), (try fixture.services.channelAkickList("#atomic", "admin", &rows)).len);
        }
    }
}

// CACHE ONLY implemented packet regressions. These use the same real TLS
// pair/record adapter as protected MEDIA callers, actual registered dispatch,
// canonical Services SASL, and real Native/ICE-bound RTP UDP worker sockets.
// They do not claim a native TCP IRC control-plane handshake (external smoke
// owns that independent end-to-end boundary).
fn actualRetirementPackets(leg: RetirementPacketProof.Leg, cut: RetirementPacketProof.Cut) !void {
    std.debug.print("retirement-cut leg={s} cut={s} phase=begin\n", .{ @tagName(leg), @tagName(cut) });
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
    var workers_joined = false;
    defer if (!workers_joined) {
        server.native_media.requestStopAndWake();
        server.native_media.joinLegacyAfterStop() catch |err| std.debug.print("retirement worker cleanup native error={s} id={d}:{d}:{d}\n", .{ @errorName(err), a.id.shard, a.id.slot, a.id.gen });
        server.media_plane.requestStopAndWake();
        server.media_plane.joinLegacyAfterStop() catch |err| std.debug.print("retirement worker cleanup RTC error={s} id={d}:{d}:{d}\n", .{ @errorName(err), a.id.shard, a.id.slot, a.id.gen });
    };
    try RetirementPacketProof.warm(server, &primary_sockets, &primary, target, leg);
    try RetirementPacketProof.warm(server, &other_sockets, &other, target, leg);
    std.debug.print("retirement-cut leg={s} cut={s} phase=warm-positive-complete admin_live={any}\n", .{ @tagName(leg), @tagName(cut), server.connFor(owner.actor_id) != null });
    // A UDP receipt can precede release of its accepted egress pin. Establish
    // genuine worker quiescence for the successful channel-only cut; separate
    // queued and fault tests exercise retained/incomplete custody explicitly.
    const cut_deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    const native_pause = try server.native_media.requestPause(1);
    var native_resumed = false;
    defer if (!native_resumed) server.native_media.resumePaused(native_pause) catch unreachable;
    try server.native_media.awaitPaused(native_pause, cut_deadline);
    const rtc_pause = try server.media_plane.requestPause(1);
    var rtc_resumed = false;
    defer if (!rtc_resumed) server.media_plane.resumePaused(rtc_pause) catch unreachable;
    try server.media_plane.awaitPaused(rtc_pause, cut_deadline);
    switch (cut) {
        .part => try a.call("PART #atomic :retirement"),
        .media_leave => try a.call("MEDIA LEAVE #atomic"),
        .kick => try owner.command("KICK #atomic NativeAlice :retirement", "KICK #atomic NativeAlice"),
        .clear => try owner.command("CLEAR #atomic USERS ALLOW member :retirement", "CLEAR #atomic: removed"),
        .akick => try owner.command("CHANNEL AKICK #atomic ADD NativeAlice!*@* retirement", "AKICK added on #atomic:"),
        .quit => try a.call("QUIT :retirement"),
        .close => try server.closeConn(try tokenFromId(a.id), "retirement abrupt close"),
    }
    std.debug.print("retirement-cut leg={s} cut={s} phase=cut-dispatched\n", .{ @tagName(leg), @tagName(cut) });
    try server.native_media.resumePaused(native_pause);
    native_resumed = true;
    try server.media_plane.resumePaused(rtc_pause);
    rtc_resumed = true;
    // Fresh valid A credentials used successfully immediately before this cut.
    // B's healthy packet closes the actual receive/egress window; if A's packet
    // leaked, C would see that stale SSRC/stream before the expected B packet.
    try RetirementPacketProof.send(&primary_sockets[0], target, &primary[0], leg, 2);
    try RetirementPacketProof.send(&primary_sockets[1], target, &primary[1], leg, 2);
    try RetirementPacketProof.receive(&primary_sockets[2], &primary[2], &primary[1], leg);
    var unexpected: [1024]u8 = undefined;
    try std.testing.expect(primary_sockets[0].recvFrom(&unexpected) == null);
    try std.testing.expect(primary_sockets[1].recvFrom(&unexpected) == null);
    try RetirementPacketProof.send(&primary_sockets[2], target, &primary[2], leg, 2);
    try RetirementPacketProof.receive(&primary_sockets[1], &primary[1], &primary[2], leg);
    if (cut != .quit and cut != .close) {
        // Normal channel retirement must not revoke this same physical owner's
        // unrelated call. Full emergency-fence behavior has separate OOM tests.
        try RetirementPacketProof.send(&other_sockets[0], target, &other[0], leg, 2);
        try RetirementPacketProof.receive(&other_sockets[1], &other[1], &other[0], leg);
        try RetirementPacketProof.receive(&other_sockets[2], &other[2], &other[0], leg);
    }
    try RetirementPacketProof.send(&other_sockets[1], target, &other[1], leg, 3);
    try RetirementPacketProof.receive(&other_sockets[2], &other[2], &other[1], leg);
    std.debug.print("retirement-cut leg={s} cut={s} phase=packet-and-survivor-checks-complete\n", .{ @tagName(leg), @tagName(cut) });

    // Stop and join both packet workers before any final physical teardown.
    // Then drain real TLS output before each close so notifications emitted by
    // one owner's departure are observed by every still-live peer.
    server.native_media.requestStopAndWake();
    try server.native_media.joinLegacyAfterStop();
    server.media_plane.requestStopAndWake();
    try server.media_plane.joinLegacyAfterStop();
    workers_joined = true;

    try c.drain();
    try b.drain();
    try a.drain();
    try c.closeOwnedConnection();
    try c.drain();
    try b.drain();
    try a.drain();
    try b.closeOwnedConnection();
    try b.drain();
    try a.drain();
    try a.closeOwnedConnection();
    try a.drain();
}

test "retirement packets: actual native MAC workers obey PART KICK CLEAR AKICK MEDIA-LEAVE QUIT and close local cuts" {
    inline for (.{ RetirementPacketProof.Cut.part, .kick, .clear, .akick, .media_leave, .quit, .close }) |cut| {
        try actualRetirementPackets(.native, cut);
        std.debug.print("retirement-cut leg=native cut={s} phase=case-returned\n", .{@tagName(@as(RetirementPacketProof.Cut, cut))});
    }
}

test "retirement packets: authenticated ICE-bound RTC workers obey membership and physical close local cuts" {
    inline for (.{ RetirementPacketProof.Cut.part, .kick, .clear, .akick, .media_leave, .quit, .close }) |cut| {
        try actualRetirementPackets(.rtc, cut);
        std.debug.print("retirement-cut leg=rtc cut={s} phase=case-returned\n", .{@tagName(@as(RetirementPacketProof.Cut, cut))});
    }
}

// A resource-owning variant for deterministic fail-each-allocation/media cuts.
// Control-plane and every Domain/leaf allocation uses the same unarmed wrapper
// from construction; genuine worker pause removes allocator concurrency.
test "retirement packets: AKICK allocator failures after policy publication enforce native physical cuts and retain retry" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var saw_protected_failure = false;
    for ([_]?[]const u8{ null, "member" }) |account| {
        var census = std.testing.FailingAllocator.init(std.testing.allocator, .{ .resize_fail_index = 0 });
        var count: usize = 0;
        {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            const fixture = try RetirementFaultFixture.create(census.allocator(), tmp.dir, account);
            defer fixture.deinit();
            const paused = try fixture.pause(1);
            const begin = census.alloc_index;
            try fixture.owner.command("CHANNEL AKICK #atomic ADD NativeAlice!*@* bounded", "AKICK added on #atomic:");
            count = census.alloc_index - begin;
            try fixture.owner.server.native_media.resumePaused(paused.native);
            try fixture.owner.server.media_plane.resumePaused(paused.rtc);
            try fixture.proveRetired(2);
        }
        try std.testing.expect(count != 0);
        // Anonymous has no projection journal. Authenticated owner has a retained
        // absence intent; both must get the same irreversible physical fallback.
        for (0..count) |cut| {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .resize_fail_index = 0 });
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            const fixture = try RetirementFaultFixture.create(failing.allocator(), tmp.dir, account);
            defer fixture.deinit();
            const paused = try fixture.pause(1);
            var resumed = false;
            defer if (!resumed) {
                fixture.owner.server.native_media.resumePaused(paused.native) catch unreachable;
                fixture.owner.server.media_plane.resumePaused(paused.rtc) catch unreachable;
            };
            const original = try fixture.owner.snapshot();
            defer original.deinit(std.testing.allocator);
            const actor = fixture.owner.server.connFor(fixture.owner.actor_id).?;
            actor.send_len = 0;
            actor.send_offset = 0;
            failing.fail_index = failing.alloc_index + cut;
            const result = fixture.owner.dispatch("CHANNEL AKICK #atomic ADD NativeAlice!*@* bounded");
            failing.fail_index = std.math.maxInt(usize);
            const committed = fixture.owner.server.chan_akick.count("#atomic") == 1;
            if (committed) {
                try result;
                try std.testing.expect(std.mem.indexOf(u8, actor.send_buf[0..actor.send_len], "FAIL CHANNEL") == null);
                const source = fixture.owner.server.connFor(fixture.peers[0].id).?;
                if (source.delivery_gap.load(.acquire)) {
                    // A still-retained actual endpoint plus the exact gap proves
                    // the protected departure hit a failure, not just World PART.
                    var endpoints = fixture.owner.server.native_media.physical_endpoints.keyIterator();
                    while (endpoints.next()) |key| if (key.client.eql(fixture.peers[0].id)) {
                        saw_protected_failure = true;
                    };
                }
                try fixture.owner.server.native_media.resumePaused(paused.native);
                try fixture.owner.server.media_plane.resumePaused(paused.rtc);
                resumed = true;
                try fixture.proveRetired(2);
            } else {
                _ = result catch {};
                const after = try fixture.owner.snapshot();
                defer after.deinit(std.testing.allocator);
                try std.testing.expect(std.mem.eql(u8, original.live, after.live));
                try std.testing.expect(std.mem.eql(u8, original.wal, after.wal));
                try std.testing.expect(fixture.owner.server.world.isMember("#atomic", worldIdFromClient(fixture.peers[0].id)));
            }
        }
    }
    try std.testing.expect(saw_protected_failure);
}

test "retirement packets: accepted native egress queued before PART cannot cross the retired publisher cut" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try RetirementFaultFixture.create(std.testing.allocator, tmp.dir, null);
    defer fixture.deinit();
    const server = fixture.owner.server;
    const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
    const paused = try server.media_plane.requestPause(1);
    var resumed = false;
    defer if (!resumed) server.media_plane.resumePaused(paused) catch unreachable;
    try server.media_plane.awaitPaused(paused, std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    // Native ingress remains a real running UDP worker. The genuine Plane
    // pause retains its accepted FIFO custody instead of fabricating a row.
    try RetirementPacketProof.send(&fixture.sockets[0], fixture.destination, &fixture.credentials[0], .native, 2);
    const Observe = struct {
        server: *Server,
        domain: *media_routing.Domain,
        fn run(scope: *media_routing.Locked, ctx: @This()) !usize {
            return (try ctx.server.media_plane.routingEgressStateLocked(ctx.domain, scope)).queued;
        }
    };
    const deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (try domain.withLocked(Observe{ .server = server, .domain = domain }, Observe.run) < 2) {
        if (deadline.untilNow(std.testing.io).raw.nanoseconds >= 0) return error.TestTimeout;
        std.Thread.yield() catch {};
    }
    try fixture.peers[0].call("PART #atomic :queued retirement");
    try server.media_plane.resumePaused(paused);
    resumed = true;
    // This healthy packet follows the retained old queue jobs. Both receivers
    // must observe B/C, never the authenticated A packet accepted pre-cut.
    try fixture.proveRetired(3);
}

test "Wave 24: windowsRehashEligibleParsed admits live TLS process knobs without widening excluded fields" {
    var boot = config_format.Config{};
    boot.network.name = "Onyx";
    boot.limits.max_clones_per_ip = 2;
    boot.tls.debug_log = false;
    boot.tls.mooring_max_meshpass_len = 256;

    var live = boot;
    live.limits.max_clones_per_ip = 8;
    live.tls.debug_log = true;
    live.tls.mooring_max_meshpass_len = 512;
    try std.testing.expect(LinuxServer.windowsRehashEligibleParsed(&boot, &live));

    var cleared = boot;
    cleared.tls.mooring_max_meshpass_len = null;
    try std.testing.expect(LinuxServer.windowsRehashEligibleParsed(&boot, &cleared));

    var bad = live;
    bad.tls.cert_path = "other.pem";
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &bad));
    bad = live;
    bad.tls.key_path = "other.key";
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &bad));
    bad = live;
    bad.tls.dns_name = "other.test";
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &bad));
    bad = live;
    bad.limits.max_clones_per_net = 10;
    try std.testing.expect(!LinuxServer.windowsRehashEligibleParsed(&boot, &bad));
}

test "Wave 24: reapRetiredMediaRecorders clears retired blocker while active recorder stays blocked" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const server = try alloc.create(Server);
    defer alloc.destroy(server);
    server.initInPlace(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    defer server_mod.current_reactor = null;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const rec_dir = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/recordings", .{tmp.sub_path});
    defer alloc.free(rec_dir);
    server.config.crypto_io = std.testing.io;
    server.config.media_recording_dir = rec_dir;
    server.config.media_recording_enabled = true;

    try std.testing.expect(server.startMediaRecorder("#active"));
    try std.testing.expect(server.startMediaRecorder("#retired"));
    try std.testing.expect(server.stopMediaRecorder("#retired"));
    server.reapRetiredMediaRecorders();
    try std.testing.expect(server.media_recorders.get("#retired") == null);
    try std.testing.expect(server.media_recorders.get("#active") != null);
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.media_recording, server.upgradeContinuityBlockerLocked().?);

    try std.testing.expect(server.stopMediaRecorder("#active"));
    server.reapRetiredMediaRecorders();
    try std.testing.expect(server.media_recorder_head == null);
    try std.testing.expect(server.upgradeContinuityBlockerLocked() == null);
}
