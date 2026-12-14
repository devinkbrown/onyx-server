// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Helix live upgrade, mesh S2S, session replica, relay, DST, and audit tests
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");
const LinuxServer = server_mod.LinuxServer;

const Config = server_mod.Config;
const ConnState = server_mod.ConnState;
const E2eeGroupRetryWork = server_mod.E2eeGroupRetryWork;
const HistoryStore = server_mod.HistoryStore;
const LiveClient = server_mod.LiveClient;
const MeshBurstStage = server_mod.MeshBurstStage;
const MeshPeerSeen = server_mod.MeshPeerSeen;
const O6Remote = server_mod.O6Remote;
const Q04ExplainFixture = server_mod.Q04ExplainFixture;
const Reactor = server_mod.Reactor;
const RelayV2RetryWork = server_mod.RelayV2RetryWork;
const Server = server_mod.Server;
const SessionReplayTestPair = server_mod.SessionReplayTestPair;
const UpgradePhysicalOwnersForTest = server_mod.UpgradePhysicalOwnersForTest;
const account_verify_mod = server_mod.account_verify_mod;
const acquireHeavyMeshAcceptanceTestLock = server_mod.acquireHeavyMeshAcceptanceTestLock;
const addTestLocalClient = server_mod.addTestLocalClient;
const addTestRelayHomes = server_mod.addTestRelayHomes;
const admitAndQuiesceSecuredFixtureForTest = server_mod.admitAndQuiesceSecuredFixtureForTest;
const adoptUpgradePiecesForTest = server_mod.adoptUpgradePiecesForTest;
const adoptUpgradeStreamForTest = server_mod.adoptUpgradeStreamForTest;
const appendCurrentMandatoryUpgradeStateForTest = server_mod.appendCurrentMandatoryUpgradeStateForTest;
const applyTestRemoteSessionReplica = server_mod.applyTestRemoteSessionReplica;
const attachment_delivery_spool = server_mod.attachment_delivery_spool;
const backoff = server_mod.backoff;
const builtin = server_mod.builtin;
const certfp_bind_mod = server_mod.certfp_bind_mod;
const channel_prop_event = server_mod.channel_prop_event;
const client_model = server_mod.client_model;
const closeFd = server_mod.closeFd;
const config_format = server_mod.config_format;
const connectLoopback = server_mod.connectLoopback;
const copyTestSendQ = server_mod.copyTestSendQ;
const countOccurrences = server_mod.countOccurrences;
const createTestServer = server_mod.createTestServer;
const crypto_sign = server_mod.crypto_sign;
const default_sendq_cap = server_mod.default_sendq_cap;
const dns = server_mod.dns;
const dnsbl_resolver = server_mod.dnsbl_resolver;
const e2ee_group_retry_frame_budget = server_mod.e2ee_group_retry_frame_budget;
const e2ee_policy = server_mod.e2ee_policy;
const encodeTestMediaHandshake = server_mod.encodeTestMediaHandshake;
const encodeUpgradeStreamWithLegacyV3SessionsForTest = server_mod.encodeUpgradeStreamWithLegacyV3SessionsForTest;
const entity_prop_event = server_mod.entity_prop_event;
const eventHistoryBytesForTest = server_mod.eventHistoryBytesForTest;
const event_history_mod = server_mod.event_history_mod;
const event_spine = server_mod.event_spine;
const event_spine_replay_guard = server_mod.event_spine_replay_guard;
const expectContains = server_mod.expectContains;
const expectMeshPeerVisible = server_mod.expectMeshPeerVisible;
const extractMsgid = server_mod.extractMsgid;
const extractTimeTag = server_mod.extractTimeTag;
const flood_guard = server_mod.flood_guard;
const gapA11ClearQueued = server_mod.gapA11ClearQueued;
const gapA11HoldOtherCadences = server_mod.gapA11HoldOtherCadences;
const gapA11QueuedWire = server_mod.gapA11QueuedWire;
const gapA11RosterHas = server_mod.gapA11RosterHas;
const gapA3Exchange = server_mod.gapA3Exchange;
const gapA4HistoryId = server_mod.gapA4HistoryId;
const gapA4ReplayShowsPeer = server_mod.gapA4ReplayShowsPeer;
const gapO6FloodVerdicts = server_mod.gapO6FloodVerdicts;
const gapO6Join = server_mod.gapO6Join;
const gapO6Remote = server_mod.gapO6Remote;
const gapP2Say = server_mod.gapP2Say;
const gapP4BodyIndexed = server_mod.gapP4BodyIndexed;
const gapP4Newest = server_mod.gapP4Newest;
const gapP4RoomBody = server_mod.gapP4RoomBody;
const gapP4SearchHas = server_mod.gapP4SearchHas;
const gapP4Send = server_mod.gapP4Send;
const guise_mod = server_mod.guise_mod;
const helix_capsule = server_mod.helix_capsule;
const helix_live = server_mod.helix_live;
const history_checkpoint = server_mod.history_checkpoint;
const ircLineContaining = server_mod.ircLineContaining;
const irc_line = server_mod.irc_line;
const ircx_prop_store = server_mod.ircx_prop_store;
const linux = server_mod.linux;
const list = server_mod.list;
const lockSpin = server_mod.lockSpin;
const lotus = server_mod.lotus;
const m02QueuedLen = server_mod.m02QueuedLen;
const m07DeliverV2ToRemote = server_mod.m07DeliverV2ToRemote;
const m07HeapLink = server_mod.m07HeapLink;
const m07ReleaseMovedPair = server_mod.m07ReleaseMovedPair;
const maintenance_plan = server_mod.maintenance_plan;
const membership_resync_interval_ms = server_mod.membership_resync_interval_ms;
const mesh_anti_entropy_bounds = server_mod.mesh_anti_entropy_bounds;
const mesh_backpressure = server_mod.mesh_backpressure;
const mesh_clock_mod = server_mod.mesh_clock_mod;
const mesh_clock_snapshot = server_mod.mesh_clock_snapshot;
const mesh_quit_setter = server_mod.mesh_quit_setter;
const message_relay = server_mod.message_relay;
const message_relay_v2 = server_mod.message_relay_v2;
const migration_relay = server_mod.migration_relay;
const min_s2s_sendq_cap = server_mod.min_s2s_sendq_cap;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const msgid_mod = server_mod.msgid_mod;
const native_windows_acme = server_mod.native_windows_acme;
const node_identity = server_mod.node_identity;
const oper_cred_share = server_mod.oper_cred_share;
const oper_event = server_mod.oper_event;
const oper_grant_snapshot = server_mod.oper_grant_snapshot;
const oper_mod = server_mod.oper_mod;
const parseHostPort = server_mod.parseHostPort;
const password_reset = server_mod.password_reset;
const physical_connection_relation = server_mod.physical_connection_relation;
const platform = server_mod.platform;
const posix = server_mod.posix;
const presence_channel = server_mod.presence_channel;
const prop_checkpoint = server_mod.prop_checkpoint;
const pumpLinkPair = server_mod.pumpLinkPair;
const q04SubjectCommand = server_mod.q04SubjectCommand;
const raid_shield = server_mod.raid_shield;
const rawAppendToConn = server_mod.rawAppendToConn;
const reactor_mod = server_mod.reactor_mod;
const read_marker_store = server_mod.read_marker_store;
const recvUntil = server_mod.recvUntil;
const rehashTmpPath = server_mod.rehashTmpPath;
const rejectUpgradePiecesForTest = server_mod.rejectUpgradePiecesForTest;
const relay_v2_event_log = server_mod.relay_v2_event_log;
const relay_v2_outbox = server_mod.relay_v2_outbox;
const relay_v2_replay_guard = server_mod.relay_v2_replay_guard;
const relay_v2_retry_frame_budget = server_mod.relay_v2_retry_frame_budget;
const reserveTwoLoopbackPorts = server_mod.reserveTwoLoopbackPorts;
const resetTestSendQ = server_mod.resetTestSendQ;
const route_cost = server_mod.route_cost;
const runBouncerRewindScenario = server_mod.runBouncerRewindScenario;
const s2s_link = server_mod.s2s_link;
const s2s_peer_mod = server_mod.s2s_peer_mod;
const s2s_snapshot = server_mod.s2s_snapshot;
const sameSockaddrIn = server_mod.sameSockaddrIn;
const server_name = server_mod.server_name;
const services_mod = server_mod.services_mod;
const session_attachment_revoke = server_mod.session_attachment_revoke;
const session_capsule = server_mod.session_capsule;
const session_migrate = server_mod.session_migrate;
const session_reclaim_attachment = server_mod.session_reclaim_attachment;
const session_replica_v2 = server_mod.session_replica_v2;
const session_snapshot = server_mod.session_snapshot;
const sessions_mod = server_mod.sessions_mod;
const sign_mod = server_mod.sign_mod;
const silence = server_mod.silence;
const sockaddrForHost = server_mod.sockaddrForHost;
const sockaddrIn6 = server_mod.sockaddrIn6;
const sockaddrIn6FromV4 = server_mod.sockaddrIn6FromV4;
const sockaddrIn6FromV6 = server_mod.sockaddrIn6FromV6;
const stopThreadedServer = server_mod.stopThreadedServer;
const testSleepMs = server_mod.testSleepMs;
const tokenFromId = server_mod.tokenFromId;
const upgradeAttachmentDeliveryBytesForTest = server_mod.upgradeAttachmentDeliveryBytesForTest;
const upgradeEventReplayBytesForTest = server_mod.upgradeEventReplayBytesForTest;
const upgradeOperGrantBytesForTest = server_mod.upgradeOperGrantBytesForTest;
const upgradePieceBytesForTest = server_mod.upgradePieceBytesForTest;
const upgradeRelayEventLogBytesForTest = server_mod.upgradeRelayEventLogBytesForTest;
const upgradeRelayOutboxBytesForTest = server_mod.upgradeRelayOutboxBytesForTest;
const upgradeRelayReplayBytesForTest = server_mod.upgradeRelayReplayBytesForTest;
const validateMeshAdmissionSecurity = server_mod.validateMeshAdmissionSecurity;
const warden = server_mod.warden;
const webhook_mod = server_mod.webhook_mod;
const windows_ipv6_scope = server_mod.windows_ipv6_scope;
const worldIdFromClient = server_mod.worldIdFromClient;
const world_model = server_mod.world_model;
const writeAllFd = server_mod.writeAllFd;

test "mesh admission roots require secured S2S identity and crypto" {
    try validateMeshAdmissionSecurity(.{ .port = 0 });

    const roots = &[_][]const u8{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
    try std.testing.expectError(
        error.MeshAdmissionRequiresSecuredS2s,
        validateMeshAdmissionSecurity(.{ .port = 0, .mesh_admission_roots = roots }),
    );

    const seed = @as([32]u8, @splat(0x44));
    var ident = try node_identity.fromSeed(seed, "local");
    defer ident.deinit();
    try std.testing.expectError(
        error.MeshAdmissionRequiresSecuredS2s,
        validateMeshAdmissionSecurity(.{ .port = 0, .mesh_admission_roots = roots, .node_identity = &ident }),
    );
    try validateMeshAdmissionSecurity(.{
        .port = 0,
        .mesh_admission_roots = roots,
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    });
}

test "Q04 EXPLAIN audit reader alone cannot discover a hidden channel" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    f.auditReader(false);
    _ = try f.server.world.join("#hidden", worldIdFromClient(f.subject_id));
    _ = try f.server.world.setChannelFlag("#hidden", .secret, true);
    const hidden = try std.testing.allocator.dupe(u8, try f.command("ACCESS #hidden EXPLAIN Q04Subject"));
    defer std.testing.allocator.free(hidden);
    try std.testing.expectEqualSlices(u8, hidden, try f.command("ACCESS #does-not-exist EXPLAIN Q04Subject"));
    try expectContains(hidden, "ACCESS EXPLAIN unavailable");
    try std.testing.expect(std.mem.indexOf(u8, hidden, "#hidden") == null);
    f.viewer().session.oper_priv = oper_mod.OperPrivileges.initMany(&.{ .audit_read, .oper_spy });
    const visible = try f.command("ACCESS #hidden EXPLAIN Q04Subject");
    try expectContains(visible, "rule=already_member");
    // The selfhidden contract stays conservative even for a visibility operator.
    try expectContains(try f.command("ACCESS #hidden EXPLAIN"), "ACCESS EXPLAIN unavailable");
}

test "Q04 EXPLAIN override snapshot emits no audit but actual JOIN retains override effects" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    f.subject().session.is_oper = true;
    f.subject().session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.oper_override});
    f.subject().session.umodes.add(.override);
    _ = try f.server.world.setChannelExtFlag("#explain", .authonly, true);
    try f.server.access.add("#explain", .deny, "Q04Subject!*@*", "PrivateOverrideIssuer", null);
    const audit_before = f.server.oper_audit.count;
    const gate = f.server.joinPolicyGate(f.subject(), f.subject_id, "#explain", null, false);
    try std.testing.expect(gate.numeric == null and gate.override_used);
    try std.testing.expectEqual(audit_before, f.server.oper_audit.count);
    try std.testing.expect(!(try f.server.joinDenied(f.subject(), f.subject_id, "#explain", null, true)));
    try std.testing.expectEqual(audit_before + 2, f.server.oper_audit.count);
}

test "Q04 ACCESS EXPLAIN SPEAK hides network silence without audit_read and never touches slowmode" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    _ = try f.server.world.join("#explain", worldIdFromClient(f.subject_id));

    try f.server.shuns.add(.{ .mask = "Q04Subject", .reason = "q04 stealth", .set_by = "test", .created_ms = 0 });
    const own = try q04SubjectCommand(&f, "ACCESS #explain EXPLAIN * SPEAK");
    try expectContains(own, "result=policy_allow rule=allow");
    try expectContains(own, "silence=not_disclosed");
    // The refactored senderSilenced still drops the shunned sender.
    resetTestSendQ(f.viewer());
    _ = try q04SubjectCommand(&f, "PRIVMSG #explain :q04shunned");
    try std.testing.expect(std.mem.indexOf(u8, f.viewer().send_buf[0..f.viewer().send_len], "q04shunned") == null);
    f.auditReader(false);
    const audited = try f.command("ACCESS #explain EXPLAIN Q04Subject SPEAK");
    try expectContains(audited, "result=policy_deny rule=silenced");
    try expectContains(audited, "silence=shun");
    try std.testing.expect(f.server.shuns.remove("Q04Subject"));
    f.subject().gagged = true;
    try expectContains(try f.command("ACCESS #explain EXPLAIN Q04Subject SPEAK"), "silence=gag");
    f.subject().gagged = false;

    _ = try f.server.props.setProp(.{ .kind = .channel, .id = "#explain" }, "SLOWMODE", "30", .{ .id = "test", .access = .host });
    try expectContains(try q04SubjectCommand(&f, "ACCESS #explain EXPLAIN * SPEAK"), "result=policy_allow rule=allow");
    try std.testing.expectEqual(@as(usize, 0), f.server.slowmode_last.count());
    resetTestSendQ(f.viewer());
    _ = try q04SubjectCommand(&f, "PRIVMSG #explain :q04first");
    try expectContains(f.viewer().send_buf[0..f.viewer().send_len], "q04first");
    try std.testing.expectEqual(@as(usize, 1), f.server.slowmode_last.count());
    var key_buf: [Server.slowmode_key_max]u8 = undefined;
    const key = Server.slowmodeKey("#explain", "Q04Subject", &key_buf).?;
    const recorded = f.server.slowmode_last.get(key).?;
    try expectContains(try q04SubjectCommand(&f, "ACCESS #explain EXPLAIN * SPEAK"), "result=policy_deny rule=slowmode");
    try std.testing.expectEqual(@as(usize, 1), f.server.slowmode_last.count());
    try std.testing.expectEqual(recorded, f.server.slowmode_last.get(key).?);
    try expectContains(try q04SubjectCommand(&f, "PRIVMSG #explain :q04second"), "(slowmode)");
}

test "mesh peer-count publish and RTT probe refuse a sibling (non-reactor-0) caller" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;

    // Seed the shared mesh identity/RTT state as reactor 0 would have already
    // published it, then call both functions with `server_mod.current_reactor` pinned to
    // reactor 1 — the shard that never holds an S2S link. docs/audit/
    // timer-guard-0.7.md P0-TG-2: neither call may move anything from here,
    // and the RTT throttle specifically must not advance ahead of its guard
    // (guard theft) even though nothing on this shard gets probed.
    server_mod.current_reactor = &server.reactors[0];
    const seeded_name = "reactor0-peer.test";
    try server.storePublishedMeshPeers(&.{.{ .name = seeded_name }});
    server.last_peer_rtt_probe_ms = 12_345;

    // A connection on the sibling reactor that WOULD be probed and WOULD zero
    // the published peer table if the guard were absent — proves the internal
    // guard, not merely an empty client table on reactor 1, stops the work.
    server_mod.current_reactor = &server.reactors[1];
    const id = try server.rx().clients.alloc(ConnState.init(-1));
    defer _ = server.rx().clients.free(id);

    server.publishPeerCount();
    server.maybeProbeMeshPeerRtt();

    try std.testing.expectEqualStrings(seeded_name, server.mesh_published_peers.items[0].name);
    try std.testing.expectEqual(@as(u32, 1), server.net_peer_count.load(.acquire));
    try std.testing.expectEqual(@as(i64, 12_345), server.last_peer_rtt_probe_ms);

    // Called from the owning reactor, both are free to act: the stale peer
    // identity is replaced by today's (empty, on this fixture) reactor-0
    // roster, and the RTT throttle legitimately advances.
    server_mod.current_reactor = &server.reactors[0];
    server.publishPeerCount();
    server.maybeProbeMeshPeerRtt();
    try std.testing.expectEqual(@as(u32, 0), server.net_peer_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), server.mesh_published_peers.items.len);
    try std.testing.expect(server.last_peer_rtt_probe_ms != 12_345);
}

test "published mesh peers grow past the old 32 by 64 ceiling" {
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

    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x5c)), "growth.test");
    defer ident.deinit();
    server.config.node_identity = &ident;

    var long_name: [200]u8 = @splat('n');
    long_name[0] = 'P';
    const key: [crypto_sign.public_key_len]u8 = @splat(0xab);
    const origin = ident.shortId() +% 1;

    var name_buf: [39][8]u8 = undefined;
    var rows: [40]MeshPeerSeen = undefined;
    for (0..39) |i| {
        const n = std.fmt.bufPrint(&name_buf[i], "p{d:0>3}", .{i}) catch unreachable;
        rows[i] = .{ .name = n };
    }
    rows[39] = .{
        .name = &long_name,
        .node_id = origin,
        .public_key = key,
        .public_key_present = true,
    };
    try server.storePublishedMeshPeers(&rows);

    const snap = try server.readPeerNames();
    defer snap.deinit();
    try std.testing.expectEqual(@as(usize, 40), snap.count);
    try std.testing.expectEqual(@as(u32, 40), server.net_peer_count.load(.acquire));
    try std.testing.expectEqualStrings("p000", snap.name(0));
    try std.testing.expectEqualStrings(&long_name, snap.name(39));
    try std.testing.expectEqual(@as(usize, 200), server.mesh_published_peers.items[39].name.len);

    const signed = session_reclaim_attachment.SignedClaim{
        .claim = .{
            .kind = .create_new,
            .account = "",
            .group_token = @splat(0),
            .attachment_id = .{ .raw = @splat(0) },
            .origin_node = 0,
            .destination_node = 0,
            .issued_at_ms = 0,
            .expires_at_ms = 0,
            .nonce = 0,
        },
        .signer = key,
        .signature = @splat(0),
        .transcript = &.{},
        .wire = &.{},
    };
    const route = server.trustedReclaimRoute(origin, signed) orelse return error.TestUnexpectedResult;
    defer switch (route) {
        .local => {},
        .remote => |remote| allocator.free(remote.name),
    };
    switch (route) {
        .local => return error.TestUnexpectedResult,
        .remote => |remote| try std.testing.expectEqualStrings(&long_name, remote.slice()),
    }
}

test "DST GAP-A11 maintenance reactor re-bursts the local roster on the membership interval" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var left = try SessionReplayTestPair.initWithSeeds(allocator, 0xA1, 0xA2);
    defer left.deinit();
    var right = try SessionReplayTestPair.initWithSeeds(allocator, 0xA3, 0xA4);
    defer right.deinit();
    left.a.clearOutbound();
    left.b.clearOutbound();
    right.a.clearOutbound();
    right.b.clearOutbound();

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .node_id = left.ida.shortId(),
        .server_name = "reburs-home.test",
        .node_identity = &left.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    server_mod.current_reactor = &server.reactors[0];

    const alice = try addTestLocalClient(&server, "ReburstA", null);
    const bob = try addTestLocalClient(&server, "ReburstB", null);
    _ = try server.world.join("#reburs", worldIdFromClient(alice));
    _ = try server.world.join("#reburs", worldIdFromClient(bob));
    server.connFor(alice).?.session.registration.registered = true;
    server.connFor(bob).?.session.registration.registered = true;
    const fresh_activity = server.nowMs();
    server.connFor(alice).?.last_activity_ms = fresh_activity;
    server.connFor(bob).?.last_activity_ms = fresh_activity;

    const left_id = try server.rx().clients.alloc(ConnState.init(-1));
    const left_peer = server.rx().clients.get(left_id).?;
    left_peer.overflow_allocator = allocator;
    left_peer.token = try tokenFromId(left_id);
    left_peer.send_armed = true;
    left_peer.sendq_cap = default_sendq_cap;
    left_peer.s2s_secured = &left.a;
    left_peer.s2s_burst_done = true;
    const right_id = try server.rx().clients.alloc(ConnState.init(-1));
    const right_peer = server.rx().clients.get(right_id).?;
    right_peer.overflow_allocator = allocator;
    right_peer.token = try tokenFromId(right_id);
    right_peer.send_armed = true;
    right_peer.sendq_cap = default_sendq_cap;
    right_peer.s2s_secured = &right.a;
    right_peer.s2s_burst_done = true;
    defer {
        left_peer.s2s_secured = null;
        right_peer.s2s_secured = null;
        _ = server.rx().clients.free(left_id);
        _ = server.rx().clients.free(right_id);
    }
    // This test pins the GAP-A11 roster copy of the unconditional periodic
    // burst. The M03 digest exchange (which defers the burst to the peer's
    // DIGEST_NEED) is covered by the "mesh M03 digest exchange" tests.
    (left.a.inner orelse return error.TestExpectedEqual).peer.peer_supports_digest_sync = false;
    (right.a.inner orelse return error.TestExpectedEqual).peer.peer_supports_digest_sync = false;

    // Before the planned wake, reactor 0 does not copy the world.
    gapA11HoldOtherCadences(&server);
    server.last_membership_resync_ms = server.nowMs();
    server.anti_entropy_wake_ms = server.nowU64() + 1_000;
    const quiet = server.anti_entropy_wake_ms;
    gapA11ClearQueued(left_peer);
    gapA11ClearQueued(right_peer);
    server.onTimerTick();
    try std.testing.expectEqual(quiet, server.anti_entropy_wake_ms);
    try std.testing.expectEqual(@as(usize, 0), left_peer.send_len);
    try std.testing.expectEqual(@as(usize, 0), right_peer.send_len);

    // A sibling reactor must not consume the shared wake or emit the copy.
    server.last_membership_resync_ms = server.nowMs() - membership_resync_interval_ms;
    server.anti_entropy_wake_ms = server.nowU64();
    const planted = server.anti_entropy_wake_ms;
    server_mod.current_reactor = &server.reactors[1];
    server.onTimerTick();
    try std.testing.expectEqual(planted, server.anti_entropy_wake_ms);
    try std.testing.expectEqual(@as(usize, 0), left_peer.send_len);
    try std.testing.expectEqual(@as(usize, 0), right_peer.send_len);

    // Reactor 0 copies the whole local roster to every established peer.
    server_mod.current_reactor = &server.reactors[0];
    gapA11HoldOtherCadences(&server);
    server.onTimerTick();
    try std.testing.expect(server.anti_entropy_wake_ms > planted);
    const left_wire = try gapA11QueuedWire(allocator, left_peer);
    defer allocator.free(left_wire);
    const right_wire = try gapA11QueuedWire(allocator, right_peer);
    defer allocator.free(right_wire);
    try std.testing.expect(left_wire.len > 0);
    try std.testing.expect(right_wire.len > 0);
    const fed_at: u64 = @intCast(@max(@as(i64, 0), server.nowMs()));
    try left.b.feed(left_wire, fed_at);
    left.b.processDeferredResidenceFrames(fed_at);
    server.discardIdentityTransitions(&left.b);
    try right.b.feed(right_wire, fed_at);
    right.b.processDeferredResidenceFrames(fed_at);
    server.discardIdentityTransitions(&right.b);
    const left_members = left.b.channelMembers("#reburs");
    const right_members = right.b.channelMembers("#reburs");
    try std.testing.expectEqual(@as(usize, 2), left_members.len);
    try std.testing.expectEqual(@as(usize, 2), right_members.len);
    try std.testing.expect(gapA11RosterHas(left_members, "ReburstA"));
    try std.testing.expect(gapA11RosterHas(left_members, "ReburstB"));
    try std.testing.expect(gapA11RosterHas(right_members, "ReburstA"));
    try std.testing.expect(gapA11RosterHas(right_members, "ReburstB"));

    // A later tick before the planned wake does not copy the world again.
    const stamped = server.anti_entropy_wake_ms;
    gapA11HoldOtherCadences(&server);
    gapA11ClearQueued(left_peer);
    gapA11ClearQueued(right_peer);
    server.onTimerTick();
    try std.testing.expectEqual(stamped, server.anti_entropy_wake_ms);
    try std.testing.expectEqual(@as(usize, 0), left_peer.send_len);
    try std.testing.expectEqual(@as(usize, 0), right_peer.send_len);
}

test "M02 mesh maintenance tick schedules per-link anti-entropy by quiet streak, divergence, and hard backlog" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var left = try SessionReplayTestPair.initWithSeedsAndNames(allocator, 0xB1, 0xB2, "m02-home-l.test", "m02-left.test");
    defer left.deinit();
    var right = try SessionReplayTestPair.initWithSeedsAndNames(allocator, 0xB3, 0xB4, "m02-home-r.test", "m02-right.test");
    defer right.deinit();
    left.a.clearOutbound();
    left.b.clearOutbound();
    right.a.clearOutbound();
    right.b.clearOutbound();

    var sim = reactor_mod.SimReactor.init(10_000_000);
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .node_id = left.ida.shortId(),
        .server_name = "m02-home.test",
        .node_identity = &left.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
        .reactor = sim.reactor(),
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    server_mod.current_reactor = &server.reactors[0];

    const alice = try addTestLocalClient(&server, "M02Alice", null);
    _ = try server.world.join("#m02", worldIdFromClient(alice));
    server.connFor(alice).?.session.registration.registered = true;
    server.connFor(alice).?.last_activity_ms = server.nowMs();

    const left_id = try server.rx().clients.alloc(ConnState.init(-1));
    const left_peer = server.rx().clients.get(left_id).?;
    left_peer.overflow_allocator = allocator;
    left_peer.token = try tokenFromId(left_id);
    left_peer.send_armed = true;
    left_peer.sendq_cap = default_sendq_cap;
    left_peer.s2s_secured = &left.a;
    left_peer.s2s_burst_done = true;
    const right_id = try server.rx().clients.alloc(ConnState.init(-1));
    const right_peer = server.rx().clients.get(right_id).?;
    right_peer.overflow_allocator = allocator;
    right_peer.token = try tokenFromId(right_id);
    right_peer.send_armed = true;
    right_peer.sendq_cap = default_sendq_cap;
    right_peer.s2s_secured = &right.a;
    right_peer.s2s_burst_done = true;
    defer {
        left_peer.s2s_secured = null;
        right_peer.s2s_secured = null;
        _ = server.rx().clients.free(left_id);
        _ = server.rx().clients.free(right_id);
    }

    const left_name = LinuxServer.establishedPeerName(left_peer) orelse return error.TestExpectedEqual;
    const right_name = LinuxServer.establishedPeerName(right_peer) orelse return error.TestExpectedEqual;
    try std.testing.expect(!std.mem.eql(u8, left_name, right_name));
    server.markPeerHealth(left_name, .established);
    server.markPeerHealth(right_name, .established);
    const left_health = server.peer_health.get(left_name) orelse return error.TestExpectedEqual;
    const right_health = server.peer_health.get(right_name) orelse return error.TestExpectedEqual;
    const left_inner = left.a.inner orelse return error.TestExpectedEqual;
    // This test pins the M02 cadence of the unconditional periodic burst.
    // The M03 digest exchange (which defers the burst to the peer's
    // DIGEST_NEED) is covered by the "mesh M03 digest exchange" tests.
    left_inner.peer.peer_supports_digest_sync = false;
    (right.a.inner orelse return error.TestExpectedEqual).peer.peer_supports_digest_sync = false;

    // First wake: never-bursted links are both admitted and stamped.
    gapA11HoldOtherCadences(&server);
    gapA11ClearQueued(left_peer);
    gapA11ClearQueued(right_peer);
    const t0 = server.nowU64();
    server.onTimerTick();
    try std.testing.expect(m02QueuedLen(left_peer) > 0);
    try std.testing.expect(m02QueuedLen(right_peer) > 0);
    try std.testing.expectEqual(t0, left_peer.last_periodic_burst_ms);
    try std.testing.expectEqual(t0, right_peer.last_periodic_burst_ms);
    try std.testing.expectEqual(@as(u32, 1), left_health.anti_entropy_quiet_repairs);
    try std.testing.expectEqual(@as(u32, 1), right_health.anti_entropy_quiet_repairs);
    try std.testing.expectEqual(@as(?u64, t0), left_health.last_anti_entropy_ms);
    // One quiet round doubles the 30s floor to the 60s ceiling; the daemon
    // sleeps straight to it instead of the historical 30s poll.
    try std.testing.expectEqual(t0 + 60_000, server.anti_entropy_wake_ms);

    // Halfway to the wake nothing is re-burst and the wake is not consumed.
    sim.advance(30_000);
    gapA11ClearQueued(left_peer);
    gapA11ClearQueued(right_peer);
    server.onTimerTick();
    try std.testing.expectEqual(@as(usize, 0), m02QueuedLen(left_peer));
    try std.testing.expectEqual(@as(usize, 0), m02QueuedLen(right_peer));
    try std.testing.expectEqual(t0 + 60_000, server.anti_entropy_wake_ms);

    // A real inbound divergence on the left link resets only its streak.
    left_inner.peer.membership_divergence_applied +|= 1;
    sim.advance(30_000);
    const t1 = server.nowU64();
    gapA11ClearQueued(left_peer);
    gapA11ClearQueued(right_peer);
    server.onTimerTick();
    try std.testing.expect(m02QueuedLen(left_peer) > 0);
    try std.testing.expect(m02QueuedLen(right_peer) > 0);
    try std.testing.expectEqual(left_inner.peer.membership_divergence_applied, left_peer.last_membership_divergence_applied);
    try std.testing.expectEqual(@as(u32, 1), left_health.anti_entropy_quiet_repairs);
    try std.testing.expectEqual(@as(u32, 2), right_health.anti_entropy_quiet_repairs);
    try std.testing.expectEqual(t1, left_peer.last_periodic_burst_ms);
    try std.testing.expectEqual(t1 + 60_000, server.anti_entropy_wake_ms);

    // Hard backlog holds a due, not-yet-stale link back, and the next wake
    // jumps to its stale point instead of polling every tick.
    left_inner.peer.membership_divergence_applied +|= 1;
    left_health.noteSendBacklog(mesh_anti_entropy_bounds.backlog_hard_bytes);
    server.anti_entropy_wake_ms = t1 + 30_000;
    sim.advance(30_000);
    gapA11ClearQueued(left_peer);
    gapA11ClearQueued(right_peer);
    server.onTimerTick();
    try std.testing.expectEqual(@as(u32, 0), left_health.anti_entropy_quiet_repairs);
    try std.testing.expectEqual(@as(usize, 0), m02QueuedLen(left_peer));
    try std.testing.expectEqual(@as(usize, 0), m02QueuedLen(right_peer));
    try std.testing.expectEqual(t1, left_peer.last_periodic_burst_ms);
    try std.testing.expectEqual(t1 + 60_000, server.anti_entropy_wake_ms);

    // Once stale, the backlogged link bypasses the load gate: no link waits
    // past the 60s ceiling.
    sim.advance(30_000);
    const t2 = server.nowU64();
    gapA11ClearQueued(left_peer);
    gapA11ClearQueued(right_peer);
    server.onTimerTick();
    try std.testing.expect(m02QueuedLen(left_peer) > 0);
    try std.testing.expect(m02QueuedLen(right_peer) > 0);
    try std.testing.expectEqual(t2, left_peer.last_periodic_burst_ms);
    try std.testing.expectEqual(t2, right_peer.last_periodic_burst_ms);

    // A wake planned beyond one ceiling can only follow a clock step back;
    // the next tick re-plans rather than starving every link.
    server.anti_entropy_wake_ms = server.nowU64() + 10 * mesh_anti_entropy_bounds.max_interval_ms;
    gapA11ClearQueued(left_peer);
    gapA11ClearQueued(right_peer);
    server.onTimerTick();
    try std.testing.expect(server.anti_entropy_wake_ms <= server.nowU64() + mesh_anti_entropy_bounds.max_interval_ms);
    try std.testing.expectEqual(@as(usize, 0), m02QueuedLen(left_peer));
    try std.testing.expectEqual(@as(usize, 0), m02QueuedLen(right_peer));
}

test "isMaintenanceReactor is false off reactor 0 and onTimerTick leaves shared last_*_ms still" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .event_history_path = "event-history.snapshot",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;

    try std.testing.expect(!server.isMaintenanceReactor());
    server_mod.current_reactor = &server.reactors[1];
    try std.testing.expect(!server.isMaintenanceReactor());
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.isMaintenanceReactor());

    server_mod.current_reactor = &server.reactors[1];
    try std.testing.expectEqual(@as(i64, 0), server.last_membership_resync_ms);
    try std.testing.expectEqual(@as(u64, 0), server.anti_entropy_wake_ms);
    try std.testing.expectEqual(@as(i64, 0), server.last_oper_grant_refresh_ms);
    try std.testing.expectEqual(@as(i64, 0), server.last_peer_rtt_probe_ms);
    try std.testing.expectEqual(@as(i64, 0), server.last_session_replica_refresh_ms);
    try std.testing.expectEqual(@as(i64, 0), server.last_session_attachment_lease_refresh_ms);
    try std.testing.expectEqual(@as(i64, 0), server.event_history_last_write_ms);

    server.onTimerTick();

    try std.testing.expectEqual(@as(i64, 0), server.last_membership_resync_ms);
    try std.testing.expectEqual(@as(u64, 0), server.anti_entropy_wake_ms);
    try std.testing.expectEqual(@as(i64, 0), server.last_oper_grant_refresh_ms);
    try std.testing.expectEqual(@as(i64, 0), server.last_peer_rtt_probe_ms);
    try std.testing.expectEqual(@as(i64, 0), server.last_session_replica_refresh_ms);
    try std.testing.expectEqual(@as(i64, 0), server.last_session_attachment_lease_refresh_ms);
    try std.testing.expectEqual(@as(i64, 0), server.event_history_last_write_ms);
}

test "secured mesh probe deadline actively tears down a silent established socket" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair = try SessionReplayTestPair.initWithSeeds(allocator, 0x67, 0x68);
    defer pair.deinit();
    var sim_time = reactor_mod.SimReactor.init(10_000);
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .reactor = sim_time.reactor(),
        .ping_timeout_ms = 100,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.s2s_secured = &pair.a;
    // Retain deterministic probe ciphertext in the daemon SendQ and model the
    // ordinary armed receive whose completion owns final close after shutdown.
    conn.send_armed = true;
    conn.recv_armed = true;
    defer {
        if (server.rx().clients.get(id)) |live| {
            live.s2s_secured = null;
            live.send_armed = false;
            live.recv_armed = false;
            _ = server.rx().clients.free(id);
        }
    }

    server.maybeProbeMeshPeerRtt();
    try std.testing.expect(conn.awaiting_pong);
    const original_deadline = conn.ping_sent_ms;
    sim_time.advance(LinuxServer.peer_rtt_probe_interval_ms);
    server.maybeProbeMeshPeerRtt();
    // A second local write cannot extend a receipt deadline without inbound proof.
    try std.testing.expectEqual(original_deadline, conn.ping_sent_ms);
    try std.testing.expect(!conn.closing);

    sim_time.advance(server.config.ping_timeout_ms + 1);
    server.sweepTimeouts();
    try std.testing.expect(conn.closing);
    try std.testing.expectEqualStrings("Mesh liveness timeout", conn.close_reason);
}

test "secured mesh probe deadline starts only after whole record reaches SendQ" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair = try SessionReplayTestPair.initWithSeeds(allocator, 0x6b, 0x6c);
    defer pair.deinit();
    var sim_time = reactor_mod.SimReactor.init(15_000);
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .reactor = sim_time.reactor(),
        .ping_timeout_ms = 100,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.s2s_secured = &pair.a;
    conn.send_armed = true;
    conn.sendq_cap = 1;
    conn.send_buf[0] = 'x';
    conn.send_len = 1;
    defer {
        if (server.rx().clients.get(id)) |live| {
            live.s2s_secured = null;
            live.send_armed = false;
            _ = server.rx().clients.free(id);
        }
    }

    server.maybeProbeMeshPeerRtt();
    try std.testing.expect(conn.s2s_probe_pending);
    try std.testing.expect(!conn.awaiting_pong);
    try std.testing.expect(pair.a.outbound().len != 0);

    // While our probe is retained, an inbound peer PING generates a PONG record
    // behind it. This is the exact ordering that requires a byte-exact marker:
    // committing the probe cannot wait for the later record to drain.
    try pair.b.probeRtt(@intCast(sim_time.clock_ms));
    const peer_ping = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(peer_ping);
    pair.b.clearOutbound();
    server.driveS2sSecured(conn, &pair.a, peer_ping);
    try std.testing.expect(conn.s2s_probe_pending);
    const probe_boundary = conn.s2s_probe_pending_bytes;
    try std.testing.expect(probe_boundary != 0);
    try std.testing.expect(pair.a.outbound().len > probe_boundary);

    // Give the pager capacity for exactly the retained probe record, not the
    // trailing PONG. The shared prefix-commit edge must arm immediately even
    // though flush returns backpressured with a suffix still retained.
    resetTestSendQ(conn);
    conn.sendq_cap = probe_boundary;
    try std.testing.expect(!server.flushMeshBurstStage(conn));
    try std.testing.expect(!conn.s2s_probe_pending);
    try std.testing.expectEqual(@as(usize, 0), conn.s2s_probe_pending_bytes);
    try std.testing.expect(conn.awaiting_pong);
    try std.testing.expect(pair.a.outbound().len != 0); // trailing PONG retained
    try std.testing.expectEqual(sim_time.clock_ms, conn.ping_sent_ms);

    const probe_wire = try copyTestSendQ(allocator, conn);
    defer allocator.free(probe_wire);
    resetTestSendQ(conn);
    try pair.b.feed(probe_wire, @intCast(sim_time.clock_ms));
    const response_wire = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(response_wire);
    pair.b.clearOutbound();
    try std.testing.expect(response_wire.len != 0);
    try std.testing.expect(response_wire.len <= conn.recv_buf.len);
    // Keep the trailing PONG backpressured while the fast probe answer enters.
    conn.sendq_cap = 1;
    conn.send_buf[0] = 'x';
    conn.send_len = 1;
    @memcpy(conn.recv_buf[0..response_wire.len], response_wire);
    conn.recv_armed = true;
    server.rx().socket_io_quiescing = true;
    defer server.rx().socket_io_quiescing = false;
    try server.handleRecv(.{
        .token = conn.token,
        .res = @intCast(response_wire.len),
        .more = false,
    });
    server.rx().socket_io_quiescing = false;
    try std.testing.expect(!conn.s2s_probe_pending);
    try std.testing.expect(!conn.awaiting_pong);

    // Draining the later record must never re-arm the already-answered probe.
    resetTestSendQ(conn);
    conn.sendq_cap = default_sendq_cap;
    try std.testing.expect(server.flushMeshBurstStage(conn));
    try std.testing.expect(!conn.s2s_probe_pending);
    try std.testing.expect(!conn.awaiting_pong);
    resetTestSendQ(conn);

    // No timeout exists after the answer. At the next cadence a real new probe,
    // not an empty flush of stale metadata, must enter SendQ with its deadline.
    sim_time.advance(server.config.ping_timeout_ms + 1);
    server.sweepTimeouts();
    try std.testing.expect(!conn.closing);
    sim_time.advance(LinuxServer.peer_rtt_probe_interval_ms);
    server.maybeProbeMeshPeerRtt();
    try std.testing.expect(conn.awaiting_pong);
    try std.testing.expect(conn.send_len > conn.send_offset or conn.send_overflow.items.len != 0);
}

test "non-dedup S2S close immediately removes published peer" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var sender: s2s_link.S2sLink = undefined;
    try sender.init(.{
        .allocator = allocator,
        .local_node_id = 71,
        .remote_node_id = 72,
        .local_epoch_ms = 100,
        .server_name = "closing-peer.test",
        .config = .{ .require_signed_frames = false },
    });
    defer sender.deinit();
    const receiver = try allocator.create(s2s_link.S2sLink);
    var receiver_owned_by_server = false;
    try receiver.init(.{
        .allocator = allocator,
        .local_node_id = 72,
        .remote_node_id = 71,
        .local_epoch_ms = 101,
        .server_name = "local.test",
        .config = .{ .require_signed_frames = false },
    });
    errdefer if (!receiver_owned_by_server) {
        receiver.deinit();
        allocator.destroy(receiver);
    };
    try sender.start(102);
    try pumpLinkPair(&sender, receiver, allocator);
    try std.testing.expect(receiver.established());

    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.s2s = receiver; // closeConn owns the heap link from here
    receiver_owned_by_server = true;
    server.publishPeerCount();
    try std.testing.expectEqual(@as(u32, 1), server.net_peer_count.load(.acquire));
    const before_close = try server.readPeerNames();
    defer before_close.deinit();
    try std.testing.expectEqualStrings("closing-peer.test", before_close.name(0));

    try server.closeConn(conn.token, "test peer close");
    try std.testing.expect(server.rx().clients.get(id) == null);
    try std.testing.expectEqual(@as(u32, 0), server.net_peer_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), server.mesh_published_peers.items.len);
    // Caller-owned copy remains stable after the shared same/zero-count rewrite.
    try std.testing.expectEqualStrings("closing-peer.test", before_close.name(0));
}

test "session replica live publication pairs a newer lease and detached publication invalidates it" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x6a)), "lease-publisher.test");
    defer ident.deinit();
    var server = LinuxServer.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .server_name = "lease-publisher.test",
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const token: session_migrate.Token = @splat(0x6a);
    _ = try server.sessions.attach("alice", 1, token, 1);
    try std.testing.expect(server.sessions.markPortableResumeIssued("alice", 1));
    try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "attached", true, .resume_eligible));
    const offer = server.session_replica_store.getOrigin(token, ident.shortId()).?;
    const lease = server.session_replica_store.getAttachmentLease(token, ident.shortId()).?;
    try std.testing.expect(lease.revision.compare(offer.revision) == .gt);
    try std.testing.expect(server.session_replica_store.hasAttachedOriginOtherThan(token, 999, lease.issued_at_ms));

    // A detached snapshot advances the OFFER without a positive proof. The old
    // lease remains only as a replay floor and cannot suppress final QUIT.
    try std.testing.expect(server.sessions.markDetachedWithSnapshot("alice", 1, "detached"));
    try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "detached", false, .resume_eligible));
    const detached_offer = server.session_replica_store.getOrigin(token, ident.shortId()).?;
    try std.testing.expect(detached_offer.revision.compare(lease.revision) == .gt);
    try std.testing.expect(!server.session_replica_store.hasAttachedOriginOtherThan(token, 999, lease.issued_at_ms));
    try std.testing.expect(!server.publishSessionAttachmentLease(token));

    // A newly attached portable sibling re-enables lease minting at the exact
    // SessionStore boundary; arbitrary direct callers cannot do so while every
    // row is detached.
    _ = try server.sessions.attach("alice", 2, token, 2);
    try std.testing.expect(server.sessions.markPortableResumeIssued("alice", 2));
    try std.testing.expect(server.publishSessionAttachmentLease(token));
    const renewed = server.session_replica_store.getAttachmentLease(token, ident.shortId()).?;
    try std.testing.expect(renewed.revision.compare(detached_offer.revision) == .gt);
    try std.testing.expect(server.session_replica_store.hasAttachedOriginOtherThan(token, 999, renewed.issued_at_ms));
    try std.testing.expect(server.session_replica_store.hasAttachedOriginOtherThan(token, 999, renewed.expires_at_ms + 1));
    try std.testing.expect(!server.session_replica_store.hasAttachedOriginOtherThan(token, 999, detached_offer.expires_at_ms + 1));

    // Detaching one sibling while another exact-token portable attachment
    // survives must advance both OFFER and lease, not create a false-offline.
    _ = try server.sessions.attach("alice", 3, token, 3);
    try std.testing.expect(server.sessions.markPortableResumeIssued("alice", 3));
    try std.testing.expect(server.sessions.markDetachedWithSnapshot("alice", 2, "sibling-detached"));
    try std.testing.expect(server.sessions.tokenHasAttachedPortable(token));
    try std.testing.expect(server.publishSessionReplicaUpsert(
        token,
        "alice",
        "Alice",
        "surviving-sibling",
        server.sessions.tokenHasAttachedPortable(token),
        .resume_eligible,
    ));
    const sibling_offer = server.session_replica_store.getOrigin(token, ident.shortId()).?;
    const sibling_lease = server.session_replica_store.getAttachmentLease(token, ident.shortId()).?;
    try std.testing.expect(sibling_lease.revision.compare(sibling_offer.revision) == .gt);
    try std.testing.expect(server.session_replica_store.hasAttachedOriginOtherThan(token, 999, sibling_lease.issued_at_ms));
}

test "DST GAP-A10 late lease refresh does not emit QUIT while the session is live" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var home = try node_identity.fromSeed(@as([32]u8, @splat(0x81)), "late-lease-home.test");
    defer home.deinit();
    var remote = try node_identity.fromSeed(@as([32]u8, @splat(0x82)), "late-lease-remote.test");
    defer remote.deinit();
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = home.shortId(),
        .node_identity = &home,
        .server_name = "late-lease-home.test",
        .crypto_io = std.testing.io,
        .session_migrate_on_detach = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "RemoteLive", "remote-acct");
    const conn = server.connFor(id).?;
    const token = server.sessions.resumeHandleForClient("remote-acct", monitorIdFromClient(id)).?.token;
    try std.testing.expect(server.sessions.markPortableResumeIssued("remote-acct", monitorIdFromClient(id)));
    try server.world.restoreMember("#late-lease", worldIdFromClient(id), world_model.MemberModes.empty());
    const observer_id = try addTestLocalClient(&server, "Observer", null);
    const observer = server.connFor(observer_id).?;
    try server.world.restoreMember("#late-lease", worldIdFromClient(observer_id), world_model.MemberModes.empty());

    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64) - 3_600_000)));
    const physical: u64 = @intCast(now);
    const origin = message_relay.originShortId(remote.sign_kp.public_key);
    const snapshot = try (migration_relay.Snapshot{
        .nick = "RemoteLive",
        .umodes = "+i",
        .channels = &.{},
        .channel_modes = &.{},
        .account = "remote-acct",
    }).encode(allocator);
    defer allocator.free(snapshot);

    const offer_epoch = physical - 2_000;
    const offer_wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .upsert,
        .token = token,
        .revision = .{
            .epoch = offer_epoch,
            .sequence = (offer_epoch << mesh_clock_mod.seq_bits) | 1,
            .origin_node = origin,
        },
        .issued_at_ms = now - 2_000,
        .expires_at_ms = now + 3_600_000,
        .account = "remote-acct",
        .nick = "RemoteLive",
        .snapshot = snapshot,
    }, &remote.sign_kp);
    defer allocator.free(offer_wire);
    const offered = try server.session_replica_store.applySignedOffer(
        try session_replica_v2.decodeOffer(offer_wire),
        origin,
        now,
    );
    try std.testing.expectEqual(session_replica_v2.ApplyDisposition.inserted, offered.disposition);

    const lease_epoch = physical - 1_000;
    const lease_wire = try session_replica_v2.encodeAttachmentLease(allocator, .{
        .token = token,
        .revision = .{
            .epoch = lease_epoch,
            .sequence = (lease_epoch << mesh_clock_mod.seq_bits) | 2,
            .origin_node = origin,
        },
        .issued_at_ms = now - 1_000,
        .expires_at_ms = now - 1,
    }, &remote.sign_kp);
    defer allocator.free(lease_wire);
    try std.testing.expectEqual(
        session_replica_v2.AttachmentLeaseDisposition.inserted,
        try server.session_replica_store.applySignedAttachmentLease(
            try session_replica_v2.decodeAttachmentLease(lease_wire),
            now,
        ),
    );

    try std.testing.expect(server.connHasExactRemoteSessionAuthority(id, conn));
    var quit_line = try irc_line.parseLine("QUIT :partition blip");
    try server.handleQuit(id, conn, &quit_line);
    try std.testing.expect(server.world.nickOf(worldIdFromClient(id)) != null);
    try std.testing.expect(std.mem.indexOf(u8, observer.send_buf[0..observer.send_len], " QUIT ") == null);

    const live_offer = server.session_replica_store.getOrigin(token, origin) orelse return error.TestUnexpectedResult;
    try std.testing.expect(!server.session_replica_store.hasAttachedOriginOtherThan(
        token,
        server.config.node_id,
        live_offer.expires_at_ms + 1,
    ));
}

test "DST GAP-A3 replica residence keeps two honest nicks and UID-renames a forged account" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var home = try node_identity.fromSeed(@as([32]u8, @splat(0xA3)), "a3-third.test");
    defer home.deinit();
    var origin_a = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0xA4)));
    defer origin_a.deinit();
    var origin_b = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0xA5)));
    defer origin_b.deinit();
    var origin_c = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0xA6)));
    defer origin_c.deinit();
    const node_a = message_relay.originShortId(origin_a.public_key);
    const node_b = message_relay.originShortId(origin_b.public_key);
    const node_c = message_relay.originShortId(origin_c.public_key);
    if (node_a == 0 or node_b == 0 or node_c == 0 or node_a == node_b or node_a == node_c or node_b == node_c) {
        return error.TestUnexpectedResult;
    }

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = home.shortId(),
        .node_identity = &home,
        .server_name = "a3-third.test",
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const token_a: session_migrate.Token = @splat(0xA3);
    const token_b: session_migrate.Token = @splat(0xA4);
    try applyTestRemoteSessionReplica(&server, &origin_a, token_a, "alice", "alice", 1);
    try applyTestRemoteSessionReplica(&server, &origin_b, token_b, "alice", "alice", 2);

    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.trusted,
        LinuxServer.residenceTrusted(&server, "alice", "alice", node_a, true),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.trusted,
        LinuxServer.residenceTrusted(&server, "ALICE", "Alice", node_b, true),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.untrusted,
        LinuxServer.residenceTrusted(&server, "alice", "alice", node_c, true),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.reject,
        LinuxServer.residenceTrusted(&server, "mallory", "alice", node_a, true),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.untrusted,
        LinuxServer.residenceTrusted(&server, "", "alice", node_a, true),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.reject,
        LinuxServer.residenceTrusted(&server, "alice", "alice", node_a, false),
    );

    // The secured link applies MEMBERSHIP itself. Trust comes from the signed
    // replica offers above via residenceVerifier, then resolveIncomingNick.
    var now_ms: u64 = 50_000;
    var roster_a = try gapA3Exchange(&server, &now_ms, @as([sign_mod.seed_len]u8, @splat(0xA4)), @as([sign_mod.seed_len]u8, @splat(0xB3)), "#a3", "alice", "alice", 100, 0, 0, "", false);
    defer roster_a.deinit();
    const admitted_a = roster_a.peer.channelMembers("#a3");
    try std.testing.expectEqual(@as(usize, 1), admitted_a.len);
    try std.testing.expectEqualStrings("alice", admitted_a[0].nick);
    try std.testing.expectEqualStrings("alice", admitted_a[0].account);
    try std.testing.expect(admitted_a[0].account_trusted);
    try std.testing.expectEqual(node_a, admitted_a[0].node);
    const held_trusted = admitted_a[0].account_trusted;

    var roster_b = try gapA3Exchange(&server, &now_ms, @as([sign_mod.seed_len]u8, @splat(0xA5)), @as([sign_mod.seed_len]u8, @splat(0xB4)), "#a3", "alice", "alice", 200, node_a, 100, "alice", held_trusted);
    defer roster_b.deinit();
    const admitted_b = roster_b.peer.channelMembers("#a3");
    try std.testing.expectEqual(@as(usize, 1), admitted_b.len);
    try std.testing.expectEqualStrings("alice", admitted_b[0].nick);
    try std.testing.expect(admitted_b[0].account_trusted);
    try std.testing.expectEqual(node_b, admitted_b[0].node);

    var roster_c = try gapA3Exchange(&server, &now_ms, @as([sign_mod.seed_len]u8, @splat(0xA6)), @as([sign_mod.seed_len]u8, @splat(0xB5)), "#a3", "alice", "alice", 9_000, node_a, 100, "alice", held_trusted);
    defer roster_c.deinit();
    const admitted_c = roster_c.peer.channelMembers("#a3");
    var saw_honest = false;
    var saw_forged = false;
    for (admitted_c) |member| {
        if (member.node == node_a) {
            saw_honest = true;
            try std.testing.expectEqualStrings("alice", member.nick);
            try std.testing.expect(member.account_trusted);
        }
        if (member.node == node_c) {
            saw_forged = true;
            try std.testing.expect(!std.ascii.eqlIgnoreCase(member.nick, "alice"));
            try std.testing.expect(!member.account_trusted);
        }
    }
    try std.testing.expect(saw_honest);
    try std.testing.expect(saw_forged);

    const token_ambiguous: session_migrate.Token = @splat(0xA7);
    try applyTestRemoteSessionReplica(&server, &origin_a, token_ambiguous, "alice", "alice", 3);
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.reject,
        LinuxServer.residenceTrusted(&server, "alice", "alice", node_a, true),
    );
    std.debug.print("GAP-A3 branch=rowless session replica proof; forged account is UID-renamed\n", .{});
}

test "session replica orphaned final revoke survives encode Store OOM and checkpoint" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x6e)), "revoke-retry.test");
    defer ident.deinit();
    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .server_name = "revoke-retry.test",
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const encode_token: session_migrate.Token = @splat(0x6e);
    const store_token: session_migrate.Token = @splat(0x6f);
    _ = try server.sessions.attach("alice", 1, encode_token, 1);
    _ = try server.sessions.attach("alice", 2, store_token, 2);
    try std.testing.expect(server.publishSessionReplicaUpsert(encode_token, "alice", "Alice", "encode", false, .resume_eligible));
    try std.testing.expect(server.publishSessionReplicaUpsert(store_token, "alice", "Alice", "store", false, .resume_eligible));
    try std.testing.expect(server.sessions.remove("alice", 1));
    try std.testing.expect(server.sessions.remove("alice", 2));

    var encode_failing = std.testing.FailingAllocator.init(allocator, .{});
    server.allocator = encode_failing.allocator();
    encode_failing.fail_index = encode_failing.alloc_index;
    server.publishSessionReplicaRevoke(encode_token);
    server.allocator = allocator;
    try std.testing.expect(server.session_replica_store.getOrigin(encode_token, ident.shortId()) != null);

    var store_failing = std.testing.FailingAllocator.init(allocator, .{});
    server.session_replica_store.allocator = store_failing.allocator();
    store_failing.fail_index = store_failing.alloc_index;
    server.publishSessionReplicaRevoke(store_token);
    server.session_replica_store.allocator = allocator;
    try std.testing.expect(server.session_replica_store.getOrigin(store_token, ident.shortId()) != null);

    // The surviving OFFERs are the durable retry journal and travel through the
    // ordinary Store checkpoint even though their SessionStore rows are gone.
    const checkpoint_now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    const checkpoint = try server.session_replica_store.encodeUpgradeCheckpoint(allocator, checkpoint_now);
    defer allocator.free(checkpoint);
    try server.session_replica_store.replaceFromUpgradeCheckpoint(checkpoint, checkpoint_now);

    server.retryOrphanedLocalSessionReplicaRevokes();
    try std.testing.expect(server.session_replica_store.getOrigin(encode_token, ident.shortId()) == null);
    try std.testing.expect(server.session_replica_store.getOrigin(store_token, ident.shortId()) == null);
    try std.testing.expect(server.session_replica_store.getOriginTombstone(encode_token, ident.shortId()) != null);
    try std.testing.expect(server.session_replica_store.getOriginTombstone(store_token, ident.shortId()) != null);
}

test "session replica local REVOKE window never regresses behind the superseded OFFER after a backward clock step" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const Clock = struct {
        wall_ms: i64,
        fn mono(_: *anyopaque) i64 {
            return 10_000;
        }
        fn wall(ctx: *anyopaque) i64 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.wall_ms;
        }
        const vtable = reactor_mod.Reactor.VTable{ .nowMillis = mono, .wallMillis = wall };
    };
    var clock = Clock{ .wall_ms = platform.realtimeMillis() };
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x7a)), "revoke-step.test");
    defer ident.deinit();
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .server_name = "revoke-step.test",
        .node_identity = &ident,
        .crypto_io = std.testing.io,
        .reactor = .{ .ptr = &clock, .vtable = &Clock.vtable },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const token: session_migrate.Token = @splat(0x7a);
    _ = try server.sessions.attach("alice", 1, token, 1);
    try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "step", false, .resume_eligible));
    const offer = server.session_replica_store.getOrigin(token, ident.shortId()) orelse return error.TestUnexpectedResult;
    const offer_issued = offer.issued_at_ms;
    const offer_expires = offer.expires_at_ms;
    try std.testing.expect(server.sessions.remove("alice", 1));

    // The wall clock steps back one hour before the origin revokes.
    clock.wall_ms -= 60 * 60 * 1000;
    server.publishSessionReplicaRevoke(token);
    try std.testing.expect(server.session_replica_store.getOrigin(token, ident.shortId()) == null);
    const tombstone = server.session_replica_store.getOriginTombstone(token, ident.shortId()) orelse
        return error.TestUnexpectedResult;
    const revoke = try session_replica_v2.decodeOffer(tombstone.wire);
    try std.testing.expect(revoke.offer.issued_at_ms >= offer_issued);
    try std.testing.expect(revoke.offer.expires_at_ms >= offer_expires);
    try std.testing.expectEqual(@as(i64, @intCast(LinuxServer.mesh_reclaim_ttl_ms)), revoke.offer.expires_at_ms - revoke.offer.issued_at_ms);
    const report = server.session_replica_store.retentionReport(revoke.offer.issued_at_ms);
    try std.testing.expectEqual(@as(usize, 1), report.tombstones);
    try std.testing.expectEqual(@as(usize, 1), report.exported_tombstones);
}

test "session replica sweep retains expired orphan until local revoke retry succeeds" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x70)), "revoke-presweep.test");
    defer ident.deinit();
    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .server_name = "revoke-presweep.test",
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const token: session_migrate.Token = @splat(0x70);
    _ = try server.sessions.attach("alice", 1, token, 1);
    try std.testing.expect(server.sessions.remove("alice", 1));

    // Model a wall-clock jump after this locally accepted OFFER was minted. It is
    // expired at the timer's current wall but remains the only durable journal
    // proving that the now-rowless local origin still needs a final REVOKE.
    const now_wall: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    const issued_at_ms = now_wall - 2;
    const physical: u64 = @intCast(issued_at_ms);
    const wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .upsert,
        .token = token,
        .revision = .{
            .epoch = physical,
            .sequence = physical << mesh_clock_mod.seq_bits,
            .origin_node = ident.shortId(),
        },
        .issued_at_ms = issued_at_ms,
        .expires_at_ms = now_wall - 1,
        .account = "alice",
        .nick = "Alice",
        .snapshot = "expired-local-offer",
    }, &ident.sign_kp);
    defer allocator.free(wire);
    const accepted = try server.session_replica_store.applySignedOffer(
        try session_replica_v2.decodeOffer(wire),
        0,
        issued_at_ms,
    );
    try std.testing.expectEqual(session_replica_v2.ApplyDisposition.inserted, accepted.disposition);

    // The first timer-order attempt cannot encode the tombstone. Destructive
    // expiry must stop and leave the OFFER intact for the next bounded retry.
    var encode_failing = std.testing.FailingAllocator.init(allocator, .{});
    server.allocator = encode_failing.allocator();
    encode_failing.fail_index = encode_failing.alloc_index;
    server.sweepSessionReplicaStore();
    server.allocator = allocator;
    try std.testing.expect(server.session_replica_store.getOrigin(token, ident.shortId()) != null);
    try std.testing.expect(server.session_replica_store.getOriginTombstone(token, ident.shortId()) == null);

    // The next timer turn can encode/apply the REVOKE. Only then may sweep remove
    // expired identity state; the signed tombstone remains restart/replay durable.
    server.sweepSessionReplicaStore();
    try std.testing.expect(server.session_replica_store.getOrigin(token, ident.shortId()) == null);
    try std.testing.expect(server.session_replica_store.getOriginTombstone(token, ident.shortId()) != null);
}

test "session replica replay skips attachment leases for rolling-old peers without pinning burst" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    try std.testing.expect(pair.a.supportsSecureRelayV2());
    try std.testing.expect(pair.a.supportsEventSpineV2());
    if (pair.a.inner) |inner| {
        inner.peer.peer_supports_session_attachment_lease_v2 = false;
    } else return error.TestUnexpectedResult;
    try std.testing.expect(pair.a.supportsSessionReplicaV2());
    try std.testing.expect(!pair.a.supportsSessionAttachmentLeaseV2());

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "lease-old-peer.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const token: session_migrate.Token = @splat(0x6b);
    _ = try server.sessions.attach("alice", 1, token, 1);
    try std.testing.expect(server.sessions.markPortableResumeIssued("alice", 1));
    try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "attached", true, .resume_eligible));
    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    try std.testing.expectEqual(@as(usize, 2), server.session_replica_store.retainedCount(now));

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.test_sendq_capture = true; // Buffered unit sink owns no kernel SEND.
    conn.s2s_secured = &pair.a; // Borrowed; the pair owns the link.
    try std.testing.expect(conn.ownsActiveMeshLink(&pair.a));
    conn.sendq_cap = default_sendq_cap;
    defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    server.scheduleSessionReplicaReplay(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(!conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 0), conn.session_replica_replay_cursor);

    const ciphertext = try copyTestSendQ(allocator, &conn);
    defer allocator.free(ciphertext);
    try pair.b.feed(ciphertext, 100);
    const frames = try pair.b.takeSessionReplicaFrames();
    defer {
        for (frames) |*frame| frame.deinit(allocator);
        allocator.free(frames);
    }
    try std.testing.expectEqual(@as(usize, 1), frames.len);
    try std.testing.expectEqual(s2s_link.SessionReplicaKind.offer, frames[0].kind);
}

test "session replica mid-flight RESYNC restarts canonical Store without revision churn" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "resync-coalesce.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var i: u8 = 1;
    while (i <= 10) : (i += 1) {
        var token: session_migrate.Token = @splat(0);
        token[token.len - 1] = i;
        try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "canonical", false, .resume_eligible));
    }
    const generation = server.session_replica_store_generation;
    const maximum = server.session_replica_store.maxAuthorityRevision().?;

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.send_armed = true;
    conn.sendq_cap = default_sendq_cap;
    conn.s2s_secured = &pair.a;
    defer {
        conn.s2s_secured = null;
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    }

    // Model an establishment replay already in flight before the peer resets
    // its converged view and asks for its first RESYNC burst.
    server.scheduleSessionReplicaReplay(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 8), conn.session_replica_replay_cursor);
    const cutoff = conn.session_replica_replay_now_ms;
    try std.testing.expectEqual(generation, server.session_replica_store_generation);
    try std.testing.expect(server.session_replica_store.maxAuthorityRevision().?.eql(maximum));

    // The peer's RESYNC contract resets its converged view to empty. Its first
    // request arriving mid-page must therefore restart from object zero;
    // continuing the old cursor would send only the final two objects and then
    // release roster.
    resetTestSendQ(&conn);
    try pair.b.sendResync();
    const second = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(second);
    pair.b.clearOutbound();
    server.driveS2sSecured(&conn, &pair.a, second);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 8), conn.session_replica_replay_cursor);
    try std.testing.expect(conn.session_replica_replay_now_ms >= cutoff);

    // Reset the receiver a SECOND time before the restarted pass reaches its
    // tail. This request must not be swallowed by the coalescing latch: the
    // current tail completes, then the replay wraps to object zero for the new
    // reset generation.
    resetTestSendQ(&conn);
    try pair.b.sendResync();
    const third = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(third);
    pair.b.clearOutbound();
    server.driveS2sSecured(&conn, &pair.a, third);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 0), conn.session_replica_replay_cursor);
    try std.testing.expect(conn.session_replica_replay_after == null);

    // The second reset's complete pass must expose page one again before its
    // tail is allowed to clear the pending burst.
    resetTestSendQ(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 8), conn.session_replica_replay_cursor);
    resetTestSendQ(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(!conn.session_replica_replay_pending);
    try std.testing.expectEqual(generation, server.session_replica_store_generation);
    try std.testing.expect(server.session_replica_store.maxAuthorityRevision().?.eql(maximum));
}

test "session replica value replay completes 140 objects under continuous behind-cursor renewal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "stable-replay.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const object_count = 140;
    for (0..object_count) |index| {
        var token: session_migrate.Token = @splat(0);
        std.mem.writeInt(u16, token[token.len - 2 ..][0..2], @intCast(index + 1), .big);
        try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "initial", false, .resume_eligible));
    }

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.test_sendq_capture = true; // Buffered unit sink owns no kernel SEND.
    conn.s2s_secured = &pair.a; // Borrowed; the pair owns the link.
    try std.testing.expect(conn.ownsActiveMeshLink(&pair.a));
    conn.sendq_cap = default_sendq_cap;
    defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    server.scheduleSessionReplicaReplay(&conn);

    var seen: [object_count]bool = @splat(false);
    var turns: usize = 0;
    while (conn.session_replica_replay_pending and turns < 24) : (turns += 1) {
        resetTestSendQ(&conn);
        server.replaySessionReplicaStoreTo(&conn, &pair.a);
        const ciphertext = try copyTestSendQ(allocator, &conn);
        defer allocator.free(ciphertext);
        try pair.b.feed(ciphertext, @intCast(500 + turns));
        const frames = try pair.b.takeSessionReplicaFrames();
        defer {
            for (frames) |*frame| frame.deinit(allocator);
            allocator.free(frames);
        }
        for (frames) |frame| {
            if (frame.kind != .offer) continue;
            const signed = try session_replica_v2.decodeOffer(frame.signed_payload);
            const value = std.mem.readInt(u16, signed.offer.token[signed.offer.token.len - 2 ..][0..2], .big);
            try std.testing.expect(value >= 1 and value <= object_count);
            seen[value - 1] = true;
        }

        if (conn.session_replica_replay_pending) {
            // Replace an object lexicographically behind the current cursor on
            // every page. The old numeric/hash iterator reset here forever once
            // the Store exceeded roughly 120 objects under normal lease cadence.
            var behind: session_migrate.Token = @splat(0);
            std.mem.writeInt(u16, behind[behind.len - 2 ..][0..2], 1, .big);
            try std.testing.expect(server.publishSessionReplicaUpsert(
                behind,
                "alice",
                "Alice",
                "renewed-behind-cursor",
                false,
                .resume_eligible,
            ));
        }
    }
    try std.testing.expect(!conn.session_replica_replay_pending);
    try std.testing.expect(turns <= 18);
    for (seen) |present| try std.testing.expect(present);
}

test "session replica conflicted lease replays both witnesses back to ingress peer" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "lease-conflict-ingress.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const token: session_migrate.Token = @splat(0x6c);
    const revision = server.nextSessionReplicaRevision();
    const latest_issue = @as(u64, std.math.maxInt(i64)) - LinuxServer.session_attachment_lease_ttl_ms;
    const issued_u = @min(@min(server.meshWallMs(), revision.epoch), latest_issue);
    const issued: i64 = @intCast(issued_u);
    const first_wire = try session_replica_v2.encodeAttachmentLease(allocator, .{
        .token = token,
        .revision = revision,
        .issued_at_ms = issued,
        .expires_at_ms = issued + @as(i64, @intCast(LinuxServer.session_attachment_lease_ttl_ms)),
    }, &pair.ida.sign_kp);
    defer allocator.free(first_wire);
    const conflict_wire = try session_replica_v2.encodeAttachmentLease(allocator, .{
        .token = token,
        .revision = revision,
        .issued_at_ms = issued,
        .expires_at_ms = issued + @as(i64, @intCast(LinuxServer.session_attachment_lease_ttl_ms)) - 1,
    }, &pair.ida.sign_kp);
    defer allocator.free(conflict_wire);
    _ = try server.session_replica_store.applySignedAttachmentLease(
        try session_replica_v2.decodeAttachmentLease(first_wire),
        issued,
    );
    try std.testing.expectEqual(
        session_replica_v2.AttachmentLeaseDisposition.conflict,
        try server.session_replica_store.applySignedAttachmentLease(
            try session_replica_v2.decodeAttachmentLease(conflict_wire),
            issued,
        ),
    );
    server.session_replica_store_generation +%= 1;

    // The ingress sends only the second transcript. Because this server already
    // knows both, a duplicate must schedule retained replay back to ingress.
    try pair.b.sendSessionAttachmentLease(conflict_wire);
    const inbound = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(inbound);
    pair.b.clearOutbound();
    try pair.a.feed(inbound, 100);

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.send_armed = true;
    conn.sendq_cap = default_sendq_cap;
    defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    conn.s2s_secured = &pair.a;
    _ = server.drainSessionReplicaV2(&conn, &pair.a);
    try std.testing.expect(conn.session_replica_replay_pending);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(!conn.session_replica_replay_pending);

    const backfill = try copyTestSendQ(allocator, &conn);
    defer allocator.free(backfill);
    try pair.b.feed(backfill, 101);
    const frames = try pair.b.takeSessionReplicaFrames();
    defer {
        for (frames) |*frame| frame.deinit(allocator);
        allocator.free(frames);
    }
    try std.testing.expectEqual(@as(usize, 2), frames.len);
    try std.testing.expectEqual(s2s_link.SessionReplicaKind.attachment_lease, frames[0].kind);
    try std.testing.expectEqual(s2s_link.SessionReplicaKind.attachment_lease, frames[1].kind);
    try std.testing.expect(!std.mem.eql(u8, frames[0].signed_payload, frames[1].signed_payload));
}

test "session replica replay preflights SendQ before AEAD advance and resumes at eight frames" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "replay-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var i: u8 = 1;
    while (i <= 10) : (i += 1) {
        var token: session_migrate.Token = @splat(0);
        token[token.len - 1] = i;
        _ = server.publishSessionReplicaUpsert(token, "alice", "Alice", "portable-state", false, .resume_eligible);
    }
    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    try std.testing.expectEqual(@as(usize, 10), server.session_replica_store.retainedCount(now));

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.test_sendq_capture = true; // Buffered unit sink owns no kernel SEND.
    conn.s2s_secured = &pair.a; // Borrowed; the pair owns the link.
    try std.testing.expect(conn.ownsActiveMeshLink(&pair.a));
    defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    const filler: [8192]u8 = @splat(0x5a);
    conn.sendq_cap = filler.len;
    try rawAppendToConn(&conn, &filler);

    server.scheduleSessionReplicaReplay(&conn);
    const held_counter = pair.a.exportOuter().send_counter;
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expectEqual(@as(usize, 0), conn.session_replica_replay_cursor);
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
    try std.testing.expectEqual(held_counter, pair.a.exportOuter().send_counter);

    // Resume with room. The first attempt did not advance the encrypted record
    // counter or manufacture shared outbound ownership, so this turn may encode
    // the ordinary eight-record page exactly once.
    resetTestSendQ(&conn);
    conn.sendq_cap = default_sendq_cap;
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 8), conn.session_replica_replay_cursor);
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);

    var seen: [10]bool = @splat(false);
    const first_page = try copyTestSendQ(allocator, &conn);
    defer allocator.free(first_page);
    try pair.b.feed(first_page, 100);
    {
        const frames = try pair.b.takeSessionReplicaFrames();
        defer {
            for (frames) |*frame| frame.deinit(allocator);
            allocator.free(frames);
        }
        try std.testing.expectEqual(@as(usize, 8), frames.len);
        for (frames) |frame| {
            const signed = try session_replica_v2.decodeOffer(frame.signed_payload);
            const index = signed.offer.token[signed.offer.token.len - 1];
            try std.testing.expect(index >= 1 and index <= seen.len);
            try std.testing.expect(!seen[index - 1]);
            seen[index - 1] = true;
        }
    }
    try pair.pump(allocator);

    resetTestSendQ(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(!conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 0), conn.session_replica_replay_cursor);
    const tail = try copyTestSendQ(allocator, &conn);
    defer allocator.free(tail);
    try pair.b.feed(tail, 101);
    {
        const frames = try pair.b.takeSessionReplicaFrames();
        defer {
            for (frames) |*frame| frame.deinit(allocator);
            allocator.free(frames);
        }
        try std.testing.expectEqual(@as(usize, 2), frames.len);
        for (frames) |frame| {
            const signed = try session_replica_v2.decodeOffer(frame.signed_payload);
            const index = signed.offer.token[signed.offer.token.len - 1];
            try std.testing.expect(index >= 1 and index <= seen.len);
            try std.testing.expect(!seen[index - 1]);
            seen[index - 1] = true;
        }
    }
    for (seen) |present| try std.testing.expect(present);

    const before = try copyTestSendQ(allocator, &conn);
    defer allocator.free(before);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    const after = try copyTestSendQ(allocator, &conn);
    defer allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}

test "session replica gates establishment and RESYNC membership behind every retained authority page" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "replay-gate-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const local_id = try addTestLocalClient(&server, "LocalMember", "alice");
    try server.world.restoreMember("#authority-gate", worldIdFromClient(local_id), world_model.MemberModes.empty());

    var i: u8 = 1;
    while (i <= 10) : (i += 1) {
        var token: session_migrate.Token = @splat(0);
        token[token.len - 1] = i;
        try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Replica", "portable-state", false, .resume_eligible));
    }
    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    try std.testing.expectEqual(@as(usize, 10), server.session_replica_store.retainedCount(now));

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.send_armed = true; // keep the unit seam independent of io_uring
    conn.sendq_cap = default_sendq_cap;
    conn.s2s_secured = &pair.a;
    defer {
        conn.s2s_secured = null;
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    }

    // Page one is exactly the replay turn limit. Releasing the establishment
    // burst here would put token-less MEMBERSHIP in an earlier TCP read than the
    // two remaining Store objects.
    server.scheduleSessionReplicaReplay(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expectEqual(@as(usize, 8), conn.session_replica_replay_cursor);
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expect(!conn.s2s_burst_done);

    const first_page = try copyTestSendQ(allocator, &conn);
    defer allocator.free(first_page);
    try pair.b.feed(first_page, 300);
    {
        const replicas = try pair.b.takeSessionReplicaFrames();
        defer {
            for (replicas) |*frame| frame.deinit(allocator);
            allocator.free(replicas);
        }
        try std.testing.expectEqual(@as(usize, 8), replicas.len);
    }
    pair.b.processDeferredResidenceFrames(300);
    {
        const membership = try pair.b.takeMembershipChanges();
        defer {
            for (membership) |*change| change.deinit(allocator);
            allocator.free(membership);
        }
        try std.testing.expectEqual(@as(usize, 0), membership.len);
    }

    // The next turn queues the last two authority records. Only after replay is
    // complete may the helper append the membership burst behind them.
    resetTestSendQ(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(!conn.session_replica_replay_pending);
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(conn.s2s_burst_done);
    const tail = try copyTestSendQ(allocator, &conn);
    defer allocator.free(tail);

    const TestRecord = struct {
        fn len(bytes: []const u8) !usize {
            if (bytes.len < 4) return error.TestUnexpectedResult;
            const body_len: usize = std.mem.readInt(u32, bytes[0..4], .little);
            const total = std.math.add(usize, 4, body_len) catch return error.TestUnexpectedResult;
            if (total > bytes.len) return error.TestUnexpectedResult;
            return total;
        }
    };
    const first_len = try TestRecord.len(tail);
    const second_len = try TestRecord.len(tail[first_len..]);
    const authority_prefix_len = first_len + second_len;
    try std.testing.expect(authority_prefix_len < tail.len); // a later burst exists

    // Feed the tail one encrypted record at a time. Both leading records must be
    // SESSION_REPLICA; no MEMBERSHIP may appear until both have been received.
    try pair.b.feed(tail[0..first_len], 301);
    {
        const replicas = try pair.b.takeSessionReplicaFrames();
        defer {
            for (replicas) |*frame| frame.deinit(allocator);
            allocator.free(replicas);
        }
        try std.testing.expectEqual(@as(usize, 1), replicas.len);
    }
    pair.b.processDeferredResidenceFrames(301);
    {
        const membership = try pair.b.takeMembershipChanges();
        defer {
            for (membership) |*change| change.deinit(allocator);
            allocator.free(membership);
        }
        try std.testing.expectEqual(@as(usize, 0), membership.len);
    }

    try pair.b.feed(tail[first_len..authority_prefix_len], 302);
    {
        const replicas = try pair.b.takeSessionReplicaFrames();
        defer {
            for (replicas) |*frame| frame.deinit(allocator);
            allocator.free(replicas);
        }
        try std.testing.expectEqual(@as(usize, 1), replicas.len);
    }
    pair.b.processDeferredResidenceFrames(302);
    {
        const membership = try pair.b.takeMembershipChanges();
        defer {
            for (membership) |*change| change.deinit(allocator);
            allocator.free(membership);
        }
        try std.testing.expectEqual(@as(usize, 0), membership.len);
    }

    try pair.b.feed(tail[authority_prefix_len..], 303);
    pair.b.processDeferredResidenceFrames(303);
    {
        const membership = try pair.b.takeMembershipChanges();
        defer {
            for (membership) |*change| change.deinit(allocator);
            allocator.free(membership);
        }
        var saw_channel = false;
        for (membership) |change| {
            if (std.ascii.eqlIgnoreCase(change.channel, "#authority-gate")) saw_channel = true;
        }
        try std.testing.expect(saw_channel);
    }

    // RESYNC uses the same gate even after the one-shot establishment burst is
    // complete. The first page cannot consume its pending burst request.
    resetTestSendQ(&conn);
    conn.session_replica_resync_burst_pending = true;
    server.scheduleSessionReplicaReplay(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expect(conn.session_replica_resync_burst_pending);
    resetTestSendQ(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(!conn.session_replica_replay_pending);
    try std.testing.expect(!conn.session_replica_resync_burst_pending);
    const resync_tail = try copyTestSendQ(allocator, &conn);
    defer allocator.free(resync_tail);
    try std.testing.expect(resync_tail.len != 0);

    // A repair-triggered secured RESYNC must enter the identical deferred
    // burst state instead of bypassing retained authority replay.
    resetTestSendQ(&conn);
    if (pair.a.inner) |inner| {
        inner.peer.repair_resync_requested = true;
    } else return error.TestUnexpectedResult;
    server.drainRepairResync(&conn, &pair.a, true);
    // Production reaches the identical common drive tail after the repair
    // scheduler; exercise its single bounded batch explicitly at this unit seam.
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 8), conn.session_replica_replay_cursor);
    try std.testing.expect(conn.session_replica_resync_burst_pending);
    resetTestSendQ(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(!conn.session_replica_replay_pending);
    try std.testing.expect(!conn.session_replica_resync_burst_pending);
}

test "session replica burst retains whole-record ciphertext across SendQ backpressure" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "burst-retry-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // A token-less local member keeps this test focused on authenticated record
    // continuity rather than residence admission (covered by the gate campaign
    // above).
    const local_id = try addTestLocalClient(&server, "BurstLocal", null);
    try server.world.restoreMember("#burst-retry", worldIdFromClient(local_id), world_model.MemberModes.empty());

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.send_armed = true;
    conn.s2s_secured = &pair.a;
    defer {
        conn.s2s_secured = null;
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    }

    // Leave no SendQ room at the exact roster-release edge. The burst flags and
    // family cursor must remain pending, and the already-sealed membership
    // record must remain byte-identical in SecuredLink.
    const filler: [32]u8 = @splat(0x5a);
    conn.sendq_cap = filler.len;
    try rawAppendToConn(&conn, &filler);
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(!conn.closing);
    try std.testing.expect(!conn.s2s_burst_done);
    try std.testing.expectEqual(MeshBurstStage.membership, conn.mesh_burst_stage);
    try std.testing.expect(conn.mesh_burst_stage_encoded);
    try std.testing.expect(pair.a.outbound().len != 0);
    const retained = try allocator.dupe(u8, pair.a.outbound());
    defer allocator.free(retained);

    // The receiver resets while that first pass is still retained. Preserve the
    // sealed record, replay authority, and require a membership-first wrap after
    // the interrupted pass rather than resuming only its later families.
    try pair.b.sendResync();
    const inbound_resync = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(inbound_resync);
    pair.b.clearOutbound();
    server.driveS2sSecured(&conn, &pair.a, inbound_resync);
    try std.testing.expect(!conn.closing);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expect(conn.session_replica_resync_burst_pending);
    try std.testing.expect(conn.mesh_burst_restart_pending);

    // Once the socket queue drains, retry consumes only complete records, keeps
    // the retained bytes as the exact prefix, and clears the gate only after the
    // interrupted pass AND a fresh full pass have entered SendQ.
    resetTestSendQ(&conn);
    conn.sendq_cap = LinuxServer.s2sSendqCap(default_sendq_cap);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(!conn.session_replica_replay_pending);
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(!conn.closing);
    try std.testing.expect(conn.s2s_burst_done);
    try std.testing.expect(!conn.session_replica_resync_burst_pending);
    try std.testing.expectEqual(MeshBurstStage.idle, conn.mesh_burst_stage);
    try std.testing.expect(!conn.mesh_burst_stage_encoded);
    try std.testing.expect(!conn.mesh_burst_restart_pending);
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
    const burst = try copyTestSendQ(allocator, &conn);
    defer allocator.free(burst);
    try std.testing.expect(burst.len >= retained.len);
    try std.testing.expectEqualSlices(u8, retained, burst[0..retained.len]);

    // Observe the retained pre-reset membership first, then the remaining old
    // families plus the mandatory fresh membership pass. Draining between them
    // prevents the receiver's LWW change queue from coalescing the two facts.
    try pair.b.feed(burst[0..retained.len], 400);
    pair.b.processDeferredResidenceFrames(400);
    var interrupted_hlc: ?u64 = null;
    {
        const membership = try pair.b.takeMembershipChanges();
        defer {
            for (membership) |*change| change.deinit(allocator);
            allocator.free(membership);
        }
        var saw_channel = false;
        for (membership) |change| {
            if (std.ascii.eqlIgnoreCase(change.channel, "#burst-retry")) saw_channel = true;
        }
        try std.testing.expect(saw_channel);
        for (pair.b.channelMembers("#burst-retry")) |member| {
            if (std.ascii.eqlIgnoreCase(member.nick, "BurstLocal")) interrupted_hlc = member.hlc;
        }
        try std.testing.expect(interrupted_hlc != null);
    }
    try pair.b.feed(burst[retained.len..], 401);
    pair.b.processDeferredResidenceFrames(401);
    {
        const membership = try pair.b.takeMembershipChanges();
        defer {
            for (membership) |*change| change.deinit(allocator);
            allocator.free(membership);
        }
        // An identical PRESENT refresh need not enqueue another user-visible
        // delta, but its newer HLC must prove the fresh pass was accepted.
        var fresh_hlc: ?u64 = null;
        for (pair.b.channelMembers("#burst-retry")) |member| {
            if (std.ascii.eqlIgnoreCase(member.nick, "BurstLocal")) fresh_hlc = member.hlc;
        }
        try std.testing.expect(fresh_hlc != null);
        try std.testing.expect(fresh_hlc.? > interrupted_hlc.?);
    }

    // A later authenticated record must still verify. If the denied attempt had
    // cleared even one ciphertext record, this feed would fail with AuthFailed
    // because the receiver's record counter would lag the sender's.
    try pair.a.sendResync();
    const later = try allocator.dupe(u8, pair.a.outbound());
    defer allocator.free(later);
    pair.a.clearOutbound();
    try pair.b.feed(later, 402);
}

test "session replica live fanout preserves retained ciphertext on a full peer SendQ" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "fanout-backpressure-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const local_id = try addTestLocalClient(&server, "FanoutLocal", null);
    try server.world.restoreMember("#fanout-backpressure", worldIdFromClient(local_id), world_model.MemberModes.empty());

    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer = server.rx().clients.get(peer_id).?;
    peer.overflow_allocator = allocator;
    peer.token = try tokenFromId(peer_id);
    peer.send_armed = true;
    peer.s2s_secured = &pair.a;
    defer {
        peer.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }

    const filler: [32]u8 = @splat(0x6d);
    peer.sendq_cap = filler.len;
    try rawAppendToConn(peer, &filler);
    server.releaseMeshBurstAfterSessionReplicaReplay(peer, &pair.a);
    try std.testing.expect(!peer.closing);
    try std.testing.expectEqual(MeshBurstStage.membership, peer.mesh_burst_stage);
    try std.testing.expect(peer.mesh_burst_stage_encoded);
    const retained = try allocator.dupe(u8, pair.a.outbound());
    defer allocator.free(retained);
    try std.testing.expect(retained.len != 0);

    // A live Store advance while the roster record is retained used to route
    // through generic recipient delivery, poison the peer, and clear BOTH
    // records. The secured edge must retain the exact prefix and schedule replay.
    const token: session_migrate.Token = @splat(0x82);
    for (0..64) |revision| {
        var snapshot_buf: [32]u8 = undefined;
        const snapshot = try std.fmt.bufPrint(&snapshot_buf, "fanout-{d}", .{revision});
        try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", snapshot, false, .resume_eligible));
        try std.testing.expectEqual(retained.len, pair.a.outbound().len);
    }
    try std.testing.expect(!peer.delivery_gap.load(.acquire));
    try std.testing.expect(!peer.closing);
    try std.testing.expect(peer.session_replica_replay_pending);
    try std.testing.expectEqual(retained.len, pair.a.outbound().len);
    try std.testing.expectEqualSlices(u8, retained, pair.a.outbound());

    resetTestSendQ(peer);
    peer.sendq_cap = LinuxServer.s2sSendqCap(default_sendq_cap);
    server.replaySessionReplicaStoreTo(peer, &pair.a);
    server.releaseMeshBurstAfterSessionReplicaReplay(peer, &pair.a);
    try std.testing.expect(!peer.closing);
    try std.testing.expect(!peer.delivery_gap.load(.acquire));
    try std.testing.expect(!peer.session_replica_replay_pending);
    try std.testing.expect(peer.s2s_burst_done);
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);

    const ciphertext = try copyTestSendQ(allocator, peer);
    defer allocator.free(ciphertext);
    try pair.b.feed(ciphertext, 450);
    pair.b.processDeferredResidenceFrames(450);
    const frames = try pair.b.takeSessionReplicaFrames();
    defer {
        for (frames) |*frame| frame.deinit(allocator);
        allocator.free(frames);
    }
    try std.testing.expect(frames.len >= 1);
    var saw_member = false;
    for (pair.b.channelMembers("#fanout-backpressure")) |member| {
        if (std.ascii.eqlIgnoreCase(member.nick, "FanoutLocal")) saw_member = true;
    }
    try std.testing.expect(saw_member);

    try pair.a.sendResync();
    const later = try allocator.dupe(u8, pair.a.outbound());
    defer allocator.free(later);
    pair.a.clearOutbound();
    try pair.b.feed(later, 451);
}

test "session replica secured receipt retry does not duplicate retained ciphertext" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    try std.testing.expect(pair.a.supportsSecureRelayV2());

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "receipt-backpressure-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer = server.rx().clients.get(peer_id).?;
    peer.overflow_allocator = allocator;
    peer.token = try tokenFromId(peer_id);
    peer.send_armed = true;
    peer.s2s_secured = &pair.a;
    defer {
        peer.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }

    const filler: [32]u8 = @splat(0x73);
    peer.sendq_cap = filler.len;
    try rawAppendToConn(peer, &filler);
    try pair.a.sendResync();
    const retained_len = pair.a.outbound().len;
    try std.testing.expect(retained_len != 0);

    const relay_id: relay_v2_replay_guard.RelayId = @splat(0x5a);
    for (0..64) |_| {
        try std.testing.expect(!server.sendRelayV2AckToPeer(pair.idb.shortId(), relay_id));
        try std.testing.expectEqual(retained_len, pair.a.outbound().len);
        try std.testing.expect(!peer.delivery_gap.load(.acquire));
        try std.testing.expect(!peer.closing);
    }

    resetTestSendQ(peer);
    peer.sendq_cap = LinuxServer.s2sSendqCap(default_sendq_cap);
    try std.testing.expect(server.sendRelayV2AckToPeer(pair.idb.shortId(), relay_id));
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
    const ciphertext = try copyTestSendQ(allocator, peer);
    defer allocator.free(ciphertext);
    try pair.b.feed(ciphertext, 475);
    // The retained ciphertext leads with the RESYNC handshake, which revokes
    // B's xcap view of A until probes re-complete; an ACK crossing that
    // refresh is soft-dropped by design (no negative receipt) and the sender
    // retries it after renegotiation.
    const dropped = try pair.b.takeInboundV2Acks();
    defer allocator.free(dropped);
    try std.testing.expectEqual(@as(usize, 0), dropped.len);
    try pair.pump(allocator);
    try std.testing.expect(pair.b.supportsSecureRelayV2());
    resetTestSendQ(peer);
    peer.sendq_cap = LinuxServer.s2sSendqCap(default_sendq_cap);
    try std.testing.expect(server.sendRelayV2AckToPeer(pair.idb.shortId(), relay_id));
    const retry_ciphertext = try copyTestSendQ(allocator, peer);
    defer allocator.free(retry_ciphertext);
    try pair.b.feed(retry_ciphertext, 475);
    const acks = try pair.b.takeInboundV2Acks();
    defer allocator.free(acks);
    try std.testing.expectEqual(@as(usize, 1), acks.len);
    try std.testing.expectEqualSlices(u8, &relay_id, &acks[0]);
}

test "session replica deferred sidecar retry bounds retained ciphertext" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "sidecar-backpressure-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .session_migrate_on_detach = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const id = try addTestLocalClient(&server, "Nova", "nova");
    const conn = server.connFor(id).?;
    const handle = server.sessions.resumeHandleForClient("nova", monitorIdFromClient(id)).?;
    try std.testing.expect(server.sessions.markPortableResumeIssued("nova", monitorIdFromClient(id)));
    try std.testing.expect(server.publishSessionReplicaUpsert(handle.token, "nova", "Nova", "sidecar-authority", true, .resume_eligible));
    try server.world.restoreMember("#sidecar-backpressure", worldIdFromClient(id), world_model.MemberModes.empty());
    conn.session_mesh_announce_pending = true;
    conn.session_mesh_announce_token_bound = true;
    conn.session_mesh_announce_requires_authority = true;
    conn.session_mesh_announce_token = handle.token;
    conn.session_mesh_announce_nick_change = true;
    conn.session_mesh_announce_old_nick_len = "DeviceB".len;
    @memcpy(conn.session_mesh_announce_old_nick[0.."DeviceB".len], "DeviceB");

    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer = server.rx().clients.get(peer_id).?;
    peer.overflow_allocator = allocator;
    peer.token = try tokenFromId(peer_id);
    peer.send_armed = true;
    peer.s2s_secured = &pair.a;
    defer {
        peer.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }
    const filler: [32]u8 = @splat(0x74);
    peer.sendq_cap = filler.len;
    try rawAppendToConn(peer, &filler);

    server.flushDeferredSessionMeshAnnouncements(id, conn);
    try std.testing.expect(conn.session_mesh_announce_pending);
    const retained_len = pair.a.outbound().len;
    try std.testing.expect(retained_len != 0);
    for (0..64) |_| {
        server.flushDeferredSessionMeshAnnouncements(id, conn);
        try std.testing.expect(conn.session_mesh_announce_pending);
        try std.testing.expectEqual(retained_len, pair.a.outbound().len);
        try std.testing.expect(!peer.delivery_gap.load(.acquire));
        try std.testing.expect(!peer.closing);
    }

    resetTestSendQ(peer);
    peer.sendq_cap = LinuxServer.s2sSendqCap(default_sendq_cap);
    server.flushDeferredSessionMeshAnnouncements(id, conn);
    try std.testing.expect(!conn.session_mesh_announce_pending);
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
    const ciphertext = try copyTestSendQ(allocator, peer);
    defer allocator.free(ciphertext);
    try pair.b.feed(ciphertext, 490);
    pair.b.processDeferredResidenceFrames(490);
    var saw_member = false;
    for (pair.b.channelMembers("#sidecar-backpressure")) |member| {
        if (std.ascii.eqlIgnoreCase(member.nick, "Nova")) saw_member = true;
    }
    try std.testing.expect(saw_member);
}

test "session replica burst retries incomplete family after secured record allocation failure" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "burst-oom-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const local_id = try addTestLocalClient(&server, "BurstOom", null);
    try server.world.restoreMember("#burst-oom", worldIdFromClient(local_id), world_model.MemberModes.empty());

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.send_armed = true;
    conn.sendq_cap = LinuxServer.s2sSendqCap(default_sendq_cap);
    conn.s2s_secured = &pair.a;
    defer {
        conn.s2s_secured = null;
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    }

    // The inner signed frame is already durable when the outer record resize is
    // attempted. Fail exactly that allocation. The burst family must remain
    // uncommitted rather than treating the caught row as a completed snapshot.
    pair.a.out.clearAndFree(pair.a.allocator);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    pair.a.allocator = failing.allocator();
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    pair.a.allocator = allocator;
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expect(!conn.closing);
    try std.testing.expect(!conn.s2s_burst_done);
    try std.testing.expectEqual(MeshBurstStage.membership, conn.mesh_burst_stage);
    try std.testing.expect(!conn.mesh_burst_stage_encoded);

    // Recovery retries the entire idempotent family, then releases the gate only
    // after the missing row and every later family have entered this SendQ.
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(conn.s2s_burst_done);
    try std.testing.expectEqual(MeshBurstStage.idle, conn.mesh_burst_stage);
    const burst = try copyTestSendQ(allocator, &conn);
    defer allocator.free(burst);
    try pair.b.feed(burst, 500);
    pair.b.processDeferredResidenceFrames(500);
    const membership = try pair.b.takeMembershipChanges();
    defer {
        for (membership) |*change| change.deinit(allocator);
        allocator.free(membership);
    }
    var saw_channel = false;
    for (pair.b.channelMembers("#burst-oom")) |member| {
        if (std.ascii.eqlIgnoreCase(member.nick, "BurstOom")) saw_channel = true;
    }
    try std.testing.expect(saw_channel);

    // No failed outer allocation may advance the AEAD counter; a later record
    // authenticates only if the retry preserved exact counter continuity.
    try pair.a.sendResync();
    const later = try allocator.dupe(u8, pair.a.outbound());
    defer allocator.free(later);
    pair.a.clearOutbound();
    try pair.b.feed(later, 501);
}

test "session replica replay leaves no inner residue after outer record allocation failure" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "replay-outer-oom.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const token: session_migrate.Token = @splat(0x81);
    try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "outer-oom", false, .resume_eligible));

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.test_sendq_capture = true; // Buffered unit sink owns no kernel SEND.
    conn.s2s_secured = &pair.a; // Borrowed; the pair owns the link.
    try std.testing.expect(conn.ownsActiveMeshLink(&pair.a));
    conn.sendq_cap = default_sendq_cap;
    defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    server.scheduleSessionReplicaReplay(&conn);

    // Force the secured outer ArrayList to allocate, then deny exactly that
    // reservation. Transactional send must fail before appending the signed
    // plaintext frame to the inner link.
    pair.a.out.clearAndFree(pair.a.allocator);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    pair.a.allocator = failing.allocator();
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    pair.a.allocator = allocator;
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expect(!conn.closing);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 0), conn.session_replica_replay_cursor);
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
    try std.testing.expectEqual(@as(usize, 0), pair.a.inner.?.outbound().len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_len - conn.send_offset);

    // Recovery emits exactly one object and completes normally; a duplicate
    // inner residue would make the exact ciphertext-length invariant close it.
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(!conn.closing);
    try std.testing.expect(!conn.session_replica_replay_pending);
    const ciphertext = try copyTestSendQ(allocator, &conn);
    defer allocator.free(ciphertext);
    try pair.b.feed(ciphertext, 600);
    const frames = try pair.b.takeSessionReplicaFrames();
    defer {
        for (frames) |*frame| frame.deinit(allocator);
        allocator.free(frames);
    }
    try std.testing.expectEqual(@as(usize, 1), frames.len);
}

test "session replica burst sends every legal mesh ward beyond legacy scratch cap" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "ward-burst-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ward_count: usize = 257;
    for (0..ward_count) |index| {
        var pattern_buf: [48]u8 = undefined;
        const pattern = try std.fmt.bufPrint(&pattern_buf, "192.0.2.{d}", .{index});
        try server.warden.add(.{
            .match = .address,
            .pattern = pattern,
            .scope = .mesh,
            .action = .expel,
            .reason = "anti-entropy completeness",
            .set_by = "ward-test",
            .created_ms = @intCast(index + 1),
        });
    }
    try std.testing.expectEqual(ward_count, server.warden.count());

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.send_armed = true;
    conn.sendq_cap = LinuxServer.s2sSendqCap(default_sendq_cap);
    conn.s2s_secured = &pair.a;
    defer {
        conn.s2s_secured = null;
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    }
    server.releaseMeshBurstAfterSessionReplicaReplay(&conn, &pair.a);
    try std.testing.expect(conn.s2s_burst_done);
    try std.testing.expectEqual(MeshBurstStage.idle, conn.mesh_burst_stage);

    const burst = try copyTestSendQ(allocator, &conn);
    defer allocator.free(burst);
    try pair.b.feed(burst, 700);
    const received = try pair.b.takeWards();
    defer {
        for (received) |wire| allocator.free(wire);
        allocator.free(received);
    }
    // The compact filter is the first mesh-ban frame. Every authoritative add follows it.
    try std.testing.expectEqual(ward_count + 1, received.len);
    var filter = try warden.decodeMeshBanFilter(allocator, received[0]);
    defer filter.deinit();
    for (0..ward_count) |index| {
        var pattern_buf: [48]u8 = undefined;
        const pattern = try std.fmt.bufPrint(&pattern_buf, "192.0.2.{d}", .{index});
        try std.testing.expect(filter.mayContain(.address, pattern));
        const wire = try warden.decodeWire(received[index + 1]);
        try std.testing.expectEqual(warden.WireOp.add, wire.op);
        try std.testing.expectEqualStrings(pattern, wire.pattern);
    }
}

test "session replica replay budgets actual ciphertext with one-frame progress exception" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const replay_budget: usize = 256 * 1024;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    {
        var server = LinuxServer.init(allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_id = pair.ida.shortId(),
            .server_name = "replay-budget-a.test",
            .node_identity = &pair.ida,
            .crypto_io = std.testing.io,
            .mesh_pass = "session-replay-secret",
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const snapshot = try allocator.alloc(u8, 200 * 1024);
        defer allocator.free(snapshot);
        @memset(snapshot, 0x41);
        const token_a: session_migrate.Token = @splat(0x41);
        const token_b: session_migrate.Token = @splat(0x42);
        _ = server.publishSessionReplicaUpsert(token_a, "alice", "Alice", snapshot, false, .resume_eligible);
        _ = server.publishSessionReplicaUpsert(token_b, "alice", "Alice", snapshot, false, .resume_eligible);

        var conn = ConnState.init(-1);
        conn.overflow_allocator = allocator;
        conn.test_sendq_capture = true; // Buffered unit sink owns no kernel SEND.
        conn.s2s_secured = &pair.a; // Borrowed; the pair owns the link.
        try std.testing.expect(conn.ownsActiveMeshLink(&pair.a));
        conn.sendq_cap = default_sendq_cap;
        defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
        server.scheduleSessionReplicaReplay(&conn);
        server.replaySessionReplicaStoreTo(&conn, &pair.a);
        const first = try copyTestSendQ(allocator, &conn);
        defer allocator.free(first);
        try std.testing.expect(first.len != 0 and first.len <= replay_budget);
        try std.testing.expectEqual(@as(usize, 1), conn.session_replica_replay_cursor);
        try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
        try pair.b.feed(first, 200);
        {
            const frames = try pair.b.takeSessionReplicaFrames();
            defer {
                for (frames) |*frame| frame.deinit(allocator);
                allocator.free(frames);
            }
            try std.testing.expectEqual(@as(usize, 1), frames.len);
        }

        resetTestSendQ(&conn);
        server.replaySessionReplicaStoreTo(&conn, &pair.a);
        const second = try copyTestSendQ(allocator, &conn);
        defer allocator.free(second);
        try std.testing.expect(second.len != 0 and second.len <= replay_budget);
        try std.testing.expect(!conn.session_replica_replay_pending);
        try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
        try pair.b.feed(second, 201);
        {
            const frames = try pair.b.takeSessionReplicaFrames();
            defer {
                for (frames) |*frame| frame.deinit(allocator);
                allocator.free(frames);
            }
            try std.testing.expectEqual(@as(usize, 1), frames.len);
        }
        try pair.pump(allocator);
    }

    // A legal object larger than the per-turn target must still make progress:
    // it is the sole frame in its turn, explicitly exempt from the byte target.
    {
        var server = LinuxServer.init(allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_id = pair.ida.shortId(),
            .server_name = "replay-large-a.test",
            .node_identity = &pair.ida,
            .crypto_io = std.testing.io,
            .mesh_pass = "session-replay-secret",
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const snapshot = try allocator.alloc(u8, 300 * 1024);
        defer allocator.free(snapshot);
        @memset(snapshot, 0x51);
        const token: session_migrate.Token = @splat(0x51);
        _ = server.publishSessionReplicaUpsert(token, "alice", "Alice", snapshot, false, .resume_eligible);

        var conn = ConnState.init(-1);
        conn.overflow_allocator = allocator;
        conn.test_sendq_capture = true; // Buffered unit sink owns no kernel SEND.
        conn.s2s_secured = &pair.a; // Borrowed; the pair owns the link.
        try std.testing.expect(conn.ownsActiveMeshLink(&pair.a));
        conn.sendq_cap = default_sendq_cap;
        defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
        server.scheduleSessionReplicaReplay(&conn);
        server.replaySessionReplicaStoreTo(&conn, &pair.a);
        const wire = try copyTestSendQ(allocator, &conn);
        defer allocator.free(wire);
        try std.testing.expect(wire.len > replay_budget);
        try std.testing.expect(!conn.session_replica_replay_pending);
        try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
        try pair.b.feed(wire, 202);
        const frames = try pair.b.takeSessionReplicaFrames();
        defer {
            for (frames) |*frame| frame.deinit(allocator);
            allocator.free(frames);
        }
        try std.testing.expectEqual(@as(usize, 1), frames.len);
    }
}

test "maximum legal session replica fits the clamped server-link SendQ and progresses" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "replay-max-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const snapshot = try allocator.alloc(u8, session_replica_v2.max_snapshot_len);
    defer allocator.free(snapshot);
    @memset(snapshot, 0x61);
    const account: [session_replica_v2.max_account_len]u8 = @splat('a');
    const nick: [session_replica_v2.max_nick_len]u8 = @splat('N');
    const token: session_migrate.Token = @splat(0x6d);
    _ = server.publishSessionReplicaUpsert(token, &account, &nick, snapshot, false, .resume_eligible);
    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    try std.testing.expectEqual(@as(usize, 1), server.session_replica_store.retainedCount(now));

    var conn = ConnState.init(-1);
    conn.overflow_allocator = allocator;
    conn.test_sendq_capture = true; // Buffered unit sink owns no kernel SEND.
    conn.s2s_secured = &pair.a; // Borrowed; the pair owns the link.
    try std.testing.expect(conn.ownsActiveMeshLink(&pair.a));
    // The server-link floor must fit the shared portable maximum plus every v2
    // and secured-record wrapper. The shared cap deliberately leaves legacy
    // envelope headroom, so the emitted record need not fill the entire queue.
    conn.sendq_cap = LinuxServer.s2sSendqCap(default_sendq_cap);
    defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    try std.testing.expectEqual(min_s2s_sendq_cap, conn.sendq_cap);

    server.scheduleSessionReplicaReplay(&conn);
    server.replaySessionReplicaStoreTo(&conn, &pair.a);
    try std.testing.expect(!conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
    const wire = try copyTestSendQ(allocator, &conn);
    defer allocator.free(wire);
    try std.testing.expect(wire.len > snapshot.len);
    try std.testing.expect(wire.len <= conn.sendq_cap);
    try pair.b.feed(wire, 250);
    const frames = try pair.b.takeSessionReplicaFrames();
    defer {
        for (frames) |*frame| frame.deinit(allocator);
        allocator.free(frames);
    }
    try std.testing.expectEqual(@as(usize, 1), frames.len);
    const signed = try session_replica_v2.decodeOffer(frames[0].signed_payload);
    try std.testing.expectEqualSlices(u8, &account, signed.offer.account);
    try std.testing.expectEqualSlices(u8, &nick, signed.offer.nick);
    try std.testing.expectEqualSlices(u8, snapshot, signed.offer.snapshot);
}

test "UPGRADE restored property checkpoint bursts after preserved-link activation" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "replay-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const channel_entity = try ircx_prop_store.Entity.fromId("#restored");
    const user_entity = try ircx_prop_store.Entity.fromId("RestoredUser");
    _ = try server.props.setProp(channel_entity, "CUSTOM", "channel-value", .{ .id = "channel-owner", .access = .host });
    _ = try server.props.setProp(user_entity, "STATUS", "entity-value", .{ .id = "entity-owner", .access = .user });
    var channel_pk: [channel_prop_event.pubkey_len]u8 = undefined;
    var channel_sig: [channel_prop_event.sig_len]u8 = undefined;
    const channel_origin = server.signLocalChannelProp(
        true,
        "#restored",
        "CUSTOM",
        "channel-value",
        "channel-owner",
        101,
        &channel_pk,
        &channel_sig,
    );
    var entity_pk: [entity_prop_event.pubkey_len]u8 = undefined;
    var entity_sig: [entity_prop_event.sig_len]u8 = undefined;
    const entity_origin = server.signLocalEntityProp(
        true,
        .user,
        "RestoredUser",
        "STATUS",
        "entity-value",
        "entity-owner",
        102,
        &entity_pk,
        &entity_sig,
    );
    try std.testing.expect(server.recordChannelPropClock("#restored", "CUSTOM", "channel-owner", 101, true, channel_origin.node, channel_origin.pubkey, channel_origin.sig));
    try std.testing.expect(server.recordEntityPropClock(.user, "RestoredUser", "STATUS", "entity-owner", 102, true, entity_origin.node, entity_origin.pubkey, entity_origin.sig));
    const checkpoint = try prop_checkpoint.encode(
        allocator,
        &server.props,
        &server.channel_prop_clocks,
        &server.entity_prop_clocks,
    );
    defer allocator.free(checkpoint);
    // Make the fresh successor image observably different. Adoption must replace
    // these rows before Pass4, and the encrypted burst must carry checkpoint data.
    _ = try server.props.setProp(channel_entity, "CUSTOM", "successor-stale", .{ .id = "stale-owner", .access = .host });
    _ = try server.props.setProp(user_entity, "STATUS", "successor-stale", .{ .id = "stale-owner", .access = .user });
    server.channelPropClock("#restored", "CUSTOM").?.hlc = 901;
    server.channelPropClock("#restored", "CUSTOM").?.origin_node = 901;
    server.entityPropClock(.user, "RestoredUser", "STATUS").?.hlc = 902;
    server.entityPropClock(.user, "RestoredUser", "STATUS").?.origin_node = 902;

    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    var socket_transferred = false;
    defer if (!socket_transferred) closeFd(sockets[0]);
    defer closeFd(sockets[1]);
    var physical_owners = try UpgradePhysicalOwnersForTest.initConfigured(allocator, &.{sockets[0]}, server.config);
    defer physical_owners.deinit();
    socket_transferred = true; // the actual source slot now owns the descriptor
    const source_conn = physical_owners.source.connFor(physical_owners.ids[0]).?;
    source_conn.s2s_secured = &pair.a;
    defer source_conn.s2s_secured = null; // the pair retains endpoint ownership
    try admitAndQuiesceSecuredFixtureForTest(physical_owners.source, physical_owners.ids[0], &pair.a, &pair.b, sockets[1]);
    // Capture counters and framing only after real source I/O is quiesced.
    const outer = pair.a.exportOuter();
    const inner = pair.a.snapshotInner() orelse return error.TestUnexpectedResult;
    var caps: u8 = 0;
    if (inner.peer_supports_signing) caps |= s2s_snapshot.cap_signing;
    if (inner.peer_supports_account) caps |= s2s_snapshot.cap_account;
    if (inner.peer_supports_oper_info) caps |= s2s_snapshot.cap_oper_info;
    if (inner.peer_supports_repair) caps |= s2s_snapshot.cap_repair;
    if (inner.peer_supports_session_replica_v2) caps |= s2s_snapshot.cap_session_replica_v2;
    if (inner.peer_supports_session_attachment_lease_v2) caps |= s2s_snapshot.cap_session_attachment_lease_v2;
    var snap = s2s_snapshot.Snapshot{
        .fd = sockets[0],
        .role = @backingInt(outer.role),
        .send_counter = outer.send_counter,
        .recv_counter = outer.recv_counter,
        .feed_seq = outer.feed_seq,
        .pl_local_epoch_ms = inner.link.local_epoch_ms,
        .pl_remote_epoch_ms = inner.link.remote_epoch_ms,
        .pl_send_credit = inner.link.send_credit,
        .pl_pending_credit = inner.link.pending_credit,
        .pl_next_out_seq = inner.link.next_out_seq,
        .pl_next_in_seq = inner.link.next_in_seq,
        .pl_last_acked = inner.link.last_acked_by_remote,
        .remote_node_id = inner.remote_node_id,
        .remote_epoch_ms = inner.remote_epoch_ms,
        .caps = caps,
        .remote_name = pair.a.snapshotInnerRemoteName(),
        .rec_inbuf = outer.rec_inbuf,
        .inner_inbuf = outer.inner_inbuf,
    };
    outer.established.serialize(&snap.established);
    const s2s_blob = try s2s_snapshot.encode(allocator, snap);
    defer allocator.free(s2s_blob);

    // Build a complete current handoff, then substitute the predecessor's
    // property authority. Partial two-piece arenas are no longer a meaningful
    // fixture now that the whole-handoff manifest commits to every mandatory
    // singleton and relation.
    var upgrade_blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (upgrade_blobs.items) |blob| allocator.free(blob);
        upgrade_blobs.deinit(allocator);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    try appendCurrentMandatoryUpgradeStateForTest(&server, &pieces, &upgrade_blobs);
    var property_replaced = false;
    for (pieces.items) |*piece| {
        if (piece.kind != .mesh_checkpoint or !prop_checkpoint.isUpgradeCheckpoint(piece.bytes)) continue;
        piece.bytes = checkpoint;
        piece.min_supported = 2;
        property_replaced = true;
        break;
    }
    try std.testing.expect(property_replaced);
    try pieces.append(allocator, .{ .kind = .s2s_link, .bytes = s2s_blob });
    try physical_owners.seal(&pieces, &upgrade_blobs);
    var prepared = try helix_live.prepare(allocator, .{
        .epoch = 1,
        .now_ms = 1,
        .timeout_ms = 1000,
        .arena_name = "onyx-test-pass4-restored-properties",
        .pieces = pieces.items,
        .fds = &.{},
    });
    defer prepared.deinit();
    const dup_rc = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(dup_rc) != .SUCCESS) return error.SkipZigTest;
    const arena_dup: linux.fd_t = @intCast(dup_rc);
    var arena_dup_owned = true;
    defer if (arena_dup_owned) closeFd(arena_dup);
    server.config.resume_arena_fd = arena_dup;
    var state_fds = [_]linux.fd_t{sockets[0]};
    server.config.inherited_state_fds = &state_fds;
    server.config.inherited_state_fd_manifest_present = true;
    server.config.inherited_state_fd_manifest_valid = true;
    physical_owners.release();
    server_mod.current_reactor = &server.reactors[0];
    try server.adoptInheritedSessions();
    arena_dup_owned = false;
    socket_transferred = true;
    server_mod.current_reactor = null;

    try std.testing.expectEqualStrings("channel-value", (try server.props.getPropRaw(channel_entity, "CUSTOM")).value);
    try std.testing.expectEqualStrings("entity-value", (try server.props.getPropRaw(user_entity, "STATUS")).value);
    try std.testing.expectEqual(@as(u64, 101), server.channelPropClock("#restored", "CUSTOM").?.hlc);
    try std.testing.expectEqual(@as(u64, 102), server.entityPropClock(.user, "RestoredUser", "STATUS").?.hlc);
    try std.testing.expectEqual(@as(usize, 0), server.config.inherited_state_fds.len);
    try std.testing.expect(!server.config.inherited_state_fd_manifest_present);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(sockets[0], posix.F.GETFD, 0)));

    var adopted: ?*ConnState = null;
    var adopted_count: usize = 0;
    var clients = server.reactors[0].clients.iterator();
    while (clients.next()) |entry| {
        if (entry.value.fd != sockets[0] or entry.value.s2s_secured == null) continue;
        adopted = entry.value;
        adopted_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), adopted_count);
    try std.testing.expect(adopted.?.io_activation_pending);
    try std.testing.expect(adopted.?.activation_recv_required);
    try std.testing.expect(adopted.?.session_replica_replay_pending);
    try std.testing.expect(adopted.?.session_replica_resync_burst_pending);
    _ = try server.activatePendingSocketIo();
    server.resumeSessionReplicaReplays();
    try std.testing.expect(!adopted.?.session_replica_replay_pending);
    try std.testing.expect(!adopted.?.session_replica_resync_burst_pending);
    const wire = try copyTestSendQ(allocator, adopted orelse return error.TestUnexpectedResult);
    defer allocator.free(wire);
    try std.testing.expect(wire.len != 0);
    try pair.b.feed(wire, 300);

    const channel_changes = try pair.b.takeChannelPropChanges();
    defer {
        for (channel_changes) |*change| change.deinit(allocator);
        allocator.free(channel_changes);
    }
    try std.testing.expectEqual(@as(usize, 1), channel_changes.len);
    try std.testing.expectEqualStrings("#restored", channel_changes[0].channel);
    try std.testing.expectEqualStrings("CUSTOM", channel_changes[0].key);
    try std.testing.expect(channel_changes[0].present);
    try std.testing.expectEqualStrings("channel-value", channel_changes[0].value);
    try std.testing.expectEqualStrings("channel-owner", channel_changes[0].owner);
    try std.testing.expectEqual(@as(u64, 101), channel_changes[0].hlc);
    try std.testing.expectEqual(channel_origin.node, channel_changes[0].origin_node);
    try std.testing.expectEqualSlices(u8, channel_origin.pubkey, channel_changes[0].origin_pubkey);
    try std.testing.expectEqualSlices(u8, channel_origin.sig, channel_changes[0].origin_sig);

    const entity_changes = try pair.b.takeEntityPropChanges();
    defer {
        for (entity_changes) |*change| change.deinit(allocator);
        allocator.free(entity_changes);
    }
    try std.testing.expectEqual(@as(usize, 1), entity_changes.len);
    try std.testing.expectEqual(entity_prop_event.EntityKind.user, entity_changes[0].kind);
    try std.testing.expectEqualStrings("RestoredUser", entity_changes[0].entity);
    try std.testing.expectEqualStrings("STATUS", entity_changes[0].key);
    try std.testing.expect(entity_changes[0].present);
    try std.testing.expectEqualStrings("entity-value", entity_changes[0].value);
    try std.testing.expectEqualStrings("entity-owner", entity_changes[0].owner);
    try std.testing.expectEqual(@as(u64, 102), entity_changes[0].hlc);
    try std.testing.expectEqual(entity_origin.node, entity_changes[0].origin_node);
    try std.testing.expectEqualSlices(u8, entity_origin.pubkey, entity_changes[0].origin_pubkey);
    try std.testing.expectEqualSlices(u8, entity_origin.sig, entity_changes[0].origin_sig);
    try std.testing.expectEqual(@as(u64, 0), pair.b.takeRejectedOriginFrames());
}

test "mesh dial IPv6 sockaddr preserves resolved interface scope" {
    const scoped: std.Io.net.Ip6Address = .{
        .bytes = .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .port = 6900,
        .interface = .{ .index = 7 },
    };
    const converted = sockaddrIn6FromV6(scoped, 6900);
    try std.testing.expectEqual(@as(u32, 7), converted.scope_id);
    try std.testing.expectEqual(std.mem.nativeToBig(u16, 6900), converted.port);
    try std.testing.expectEqualSlices(u8, &scoped.bytes, &converted.addr);

    const mapped = sockaddrIn6FromV4(.{ 127, 0, 0, 1 }, 6900);
    try std.testing.expectEqual(@as(u32, 0), mapped.scope_id);
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, mapped.addr[12..16]);
}

test "mesh scoped IPv6 literal keeps numeric zone and rejects malformed scopes" {
    const peer = parseHostPort("[fe80::1%7]:6900").?;
    const dial = try sockaddrForHost(peer.host, peer.port, 1);
    const bind = try sockaddrIn6(peer.host, peer.port);
    try std.testing.expect(sameSockaddrIn(dial, bind));
    try std.testing.expectEqual(@as(u32, 7), dial.scope_id);
    try std.testing.expectEqual(std.mem.nativeToBig(u16, 6900), dial.port);
    try std.testing.expectEqual(@as(u8, 0xfe), dial.addr[0]);
    try std.testing.expectEqual(@as(u8, 0x80), dial.addr[1]);
    try std.testing.expectEqual(@as(u8, 1), dial.addr[15]);

    for ([_][]const u8{ "fe80::1%", "fe80::1%0", "fe80::1%4294967296", "fe80::1%7\x00x", "fe80::1%7%8", "127.0.0.1%7" }) |host| {
        try std.testing.expectError(error.InvalidAddress, sockaddrForHost(host, 6900, 1));
    }
}

test "mesh scoped IPv6 Windows adapter alias reaches dial and bind" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    for ([_][]const u8{ "Wi-Fi 2", "Wi-Fi", "Ethernet 2", "Ethernet", "vEthernet (WSL (Hyper-V firewall))" }) |alias| {
        const expected = windows_ipv6_scope.resolveZone(alias) catch continue;
        var host_buf: [128]u8 = undefined;
        const host = try std.fmt.bufPrint(&host_buf, "fe80::1%{s}", .{alias});
        const dial = try sockaddrForHost(host, 6900, 1);
        const bind = try sockaddrIn6(host, 6900);
        try std.testing.expect(sameSockaddrIn(dial, bind));
        try std.testing.expectEqual(expected, dial.scope_id);
        try std.testing.expectEqual(std.mem.nativeToBig(u16, 6900), dial.port);
        try std.testing.expectEqual(@as(u8, 0xfe), dial.addr[0]);
        try std.testing.expectEqual(@as(u8, 1), dial.addr[15]);
        return;
    }
    return error.SkipZigTest;
}

test "threaded server: bouncer rewind is suppressed for a non-oper member on a history-policy=opers channel" {
    try runBouncerRewindScenario("member", true, false);
}

test "threaded server: bouncer rewind still replays for an oper member on a history-policy=opers channel" {
    try runBouncerRewindScenario("boss", true, true);
}

test "threaded server: bouncer rewind replays normally for a non-oper member on a default-policy channel" {
    try runBouncerRewindScenario("member", false, true);
}

test "media E2EE handshake transcript ASCII-folds channel bytes without Unicode rewriting" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const Ed25519 = std.crypto.sign.Ed25519;
    const identity = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x79)));
    const attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0xa5);
    var encoded_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const encoded = try encodeTestMediaHandshake(&encoded_buf, attachment, identity, "%#\xc3\x84BC");
    var envelope: [Server.media_e2ee_handshake_v2_bytes]u8 = undefined;
    try std.base64.standard.Decoder.decode(&envelope, encoded);
    try std.testing.expect(Server.mediaE2eeHandshakeSignatureValid("%#\xc3\x84BC", &envelope));
    try std.testing.expect(Server.mediaE2eeHandshakeSignatureValid("%#\xc3\x84bc", &envelope));
    try std.testing.expect(!Server.mediaE2eeHandshakeSignatureValid("%#\xc3\xa4bc", &envelope));
}

test "UPGRADE GAP-D2 offline memo survives the dropped process image" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d2.wal");
    var services = services_mod.Services.init(&store, null);
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
    };
    const first = createTestServer(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    try std.testing.expectEqual(@as(usize, 1), try first.storeOfflineMemo("carol", "alice", "waiting offline", 77));
    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d2.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    const pending = second.memo.pending("carol");
    try std.testing.expectEqual(@as(usize, 1), pending.len);
    try std.testing.expectEqualStrings("alice", pending[0].from);
    try std.testing.expectEqualStrings("waiting offline", pending[0].text);
    try std.testing.expectEqual(@as(i64, 77), pending[0].sent_ms);
}

test "UPGRADE GAP-D2 restored memo is delivered when the account attaches" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d2-deliver.wal");
    var services = services_mod.Services.init(&store, null);
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
    };
    const first = createTestServer(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => {
            store.deinit();
            return error.SkipZigTest;
        },
        else => return err,
    };
    try std.testing.expectEqual(@as(usize, 1), try first.storeOfflineMemo("carol", "alice", "waiting offline", 77));
    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d2-deliver.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    var conn = ConnState{};
    Server.loginSession(&conn, "carol");
    try second.deliverMemo(&conn);
    const delivered = conn.send_buf[0..conn.send_len];
    try std.testing.expect(std.mem.indexOf(u8, delivered, "waiting offline") != null);
    try std.testing.expectEqual(@as(usize, 0), second.memo.pending("carol").len);
}

test "UPGRADE GAP-P16 MARKREAD survives the dropped process image and rewind stays bounded" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-p16.wal");
    var services = services_mod.Services.init(&store, null);
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
    };
    const first = createTestServer(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => {
            store.deinit();
            return error.SkipZigTest;
        },
        else => return err,
    };
    first.recordHistoryRelayAt("#room", "alice!a@h", "old-1", "PRIVMSG", "already-read", null, 1000);
    first.recordHistoryRelayAt("#room", "alice!a@h", "new-1", "PRIVMSG", "after-marker", null, 2000);
    first.recordHistoryRelayAt("#room", "alice!a@h", "new-2", "PRIVMSG", "also-after", null, 3000);
    const ts = try read_marker_store.Timestamp.parseWire("1970-01-01T00:00:01.500Z");
    _ = try first.rememberReadMarker("carol", "#room", ts);
    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-p16.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    const marker = (try second.read_markers.get("carol", "#room")).?;
    const other_attachment = (try second.read_markers.get("carol", "#room")).?;
    try std.testing.expectEqualStrings(ts.slice(), marker.slice());
    try std.testing.expectEqualStrings(marker.slice(), other_attachment.slice());
    var all_buf: [8]lotus.Message = undefined;
    const all = try second.history.latest("#room", 8, &all_buf);
    try std.testing.expectEqual(@as(usize, 3), all.len);
    const marker_ms = Server.markerToMillis(marker.slice()).?;
    var after_buf: [8]lotus.Message = undefined;
    const tail = try second.history.after("#room", marker_ms, 8, &after_buf);
    try std.testing.expectEqual(@as(usize, 2), tail.len);
    try std.testing.expect(tail.len < all.len);
    var conn = ConnState{};
    conn.session.addCap(.onyx_bouncer);
    Server.loginSession(&conn, "carol");
    try second.replayRewindOnJoin(&conn, "#room");
    const replay = conn.send_buf[0..conn.send_len];
    try std.testing.expect(std.mem.indexOf(u8, replay, "already-read") == null);
    try std.testing.expect(std.mem.indexOf(u8, replay, "after-marker") != null);
    try std.testing.expect(std.mem.indexOf(u8, replay, "also-after") != null);
}

test "UPGRADE GAP-D3 gag and granted vhost survive the dropped process image" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d3.wal");
    var services = services_mod.Services.init(&store, null);
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
    };
    const first = createTestServer(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => {
            store.deinit();
            return error.SkipZigTest;
        },
        else => return err,
    };
    first.recordGag("192.0.2.10");
    first.recordGag("192.0.2.11");
    first.forgetGag("192.0.2.10");
    try first.grantDurablePersona("carol", "staff", "carol.staff.example", .granted);
    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d3.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    try std.testing.expect(second.gags.contains("192.0.2.11"));
    try std.testing.expect(second.gags.contains("192.0.2.11"));
    try std.testing.expect(!second.gags.contains("192.0.2.10"));
    const personas = second.guises.personas("Carol");
    try std.testing.expectEqual(@as(usize, 1), personas.len);
    try std.testing.expectEqualStrings("staff", personas[0].name);
    try std.testing.expectEqualStrings("carol.staff.example", personas[0].host);
    try std.testing.expectEqual(guise_mod.Source.granted, personas[0].source);
}

test "DST GAP-D4 oper ABUSE explains live throttle and abuse rows survive the dropped image" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var resolver = try dnsbl_resolver.Resolver.init(alloc, &.{"dnsbl.example.test"});
    defer resolver.deinit();
    const listed_addr: dns.Address = .{ .ipv4 = .{ 203, 0, 113, 10 } };
    resolver.remember(listed_addr, .{ .listed = true, .code = 4 });

    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d4.wal");
    var services = services_mod.Services.init(&store, null);
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .reputation_refuse_threshold = 40,
    };
    const first = createTestServer(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => {
            store.deinit();
            return error.SkipZigTest;
        },
        else => {
            store.deinit();
            return err;
        },
    };
    first.config.dnsbl = &resolver;

    const oper_id = try addTestLocalClient(first, "d4oper", "d4oper");
    const oper = first.connFor(oper_id) orelse return error.TestUnexpectedResult;
    oper.session.is_oper = true;
    oper.session.oper_priv = oper_mod.OperPrivileges.full;
    oper.session.registration.registered = true;

    const victim_id = try addTestLocalClient(first, "d4user", "d4acct");
    const victim = first.connFor(victim_id) orelse return error.TestUnexpectedResult;
    victim.session.registration.registered = true;
    victim.peer_addr = listed_addr;
    const fg = flood_guard.GuardConfig{
        .enabled = true,
        .messages = .{ .capacity = 1, .refill_tokens = 0, .refill_period_ms = 1000 },
        .commands = .{ .capacity = 1, .refill_tokens = 0, .refill_period_ms = 1000 },
        .excess = .{ .threshold = 0, .decay_points = 0, .decay_period_ms = 1000 },
        .throttle_penalty = 1,
        .target_change_penalty = 1,
        .privmsg_weight = 1,
        .join_weight = 1,
        .default_weight = 1,
    };
    try fg.validate();
    victim.flood_guard = flood_guard.FloodGuard.init(fg, first.nowMs());
    try first.processLiveLine(victim_id, victim, "NOTICE d4oper :one\r\n");
    try first.processLiveLine(victim_id, victim, "NOTICE d4oper :two\r\n");
    try std.testing.expectEqual(flood_guard.Decision.throttle, victim.last_flood);
    try std.testing.expect(victim.flood_guard.?.snapshot().excess_points > 0);
    try std.testing.expectEqual(@as(u64, 0), victim.flood_guard.?.snapshot().message_tokens);
    const account_score = first.account_abuse.score("d4acct");
    try std.testing.expect(account_score >= 1);

    var shun_add = irc_line.LineView{ .raw = "", .command = "SHUN" };
    shun_add.params[0] = "d4user";
    shun_add.params[1] = "mute";
    shun_add.param_count = 2;
    try first.handleShun(oper, &shun_add, true);
    shun_add.params[0] = "d4gone";
    try first.handleShun(oper, &shun_add, true);
    var shun_del = irc_line.LineView{ .raw = "", .command = "UNSHUN" };
    shun_del.params[0] = "d4gone";
    shun_del.param_count = 1;
    try first.handleShun(oper, &shun_del, false);

    var trap = irc_line.LineView{ .raw = "", .command = "SPAMTRAP" };
    trap.params[0] = "ADD";
    trap.params[1] = "NICK";
    trap.params[2] = "Honeypot";
    trap.param_count = 3;
    try first.handleSpamtrap(oper, &trap);

    var filter = irc_line.LineView{ .raw = "", .command = "FILTER" };
    filter.params[0] = "ADD";
    filter.params[1] = "buy coins";
    filter.param_count = 2;
    try first.handleFilter(oper, &filter);

    first.penalizePeer(victim, 40);
    try std.testing.expect(first.enforceDnsbl(victim));
    try std.testing.expectEqualStrings("DNSBL listed", victim.close_reason);

    oper.send_len = 0;
    var why = irc_line.LineView{ .raw = "", .command = "ABUSE" };
    why.params[0] = "d4user";
    why.param_count = 1;
    try first.handleAbuse(oper, &why);
    const why_old = oper.send_buf[0..oper.send_len];
    try std.testing.expect(std.mem.indexOf(u8, why_old, "ABUSE d4user: flood throttle") != null);
    try std.testing.expect(std.mem.indexOf(u8, why_old, "ABUSE d4user: shun yes") != null);
    try std.testing.expect(std.mem.indexOf(u8, why_old, "ABUSE d4user: dnsbl listed 4") != null);
    try std.testing.expect(std.mem.indexOf(u8, why_old, "ABUSE d4user: reputation ") != null);
    try std.testing.expect(std.mem.indexOf(u8, why_old, "ABUSE d4user: reputation 0") == null);
    var score_buf: [64]u8 = undefined;
    const score_note = std.fmt.bufPrint(&score_buf, "ABUSE d4user: account d4acct score={d}", .{account_score}) catch unreachable;
    try std.testing.expect(std.mem.indexOf(u8, why_old, score_note) != null);

    const next_id = try addTestLocalClient(first, "d4next", "d4acct");
    const next = first.connFor(next_id) orelse return error.TestUnexpectedResult;
    next.session.registration.registered = true;
    next.peer_addr = listed_addr;
    next.flood_guard = flood_guard.FloodGuard.init(fg, first.nowMs());
    const fresh = next.flood_guard.?.snapshot();
    try std.testing.expectEqual(fg.messages.capacity, fresh.message_tokens);
    try std.testing.expectEqual(@as(u64, 0), fresh.excess_points);
    try std.testing.expectEqual(account_score, first.account_abuse.score("d4acct"));
    try first.processLiveLine(next_id, next, "NOTICE d4oper :fresh\r\n");
    try std.testing.expectEqual(flood_guard.Decision.allow, next.last_flood);
    try std.testing.expectEqual(@as(u64, 0), next.flood_guard.?.snapshot().excess_points);
    try std.testing.expectEqual(account_score, first.account_abuse.score("d4acct"));

    oper.send_len = 0;
    why.params[0] = "d4next";
    try first.handleAbuse(oper, &why);
    const why_new = oper.send_buf[0..oper.send_len];
    try std.testing.expect(std.mem.indexOf(u8, why_new, "ABUSE d4next: flood allow") != null);
    try std.testing.expect(std.mem.indexOf(u8, why_new, "ABUSE d4next: shun no") != null);
    try std.testing.expect(std.mem.indexOf(u8, why_new, "excess=0") != null);
    var next_score: [64]u8 = undefined;
    const next_note = std.fmt.bufPrint(&next_score, "account d4acct score={d}", .{account_score}) catch unreachable;
    try std.testing.expect(std.mem.indexOf(u8, why_new, next_note) != null);

    std.debug.print("GAP-D4 branch=oper ABUSE explains throttle shun dnsbl reputation from RAM; shun spamtrap content-filter reputation and account score reload after the process image is dropped; account score survives reconnect and the new connection guard starts full\n", .{});

    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d4.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    cfg2.dnsbl = null;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    try std.testing.expect(second.shuns.isShunned("d4user", second.nowMs()));
    try std.testing.expect(!second.shuns.isShunned("d4gone", second.nowMs()));
    try std.testing.expect(try second.spamtrap.isTrapNick("Honeypot"));
    try std.testing.expect(second.content_filter.matches("please buy coins now"));
    try std.testing.expect(!second.content_filter.matches("hello"));
    try std.testing.expect(second.reputation.score(listed_addr, second.nowU64()) > 20.0);
    try std.testing.expectEqual(account_score, second.account_abuse.score("d4acct"));
    try std.testing.expectEqual(@as(u32, 0), second.account_abuse.score("d4oper"));
}

test "UPGRADE GAP-D5 restart keeps SCRAM and CertFP and invalidates recovery tokens" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const scram_store_mod = @import("../scram_store.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d5.wal");
    var scram = scram_store_mod.ScramStore.init(alloc);
    var binds = certfp_bind_mod.CertfpBindStore.init(alloc);
    var services = services_mod.Services.init(&store, null);
    services.attachScramStore(&scram);
    services.attachCertfpBinds(&binds);
    var scratch: [2048]u8 = undefined;
    _ = try services.registerAccount("alice", "correct horse battery staple", &scratch);
    const fp = "abababababababababababababababababababababababababababababababab";
    try services.bindCertfp("alice", fp);
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
    };
    const first = createTestServer(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => {
            scram.deinit();
            binds.deinit();
            store.deinit();
            return error.SkipZigTest;
        },
        else => return err,
    };
    var verify_bytes: [16]u8 = @splat(0x11);
    const issued = try first.account_verifies.issue("alice", "alice@example.test", &verify_bytes, 10);
    var issued_copy: [64]u8 = undefined;
    try std.testing.expect(issued.len <= issued_copy.len);
    @memcpy(issued_copy[0..issued.len], issued);
    const issued_len = issued.len;
    var reset_token: [32]u8 = "0123456789abcdef0123456789abcdef".*;
    try first.reset_store.issue("alice", &reset_token, 10);
    try std.testing.expect(first.account_verifies.isPending("alice"));
    try std.testing.expect(first.reset_store.isPending("alice"));
    first.deinit();
    alloc.destroy(first);
    scram.deinit();
    binds.deinit();
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d5.wal");
    defer store2.deinit();
    var scram2 = scram_store_mod.ScramStore.init(alloc);
    defer scram2.deinit();
    var binds2 = certfp_bind_mod.CertfpBindStore.init(alloc);
    defer binds2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    services2.attachScramStore(&scram2);
    services2.attachCertfpBinds(&binds2);
    scram2.setLoader(services2.scramLoader());
    try std.testing.expect(scram2.lookup("alice") == null);
    try std.testing.expect(scram2.resolve("alice") != null);
    try std.testing.expect(scram2.resolve512("alice") != null);
    try std.testing.expectEqualStrings("alice", services2.accountForCertfp(fp).?);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    try std.testing.expectEqual(account_verify_mod.Result.no_pending, second.account_verifies.confirm("alice", issued_copy[0..issued_len], 11));
    try std.testing.expectEqual(password_reset.Result.no_request, second.reset_store.confirm("alice", &reset_token, 11));
    var again_bytes: [16]u8 = @splat(0x22);
    const again = try second.account_verifies.issue("alice", "alice@example.test", &again_bytes, 12);
    try std.testing.expect(again.len != 0);
    try std.testing.expect(!std.mem.eql(u8, again, issued_copy[0..issued_len]));
    var reset_again: [32]u8 = "fedcba9876543210fedcba9876543210".*;
    try second.reset_store.issue("alice", &reset_again, 12);
    try std.testing.expect(second.reset_store.isPending("alice"));
    try std.testing.expectEqual(password_reset.Result.ok, second.reset_store.confirm("alice", &reset_again, 13));
}

test "UPGRADE GAP-D1 cold restart restores history msgids and skips ciphertext search" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d1.wal");
    var services = services_mod.Services.init(&store, null);
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
    };
    const first = createTestServer(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    first.recordHistoryRelayAt("#room", "alice!a@h", "chan-1", "PRIVMSG", "hello durableword", null, 10);
    first.recordHistoryRelayAt("$dm:nick:alice:bob", "alice!a@h", "dm-1", "PRIVMSG", "dm body", null, 11);
    first.recordHistoryRelayAt("#room", "alice!a@h", "e2ee-1", "PRIVMSG", "ONYXROOM1 secretphrase", "+onyx/e2ee=mls", 12);
    try std.testing.expect(first.search_index.find("durableword").len == 1);
    try std.testing.expect(first.search_index.find("secretphrase").len == 0);
    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d1.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();

    var out: [4]lotus.Message = undefined;
    const channel = try second.history.latest("#room", 4, &out);
    try std.testing.expectEqual(@as(usize, 2), channel.len);
    try std.testing.expectEqualStrings("e2ee-1", channel[0].msgid);
    try std.testing.expectEqualStrings("ONYXROOM1 secretphrase", channel[0].text);
    try std.testing.expectEqualStrings("chan-1", channel[1].msgid);
    var dm_out: [2]lotus.Message = undefined;
    const dm = try second.history.latest("$dm:nick:alice:bob", 2, &dm_out);
    try std.testing.expectEqual(@as(usize, 1), dm.len);
    try std.testing.expectEqualStrings("dm-1", dm[0].msgid);
    try std.testing.expectEqualStrings("dm body", dm[0].text);
    try std.testing.expect(second.search_index.find("durableword").len == 1);
    try std.testing.expect(second.search_index.find("secretphrase").len == 0);

    const lotus_wire = try second.history.encodeCheckpoint(alloc);
    defer alloc.free(lotus_wire);
    const search_wire = try second.search_index.encodeCheckpoint(alloc);
    defer alloc.free(search_wire);
    var event_writer = std.Io.Writer.Allocating.init(alloc);
    defer event_writer.deinit();
    try second.event_history.serializeInto(&event_writer.writer);
    const bundle = try history_checkpoint.encode(alloc, .{}, .{
        .lotus = lotus_wire,
        .search_index = search_wire,
        .event_history = event_writer.written(),
    });
    defer alloc.free(bundle);
    const payloads = try history_checkpoint.decode(.{}, bundle);
    var adopted = try HistoryStore.decodeCheckpoint(alloc, payloads.lotus);
    defer adopted.deinit();
    var adopted_msgs: [4]lotus.Message = undefined;
    const adopted_channel = try adopted.latest("#room", 4, &adopted_msgs);
    try std.testing.expectEqualStrings("chan-1", adopted_channel[1].msgid);
    try std.testing.expectEqualStrings("e2ee-1", adopted_channel[0].msgid);
}

test "UPGRADE mandatory state round trip is exact and deterministic" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var event_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x7a)), "event-upgrade-test");
    defer event_identity.deinit();
    var event_peer = try node_identity.fromSeed(@as([32]u8, @splat(0x7b)), "event-upgrade-test");
    defer event_peer.deinit();
    const event_peer_root = std.fmt.bytesToHex(event_peer.sign_kp.public_key, .lower);
    const event_roots = [_][]const u8{&event_peer_root};
    const event_config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .node_id = event_identity.shortId(),
        .server_name = "event-upgrade.test",
        .node_identity = &event_identity,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &event_roots,
    };

    const predecessor = createTestServer(alloc, event_config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();
    _ = try predecessor.world.markRegistered("#exact-state", true);
    _ = try predecessor.history.append("#exact-state", .{
        .msgid = "exact-message-1",
        .sender = "alice",
        .text = "survives the exec boundary",
        .timestamp = 42,
    });
    try predecessor.search_index.index("exact-message-1", "survives the exec boundary");
    predecessor.event_history.record(2, 1, 43, "node.predecessor", "exact event history");
    var event_pubkey: [oper_event.pubkey_len]u8 = undefined;
    var event_signature: [oper_event.sig_len]u8 = undefined;
    var stable_event = oper_event.SignedOperEventV2{
        .category = @backingInt(event_spine.EventCategory.oper_action),
        .severity = @backingInt(event_spine.EventSeverity.notice),
        .origin_node = event_identity.shortId(),
        .hlc = predecessor.nextMeshHlc(),
        .origin_server = "event-upgrade.test",
        .subject = "#exact-state",
        .message = "stable event survives upgrade",
    };
    try oper_event.stampOrigin(&stable_event, &event_identity.sign_kp, &event_pubkey, &event_signature);
    const stable_event_id = (try predecessor.admitEventSpineV2(stable_event)) orelse
        return error.TestUnexpectedResult;
    var relay_pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var relay_signature: [message_relay_v2.sig_len]u8 = undefined;
    var stable_relay = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#exact-state",
        .source_prefix = "alice!user@event-upgrade.test",
        .account = "alice",
        .text = "stable relay survives upgrade",
        .scope_kind = .channel,
        .origin_node = event_identity.shortId(),
        .hlc = predecessor.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(
        alloc,
        &stable_relay,
        &event_identity.sign_kp,
        &relay_pubkey,
        &relay_signature,
    );
    const stable_relay_wire = try message_relay_v2.encode(alloc, stable_relay);
    defer alloc.free(stable_relay_wire);
    const stable_relay_id = switch (try predecessor.admitRelayV2Detailed(stable_relay, .{
        .target = stable_relay.target,
        .sender = stable_relay.source_prefix,
        .text = stable_relay.text,
        .command = "PRIVMSG",
        .client_tags = null,
        .timestamp_ms = mesh_clock_mod.MeshClock.physicalOf(stable_relay.hlc),
    }, .{
        .peers = &.{event_peer.shortId()},
        .wire = stable_relay_wire,
        .unbound_excluded_peer = event_identity.shortId(),
    }, null)) {
        .accepted => |id| id,
        else => return error.TestUnexpectedResult,
    };
    _ = try predecessor.webhook_store.create(
        "#exact-state",
        "exact hook",
        "alice",
        44,
        45,
        .{ .per_min = 60, .burst = 10 },
        @splat(0x12),
        @splat(0x34),
    );

    var predecessor_blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (predecessor_blobs.items) |blob| alloc.free(blob);
        predecessor_blobs.deinit(alloc);
    }
    var predecessor_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer predecessor_pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &predecessor_pieces, &predecessor_blobs);

    const successor = createTestServer(alloc, event_config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, predecessor_pieces.items, "onyx-test-mandatory-exact");
    server_mod.current_reactor = null;
    try std.testing.expect(successor.inherited_event_history_restored);
    try std.testing.expect(successor.inherited_webhook_store_restored);
    lockSpin(&successor.event_spine_replay_mu);
    const replay_admission = try successor.event_spine_replay_guard.admit(
        stable_event,
        successor.meshWallMs(),
        mesh_clock_mod.default_max_future_skew_ms,
    );
    successor.event_spine_replay_mu.unlock();
    try std.testing.expect(replay_admission == .duplicate);
    try std.testing.expectEqual(
        event_history_mod.StableIngestResult.exact_duplicate,
        try successor.event_history.ingestStableEvent(.{
            .event_id = stable_event_id,
            .category = stable_event.category,
            .severity = stable_event.severity,
            .origin_ts_unix_ms = @intCast(stable_event.originTimeMs()),
            .origin = stable_event.origin_server,
            .message = stable_event.message,
        }),
    );
    const relay_replay_admission = try successor.relay_v2_replay_guard.admitMessage(stable_relay);
    try std.testing.expect(relay_replay_admission == .duplicate);
    var stable_relay_msgid_buf: [msgid_mod.id_len]u8 = undefined;
    const stable_relay_msgid = msgid_mod.fromStableId(stable_relay_id, &stable_relay_msgid_buf);
    const lotus_replay_admission = try successor.history.ingestExactOnce(stable_relay.target, .{
        .msgid = stable_relay_msgid,
        .sender = stable_relay.source_prefix,
        .text = stable_relay.text,
        .timestamp = mesh_clock_mod.MeshClock.physicalOf(stable_relay.hlc),
        .command = "PRIVMSG",
    });
    try std.testing.expect(lotus_replay_admission == .exact_duplicate);
    try std.testing.expect(successor.relay_v2_outbox.contains(event_peer.shortId(), stable_relay_id));

    var successor_blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (successor_blobs.items) |blob| alloc.free(blob);
        successor_blobs.deinit(alloc);
    }
    var successor_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer successor_pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(successor, &successor_pieces, &successor_blobs);

    inline for (.{ helix_capsule.CapsuleKind.channels, .history, .webhook_store }) |kind| {
        try std.testing.expectEqualSlices(
            u8,
            upgradePieceBytesForTest(predecessor_pieces.items, kind).?,
            upgradePieceBytesForTest(successor_pieces.items, kind).?,
        );
    }
    try std.testing.expectEqualSlices(
        u8,
        upgradeEventReplayBytesForTest(predecessor_pieces.items).?,
        upgradeEventReplayBytesForTest(successor_pieces.items).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        upgradeRelayReplayBytesForTest(predecessor_pieces.items).?,
        upgradeRelayReplayBytesForTest(successor_pieces.items).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        upgradeRelayOutboxBytesForTest(predecessor_pieces.items).?,
        upgradeRelayOutboxBytesForTest(successor_pieces.items).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        upgradeRelayEventLogBytesForTest(predecessor_pieces.items).?,
        upgradeRelayEventLogBytesForTest(successor_pieces.items).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        upgradeAttachmentDeliveryBytesForTest(predecessor_pieces.items).?,
        upgradeAttachmentDeliveryBytesForTest(successor_pieces.items).?,
    );

    const second_successor = createTestServer(alloc, event_config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(second_successor);
    defer second_successor.deinit();
    _ = try adoptUpgradePiecesForTest(
        second_successor,
        successor_pieces.items,
        "onyx-test-mandatory-exact-second",
    );
    server_mod.current_reactor = null;
    try std.testing.expect(second_successor.relay_v2_outbox.contains(event_peer.shortId(), stable_relay_id));
}

test "UPGRADE seal + adopt carries the cross-mesh oper-grant registry (grants, tombstones, incarnation)" {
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

    // The converged pre-upgrade registry: a remote oper's live grant (the state
    // whose loss produced the spurious post-upgrade `+Y`) plus a revocation
    // tombstone (the incarnation replay guard) and the mint high-water mark.
    const now = predecessor.grantNowU64();
    predecessor.grant_incarnation = now + 5;
    const trev_bits = oper_mod.OperPrivileges.initMany(&.{.oper_override}).toBits();
    _ = predecessor.oper_grants.upsert(.{
        .account = "trev",
        .privilege_bits = trev_bits,
        .class = "netadmin",
        .title = "Network Administrator",
        .issuer_node = "ircx.us",
        .incarnation = 100,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    });
    _ = predecessor.oper_grants.upsert(.{
        .account = "revoked_oper",
        .privilege_bits = 0,
        .class = "revoked",
        .title = "",
        .issuer_node = "onyx.local",
        .incarnation = 200,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    });

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    try std.testing.expect(upgradeOperGrantBytesForTest(pieces.items) != null);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-oper-grants");
    server_mod.current_reactor = null;
    try std.testing.expect(successor.inherited_oper_grants_restored);

    // The successor's inactive compatibility registry converges before its I/O
    // loop, but the restored record remains telemetry and cannot project any
    // runtime operator decision.
    const g = successor.oper_grants.lookup("trev", now) orelse return error.TestExpectedGrant;
    try std.testing.expectEqual(trev_bits, g.privilege_bits);
    try std.testing.expect(oper_mod.OperPrivileges.fromBits(g.privilege_bits).has(.oper_override));
    try std.testing.expectEqualStrings("netadmin", g.class);
    try std.testing.expectEqualStrings("ircx.us", g.issuer_node);
    try std.testing.expectEqual(@as(u64, 100), g.incarnation);
    try std.testing.expect(!successor.isOverrideOper("trev"));
    try std.testing.expect(!successor.remoteDataTagAuthorized("SYS.notice", false, null, "trev"));
    const tomb = successor.oper_grants.lookup("revoked_oper", now) orelse return error.TestExpectedGrant;
    try std.testing.expectEqual(@as(u64, 0), tomb.privilege_bits);
    try std.testing.expectEqual(@as(u64, 200), tomb.incarnation);
    // A stale pre-revocation re-mint still loses to the carried tombstone.
    try std.testing.expectEqual(oper_cred_share.UpsertResult.stale_ignored, successor.oper_grants.upsert(.{
        .account = "revoked_oper",
        .privilege_bits = trev_bits,
        .class = "netadmin",
        .title = "",
        .issuer_node = "onyx.local",
        .incarnation = 150,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    }));
    try std.testing.expect(successor.grant_incarnation >= now + 5);
}

test "UPGRADE carries T07 attachment-revoke fences so a bare-token rejoin stays refused on the successor" {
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

    // A SESSION REVOKE armed a 12h fence on this node shortly before UPGRADE;
    // its SAR1 lifetime (10 min) has long passed for peers, so nothing would
    // re-offer it to the successor.
    const token: sessions_mod.Token = @splat(0x5A);
    const revoked: [16]u8 = @splat(0x61);
    const sibling: [16]u8 = @splat(0x62);
    const now = predecessor.sessionAttachmentRevokeNow();
    const state = predecessor.sessionAttachmentRevokeNodeState() orelse return error.OutOfMemory;
    try state.denials.deny(token, revoked, session_attachment_revoke.accountKey("victim"), now + Server.session_attachment_fence_ttl_ms, now);
    try std.testing.expectEqual(session_attachment_revoke.ReplayGuard.Outcome.recorded, state.replay.record(7, 99, @splat(0x11), session_attachment_revoke.accountKey("victim"), now + 60_000, now));
    state.last_sequence = 4242;
    try std.testing.expect(predecessor.sessionAttachmentFenced(token, null));

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    var sars_pieces: usize = 0;
    for (pieces.items) |piece| {
        if (piece.kind == .mesh_checkpoint and session_attachment_revoke.isCheckpoint(piece.bytes)) sars_pieces += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), sars_pieces);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    const arena_fd = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-attachment-revoke");
    _ = arena_fd;
    server_mod.current_reactor = null;

    // The bare-token rejoin and the exact pair stay fenced; an unfenced
    // sibling's exact resume stays allowed.
    try std.testing.expect(successor.sessionAttachmentFenced(token, null));
    try std.testing.expect(successor.sessionAttachmentFenced(token, revoked));
    try std.testing.expect(!successor.sessionAttachmentFenced(token, sibling));
    const carried = successor.session_attachment_revoke_state orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 4242), carried.last_sequence);
    // The successor re-enforces carried fences against adopted rows once.
    try std.testing.expect(carried.enforce_pending);
    const later = successor.sessionAttachmentRevokeNow();
    try std.testing.expectEqual(session_attachment_revoke.ReplayGuard.Outcome.duplicate, carried.replay.record(7, 99, @splat(0x11), session_attachment_revoke.accountKey("victim"), later + 60_000, later));
}

test "UPGRADE refuses a malformed T07 attachment-revoke checkpoint without publishing it" {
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
    const now = predecessor.sessionAttachmentRevokeNow();
    const state = predecessor.sessionAttachmentRevokeNodeState() orelse return error.OutOfMemory;
    try state.denials.deny(@splat(0x5B), @splat(0x63), session_attachment_revoke.accountKey("victim"), now + 60_000, now);

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    // Corrupt the SARS version byte in place (the blob is owned by `blobs`).
    var corrupted = false;
    for (blobs.items) |blob| {
        if (session_attachment_revoke.isCheckpoint(blob)) {
            blob[session_attachment_revoke.checkpoint_magic.len] = 0xFF;
            corrupted = true;
        }
    }
    try std.testing.expect(corrupted);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try rejectUpgradePiecesForTest(successor, pieces.items, "onyx-test-attachment-revoke-bad");
    server_mod.current_reactor = null;
    try std.testing.expect(successor.session_attachment_revoke_state == null);
}

test "UPGRADE arena without an oper-grant checkpoint (pre-checkpoint predecessor) adopts with an empty registry" {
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
    const now = predecessor.grantNowU64();
    _ = predecessor.oper_grants.upsert(.{
        .account = "trev",
        .privilege_bits = oper_mod.OperPrivileges.initMany(&.{.oper_override}).toBits(),
        .class = "netadmin",
        .title = "",
        .issuer_node = "ircx.us",
        .incarnation = 1,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    });

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);

    // Model the PRIOR schema: an arena sealed by a pre-checkpoint binary simply
    // has no oper-grant piece. It must still adopt — with an empty registry —
    // never refuse (the roster-precedent tolerance, not a required singleton).
    var legacy: std.ArrayList(helix_live.StatePiece) = .empty;
    defer legacy.deinit(alloc);
    for (pieces.items) |piece| {
        if (piece.kind == .mesh_checkpoint and oper_grant_snapshot.isCheckpoint(piece.bytes)) continue;
        try legacy.append(alloc, piece);
    }
    try std.testing.expectEqual(pieces.items.len - 1, legacy.items.len);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, legacy.items, "onyx-test-oper-grants-legacy");
    server_mod.current_reactor = null;
    try std.testing.expectEqual(@as(usize, 0), successor.oper_grants.count());
    try std.testing.expectEqual(@as(u64, 0), successor.grant_incarnation);
    try std.testing.expect(!successor.inherited_oper_grants_restored);
}

test "UPGRADE legacy v3 session mints stable AID and nonempty ADS1 follows it across two hops" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    const config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
    };
    const predecessor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();

    const old_client: u64 = 0x00ab_cdef;
    const token: sessions_mod.Token = @splat(0x5d);
    _ = try predecessor.sessions.attachReportingEviction("alice", old_client, token, 42);
    try std.testing.expect(predecessor.sessions.markDetachedWithSnapshot(
        "alice",
        old_client,
        "two-hop-restore",
    ));
    const first_event: attachment_delivery_spool.EventId = @splat(0x11);
    const second_event: attachment_delivery_spool.EventId = @splat(0x22);
    const first_line = ":source!u@h PRIVMSG Alice :first-through-helix\r\n";
    const second_line = ":source!u@h PRIVMSG Alice :second-through-helix\r\n";
    const reserved = try predecessor.attachment_delivery_spool.reserveBatch(&.{
        .{ .client = old_client, .event_id = first_event, .bytes = first_line },
        .{ .client = old_client, .event_id = second_event, .bytes = second_line },
    });
    try std.testing.expectEqual(@as(usize, 2), reserved.inserted);

    var predecessor_blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (predecessor_blobs.items) |blob| alloc.free(blob);
        predecessor_blobs.deinit(alloc);
    }
    var predecessor_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer predecessor_pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &predecessor_pieces, &predecessor_blobs);
    try std.testing.expectEqual(
        @as(usize, 1),
        predecessor.sealSessionRegistry(&predecessor_pieces, &predecessor_blobs) orelse
            return error.TestUnexpectedResult,
    );

    // Model the deployed pre-SRM2 predecessor exactly: HSSN v3 ended after the
    // portable-resume byte and its outer capsule was stamped 3/1/3. The current
    // sealer wrote one null v4 presence byte for this deliberately bare row;
    // remove it and lower the inner version byte to construct the genuine v3
    // body without duplicating the codec in this integration test.
    var legacy_v3_hssn: ?[]u8 = null;
    defer if (legacy_v3_hssn) |bytes| alloc.free(bytes);
    for (predecessor_pieces.items) |*piece| {
        if (piece.kind != .sessions) continue;
        try std.testing.expect(piece.bytes.len > session_capsule.magic.len + 1);
        try std.testing.expectEqual(@as(u8, session_capsule.version), piece.bytes[session_capsule.magic.len]);
        try std.testing.expectEqual(@as(u8, 0), piece.bytes[piece.bytes.len - 1]);
        const bytes = try alloc.dupe(u8, piece.bytes[0 .. piece.bytes.len - 1]);
        bytes[session_capsule.magic.len] = 3;
        legacy_v3_hssn = bytes;
        piece.bytes = bytes;
        break;
    }
    try std.testing.expect(legacy_v3_hssn != null);
    const legacy_stream = try encodeUpgradeStreamWithLegacyV3SessionsForTest(
        alloc,
        predecessor_pieces.items,
    );
    defer alloc.free(legacy_stream);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradeStreamForTest(
        successor,
        legacy_stream,
        "onyx-test-ads1-two-hop-first",
    );
    server_mod.current_reactor = null;
    const first_successor_client = successor.sessions.findDetachedTokenInAccount("alice", token) orelse
        return error.TestUnexpectedResult;
    const first_successor_handle = successor.sessions.resumeHandleForClient(
        "alice",
        first_successor_client,
    ) orelse return error.TestUnexpectedResult;
    const minted_attachment_id = first_successor_handle.attachment_id orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(first_successor_client != old_client);
    try std.testing.expectEqual(
        @as(usize, 0),
        successor.attachment_delivery_spool.pendingCountFor(old_client),
    );
    try std.testing.expectEqual(
        @as(usize, 2),
        successor.attachment_delivery_spool.pendingCountFor(first_successor_client),
    );
    try std.testing.expect(successor.attachment_delivery_spool.contains(first_successor_client, first_event));
    try std.testing.expect(successor.attachment_delivery_spool.contains(first_successor_client, second_event));
    var first_pending_buf: [1]attachment_delivery_spool.PendingRecord = undefined;
    const first_pending = successor.attachment_delivery_spool.collectPending(&first_pending_buf);
    try std.testing.expectEqual(@as(usize, 1), first_pending.len);
    try std.testing.expectEqualSlices(u8, &first_event, &first_pending[0].event_id);
    try std.testing.expectEqualStrings(first_line, first_pending[0].bytes);

    var successor_blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (successor_blobs.items) |blob| alloc.free(blob);
        successor_blobs.deinit(alloc);
    }
    var successor_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer successor_pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(successor, &successor_pieces, &successor_blobs);
    try std.testing.expectEqual(
        @as(usize, 1),
        successor.sealSessionRegistry(&successor_pieces, &successor_blobs) orelse
            return error.TestUnexpectedResult,
    );

    const second_successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(second_successor);
    defer second_successor.deinit();
    _ = try adoptUpgradePiecesForTest(
        second_successor,
        successor_pieces.items,
        "onyx-test-ads1-two-hop-second",
    );
    server_mod.current_reactor = null;
    const second_successor_client = second_successor.sessions.findDetachedTokenInAccount("alice", token) orelse
        return error.TestUnexpectedResult;
    const second_successor_handle = second_successor.sessions.resumeHandleForClient(
        "alice",
        second_successor_client,
    ) orelse return error.TestUnexpectedResult;
    try std.testing.expect(second_successor_handle.attachment_id != null);
    try std.testing.expect(second_successor_handle.attachment_id.?.eql(minted_attachment_id));
    try std.testing.expectEqual(
        @as(usize, 2),
        second_successor.attachment_delivery_spool.pendingCountFor(second_successor_client),
    );
    try std.testing.expect(second_successor.attachment_delivery_spool.contains(second_successor_client, first_event));
    try std.testing.expect(second_successor.attachment_delivery_spool.contains(second_successor_client, second_event));

    var pending_buf: [1]attachment_delivery_spool.PendingRecord = undefined;
    const pending_first = second_successor.attachment_delivery_spool.collectPending(&pending_buf);
    try std.testing.expectEqual(@as(usize, 1), pending_first.len);
    try std.testing.expectEqualSlices(u8, &first_event, &pending_first[0].event_id);
    try std.testing.expectEqualStrings(first_line, pending_first[0].bytes);
    try std.testing.expect(second_successor.attachment_delivery_spool.commitHeadToSendq(
        second_successor_client,
        pending_first[0].sequence,
        pending_first[0].event_id,
    ));

    const pending_second = second_successor.attachment_delivery_spool.collectPending(&pending_buf);
    try std.testing.expectEqual(@as(usize, 1), pending_second.len);
    try std.testing.expectEqualSlices(u8, &second_event, &pending_second[0].event_id);
    try std.testing.expectEqualStrings(second_line, pending_second[0].bytes);
    try std.testing.expect(second_successor.attachment_delivery_spool.commitHeadToSendq(
        second_successor_client,
        pending_second[0].sequence,
        pending_second[0].event_id,
    ));
    try std.testing.expectEqual(@as(usize, 0), second_successor.attachment_delivery_spool.len());
}

test "mesh NAMES: remote-only rosters render explicitly and bare with secret and member dedup" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // Keep one local World channel to prove the World + route-roster projection
    // emits one logical nick and one channel even when the peer echoes both.
    const local_id = try addTestLocalClient(&server, "Echo", null);
    _ = try server.world.join("#local", worldIdFromClient(local_id));
    const asker_id = try addTestLocalClient(&server, "Asker", null);
    const asker = server.rx().clients.get(asker_id).?;

    var peer: s2s_link.S2sLink = undefined;
    try peer.init(.{
        .allocator = alloc,
        .local_node_id = 1,
        .remote_node_id = 2,
        .local_epoch_ms = 1000,
        .server_name = "peer.onyx",
        .config = .{ .require_signed_frames = false },
    });
    defer peer.deinit();

    const link = try alloc.create(s2s_link.S2sLink);
    try link.init(.{
        .allocator = alloc,
        .local_node_id = 2,
        .remote_node_id = 1,
        .local_epoch_ms = 1001,
        .server_name = "self.onyx",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;

    try peer.start(50);
    try peer.sendMembership("#remote", "Ruri", 0, 100, true, .{ .username = "ruri", .host = "remote.mesh" }, "");
    try peer.sendMembership("#remote", "Ralph", 0, 101, true, .{ .username = "ralph", .host = "remote.mesh" }, "");
    try peer.sendMembership("#secret", "Shade", 0, 102, true, .{ .username = "shade", .host = "remote.mesh" }, "");
    try peer.sendChannelModeFlags("#secret", Server.channel_secret_flag_bit, 103);
    try peer.sendMembership("#local", "eCHO", 0, 104, true, .{ .username = "echo", .host = "remote.mesh" }, "");
    try peer.sendMembership("#local", "MeshMate", 0, 105, true, .{ .username = "mate", .host = "remote.mesh" }, "");
    try pumpLinkPair(&peer, link, alloc);

    try std.testing.expect(link.established());
    try std.testing.expect(!server.world.channelExists("#remote"));
    try std.testing.expect(!server.world.channelExists("#secret"));

    // Explicit remote-only NAMES renders the established route roster and
    // terminates normally instead of returning the old empty 366-only reply.
    const explicit = try irc_line.parseLine("NAMES #remote");
    try server.handleNames(asker, &explicit);
    {
        const out = asker.send_buf[0..asker.send_len];
        try expectContains(out, " 353 Asker = #remote :");
        try expectContains(out, "Ruri");
        try expectContains(out, "Ralph");
        try expectContains(out, " 366 Asker #remote :End of /NAMES list");
    }

    // Bare NAMES enumerates the visible remote-only channel exactly once while
    // omitting a remote-only +s channel from a non-oper's browse-all reply.
    asker.send_len = 0;
    asker.send_offset = 0;
    const bare = try irc_line.parseLine("NAMES");
    try server.handleNames(asker, &bare);
    {
        const out = asker.send_buf[0..asker.send_len];
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, " 353 Asker = #remote :"));
        try expectContains(out, " 366 Asker #remote :End of /NAMES list");
        try std.testing.expect(std.mem.indexOf(u8, out, "#secret") == null);
    }

    // An explicit probe for that remote +s channel stays fail-closed: completion
    // only, with neither a member row nor the secret member's nick.
    asker.send_len = 0;
    asker.send_offset = 0;
    const secret = try irc_line.parseLine("NAMES #secret");
    try server.handleNames(asker, &secret);
    {
        const out = asker.send_buf[0..asker.send_len];
        try expectContains(out, " 366 Asker #secret :End of /NAMES list");
        try std.testing.expect(std.mem.indexOf(u8, out, " 353 ") == null);
        try std.testing.expect(std.mem.indexOf(u8, out, "Shade") == null);
    }

    // Local and remote membership converge case-insensitively: the peer echo of
    // Echo is suppressed while the genuinely remote member remains visible.
    asker.send_len = 0;
    asker.send_offset = 0;
    const converged = try irc_line.parseLine("NAMES #local");
    try server.handleNames(asker, &converged);
    {
        const out = asker.send_buf[0..asker.send_len];
        try expectContains(out, " 353 Asker = #local :");
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "Echo"));
        try std.testing.expect(std.mem.indexOf(u8, out, "eCHO") == null);
        try expectContains(out, "MeshMate");
        try expectContains(out, " 366 Asker #local :End of /NAMES list");
    }
    try std.testing.expectEqual(@as(usize, 2), server.globalMemberCount("#local", 1));
}

test "threaded server: secured mesh two-node PRIVMSG e2e delivers once over MESSAGE_V2 (privmsg-v2-e2e)" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const cross_process_lock = try acquireHeavyMeshAcceptanceTestLock();
    defer closeFd(cross_process_lock);
    const s2s_ports = reserveTwoLoopbackPorts() catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };

    var ident1 = try node_identity.fromSeed(@as([32]u8, @splat(0xE1)), "privmsg-v2-e2e-test");
    defer ident1.deinit();
    var ident2 = try node_identity.fromSeed(@as([32]u8, @splat(0xE2)), "privmsg-v2-e2e-test");
    defer ident2.deinit();
    const root1 = std.fmt.bytesToHex(ident1.sign_kp.public_key, .lower);
    const root2 = std.fmt.bytesToHex(ident2.sign_kp.public_key, .lower);
    const roots_for_node1 = [_][]const u8{&root2};
    const roots_for_node2 = [_][]const u8{&root1};
    const relay_v2_roster = [_][]const u8{ &root1, &root2 };

    const node2 = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .s2s_port = s2s_ports[1],
        .node_id = ident2.shortId(),
        .server_name = "privmsg-node2.test",
        .node_identity = &ident2,
        .crypto_io = std.testing.io,
        .mesh_pass = "privmsg-v2-e2e-secret",
        .mesh_trust_roots = &roots_for_node2,
        .require_secured = true,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &relay_v2_roster,
        .num_shards = 1,
        .sweep_interval_ms = 100,
    }) catch |err| return switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => error.SkipZigTest,
        else => err,
    };
    defer {
        node2.deinit();
        alloc.destroy(node2);
    }
    node2.start();
    try std.testing.expect(node2.config.require_secured);
    try std.testing.expect(node2.authoredRelayV2Configured());
    const port2 = try node2.boundPort();

    var peer_buf: [32]u8 = undefined;
    const peer = try std.fmt.bufPrint(&peer_buf, "127.0.0.1:{d}", .{s2s_ports[1]});
    const peers = [_][]const u8{peer};
    const node1 = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .s2s_port = s2s_ports[0],
        .node_id = ident1.shortId(),
        .server_name = "privmsg-node1.test",
        .node_identity = &ident1,
        .crypto_io = std.testing.io,
        .mesh_pass = "privmsg-v2-e2e-secret",
        .mesh_trust_roots = &roots_for_node1,
        .require_secured = true,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &relay_v2_roster,
        .mesh_connect = &peers,
        .num_shards = 1,
        .sweep_interval_ms = 100,
    }) catch |err| return switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => error.SkipZigTest,
        else => err,
    };
    defer {
        node1.deinit();
        alloc.destroy(node1);
    }
    node1.start();
    try std.testing.expect(node1.config.require_secured);
    try std.testing.expect(node1.authoredRelayV2Configured());
    const port1 = try node1.boundPort();

    var run1 = std.atomic.Value(bool).init(true);
    var run2 = std.atomic.Value(bool).init(true);
    const thr1 = try std.Thread.spawn(.{}, Server.runThreaded, .{ node1, &run1 });
    var thr1_cleanup_owned = true;
    errdefer if (thr1_cleanup_owned) stopThreadedServer(node1, &run1, thr1);
    const thr2 = try std.Thread.spawn(.{}, Server.runThreaded, .{ node2, &run2 });
    thr1_cleanup_owned = false;
    defer {
        node1.requestStop(&run1);
        node2.requestStop(&run2);
        stopThreadedServer(node1, &run1, thr1);
        stopThreadedServer(node2, &run2, thr2);
    }

    const clients = try alloc.alloc(LiveClient, 3);
    defer alloc.free(clients);
    const fd_alice = try connectLoopback(port1);
    defer closeFd(fd_alice);
    const fd_carol = try connectLoopback(port1);
    defer closeFd(fd_carol);
    const fd_bob = try connectLoopback(port2);
    defer closeFd(fd_bob);
    clients[0] = .{ .fd = fd_alice };
    clients[1] = .{ .fd = fd_carol };
    clients[2] = .{ .fd = fd_bob };
    const alice = &clients[0];
    const carol = &clients[1];
    const bob = &clients[2];
    const caps = "message-tags server-time";
    const Helpers = struct {
        fn expectChannelMember(client: *LiveClient, nick: []const u8) !void {
            for (0..120) |_| {
                client.reset();
                try writeAllFd(client.fd, "NAMES #privmsg-v2\r\nPING :privmsg-v2-roster\r\n");
                recvUntil(client, "PONG", 80) catch {};
                const got = client.written();
                if (std.mem.indexOf(u8, got, " 353 ") != null and
                    std.mem.indexOf(u8, got, nick) != null) return;
                testSleepMs(25);
            }
            return error.TestTimeout;
        }

        fn expectRelayV2AuthorityRetired(
            first_node: *Server,
            second_node: *Server,
            msgid: []const u8,
        ) !void {
            const deadline = platform.monotonicMillis() + 5000;
            while (true) {
                const node1_state = first_node.relayV2MsgidAuthorityForTest(msgid);
                const node2_state = second_node.relayV2MsgidAuthorityForTest(msgid);
                if (node1_state.admitted and node2_state.admitted and
                    !node1_state.retained and !node2_state.retained) return;
                if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
                testSleepMs(10);
            }
        }

        fn fenceClientOutput(live_clients: []const *LiveClient, phase: []const u8) !void {
            for (live_clients, 0..) |client, index| {
                var token_buf: [96]u8 = undefined;
                const token = try std.fmt.bufPrint(
                    &token_buf,
                    "privmsg-v2-{s}-fence-{d}",
                    .{ phase, index },
                );
                var ping_buf: [128]u8 = undefined;
                const ping = try std.fmt.bufPrint(&ping_buf, "PING :{s}\r\n", .{token});
                try writeAllFd(client.fd, ping);
                try recvUntil(client, token, 200);
            }
        }
    };

    try writeAllFd(fd_alice, "CAP REQ :message-tags server-time\r\nNICK Alice\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(alice, " 001 Alice ", 200);
    try expectContains(alice.written(), caps);
    try expectMeshPeerVisible(alice, "privmsg-node2.test", 120);
    try writeAllFd(fd_alice, "JOIN #privmsg-v2\r\n");
    try recvUntil(alice, " 366 Alice #privmsg-v2 ", 200);
    alice.reset();

    try writeAllFd(fd_bob, "CAP REQ :message-tags server-time\r\nNICK Bob\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(bob, " 001 Bob ", 200);
    try expectContains(bob.written(), caps);
    try expectMeshPeerVisible(bob, "privmsg-node1.test", 120);
    try writeAllFd(fd_bob, "JOIN #privmsg-v2\r\n");
    try recvUntil(bob, " 366 Bob #privmsg-v2 ", 200);
    try Helpers.expectChannelMember(alice, "Bob");
    try Helpers.expectChannelMember(bob, "Alice");

    try writeAllFd(fd_carol, "CAP REQ :message-tags server-time\r\nNICK Carol\r\nUSER carol 0 * :Carol\r\nCAP END\r\n");
    try recvUntil(carol, " 001 Carol ", 200);
    try expectContains(carol.written(), caps);
    try writeAllFd(fd_carol, "JOIN #privmsg-v2\r\n");
    try recvUntil(carol, " 366 Carol #privmsg-v2 ", 200);
    try Helpers.expectChannelMember(bob, "Carol");

    alice.reset();
    carol.reset();
    bob.reset();
    const outbound = "PRIVMSG #privmsg-v2 :alice-to-bob-v2";
    try writeAllFd(fd_alice, "PRIVMSG #privmsg-v2 :alice-to-bob-v2\r\n");
    try recvUntil(carol, outbound, 400);
    try recvUntil(bob, outbound, 400);
    const outbound_local = ircLineContaining(carol.written(), outbound) orelse return error.TestUnexpectedResult;
    const outbound_remote = ircLineContaining(bob.written(), outbound) orelse return error.TestUnexpectedResult;
    const outbound_msgid = extractMsgid(outbound_local) orelse return error.TestUnexpectedResult;
    if (outbound_msgid.len != msgid_mod.id_len) return error.TestUnexpectedResult;
    var outbound_msgid_copy: [msgid_mod.id_len]u8 = undefined;
    @memcpy(&outbound_msgid_copy, outbound_msgid);
    try std.testing.expectEqualStrings(
        outbound_msgid,
        extractMsgid(outbound_remote) orelse return error.TestUnexpectedResult,
    );
    try std.testing.expectEqualStrings(
        extractTimeTag(outbound_local) orelse return error.TestUnexpectedResult,
        extractTimeTag(outbound_remote) orelse return error.TestUnexpectedResult,
    );
    try Helpers.expectRelayV2AuthorityRetired(node1, node2, &outbound_msgid_copy);
    try Helpers.fenceClientOutput(&.{ alice, carol, bob }, "forward");
    try alice.readAvailable();
    try carol.readAvailable();
    try bob.readAvailable();
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(alice.written(), outbound));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(carol.written(), outbound));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(bob.written(), outbound));

    alice.reset();
    carol.reset();
    bob.reset();
    try writeAllFd(fd_bob, "CAP REQ :echo-message\r\n");
    try recvUntil(bob, " ACK :echo-message", 200);
    alice.reset();
    carol.reset();
    bob.reset();
    const inbound = "PRIVMSG #privmsg-v2 :bob-to-alice-v2";
    try writeAllFd(fd_bob, "PRIVMSG #privmsg-v2 :bob-to-alice-v2\r\n");
    try recvUntil(alice, inbound, 400);
    try recvUntil(carol, inbound, 400);
    try recvUntil(bob, inbound, 400);
    const inbound_local = ircLineContaining(bob.written(), inbound) orelse return error.TestUnexpectedResult;
    const inbound_remote1 = ircLineContaining(alice.written(), inbound) orelse return error.TestUnexpectedResult;
    const inbound_remote2 = ircLineContaining(carol.written(), inbound) orelse return error.TestUnexpectedResult;
    const inbound_msgid = extractMsgid(inbound_local) orelse return error.TestUnexpectedResult;
    if (inbound_msgid.len != msgid_mod.id_len) return error.TestUnexpectedResult;
    var inbound_msgid_copy: [msgid_mod.id_len]u8 = undefined;
    @memcpy(&inbound_msgid_copy, inbound_msgid);
    try std.testing.expectEqualStrings(
        inbound_msgid,
        extractMsgid(inbound_remote1) orelse return error.TestUnexpectedResult,
    );
    try std.testing.expectEqualStrings(
        inbound_msgid,
        extractMsgid(inbound_remote2) orelse return error.TestUnexpectedResult,
    );
    try std.testing.expectEqualStrings(
        extractTimeTag(inbound_local) orelse return error.TestUnexpectedResult,
        extractTimeTag(inbound_remote1) orelse return error.TestUnexpectedResult,
    );
    try std.testing.expectEqualStrings(
        extractTimeTag(inbound_local) orelse return error.TestUnexpectedResult,
        extractTimeTag(inbound_remote2) orelse return error.TestUnexpectedResult,
    );
    try Helpers.expectRelayV2AuthorityRetired(node1, node2, &inbound_msgid_copy);
    try Helpers.fenceClientOutput(&.{ alice, carol, bob }, "reverse");
    try alice.readAvailable();
    try carol.readAvailable();
    try bob.readAvailable();
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(alice.written(), inbound));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(carol.written(), inbound));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(bob.written(), inbound));
}

test "MESSAGE_V2 authoring activation requires a staged canonical full-mesh roster" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x91)), "relay-v2-activation");
    defer local.deinit();
    var peer = try node_identity.fromSeed(@as([32]u8, @splat(0x92)), "relay-v2-activation");
    defer peer.deinit();
    const local_root = std.fmt.bytesToHex(local.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster_forward = [_][]const u8{ &local_root, &peer_root };
    const roster_reverse = [_][]const u8{ &peer_root, &local_root };

    const compat = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_activation_epoch = 17,
        .relay_v2_roster = &roster_forward,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(compat);
    defer compat.deinit();
    try std.testing.expect(!compat.authoredRelayV2Configured());
    try std.testing.expectEqual(@as(u64, 17), compat.relay_v2_activation_state.activation_epoch);
    try std.testing.expect(!std.mem.allEqual(u8, &compat.relay_v2_activation_state.roster_digest, 0));

    const active = try createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 17,
        .relay_v2_roster = &roster_reverse,
    });
    defer alloc.destroy(active);
    defer active.deinit();
    try std.testing.expect(active.authoredRelayV2Configured());
    try std.testing.expectEqualSlices(
        u8,
        &compat.relay_v2_activation_state.roster_digest,
        &active.relay_v2_activation_state.roster_digest,
    );
    try std.testing.expectError(error.InvalidRelayV2ActivationPlan, createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .node_public_key = &peer_root,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_activation_epoch = 17,
        .relay_v2_roster = &roster_forward,
    }));

    try std.testing.expectError(error.MissingActivationPlan, createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
    }));
    try std.testing.expectError(error.InsecureRelayV2ActivationPlan, createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &roots,
        .relay_v2_activation_epoch = 17,
        .relay_v2_roster = &roster_forward,
    }));
    const missing_local = [_][]const u8{ &peer_root, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" };
    try std.testing.expectError(error.InvalidRelayV2ActivationRoster, createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_activation_epoch = 17,
        .relay_v2_roster = &missing_local,
    }));
    const duplicate_roots = [_][]const u8{ &peer_root, &peer_root };
    try std.testing.expectError(error.InvalidRelayV2ActivationPlan, createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &duplicate_roots,
        .relay_v2_activation_epoch = 17,
        .relay_v2_roster = &roster_forward,
    }));
}

test "MESSAGE_V2 Helix legacy egress seam suppresses a twin after durable admission" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair = try SessionReplayTestPair.init(alloc);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    if (pair.a.inner) |inner| {
        inner.peer.peer_supports_secure_relay_v2 = false;
        inner.peer.peer_supports_relay_v2_current = false;
    } else return error.TestUnexpectedResult;
    try std.testing.expect(!pair.a.supportsSecureRelayV2());

    const peer_root = std.fmt.bytesToHex(pair.idb.sign_kp.public_key, .lower);
    const local_root = std.fmt.bytesToHex(pair.ida.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &peer_root, &local_root };
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());

    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer_conn = server.rx().clients.get(peer_id).?;
    peer_conn.overflow_allocator = alloc;
    peer_conn.token = try tokenFromId(peer_id);
    peer_conn.send_armed = true;
    peer_conn.sendq_cap = default_sendq_cap;
    peer_conn.s2s_secured = &pair.a;
    defer {
        peer_conn.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }

    const legacy = s2s_link.RelayMessage{
        .verb = .privmsg,
        .target = "#rolling",
        .source_nick = "Alice",
        .source_prefix = "Alice!u@origin.test",
        .text = "one representation",
        .origin_node = pair.ida.shortId(),
        .hlc = 7,
    };

    // Once the same logical event is retained in RVL2, no current capability
    // snapshot may create a legacy twin for this still-connected old peer.
    try std.testing.expectEqual(@as(usize, 0), server.relayLegacyToPeers(legacy, .all, true));
    try std.testing.expectEqual(@as(usize, 0), peer_conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), peer_conn.send_overflow.items.len);

    // A genuinely legacy-only event still traverses the exact same old leg.
    try std.testing.expectEqual(@as(usize, 1), server.relayLegacyToPeers(legacy, .all, false));
    const ciphertext = try copyTestSendQ(alloc, peer_conn);
    defer alloc.free(ciphertext);
    try std.testing.expect(ciphertext.len != 0);
    try pair.b.feed(ciphertext, 100);
    const inbound = try pair.b.takeInbound();
    defer {
        for (inbound) |*item| item.deinit(alloc);
        alloc.free(inbound);
    }
    try std.testing.expectEqual(@as(usize, 1), inbound.len);
    try std.testing.expectEqualStrings("one representation", inbound[0].msg.text);
}

test "MESSAGE_V2 Helix authored row waits for rolling-old peer then replays once and retires" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair = try SessionReplayTestPair.init(alloc);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    if (pair.a.inner) |inner| {
        inner.peer.peer_supports_secure_relay_v2 = false;
        inner.peer.peer_supports_relay_v2_current = false;
        inner.peer.peer_supports_relay_v2_ack_confirm = false;
    } else return error.TestUnexpectedResult;
    try std.testing.expect(!pair.a.supportsSecureRelayV2());

    const peer_root = std.fmt.bytesToHex(pair.idb.sign_kp.public_key, .lower);
    const local_root = std.fmt.bytesToHex(pair.ida.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());

    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer_conn = server.rx().clients.get(peer_id).?;
    peer_conn.overflow_allocator = alloc;
    peer_conn.token = try tokenFromId(peer_id);
    peer_conn.send_armed = true;
    peer_conn.sendq_cap = default_sendq_cap;
    peer_conn.s2s_secured = &pair.a;
    defer {
        peer_conn.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }

    const event_hlc = server.nextMeshHlc();
    var accepted = (try server.admitAuthoredRelayV2(
        .privmsg,
        "#rolling",
        0,
        "Alice!u@origin.test",
        "alice",
        "",
        "",
        "retained until upgrade",
        .channel,
        "",
        null,
        0,
        null,
        event_hlc,
        null,
        null,
    )) orelse return error.TestUnexpectedResult;
    defer accepted.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());

    const legacy_twin = s2s_link.RelayMessage{
        .verb = .privmsg,
        .target = "#rolling",
        .source_nick = "Alice",
        .source_prefix = "Alice!u@origin.test",
        .account = "alice",
        .text = "retained until upgrade",
        .origin_node = pair.ida.shortId(),
        .hlc = event_hlc,
    };
    server.forwardAcceptedRelayV2(accepted.wire);
    try std.testing.expectEqual(@as(usize, 0), server.relayLegacyToPeers(legacy_twin, .all, true));
    try std.testing.expectEqual(@as(usize, 0), peer_conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), peer_conn.send_overflow.items.len);
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());

    // Model the same preserved link completing the append-only capability
    // reprobe after its remote daemon upgrades. The retained exact wire becomes
    // eligible without creating a second logical representation.
    if (pair.a.inner) |inner| {
        inner.peer.peer_supports_secure_relay_v2 = true;
        inner.peer.peer_supports_relay_v2_current = true;
        inner.peer.peer_supports_relay_v2_ack_confirm = true;
    } else return error.TestUnexpectedResult;
    try std.testing.expect(pair.a.supportsSecureRelayV2());
    try std.testing.expect(pair.a.supportsRelayV2AckConfirm());
    server.retryRelayV2Outbox();

    const retained_ciphertext = try copyTestSendQ(alloc, peer_conn);
    defer alloc.free(retained_ciphertext);
    try std.testing.expect(retained_ciphertext.len != 0);
    resetTestSendQ(peer_conn);
    try pair.b.feed(retained_ciphertext, 100);
    const v2 = try pair.b.takeInboundV2();
    defer {
        for (v2) |*item| item.deinit(alloc);
        alloc.free(v2);
    }
    try std.testing.expectEqual(@as(usize, 1), v2.len);
    try std.testing.expectEqualSlices(u8, accepted.wire, v2[0].wire);
    try std.testing.expectEqual(event_hlc, v2[0].owned.msg.hlc);
    const received_id = try message_relay_v2.relayId(alloc, v2[0].owned.msg);
    try std.testing.expectEqualSlices(u8, &accepted.relay_id, &received_id);
    const legacy = try pair.b.takeInbound();
    defer {
        for (legacy) |*item| item.deinit(alloc);
        alloc.free(legacy);
    }
    try std.testing.expectEqual(@as(usize, 0), legacy.len);

    // The authenticated neighbor ACK completes the event-time coverage set and
    // retires both the scheduler row and its outbound retry obligation.
    try pair.b.sendMessageV2Ack(accepted.relay_id);
    const ack_ciphertext = try alloc.dupe(u8, pair.b.outbound());
    defer alloc.free(ack_ciphertext);
    pair.b.clearOutbound();
    try pair.a.feed(ack_ciphertext, 101);
    server.drainRelayV2Acks(peer_conn, &pair.a);
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_outbox.len());
}

test "MESSAGE_V2 custody ACK and ACK_CONFIRM fail closed for off-mesh and unsolicited peers" {
    // Custody advances only on an authenticated direct-neighbor ACK, and
    // ACK_CONFIRM retires a receipt only for the exact ingress peer that
    // reserved it. Off-mesh, self, unsolicited, and cross-peer confirmations
    // must leave every authority byte-identical — otherwise a forged hop could
    // manufacture coverage, free receipt capacity, or retire the last wire.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0xa1)), "rvl2-ack-failclosed");
    defer local.deinit();
    var peer_b = try node_identity.fromSeed(@as([32]u8, @splat(0xa2)), "rvl2-ack-failclosed");
    defer peer_b.deinit();
    var peer_c = try node_identity.fromSeed(@as([32]u8, @splat(0xa3)), "rvl2-ack-failclosed");
    defer peer_c.deinit();
    var stranger = try node_identity.fromSeed(@as([32]u8, @splat(0xa4)), "rvl2-ack-failclosed");
    defer stranger.deinit();
    const root_b = std.fmt.bytesToHex(peer_b.sign_kp.public_key, .lower);
    const root_c = std.fmt.bytesToHex(peer_c.sign_kp.public_key, .lower);
    const roots = [_][]const u8{ &root_b, &root_c };
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local.shortId(),
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &roots,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();

    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#ack-failclosed",
        .source_prefix = "Bob!u@peer-b.test",
        .account = "bob",
        .text = "custody fail-closed pin",
        .scope_kind = .channel,
        .origin_node = peer_b.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(alloc, &msg, &peer_b.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, msg);
    defer alloc.free(wire);
    const peers = try server.collectRelayV2OutboxPeers(peer_b.shortId(), false);
    defer alloc.free(peers);
    const relay_id = switch (try server.admitRelayV2Detailed(msg, null, .{
        .peers = peers,
        .receipt_peer = peer_b.shortId(),
        .wire = wire,
        .unbound_excluded_peer = peer_b.shortId(),
    }, null)) {
        .accepted => |id| id,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expect(server.relay_v2_event_log.contains(relay_id));
    try std.testing.expect(server.relay_v2_outbox.contains(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(peer_b.shortId(), relay_id));
    try std.testing.expect(!server.relay_v2_outbox.containsReceipt(peer_c.shortId(), relay_id));

    // Off-mesh hop cannot enter the live delivery path even with a valid wire.
    try std.testing.expect(server.deliverRelayV2(msg, wire, stranger.shortId()) == .permanent);

    const event_before = try server.relay_v2_event_log.encodeCheckpoint(alloc);
    defer alloc.free(event_before);
    const outbox_before = try server.relay_v2_outbox.encodeCheckpoint(alloc);
    defer alloc.free(outbox_before);

    // Neighbor ACK gates: stranger, self, and zero never mutate custody.
    try std.testing.expect(!server.commitRelayV2NeighborAck(stranger.shortId(), relay_id));
    try std.testing.expect(!server.commitRelayV2NeighborAck(local.shortId(), relay_id));
    try std.testing.expect(!server.commitRelayV2NeighborAck(0, relay_id));

    // ACK_CONFIRM gates: unsolicited peer (no receipt), cross-peer (receipt is
    // for B only), stranger, self, and zero never retire B's receipt or C's
    // forward obligation.
    try std.testing.expect(!server.commitRelayV2IngressAckConfirm(peer_c.shortId(), relay_id));
    try std.testing.expect(!server.commitRelayV2IngressAckConfirm(stranger.shortId(), relay_id));
    try std.testing.expect(!server.commitRelayV2IngressAckConfirm(local.shortId(), relay_id));
    try std.testing.expect(!server.commitRelayV2IngressAckConfirm(0, relay_id));
    const ghost_id: relay_v2_replay_guard.RelayId = @splat(0x5a);
    try std.testing.expect(!server.commitRelayV2IngressAckConfirm(peer_b.shortId(), ghost_id));

    const event_after = try server.relay_v2_event_log.encodeCheckpoint(alloc);
    defer alloc.free(event_after);
    const outbox_after = try server.relay_v2_outbox.encodeCheckpoint(alloc);
    defer alloc.free(outbox_after);
    try std.testing.expectEqualSlices(u8, event_before, event_after);
    try std.testing.expectEqualSlices(u8, outbox_before, outbox_after);
    try std.testing.expect(server.relay_v2_outbox.contains(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(peer_b.shortId(), relay_id));
    try std.testing.expect(!server.relay_v2_event_log.isConfirmedBy(relay_id, peer_c.shortId()));
    try std.testing.expect(!server.relay_v2_event_log.isConfirmedBy(relay_id, stranger.shortId()));

    // Legitimate neighbor ACK still advances exactly one required confirmation
    // and retires only that peer's outbox row; the fail-closed probes above
    // must not have left partial authority drift.
    try std.testing.expect(server.commitRelayV2NeighborAck(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relay_v2_event_log.isConfirmedBy(relay_id, peer_c.shortId()));
    try std.testing.expect(!server.relay_v2_outbox.contains(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(peer_b.shortId(), relay_id));
    // Cross-peer confirm still cannot steal B's receipt after C's legitimate ACK.
    try std.testing.expect(!server.commitRelayV2IngressAckConfirm(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(peer_b.shortId(), relay_id));
    try std.testing.expect(server.commitRelayV2IngressAckConfirm(peer_b.shortId(), relay_id));
    try std.testing.expect(!server.relay_v2_outbox.containsReceipt(peer_b.shortId(), relay_id));
}

test "M07 mesh MESSAGE_V2 retained head re-sends on a paced RTO, not per wake, and ACK or reconnect resets it" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair = try SessionReplayTestPair.init(alloc);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    try std.testing.expect(pair.a.supportsSecureRelayV2());

    const peer_root = std.fmt.bytesToHex(pair.idb.sign_kp.public_key, .lower);
    const local_root = std.fmt.bytesToHex(pair.ida.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };
    var sim = reactor_mod.SimReactor.init(10_000_000);
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
        .reactor = sim.reactor(),
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());
    try std.testing.expect(server.relay_v2_pressure != null);

    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer_conn = server.rx().clients.get(peer_id).?;
    peer_conn.overflow_allocator = alloc;
    peer_conn.token = try tokenFromId(peer_id);
    peer_conn.send_armed = true;
    peer_conn.sendq_cap = default_sendq_cap;
    peer_conn.s2s_secured = &pair.a;
    defer {
        peer_conn.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }
    const peer = pair.idb.shortId();

    var first = (try server.admitAuthoredRelayV2(.privmsg, "#paced", 0, "Alice!u@origin.test", "alice", "", "", "paced head", .channel, "", null, 0, null, server.nextMeshHlc(), null, null)) orelse
        return error.TestUnexpectedResult;
    defer first.deinit(alloc);

    // Live authoring emits the new head at once.
    server.forwardAcceptedRelayV2(first.wire);
    try std.testing.expectEqual(@as(usize, 1), try m07DeliverV2ToRemote(alloc, peer_conn, &pair.b));
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_pressure.?.inFlightCount(peer));

    // Wakes and unrelated ACK turns inside the RTO re-send nothing.
    for (0..16) |_| server.retryRelayV2Outbox();
    sim.advance(999);
    server.retryRelayV2Outbox();
    try std.testing.expectEqual(@as(usize, 0), try m07DeliverV2ToRemote(alloc, peer_conn, &pair.b));
    try std.testing.expect(server.relay_v2_pressure.?.resend_suppressed >= 17);
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());

    // The unacknowledged head comes back after 1s, then after a doubled RTO.
    sim.advance(1);
    server.retryRelayV2Outbox();
    server.retryRelayV2Outbox();
    try std.testing.expectEqual(@as(usize, 1), try m07DeliverV2ToRemote(alloc, peer_conn, &pair.b));
    sim.advance(1_999);
    server.retryRelayV2Outbox();
    try std.testing.expectEqual(@as(usize, 0), try m07DeliverV2ToRemote(alloc, peer_conn, &pair.b));
    sim.advance(1);
    server.retryRelayV2Outbox();
    try std.testing.expectEqual(@as(usize, 1), try m07DeliverV2ToRemote(alloc, peer_conn, &pair.b));

    // A fresh secured link re-presents the retained head immediately instead
    // of waiting out the 4s backoff accumulated on the old connection.
    peer_conn.relay_v2_unbound_bound = false;
    server.bindRelayV2UnboundIfReady(peer_conn, &pair.a);
    try std.testing.expectEqual(@as(usize, 1), try m07DeliverV2ToRemote(alloc, peer_conn, &pair.b));

    // The authenticated ACK retires the row and its pacing entry; a later head
    // is emitted at once, unaffected by the earlier backoff.
    try std.testing.expect(server.commitRelayV2NeighborAck(peer, first.relay_id));
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_pressure.?.inFlightCount(peer));
    resetTestSendQ(peer_conn);
    pair.a.clearOutbound();
    var second = (try server.admitAuthoredRelayV2(.privmsg, "#paced", 0, "Alice!u@origin.test", "alice", "", "", "next head", .channel, "", null, 0, null, server.nextMeshHlc(), null, null)) orelse
        return error.TestUnexpectedResult;
    defer second.deinit(alloc);
    server.forwardAcceptedRelayV2(second.wire);
    try std.testing.expectEqual(@as(usize, 1), try m07DeliverV2ToRemote(alloc, peer_conn, &pair.b));

    var metrics: std.ArrayList(u8) = .empty;
    defer metrics.deinit(alloc);
    try server.writeRelayV2BackpressurePrometheus(alloc, &metrics);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_relay_v2_resend_total 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_relay_v2_retained_rows 1\n") != null);
}

test "M04 mesh route preference orders MESSAGE_V2 retry heads by hysteresis-stable measured cost without changing the set" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x95)), "m04-route-order-test");
    defer local.deinit();
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local.shortId(),
        .node_identity = &local,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server.route_rank = route_cost.PeerRanking.init(.{ .abs_margin = 10, .rel_margin_pct = 0, .min_challenge_ms = 1_000, .min_dwell_ms = 2_000 });

    // Two heads for peer 0xB0 (distinct origins) keep their relative order.
    const peers = [_]u64{ 0xA0, 0xB0, 0xC0, 0xB0, 0xD0 };
    var work: [peers.len]RelayV2RetryWork = undefined;
    for (&work, peers, 0..) |*item, peer, i| {
        item.* = .{ .peer = peer, .relay_id = @splat(@intCast(i + 1)), .wire = try std.fmt.allocPrint(alloc, "wire-{d}", .{i}) };
    }
    defer for (work) |item| alloc.free(item.wire);
    const Snapshot = struct {
        fn ids(items: []const RelayV2RetryWork) [peers.len]u8 {
            var out: [peers.len]u8 = undefined;
            for (items, &out) |item, *id| id.* = item.relay_id[0];
            return out;
        }
    };

    // Nothing ranked: order is untouched (all unranked, ties by node id keep
    // the stable order within one peer).
    server.orderRelayV2RetryWorkByRoute(&work);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 4, 3, 5 }, &Snapshot.ids(&work));

    _ = server.route_rank.observe(0xA0, 300, 0);
    _ = server.route_rank.observe(0xB0, 40, 0);
    _ = server.route_rank.observe(0xC0, 120, 0);
    // 0xD0 has no measurement: unranked sorts after every eligible peer.
    server.orderRelayV2RetryWorkByRoute(&work);
    try std.testing.expectEqualSlices(u8, &.{ 2, 4, 3, 1, 5 }, &Snapshot.ids(&work));
    for (work) |item| {
        // The (peer, relay id, wire) triples are preserved exactly.
        try std.testing.expectEqual(peers[item.relay_id[0] - 1], item.peer);
        var expect_buf: [16]u8 = undefined;
        try std.testing.expectEqualStrings(try std.fmt.bufPrint(&expect_buf, "wire-{d}", .{item.relay_id[0] - 1}), item.wire);
    }

    // Sub-margin and unsustained moves never reorder (no flap).
    _ = server.route_rank.observe(0xC0, 112, 500);
    _ = server.route_rank.observe(0xA0, 30, 600);
    server.orderRelayV2RetryWorkByRoute(&work);
    try std.testing.expectEqualSlices(u8, &.{ 2, 4, 3, 1, 5 }, &Snapshot.ids(&work));
    // Sustained beyond-margin improvement after dwell promotes 0xA0.
    _ = server.route_rank.observe(0xA0, 30, 2_000);
    server.orderRelayV2RetryWorkByRoute(&work);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 4, 3, 5 }, &Snapshot.ids(&work));

    // A dropped link is demoted at once but still emitted (custody unchanged).
    server.noteRoutePeerDown(0xA0);
    server.orderRelayV2RetryWorkByRoute(&work);
    try std.testing.expectEqualSlices(u8, &.{ 2, 4, 3, 5, 1 }, &Snapshot.ids(&work));
    try std.testing.expectEqual(@as(u64, 1), server.route_rank.stats.demotions);

    var metrics: std.ArrayList(u8) = .empty;
    defer metrics.deinit(alloc);
    try server.writeRoutePreferencePrometheus(alloc, &metrics);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_route_ranked_peers 3\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_route_eligible_peers 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_route_peer_cost{node=\"00000000000000b0\"} 40\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_route_peer_eligible{node=\"00000000000000a0\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_route_rank_demotions_total 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_route_rank_held_total") != null);

    // E2EE group custody retries use the same advisory ordering: cheapest
    // eligible neighbor first, the demoted one last, every item kept.
    var group_work: [3]E2eeGroupRetryWork = undefined;
    for (&group_work, [_]u64{ 0xA0, 0xC0, 0xB0 }, 0..) |*item, peer, i| {
        item.* = .{ .peer = peer, .relay_id = @splat(@intCast(i + 1)), .wire = work[i].wire };
    }
    server.orderRetryWorkByRoute(E2eeGroupRetryWork, e2ee_group_retry_frame_budget, &group_work);
    try std.testing.expectEqual(@as(u64, 0xB0), group_work[0].peer);
    try std.testing.expectEqual(@as(u64, 0xC0), group_work[1].peer);
    try std.testing.expectEqual(@as(u64, 0xA0), group_work[2].peer);
    try std.testing.expectEqual(@as(u8, 3), group_work[0].relay_id[0]);
}

test "M04 mesh route preference keeps MESSAGE_V2 exact-once fan-out to every direct neighbor while ranks change" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair_b = try SessionReplayTestPair.initWithSeedsAndNames(alloc, 0x41, 0x42, "m04-a.test", "m04-b.test");
    defer pair_b.deinit();
    var pair_c = try SessionReplayTestPair.initWithSeedsAndNames(alloc, 0x41, 0x43, "m04-a.test", "m04-c.test");
    defer pair_c.deinit();
    for ([_]*SessionReplayTestPair{ &pair_b, &pair_c }) |pair| {
        pair.a.clearOutbound();
        pair.b.clearOutbound();
        try std.testing.expect(pair.a.supportsSecureRelayV2());
    }

    const root_b = std.fmt.bytesToHex(pair_b.idb.sign_kp.public_key, .lower);
    const root_c = std.fmt.bytesToHex(pair_c.idb.sign_kp.public_key, .lower);
    const local_root = std.fmt.bytesToHex(pair_b.ida.sign_kp.public_key, .lower);
    const roots = [_][]const u8{ &root_b, &root_c };
    const roster = [_][]const u8{ &local_root, &root_b, &root_c };
    var sim = reactor_mod.SimReactor.init(10_000_000);
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair_b.ida.shortId(),
        .node_identity = &pair_b.ida,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
        .reactor = sim.reactor(),
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());

    var conns: [2]*ConnState = undefined;
    var ids: [2]client_model.ClientId = undefined;
    for ([_]*SessionReplayTestPair{ &pair_b, &pair_c }, &conns, &ids) |pair, *conn_out, *id_out| {
        const id = try server.rx().clients.alloc(ConnState.init(-1));
        const conn = server.rx().clients.get(id).?;
        conn.overflow_allocator = alloc;
        conn.token = try tokenFromId(id);
        conn.send_armed = true;
        conn.sendq_cap = default_sendq_cap;
        conn.s2s_secured = &pair.a;
        conn_out.* = conn;
        id_out.* = id;
    }
    defer for (conns, ids) |conn, id| {
        conn.s2s_secured = null;
        _ = server.rx().clients.free(id);
    };
    const node_b = pair_b.idb.shortId();
    const node_c = pair_c.idb.shortId();

    // Real measurements through peer_health: C is the cheaper link.
    server.markPeerHealth(pair_b.a.remoteName(), .established);
    server.markPeerHealth(pair_c.a.remoteName(), .established);
    server.syncPeerRtt(pair_b.a.remoteName(), 250);
    server.syncPeerRtt(pair_c.a.remoteName(), 15);
    server.refreshRouteRanking();
    try std.testing.expect(route_cost.RankKey.lessThan(server.route_rank.key(node_c), server.route_rank.key(node_b)));
    try std.testing.expectEqual(@as(?u32, 15), server.route_rank.get(node_c).?.ranked);

    var first = (try server.admitAuthoredRelayV2(.privmsg, "#route", 0, "Alice!u@origin.test", "alice", "", "", "ranked head", .channel, "", null, 0, null, server.nextMeshHlc(), null, null)) orelse
        return error.TestUnexpectedResult;
    defer first.deinit(alloc);
    server.forwardAcceptedRelayV2(first.wire);
    // Every direct neighbor receives exactly one copy; ordering never narrows.
    try std.testing.expectEqual(@as(usize, 1), try m07DeliverV2ToRemote(alloc, conns[0], &pair_b.b));
    try std.testing.expectEqual(@as(usize, 1), try m07DeliverV2ToRemote(alloc, conns[1], &pair_c.b));
    for (0..8) |_| server.retryRelayV2Outbox();
    try std.testing.expectEqual(@as(usize, 0), try m07DeliverV2ToRemote(alloc, conns[0], &pair_b.b));
    try std.testing.expectEqual(@as(usize, 0), try m07DeliverV2ToRemote(alloc, conns[1], &pair_c.b));

    // C's link drops out of the established set: demoted, B now ranks first,
    // and the retained head is still owed to both neighbors until each ACKs.
    try std.testing.expect(server.commitRelayV2NeighborAck(node_b, first.relay_id));
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    conns[1].s2s_secured = null;
    server.refreshRouteRanking();
    try std.testing.expectEqual(route_cost.RankClass.ineligible, server.route_rank.key(node_c).class);
    try std.testing.expect(route_cost.RankKey.lessThan(server.route_rank.key(node_b), server.route_rank.key(node_c)));
    conns[1].s2s_secured = &pair_c.a;
    try std.testing.expect(server.commitRelayV2NeighborAck(node_c, first.relay_id));
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());

    var second = (try server.admitAuthoredRelayV2(.privmsg, "#route", 0, "Alice!u@origin.test", "alice", "", "", "after rerank", .channel, "", null, 0, null, server.nextMeshHlc(), null, null)) orelse
        return error.TestUnexpectedResult;
    defer second.deinit(alloc);
    server.forwardAcceptedRelayV2(second.wire);
    try std.testing.expectEqual(@as(usize, 1), try m07DeliverV2ToRemote(alloc, conns[0], &pair_b.b));
    try std.testing.expectEqual(@as(usize, 1), try m07DeliverV2ToRemote(alloc, conns[1], &pair_c.b));
}

test "M07 mesh SQUIT or link teardown forgets MESSAGE_V2 pacing, but a dedup leg keeps the survivor's" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    // Two links to the same remote identity (deterministic seeds): `survivor`
    // owns the peer, `loser` is a collision-collapsed duplicate.
    var survivor_pair = try SessionReplayTestPair.init(alloc);
    var survivor_moved = false;
    defer if (survivor_moved) m07ReleaseMovedPair(&survivor_pair) else survivor_pair.deinit();
    var loser_pair = try SessionReplayTestPair.init(alloc);
    var loser_moved = false;
    defer if (loser_moved) m07ReleaseMovedPair(&loser_pair) else loser_pair.deinit();
    try std.testing.expectEqual(survivor_pair.idb.shortId(), loser_pair.idb.shortId());

    const peer_root = std.fmt.bytesToHex(survivor_pair.idb.sign_kp.public_key, .lower);
    const local_root = std.fmt.bytesToHex(survivor_pair.ida.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };
    var sim = reactor_mod.SimReactor.init(10_000_000);
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = survivor_pair.ida.shortId(),
        .node_identity = &survivor_pair.ida,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
        .reactor = sim.reactor(),
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const peer = survivor_pair.idb.shortId();
    try std.testing.expectEqual(@as(?u64, peer), survivor_pair.a.remoteNodeId());

    // A head that reached the backoff cap: the peer reports as stalled.
    const relay_id: mesh_backpressure.RelayId = @splat(0x5a);
    {
        lockSpin(&server.relay_v2_replay_mu);
        defer server.relay_v2_replay_mu.unlock();
        const pacing = &server.relay_v2_pressure.?;
        for (0..mesh_backpressure.max_retry_shift + 1) |i| pacing.noteEmitted(peer, relay_id, 1000 * i);
        try std.testing.expectEqual(@as(usize, 1), pacing.stalledPeerCount());
    }

    // Tearing down the dedup'd duplicate leaves the survivor's pacing alone.
    const loser_link = try m07HeapLink(alloc, &loser_pair);
    loser_moved = true;
    const loser_id = try server.rx().clients.alloc(ConnState.init(-1));
    const loser_conn = server.rx().clients.get(loser_id).?;
    loser_conn.overflow_allocator = alloc;
    loser_conn.token = try tokenFromId(loser_id);
    loser_conn.s2s_secured = loser_link;
    loser_conn.s2s_dedup = true;
    try server.closeConn(loser_conn.token, "duplicate link collapsed");
    try std.testing.expect(server.rx().clients.get(loser_id) == null);
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_pressure.?.inFlightCount(peer));

    // Tearing down the owning leg (SQUIT and every other close path) forgets it.
    const survivor_link = try m07HeapLink(alloc, &survivor_pair);
    survivor_moved = true;
    const survivor_id = try server.rx().clients.alloc(ConnState.init(-1));
    const survivor_conn = server.rx().clients.get(survivor_id).?;
    survivor_conn.overflow_allocator = alloc;
    survivor_conn.token = try tokenFromId(survivor_id);
    survivor_conn.s2s_secured = survivor_link;
    try server.closeConn(survivor_conn.token, "SQUIT by oper");
    try std.testing.expect(server.rx().clients.get(survivor_id) == null);
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_pressure.?.peerCount());
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_pressure.?.inFlightCount(peer));

    var metrics: std.ArrayList(u8) = .empty;
    defer metrics.deinit(alloc);
    try server.writeRelayV2BackpressurePrometheus(alloc, &metrics);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_relay_v2_stalled_peers 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_relay_v2_deferred 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_relay_v2_deferred_capacity 256\n") != null);
}

test "M07 mesh MESSAGE_V2 per-origin admission sheds a spent origin, withholds transit, and resumes after drain" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0xc1)), "m07-admission-test");
    defer local.deinit();
    var peer_b = try node_identity.fromSeed(@as([32]u8, @splat(0xc2)), "m07-admission-test");
    defer peer_b.deinit();
    var peer_c = try node_identity.fromSeed(@as([32]u8, @splat(0xc3)), "m07-admission-test");
    defer peer_c.deinit();
    const root_local = std.fmt.bytesToHex(local.sign_kp.public_key, .lower);
    const root_b = std.fmt.bytesToHex(peer_b.sign_kp.public_key, .lower);
    const root_c = std.fmt.bytesToHex(peer_c.sign_kp.public_key, .lower);
    const roots = [_][]const u8{ &root_b, &root_c };
    const roster = [_][]const u8{ &root_local, &root_b, &root_c };
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local.shortId(),
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expectEqual(@as(usize, 3), server.relay_v2_required_nodes.len);
    // Nine RVL2 rows over three origins: three per origin.
    server.relay_v2_event_log.deinit();
    server.relay_v2_event_log = try relay_v2_event_log.EventLog.init(alloc, .{ .max_rows = 9 });

    // Local authoring stops at its 7/8 watermark: three rows, then shed with
    // RVG2 untouched (the refused event is not admitted anywhere).
    var local_ids: [3]relay_v2_replay_guard.RelayId = undefined;
    for (&local_ids, 0..) |*id, index| {
        var text_buf: [24]u8 = undefined;
        const body = try std.fmt.bufPrint(&text_buf, "local-{d}", .{index});
        var accepted = (try server.admitAuthoredRelayV2(.privmsg, "#m07", 0, "Alice!u@local.test", "alice", "", "", body, .channel, "", null, 0, null, server.nextMeshHlc(), null, null)) orelse
            return error.TestUnexpectedResult;
        id.* = accepted.relay_id;
        accepted.deinit(alloc);
    }
    const shed_hlc = server.nextMeshHlc();
    try std.testing.expect((try server.admitAuthoredRelayV2(.privmsg, "#m07", 0, "Alice!u@local.test", "alice", "", "", "refused", .channel, "", null, 0, null, shed_hlc, null, null)) == null);
    try std.testing.expectEqual(@as(u64, 1), server.relay_v2_gate.local_shed);
    try std.testing.expectEqual(@as(usize, 3), server.relay_v2_event_log.len());

    // Another origin keeps its own share although local authoring is shed.
    const Transit = struct {
        fn admit(srv: *Server, a: std.mem.Allocator, origin: *const node_identity.NodeIdentity, via: u64, base_hlc: u64, index: usize) !struct { outcome: LinuxServer.RelayV2AdmitOutcome, wire: []u8 } {
            var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
            var signature: [message_relay_v2.sig_len]u8 = undefined;
            var text_buf: [24]u8 = undefined;
            var msg = message_relay_v2.RelayMessage{
                .verb = .privmsg,
                .target = "#m07",
                .source_prefix = "Bob!u@peer-b.test",
                .text = try std.fmt.bufPrint(&text_buf, "transit-{d}", .{index}),
                .scope_kind = .channel,
                .origin_node = origin.shortId(),
                .hlc = base_hlc + index,
            };
            try message_relay_v2.stampOrigin(a, &msg, &origin.sign_kp, &pubkey, &signature);
            const wire = try message_relay_v2.encode(a, msg);
            errdefer a.free(wire);
            const peers = try srv.collectRelayV2OutboxPeers(via, false);
            defer a.free(peers);
            const outcome = try srv.admitRelayV2Detailed(msg, null, .{
                .peers = peers,
                .receipt_peer = via,
                .wire = wire,
                .unbound_excluded_peer = via,
            }, null);
            return .{ .outcome = outcome, .wire = wire };
        }
    };
    const transit_hlc = server.nextMeshHlc();
    var transit_ids: [3]relay_v2_replay_guard.RelayId = undefined;
    for (&transit_ids, 0..) |*id, index| {
        const got = try Transit.admit(server, alloc, &peer_b, peer_b.shortId(), transit_hlc, index);
        defer alloc.free(got.wire);
        id.* = switch (got.outcome) {
            .accepted => |accepted| accepted,
            else => return error.TestUnexpectedResult,
        };
    }
    try std.testing.expectEqual(@as(usize, 6), server.relay_v2_event_log.len());

    // B's share is spent: its next new event is withheld (no RVG2 admission,
    // no ACK) while free rows remain for C, and an exact duplicate ingress of
    // an already retained B row is still re-ACKable through C.
    {
        const got = try Transit.admit(server, alloc, &peer_b, peer_b.shortId(), transit_hlc, 3);
        defer alloc.free(got.wire);
        try std.testing.expect(got.outcome == .rejected);
    }
    try std.testing.expectEqual(@as(u64, 1), server.relay_v2_gate.transit_shed);
    try std.testing.expectEqual(@as(usize, 6), server.relay_v2_event_log.len());
    {
        const replay = try Transit.admit(server, alloc, &peer_b, peer_b.shortId(), transit_hlc, 0);
        defer alloc.free(replay.wire);
        try std.testing.expect(replay.outcome == .duplicate);
        try std.testing.expect(try server.retainRelayV2DuplicateIngress(transit_ids[0], replay.wire, peer_c.shortId()));
    }

    // Drain one B row (C confirms; B is its ingress, so local+B+C hold it):
    // the withheld event is admitted on the sender's next presentation.
    try std.testing.expect(server.commitRelayV2NeighborAck(peer_c.shortId(), transit_ids[0]));
    try std.testing.expect(server.commitRelayV2IngressAckConfirm(peer_b.shortId(), transit_ids[0]));
    try std.testing.expectEqual(@as(usize, 5), server.relay_v2_event_log.len());
    {
        const got = try Transit.admit(server, alloc, &peer_b, peer_b.shortId(), transit_hlc, 3);
        defer alloc.free(got.wire);
        try std.testing.expect(got.outcome == .accepted);
    }

    // Local authoring stays shed until its share falls below the 3/4 low
    // watermark: one retired row (3 -> 2 of 3) reopens it.
    try std.testing.expect(server.commitRelayV2NeighborAck(peer_b.shortId(), local_ids[0]));
    try std.testing.expect(server.commitRelayV2NeighborAck(peer_c.shortId(), local_ids[0]));
    try std.testing.expectEqual(@as(usize, 5), server.relay_v2_event_log.len());
    var resumed = (try server.admitAuthoredRelayV2(.privmsg, "#m07", 0, "Alice!u@local.test", "alice", "", "", "resumed", .channel, "", null, 0, null, server.nextMeshHlc(), null, null)) orelse
        return error.TestUnexpectedResult;
    resumed.deinit(alloc);
    try std.testing.expectEqual(@as(u64, 1), server.relay_v2_gate.local_shed);
    try std.testing.expectEqual(@as(usize, 6), server.relay_v2_event_log.len());
}

test "MESSAGE_V2 egress retains a partitioned neighbor's obligation and retires it once on heal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x94)), "rvl2-partition-heal-test");
    defer local.deinit();
    var peer_a = try node_identity.fromSeed(@as([32]u8, @splat(0x95)), "rvl2-partition-heal-test");
    defer peer_a.deinit();
    var peer_c = try node_identity.fromSeed(@as([32]u8, @splat(0x96)), "rvl2-partition-heal-test");
    defer peer_c.deinit();
    const root_a = std.fmt.bytesToHex(peer_a.sign_kp.public_key, .lower);
    const root_c = std.fmt.bytesToHex(peer_c.sign_kp.public_key, .lower);
    const roots = [_][]const u8{ &root_a, &root_c };
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local.shortId(),
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &roots,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();

    // B (local) accepts one event ingressed from neighbor A and must carry it to
    // its other direct neighbor C. Model a partition: C never ACKs. The retained
    // obligation to C must survive every retry sweep, never drop and never split
    // into a second row; on heal (C finally ACKs) it retires exactly once. This
    // is the A-B-C custody edge under partition/heal (P0 #4), proven at the live
    // server-egress boundary.
    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x9c)), "rvl2-partition-heal-origin");
    defer origin.deinit();
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#partition-heal",
        .source_prefix = "origin!u@partition.test",
        .text = "carried across a partition",
        .scope_kind = .channel,
        .origin_node = origin.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, msg);
    defer alloc.free(wire);

    const peers = try server.collectRelayV2OutboxPeers(peer_a.shortId(), false);
    defer alloc.free(peers);
    const relay_id = switch (try server.admitRelayV2Detailed(msg, null, .{
        .peers = peers,
        .receipt_peer = peer_a.shortId(),
        .wire = wire,
        .unbound_excluded_peer = peer_a.shortId(),
    }, null)) {
        .accepted => |id| id,
        else => return error.TestUnexpectedResult,
    };
    // The forward obligation is to C (the non-ingress neighbor); the ingress
    // receipt is held for A; nothing is owed back to the ingress neighbor A.
    try std.testing.expect(server.relay_v2_outbox.contains(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(peer_a.shortId(), relay_id));
    try std.testing.expect(!server.relay_v2_outbox.contains(peer_a.shortId(), relay_id));

    // Partition: sweep the scheduler repeatedly while C never acknowledges. C's
    // obligation is re-offered on every sweep, exactly once, and never lost.
    for (0..8) |_| {
        var work: [relay_v2_retry_frame_budget]RelayV2RetryWork = undefined;
        const work_len = server.collectRelayV2RetryWork(&work);
        defer for (work[0..work_len]) |item| alloc.free(item.wire);
        var to_c: usize = 0;
        for (work[0..work_len]) |item| {
            if (item.peer == peer_c.shortId()) {
                to_c += 1;
                try std.testing.expect(std.mem.eql(u8, &item.relay_id, &relay_id));
            }
        }
        try std.testing.expectEqual(@as(usize, 1), to_c);
        try std.testing.expect(server.relay_v2_outbox.contains(peer_c.shortId(), relay_id));
    }

    // Heal: C acknowledges. The obligation retires — the outbox no longer holds
    // it — and a duplicate heal ACK is idempotent and mutates nothing further.
    try std.testing.expect(server.commitRelayV2NeighborAck(peer_c.shortId(), relay_id));
    try std.testing.expect(!server.relay_v2_outbox.contains(peer_c.shortId(), relay_id));
    try std.testing.expect(server.commitRelayV2NeighborAck(peer_c.shortId(), relay_id));

    // Post-heal the scheduler has no residual obligation to C.
    var tail: [relay_v2_retry_frame_budget]RelayV2RetryWork = undefined;
    const tail_len = server.collectRelayV2RetryWork(&tail);
    defer for (tail[0..tail_len]) |item| alloc.free(item.wire);
    for (tail[0..tail_len]) |item| {
        try std.testing.expect(item.peer != peer_c.shortId());
    }
}

test "DST GAP-A2 one accepted id survives partition and USR2 without a duplicate or a legacy twin" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair = try SessionReplayTestPair.initWithSeeds(alloc, 0xB2, 0xB3);
    defer pair.deinit();
    const local_root = std.fmt.bytesToHex(pair.ida.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(pair.idb.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 41,
        .relay_v2_roster = &roster,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    try std.testing.expect(server.authoredRelayV2Configured());

    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer_conn = server.rx().clients.get(peer_id).?;
    peer_conn.overflow_allocator = alloc;
    peer_conn.token = try tokenFromId(peer_id);
    peer_conn.send_armed = true;
    peer_conn.sendq_cap = default_sendq_cap;
    peer_conn.s2s_secured = &pair.a;
    defer {
        peer_conn.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }
    server_mod.current_reactor = &server.reactors[0];

    const legacy_control = s2s_link.RelayMessage{
        .verb = .privmsg,
        .target = "#gap-a2",
        .source_nick = "Alice",
        .source_prefix = "Alice!u@origin.test",
        .text = "legacy control",
        .origin_node = pair.ida.shortId(),
        .hlc = 1,
    };
    try std.testing.expectEqual(@as(usize, 1), server.relayLegacyToPeers(legacy_control, .all, false));
    resetTestSendQ(peer_conn);
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    try std.testing.expectEqual(@as(usize, 0), peer_conn.send_len);

    const event_hlc = server.nextMeshHlc();
    var accepted = (try server.admitAuthoredRelayV2(
        .privmsg,
        "#gap-a2",
        0,
        "Alice!u@origin.test",
        "alice",
        "",
        "",
        "one owed hop",
        .channel,
        "",
        null,
        0,
        null,
        event_hlc,
        null,
        null,
    )) orelse return error.TestUnexpectedResult;
    defer accepted.deinit(alloc);
    const relay_id = accepted.relay_id;
    try std.testing.expect((try server.admitAuthoredRelayV2(
        .privmsg,
        "#gap-a2",
        0,
        "Alice!u@origin.test",
        "alice",
        "",
        "",
        "one owed hop",
        .channel,
        "",
        null,
        0,
        null,
        event_hlc,
        null,
        null,
    )) == null);
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());

    const legacy_twin = s2s_link.RelayMessage{
        .verb = .privmsg,
        .target = "#gap-a2",
        .source_nick = "Alice",
        .source_prefix = "Alice!u@origin.test",
        .account = "alice",
        .text = "one owed hop",
        .origin_node = pair.ida.shortId(),
        .hlc = event_hlc,
    };
    try std.testing.expectEqual(@as(usize, 0), server.relayLegacyToPeers(legacy_twin, .all, true));
    try std.testing.expectEqual(@as(usize, 0), peer_conn.send_len);

    for (0..8) |_| {
        var work: [relay_v2_retry_frame_budget]RelayV2RetryWork = undefined;
        const work_len = server.collectRelayV2RetryWork(&work);
        defer for (work[0..work_len]) |item| alloc.free(item.wire);
        try std.testing.expectEqual(@as(usize, 1), work_len);
        try std.testing.expectEqual(pair.idb.shortId(), work[0].peer);
        try std.testing.expectEqual(relay_id, work[0].relay_id);
        try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());
        var matching: usize = 0;
        for (server.relay_v2_outbox.items()) |item| {
            if (std.mem.eql(u8, &item.relay_id, &relay_id)) matching += 1;
        }
        try std.testing.expectEqual(@as(usize, 1), matching);
    }

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(server, &pieces, &blobs);

    const successor = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 41,
        .relay_v2_roster = &roster,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-gap-a2");
    server_mod.current_reactor = null;
    try std.testing.expect(successor.authoredRelayV2Configured());
    try std.testing.expectEqual(@as(usize, 1), successor.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), successor.relay_v2_outbox.len());
    try std.testing.expect(successor.relay_v2_outbox.contains(pair.idb.shortId(), relay_id));
    var matching: usize = 0;
    for (successor.relay_v2_outbox.items()) |item| {
        if (std.mem.eql(u8, &item.relay_id, &relay_id)) matching += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), matching);
    try std.testing.expect((try successor.admitAuthoredRelayV2(
        .privmsg,
        "#gap-a2",
        0,
        "Alice!u@origin.test",
        "alice",
        "",
        "",
        "one owed hop",
        .channel,
        "",
        null,
        0,
        null,
        event_hlc,
        null,
        null,
    )) == null);

    var retry: [relay_v2_retry_frame_budget]RelayV2RetryWork = undefined;
    const retry_len = successor.collectRelayV2RetryWork(&retry);
    defer for (retry[0..retry_len]) |item| alloc.free(item.wire);
    try std.testing.expectEqual(@as(usize, 1), retry_len);
    try std.testing.expectEqual(pair.idb.shortId(), retry[0].peer);
    try std.testing.expectEqual(relay_id, retry[0].relay_id);

    try std.testing.expect(successor.commitRelayV2NeighborAck(pair.idb.shortId(), relay_id));
    try std.testing.expect(!successor.relay_v2_outbox.contains(pair.idb.shortId(), relay_id));
    try std.testing.expect(successor.commitRelayV2NeighborAck(pair.idb.shortId(), relay_id));
    var tail: [relay_v2_retry_frame_budget]RelayV2RetryWork = undefined;
    const tail_len = successor.collectRelayV2RetryWork(&tail);
    defer for (tail[0..tail_len]) |item| alloc.free(item.wire);
    for (tail[0..tail_len]) |item| {
        try std.testing.expect(item.peer != pair.idb.shortId());
    }
    std.debug.print("GAP-A2 branch=dst active partition+usr2 no-duplicate no-legacy-twin\n", .{});
}

test "MESSAGE_V2 Helix restore relation rejects individually valid torn authorities" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x88)), "rvl2-restore-relation-test");
    defer local.deinit();
    var peer_a = try node_identity.fromSeed(@as([32]u8, @splat(0x89)), "rvl2-restore-relation-test");
    defer peer_a.deinit();
    var peer_b = try node_identity.fromSeed(@as([32]u8, @splat(0x8a)), "rvl2-restore-relation-test");
    defer peer_b.deinit();
    const root_a = std.fmt.bytesToHex(peer_a.sign_kp.public_key, .lower);
    const root_b = std.fmt.bytesToHex(peer_b.sign_kp.public_key, .lower);
    const roots = [_][]const u8{ &root_a, &root_b };
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local.shortId(),
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &roots,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();

    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#restore-relation",
        .source_prefix = "local!u@restore.test",
        .text = "one exact retained event",
        .scope_kind = .channel,
        .origin_node = local.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(alloc, &msg, &local.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, msg);
    defer alloc.free(wire);
    const relay_id = switch (try message_relay_v2.verifyAndRelayId(alloc, msg)) {
        .verified => |id| id,
        else => return error.TestUnexpectedResult,
    };

    var guard = try relay_v2_replay_guard.Guard.init(alloc, .{});
    defer guard.deinit();
    switch (try guard.admitMessage(msg)) {
        .accepted => {},
        else => return error.TestUnexpectedResult,
    }
    var log = try relay_v2_event_log.EventLog.init(alloc, .{});
    defer log.deinit();
    try std.testing.expectEqual(
        relay_v2_event_log.ReserveOutcome.inserted,
        try log.reserveAccepted(relay_id, wire, local.shortId(), null, server.relay_v2_required_nodes),
    );
    var outbox = try relay_v2_outbox.Outbox.init(alloc, 16);
    defer outbox.deinit();
    try outbox.putBatchExcluding(
        &.{ peer_a.shortId(), peer_b.shortId() },
        null,
        relay_id,
        wire,
        1,
        local.shortId(),
    );
    try std.testing.expect(server.relayV2RestoreRelationValid(&guard, &outbox, &log));

    // ACK publication must remove the matching RVO2 obligation in the same
    // cut. Leaving it behind is individually decodable but permanently unsent.
    try std.testing.expectEqual(
        relay_v2_event_log.ConfirmationOutcome.confirmed,
        try log.confirmAuthenticatedDurableAck(relay_id, peer_a.shortId()),
    );
    try std.testing.expect(!server.relayV2RestoreRelationValid(&guard, &outbox, &log));

    var narrow_required = [_]u64{ local.shortId(), peer_a.shortId() };
    std.mem.sort(u64, &narrow_required, {}, std.sort.asc(u64));
    var narrow_log = try relay_v2_event_log.EventLog.init(alloc, .{});
    defer narrow_log.deinit();
    _ = try narrow_log.reserveAccepted(relay_id, wire, local.shortId(), null, &narrow_required);
    var wrong_peer_outbox = try relay_v2_outbox.Outbox.init(alloc, 16);
    defer wrong_peer_outbox.deinit();
    try wrong_peer_outbox.putBatchExcluding(
        &.{peer_b.shortId()},
        null,
        relay_id,
        wire,
        1,
        local.shortId(),
    );
    try std.testing.expect(!server.relayV2RestoreRelationValid(&guard, &wrong_peer_outbox, &narrow_log));

    var foreign_accept_log = try relay_v2_event_log.EventLog.init(alloc, .{});
    defer foreign_accept_log.deinit();
    _ = try foreign_accept_log.reserveAccepted(
        relay_id,
        wire,
        peer_a.shortId(),
        null,
        server.relay_v2_required_nodes,
    );
    var empty_outbox = try relay_v2_outbox.Outbox.init(alloc, 16);
    defer empty_outbox.deinit();
    try std.testing.expect(!server.relayV2RestoreRelationValid(&guard, &empty_outbox, &foreign_accept_log));

    var empty_guard = try relay_v2_replay_guard.Guard.init(alloc, .{});
    defer empty_guard.deinit();
    try std.testing.expect(!server.relayV2RestoreRelationValid(&empty_guard, &empty_outbox, &narrow_log));

    var empty_log = try relay_v2_event_log.EventLog.init(alloc, .{});
    defer empty_log.deinit();
    try std.testing.expect(!server.relayV2RestoreRelationValid(&guard, &wrong_peer_outbox, &empty_log));
    var receipt_only = try relay_v2_outbox.Outbox.init(alloc, 16);
    defer receipt_only.deinit();
    try receipt_only.putBatchExcluding(
        &.{},
        peer_a.shortId(),
        relay_id,
        wire,
        1,
        local.shortId(),
    );
    try std.testing.expect(server.relayV2RestoreRelationValid(&empty_guard, &receipt_only, &empty_log));
}

test "UPGRADE rejects torn MESSAGE_V2 authority checkpoints before publication" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const config = Config{ .host = "127.0.0.1", .port = 0, .tls_port = 0 };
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
    var base: std.ArrayList(helix_live.StatePiece) = .empty;
    defer base.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &base, &blobs);

    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x8b)), "rvl2-torn-handoff-test");
    defer origin.deinit();
    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#torn-handoff",
        .source_prefix = "origin!u@restore.test",
        .text = "outbox without retained authority",
        .scope_kind = .channel,
        .origin_node = origin.shortId(),
        .hlc = 1,
    };
    try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, msg);
    defer alloc.free(wire);
    const relay_id = switch (try message_relay_v2.verifyAndRelayId(alloc, msg)) {
        .verified => |id| id,
        else => return error.TestUnexpectedResult,
    };
    var orphan_outbox = try relay_v2_outbox.Outbox.init(alloc, predecessor.relay_v2_outbox.max_entries);
    defer orphan_outbox.deinit();
    try orphan_outbox.putBatchExcluding(&.{9}, null, relay_id, wire, 1, origin.shortId());
    const orphan_checkpoint = try orphan_outbox.encodeCheckpoint(alloc);
    defer alloc.free(orphan_checkpoint);

    var torn: std.ArrayList(helix_live.StatePiece) = .empty;
    defer torn.deinit(alloc);
    for (base.items) |piece| {
        if (piece.kind == .mesh_checkpoint and relay_v2_outbox.isCheckpoint(piece.bytes)) {
            try torn.append(alloc, .{
                .kind = .mesh_checkpoint,
                .bytes = orphan_checkpoint,
                .min_supported = piece.min_supported,
            });
        } else try torn.append(alloc, piece);
    }

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try successor.world.markRegistered("#old-sentinel", true);
    _ = try rejectUpgradePiecesForTest(successor, torn.items, "onyx-test-rvl2-torn-relation");
    server_mod.current_reactor = null;
    try std.testing.expect(successor.config.resume_arena_fd == null);
    try std.testing.expect(successor.world.channelExists("#old-sentinel"));
    try std.testing.expect(!successor.inherited_event_history_restored);
    try std.testing.expect(!successor.inherited_webhook_store_restored);
}

test "UPGRADE mandatory state rejects missing duplicate and late corruption without publication" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    const predecessor = createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();
    var base_blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (base_blobs.items) |blob| alloc.free(blob);
        base_blobs.deinit(alloc);
    }
    var base_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer base_pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &base_pieces, &base_blobs);

    var mismatched_guard = try event_spine_replay_guard.Guard.init(alloc, .{
        .window_size = (event_spine_replay_guard.Config{}).window_size + 1,
        .max_origins = (event_spine_replay_guard.Config{}).max_origins,
    });
    defer mismatched_guard.deinit();
    const mismatched_guard_wire = try mismatched_guard.encodeCheckpoint(alloc);
    defer alloc.free(mismatched_guard_wire);
    var mismatched_relay_guard = try relay_v2_replay_guard.Guard.init(alloc, .{
        .window_size = (relay_v2_replay_guard.Config{}).window_size + 1,
        .max_origins = (relay_v2_replay_guard.Config{}).max_origins,
    });
    defer mismatched_relay_guard.deinit();
    const mismatched_relay_guard_wire = try mismatched_relay_guard.encodeCheckpoint(alloc);
    defer alloc.free(mismatched_relay_guard_wire);

    const Scenario = enum {
        missing_world,
        duplicate_history,
        corrupt_webhook_late,
        missing_event_replay,
        duplicate_event_replay,
        corrupt_event_replay_late,
        event_replay_config_mismatch,
        missing_relay_replay,
        duplicate_relay_replay,
        corrupt_relay_replay_late,
        relay_replay_config_mismatch,
    };
    for ([_]Scenario{
        Scenario.missing_world,
        .duplicate_history,
        .corrupt_webhook_late,
        .missing_event_replay,
        .duplicate_event_replay,
        .corrupt_event_replay_late,
        .event_replay_config_mismatch,
        .missing_relay_replay,
        .duplicate_relay_replay,
        .corrupt_relay_replay_late,
        .relay_replay_config_mismatch,
    }) |scenario| {
        var scenario_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer scenario_pieces.deinit(alloc);
        var corrupt_owned: ?[]u8 = null;
        defer if (corrupt_owned) |blob| alloc.free(blob);
        for (base_pieces.items) |piece| {
            if (scenario == .missing_world and piece.kind == .channels) continue;
            const is_event_replay = piece.kind == .mesh_checkpoint and
                event_spine_replay_guard.isCheckpoint(piece.bytes);
            const is_relay_replay = piece.kind == .mesh_checkpoint and
                relay_v2_replay_guard.isCheckpoint(piece.bytes);
            if (scenario == .missing_event_replay and is_event_replay) continue;
            if (scenario == .missing_relay_replay and is_relay_replay) continue;
            if (scenario == .corrupt_webhook_late and piece.kind == .webhook_store) {
                const corrupt = try alloc.dupe(u8, piece.bytes);
                corrupt[corrupt.len - 1] ^= 1;
                corrupt_owned = corrupt;
                try scenario_pieces.append(alloc, .{ .kind = piece.kind, .bytes = corrupt, .min_supported = piece.min_supported });
            } else if (scenario == .corrupt_event_replay_late and is_event_replay) {
                const corrupt = try alloc.dupe(u8, piece.bytes);
                corrupt[corrupt.len - 1] ^= 1;
                corrupt_owned = corrupt;
                try scenario_pieces.append(alloc, .{ .kind = piece.kind, .bytes = corrupt, .min_supported = piece.min_supported });
            } else if (scenario == .event_replay_config_mismatch and is_event_replay) {
                try scenario_pieces.append(alloc, .{
                    .kind = piece.kind,
                    .bytes = mismatched_guard_wire,
                    .min_supported = piece.min_supported,
                });
            } else if (scenario == .corrupt_relay_replay_late and is_relay_replay) {
                const corrupt = try alloc.dupe(u8, piece.bytes);
                corrupt[corrupt.len - 1] ^= 1;
                corrupt_owned = corrupt;
                try scenario_pieces.append(alloc, .{ .kind = piece.kind, .bytes = corrupt, .min_supported = piece.min_supported });
            } else if (scenario == .relay_replay_config_mismatch and is_relay_replay) {
                try scenario_pieces.append(alloc, .{
                    .kind = piece.kind,
                    .bytes = mismatched_relay_guard_wire,
                    .min_supported = piece.min_supported,
                });
            } else {
                try scenario_pieces.append(alloc, piece);
            }
        }
        if (scenario == .duplicate_history) {
            try scenario_pieces.append(alloc, .{
                .kind = .history,
                .bytes = upgradePieceBytesForTest(base_pieces.items, .history).?,
            });
        }
        if (scenario == .duplicate_event_replay) {
            try scenario_pieces.append(alloc, .{
                .kind = .mesh_checkpoint,
                .bytes = upgradeEventReplayBytesForTest(base_pieces.items).?,
                .min_supported = 2,
            });
        }
        if (scenario == .duplicate_relay_replay) {
            try scenario_pieces.append(alloc, .{
                .kind = .mesh_checkpoint,
                .bytes = upgradeRelayReplayBytesForTest(base_pieces.items).?,
                .min_supported = 2,
            });
        }

        const successor = createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer alloc.destroy(successor);
        defer successor.deinit();
        _ = try successor.world.markRegistered("#old-sentinel", true);
        _ = try successor.history.append("#old-sentinel", .{
            .msgid = "old-message",
            .sender = "sentinel",
            .text = "old history",
            .timestamp = 7,
        });
        try successor.search_index.index("old-message", "old history");
        successor.event_history.record(1, 1, 8, "old.node", "old event");
        _ = try successor.webhook_store.create(
            "#old-sentinel",
            "old hook",
            "sentinel",
            9,
            10,
            .{ .per_min = 60, .burst = 10 },
            @splat(0x56),
            @splat(0x78),
        );

        var before_blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (before_blobs.items) |blob| alloc.free(blob);
            before_blobs.deinit(alloc);
        }
        var before_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer before_pieces.deinit(alloc);
        try appendCurrentMandatoryUpgradeStateForTest(successor, &before_pieces, &before_blobs);

        _ = try rejectUpgradePiecesForTest(successor, scenario_pieces.items, "onyx-test-mandatory-reject");
        server_mod.current_reactor = null;
        try std.testing.expect(successor.config.resume_arena_fd == null);
        try std.testing.expect(!successor.inherited_event_history_restored);
        try std.testing.expect(!successor.inherited_webhook_store_restored);

        var after_blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (after_blobs.items) |blob| alloc.free(blob);
            after_blobs.deinit(alloc);
        }
        var after_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer after_pieces.deinit(alloc);
        try appendCurrentMandatoryUpgradeStateForTest(successor, &after_pieces, &after_blobs);
        inline for (.{ helix_capsule.CapsuleKind.channels, .history, .webhook_store }) |kind| {
            try std.testing.expectEqualSlices(
                u8,
                upgradePieceBytesForTest(before_pieces.items, kind).?,
                upgradePieceBytesForTest(after_pieces.items, kind).?,
            );
        }
        try std.testing.expectEqualSlices(
            u8,
            upgradeEventReplayBytesForTest(before_pieces.items).?,
            upgradeEventReplayBytesForTest(after_pieces.items).?,
        );
        try std.testing.expectEqualSlices(
            u8,
            upgradeRelayReplayBytesForTest(before_pieces.items).?,
            upgradeRelayReplayBytesForTest(after_pieces.items).?,
        );
    }
}

test "UPGRADE current mandatory handoff requires MHLC PRPC SRST and PMST" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var predecessor = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer predecessor.deinit();
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var base: std.ArrayList(helix_live.StatePiece) = .empty;
    defer base.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(&predecessor, &base, &blobs);

    const Missing = enum { mhlc, prpc, srst, pmst };
    for ([_]Missing{ .mhlc, .prpc, .srst, .pmst }) |missing| {
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(alloc);
        for (base.items) |piece| {
            const omit = switch (missing) {
                .mhlc => piece.kind == .mesh_checkpoint and
                    piece.bytes.len >= mesh_clock_snapshot.magic.len and
                    std.mem.eql(u8, piece.bytes[0..mesh_clock_snapshot.magic.len], &mesh_clock_snapshot.magic),
                .prpc => piece.kind == .mesh_checkpoint and prop_checkpoint.isUpgradeCheckpoint(piece.bytes),
                .srst => piece.kind == .mesh_checkpoint and session_replica_v2.isCoreUpgradeCheckpoint(piece.bytes),
                .pmst => piece.kind == .pending_migration and piece.min_supported == 2,
            };
            if (!omit) try pieces.append(alloc, piece);
        }

        var successor = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer successor.deinit();
        _ = try rejectUpgradePiecesForTest(&successor, pieces.items, "onyx-test-required-current-state");
        server_mod.current_reactor = null;
        try std.testing.expect(successor.config.resume_arena_fd == null);
        try std.testing.expect(!successor.inherited_event_history_restored);
        try std.testing.expect(!successor.inherited_webhook_store_restored);
    }
}

test "MESSAGE_V2 Helix activation is staged exact and monotonic across current handoff" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0xa1)), "relay-v2-helix-activation");
    defer local.deinit();
    var peer = try node_identity.fromSeed(@as([32]u8, @splat(0xa2)), "relay-v2-helix-activation");
    defer peer.deinit();
    var third = try node_identity.fromSeed(@as([32]u8, @splat(0xa3)), "relay-v2-helix-activation");
    defer third.deinit();
    const local_root = std.fmt.bytesToHex(local.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer.sign_kp.public_key, .lower);
    const third_root = std.fmt.bytesToHex(third.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };
    const mismatched_roster = [_][]const u8{ &local_root, &peer_root, &third_root };

    const compat_predecessor = try createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_activation_epoch = 23,
        .relay_v2_roster = &roster,
    });
    defer alloc.destroy(compat_predecessor);
    defer compat_predecessor.deinit();
    var compat_blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (compat_blobs.items) |blob| alloc.free(blob);
        compat_blobs.deinit(alloc);
    }
    var compat_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer compat_pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(compat_predecessor, &compat_pieces, &compat_blobs);

    const active_successor = try createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 23,
        .relay_v2_roster = &roster,
    });
    defer alloc.destroy(active_successor);
    defer active_successor.deinit();
    _ = try adoptUpgradePiecesForTest(
        active_successor,
        compat_pieces.items,
        "onyx-test-relay-v2-activate",
    );
    server_mod.current_reactor = null;
    try std.testing.expect(active_successor.authoredRelayV2Configured());

    // The same staged predecessor cannot activate a different full-roster
    // digest, even when that successor configuration is independently valid.
    const mismatched_successor = try createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 23,
        .relay_v2_roster = &mismatched_roster,
    });
    defer alloc.destroy(mismatched_successor);
    defer mismatched_successor.deinit();
    const mismatched_clock_before = mismatched_successor.mesh_clock;
    _ = try rejectUpgradePiecesForTest(
        mismatched_successor,
        compat_pieces.items,
        "onyx-test-relay-v2-roster-mismatch",
    );
    server_mod.current_reactor = null;
    try std.testing.expectEqual(mismatched_clock_before, mismatched_successor.mesh_clock);

    // Once the predecessor is active, a compatibility successor is a forbidden
    // downgrade even though it carries the same epoch and roster.
    var active_blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (active_blobs.items) |blob| alloc.free(blob);
        active_blobs.deinit(alloc);
    }
    var active_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer active_pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(active_successor, &active_pieces, &active_blobs);
    const downgrade = try createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_activation_epoch = 23,
        .relay_v2_roster = &roster,
    });
    defer alloc.destroy(downgrade);
    defer downgrade.deinit();
    _ = try rejectUpgradePiecesForTest(
        downgrade,
        active_pieces.items,
        "onyx-test-relay-v2-downgrade",
    );
    server_mod.current_reactor = null;
    try std.testing.expect(!downgrade.authoredRelayV2Configured());
}

test "Helix adopt restores a carried ACME schedule through the real Linux adopt path" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const acme_mod = @import("../acme_renewal.zig");
    const tls: config_format.Config.Tls = .{ .cert_path = "/srv/tls/leaf.pem", .key_path = "/srv/tls/leaf.key" };
    const acme_cfg: config_format.Config.Acme = .{ .enabled = true, .domain = "acme.test" };
    const cfg = Config{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io };

    const first = createTestServer(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    appendCurrentMandatoryUpgradeStateForTest(first, &pieces, &blobs) catch |err| {
        first.deinit();
        alloc.destroy(first);
        return err;
    };

    // Predecessor's scheduler, cut at a parked boundary, sealed as HXAC.
    var source = acme_mod.Service.init(alloc, std.testing.io, first, acme_cfg, &tls);
    source.next_check_ms = platform.monotonicMillis() + 5 * 60 * 60 * 1000;
    source.completed_checks = 9;
    source.last_outcome = .not_due;
    const acme_wire = try native_windows_acme.captureUnstartedEncoded(alloc, &source);
    try blobs.append(alloc, acme_wire);
    try pieces.append(alloc, .{ .kind = .mesh_checkpoint, .bytes = acme_wire, .min_supported = 2 });
    first.deinit();
    alloc.destroy(first);

    const second = try createTestServer(alloc, cfg);
    defer alloc.destroy(second);
    defer second.deinit();
    var successor = acme_mod.Service.init(alloc, std.testing.io, second, acme_cfg, &tls);
    try successor.prepareColdResources(std.testing.io);
    second.acme_pause_owner = &successor;
    defer second.acme_pause_owner = null;

    _ = try adoptUpgradePiecesForTest(second, pieces.items, "onyx-test-acme-schedule-carry");
    server_mod.current_reactor = null;
    try std.testing.expectEqual(source.next_check_ms, successor.next_check_ms);
    try std.testing.expectEqual(@as(u64, 9), successor.completed_checks);
    try std.testing.expectEqual(acme_mod.Outcome.not_due, successor.last_outcome);
}

test "Helix carries the Linux ACME scheduler exactly and starts fresh on config change" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const acme_mod = @import("../acme_renewal.zig");
    const tls: config_format.Config.Tls = .{ .cert_path = "/srv/tls/leaf.pem", .key_path = "/srv/tls/leaf.key" };
    const acme_cfg: config_format.Config.Acme = .{ .enabled = true, .domain = "acme.test" };
    var unused_server: Server = undefined;

    // Predecessor: a started, parked worker with a schedule far from default.
    var source = acme_mod.Service.init(std.testing.allocator, std.testing.io, &unused_server, acme_cfg, &tls);
    source.next_check_ms = platform.monotonicMillis() + 7 * 60 * 60 * 1000;
    source.completed_checks = 3;
    source.last_outcome = .failed;
    try source.prepareColdResources(std.testing.io);
    try source.startChecked();
    defer source.stop();
    const token = try source.requestPause(1);
    try source.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(10_000) }));
    const wire = try native_windows_acme.capturePausedEncoded(std.testing.allocator, &source, token);
    defer std.testing.allocator.free(wire);
    try source.resumePaused(token);

    // Successor with the same config: exact deadline, count and outcome, so a
    // reload neither postpones the check nor retries a failed issuance early.
    var server: Server = undefined;
    var successor = acme_mod.Service.init(std.testing.allocator, std.testing.io, &unused_server, acme_cfg, &tls);
    try successor.prepareColdResources(std.testing.io);
    server.acme_pause_owner = &successor;
    const fresh_successor_deadline = successor.next_check_ms;
    const staged = (try server.stageAcmeSchedulerCheckpoint(wire)) orelse return error.TestUnexpectedResult;
    // Staging never mutates the worker: an abandoned adopt keeps it fresh.
    try std.testing.expectEqual(fresh_successor_deadline, successor.next_check_ms);
    server.publishAcmeSchedulerReplacement(&staged);
    try std.testing.expectEqual(source.next_check_ms, successor.next_check_ms);
    try std.testing.expectEqual(@as(u64, 3), successor.completed_checks);
    try std.testing.expectEqual(acme_mod.Outcome.failed, successor.last_outcome);

    // Changed [acme] config: operator decision, so a fresh schedule, no refusal.
    var changed_cfg = acme_cfg;
    changed_cfg.check_interval_ms = 60 * 60 * 1000;
    var changed = acme_mod.Service.init(std.testing.allocator, std.testing.io, &unused_server, changed_cfg, &tls);
    const fresh_deadline = changed.next_check_ms;
    server.acme_pause_owner = &changed;
    try std.testing.expect((try server.stageAcmeSchedulerCheckpoint(wire)) == null);
    try std.testing.expectEqual(fresh_deadline, changed.next_check_ms);
    try std.testing.expectEqual(@as(u64, 0), changed.completed_checks);

    // ACME disabled in the successor: the valid piece is dropped.
    server.acme_pause_owner = null;
    try std.testing.expect((try server.stageAcmeSchedulerCheckpoint(wire)) == null);

    // A corrupt frame is refused (the caller abandons the handoff).
    const corrupt = try std.testing.allocator.dupe(u8, wire);
    defer std.testing.allocator.free(corrupt);
    corrupt[corrupt.len - 1] ^= 0x01;
    server.acme_pause_owner = &successor;
    try std.testing.expectError(error.InvalidSnapshot, server.stageAcmeSchedulerCheckpoint(corrupt));
    server.acme_pause_owner = null;
    try std.testing.expectError(error.InvalidSnapshot, server.stageAcmeSchedulerCheckpoint(corrupt));
}

test "UPGRADE continuity gate accepts idle state and refuses every media or companion owner" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const blocker = struct {
        fn get(s: *Server) ?Server.UpgradeContinuityBlocker {
            s.world.lockWrite();
            defer s.world.unlockWrite();
            return s.upgradeContinuityBlockerLocked();
        }
    }.get;

    try std.testing.expect(blocker(&server) == null);

    const drop_tx = try server.session_drop_journal.begin(.{
        .requester = .{ .shard = 0, .slot = 1, .gen = 1 },
        .account = "upgrade-drop",
        .target = .{
            .client = 2,
            .token = @splat(0x61),
            .signon_ms = 10,
            .attachment_id = try sessions_mod.AttachmentId.fromBytes(@as([16]u8, @splat(0x62))),
        },
        .target_nick = "UpgradeDrop",
        .reply = .{ .ordinal = 1 },
        .deadline_ms = 100,
    });
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.session_drop_transaction, blocker(&server).?);
    try server.session_drop_journal.requestAbort(drop_tx, .cancelled);
    try server.session_drop_journal.markResultConsumed(drop_tx);
    try std.testing.expect(server.session_drop_journal.reapIfDone(drop_tx));
    try std.testing.expect(blocker(&server) == null);

    try server.media_rooms.join("#media-gate", "alice", .voice);
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.media_rooms, blocker(&server).?);
    try std.testing.expect(server.media_rooms.leaveAll("#media-gate", "alice"));
    try std.testing.expect(blocker(&server) == null);

    _ = server.media_plane.allocate("#media-gate", "alice") orelse return error.OutOfMemory;
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.media_plane, blocker(&server).?);
    server.media_plane.remove("#media-gate", "alice");
    try std.testing.expect(blocker(&server) == null);

    try server.native_media.register("#media-gate", "alice", .voice, 1234, .{});
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.native_media, blocker(&server).?);
    server.native_media.unregister("#media-gate", "alice");
    try std.testing.expect(blocker(&server) == null);

    server.bridgeRegister("#media-gate", "alice", .native, 1234, &.{});
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.media_bridge, blocker(&server).?);
    server.bridgeUnregister("#media-gate", "alice");
    try std.testing.expect(blocker(&server) == null);

    server.config.webtransport_port = 4433;
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.webtransport_listener, blocker(&server).?);
    server.config.webtransport_port = 0;

    var acme_tls = config_format.Config.Tls{};
    server.acme_reload_tls = &acme_tls;
    try std.testing.expectEqual(Server.UpgradeContinuityBlocker.acme_companion, blocker(&server).?);
    // A worker the upgrade can park (Linux/OpenBSD) is not a blocker: the
    // upgrade quiesces it at a complete-operation boundary before exec.
    if (comptime builtin.os.tag != .windows) {
        var parkable: @import("../acme_renewal.zig").Service = undefined;
        server.acme_pause_owner = &parkable;
        try std.testing.expect(blocker(&server) == null);
        server.acme_pause_owner = null;
        try std.testing.expectEqual(Server.UpgradeContinuityBlocker.acme_companion, blocker(&server).?);
    }
    server.acme_reload_tls = null;
    try std.testing.expect(blocker(&server) == null);

    if (comptime builtin.os.tag == .windows) {
        server.policy_gen_filter = 2;
        try std.testing.expect(blocker(&server) == null);
        server.policy_gen_filter = 1;
        server.memo_durable_dirty = true;
        try std.testing.expect(blocker(&server) == null);
        server.memo_durable_dirty = false;
        try std.testing.expect(server.account_services == null);
        _ = try server.memo.send("alice", "bob", "RAM-only memo", 100);
        try std.testing.expect(blocker(&server) == null);
        _ = server.memo.clear("alice");
        server.challenge_method = .question;
        try std.testing.expect(blocker(&server) == null);
        server.challenge_method = .pow;
        try server.autojoins.add("alice", "#autojoin");
        try std.testing.expect(blocker(&server) == null);
        _ = server.autojoins.remove("alice", "#autojoin") catch unreachable;
        try std.testing.expect(blocker(&server) == null);
    }
}

test "DST GAP-A4 event history reloads across USR2 and a signed id is not duplicated" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    const reference = std.Io.Dir.cwd().readFileAlloc(std.testing.io, "etc/onyx-server.reference.toml", alloc, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.free(reference);
    try std.testing.expect(std.mem.indexOf(u8, reference, "\nevent_history_path = \"/var/lib/onyx-server/event_history.bin\"\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, reference, "# event_history_path =") == null);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const event_path = try rehashTmpPath(alloc, tmp, "event_history.bin");
    defer alloc.free(event_path);

    var local_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xB4)), "gap-a4");
    defer local_identity.deinit();
    var remote_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xB5)), "gap-a4");
    defer remote_identity.deinit();
    const remote_id = remote_identity.shortId();
    const config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .node_id = local_identity.shortId(),
        .server_name = "a4-local.test",
        .node_identity = &local_identity,
        .crypto_io = std.testing.io,
        .event_history_path = event_path,
    };

    const predecessor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();

    var peer_ready = false;
    var peer: s2s_link.S2sLink = undefined;
    defer if (peer_ready) peer.deinit();
    try addTestRelayHomes(predecessor, &peer, remote_id, &.{"a4peer"});
    peer_ready = true;

    var pubkey: [oper_event.pubkey_len]u8 = undefined;
    var signature: [oper_event.sig_len]u8 = undefined;
    var event = oper_event.SignedOperEventV2{
        .category = @backingInt(event_spine.EventCategory.security),
        .severity = @backingInt(event_spine.EventSeverity.warn),
        .origin_node = remote_id,
        .hlc = predecessor.nextMeshHlc(),
        .origin_server = "relay-origin.test",
        .subject = "#a4",
        .message = "peer flood verdict",
    };
    try oper_event.stampOrigin(&event, &remote_identity.sign_kp, &pubkey, &signature);
    const event_id = (try predecessor.admitEventSpineV2(event)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &event_id, &(gapA4HistoryId(predecessor, event.message) orelse return error.TestUnexpectedResult));

    const before_heal = try eventHistoryBytesForTest(alloc, &predecessor.event_history);
    defer alloc.free(before_heal);
    try std.testing.expect((try predecessor.admitEventSpineV2(event)) == null);
    const after_heal = try eventHistoryBytesForTest(alloc, &predecessor.event_history);
    defer alloc.free(after_heal);
    try std.testing.expectEqualSlices(u8, before_heal, after_heal);
    predecessor.saveEventHistory();

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);

    const successor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-gap-a4");
    try std.testing.expect(successor.inherited_event_history_restored);
    try std.testing.expectEqualSlices(u8, &event_id, &(gapA4HistoryId(successor, event.message) orelse return error.TestUnexpectedResult));
    try gapA4ReplayShowsPeer(successor, alloc);

    var successor_peer_ready = false;
    var successor_peer: s2s_link.S2sLink = undefined;
    defer if (successor_peer_ready) successor_peer.deinit();
    try addTestRelayHomes(successor, &successor_peer, remote_id, &.{"a4peer"});
    successor_peer_ready = true;
    const successor_before = try eventHistoryBytesForTest(alloc, &successor.event_history);
    defer alloc.free(successor_before);
    try std.testing.expect((try successor.admitEventSpineV2(event)) == null);
    const successor_after = try eventHistoryBytesForTest(alloc, &successor.event_history);
    defer alloc.free(successor_after);
    try std.testing.expectEqualSlices(u8, successor_before, successor_after);

    var extra_pk: [oper_event.pubkey_len]u8 = undefined;
    var extra_sig: [oper_event.sig_len]u8 = undefined;
    var extra = event;
    extra.hlc = successor.nextMeshHlc();
    extra.message = "second peer event";
    try oper_event.stampOrigin(&extra, &remote_identity.sign_kp, &extra_pk, &extra_sig);
    try std.testing.expect((try successor.admitEventSpineV2(extra)) != null);

    const restarted = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(restarted);
    defer restarted.deinit();
    try std.testing.expect(!restarted.inherited_event_history_restored);
    restarted.start();
    try std.testing.expectEqualSlices(u8, &event_id, &(gapA4HistoryId(restarted, event.message) orelse return error.TestUnexpectedResult));
    try gapA4ReplayShowsPeer(restarted, alloc);

    var restarted_peer_ready = false;
    var restarted_peer: s2s_link.S2sLink = undefined;
    defer if (restarted_peer_ready) restarted_peer.deinit();
    try addTestRelayHomes(restarted, &restarted_peer, remote_id, &.{"a4peer"});
    restarted_peer_ready = true;
    const restarted_before = try eventHistoryBytesForTest(alloc, &restarted.event_history);
    defer alloc.free(restarted_before);
    try std.testing.expect((try restarted.admitEventSpineV2(event)) == null);
    const restarted_after = try eventHistoryBytesForTest(alloc, &restarted.event_history);
    defer alloc.free(restarted_after);
    try std.testing.expectEqualSlices(u8, restarted_before, restarted_after);

    std.debug.print("GAP-A4 branch=reference event history path; boot reload; USR2 keeps the signed id; heal does not duplicate\n", .{});
}

test "DST GAP-A7 listener add or remove refuses UPGRADE with cold restart required" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try rehashTmpPath(alloc, tmp, "listeners.toml");
    defer alloc.free(path);

    const same =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6667
        \\webtransport = 0
        \\
    ;
    const added =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6667
        \\webtransport = 4433
        \\
    ;
    const removed =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6667
        \\webtransport = 0
        \\s2s = 0
        \\
    ;

    var server = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    // The test binds an ephemeral port so it does not collide with a live
    // daemon. The configured listener set is what UPGRADE compares.
    server.config.port = 6667;
    server.config.config_path = path;

    const id = try addTestLocalClient(&server, "a7oper", "a7oper");
    const conn = server.rx().clients.get(id).?;
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_restart});

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "listeners.toml", .data = same });
    try server.handleUpgrade(conn);
    try std.testing.expect(server.reactors[0].deferred_upgrade != null);
    const queued = try copyTestSendQ(alloc, conn);
    defer alloc.free(queued);
    try std.testing.expect(std.mem.indexOf(u8, queued, "cold restart required") == null);
    server.reactors[0].deferred_upgrade = null;
    resetTestSendQ(conn);

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "listeners.toml", .data = added });
    try server.handleUpgrade(conn);
    try std.testing.expect(server.reactors[0].deferred_upgrade == null);
    const add_notice = try copyTestSendQ(alloc, conn);
    defer alloc.free(add_notice);
    try std.testing.expect(std.mem.indexOf(u8, add_notice, "cold restart required") != null);
    resetTestSendQ(conn);

    server.config.webtransport_port = 4433;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "listeners.toml", .data = removed });
    try server.handleUpgrade(conn);
    try std.testing.expect(server.reactors[0].deferred_upgrade == null);
    const remove_notice = try copyTestSendQ(alloc, conn);
    defer alloc.free(remove_notice);
    try std.testing.expect(std.mem.indexOf(u8, remove_notice, "cold restart required") != null);
    resetTestSendQ(conn);

    // An unchanged non-zero WebTransport port is not an add or a removal.
    // This command must still queue; the later continuity inventory is separate.
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "listeners.toml", .data = added });
    try server.handleUpgrade(conn);
    try std.testing.expect(server.reactors[0].deferred_upgrade != null);
    server.reactors[0].deferred_upgrade = null;
    std.debug.print("GAP-A7 branch=refuse cold restart required before UPGRADE; unchanged listeners still queue\n", .{});
}

test "M10 UPGRADE PLAN accounts every attachment, never claims seamless, and queues nothing" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try rehashTmpPath(alloc, tmp, "plan.toml");
    defer alloc.free(path);

    var server = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    server.config.port = 6667;

    const oper_id = try addTestLocalClient(&server, "m10oper", "m10oper");
    const conn = server.rx().clients.get(oper_id).?;
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_restart});
    _ = try addTestLocalClient(&server, "m10user", null);
    _ = try addTestLocalClient(&server, "m10acct", "m10acct");

    const plan = try irc_line.parseLine("UPGRADE PLAN");
    try server.handleUpgradeCommand(conn, plan.paramSlice());
    try std.testing.expect(server.reactors[0].deferred_upgrade == null);
    const first = try copyTestSendQ(alloc, conn);
    defer alloc.free(first);
    try std.testing.expect(std.mem.indexOf(u8, first, "UPGRADE PLAN: total=3 carry=0 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, first, "target=unproven") != null);
    try std.testing.expect(std.mem.indexOf(u8, first, "verdict=seamless") == null);
    try std.testing.expect(std.mem.indexOf(u8, first, maintenance_plan.blockerName(.target_probe_unproven)) != null);
    try std.testing.expect(std.mem.indexOf(u8, first, "nothing queued") != null);
    resetTestSendQ(conn);

    // A listener change on disk is a hard preflight blocker: verdict=blocked.
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "plan.toml", .data = "[node]\nid = 1\n[listen]\nirc = 6668\n" });
    server.config.config_path = path;
    try server.handleUpgradeCommand(conn, plan.paramSlice());
    try std.testing.expect(server.reactors[0].deferred_upgrade == null);
    const blocked = try copyTestSendQ(alloc, conn);
    defer alloc.free(blocked);
    try std.testing.expect(std.mem.indexOf(u8, blocked, "verdict=blocked") != null);
    try std.testing.expect(std.mem.indexOf(u8, blocked, maintenance_plan.blockerName(.listener_change)) != null);
    resetTestSendQ(conn);

    // Every continuity blocker has a plan twin (checked at compile time) and
    // surfaces by name.
    try std.testing.expectEqual(maintenance_plan.Blocker.media_recording, LinuxServer.upgradePlanContinuityBlocker(.media_recording));

    // (g) Several continuity blockers at once: the plan lists every one, in
    // inventory order, while UPGRADE still refuses with the first.
    server.config.config_path = null;
    server.reactors[0].retained_fabric_count = 1;
    server.relay_v2_deferred_len = 1;
    defer server.reactors[0].retained_fabric_count = 0;
    defer server.relay_v2_deferred_len = 0;
    try std.testing.expectEqual(LinuxServer.UpgradeContinuityBlocker.pending_fabric_output, server.upgradeContinuityBlockerLocked().?);
    const scan = server.upgradeContinuityBlockersLocked();
    try std.testing.expectEqual(@as(usize, 2), scan.ordered().len);
    try std.testing.expectEqual(LinuxServer.UpgradeContinuityBlocker.pending_fabric_output, scan.ordered()[0]);
    try std.testing.expectEqual(LinuxServer.UpgradeContinuityBlocker.relay_v2_deferred, scan.ordered()[1]);
    try server.handleUpgradeCommand(conn, plan.paramSlice());
    try std.testing.expect(server.reactors[0].deferred_upgrade == null);
    const multi = try copyTestSendQ(alloc, conn);
    defer alloc.free(multi);
    const fabric_at = std.mem.indexOf(u8, multi, maintenance_plan.blockerName(.pending_fabric_output)).?;
    const relay_at = std.mem.indexOf(u8, multi, maintenance_plan.blockerName(.relay_v2_deferred)).?;
    try std.testing.expect(fabric_at < relay_at);
    try std.testing.expect(std.mem.indexOf(u8, multi, maintenance_plan.blockerName(.target_probe_unproven)) != null);
    try std.testing.expect(std.mem.indexOf(u8, multi, "verdict=seamless") == null);
    resetTestSendQ(conn);
    std.debug.print("M10 branch=UPGRADE PLAN total=3 carry=0 target=unproven, listener change blocks, nothing queued\n", .{});
}

test "M10 seal-time upgrade reconcile refuses a sealed relation that disagrees with the pre-seal inventory" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    // The inventory covers every occupied slot exactly once.
    const a = try addTestLocalClient(&server, "m10seal_a", null);
    const b = try addTestLocalClient(&server, "m10seal_b", null);
    const inventory = try server.upgradeSealInventory();
    defer alloc.free(inventory);
    try std.testing.expectEqual(@as(usize, 2), inventory.len);
    var saw_a = false;
    var saw_b = false;
    for (inventory) |row| {
        if (row.old_client == monitorIdFromClient(a)) saw_a = true;
        if (row.old_client == monitorIdFromClient(b)) saw_b = true;
    }
    try std.testing.expect(saw_a and saw_b);

    const rows = [_]maintenance_plan.AttachmentRow{
        .{ .old_client = 7, .role = .client, .transport = .tls, .registered = true, .resumable = false, .helix_carriable = true },
        .{ .old_client = 9, .role = .canonical_mesh, .transport = .s2s, .registered = true, .resumable = false, .helix_carriable = true },
        .{ .old_client = 11, .role = .unregistered, .transport = .s2s, .registered = false, .resumable = false, .helix_carriable = false, .carry_gap = .non_canonical_mesh_owner },
    };
    const Case = struct { entries: []const physical_connection_relation.Entry, fds: usize, err: ?anyerror };
    const cases = [_]Case{
        // Exact: the successful seal reconciles.
        .{ .entries = &.{ .{ .old_client = 7, .fd_index = 0, .role = .client }, .{ .old_client = 9, .fd_index = 1, .role = .canonical_mesh } }, .fds = 2, .err = null },
        // A carried attachment missing from the relation.
        .{ .entries = &.{.{ .old_client = 7, .fd_index = 0, .role = .client }}, .fds = 2, .err = error.MissingFromRelation },
        // A sealed row nobody planned to carry (the non-canonical link).
        .{ .entries = &.{ .{ .old_client = 7, .fd_index = 0, .role = .client }, .{ .old_client = 9, .fd_index = 1, .role = .canonical_mesh }, .{ .old_client = 11, .fd_index = 2, .role = .canonical_mesh } }, .fds = 3, .err = error.ExtraRelationRow },
        // Roles swapped.
        .{ .entries = &.{ .{ .old_client = 7, .fd_index = 0, .role = .canonical_mesh }, .{ .old_client = 9, .fd_index = 1, .role = .client } }, .fds = 2, .err = error.RoleMismatch },
    };
    for (cases) |case| {
        const wire = try physical_connection_relation.encode(alloc, case.entries, helix_live.max_inherited_state_fds);
        defer alloc.free(wire);
        const pieces = [_]helix_live.StatePiece{.{ .kind = .physical_connection_relation, .bytes = wire }};
        if (case.err) |expected| {
            try std.testing.expectError(expected, server.reconcileUpgradeSeal(&rows, &pieces, case.fds));
        } else try server.reconcileUpgradeSeal(&rows, &pieces, case.fds);
    }
    // No relation at all, or two, fails closed.
    try std.testing.expectError(error.InvalidInheritedHandoff, server.reconcileUpgradeSeal(&rows, &.{}, 2));
    // Allocation failure anywhere in the reconcile is an error, never a pass.
    const exact_wire = try physical_connection_relation.encode(alloc, cases[0].entries, helix_live.max_inherited_state_fds);
    defer alloc.free(exact_wire);
    const exact_pieces = [_]helix_live.StatePiece{.{ .kind = .physical_connection_relation, .bytes = exact_wire }};
    const saved = server.allocator;
    defer server.allocator = saved;
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(saved, .{ .fail_index = fail_index });
        server.allocator = failing.allocator();
        const result = server.reconcileUpgradeSeal(&rows, &exact_pieces, 2);
        server.allocator = saved;
        if (failing.has_induced_failure) {
            try std.testing.expectError(error.OutOfMemory, result);
        } else {
            try result;
            break;
        }
    }
    std.debug.print("M10 branch=seal-time reconcile exact ok; missing, extra, role mismatch, absent relation and OOM refuse\n", .{});
}

test "DST GAP-P2 channel slowmode gap survives USR2 with oper and voice exemptions" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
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
    var sim = reactor_mod.SimReactor.init(1_000_000);
    server.reactor = sim.reactor();

    const founder_id = try addTestLocalClient(server, "Founder", "founder");
    const member_id = try addTestLocalClient(server, "Member", "member");
    const voiced_id = try addTestLocalClient(server, "Voiced", "voiced");
    const oper_id = try addTestLocalClient(server, "Oper", "oper");
    const ear_id = try addTestLocalClient(server, "Ear", "ear");
    const founder = server.connFor(founder_id).?;
    const member = server.connFor(member_id).?;
    const voiced = server.connFor(voiced_id).?;
    const oper = server.connFor(oper_id).?;
    const ear = server.connFor(ear_id).?;
    founder.ircx = true;
    oper.session.is_oper = true;

    _ = try server.world.join("#slow", worldIdFromClient(founder_id));
    _ = try server.world.join("#slow", worldIdFromClient(member_id));
    _ = try server.world.join("#slow", worldIdFromClient(voiced_id));
    _ = try server.world.join("#slow", worldIdFromClient(oper_id));
    _ = try server.world.join("#slow", worldIdFromClient(ear_id));
    _ = try server.world.setMemberMode("#slow", worldIdFromClient(voiced_id), .voice, true);

    const channel = ircx_prop_store.Entity{ .kind = .channel, .id = "#slow" };

    var bad_text = try irc_line.parseLine("PROP #slow SLOWMODE :nope");
    try server.handleProp(founder_id, founder, &bad_text);
    try expectContains(founder.send_buf[0..founder.send_len], "Invalid property value");
    resetTestSendQ(founder);
    var bad_range = try irc_line.parseLine("PROP #slow SLOWMODE :86401");
    try server.handleProp(founder_id, founder, &bad_range);
    try expectContains(founder.send_buf[0..founder.send_len], "Invalid property value");
    resetTestSendQ(founder);
    var bad_voice = try irc_line.parseLine("PROP #slow SLOWVOICE :2");
    try server.handleProp(founder_id, founder, &bad_voice);
    try expectContains(founder.send_buf[0..founder.send_len], "Invalid property value");
    resetTestSendQ(founder);
    try std.testing.expectError(error.PropMissing, server.props.getProp(channel, "SLOWMODE"));

    var set_gap = try irc_line.parseLine("PROP #slow SLOWMODE :2");
    try server.handleProp(founder_id, founder, &set_gap);
    try std.testing.expectEqualStrings("2", (try server.props.getProp(channel, "SLOWMODE")).value);
    try std.testing.expectEqualStrings("Founder", (try server.props.getProp(channel, "SLOWMODE")).owner);

    resetTestSendQ(member);
    var steal = try irc_line.parseLine("PROP #slow SLOWMODE :9");
    try server.handleProp(member_id, member, &steal);
    try expectContains(member.send_buf[0..member.send_len], "Insufficient access");
    try std.testing.expectEqualStrings("2", (try server.props.getProp(channel, "SLOWMODE")).value);
    resetTestSendQ(member);

    resetTestSendQ(ear);
    try gapP2Say(server, member_id, member, "PRIVMSG", "m1");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :m1");
    resetTestSendQ(member);
    resetTestSendQ(ear);
    try gapP2Say(server, member_id, member, "PRIVMSG", "m2");
    try expectContains(member.send_buf[0..member.send_len], "slowmode");
    try std.testing.expect(std.mem.indexOf(u8, ear.send_buf[0..ear.send_len], "PRIVMSG #slow :m2") == null);
    resetTestSendQ(member);
    resetTestSendQ(ear);
    try gapP2Say(server, member_id, member, "NOTICE", "n1");
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], "404") == null);
    try std.testing.expect(std.mem.indexOf(u8, ear.send_buf[0..ear.send_len], "NOTICE #slow :n1") == null);

    sim.advance(2_000);
    resetTestSendQ(ear);
    try gapP2Say(server, member_id, member, "PRIVMSG", "m3");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :m3");

    resetTestSendQ(ear);
    try gapP2Say(server, oper_id, oper, "PRIVMSG", "o1");
    try gapP2Say(server, oper_id, oper, "PRIVMSG", "o2");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :o1");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :o2");
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "slowmode") == null);

    resetTestSendQ(ear);
    try gapP2Say(server, voiced_id, voiced, "PRIVMSG", "v1");
    try gapP2Say(server, voiced_id, voiced, "PRIVMSG", "v2");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :v1");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :v2");

    resetTestSendQ(founder);
    var voice_off = try irc_line.parseLine("PROP #slow SLOWVOICE :0");
    try server.handleProp(founder_id, founder, &voice_off);
    try std.testing.expectEqualStrings("0", (try server.props.getProp(channel, "SLOWVOICE")).value);

    resetTestSendQ(voiced);
    resetTestSendQ(ear);
    try gapP2Say(server, voiced_id, voiced, "PRIVMSG", "v3");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :v3");
    resetTestSendQ(voiced);
    resetTestSendQ(ear);
    try gapP2Say(server, voiced_id, voiced, "PRIVMSG", "v4");
    try expectContains(voiced.send_buf[0..voiced.send_len], "slowmode");
    try std.testing.expect(std.mem.indexOf(u8, ear.send_buf[0..ear.send_len], "PRIVMSG #slow :v4") == null);

    resetTestSendQ(founder);
    resetTestSendQ(ear);
    try gapP2Say(server, founder_id, founder, "PRIVMSG", "f1");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :f1");
    resetTestSendQ(founder);
    resetTestSendQ(ear);
    try gapP2Say(server, founder_id, founder, "PRIVMSG", "f2");
    try expectContains(founder.send_buf[0..founder.send_len], "slowmode");

    resetTestSendQ(oper);
    resetTestSendQ(ear);
    try gapP2Say(server, oper_id, oper, "PRIVMSG", "o3");
    try gapP2Say(server, oper_id, oper, "PRIVMSG", "o4");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :o3");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :o4");
    try std.testing.expect(std.mem.indexOf(u8, oper.send_buf[0..oper.send_len], "slowmode") == null);

    sim.advance(2_000);
    try server.setChannelSlowmode("#slow", null);
    try std.testing.expectError(error.PropMissing, server.props.getProp(channel, "SLOWMODE"));
    resetTestSendQ(member);
    resetTestSendQ(ear);
    try gapP2Say(server, member_id, member, "PRIVMSG", "m4");
    try gapP2Say(server, member_id, member, "PRIVMSG", "m5");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :m4");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :m5");
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], "slowmode") == null);

    try std.testing.expectError(error.InvalidChannel, server.setChannelSlowmode("Member", 2));
    try std.testing.expectError(error.InvalidGap, server.setChannelSlowmode("#slow", 24 * 60 * 60 + 1));
    try server.setChannelSlowmode("#slow", 2);
    try std.testing.expectEqualStrings("2", (try server.props.getProp(channel, "SLOWMODE")).value);
    try std.testing.expectEqualStrings("raid-shield", (try server.props.getProp(channel, "SLOWMODE")).owner);

    sim.advance(2_000);
    resetTestSendQ(member);
    resetTestSendQ(ear);
    try gapP2Say(server, member_id, member, "PRIVMSG", "m6");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #slow :m6");
    resetTestSendQ(member);
    resetTestSendQ(ear);
    try gapP2Say(server, member_id, member, "PRIVMSG", "m7");
    try expectContains(member.send_buf[0..member.send_len], "slowmode");

    // The world checkpoint resolves members by a live fd. These fixtures use
    // fd -1, so they cannot ride that image. The SLOWMODE prop is a separate
    // checkpoint and must still be there after they leave.
    try server.world.part("#slow", worldIdFromClient(founder_id));
    try server.world.part("#slow", worldIdFromClient(member_id));
    try server.world.part("#slow", worldIdFromClient(voiced_id));
    try server.world.part("#slow", worldIdFromClient(oper_id));
    try server.world.part("#slow", worldIdFromClient(ear_id));

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(server, &pieces, &blobs);

    const successor = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    server_mod.current_reactor = null;
    _ = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-gap-p2");
    server_mod.current_reactor = &successor.reactors[0];
    var sim_after = reactor_mod.SimReactor.init(5_000_000);
    successor.reactor = sim_after.reactor();

    try std.testing.expectEqual(@as(usize, 0), successor.slowmode_last.count());
    try std.testing.expectEqualStrings("2", (try successor.props.getProp(channel, "SLOWMODE")).value);
    try std.testing.expectEqualStrings("raid-shield", (try successor.props.getProp(channel, "SLOWMODE")).owner);
    try std.testing.expectEqualStrings("0", (try successor.props.getProp(channel, "SLOWVOICE")).value);

    const later_id = try addTestLocalClient(successor, "Later", null);
    const later_voice_id = try addTestLocalClient(successor, "LaterV", null);
    const later_oper_id = try addTestLocalClient(successor, "LaterO", null);
    const later_ear_id = try addTestLocalClient(successor, "LaterE", null);
    const later = successor.connFor(later_id).?;
    const later_voice = successor.connFor(later_voice_id).?;
    const later_oper = successor.connFor(later_oper_id).?;
    const later_ear = successor.connFor(later_ear_id).?;
    later_oper.session.is_oper = true;
    _ = try successor.world.join("#slow", worldIdFromClient(later_id));
    _ = try successor.world.join("#slow", worldIdFromClient(later_voice_id));
    _ = try successor.world.join("#slow", worldIdFromClient(later_oper_id));
    _ = try successor.world.join("#slow", worldIdFromClient(later_ear_id));
    _ = try successor.world.setMemberMode("#slow", worldIdFromClient(later_voice_id), .voice, true);

    resetTestSendQ(later_ear);
    try gapP2Say(successor, later_id, later, "PRIVMSG", "s1");
    try expectContains(later_ear.send_buf[0..later_ear.send_len], "PRIVMSG #slow :s1");
    resetTestSendQ(later);
    resetTestSendQ(later_ear);
    try gapP2Say(successor, later_id, later, "PRIVMSG", "s2");
    try expectContains(later.send_buf[0..later.send_len], "slowmode");
    try std.testing.expect(std.mem.indexOf(u8, later_ear.send_buf[0..later_ear.send_len], "PRIVMSG #slow :s2") == null);

    resetTestSendQ(later_voice);
    resetTestSendQ(later_ear);
    try gapP2Say(successor, later_voice_id, later_voice, "PRIVMSG", "sv1");
    try expectContains(later_ear.send_buf[0..later_ear.send_len], "PRIVMSG #slow :sv1");
    resetTestSendQ(later_voice);
    resetTestSendQ(later_ear);
    try gapP2Say(successor, later_voice_id, later_voice, "PRIVMSG", "sv2");
    try expectContains(later_voice.send_buf[0..later_voice.send_len], "slowmode");

    resetTestSendQ(later_oper);
    resetTestSendQ(later_ear);
    try gapP2Say(successor, later_oper_id, later_oper, "PRIVMSG", "so1");
    try gapP2Say(successor, later_oper_id, later_oper, "PRIVMSG", "so2");
    try expectContains(later_ear.send_buf[0..later_ear.send_len], "PRIVMSG #slow :so1");
    try expectContains(later_ear.send_buf[0..later_ear.send_len], "PRIVMSG #slow :so2");
    try std.testing.expect(std.mem.indexOf(u8, later_oper.send_buf[0..later_oper.send_len], "slowmode") == null);

    try successor.setChannelSlowmode("#slow", null);
    try std.testing.expectError(error.PropMissing, successor.props.getProp(channel, "SLOWMODE"));
    sim_after.advance(2_000);
    resetTestSendQ(later);
    resetTestSendQ(later_ear);
    try gapP2Say(successor, later_id, later, "PRIVMSG", "s3");
    try gapP2Say(successor, later_id, later, "PRIVMSG", "s4");
    try expectContains(later_ear.send_buf[0..later_ear.send_len], "PRIVMSG #slow :s3");
    try expectContains(later_ear.send_buf[0..later_ear.send_len], "PRIVMSG #slow :s4");

    std.debug.print("GAP-P2 branch=PROP SLOWMODE gap; oper exempt; SLOWVOICE gates voice; raid set and clear; configured gap restored by property checkpoint; in-window timer starts empty after adopt\n", .{});
}

test "DST GAP-P4 channel retention TTL deletes history search ids and memo copies" {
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
    var sim = reactor_mod.SimReactor.init(5_000_000);
    server.reactor = sim.reactor();

    const founder_id = try addTestLocalClient(server, "Founder", "founder");
    const member_id = try addTestLocalClient(server, "Member", "member");
    const founder = server.connFor(founder_id).?;
    const member = server.connFor(member_id).?;
    founder.ircx = true;
    member.ircx = true;
    founder.session.addCap(.message_tags);

    _ = try server.world.join("#retain", worldIdFromClient(founder_id));
    _ = try server.world.join("#secret", worldIdFromClient(founder_id));
    _ = try server.world.join("#plain", worldIdFromClient(founder_id));
    _ = try server.world.join("#eph", worldIdFromClient(founder_id));
    _ = try server.world.join("#retain", worldIdFromClient(member_id));

    const retain = ircx_prop_store.Entity{ .kind = .channel, .id = "#retain" };
    const secret = ircx_prop_store.Entity{ .kind = .channel, .id = "#secret" };

    var bad_text = try irc_line.parseLine("PROP #retain RETAIN :nope");
    try server.handleProp(founder_id, founder, &bad_text);
    try expectContains(founder.send_buf[0..founder.send_len], "Invalid property value");
    resetTestSendQ(founder);
    var bad_low = try irc_line.parseLine("PROP #retain RETAIN :59");
    try server.handleProp(founder_id, founder, &bad_low);
    try expectContains(founder.send_buf[0..founder.send_len], "Invalid property value");
    resetTestSendQ(founder);
    var bad_high = try irc_line.parseLine("PROP #retain RETAIN :2592001");
    try server.handleProp(founder_id, founder, &bad_high);
    try expectContains(founder.send_buf[0..founder.send_len], "Invalid property value");
    resetTestSendQ(founder);
    try std.testing.expectError(error.PropMissing, server.props.getProp(retain, "RETAIN"));

    var steal = try irc_line.parseLine("PROP #retain RETAIN :60");
    try server.handleProp(member_id, member, &steal);
    try expectContains(member.send_buf[0..member.send_len], "Insufficient access");
    try std.testing.expectError(error.PropMissing, server.props.getProp(retain, "RETAIN"));

    var set_retain = try irc_line.parseLine("PROP #retain RETAIN :60");
    try server.handleProp(founder_id, founder, &set_retain);
    try std.testing.expectEqualStrings("60", (try server.props.getProp(retain, "RETAIN")).value);
    var set_secret = try irc_line.parseLine("PROP #secret RETAIN :60");
    try server.handleProp(founder_id, founder, &set_secret);
    try std.testing.expectEqualStrings("60", (try server.props.getProp(secret, "RETAIN")).value);
    var set_eph = try irc_line.parseLine("PROP #eph EPHEMERAL :60");
    try server.handleProp(founder_id, founder, &set_eph);
    var set_policy = try irc_line.parseLine("PROP #secret encryption-policy :required");
    try server.handleProp(founder_id, founder, &set_policy);
    try std.testing.expectEqual(e2ee_policy.Policy.required, server.channelEncryptionPolicy("#secret"));

    resetTestSendQ(founder);
    try gapP4Send(server, founder_id, founder, "PRIVMSG #secret :not-ciphertext");
    try expectContains(founder.send_buf[0..founder.send_len], "E2EE_REQUIRED");
    try std.testing.expectEqual(@as(usize, 0), try server.history.storedCount("#secret"));

    var first_raw: [33]u8 = @splat(0);
    first_raw[0] = 1;
    var first_body_buf: [96]u8 = undefined;
    const first_body = gapP4RoomBody(&first_raw, &first_body_buf);
    try std.testing.expect(e2ee_policy.isCanonicalRoomEnvelope(first_body));
    var first_line_buf: [160]u8 = undefined;
    const first_line = try std.fmt.bufPrint(&first_line_buf, "@+onyx/e2ee=mls PRIVMSG #secret :{s}", .{first_body});

    try gapP4Send(server, founder_id, founder, "PRIVMSG #retain :p4expireword");
    try gapP4Send(server, founder_id, founder, "PRIVMSG #plain :p4stayword");
    try gapP4Send(server, founder_id, founder, "PRIVMSG #eph :p4ephword");
    resetTestSendQ(founder);
    try gapP4Send(server, founder_id, founder, first_line);
    try std.testing.expect(std.mem.indexOf(u8, founder.send_buf[0..founder.send_len], "E2EE_REQUIRED") == null);

    var plain_id_buf: [64]u8 = undefined;
    var cipher_id_buf: [64]u8 = undefined;
    const plain_row = try gapP4Newest(server, "#retain", &plain_id_buf);
    const cipher_row = try gapP4Newest(server, "#secret", &cipher_id_buf);
    const plain_id = plain_row.id;
    const cipher_id = cipher_row.id;
    try std.testing.expectEqualStrings("p4expireword", plain_row.text);
    try std.testing.expectEqualStrings(first_body, cipher_row.text);
    try std.testing.expect(gapP4SearchHas(&server.search_index, "p4expireword", plain_id));
    try std.testing.expect(!gapP4BodyIndexed(&server.search_index, first_body, cipher_id));

    _ = try server.storeOfflineMemo("p4box", "Founder", "p4expireword", 1);
    _ = try server.storeOfflineMemo("p4box", "Founder", first_body, 1);
    _ = try server.storeOfflineMemo("p4box", "Founder", "independent-note", 1);
    _ = try server.storeOfflineMemo("p4box", "Founder", "plaintext-the-daemon-never-saw", 1);
    _ = try server.storeOfflineMemo("p4other", "Founder", "p4expireword", 1);
    try std.testing.expectEqual(@as(usize, 4), server.memo.count("p4box"));
    try std.testing.expectEqual(@as(usize, 1), server.memo.count("p4other"));

    server.expireRetainedHistory();
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#retain"));
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#secret"));
    try std.testing.expectEqual(@as(usize, 4), server.memo.count("p4box"));

    sim.advance(60_000);
    server.expireRetainedHistory();
    try std.testing.expectEqual(@as(usize, 0), try server.history.storedCount("#retain"));
    try std.testing.expectEqual(@as(usize, 0), try server.history.storedCount("#secret"));
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#plain"));
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#eph"));
    try std.testing.expect(server.history.timestampOf("#retain", plain_id) == null);
    try std.testing.expect(server.history.timestampOf("#secret", cipher_id) == null);
    try std.testing.expectEqual(@as(usize, 0), server.search_index.find("p4expireword").len);
    try std.testing.expect(server.search_index.find("p4stayword").len != 0);
    try std.testing.expect(server.search_index.find("p4ephword").len != 0);
    try std.testing.expectEqual(@as(usize, 0), server.memo.count("p4other"));
    const kept = server.memo.pending("p4box");
    try std.testing.expectEqual(@as(usize, 2), kept.len);
    var saw_note = false;
    var saw_unknown = false;
    for (kept) |memo| {
        try std.testing.expect(!std.mem.eql(u8, memo.text, "p4expireword"));
        try std.testing.expect(!std.mem.startsWith(u8, memo.text, e2ee_policy.room_envelope_prefix));
        if (std.mem.eql(u8, memo.text, "independent-note")) saw_note = true;
        if (std.mem.eql(u8, memo.text, "plaintext-the-daemon-never-saw")) saw_unknown = true;
    }
    try std.testing.expect(saw_note and saw_unknown);
    const history_wire = try server.history.encodeCheckpoint(alloc);
    defer alloc.free(history_wire);

    try gapP4Send(server, founder_id, founder, "PRIVMSG #retain :p4keeperword");
    var second_raw: [33]u8 = @splat(0);
    second_raw[0] = 1;
    second_raw[10] = 7;
    var second_body_buf: [96]u8 = undefined;
    const second_body = gapP4RoomBody(&second_raw, &second_body_buf);
    try std.testing.expect(e2ee_policy.isCanonicalRoomEnvelope(second_body));
    try std.testing.expect(!std.mem.eql(u8, first_body, second_body));
    var second_line_buf: [160]u8 = undefined;
    const second_line = try std.fmt.bufPrint(&second_line_buf, "@+onyx/e2ee=mls PRIVMSG #secret :{s}", .{second_body});
    try gapP4Send(server, founder_id, founder, second_line);
    server.expireRetainedHistory();
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#retain"));
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#secret"));
    try std.testing.expect(server.search_index.find("p4keeperword").len != 0);
    var keeper_cipher_buf: [64]u8 = undefined;
    const keeper_cipher = try gapP4Newest(server, "#secret", &keeper_cipher_buf);
    try std.testing.expectEqualStrings(second_body, keeper_cipher.text);
    try std.testing.expect(!gapP4BodyIndexed(&server.search_index, second_body, keeper_cipher.id));

    var clear_retain = try irc_line.parseLine("PROP #retain RETAIN :0");
    try server.handleProp(founder_id, founder, &clear_retain);
    try std.testing.expectEqualStrings("0", (try server.props.getProp(retain, "RETAIN")).value);
    var clear_secret = try irc_line.parseLine("PROP #secret RETAIN :0");
    try server.handleProp(founder_id, founder, &clear_secret);
    sim.advance(60_000);
    server.expireRetainedHistory();
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#retain"));
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#secret"));
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#plain"));
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#eph"));
    try std.testing.expect(server.search_index.find("p4keeperword").len != 0);

    var drop_retain = try irc_line.parseLine("PROP #retain RETAIN :");
    try server.handleProp(founder_id, founder, &drop_retain);
    try std.testing.expectError(error.PropMissing, server.props.getProp(retain, "RETAIN"));
    server.expireRetainedHistory();
    try std.testing.expectEqual(@as(usize, 1), try server.history.storedCount("#retain"));

    std.debug.print("GAP-P4 branch=PROP RETAIN ttl; expiry deletes the lotus row, search id, and memo copies; ciphertext expires without plaintext\n", .{});
}

test "DST GAP-O6 raid shield correlates peers and relaxes slowmode" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x06)), "o6.test");
    defer ident.deinit();
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
        .server_name = "o6.test",
        .node_identity = &ident,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    var sim = reactor_mod.SimReactor.init(5_000_000);
    server.reactor = sim.reactor();

    const popular_nicks = [_][]const u8{ "o6p0", "o6p1", "o6p2", "o6p3", "o6p4", "o6p5" };
    const noted_before = server.raid_shield.noted;
    var popular_ids: [popular_nicks.len]client_model.ClientId = undefined;
    for (popular_nicks, 0..) |nick, index| {
        popular_ids[index] = try addTestLocalClient(server, nick, null);
    }
    for (popular_ids) |id| {
        try gapO6Join(server, id, server.connFor(id).?, "#popular");
    }
    try std.testing.expect(server.raid_shield.noted >= noted_before + popular_nicks.len);
    try std.testing.expect(server.raid_shield.joins.estimate("#popular") >= popular_nicks.len);
    server.onTimerTick();
    const popular = ircx_prop_store.Entity{ .kind = .channel, .id = "#popular" };
    try std.testing.expectError(error.PropMissing, server.props.getProp(popular, "SLOWMODE"));
    try std.testing.expectEqual(@as(usize, 0), gapO6FloodVerdicts(server, "raid shield"));

    gapO6Remote(server, "#trickle", "peer-a.test", "ta");
    gapO6Remote(server, "#trickle", "peer-b.test", "tb");
    gapO6Remote(server, "#trickle", "peer-c.test", "tc");
    server.onTimerTick();
    const trickle = ircx_prop_store.Entity{ .kind = .channel, .id = "#trickle" };
    try std.testing.expectError(error.PropMissing, server.props.getProp(trickle, "SLOWMODE"));

    const founder = try addTestLocalClient(server, "o6found", null);
    try gapO6Join(server, founder, server.connFor(founder).?, "#raid");

    var batch = [_]O6Remote{
        .{ .kind = .joined, .nick = "batch1", .channel = "#raid", .host = "peer-a.test" },
        .{ .kind = .joined, .nick = "batch2", .channel = "#raid", .host = "peer-a.test" },
    };
    server.emitNetjoinRun("#raid", "peer-a.test", &batch);
    const raid_peers = [_][]const u8{ "peer-a.test", "peer-b.test", "peer-c.test" };
    const raid_nicks = [_][]const u8{ "ra1", "ra2", "rb1", "rb2", "rc1", "rc2" };
    for (raid_nicks, 0..) |nick, index| {
        gapO6Remote(server, "#raid", raid_peers[index / 2], nick);
    }
    server.onTimerTick();
    const raid = ircx_prop_store.Entity{ .kind = .channel, .id = "#raid" };
    const engaged = try server.props.getProp(raid, "SLOWMODE");
    try std.testing.expectEqualStrings("10", engaged.value);
    try std.testing.expectEqualStrings("raid-shield", engaged.owner);
    try std.testing.expectEqual(@as(usize, 1), gapO6FloodVerdicts(server, "#raid"));

    const late = try addTestLocalClient(server, "o6late", null);
    try gapO6Join(server, late, server.connFor(late).?, "#raid");
    try std.testing.expect(server.world.isMember("#raid", worldIdFromClient(late)));
    server.onTimerTick();
    try std.testing.expectEqual(@as(usize, 1), gapO6FloodVerdicts(server, "#raid"));
    try std.testing.expectEqualStrings("10", (try server.props.getProp(raid, "SLOWMODE")).value);

    sim.advance(raid_shield.relax_after_ms);
    server.onTimerTick();
    try std.testing.expectError(error.PropMissing, server.props.getProp(raid, "SLOWMODE"));
    try std.testing.expectEqual(@as(usize, 1), gapO6FloodVerdicts(server, "#raid"));
    try std.testing.expectError(error.PropMissing, server.props.getProp(popular, "SLOWMODE"));

    var extra: usize = 0;
    while (extra < raid_shield.max_channels + 40) : (extra += 1) {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "#s{d}", .{extra});
        server.noteRaidJoin(name, "peer-a.test");
    }
    var origin_i: usize = 0;
    while (origin_i < 80) : (origin_i += 1) {
        var origin_buf: [32]u8 = undefined;
        const origin = try std.fmt.bufPrint(&origin_buf, "scale-peer-{d}", .{origin_i});
        server.noteRaidJoin("#scale", origin);
    }
    try std.testing.expect(server.raid_shield.channelCount() <= raid_shield.max_channels);
    try std.testing.expectEqual(raid_shield.sketch_width * raid_shield.sketch_depth, server.raid_shield.sketchCells());
    try std.testing.expectEqual(raid_shield.hottest_capacity, server.raid_shield.hottest.capacity());

    const tail = try addTestLocalClient(server, "o6tail", null);
    try gapO6Join(server, tail, server.connFor(tail).?, "#tail");
    try std.testing.expect(server.world.isMember("#tail", worldIdFromClient(tail)));

    std.debug.print("GAP-O6 branch=reactor 0 correlates peer joins; one signed flood verdict; slowmode engages and relaxes; one origin does not trip\n", .{});
}

test "UPGRADE mandatory restored EventHistory and webhook store skip stale disk reload at start" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const event_path = try rehashTmpPath(alloc, tmp, "event-history.snapshot");
    defer alloc.free(event_path);
    const webhook_path = try rehashTmpPath(alloc, tmp, "webhooks.tsv");
    defer alloc.free(webhook_path);

    var disk_events = event_history_mod.EventHistory(512){};
    disk_events.record(1, 1, 1, "disk.node", "stale disk event");
    var event_writer = std.Io.Writer.Allocating.init(alloc);
    defer event_writer.deinit();
    try disk_events.serializeInto(&event_writer.writer);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "event-history.snapshot",
        .data = event_writer.written(),
    });

    var disk_webhooks = webhook_mod.WebhookStore.init();
    _ = try disk_webhooks.create(
        "#disk",
        "stale disk hook",
        "disk",
        1,
        1,
        .{ .per_min = 60, .burst = 10 },
        @splat(0x91),
        @splat(0x92),
    );
    var webhook_text: std.ArrayList(u8) = .empty;
    defer webhook_text.deinit(alloc);
    try disk_webhooks.serialize(alloc, &webhook_text);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "webhooks.tsv",
        .data = webhook_text.items,
    });

    var server = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
        .event_history_path = event_path,
        .webhook_enabled = true,
        .webhook_port = 0,
        .webhook_store_path = webhook_path,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.event_history.record(2, 2, 2, "inherited.node", "authoritative inherited event");
    _ = try server.webhook_store.create(
        "#inherited",
        "authoritative hook",
        "inherited",
        2,
        2,
        .{ .per_min = 60, .burst = 10 },
        @splat(0x81),
        @splat(0x82),
    );
    server.inherited_event_history_restored = true;
    server.inherited_webhook_store_restored = true;

    server.start();

    var events: [4]event_history_mod.StoredEvent = undefined;
    const event_count = server.event_history.collect(null, 0, &events);
    try std.testing.expectEqual(@as(usize, 1), event_count);
    try std.testing.expectEqualStrings("authoritative inherited event", events[0].message());
    try std.testing.expectEqual(@as(usize, 1), server.webhook_store.len());
    var inherited_entries: [2]webhook_mod.ListEntry = undefined;
    try std.testing.expectEqual(@as(usize, 1), server.webhook_store.list("#inherited", &inherited_entries));
    var disk_entries: [2]webhook_mod.ListEntry = undefined;
    try std.testing.expectEqual(@as(usize, 0), server.webhook_store.list("#disk", &disk_entries));
}

test "UPGRADE exact client adoption failure is startup fatal and restores displaced World" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var predecessor = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer predecessor.deinit();
    const predecessor_client = try addTestLocalClient(&predecessor, "fatal-client", null);
    _ = try predecessor.world.join("#fatal", worldIdFromClient(predecessor_client));
    const fatal_modes = predecessor.world.memberModes("#fatal", worldIdFromClient(predecessor_client)).?.bits;

    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    var inherited_socket_open = true;
    defer if (inherited_socket_open) closeFd(sockets[0]);
    defer closeFd(sockets[1]);
    // Current World checkpoints key physical member relations by the carried
    // connection fd. Give the predecessor fixture the same live join key used
    // by the deliberately-invalid client capsule below, then relinquish it once
    // the checkpoint has been sealed (execve would transfer that ownership).
    const predecessor_conn = predecessor.rx().clients.get(predecessor_client).?;
    predecessor_conn.fd = sockets[0];
    defer {
        if (predecessor_conn.fd == sockets[0]) predecessor_conn.fd = -1;
    }
    const client_wire = try session_snapshot.encode(alloc, .{
        .nick = "fatal-client",
        .realname = "Fatal Client",
        .fd = sockets[0],
        .was_secured = true,
        // Deliberately omit the matching TLS capsule. Exact adoption must fail
        // startup after publication, never expose this socket as plaintext.
        .channels = &.{.{ .name = "#fatal", .modes = fatal_modes }},
    });
    defer alloc.free(client_wire);

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(&predecessor, &pieces, &blobs);
    predecessor_conn.fd = -1;
    try pieces.append(alloc, .{ .kind = .clients, .bytes = client_wire });

    var prepared = try helix_live.prepare(alloc, .{
        .epoch = 1,
        .now_ms = 1,
        .timeout_ms = 1000,
        .arena_name = "onyx-test-client-fatal",
        .pieces = pieces.items,
        .fds = &.{},
    });
    defer prepared.deinit();
    const dup_rc = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(dup_rc) != .SUCCESS) return error.SkipZigTest;
    const arena_dup: linux.fd_t = @intCast(dup_rc);
    var arena_open = true;
    defer if (arena_open) closeFd(arena_dup);

    var successor = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer successor.deinit();
    _ = try successor.world.markRegistered("#old-world", true);
    successor.config.resume_arena_fd = arena_dup;
    try std.testing.expectError(error.InvalidInheritedHandoff, successor.adoptInheritedSessions());
    inherited_socket_open = false; // the secured-without-TLS fail-safe closed it
    server_mod.current_reactor = null;

    // The whole-handoff relation catches the missing TLS join before ANY
    // publication. Startup fails, the inherited socket is closed, and every
    // fresh-boot authority remains untouched.
    try std.testing.expect(!successor.inherited_event_history_restored);
    try std.testing.expect(!successor.inherited_webhook_store_restored);
    try std.testing.expect(successor.world.channelExists("#old-world"));
    try std.testing.expect(!successor.world.channelExists("#fatal"));
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(sockets[0], posix.F.GETFD, 0)));

    closeFd(arena_dup);
    arena_open = false;
    successor.config.resume_arena_fd = null;
}

test "remote QUIT marked mesh departures render once per local recipient across shared channels" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    server_mod.current_reactor = &server.reactors[0];
    const both_id = try addTestLocalClient(&server, "BothWatcher", null);
    const later_id = try addTestLocalClient(&server, "LaterWatcher", null);
    const both = server.connFor(both_id).?;
    const later = server.connFor(later_id).?;
    both.session.registration.registered = true;
    later.session.registration.registered = true;
    try server.world.restoreMember("#first", worldIdFromClient(both_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#later", worldIdFromClient(both_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#later", worldIdFromClient(later_id), world_model.MemberModes.empty());
    resetTestSendQ(both);
    resetTestSendQ(later);

    const Delta = struct {
        channel: []const u8,
        nick: []const u8 = "Remote",
        username: []const u8 = "remote",
        realname: []const u8 = "Connection reset",
        host: []const u8 = "remote.example",
        setter: []const u8 = mesh_quit_setter,
        account: []const u8 = "",
        kind: s2s_peer_mod.S2sPeer.MembershipDelta.Kind = .parted,
        status: u4 = 0,
        prev_status: u4 = 0,
    };

    // Presence arrives first but has no channel audience and must not consume
    // the recipient-local dedup slot.
    const presence = Delta{ .channel = presence_channel };
    server.emitRemoteQuit(&presence, "origin.example");
    try std.testing.expectEqual(@as(usize, 0), both.send_len);
    try std.testing.expectEqual(@as(usize, 0), later.send_len);

    const first = Delta{ .channel = "#first" };
    server.emitRemoteMembership(&first, "origin.example");
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(both.send_buf[0..both.send_len], " QUIT :Connection reset\r\n"),
    );
    try std.testing.expectEqual(@as(usize, 0), later.send_len);

    const later_delta = Delta{ .channel = "#later" };
    server.emitRemoteMembership(&later_delta, "origin.example");
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(both.send_buf[0..both.send_len], " QUIT :Connection reset\r\n"),
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(later.send_buf[0..later.send_len], " QUIT :Connection reset\r\n"),
    );

    resetTestSendQ(both);
    const ordinary_part = .{
        .channel = "#first",
        .nick = "Remote",
        .username = "remote",
        .realname = "",
        .host = "remote.example",
        .setter = "",
        .account = "",
        .kind = s2s_peer_mod.S2sPeer.MembershipDelta.Kind.parted,
        .status = @as(u4, 0),
        .prev_status = @as(u4, 0),
    };
    server.emitRemoteMembership(&ordinary_part, "origin.example");
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(both.send_buf[0..both.send_len], " PART #first\r\n"),
    );
}

test "multi-shard UPGRADE seal carries clients on EVERY shard (CLOEXEC cleared)" {
    if (comptime builtin.os.tag == .linux) {
        const alloc = std.testing.allocator;
        var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        try std.testing.expectEqual(@as(usize, 2), server.reactors.len);

        // One registered client homed on EACH shard, each with a real socket
        // (the seal clears FD_CLOEXEC on every carried fd — the H1 bug was
        // exactly that shards 1..N-1 never got this and dropped at execve).
        var sp0: [2]i32 = undefined;
        if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sp0)) != .SUCCESS) return error.SkipZigTest;
        defer for (sp0) |fd| closeFd(fd);
        var sp1: [2]i32 = undefined;
        if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sp1)) != .SUCCESS) return error.SkipZigTest;
        defer for (sp1) |fd| closeFd(fd);
        _ = linux.fcntl(sp0[0], posix.F.SETFD, posix.FD_CLOEXEC);
        _ = linux.fcntl(sp1[0], posix.F.SETFD, posix.FD_CLOEXEC);

        const id0 = try server.reactors[0].clients.alloc(ConnState.init(sp0[0]));
        const c0 = server.reactors[0].clients.get(id0).?;
        c0.overflow_allocator = alloc;
        try c0.session.setNick("shardzero");
        c0.session.registration.registered = true;
        const id1 = try server.reactors[1].clients.alloc(ConnState.init(sp1[0]));
        const c1 = server.reactors[1].clients.get(id1).?;
        c1.overflow_allocator = alloc;
        try c1.session.setNick("shardone");
        c1.session.registration.registered = true;

        var blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (blobs.items) |b| alloc.free(b);
            blobs.deinit(alloc);
        }
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(alloc);
        var fds: [8]linux.fd_t = undefined;
        var nfds: usize = 0;
        var counts = Server.SealCounts{};
        // No reactor threads run in this test (pool idle), so sealing every
        // shard from this thread mirrors the post-quiesce state of a live
        // multi-shard UPGRADE.
        for (server.reactors) |*r| server.sealShardClients(r, &pieces, &blobs, &fds, &nfds, &counts);

        // Both shards' clients were carried: a `.clients` capsule each, the fd
        // recorded, and CLOEXEC cleared so the socket survives execve.
        try std.testing.expectEqual(@as(usize, 2), counts.clients);
        try std.testing.expectEqual(@as(usize, 2), nfds);
        var client_pieces: usize = 0;
        for (pieces.items) |p| {
            if (p.kind == .clients) client_pieces += 1;
        }
        try std.testing.expectEqual(@as(usize, 2), client_pieces);
        const fl0 = linux.fcntl(sp0[0], posix.F.GETFD, 0);
        const fl1 = linux.fcntl(sp1[0], posix.F.GETFD, 0);
        try std.testing.expectEqual(@as(usize, 0), fl0 & posix.FD_CLOEXEC);
        try std.testing.expectEqual(@as(usize, 0), fl1 & posix.FD_CLOEXEC);
    } else return error.SkipZigTest;
}

test "ROUTE renders multi-hop topology, nick/channel targets, unreachable nodes, and requires oper" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const ts = server_mod.TestSupport;

    // Part A: live server dispatch enforces oper gate and resolves local nick / channel targets.
    {
        var live = Server.init(alloc, ts.multiOperTestConfig(0)) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer live.deinit();
        const port = try live.boundPort();
        var run = std.atomic.Value(bool).init(true);
        var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &live, &run });
        defer {
            run.store(false, .release);
            if (ts.connectLoopback(port)) |wfd| ts.closeFd(wfd) else |_| {}
            thr.join();
        }

        const fd_op = ts.connectLoopback(port) catch return error.SkipZigTest;
        defer ts.closeFd(fd_op);
        const fd_user = ts.connectLoopback(port) catch return error.SkipZigTest;
        defer ts.closeFd(fd_user);
        var op = LiveClient{ .fd = fd_op };
        var usr = LiveClient{ .fd = fd_user };

        try ts.saslPlainPrelude(fd_op, "admin", "onyx");
        try ts.writeAllFd(fd_op, "NICK OpRoute\r\nUSER op 0 * :Op\r\n");
        try ts.recvUntil(&op, " 381 OpRoute ", 300);
        try ts.writeAllFd(fd_user, "NICK PlainRoute\r\nUSER p 0 * :Plain\r\nJOIN #routechan\r\n");
        try ts.recvUntil(&usr, "JOIN #routechan", 300);

        usr.reset();
        try ts.writeAllFd(fd_user, "ROUTE\r\n");
        try ts.recvUntil(&usr, " 481 PlainRoute ", 300);

        op.reset();
        try ts.writeAllFd(fd_op, "ROUTE\r\n");
        try ts.recvUntil(&op, "1 routes, 1 reachable, max distance 0", 300);

        op.reset();
        try ts.writeAllFd(fd_op, "ROUTE PlainRoute\r\n");
        try ts.recvUntil(&op, "(local)", 300);

        op.reset();
        try ts.writeAllFd(fd_op, "ROUTE GhostUser\r\n");
        try ts.recvUntil(&op, "ROUTE GhostUser: not found", 300);

        op.reset();
        try ts.writeAllFd(fd_op, "ROUTE #routechan\r\n");
        try ts.recvUntil(&op, "ROUTE #routechan spans 1 node:", 300);

        op.reset();
        try ts.writeAllFd(fd_op, "ROUTE #emptychan\r\n");
        try ts.recvUntil(&op, "ROUTE #emptychan: no members", 300);
    }

    // Part B: multi-hop BFS over S2S topology + unreachable seen node + remote nick/channel lookups.
    defer server_mod.current_reactor = null;
    var local_ident = try node_identity.fromSeed(@as([32]u8, @splat(0x71)), "local.route.test");
    defer local_ident.deinit();
    const local_id = local_ident.shortId();
    const peer_id: u64 = 0x1111222233334444;
    const leaf_id: u64 = 0x2222333344445555;
    const lost_id: u64 = 0xfeedfacecafebeef;

    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local_id,
        .node_identity = &local_ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const oper_id = try server.rx().clients.alloc(ConnState.init(-1));
    const oper = server.rx().clients.get(oper_id).?;
    oper.overflow_allocator = alloc;
    try oper.session.setNick("RouteOper");
    oper.session.is_oper = true;
    oper.session.registration.registered = true;

    var peer: s2s_link.S2sLink = undefined;
    try peer.init(.{
        .allocator = alloc,
        .local_node_id = peer_id,
        .remote_node_id = local_id,
        .local_epoch_ms = 1000,
        .server_name = "peer.onyx",
        .config = .{ .require_signed_frames = false },
    });
    defer peer.deinit();

    const link = try alloc.create(s2s_link.S2sLink);
    try link.init(.{
        .allocator = alloc,
        .local_node_id = local_id,
        .remote_node_id = peer_id,
        .local_epoch_ms = 1001,
        .server_name = "self.onyx",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;

    try peer.start(50);
    try peer.sendMembership("#meshroom", "RemoteRuri", 0, 100, true, .{ .username = "ruri", .host = "peer.onyx" }, "");
    try pumpLinkPair(&peer, link, alloc);
    try std.testing.expect(link.established());

    _ = try link.peer.registry.addOrUpdate(.{
        .node_id = leaf_id,
        .name = "leaf.onyx",
        .description = "",
        .hopcount = 2,
        .uplink = peer_id,
        .last_seen_ms = 2000,
    });
    server.partition_seen.observe(lost_id, @intCast(@max(@as(i64, 0), server.nowMs())));

    const route_all = try irc_line.parseLine("ROUTE");
    try server.handleRoute(oper, &route_all);
    {
        const out = oper.send_buf[oper.send_offset..oper.send_len];
        try expectContains(out, "peer.onyx");
        try expectContains(out, "leaf.onyx");
        try expectContains(out, "node:feedfacecafebeef");
        try expectContains(out, "unreachable");
        try expectContains(out, "4 routes, 3 reachable, max distance 2");
    }

    oper.send_len = 0;
    oper.send_offset = 0;
    const route_nick = try irc_line.parseLine("ROUTE RemoteRuri");
    try server.handleRoute(oper, &route_nick);
    try expectContains(oper.send_buf[oper.send_offset..oper.send_len], "ROUTE RemoteRuri is on peer.onyx via peer.onyx (1 hop)");

    oper.send_len = 0;
    oper.send_offset = 0;
    const route_chan = try irc_line.parseLine("ROUTE #meshroom");
    try server.handleRoute(oper, &route_chan);
    try expectContains(oper.send_buf[oper.send_offset..oper.send_len], "ROUTE #meshroom spans 1 node: peer.onyx");
}

test "Server.init fails closed on InvalidMeshPqTrustRoot, DuplicateMeshPqTrustRoot, and MissingMeshPqTrustRoots" {
    const alloc = std.testing.allocator;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x71)), "pq-pin-test");
    defer ident.deinit();
    const classical_hex = std.fmt.bytesToHex(ident.sign_kp.public_key, .lower);
    const digest = ident.hybridRootDigest();
    const digest_hex = std.fmt.bytesToHex(digest, .lower);
    var prefixed_buf: [7 + 64]u8 = undefined;
    const prefixed = try std.fmt.bufPrint(&prefixed_buf, "hybrid:{s}", .{&digest_hex});
    var b64_buf: [44]u8 = undefined;
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, &digest);

    // 1. Invalid PQ trust root strings fail closed before opening listeners.
    {
        const bad_roots = [_][]const u8{"not-a-valid-pq-digest"};
        try std.testing.expectError(error.InvalidMeshPqTrustRoot, Server.init(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_identity = &ident,
            .crypto_io = std.testing.io,
            .mesh_pq_trust_roots = &bad_roots,
        }));
    }
    {
        const bad_prefixed = [_][]const u8{"hybrid:deadbeef"};
        try std.testing.expectError(error.InvalidMeshPqTrustRoot, Server.init(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_identity = &ident,
            .crypto_io = std.testing.io,
            .mesh_pq_trust_roots = &bad_prefixed,
        }));
    }

    // 2. Duplicate PQ trust roots (same 32-byte digest across hex, hybrid:, and base64) fail closed.
    {
        const dup_hex = [_][]const u8{ &digest_hex, prefixed };
        try std.testing.expectError(error.DuplicateMeshPqTrustRoot, Server.init(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_identity = &ident,
            .crypto_io = std.testing.io,
            .mesh_pq_trust_roots = &dup_hex,
        }));
    }
    {
        const dup_b64 = [_][]const u8{ prefixed, b64 };
        try std.testing.expectError(error.DuplicateMeshPqTrustRoot, Server.init(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_identity = &ident,
            .crypto_io = std.testing.io,
            .mesh_pq_trust_roots = &dup_b64,
        }));
    }

    // 3. require_pq_auth = true with classical trust_roots or admission_roots but empty pq_trust_roots fails closed.
    {
        const classical_roots = [_][]const u8{&classical_hex};
        try std.testing.expectError(error.MissingMeshPqTrustRoots, Server.init(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_identity = &ident,
            .crypto_io = std.testing.io,
            .require_pq_auth = true,
            .mesh_trust_roots = &classical_roots,
        }));
        try std.testing.expectError(error.MissingMeshPqTrustRoots, Server.init(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_identity = &ident,
            .crypto_io = std.testing.io,
            .require_pq_auth = true,
            .mesh_admission_roots = &classical_roots,
        }));
    }
}

test "live two-node secured mesh enforces require_pq_auth + mesh_pq_trust_roots and rejects mismatched PQ digest" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;

    var ident_a = try node_identity.fromSeed(@as([32]u8, @splat(0x31)), "pq-live-mesh");
    defer ident_a.deinit();
    var ident_b = try node_identity.fromSeed(@as([32]u8, @splat(0x32)), "pq-live-mesh");
    defer ident_b.deinit();
    var ident_c = try node_identity.fromSeed(@as([32]u8, @splat(0x33)), "pq-live-mesh");
    defer ident_c.deinit();

    const a_pub_hex = std.fmt.bytesToHex(ident_a.sign_kp.public_key, .lower);
    const b_pub_hex = std.fmt.bytesToHex(ident_b.sign_kp.public_key, .lower);
    const c_pub_hex = std.fmt.bytesToHex(ident_c.sign_kp.public_key, .lower);

    const a_pq_hex = ident_a.hybridRootDigestHex();
    const b_pq_hex = ident_b.hybridRootDigestHex();
    const c_pq_hex = ident_c.hybridRootDigestHex();
    var a_pq_pin_buf: [7 + 64]u8 = undefined;
    var b_pq_pin_buf: [7 + 64]u8 = undefined;
    var c_pq_pin_buf: [7 + 64]u8 = undefined;
    const a_pq_pin = try std.fmt.bufPrint(&a_pq_pin_buf, "hybrid:{s}", .{&a_pq_hex});
    const b_pq_pin = try std.fmt.bufPrint(&b_pq_pin_buf, "hybrid:{s}", .{&b_pq_hex});
    const c_pq_pin = try std.fmt.bufPrint(&c_pq_pin_buf, "hybrid:{s}", .{&c_pq_hex});

    var bad_b_digest = ident_b.hybridRootDigest();
    bad_b_digest[0] ^= 0xff;
    const bad_b_hex = std.fmt.bytesToHex(bad_b_digest, .lower);
    var bad_b_pin_buf: [7 + 64]u8 = undefined;
    const bad_b_pin = try std.fmt.bufPrint(&bad_b_pin_buf, "hybrid:{s}", .{&bad_b_hex});

    const b_s2s = server_mod.bindLoopback(true) catch return error.SkipZigTest;
    defer closeFd(b_s2s.fd);
    var b_peer_buf: [32]u8 = undefined;
    const b_peer = try std.fmt.bufPrint(&b_peer_buf, "127.0.0.1:{d}", .{b_s2s.port});
    const peers_to_b = [_][]const u8{b_peer};

    const b_classical_roots = [_][]const u8{ &a_pub_hex, &c_pub_hex };
    const b_pq_roots = [_][]const u8{ a_pq_pin, c_pq_pin };
    const node_b = try alloc.create(Server);
    node_b.initInPlace(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .s2s_port = b_s2s.port,
        .inherited_s2s_fd = b_s2s.fd,
        .node_id = ident_b.shortId(),
        .server_name = "pq-node-b.test",
        .node_identity = &ident_b,
        .crypto_io = std.testing.io,
        .mesh_realm = "pq-live-mesh",
        .require_secured = true,
        .require_pq_auth = true,
        .mesh_trust_roots = &b_classical_roots,
        .mesh_pq_trust_roots = &b_pq_roots,
        .num_shards = 1,
        .sweep_interval_ms = 50,
    }) catch |err| {
        alloc.destroy(node_b);
        return switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => error.SkipZigTest,
            else => err,
        };
    };
    defer {
        node_b.deinit();
        alloc.destroy(node_b);
    }
    try std.testing.expectEqual(@as(usize, 2), node_b.mesh_trusted_pq_roots.len);
    node_b.start();
    var run_b = std.atomic.Value(bool).init(true);
    var thr_b = try std.Thread.spawn(.{}, Server.runThreaded, .{ node_b, &run_b });
    defer {
        node_b.requestStop(&run_b);
        thr_b.join();
    }

    // 1. Positive: node_a pins node_b's classical key + matching hybrid PQ root -> link establishes.
    {
        const a_classical_roots = [_][]const u8{&b_pub_hex};
        const a_pq_roots = [_][]const u8{b_pq_pin};
        const node_a = try alloc.create(Server);
        node_a.initInPlace(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_id = ident_a.shortId(),
            .server_name = "pq-node-a.test",
            .node_identity = &ident_a,
            .crypto_io = std.testing.io,
            .mesh_realm = "pq-live-mesh",
            .require_secured = true,
            .require_pq_auth = true,
            .mesh_trust_roots = &a_classical_roots,
            .mesh_pq_trust_roots = &a_pq_roots,
            .mesh_connect = &peers_to_b,
            .num_shards = 1,
            .sweep_interval_ms = 50,
        }) catch |err| {
            alloc.destroy(node_a);
            return switch (err) {
                error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => error.SkipZigTest,
                else => err,
            };
        };
        defer {
            node_a.deinit();
            alloc.destroy(node_a);
        }
        try std.testing.expectEqual(@as(usize, 1), node_a.mesh_trusted_pq_roots.len);
        node_a.start();
        const port_a = try node_a.boundPort();
        var run_a = std.atomic.Value(bool).init(true);
        var thr_a = try std.Thread.spawn(.{}, Server.runThreaded, .{ node_a, &run_a });
        defer {
            node_a.requestStop(&run_a);
            thr_a.join();
        }

        const fd_a = connectLoopback(port_a) catch return error.SkipZigTest;
        defer closeFd(fd_a);
        var client_a = LiveClient{ .fd = fd_a };
        try writeAllFd(fd_a, "NICK PqGood\r\nUSER pqgood 0 * :PQ Good\r\n");
        try recvUntil(&client_a, " 001 PqGood ", 1000);
        try expectMeshPeerVisible(&client_a, "pq-node-b.test", 80);
    }

    // 2. Negative: node_c has node_b's exact classical key, but a mismatched PQ root digest -> rejected.
    {
        const c_classical_roots = [_][]const u8{&b_pub_hex};
        const c_bad_pq_roots = [_][]const u8{bad_b_pin};
        const node_c = try alloc.create(Server);
        node_c.initInPlace(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_id = ident_c.shortId(),
            .server_name = "pq-node-c.test",
            .node_identity = &ident_c,
            .crypto_io = std.testing.io,
            .mesh_realm = "pq-live-mesh",
            .require_secured = true,
            .require_pq_auth = true,
            .mesh_trust_roots = &c_classical_roots,
            .mesh_pq_trust_roots = &c_bad_pq_roots,
            .mesh_connect = &peers_to_b,
            .num_shards = 1,
            .sweep_interval_ms = 50,
        }) catch |err| {
            alloc.destroy(node_c);
            return switch (err) {
                error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => error.SkipZigTest,
                else => err,
            };
        };
        defer {
            node_c.deinit();
            alloc.destroy(node_c);
        }
        node_c.start();
        const port_c = try node_c.boundPort();
        var run_c = std.atomic.Value(bool).init(true);
        var thr_c = try std.Thread.spawn(.{}, Server.runThreaded, .{ node_c, &run_c });
        defer {
            node_c.requestStop(&run_c);
            thr_c.join();
        }

        const fd_c = connectLoopback(port_c) catch return error.SkipZigTest;
        defer closeFd(fd_c);
        var client_c = LiveClient{ .fd = fd_c };
        try writeAllFd(fd_c, "NICK PqBad\r\nUSER pqbad 0 * :PQ Bad\r\n");
        try recvUntil(&client_c, " 001 PqBad ", 1000);
        testSleepMs(400);
        client_c.reset();
        try writeAllFd(fd_c, "LINKS\r\nLUSERS\r\n");
        try recvUntil(&client_c, " 255 ", 1000);
        const out = client_c.written();
        try std.testing.expect(std.mem.indexOf(u8, out, "pq-node-b.test") == null);
        try std.testing.expect(std.mem.indexOf(u8, out, " on 2 servers") == null);
    }
}

test "decodeMeshPqTrustRoots enforces max_roster_entries cap and sameMeshPqTrustRootSet is order- and encoding-independent" {
    const alloc = std.testing.allocator;
    const relay_v2_act = @import("../relay_v2_activation.zig");

    // 1. Cap enforcement before allocation / O(n^2) duplicate scan.
    const over_cap = try alloc.alloc([]const u8, relay_v2_act.max_roster_entries + 1);
    defer alloc.free(over_cap);
    const sample_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    for (over_cap) |*slot| slot.* = sample_hex;
    try std.testing.expectError(error.InvalidMeshPqTrustRoot, Server.decodeMeshPqTrustRoots(alloc, over_cap));

    // 2. Order- and encoding-independent set equality over deduplicated digests.
    var id1 = try node_identity.fromSeed(@as([32]u8, @splat(0x81)), "pq-set-test");
    defer id1.deinit();
    var id2 = try node_identity.fromSeed(@as([32]u8, @splat(0x82)), "pq-set-test");
    defer id2.deinit();
    var id3 = try node_identity.fromSeed(@as([32]u8, @splat(0x83)), "pq-set-test");
    defer id3.deinit();

    const d1 = id1.hybridRootDigest();
    const d2 = id2.hybridRootDigest();
    const h1 = std.fmt.bytesToHex(d1, .lower);
    const h2 = std.fmt.bytesToHex(d2, .lower);
    const h3 = id3.hybridRootDigestHex();
    var p1_buf: [7 + 64]u8 = undefined;
    const p1 = try std.fmt.bufPrint(&p1_buf, "hybrid:{s}", .{&h1});
    var b2_buf: [44]u8 = undefined;
    const b2 = std.base64.standard.Encoder.encode(&b2_buf, &d2);

    const set_orig = try Server.decodeMeshPqTrustRoots(alloc, &.{ &h1, &h2 });
    defer alloc.free(set_orig);
    const set_reordered = try Server.decodeMeshPqTrustRoots(alloc, &.{ b2, p1 });
    defer alloc.free(set_reordered);
    const set_added = try Server.decodeMeshPqTrustRoots(alloc, &.{ &h1, &h2, &h3 });
    defer alloc.free(set_added);
    const set_removed = try Server.decodeMeshPqTrustRoots(alloc, &.{&h1});
    defer alloc.free(set_removed);
    const set_rotated = try Server.decodeMeshPqTrustRoots(alloc, &.{ &h1, &h3 });
    defer alloc.free(set_rotated);

    try std.testing.expect(Server.sameMeshPqTrustRootSet(set_orig, set_reordered));
    try std.testing.expect(!Server.sameMeshPqTrustRootSet(set_orig, set_added));
    try std.testing.expect(!Server.sameMeshPqTrustRootSet(set_orig, set_removed));
    try std.testing.expect(!Server.sameMeshPqTrustRootSet(set_orig, set_rotated));
    try std.testing.expect(!Server.sameMeshPqTrustRootSet(&.{}, set_removed));
    try std.testing.expect(Server.sameMeshPqTrustRootSet(&.{}, &.{}));
}

test "Helix UPGRADE allows reordered/re-encoded pq_trust_roots and refuses added, removed, or rotated pq_trust_roots" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const seed = @as([32]u8, @splat(0x91));
    var local = try node_identity.fromSeed(seed, "pq-upgrade-test");
    defer local.deinit();
    var peer1 = try node_identity.fromSeed(@as([32]u8, @splat(0x92)), "pq-upgrade-test");
    defer peer1.deinit();
    var peer2 = try node_identity.fromSeed(@as([32]u8, @splat(0x93)), "pq-upgrade-test");
    defer peer2.deinit();
    var peer3 = try node_identity.fromSeed(@as([32]u8, @splat(0x94)), "pq-upgrade-test");
    defer peer3.deinit();

    const sk_hex = std.fmt.bytesToHex(seed, .lower);
    const p1_cls = std.fmt.bytesToHex(peer1.sign_kp.public_key, .lower);
    const p2_cls = std.fmt.bytesToHex(peer2.sign_kp.public_key, .lower);
    const p1_pq_hex = peer1.hybridRootDigestHex();
    const p2_pq_hex = peer2.hybridRootDigestHex();
    const p3_pq_hex = peer3.hybridRootDigestHex();
    var p1_pref_buf: [7 + 64]u8 = undefined;
    const p1_pref = try std.fmt.bufPrint(&p1_pref_buf, "hybrid:{s}", .{&p1_pq_hex});
    const d2 = peer2.hybridRootDigest();
    var p2_b64_buf: [44]u8 = undefined;
    const p2_b64 = std.base64.standard.Encoder.encode(&p2_b64_buf, &d2);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var cfg_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const cfg_dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", alloc);
    defer alloc.free(cfg_dir);
    const cfg_path = try std.fmt.bufPrint(&cfg_path_buf, "{s}/upgrade-pq.toml", .{cfg_dir});

    const initial_classical = [_][]const u8{ &p1_cls, &p2_cls };
    const initial_pq = [_][]const u8{ &p1_pq_hex, &p2_pq_hex };
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local.shortId(),
        .node_identity = &local,
        .mesh_realm = "pq-upgrade-test",
        .require_secured = true,
        .require_pq_auth = true,
        .mesh_trust_roots = &initial_classical,
        .mesh_pq_trust_roots = &initial_pq,
        .config_path = cfg_path,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    defer server_mod.current_reactor = null;

    const oper_id = try addTestLocalClient(server, "PqOper", null);
    const oper = server.connFor(oper_id).?;
    oper.session.is_oper = true;
    const port = try server.boundPort();
    server.config.port = port;

    // Helper to build a prospective parsed config with custom pq_trust_roots.
    const writeCfg = struct {
        fn write(dir: std.Io.Dir, io: std.Io, p_port: u16, sk: []const u8, cls1: []const u8, cls2: []const u8, pq_toml: []const u8) !void {
            var buf: [2048]u8 = undefined;
            const body = try std.fmt.bufPrint(&buf,
                \\[node]
                \\id = 1
                \\secret_key = "{s}"
                \\[listen]
                \\irc = {d}
                \\webtransport = 0
                \\[mesh]
                \\realm = "pq-upgrade-test"
                \\require_secured = true
                \\require_pq_auth = true
                \\trust_roots = ["{s}", "{s}"]
                \\pq_trust_roots = [{s}]
                \\
            , .{ sk, p_port, cls1, cls2, pq_toml });
            try dir.writeFile(io, .{ .sub_path = "upgrade-pq.toml", .data = body });
        }
    }.write;

    // 1. Reordered & re-encoded (base64 + hybrid: prefix) identical PQ root set -> ALLOWED.
    var same_pq_buf: [256]u8 = undefined;
    const same_pq = try std.fmt.bufPrint(&same_pq_buf, "\"{s}\", \"{s}\"", .{ p2_b64, p1_pref });
    try writeCfg(tmp.dir, std.testing.io, port, &sk_hex, &p1_cls, &p2_cls, same_pq);
    oper.send_len = 0;
    try std.testing.expect(!try server.upgradeRefusedForListenerChange(oper));

    // 2. Added PQ root -> REFUSED (ChangedMeshPqTrustRoots).
    var add_pq_buf: [320]u8 = undefined;
    const add_pq = try std.fmt.bufPrint(&add_pq_buf, "\"{s}\", \"{s}\", \"{s}\"", .{ &p1_pq_hex, &p2_pq_hex, &p3_pq_hex });
    try writeCfg(tmp.dir, std.testing.io, port, &sk_hex, &p1_cls, &p2_cls, add_pq);
    {
        const text = try tmp.dir.readFileAlloc(std.testing.io, "upgrade-pq.toml", alloc, .limited(config_format.max_config_bytes));
        defer alloc.free(text);
        var parsed = try config_format.parseToml(alloc, text, .{});
        defer parsed.deinit(alloc);
        try std.testing.expectError(error.ChangedMeshPqTrustRoots, server.validateProspectiveSessionReplicaAuthority(parsed));
    }
    oper.send_len = 0;
    try std.testing.expect(try server.upgradeRefusedForListenerChange(oper));
    try expectContains(oper.send_buf[0..oper.send_len], "mesh PQ trust roots changed");

    // 3. Removed PQ root -> REFUSED (ChangedMeshPqTrustRoots).
    var rem_pq_buf: [128]u8 = undefined;
    const rem_pq = try std.fmt.bufPrint(&rem_pq_buf, "\"{s}\"", .{&p1_pq_hex});
    try writeCfg(tmp.dir, std.testing.io, port, &sk_hex, &p1_cls, &p2_cls, rem_pq);
    oper.send_len = 0;
    try std.testing.expect(try server.upgradeRefusedForListenerChange(oper));
    try expectContains(oper.send_buf[0..oper.send_len], "mesh PQ trust roots changed");

    // 4. Rotated PQ root (same count, different digest) -> REFUSED (ChangedMeshPqTrustRoots).
    var rot_pq_buf: [256]u8 = undefined;
    const rot_pq = try std.fmt.bufPrint(&rot_pq_buf, "\"{s}\", \"{s}\"", .{ &p1_pq_hex, &p3_pq_hex });
    try writeCfg(tmp.dir, std.testing.io, port, &sk_hex, &p1_cls, &p2_cls, rot_pq);
    oper.send_len = 0;
    try std.testing.expect(try server.upgradeRefusedForListenerChange(oper));
    try expectContains(oper.send_buf[0..oper.send_len], "mesh PQ trust roots changed");
}
