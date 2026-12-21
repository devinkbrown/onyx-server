// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Session binding, CertFP/EXTERNAL, TLS 1.2/1.3, and cloak policy tests
//! extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const linux = std.os.linux;

const server_mod = @import("../server.zig");
const createTestServer = server_mod.createTestServer;
const attachment_delivery_spool = @import("../attachment_delivery_spool.zig");
const bot_grant_snapshot = @import("../helix/bot_grant_snapshot.zig");
const certfp = @import("../../proto/certfp.zig");
const chghost = @import("../../proto/chghost.zig");
const client_model = @import("../client.zig");
const cloak = @import("../../proto/cloak.zig");
const clone_detect_mod = @import("../clone_detect.zig");
const crypto_sign = @import("../../crypto/sign.zig");
const dispatch = @import("../dispatch.zig");
const event_spine = @import("../event_spine.zig");
const handoff_manifest = @import("../helix/handoff_manifest.zig");
const helix_capsule = @import("../helix/capsule.zig");
const helix_live = @import("../helix/live.zig");
const invite = @import("../../proto/invite.zig");
const kick = @import("../../proto/kick.zig");
const lotus = @import("../../proto/lotus.zig");
const mesh_clones_mod = @import("../mesh_clones.zig");
const migration_relay = @import("../helix/migration_relay.zig");
const multiline = @import("../../proto/multiline.zig");
const native_windows_history_material = @import("../helix/native_windows_history_material.zig");
const observe_mod = @import("../observe.zig");
const proofmark = @import("../proofmark.zig");
const protocol_inventory = @import("../../proto/protocol_inventory.zig");
const sasl = @import("../../proto/sasl.zig");
const session_attachment_revoke = @import("../session_attachment_revoke.zig");
const session_credential_churn = @import("../session_credential_churn.zig");
const session_migrate = @import("../helix/session_migrate.zig");
const session_reclaim_attachment = @import("../../proto/session_reclaim_attachment.zig");
const session_reclaim_mesh = @import("../../proto/session_reclaim_mesh.zig");
const session_resume_credential = @import("../../proto/session_resume_credential.zig");
const tls_resumption = @import("../../crypto/tls_resumption.zig");
const tls_snapshot = @import("../helix/tls_snapshot.zig");
const tls_client_mod = @import("../../crypto/tls_client.zig");
const warden = @import("../warden.zig");
const wasm_abi = @import("../../wasm/host/abi.zig");
const wasm_bridge = @import("../../wasm/host/bridge.zig");
const websocket = @import("../../proto/websocket.zig");
const whowas = @import("../whowas.zig");
const world_model = @import("../world.zig");
const ws_snapshot = @import("../helix/ws_snapshot.zig");

const Buf = server_mod.Buf;
const CompletionHandler = server_mod.CompletionHandler;
const Config = server_mod.Config;
const ConnState = server_mod.ConnState;
const DaemonOutputTestPair = server_mod.DaemonOutputTestPair;
const LinuxServer = server_mod.LinuxServer;
const ListenerDescriptor = server_mod.ListenerDescriptor;
const ListenerFamily = server_mod.ListenerFamily;
const LiveClient = server_mod.LiveClient;
const ManagedTestClient = server_mod.ManagedTestClient;
const NativeUpgradeSnapshot = server_mod.NativeUpgradeSnapshot;
const Reactor = server_mod.Reactor;
const RingCore = server_mod.RingCore;
const RingFdToken = server_mod.RingFdToken;
const Server = server_mod.Server;
const SessionReplayTestPair = server_mod.SessionReplayTestPair;
const Tls3ServerFixture = server_mod.Tls3ServerFixture;
const WindowsRolloverSmokeMode = server_mod.WindowsRolloverSmokeMode;
const WsState = server_mod.WsState;
const activity = server_mod.activity;
const addTestLocalClient = server_mod.addTestLocalClient;
const appendCurrentMandatoryUpgradeStateForTest = server_mod.appendCurrentMandatoryUpgradeStateForTest;
const appendSecuredToConn = server_mod.appendSecuredToConn;
const appendToConn = server_mod.appendToConn;
const applyTestRemoteSessionReplica = server_mod.applyTestRemoteSessionReplica;
const applyTestRemoteSessionReplicaSnapshot = server_mod.applyTestRemoteSessionReplicaSnapshot;
const assignTestSessionAttachment = server_mod.assignTestSessionAttachment;
const buildIsupportTokens = server_mod.buildIsupportTokens;
const buildTagPrefix = server_mod.buildTagPrefix;
const certfp_bind_mod = server_mod.certfp_bind_mod;
const closeFd = server_mod.closeFd;
const closeListenerFd = server_mod.closeListenerFd;
const command_usage = server_mod.command_usage;
const connectLoopback = server_mod.connectLoopback;
const connectNativeLoopbackForTest = server_mod.connectNativeLoopbackForTest;
const copyTestSendQ = server_mod.copyTestSendQ;
const countOccurrences = server_mod.countOccurrences;
const createListener = server_mod.createListener;
const daemonOutputQueued = server_mod.daemonOutputQueued;
const default_reply_bytes = server_mod.default_reply_bytes;
const encodeUpgradeStreamWithWidenedHeaderForTest = server_mod.encodeUpgradeStreamWithWidenedHeaderForTest;
const expectContains = server_mod.expectContains;
const expectDigitAfter = server_mod.expectDigitAfter;
const expectFreshMeshSessionToken = server_mod.expectFreshMeshSessionToken;
const expectSingleNamesNick = server_mod.expectSingleNamesNick;
const extractTimeTag = server_mod.extractTimeTag;
const freeIsupportTokens = server_mod.freeIsupportTokens;
const gapP8Open = server_mod.gapP8Open;
const gapP8Pow = server_mod.gapP8Pow;
const history_http = server_mod.history_http;
const idFromToken = server_mod.idFromToken;
const io_backend = server_mod.io_backend;
const ircLineContaining = server_mod.ircLineContaining;
const irc_line = server_mod.irc_line;
const ircx_prop_store = server_mod.ircx_prop_store;
const kernel_linux = server_mod.kernel_linux;
const ktls = server_mod.ktls;
const list = server_mod.list;
const lockSpin = server_mod.lockSpin;
const managed_boot = server_mod.managed_boot;
const mintRehashTlsLeaf = server_mod.mintRehashTlsLeaf;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const nativeManifestListener = server_mod.nativeManifestListener;
const no_quiesce_shard = server_mod.no_quiesce_shard;
const node_identity = server_mod.node_identity;
const operTestConfig = server_mod.operTestConfig;
const oper_mod = server_mod.oper_mod;
const os_runtime = server_mod.os_runtime;
const parseWindowsRolloverSmokeMarker = server_mod.parseWindowsRolloverSmokeMarker;
const platform = server_mod.platform;
const portable_test_system = server_mod.portable_test_system;
const rawAppendToConn = server_mod.rawAppendToConn;
const reactor_backend = server_mod.reactor_backend;
const reactor_fabric = server_mod.reactor_fabric;
const reactor_mod = server_mod.reactor_mod;
const readFd = server_mod.readFd;
const reconcileTestOper = server_mod.reconcileTestOper;
const recvUntil = server_mod.recvUntil;
const reuseport = server_mod.reuseport;
const ringTokenEql = server_mod.ringTokenEql;
const ringlane = server_mod.ringlane;
const sameIPTestSocketPair = server_mod.sameIPTestSocketPair;
const saslAdminPrelude = server_mod.saslAdminPrelude;
const saslOAuthBearerPrelude = server_mod.saslOAuthBearerPrelude;
const saslPlainPrelude = server_mod.saslPlainPrelude;
const saslPlainPreludeWithCaps = server_mod.saslPlainPreludeWithCaps;
const sendq = server_mod.sendq;
const server_name = server_mod.server_name;
const server_stats = server_mod.server_stats;
const services_mod = server_mod.services_mod;
const session_drop_tx = server_mod.session_drop_tx;
const session_sid = server_mod.session_sid;
const sessions_mod = server_mod.sessions_mod;
const setsockopt = server_mod.setsockopt;
const sign_mod = server_mod.sign_mod;
const sockaddrIn6 = server_mod.sockaddrIn6;
const socketPort = server_mod.socketPort;
const srvLog = server_mod.srvLog;
const stopThreadedServer = server_mod.stopThreadedServer;
const stoppedAcceptSocketCookieForTest = server_mod.stoppedAcceptSocketCookieForTest;
const testLegacyMeshResumeCredential = server_mod.testLegacyMeshResumeCredential;
const testSessionTokenFromReply = server_mod.testSessionTokenFromReply;
const testSleepMs = server_mod.testSleepMs;
const test_dm_relay_checker = server_mod.test_dm_relay_checker;
const test_external_lookup = server_mod.test_external_lookup;
const test_oauth_admin_lookup = server_mod.test_oauth_admin_lookup;
const test_oper_bindings = server_mod.test_oper_bindings;
const test_oper_checker = server_mod.test_oper_checker;
const timer_token = server_mod.timer_token;
const tls3ServerAssertKernelTuple = server_mod.tls3ServerAssertKernelTuple;
const tls3ServerCapture = server_mod.tls3ServerCapture;
const tls3ServerCaptureWithAllocator = server_mod.tls3ServerCaptureWithAllocator;
const tls3ServerDrain = server_mod.tls3ServerDrain;
const tls_conn = server_mod.tls_conn;
const tls_record = server_mod.tls_record;
const tls_alert = @import("../../proto/tls_alert.zig");
const tokenFromId = server_mod.tokenFromId;
const validateNativeInheritedListenerClaims = server_mod.validateNativeInheritedListenerClaims;
const waitMillis = server_mod.waitMillis;
const windowsNativeListenerAddressMatches = server_mod.windowsNativeListenerAddressMatches;
const worldIdFromClient = server_mod.worldIdFromClient;
const writeAllFd = server_mod.writeAllFd;

test "threaded server: CERTLIST and CERTDEL use authenticated account bindings" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-cert.wal");
    defer store.deinit();
    var binds = certfp_bind_mod.CertfpBindStore.init(std.testing.allocator);
    defer binds.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachCertfpBinds(&binds);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };

    try writeAllFd(fd, "CAP REQ :standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&client, " 001 A ", 200);
    try writeAllFd(fd, "REGISTER alice * correcthorse\r\n");
    try recvUntil(&client, "REGISTER SUCCESS alice", 200);

    const own_fp = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const other_fp = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    try services.bindCertfp("alice", own_fp);
    try services.bindCertfp("bob", other_fp);

    client.reset();
    try writeAllFd(fd, "CERTLIST\r\n");
    try recvUntil(&client, own_fp, 200);

    client.reset();
    try writeAllFd(fd, "CERTDEL bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\r\n");
    try recvUntil(&client, "FAIL CERTDEL CERT_NOT_OWNED", 200);

    client.reset();
    try writeAllFd(fd, "CERTDEL aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    try recvUntil(&client, "removed from alice", 200);

    client.reset();
    try writeAllFd(fd, "CERTLIST\r\n");
    try recvUntil(&client, "CERTLIST: no certificate fingerprints bound", 200);
}

test "threaded server: SASLINFO advertises EXTERNAL when configured" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .sasl_external = test_external_lookup }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };

    try writeAllFd(fd, "NICK SaslInfo\r\nUSER saslinfo 0 * :Sasl Info\r\n");
    try recvUntil(&client, " 001 SaslInfo ", 200);

    client.reset();
    try writeAllFd(fd, "SASLINFO\r\n");
    try recvUntil(&client, "SASL mechanisms: EXTERNAL", 200);
}

test "SESSIONTOKEN live dispatch issues Unix expiry and survives durable cold reopen" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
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
    var token: []u8 = &.{};
    defer allocator.free(token);
    var expiry: i64 = 0;
    {
        var store = try services_mod.OroStore.open(allocator, std.testing.io, tmp.dir, "sessiontoken-clock.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("alice", "session-token-clock-fixture", &scratch);
        const server = try createTestServer(allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .crypto_io = std.testing.io,
            .account_services = &services,
            .reactor = .{ .ptr = &clock, .vtable = &Clock.vtable },
        });
        defer allocator.destroy(server);
        defer server.deinit();
        server_mod.current_reactor = &server.reactors[0];
        const id = try server.rx().clients.alloc(ConnState.init(-1));
        const conn = server.rx().clients.get(id).?;
        conn.token = try tokenFromId(id);
        conn.is_tls = true;
        conn.session.loginAs("alice");
        try server.processLiveLine(id, conn, "NICK TokenUser");
        try server.processLiveLine(id, conn, "USER token 0 * :Token User");
        conn.send_len = 0;
        conn.send_offset = 0;
        try server.processLiveLine(id, conn, "SESSIONTOKEN");
        const written = conn.send_buf[0..conn.send_len];
        const marker = " :SESSIONTOKEN alice ";
        const start = (std.mem.indexOf(u8, written, marker) orelse return error.TestUnexpectedResult) + marker.len;
        const token_end = std.mem.indexOfScalar(u8, written[start..], ' ') orelse return error.TestUnexpectedResult;
        token = try allocator.dupe(u8, written[start..][0..token_end]);
        const expiry_start = (std.mem.indexOf(u8, written, " expires=") orelse return error.TestUnexpectedResult) + " expires=".len;
        const expiry_end = std.mem.indexOfScalar(u8, written[expiry_start..], '\r') orelse return error.TestUnexpectedResult;
        expiry = try std.fmt.parseInt(i64, written[expiry_start..][0..expiry_end], 10);
        try std.testing.expectEqual(@divTrunc(clock.wall_ms, 1000) + services_mod.default_session_token_ttl_seconds, expiry);
        var bridge = @import("../sasl_bridge.zig").ServicesSessionTokenLookup{ .services = &services };
        var account: [64]u8 = undefined;
        try std.testing.expectEqualStrings("alice", bridge.lookup().verify(.{ .authcid = "alice", .token = token }, &account) orelse return error.TestUnexpectedResult);
        const changes_before = store.changeCount();
        clock.wall_ms = 0;
        conn.send_len = 0;
        conn.send_offset = 0;
        try server.processLiveLine(id, conn, "SESSIONTOKEN");
        try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "FAIL SESSIONTOKEN TOKEN_ISSUE_FAILED") != null);
        try std.testing.expectEqual(changes_before, store.changeCount());
        try std.testing.expectEqualStrings("alice", bridge.lookup().verify(.{ .authcid = "alice", .token = token }, &account) orelse return error.TestUnexpectedResult);
    }
    server_mod.current_reactor = null;
    var restored = try services_mod.OroStore.open(allocator, std.testing.io, tmp.dir, "sessiontoken-clock.wal");
    defer restored.deinit();
    var services = services_mod.Services.init(&restored, null);
    var bridge = @import("../sasl_bridge.zig").ServicesSessionTokenLookup{ .services = &services };
    var account: [64]u8 = undefined;
    try std.testing.expectEqualStrings("alice", bridge.lookup().verify(.{ .authcid = "ALICE", .token = token }, &account) orelse return error.TestUnexpectedResult);
    try std.testing.expect(services.validateSessionToken("alice", token, expiry, &account) == null);
    token[token.len - 1] = if (token[token.len - 1] == '0') '1' else '0';
    try std.testing.expect(bridge.lookup().verify(.{ .authcid = "alice", .token = token }, &account) == null);
}

test "SESSIONTOKEN session credential rotation past the churn budget is held off and keeps the current token" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const Clock = struct {
        mono_ms: i64 = 10_000,
        wall_ms: i64,
        fn mono(ctx: *anyopaque) i64 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.mono_ms;
        }
        fn wall(ctx: *anyopaque) i64 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.wall_ms;
        }
        const vtable = reactor_mod.Reactor.VTable{ .nowMillis = mono, .wallMillis = wall };
    };
    var clock = Clock{ .wall_ms = platform.realtimeMillis() };
    var store = try services_mod.OroStore.open(allocator, std.testing.io, tmp.dir, "sessiontoken-churn.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "session-token-churn-fixture", &scratch);
    const server = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .account_services = &services,
        .reactor = .{ .ptr = &clock, .vtable = &Clock.vtable },
    });
    defer allocator.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.token = try tokenFromId(id);
    conn.is_tls = true;
    conn.session.loginAs("alice");
    try server.processLiveLine(id, conn, "NICK ChurnUser");
    try server.processLiveLine(id, conn, "USER churn 0 * :Churn User");

    var current: [128]u8 = undefined;
    var current_len: usize = 0;
    const marker = " :SESSIONTOKEN alice ";
    const max_rotations = session_credential_churn.default_params.max_rotations_per_window;
    var i: u32 = 0;
    while (i < max_rotations) : (i += 1) {
        conn.send_len = 0;
        conn.send_offset = 0;
        try server.processLiveLine(id, conn, "SESSIONTOKEN");
        const written = conn.send_buf[0..conn.send_len];
        const start = (std.mem.indexOf(u8, written, marker) orelse return error.TestUnexpectedResult) + marker.len;
        const end = std.mem.indexOfScalar(u8, written[start..], ' ') orelse return error.TestUnexpectedResult;
        current_len = end;
        @memcpy(current[0..end], written[start..][0..end]);
    }
    var bridge = @import("../sasl_bridge.zig").ServicesSessionTokenLookup{ .services = &services };
    var account: [64]u8 = undefined;
    try std.testing.expectEqualStrings("alice", bridge.lookup().verify(.{ .authcid = "alice", .token = current[0..current_len] }, &account) orelse return error.TestUnexpectedResult);

    // One rotation past the budget is refused before the store changes.
    const changes_before = store.changeCount();
    conn.send_len = 0;
    conn.send_offset = 0;
    try server.processLiveLine(id, conn, "SESSIONTOKEN");
    try expectContains(conn.send_buf[0..conn.send_len], "FAIL SESSIONTOKEN RATE_LIMITED");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], marker) == null);
    try std.testing.expectEqual(changes_before, store.changeCount());
    try std.testing.expectEqualStrings("alice", bridge.lookup().verify(.{ .authcid = "alice", .token = current[0..current_len] }, &account) orelse return error.TestUnexpectedResult);
    var stats = server.session_credential_churn.snapshot();
    try std.testing.expectEqual(@as(u64, max_rotations), stats.rotations);
    try std.testing.expectEqual(@as(u64, 0), stats.rotations_over_budget);
    try std.testing.expectEqual(@as(u64, 1), stats.refused_over_budget);

    // The next window admits a rotation again; metrics expose every counter.
    clock.mono_ms += session_credential_churn.default_params.window_ms;
    conn.send_len = 0;
    conn.send_offset = 0;
    try server.processLiveLine(id, conn, "SESSIONTOKEN");
    try expectContains(conn.send_buf[0..conn.send_len], marker);
    stats = server.session_credential_churn.snapshot();
    try std.testing.expectEqual(@as(u64, max_rotations) + 1, stats.rotations);
    var metrics: std.ArrayList(u8) = .empty;
    defer metrics.deinit(allocator);
    try server.writeSessionCredentialPrometheus(allocator, &metrics);
    try expectContains(metrics.items, "onyx_session_credential_refused_over_budget_total 1\n");
    try expectContains(metrics.items, "onyx_session_credential_rotations_over_budget_total 0\n");
    try expectContains(metrics.items, "onyx_session_replica_tombstones 0\n");
    try expectContains(metrics.items, "onyx_session_replica_worst_case_retained_bytes ");
}

test "SESSION TOKEN session credential churn counts one fresh publication and resume as reuse" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "churn-account";
    const target_id = try addTestLocalClient(&server, "ChurnTarget", account);
    const target = server.connFor(target_id) orelse return error.TestUnexpectedResult;
    const handle = server.sessions.resumeHandleForClient(account, monitorIdFromClient(target_id)) orelse
        return error.TestUnexpectedResult;
    const token_line = try irc_line.parseLine("SESSION TOKEN");
    try server.handleSession(target_id, target, &token_line);
    try expectContains(target.send_buf[0..target.send_len], "SESSION TOKEN ");
    var stats = server.session_credential_churn.snapshot();
    try std.testing.expectEqual(@as(u64, 1), stats.fresh_minted);
    try std.testing.expectEqual(@as(u64, 0), stats.reused);

    // Re-emitting the token this connection already holds is not churn.
    target.send_len = 0;
    try server.handleSession(target_id, target, &token_line);
    try expectContains(target.send_buf[0..target.send_len], "SESSION TOKEN ");
    stats = server.session_credential_churn.snapshot();
    try std.testing.expectEqual(@as(u64, 1), stats.fresh_minted);

    // A reconnecting attachment resumes with the same credential: reuse, and
    // its following SESSION TOKEN re-emits the held token without a mint.
    const claimant_id = try addTestLocalClient(&server, "ChurnClaimant", account);
    const claimant = server.connFor(claimant_id) orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.sessions.markDetached(account, monitorIdFromClient(target_id)));
    const token_hex = std.fmt.bytesToHex(handle.token, .lower);
    var command_buf: [128]u8 = undefined;
    const resume_line = try irc_line.parseLine(try std.fmt.bufPrint(&command_buf, "SESSION RESUME {s}", .{&token_hex}));
    try server.handleSessionResume(claimant_id, claimant, account, &resume_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "legacy session attached as a new attachment");
    try std.testing.expectEqualSlices(u8, &handle.token, &claimant.session_credential_held);
    stats = server.session_credential_churn.snapshot();
    try std.testing.expectEqual(@as(u64, 1), stats.reused);
    claimant.send_len = 0;
    try server.handleSession(claimant_id, claimant, &token_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "SESSION TOKEN ");
    stats = server.session_credential_churn.snapshot();
    try std.testing.expectEqual(@as(u64, 1), stats.fresh_minted);
    try std.testing.expectEqual(@as(u64, 1), stats.reused);
}

test "SESSION RESUME enforces configured local_token_ttl_seconds and rejects expired local token" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .session_local_token_ttl_seconds = 60,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "ttl-account";
    const claimant_id = try addTestLocalClient(&server, "TtlClaimant", account);
    const claimant = server.connFor(claimant_id) orelse return error.TestUnexpectedResult;

    // Attach an expired detached row (signon well over 60s before server.nowMs()) and verify rejection.
    const expired_tok: [16]u8 = @splat(0x71);
    const old_signon = server.nowMs() - 120_000;
    _ = try server.sessions.attach(account, 0x9991, expired_tok, old_signon);
    try std.testing.expect(server.sessions.markDetached(account, 0x9991));
    const expired_hex = std.fmt.bytesToHex(expired_tok, .lower);
    var cmd_buf: [128]u8 = undefined;
    const expired_line = try irc_line.parseLine(try std.fmt.bufPrint(&cmd_buf, "SESSION RESUME {s}", .{&expired_hex}));
    try server.handleSessionResume(claimant_id, claimant, account, &expired_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION TOKEN_EXPIRED");

    // Attach a non-expired detached row and verify resume succeeds.
    claimant.send_len = 0;
    const fresh_tok: [16]u8 = @splat(0x72);
    _ = try server.sessions.attach(account, 0x9992, fresh_tok, server.nowMs() - 10_000);
    try std.testing.expect(server.sessions.markDetached(account, 0x9992));
    const fresh_hex = std.fmt.bytesToHex(fresh_tok, .lower);
    const fresh_line = try irc_line.parseLine(try std.fmt.bufPrint(&cmd_buf, "SESSION RESUME {s}", .{&fresh_hex}));
    try server.handleSessionResume(claimant_id, claimant, account, &fresh_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "legacy session attached as a new attachment");
}

test "threaded server: SESSIONTOKEN refuses non-TLS transport" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-sessiontoken-insecure.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };

    try writeAllFd(fd, "NICK TokenUser\r\nUSER token 0 * :Token User\r\n");
    try recvUntil(&client, " 001 TokenUser ", 200);
    try writeAllFd(fd, "REGISTER alice * correcthorse\r\n");
    try recvUntil(&client, "REGISTER SUCCESS alice", 200);

    client.reset();
    try writeAllFd(fd, "SESSIONTOKEN\r\n");
    try recvUntil(&client, "FAIL SESSIONTOKEN INSECURE_TRANSPORT :Session tokens require a secure connection", 200);
    try std.testing.expect(std.mem.indexOf(u8, client.written(), "sst_") == null);
}

test "threaded server: login defers autojoin and restores only after exact SESSION RESUME token" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-session-resume.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .session_resume_composite_issuance = true,
    };
    cfg.chanlimit = 96;
    var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    var fd_a_open = true;
    defer if (fd_a_open) closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };

    try writeAllFd(fd_a, "NICK trev\r\nUSER trev 0 * :Trev\r\n");
    try recvUntil(&a, " 001 trev ", 200);
    try writeAllFd(fd_a, "REGISTER trev * correcthorse\r\n");
    try recvUntil(&a, "REGISTER SUCCESS trev", 200);
    a.reset();
    try writeAllFd(fd_a, "JOIN #root,#ops,#dev\r\n");
    try recvUntil(&a, " 366 trev #root ", 200);
    try recvUntil(&a, " 366 trev #ops ", 200);
    try recvUntil(&a, " 366 trev #dev ", 200);
    a.reset();
    var join_line: [64]u8 = undefined;
    var join_reply: [64]u8 = undefined;
    for (0..67) |i| {
        const line = try std.fmt.bufPrint(&join_line, "JOIN #r{d:0>2}\r\n", .{i});
        try writeAllFd(fd_a, line);
        const reply = try std.fmt.bufPrint(&join_reply, " 366 trev #r{d:0>2} ", .{i});
        try recvUntil(&a, reply, 200);
        a.reset();
    }

    a.reset();
    try writeAllFd(fd_a, "SESSION TOKEN\r\n");
    try recvUntil(&a, "SESSION TOKEN ", 200);
    const token_marker = "SESSION TOKEN ";
    const token_start = (std.mem.indexOf(u8, a.written(), token_marker) orelse return error.TestUnexpectedResult) + token_marker.len;
    const token_tail = a.written()[token_start..];
    const token_len = std.mem.indexOfScalar(u8, token_tail, '\r') orelse return error.TestUnexpectedResult;
    var token_buf: [session_resume_credential.local_text_len]u8 = undefined;
    @memcpy(token_buf[0..token_len], token_tail[0..token_len]);
    const resume_token = token_buf[0..token_len];

    closeFd(fd_a);
    fd_a_open = false;
    testSleepMs(50);

    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_b, "CAP REQ :no-implicit-names\r\nNICK TempResume\r\nUSER webchat 0 * :Webchat\r\nCAP END\r\n");
    try recvUntil(&b, " 001 TempResume ", 200);
    b.reset();
    try writeAllFd(fd_b, "IDENTIFY trev correcthorse\r\n");
    try recvUntil(&b, "You are now identified as trev", 200);
    // Same-account authentication alone must not consume an arbitrary device
    // ghost. The exact credential is the ownership proof.
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "NICK :trev") == null);
    var resume_line: [160]u8 = undefined;
    try writeAllFd(fd_b, try std.fmt.bufPrint(&resume_line, "SESSION RESUME {s}\r\n", .{resume_token}));
    try recvUntil(&b, "SESSION RESUME: exact session restored", 200);
    try recvUntil(&b, "NICK :trev", 200);
    try recvUntil(&b, "JOIN #root", 200);
    try recvUntil(&b, "JOIN #ops", 200);
    try recvUntil(&b, "JOIN #dev", 200);
    try recvUntil(&b, "JOIN #r66", 200);
    try writeAllFd(fd_b, "PING :resume-no-names-barrier\r\n");
    try recvUntil(&b, "PONG onyx.local :resume-no-names-barrier", 200);
    testSleepMs(10);
    try b.readAvailable();
    // Restoring an already-known session still honors no-implicit-names: the
    // client explicitly opted out and may issue NAMES itself. The PONG barrier
    // proves these absence checks inspect the complete queued resume bootstrap.
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 353 trev = #root ") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 366 trev #root ") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), ":TempResume!webchat@localhost JOIN") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "Guest") == null);

    b.reset();
    try writeAllFd(fd_b, "WHOIS trev\r\n");
    try recvUntil(&b, " 318 trev trev ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "TempResume") == null);
}

test "threaded server: session-sync fresh login defers autojoin until SESSION TOKEN" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var cfg = operTestConfig(0);
    cfg.sasl_checker = test_dm_relay_checker;
    cfg.allow_plaintext_password_sasl = true;
    var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    try server.autojoins.add("nova", "#autohome");
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };
    try saslPlainPreludeWithCaps(fd, "nova", "pw", "onyx/session-sync");
    try writeAllFd(fd, "NICK TempPortable\r\nUSER web 0 * :Portable resume\r\n");
    try recvUntil(&client, " 001 TempPortable ", 200);
    testSleepMs(50);
    try client.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, client.written(), "JOIN #autohome") == null);

    client.reset();
    try writeAllFd(fd, "SESSION TOKEN\r\n");
    try recvUntil(&client, "JOIN #autohome", 200);
}

test "threaded server: SASL-opered login keeps privileges across explicit detached-session restore" {
    // Regression: SASL registration elevates the live session FIRST, then the
    // client explicitly restores its detached ghost. The ghost's migration
    // snapshot carries at most a bare `is_oper` bool — no privilege bits,
    // class, or title — so a blind session.restore() clobbered the freshly
    // granted oper privileges to zero and the next privileged action 481'd.

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-sasl-oper-resume.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .session_resume_composite_issuance = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    // A regular member stays in #ops so resume must replay oper `*` visibility
    // to existing channel peers, not only to the reclaiming client.
    const fd_w = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_w);
    var watcher = LiveClient{ .fd = fd_w };
    try writeAllFd(fd_w, "NICK Alice\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&watcher, " 001 Alice ", 200);
    try writeAllFd(fd_w, "JOIN #ops\r\n");
    try recvUntil(&watcher, " 366 Alice #ops ", 200);
    watcher.reset();

    // Session A: SASL-oper as admin, join a channel, then drop abruptly so a
    // detached ghost (with snapshot) is retained for the account.
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    var fd_a_open = true;
    defer if (fd_a_open) closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };
    try saslPlainPrelude(fd_a, "admin", "onyx");
    try writeAllFd(fd_a, "NICK trev\r\nUSER trev 0 * :Trev\r\n");
    try recvUntil(&a, " 381 trev ", 200);
    a.reset();
    try writeAllFd(fd_a, "JOIN #ops\r\n");
    try recvUntil(&a, " 366 trev #ops ", 200);
    a.reset();
    try writeAllFd(fd_a, "SESSION TOKEN\r\n");
    try recvUntil(&a, "SESSION TOKEN ", 200);
    const token_marker = "SESSION TOKEN ";
    const token_start = (std.mem.indexOf(u8, a.written(), token_marker) orelse return error.TestUnexpectedResult) + token_marker.len;
    const token_tail = a.written()[token_start..];
    const token_len = std.mem.indexOfScalar(u8, token_tail, '\r') orelse return error.TestUnexpectedResult;
    var token_buf: [session_resume_credential.local_text_len]u8 = undefined;
    @memcpy(token_buf[0..token_len], token_tail[0..token_len]);
    const resume_token = token_buf[0..token_len];
    closeFd(fd_a);
    fd_a_open = false;
    testSleepMs(50);

    // Session B: fresh SASL-oper login on the same account. Registration
    // elevates it (381); the exact resume credential then restores the detached
    // ghost. The restore must NOT downgrade the live elevation.
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try saslPlainPrelude(fd_b, "admin", "onyx");
    try writeAllFd(fd_b, "NICK TempOper\r\nUSER webchat 0 * :Webchat\r\n");
    try recvUntil(&b, " 381 TempOper ", 200);
    var resume_line: [160]u8 = undefined;
    try writeAllFd(fd_b, try std.fmt.bufPrint(&resume_line, "SESSION RESUME {s}\r\n", .{resume_token}));
    try recvUntil(&b, "SESSION RESUME: exact session restored", 200);
    try recvUntil(&b, "NICK :trev", 200);
    try recvUntil(&b, "JOIN #ops", 200);

    // Existing #ops members must see the derived `*` immediately, mirroring a
    // normal oper JOIN — not only on the reclaiming client's projected NAMES.
    try recvUntil(&watcher, "MODE #ops +Y trev", 200);

    // The reclaimed session must still hold its granted privileges: a bare
    // SHUN (list) requires .client_moderate — it must succeed, never 481.
    b.reset();
    try writeAllFd(fd_b, "SHUN\r\n");
    try recvUntil(&b, "SHUN: end of list", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 481 ") == null);
}

test "threaded server: SESSION RESUME oper prefix when claimant already joined before restore" {
    // Regression: the claimant JOINs the target channel BEFORE presenting its
    // resume credential, so restore plans no logical JOIN for that channel (the
    // claimant is already a world member) and `broadcastJoin` — the only other
    // emitter of the derived `*` — never runs. Existing peers would keep
    // rendering the reclaimed oper unprefixed until their next NAMES.
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-resume-oper-prefix.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .session_resume_composite_issuance = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_w = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_w);
    var watcher = LiveClient{ .fd = fd_w };
    try writeAllFd(fd_w, "NICK Alice\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&watcher, " 001 Alice ", 200);
    try writeAllFd(fd_w, "JOIN #ops\r\n");
    try recvUntil(&watcher, " 366 Alice #ops ", 200);
    watcher.reset();

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    var fd_a_open = true;
    defer if (fd_a_open) closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };
    try saslPlainPrelude(fd_a, "admin", "onyx");
    try writeAllFd(fd_a, "NICK trev\r\nUSER trev 0 * :Trev\r\n");
    try recvUntil(&a, " 381 trev ", 200);
    a.reset();
    try writeAllFd(fd_a, "JOIN #ops\r\n");
    try recvUntil(&a, " 366 trev #ops ", 200);
    a.reset();
    try writeAllFd(fd_a, "SESSION TOKEN\r\n");
    try recvUntil(&a, "SESSION TOKEN ", 200);
    const token_marker = "SESSION TOKEN ";
    const token_start = (std.mem.indexOf(u8, a.written(), token_marker) orelse return error.TestUnexpectedResult) + token_marker.len;
    const token_tail = a.written()[token_start..];
    const token_len = std.mem.indexOfScalar(u8, token_tail, '\r') orelse return error.TestUnexpectedResult;
    var token_buf: [session_resume_credential.local_text_len]u8 = undefined;
    @memcpy(token_buf[0..token_len], token_tail[0..token_len]);
    const resume_token = token_buf[0..token_len];
    closeFd(fd_a);
    fd_a_open = false;
    testSleepMs(50);

    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try saslPlainPrelude(fd_b, "admin", "onyx");
    try writeAllFd(fd_b, "NICK TempOper\r\nUSER webchat 0 * :Webchat\r\n");
    try recvUntil(&b, " 381 TempOper ", 200);
    // Join before presenting the exact resume credential — this leaves the
    // claimant already present in world when restore plans channel replay.
    try writeAllFd(fd_b, "JOIN #ops\r\n");
    try recvUntil(&b, " 366 TempOper #ops ", 200);
    b.reset();
    var resume_line: [160]u8 = undefined;
    try writeAllFd(fd_b, try std.fmt.bufPrint(&resume_line, "SESSION RESUME {s}\r\n", .{resume_token}));
    try recvUntil(&b, "SESSION RESUME: exact session restored", 200);
    try recvUntil(&watcher, "MODE #ops +Y trev", 200);
}

test "threaded server: mesh-token local resume restores detached snapshot" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var identity = try node_identity.fromSeed(@splat(0x5e), "mesh-token-resume-test");
    defer identity.deinit();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-mesh-session-resume.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    const cfg = Config{ .host = "127.0.0.1", .port = 0, .node_id = identity.shortId(), .node_identity = &identity, .account_services = &services, .mesh_pass = "mesh-reclaim-secret", .crypto_io = std.testing.io };
    var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    var fd_a_open = true;
    defer if (fd_a_open) closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK trev\r\nUSER trev 0 * :Trev\r\n");
    try recvUntil(&a, " 001 trev ", 200);
    try writeAllFd(fd_a, "REGISTER trev * correcthorse\r\n");
    try recvUntil(&a, "REGISTER SUCCESS trev", 200);
    a.reset();
    try writeAllFd(fd_a, "JOIN #root,#ops\r\n");
    try recvUntil(&a, " 366 trev #root ", 200);
    try recvUntil(&a, " 366 trev #ops ", 200);

    a.reset();
    try writeAllFd(fd_a, "SESSION TOKEN\r\n");
    try recvUntil(&a, "SESSION MTOKEN ", 200);
    const marker = "SESSION MTOKEN ";
    const mtok_start = (std.mem.indexOf(u8, a.written(), marker) orelse return error.TestUnexpectedResult) + marker.len;
    const mtok_tail = a.written()[mtok_start..];
    const mtok_cr = std.mem.indexOfScalar(u8, mtok_tail, '\r') orelse return error.TestUnexpectedResult;
    const mtok_len = std.mem.indexOfScalar(u8, mtok_tail[0..mtok_cr], ' ') orelse mtok_cr;
    if (mtok_len > 1024) return error.TestUnexpectedResult;
    var mtok_buf: [1024]u8 = undefined;
    @memcpy(mtok_buf[0..mtok_len], mtok_tail[0..mtok_len]);
    const mtok = mtok_buf[0..mtok_len];

    try writeAllFd(fd_b, "NICK Helper\r\nUSER helper 0 * :Helper\r\n");
    try recvUntil(&b, " 001 Helper ", 200);
    b.reset();
    try writeAllFd(fd_b, "IDENTIFY trev correcthorse\r\n");
    try recvUntil(&b, "You are now identified as trev", 200);

    closeFd(fd_a);
    fd_a_open = false;
    testSleepMs(50);

    b.reset();
    var resume_line: [1200]u8 = undefined;
    const line = try std.fmt.bufPrint(&resume_line, "SESSION RESUME {s}\r\n", .{mtok});
    try writeAllFd(fd_b, line);
    try recvUntil(&b, "SESSION RESUME: session restored (cross-server)", 200);
    try recvUntil(&b, "NICK :trev", 200);
    try recvUntil(&b, "JOIN #root", 200);
    try recvUntil(&b, "JOIN #ops", 200);

    b.reset();
    try writeAllFd(fd_b, "WHOIS trev\r\n");
    try recvUntil(&b, " 318 trev trev ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "Helper") == null);
}

test "threaded server: one mesh credential attaches multiple live clients without nonce races" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const mesh_key = "unit-mesh-reclaim-key";
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .mesh_pass = mesh_key,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // Ghost owner A (attached for now) and the reclaiming live client B.
    const a_id = try addTestLocalClient(&server, "ghosta", "acct");
    const b_id = try addTestLocalClient(&server, "liveb", "acct");
    const b_conn = server.connFor(b_id).?;
    const a_cid = monitorIdFromClient(a_id);

    // Recover A's tracked reclaim token and seal ONE mesh token around it.
    var sbuf: [sessions_mod.snapshot_capacity]sessions_mod.Session = undefined;
    var a_token: ?sessions_mod.Token = null;
    for (server.sessions.sessionsInto("acct", &sbuf)) |s| {
        if (s.client == a_cid) a_token = s.token;
    }
    const token = a_token orelse return error.TestUnexpectedResult;
    const token_hex = std.fmt.bytesToHex(token, .lower);
    const now = server.meshWallMs();
    const fields = session_reclaim_mesh.ReclaimFields{
        .account = "acct",
        .session_id = &token_hex,
        .origin_node = server.serverName(),
        .issued_ms = now,
        .expiry_ms = now + 60_000,
        .nonce = 0x1122_3344_5566_7788,
    };
    var raw: [512]u8 = undefined;
    const n = try session_reclaim_mesh.seal(mesh_key, fields, &raw);
    var hex_buf: [1024]u8 = undefined;
    const mesh_hex = Server.toHexLower(raw[0..n], &hex_buf);
    var line_buf: [1200]u8 = undefined;
    const resume_txt = try std.fmt.bufPrint(&line_buf, "SESSION RESUME {s}", .{mesh_hex});
    var parsed = try irc_line.parseLine(resume_txt);

    // 1) While A is still attached, B joins the same logical session. A remains
    // live and both attachment rows carry the stable token.
    try server.handleSessionResume(b_id, b_conn, "acct", &parsed);
    try expectContains(b_conn.send_buf[0..b_conn.send_len], "attached to live mesh session");
    try std.testing.expect(server.sessions.clientHasToken("acct", a_cid, token));
    try std.testing.expect(server.sessions.clientHasToken("acct", monitorIdFromClient(b_id), token));
    try std.testing.expect(server.connFor(a_id) != null);

    // 2) A detaches, but B remains a live source for the same group.
    try std.testing.expect(server.sessions.markDetachedWithSnapshot("acct", a_cid, null));
    const c_id = try addTestLocalClient(&server, "livec", "acct");
    const c_conn = server.connFor(c_id).?;
    try server.handleSessionResume(c_id, c_conn, "acct", &parsed);
    try expectContains(c_conn.send_buf[0..c_conn.send_len], "attached to live mesh session");
    try std.testing.expect(server.sessions.clientHasToken("acct", monitorIdFromClient(c_id), token));
}

test "threaded server: session reclaim local restore failure leaves the ghost reclaimable" {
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

    const a_id = try addTestLocalClient(&server, "ghostc", "acct2");
    const b_id = try addTestLocalClient(&server, "lived", "acct2");
    const b_conn = server.connFor(b_id).?;
    const a_cid = monitorIdFromClient(a_id);

    var sbuf: [sessions_mod.snapshot_capacity]sessions_mod.Session = undefined;
    var a_token: ?sessions_mod.Token = null;
    for (server.sessions.sessionsInto("acct2", &sbuf)) |s| {
        if (s.client == a_cid) a_token = s.token;
    }
    const token = a_token orelse return error.TestUnexpectedResult;
    const token_hex = std.fmt.bytesToHex(token, .lower);

    // Detach the ghost with a CORRUPT snapshot so the restore decode fails.
    try std.testing.expect(server.sessions.markDetachedWithSnapshot("acct2", a_cid, "not-a-migration-snapshot"));

    var line_buf: [64]u8 = undefined;
    const resume_txt = try std.fmt.bufPrint(&line_buf, "SESSION RESUME {s}", .{token_hex});
    var parsed = try irc_line.parseLine(resume_txt);
    try server.handleSessionResume(b_id, b_conn, "acct2", &parsed);

    // The failure is reported AND the ghost (with its snapshot) survives for a
    // later reclaim — the old order removed it before attempting the restore.
    try expectContains(b_conn.send_buf[0..b_conn.send_len], "session restore failed");
    try expectContains(b_conn.send_buf[0..b_conn.send_len], "WARN SESSION TEMPORARILY_UNAVAILABLE");
    try std.testing.expect(server.sessions.findTokenSessionInAccount("acct2", token) != null);
    const snap = server.sessions.copyDetachedSnapshotInAccount(std.testing.allocator, "acct2", token) catch null;
    defer if (snap) |bytes| std.testing.allocator.free(bytes);
    try std.testing.expect(snap != null);

    // Onyx immediately asks for TOKEN after RESUME. The first request after a
    // retryable failure must not overwrite the old stored credential. A second
    // explicit request is the user's escape hatch to replace it.
    b_conn.resume_autojoin_deferred = true;
    b_conn.resume_autojoin_deadline_ms = platform.monotonicMillis() + 10_000;
    b_conn.send_len = 0;
    var token_line = try irc_line.parseLine("SESSION TOKEN");
    try server.handleSession(b_id, b_conn, &token_line);
    try expectContains(b_conn.send_buf[0..b_conn.send_len], "WARN SESSION RESUME_CREDENTIAL_PRESERVED");
    try std.testing.expect(std.mem.indexOf(u8, b_conn.send_buf[0..b_conn.send_len], ":SESSION TOKEN ") == null);
    try std.testing.expect(b_conn.resume_autojoin_deferred);
    b_conn.send_len = 0;
    try server.handleSession(b_id, b_conn, &token_line);
    try expectContains(b_conn.send_buf[0..b_conn.send_len], "SESSION TOKEN ");
    try std.testing.expect(!b_conn.resume_autojoin_deferred);
}

test "SESSION RESUME retry latch clears on terminal and already-attached attempts" {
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

    const account = "resume-latch";
    const ghost_id = try addTestLocalClient(&server, "LatchGhost", account);
    const claimant_id = try addTestLocalClient(&server, "LatchClaimant", account);
    const claimant = server.connFor(claimant_id).?;
    const ghost_cid = monitorIdFromClient(ghost_id);
    const claimant_cid = monitorIdFromClient(claimant_id);
    const token = server.sessions.resumeHandleForClient(account, ghost_cid).?.token;
    try std.testing.expect(server.sessions.markDetachedWithSnapshot(account, ghost_cid, "corrupt-resume-image"));
    const token_hex = std.fmt.bytesToHex(token, .lower);
    var line_buf: [64]u8 = undefined;
    var resume_line = try irc_line.parseLine(try std.fmt.bufPrint(&line_buf, "SESSION RESUME {s}", .{token_hex}));

    // A retryable restore re-arms an already-expired autojoin hold. The sweep
    // immediately after WARN must not release the temporary identity.
    claimant.resume_autojoin_deferred = true;
    claimant.resume_autojoin_deadline_ms = server.nowMs() - 1;
    try server.handleSessionResume(claimant_id, claimant, account, &resume_line);
    try std.testing.expect(claimant.preserve_resume_credential_once);
    try std.testing.expect(claimant.resume_autojoin_deadline_ms > server.nowMs());
    server.sweepDeferredSessionAutojoins();
    try std.testing.expect(claimant.resume_autojoin_deferred);

    // A terminal next attempt owns its own latch state; it cannot inherit the
    // prior WARN and block the following SESSION TOKEN request.
    claimant.send_len = 0;
    var terminal_line = try irc_line.parseLine("SESSION RESUME 00000000000000000000000000000000");
    try server.handleSessionResume(claimant_id, claimant, account, &terminal_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "INVALID_TOKEN");
    try std.testing.expect(!claimant.preserve_resume_credential_once);

    // Recreate a retryable outcome, then model convergence attaching this exact
    // physical client before its next request. The idempotent already-attached
    // result must clear the sticky latch and finish the deferred autojoin hold.
    claimant.send_len = 0;
    try server.handleSessionResume(claimant_id, claimant, account, &resume_line);
    try std.testing.expect(claimant.preserve_resume_credential_once);
    const attached = try server.sessions.attachReportingEviction(account, claimant_cid, token, 2);
    server.finalizeAttachEviction(attached);
    claimant.send_len = 0;
    try server.handleSessionResume(claimant_id, claimant, account, &resume_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "already attached to this session");
    try std.testing.expect(!claimant.preserve_resume_credential_once);
    try std.testing.expect(!claimant.resume_autojoin_deferred);
}

test "SESSION RESUME composite rejects malformed terminal and forged exact authority without downgrade" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xd1)), "resume-security");
    defer identity.deinit();
    var foreign_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xd2)), "resume-security-foreign");
    defer foreign_identity.deinit();
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .server_name = "resume-security.test",
        .node_identity = &identity,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "resume-security";
    const target_id = try addTestLocalClient(&server, "SecurityTarget", account);
    const claimant_id = try addTestLocalClient(&server, "SecurityClaimant", account);
    const target_handle = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(target_id),
    ) orelse return error.TestUnexpectedResult;
    const target_aid = target_handle.attachment_id orelse return error.TestUnexpectedResult;
    const claimant = server.connFor(claimant_id) orelse return error.TestUnexpectedResult;

    // A recognized SRM2 prefix is strict: malformed authority is terminal and
    // cannot fall through into either bare local-token or SRM1 parsing.
    var malformed = try irc_line.parseLine("SESSION RESUME srm2l.not-a-token.not-an-attachment");
    try server.handleSessionResume(claimant_id, claimant, account, &malformed);
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION INVALID_TOKEN");
    try std.testing.expect(server.sessions.findAttachmentSessionInAccount(
        account,
        target_handle.token,
        target_aid,
    ) != null);

    // A correctly encoded exact selector for a live attachment is terminal,
    // and an unknown physical id is distinctly terminal. Neither arms retry.
    claimant.send_len = 0;
    const live_credential = try session_resume_credential.encodeLocal(target_handle.token, target_aid);
    var line_buf: [1600]u8 = undefined;
    var live_line = try irc_line.parseLine(try std.fmt.bufPrint(
        &line_buf,
        "SESSION RESUME {s}",
        .{live_credential},
    ));
    try server.handleSessionResume(claimant_id, claimant, account, &live_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION ATTACHMENT_IN_USE");
    try std.testing.expect(!claimant.preserve_resume_credential_once);

    claimant.send_len = 0;
    const absent_aid = sessions_mod.AttachmentId.fromBytes(@as([16]u8, @splat(0xee))) catch unreachable;
    const absent_credential = try session_resume_credential.encodeLocal(target_handle.token, absent_aid);
    var absent_line = try irc_line.parseLine(try std.fmt.bufPrint(
        &line_buf,
        "SESSION RESUME {s}",
        .{absent_credential},
    ));
    try server.handleSessionResume(claimant_id, claimant, account, &absent_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION NO_ATTACHMENT");
    try std.testing.expect(!claimant.preserve_resume_credential_once);

    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    const base_claim = session_reclaim_attachment.Claim{
        .kind = .exact_restore,
        .account = account,
        .group_token = target_handle.token,
        .attachment_id = target_aid,
        .origin_node = identity.shortId(),
        .destination_node = identity.shortId(),
        .issued_at_ms = now,
        .expires_at_ms = now + @as(i64, @intCast(LinuxServer.mesh_reclaim_ttl_ms)),
        .nonce = 7,
    };
    const local_wire = try session_reclaim_attachment.encodeClaim(
        std.testing.allocator,
        base_claim,
        &identity.sign_kp,
    );
    defer std.testing.allocator.free(local_wire);
    var local_hex_buf: [session_reclaim_attachment.max_claim_wire_len * 2]u8 = undefined;
    const local_hex = LinuxServer.toHexLower(local_wire, &local_hex_buf);

    // The textual attachment suffix is independently bound to the signed
    // claim, so replacing only the suffix fails before target selection.
    claimant.send_len = 0;
    var mesh_text_buf: [1600]u8 = undefined;
    const suffix_tampered = try session_resume_credential.encodeMesh(
        &mesh_text_buf,
        local_hex,
        absent_aid,
    );
    var suffix_line = try irc_line.parseLine(try std.fmt.bufPrint(
        &line_buf,
        "SESSION RESUME {s}",
        .{suffix_tampered},
    ));
    try server.handleSessionResume(claimant_id, claimant, account, &suffix_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION INVALID_TOKEN");

    // A valid signature for another account cannot be replayed by this account.
    var wrong_account_claim = base_claim;
    wrong_account_claim.account = "other-account";
    const wrong_account_wire = try session_reclaim_attachment.encodeClaim(
        std.testing.allocator,
        wrong_account_claim,
        &identity.sign_kp,
    );
    defer std.testing.allocator.free(wrong_account_wire);
    var wrong_account_hex_buf: [session_reclaim_attachment.max_claim_wire_len * 2]u8 = undefined;
    const wrong_account_hex = LinuxServer.toHexLower(wrong_account_wire, &wrong_account_hex_buf);
    const wrong_account_text = try session_resume_credential.encodeMesh(
        &mesh_text_buf,
        wrong_account_hex,
        target_aid,
    );
    claimant.send_len = 0;
    var wrong_account_line = try irc_line.parseLine(try std.fmt.bufPrint(
        &line_buf,
        "SESSION RESUME {s}",
        .{wrong_account_text},
    ));
    try server.handleSessionResume(claimant_id, claimant, account, &wrong_account_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION INVALID_TOKEN");

    // A cryptographically valid claim from a node without an authenticated
    // secured route is untrusted, even when all payload fields otherwise match.
    var foreign_claim = base_claim;
    foreign_claim.origin_node = foreign_identity.shortId();
    foreign_claim.destination_node = foreign_identity.shortId();
    const foreign_wire = try session_reclaim_attachment.encodeClaim(
        std.testing.allocator,
        foreign_claim,
        &foreign_identity.sign_kp,
    );
    defer std.testing.allocator.free(foreign_wire);
    var foreign_hex_buf: [session_reclaim_attachment.max_claim_wire_len * 2]u8 = undefined;
    const foreign_hex = LinuxServer.toHexLower(foreign_wire, &foreign_hex_buf);
    const foreign_text = try session_resume_credential.encodeMesh(
        &mesh_text_buf,
        foreign_hex,
        target_aid,
    );
    claimant.send_len = 0;
    var foreign_line = try irc_line.parseLine(try std.fmt.bufPrint(
        &line_buf,
        "SESSION RESUME {s}",
        .{foreign_text},
    ));
    try server.handleSessionResume(claimant_id, claimant, account, &foreign_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION INVALID_TOKEN");

    // The synchronized reactor-0 publication is the only remote trust source.
    // Route results own an allocated name copy, survive publication replacement,
    // and disappear immediately when the authenticated key or live count changes.
    const foreign_signed = try session_reclaim_attachment.decodeClaim(foreign_wire);
    const published_name = "foreign-resume.test";
    const name_copy = try std.testing.allocator.dupe(u8, published_name);
    lockSpin(&server.mesh_peer_identity_mu);
    server.mesh_published_peers.append(std.testing.allocator, .{
        .name = name_copy,
        .node_id = foreign_identity.shortId(),
        .public_key = foreign_identity.sign_kp.public_key,
        .public_key_present = true,
    }) catch |err| {
        std.testing.allocator.free(name_copy);
        server.mesh_peer_identity_mu.unlock();
        return err;
    };
    server.net_peer_count.store(1, .release);
    server.mesh_peer_identity_mu.unlock();
    const published_route = server.trustedReclaimRoute(
        foreign_identity.shortId(),
        foreign_signed,
    ) orelse return error.TestUnexpectedResult;
    defer switch (published_route) {
        .local => {},
        .remote => |remote| std.testing.allocator.free(remote.name),
    };
    switch (published_route) {
        .local => return error.TestUnexpectedResult,
        .remote => |remote| try std.testing.expectEqualStrings(published_name, remote.slice()),
    }
    lockSpin(&server.mesh_peer_identity_mu);
    @memset(server.mesh_published_peers.items[0].name, 0);
    server.mesh_published_peers.items[0].public_key = identity.sign_kp.public_key;
    server.mesh_peer_identity_mu.unlock();
    switch (published_route) {
        .local => return error.TestUnexpectedResult,
        .remote => |remote| try std.testing.expectEqualStrings(published_name, remote.slice()),
    }
    try std.testing.expect(server.trustedReclaimRoute(
        foreign_identity.shortId(),
        foreign_signed,
    ) == null);
    lockSpin(&server.mesh_peer_identity_mu);
    server.mesh_published_peers.items[0].public_key = foreign_identity.sign_kp.public_key;
    server.net_peer_count.store(0, .release);
    server.mesh_peer_identity_mu.unlock();
    try std.testing.expect(server.trustedReclaimRoute(
        foreign_identity.shortId(),
        foreign_signed,
    ) == null);
}

test "SESSION RESUME exact selector moves only its sibling and durable spool" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .session_max_per_account = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "selected-sibling";
    const first_id = try addTestLocalClient(&server, "SelectedOne", account);
    const second_id = try addTestLocalClient(&server, "SelectedTwo", account);
    const claimant_id = try addTestLocalClient(&server, "SelectedClaimant", account);
    const first_cid = monitorIdFromClient(first_id);
    const second_cid = monitorIdFromClient(second_id);
    const claimant_cid = monitorIdFromClient(claimant_id);
    try std.testing.expect(!server.sessions.containsClient(account, claimant_cid));
    const first_handle = server.sessions.resumeHandleForClient(account, first_cid) orelse
        return error.TestUnexpectedResult;
    const first_aid = first_handle.attachment_id orelse return error.TestUnexpectedResult;
    const second_aid = (server.sessions.resumeHandleForClient(account, second_cid) orelse
        return error.TestUnexpectedResult).attachment_id orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.sessions.joinTokenGroup(account, second_cid, first_handle.token));

    const first_conn = server.connFor(first_id) orelse return error.TestUnexpectedResult;
    first_conn.session.addCap(.message_tags);
    first_conn.send_armed = true;
    first_conn.sendq_cap = 0;
    try server.deliverTagged(first_id, .{
        .time_value = "",
        .account = null,
        .msgid = "0123456789ABCDEFGHJKMNPQSA",
    }, ":source!u@h PRIVMSG SelectedOne :selected-first\r\n");
    const second_conn = server.connFor(second_id) orelse return error.TestUnexpectedResult;
    second_conn.session.addCap(.message_tags);
    second_conn.send_armed = true;
    second_conn.sendq_cap = 0;
    try server.deliverTagged(second_id, .{
        .time_value = "",
        .account = null,
        .msgid = "0123456789ABCDEFGHJKMNPQSB",
    }, ":source!u@h PRIVMSG SelectedTwo :selected-second\r\n");
    try std.testing.expect(server.sessions.markDetached(account, first_cid));
    try std.testing.expect(server.sessions.markDetached(account, second_cid));

    const claimant = server.connFor(claimant_id) orelse return error.TestUnexpectedResult;
    const credential = try session_resume_credential.encodeLocal(first_handle.token, first_aid);
    var line_buf: [1600]u8 = undefined;
    var line = try irc_line.parseLine(try std.fmt.bufPrint(
        &line_buf,
        "SESSION RESUME {s}",
        .{credential},
    ));
    try server.handleSessionResume(claimant_id, claimant, account, &line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "SESSION RESUME: exact session reclaimed");

    const rebound = server.sessions.findAttachmentSessionInAccount(
        account,
        first_handle.token,
        first_aid,
    ) orelse return error.TestUnexpectedResult;
    try std.testing.expect(rebound.attached);
    try std.testing.expectEqual(claimant_cid, rebound.client);
    const untouched = server.sessions.findAttachmentSessionInAccount(
        account,
        first_handle.token,
        second_aid,
    ) orelse return error.TestUnexpectedResult;
    try std.testing.expect(!untouched.attached);
    try std.testing.expectEqual(second_cid, untouched.client);
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.pendingCountFor(first_cid));
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.pendingCountFor(claimant_cid));
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.pendingCountFor(second_cid));
    try std.testing.expect(server.attachment_delivery_mu.tryLock());
    server.attachment_delivery_mu.unlock();
}

test "ReleaseSafe SESSION TOKEN reader-first issuance gate defaults legacy and explicitly enables SRM2" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xd3)), "resume-issuance-gate");
    defer identity.deinit();
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .server_name = "resume-issuance.test",
        .node_identity = &identity,
        .crypto_io = std.testing.io,
        .mesh_pass = "resume-issuance-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "IssuanceGate", "issuance-account");
    const conn = server.connFor(id) orelse return error.TestUnexpectedResult;
    var token_line = try irc_line.parseLine("SESSION TOKEN");
    try server.handleSession(id, conn, &token_line);
    const legacy_local = testSessionTokenFromReply(conn.send_buf[0..conn.send_len], "SESSION TOKEN ") orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, session_resume_credential.token_hex_len), legacy_local.len);
    try std.testing.expect(!std.mem.startsWith(u8, legacy_local, "srm2"));
    const legacy_mesh = testSessionTokenFromReply(conn.send_buf[0..conn.send_len], "SESSION MTOKEN ") orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(!std.mem.startsWith(u8, legacy_mesh, "srm2"));

    server.config.session_resume_composite_issuance = true;
    conn.send_len = 0;
    conn.send_offset = 0;
    try server.handleSession(id, conn, &token_line);
    const exact_local = testSessionTokenFromReply(conn.send_buf[0..conn.send_len], "SESSION TOKEN ") orelse
        return error.TestUnexpectedResult;
    const decoded_local = switch (try session_resume_credential.decode(exact_local)) {
        .local => |value| value,
        .mesh => return error.TestUnexpectedResult,
    };
    const handle = server.sessions.resumeHandleForClient(
        "issuance-account",
        monitorIdFromClient(id),
    ) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(handle.token, decoded_local.group_token);
    try std.testing.expect(decoded_local.attachment_id.eql(handle.attachment_id orelse
        return error.TestUnexpectedResult));
    _ = try expectFreshMeshSessionToken(
        conn.send_buf[0..conn.send_len],
        "resume-issuance-secret",
        "issuance-account",
        exact_local,
    );
}

test "E2EE at-cap exact resume hold isolates succeeds on proof and closes on expiry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .session_max_per_account = 1,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "e2ee-cap-success";
    const ghost_id = try addTestLocalClient(&server, "E2eeGhost", account);
    const ghost_cid = monitorIdFromClient(ghost_id);
    const handle = server.sessions.resumeHandleForClient(account, ghost_cid) orelse
        return error.TestUnexpectedResult;
    const aid = handle.attachment_id orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.sessions.markDetached(account, ghost_cid));
    const claimant_id = try addTestLocalClient(&server, "E2eeClaimant", account);
    const claimant = server.connFor(claimant_id) orelse return error.TestUnexpectedResult;
    claimant.session.registration.registered = true;
    claimant.session.addCap(.onyx_e2ee);
    try std.testing.expect(!server.sessions.containsClient(account, monitorIdFromClient(claimant_id)));
    server.armBoundedExactResumeHoldIfNeeded(claimant_id, claimant);
    try std.testing.expect(claimant.resume_autojoin_deferred);
    try std.testing.expect(try server.enforceE2eeSessionEligibility(claimant_id, claimant));

    claimant.send_len = 0;
    try server.processLiveLine(claimant_id, claimant, "JOIN #must-not-join");
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION RESUME_PENDING");
    try std.testing.expect(!server.world.isMember("#must-not-join", worldIdFromClient(claimant_id)));

    const credential = try session_resume_credential.encodeLocal(handle.token, aid);
    var command_buf: [1600]u8 = undefined;
    var resume_line = try irc_line.parseLine(try std.fmt.bufPrint(
        &command_buf,
        "SESSION RESUME {s}",
        .{credential},
    ));
    claimant.send_len = 0;
    try server.handleSessionResume(claimant_id, claimant, account, &resume_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "exact session reclaimed");
    try std.testing.expect(!claimant.resume_autojoin_deferred);
    try std.testing.expect(!claimant.closing);
    try std.testing.expect(server.sessions.clientHasAttachment(
        account,
        monitorIdFromClient(claimant_id),
        handle.token,
        aid,
    ));

    const expiry_account = "e2ee-cap-expiry";
    const expiry_ghost_id = try addTestLocalClient(&server, "ExpiryGhost", expiry_account);
    try std.testing.expect(server.sessions.markDetached(
        expiry_account,
        monitorIdFromClient(expiry_ghost_id),
    ));
    const expiry_id = try addTestLocalClient(&server, "ExpiryClaimant", expiry_account);
    const expiry = server.connFor(expiry_id) orelse return error.TestUnexpectedResult;
    expiry.session.registration.registered = true;
    expiry.session.addCap(.onyx_e2ee);
    server.armBoundedExactResumeHoldIfNeeded(expiry_id, expiry);
    try std.testing.expect(try server.enforceE2eeSessionEligibility(expiry_id, expiry));
    expiry.resume_autojoin_deadline_ms = server.nowMs() - 1;
    server.sweepDeferredSessionAutojoins();
    try std.testing.expect(expiry.closing);
    try std.testing.expect(!expiry.resume_autojoin_deferred);
    try expectContains(expiry.send_buf[0..expiry.send_len], "FAIL E2EEGROUP SESSION_UNAVAILABLE");
}

test "SESSION RESUME legacy local and SRM1 create new without stripping ghost spool" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "legacy-resume.test",
        .crypto_io = std.testing.io,
        .mesh_pass = "legacy-resume-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const Helpers = struct {
        fn exercise(
            srv: *Server,
            account: []const u8,
            target_nick: []const u8,
            claimant_nick: []const u8,
            use_mesh: bool,
        ) !void {
            const target_id = try addTestLocalClient(srv, target_nick, account);
            const claimant_id = try addTestLocalClient(srv, claimant_nick, account);
            const target_cid = monitorIdFromClient(target_id);
            const claimant_cid = monitorIdFromClient(claimant_id);
            const handle = srv.sessions.resumeHandleForClient(account, target_cid) orelse
                return error.TestUnexpectedResult;
            const aid = handle.attachment_id orelse return error.TestUnexpectedResult;
            const target = srv.connFor(target_id) orelse return error.TestUnexpectedResult;
            target.session.addCap(.message_tags);
            target.send_armed = true;
            target.sendq_cap = 0;
            try srv.deliverTagged(target_id, .{
                .time_value = "",
                .account = null,
                .msgid = if (use_mesh) "0123456789ABCDEFGHJKMNPQSD" else "0123456789ABCDEFGHJKMNPQSC",
            }, if (use_mesh)
                ":source!u@h PRIVMSG LegacyMesh :mesh-ghost\r\n"
            else
                ":source!u@h PRIVMSG LegacyLocal :local-ghost\r\n");
            try std.testing.expect(srv.sessions.markDetached(account, target_cid));

            const token_hex = std.fmt.bytesToHex(handle.token, .lower);
            var credential_buf: [1024]u8 = undefined;
            const presented = if (use_mesh) blk: {
                break :blk try testLegacyMeshResumeCredential(
                    &credential_buf,
                    "legacy-resume-secret",
                    account,
                    &token_hex,
                    "legacy-resume.test",
                );
            } else &token_hex;
            var command_buf: [1200]u8 = undefined;
            var line = try irc_line.parseLine(try std.fmt.bufPrint(
                &command_buf,
                "SESSION RESUME {s}",
                .{presented},
            ));
            const claimant = srv.connFor(claimant_id) orelse return error.TestUnexpectedResult;
            try srv.handleSessionResume(claimant_id, claimant, account, &line);
            try expectContains(
                claimant.send_buf[0..claimant.send_len],
                if (use_mesh) "session reclaimed (cross-server)" else "legacy session attached as a new attachment",
            );
            const ghost = srv.sessions.findAttachmentSessionInAccount(
                account,
                handle.token,
                aid,
            ) orelse return error.TestUnexpectedResult;
            try std.testing.expect(!ghost.attached);
            try std.testing.expectEqual(target_cid, ghost.client);
            try std.testing.expect(srv.sessions.clientHasToken(account, claimant_cid, handle.token));
            try std.testing.expectEqual(@as(usize, 1), srv.attachment_delivery_spool.pendingCountFor(target_cid));
            try std.testing.expectEqual(@as(usize, 0), srv.attachment_delivery_spool.pendingCountFor(claimant_cid));
        }
    };

    try Helpers.exercise(&server, "legacy-local-account", "LegacyLocal", "LocalClaimant", false);
    try Helpers.exercise(&server, "legacy-mesh-account", "LegacyMesh", "MeshClaimant", true);
}

test "expired SESSION RESUME retry hold clears TOKEN latch and restores UPGRADE readiness" {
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

    const id = try addTestLocalClient(&server, "ExpiryClient", "expiry-acct");
    const conn = server.connFor(id).?;
    conn.resume_autojoin_deferred = true;
    conn.resume_autojoin_deadline_ms = server.nowMs() - 1;
    conn.preserve_resume_credential_once = true;

    // The bounded in-flight handshake blocks an upgrade, but expiry releases
    // both predecessor-only latches rather than leaving UPGRADE stuck forever.
    try std.testing.expect(!server.prepareSessionReplicaUpgradeBoundary());
    server.sweepDeferredSessionAutojoins();
    try std.testing.expect(!conn.resume_autojoin_deferred);
    try std.testing.expectEqual(@as(i64, 0), conn.resume_autojoin_deadline_ms);
    try std.testing.expect(!conn.preserve_resume_credential_once);
    try std.testing.expect(server.prepareSessionReplicaUpgradeBoundary());

    // Expiry is also a coherent TOKEN boundary: the next explicit request gets
    // the current credential, not a stale retry-preservation warning.
    conn.send_len = 0;
    conn.send_offset = 0;
    conn.send_overflow.clearAndFree(conn.overflow_allocator);
    conn.tls_deferred_plain.clearAndFree(conn.overflow_allocator);
    conn.tls_deferred_charge = 0;
    conn.tls_control_charge = 0;
    var token_line = try irc_line.parseLine("SESSION TOKEN");
    try server.handleSession(id, conn, &token_line);
    try expectContains(conn.send_buf[0..conn.send_len], "SESSION TOKEN ");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "RESUME_CREDENTIAL_PRESERVED") == null);
}

test "manual SESSION RESUME retry preservation expires without autojoin deferral and restores UPGRADE readiness" {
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

    const account = "manual-retry-expiry";
    const ghost_id = try addTestLocalClient(&server, "ManualGhost", account);
    const claimant_id = try addTestLocalClient(&server, "ManualClaimant", account);
    const claimant = server.connFor(claimant_id).?;
    const ghost_cid = monitorIdFromClient(ghost_id);
    const token = server.sessions.resumeHandleForClient(account, ghost_cid).?.token;
    try std.testing.expect(server.sessions.markDetachedWithSnapshot(account, ghost_cid, "corrupt-manual-resume-image"));
    try std.testing.expect(!claimant.resume_autojoin_deferred);

    const token_hex = std.fmt.bytesToHex(token, .lower);
    var line_buf: [64]u8 = undefined;
    var resume_line = try irc_line.parseLine(try std.fmt.bufPrint(&line_buf, "SESSION RESUME {s}", .{token_hex}));
    try server.handleSessionResume(claimant_id, claimant, account, &resume_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "WARN SESSION TEMPORARILY_UNAVAILABLE");
    try std.testing.expect(claimant.preserve_resume_credential_once);
    try std.testing.expect(!claimant.resume_autojoin_deferred);
    try std.testing.expect(claimant.resume_autojoin_deadline_ms > server.nowMs());
    try std.testing.expect(!server.prepareSessionReplicaUpgradeBoundary());

    // A manual retry has no autojoin hold for the old sweep to visit. Its own
    // preservation deadline must still release the predecessor-only UPGRADE gate.
    claimant.resume_autojoin_deadline_ms = server.nowMs() - 1;
    server.sweepDeferredSessionAutojoins();
    try std.testing.expect(!claimant.preserve_resume_credential_once);
    try std.testing.expectEqual(@as(i64, 0), claimant.resume_autojoin_deadline_ms);
    try std.testing.expect(server.prepareSessionReplicaUpgradeBoundary());
}

test "threaded server: explicit detached session resume spool conflict aborts before identity commit" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "atomic-resume";
    const ghost_id = try addTestLocalClient(&server, "Ghost", account);
    const ghost_cid = monitorIdFromClient(ghost_id);
    const ghost_handle = server.sessions.resumeHandleForClient(account, ghost_cid).?;
    const ghost_token = ghost_handle.token;
    const ghost_attachment_id = ghost_handle.attachment_id.?;
    const encoded = try (migration_relay.Snapshot{
        .nick = "Ghost",
        .umodes = "+i",
        .channels = &.{"#resume-target"},
        .channel_modes = &.{world_model.MemberModes.fromModes(&.{.op}).bits},
        .account = account,
    }).encode(allocator);
    defer allocator.free(encoded);
    try std.testing.expect(server.sessions.markDetachedWithSnapshot(account, ghost_cid, encoded));
    server.world.unregisterNick(worldIdFromClient(ghost_id));

    const claimant_id = try addTestLocalClient(&server, "Fresh", account);
    const claimant = server.connFor(claimant_id).?;
    const claimant_cid = monitorIdFromClient(claimant_id);
    const claimant_token = server.sessions.resumeHandleForClient(account, claimant_cid).?.token;
    try server.world.restoreMember(
        "#claimant-old",
        worldIdFromClient(claimant_id),
        world_model.MemberModes.empty(),
    );

    const event_id: attachment_delivery_spool.EventId = @splat(0x7a);
    _ = try server.attachment_delivery_spool.reserveBatch(&.{
        .{
            .client = ghost_cid,
            .event_id = event_id,
            .bytes = ":source!u@h PRIVMSG Ghost :retained\r\n",
        },
        .{
            .client = claimant_cid,
            .event_id = event_id,
            .bytes = ":source!u@h PRIVMSG Fresh :conflict\r\n",
        },
    });
    const spool_before = try server.attachment_delivery_spool.encodeCheckpoint(allocator);
    defer allocator.free(spool_before);

    const exact_credential = try session_resume_credential.encodeLocal(ghost_token, ghost_attachment_id);
    var line_buf: [128]u8 = undefined;
    var resume_line = try irc_line.parseLine(try std.fmt.bufPrint(
        &line_buf,
        "SESSION RESUME {s}",
        .{exact_credential},
    ));
    try server.handleSessionResume(claimant_id, claimant, account, &resume_line);

    try expectContains(claimant.send_buf[0..claimant.send_len], "WARN SESSION TEMPORARILY_UNAVAILABLE");
    try std.testing.expectEqualStrings("Fresh", claimant.session.displayName());
    try std.testing.expect(server.sessions.clientHasToken(account, claimant_cid, claimant_token));
    try std.testing.expect(!server.sessions.clientHasToken(account, claimant_cid, ghost_token));
    try std.testing.expect(server.sessions.findDetachedTokenSessionInAccount(account, ghost_token) != null);
    try std.testing.expect(server.world.isMember("#claimant-old", worldIdFromClient(claimant_id)));
    try std.testing.expect(!server.world.isMember("#resume-target", worldIdFromClient(claimant_id)));
    const spool_after_failure = try server.attachment_delivery_spool.encodeCheckpoint(allocator);
    defer allocator.free(spool_after_failure);
    try std.testing.expectEqualSlices(u8, spool_before, spool_after_failure);

    // Remove only the claimant-side conflict and retry the same still-valid
    // credential. The selected ghost must disappear, and its retained delivery
    // must move to the newly restored physical attachment exactly once.
    _ = server.attachment_delivery_spool.discardAttachment(claimant_cid);
    claimant.send_len = 0;
    try server.handleSessionResume(claimant_id, claimant, account, &resume_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "SESSION RESUME: exact session restored");
    try std.testing.expectEqualStrings("Ghost", claimant.session.displayName());
    try std.testing.expect(server.sessions.clientHasToken(account, claimant_cid, ghost_token));
    try std.testing.expect(server.sessions.resumeHandleForClient(account, ghost_cid) == null);
    try std.testing.expect(!server.attachment_delivery_spool.contains(ghost_cid, event_id));
    try std.testing.expect(server.attachment_delivery_spool.contains(claimant_cid, event_id));
    var retained_buf: [1]attachment_delivery_spool.PendingRecord = undefined;
    const retained = server.attachment_delivery_spool.collectPending(&retained_buf);
    try std.testing.expectEqual(@as(usize, 1), retained.len);
    try std.testing.expectEqual(claimant_cid, retained[0].client);
    try std.testing.expectEqual(event_id, retained[0].event_id);
    try std.testing.expectEqualStrings(":source!u@h PRIVMSG Ghost :retained\r\n", retained[0].bytes);
}

test "SESSION grammar rejects unsupported scope before cache credential or attachment mutation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(allocator, std.testing.io, tmp.dir, "strict-session-grammar.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    const server = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .account_services = &services,
        .session_resume_composite_issuance = true,
        .mesh_pass = "strict-session-grammar-test",
    });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    try server.ensureModuleRuntime();
    const account = "strict-session";
    const caller_id = try addTestLocalClient(server, "StrictCaller", account);
    const target_id = try addTestLocalClient(server, "StrictTarget", account);
    const sibling_id = try addTestLocalClient(server, "StrictSibling", account);
    const caller = server.connFor(caller_id).?;
    const target = server.connFor(target_id).?;
    const sibling = server.connFor(sibling_id).?;
    for ([_]*ConnState{ caller, target, sibling }) |conn| {
        conn.session.registration.registered = true;
        conn.session.addCap(.standard_replies);
    }
    try assignTestSessionAttachment(server, account, caller_id, 0xe1);
    try assignTestSessionAttachment(server, account, target_id, 0xe2);
    try assignTestSessionAttachment(server, account, sibling_id, 0xe3);
    const target_handle = server.sessions.resumeHandleForClient(account, monitorIdFromClient(target_id)).?;
    try std.testing.expect(server.sessions.joinTokenGroup(account, monitorIdFromClient(sibling_id), target_handle.token));
    for ([_]client_model.ClientId{ caller_id, target_id, sibling_id }) |id|
        _ = try server.world.join("#strict-grammar", worldIdFromClient(id));
    var list_line = try irc_line.parseLine("SESSION LIST");
    try server.dispatchRegistered(caller_id, caller, &list_line, "SESSION LIST");
    try expectContains(caller.send_buf[0..caller.send_len], "scope=local-attachment");
    try expectContains(caller.send_buf[0..caller.send_len], "this node's physical attachments only");
    const rows_before = try server.sessions.copySessionsAlloc(allocator, account);
    defer allocator.free(rows_before);
    var target_index: usize = 0;
    var sibling_index: usize = 0;
    var target_sid: [session_sid.sid_hex_len]u8 = undefined;
    for (rows_before, 0..) |row, index| {
        if (row.client == monitorIdFromClient(target_id)) {
            target_index = index + 1;
            target_sid = session_sid.formatSid(session_sid.sidOf(row).?);
        }
        if (row.client == monitorIdFromClient(sibling_id)) sibling_index = index + 1;
    }
    try std.testing.expect(target_index != 0 and sibling_index != 0);
    const cache_rows = try allocator.dupe(u8, std.mem.sliceAsBytes(caller.session_list_cache.rows.items));
    defer allocator.free(cache_rows);
    const cache_account = try allocator.dupe(u8, caller.session_list_cache.account.items);
    defer allocator.free(cache_account);
    const cache_rows_pointer = caller.session_list_cache.rows.items.ptr;
    const cache_account_pointer = caller.session_list_cache.account.items.ptr;
    const cache_epoch = caller.session_list_cache.epoch;
    const list_epoch = server.session_list_epoch;
    const journal_before = try allocator.dupe(u8, std.mem.asBytes(&server.session_drop_journal));
    defer allocator.free(journal_before);
    const spool_before = try server.attachment_delivery_spool.encodeCheckpoint(allocator);
    defer allocator.free(spool_before);
    var ordinal_buf: [96]u8 = undefined;
    var sid_buf: [128]u8 = undefined;
    var multiple_buf: [96]u8 = undefined;
    var resume_buf: [192]u8 = undefined;
    const exact = try session_resume_credential.encodeLocal(target_handle.token, target_handle.attachment_id.?);
    const Case = struct { wire: []const u8, code: []const u8 };
    const cases = [_]Case{
        .{ .wire = try std.fmt.bufPrint(&ordinal_buf, "SESSION DROP #{d} ALL", .{target_index}), .code = "INVALID_PARAMS" },
        .{ .wire = try std.fmt.bufPrint(&sid_buf, "SESSION DROP sid={s} ALL", .{target_sid}), .code = "INVALID_PARAMS" },
        .{ .wire = try std.fmt.bufPrint(&multiple_buf, "SESSION DROP #{d} #{d}", .{ target_index, sibling_index }), .code = "INVALID_PARAMS" },
        .{ .wire = "SESSION LIST ALL", .code = "INVALID_PARAMS" },
        .{ .wire = "SESSION TOKEN ALL", .code = "INVALID_PARAMS" },
        .{ .wire = "SESSION UNKNOWN", .code = "INVALID_SUBCOMMAND" },
        .{ .wire = "SESSION REVOKE", .code = "INVALID_GROUP" },
        .{ .wire = "SESSION LIST MESH ALL", .code = "INVALID_PARAMS" },
        .{ .wire = "SESSION REVOKE group=0123456789abcdef0123456789abcdef ALL", .code = "INVALID_PARAMS" },
        .{ .wire = try std.fmt.bufPrint(&resume_buf, "SESSION RESUME {s} ALL", .{exact}), .code = "INVALID_PARAMS" },
        .{ .wire = "SESSION DROP", .code = "NEED_MORE_PARAMS" },
        .{ .wire = "SESSION RESUME", .code = "INVALID_TOKEN" },
        .{ .wire = "SESSION DROP #0", .code = "INVALID_INDEX" },
    };
    // Exercise both preservation states: a malformed TOKEN must neither expose
    // a credential nor consume the one-shot warning or release autojoin hold.
    for ([_]bool{ false, true }) |preserve| {
        for (cases) |case| {
            caller.send_len = 0;
            caller.send_offset = 0;
            caller.preserve_resume_credential_once = preserve;
            caller.resume_autojoin_deferred = true;
            caller.resume_autojoin_deadline_ms = 912345;
            var parsed = try irc_line.parseLine(case.wire);
            var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
            server.allocator = failing.allocator();
            const result = server.dispatchRegistered(caller_id, caller, &parsed, case.wire);
            server.allocator = allocator;
            try result;
            try std.testing.expect(!failing.has_induced_failure);
            const reply = caller.send_buf[0..caller.send_len];
            try expectContains(reply, "FAIL SESSION ");
            try expectContains(reply, case.code);
            try std.testing.expect(std.mem.indexOf(u8, reply, "SESSION TOKEN ") == null);
            try std.testing.expect(std.mem.indexOf(u8, reply, "SESSION MTOKEN ") == null);
            try std.testing.expectEqual(preserve, caller.preserve_resume_credential_once);
            try std.testing.expect(caller.resume_autojoin_deferred);
            try std.testing.expectEqual(@as(i64, 912345), caller.resume_autojoin_deadline_ms);
            try std.testing.expectEqual(cache_epoch, caller.session_list_cache.epoch);
            try std.testing.expectEqual(list_epoch, server.session_list_epoch);
            try std.testing.expectEqual(cache_rows_pointer, caller.session_list_cache.rows.items.ptr);
            try std.testing.expectEqual(cache_account_pointer, caller.session_list_cache.account.items.ptr);
            try std.testing.expectEqualSlices(u8, cache_rows, std.mem.sliceAsBytes(caller.session_list_cache.rows.items));
            try std.testing.expectEqualSlices(u8, cache_account, caller.session_list_cache.account.items);
            try std.testing.expectEqualSlices(u8, journal_before, std.mem.asBytes(&server.session_drop_journal));
            const rows_after = try server.sessions.copySessionsAlloc(allocator, account);
            defer allocator.free(rows_after);
            try std.testing.expectEqual(rows_before.len, rows_after.len);
            for (rows_before, rows_after) |before, after| try std.testing.expect(std.meta.eql(before, after));
            for ([_]client_model.ClientId{ caller_id, target_id, sibling_id }) |id| {
                const conn = server.connFor(id).?;
                try std.testing.expect(!conn.closing and !conn.session_handoff_checked and !conn.session_handoff_complete);
                try std.testing.expect(server.world.isMember("#strict-grammar", worldIdFromClient(id)));
            }
            const spool_after = try server.attachment_delivery_spool.encodeCheckpoint(allocator);
            defer allocator.free(spool_after);
            try std.testing.expectEqualSlices(u8, spool_before, spool_after);
        }
    }
    caller.preserve_resume_credential_once = false;
    caller.resume_autojoin_deferred = false;
    caller.resume_autojoin_deadline_ms = 0;
}

test "SESSION DROP removes a sibling attachment by LIST index" {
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

    const a_id = try addTestLocalClient(&server, "dropa", "dropacct");
    const b_id = try addTestLocalClient(&server, "dropb", "dropacct");
    const a_conn = server.connFor(a_id).?;
    const b_conn = server.connFor(b_id).?;
    const b_cid = monitorIdFromClient(b_id);
    try server.world.restoreMember("#drop-final", worldIdFromClient(a_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#drop-final", worldIdFromClient(b_id), world_model.MemberModes.empty());

    // LIST from A: both attachments appear; DROP B's index.
    a_conn.send_len = 0;
    var list_line = try irc_line.parseLine("SESSION LIST");
    try server.handleSession(a_id, a_conn, &list_line);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "SESSION LIST");
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "end of session list");

    // Find B's 1-based index in the same snapshot order LIST uses.
    const rows = try server.sessions.copySessionsAlloc(std.testing.allocator, "dropacct");
    defer std.testing.allocator.free(rows);
    var b_idx: usize = 0;
    for (rows, 0..) |row, i| {
        if (row.client == b_cid) b_idx = i + 1;
    }
    try std.testing.expect(b_idx > 0);

    a_conn.send_len = 0;
    var drop_buf: [32]u8 = undefined;
    const drop_txt = try std.fmt.bufPrint(&drop_buf, "SESSION DROP #{d}", .{b_idx});
    var drop_line = try irc_line.parseLine(drop_txt);
    try server.handleSession(a_id, a_conn, &drop_line);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "SESSION DROP #");
    try expectContains(a_conn.send_buf[0..a_conn.send_len], " ok");
    try std.testing.expect(!server.sessions.containsClient("dropacct", b_cid));
    try std.testing.expect(server.sessions.containsClient("dropacct", monitorIdFromClient(a_id)));

    // Cannot drop the caller's own current attachment. Bind to the original
    // LIST snapshot rather than reindexing the leftover row as a fresh #1.
    var a_idx: usize = 0;
    for (rows, 0..) |row, i| {
        if (row.client == monitorIdFromClient(a_id)) a_idx = i + 1;
    }
    try std.testing.expect(a_idx > 0);
    a_conn.send_len = 0;
    var self_drop_buf: [32]u8 = undefined;
    const self_drop_txt = try std.fmt.bufPrint(&self_drop_buf, "SESSION DROP #{d}", .{a_idx});
    var self_drop = try irc_line.parseLine(self_drop_txt);
    try server.handleSession(a_id, a_conn, &self_drop);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "CANNOT_DROP_CURRENT");

    // B was the final exact-token row. Its later close must retain ordinary
    // final-identity behavior (one QUIT), rather than treating an unrelated
    // account attachment as a logical-session successor.
    a_conn.send_len = 0;
    // Model the target's revoke notice completing its SendQ drain. Until that
    // completion, closeConn correctly preserves the slot to avoid UAF on the
    // kernel-owned send buffer and cannot yet publish the final QUIT.
    b_conn.send_armed = false;
    b_conn.send_offset = b_conn.send_len;
    try server.closeConn(b_conn.token, "session revoked");
    {
        const previous = server_mod.current_reactor;
        server_mod.current_reactor = &server.reactors[a_id.shard];
        defer server_mod.current_reactor = previous;
        server.world.lockWrite();
        defer server.world.unlockWrite();
        server.drainAttachmentSpoolForCurrentReactorDeep();
    }
    try expectContains(a_conn.send_buf[0..a_conn.send_len], " QUIT ");
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(a_conn.send_buf[0..a_conn.send_len], " QUIT "));
    try std.testing.expect(!server.hasLocalQuitCapture());
}

fn sessionListSidForClient(haystack: []const u8, idx: usize) ![]const u8 {
    var star_buf: [40]u8 = undefined;
    var dash_buf: [40]u8 = undefined;
    const star = try std.fmt.bufPrint(&star_buf, "SESSION LIST * #{d} ", .{idx});
    const dash = try std.fmt.bufPrint(&dash_buf, "SESSION LIST - #{d} ", .{idx});
    const line_start = std.mem.indexOf(u8, haystack, star) orelse
        (std.mem.indexOf(u8, haystack, dash) orelse return error.TestUnexpectedResult);
    const sid_at = std.mem.indexOfPos(u8, haystack, line_start, " sid=") orelse
        return error.TestUnexpectedResult;
    const hex_start = sid_at + " sid=".len;
    const hex_end = hex_start + session_sid.sid_hex_len;
    if (hex_end > haystack.len) return error.TestUnexpectedResult;
    return haystack[hex_start..hex_end];
}

test "SESSION DROP #n cannot retarget after list snapshot mutation" {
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

    const a_id = try addTestLocalClient(&server, "ordA", "ordacct");
    const b_id = try addTestLocalClient(&server, "ordB", "ordacct");
    const c_id = try addTestLocalClient(&server, "ordC", "ordacct");
    try assignTestSessionAttachment(&server, "ordacct", a_id, 0xa1);
    try assignTestSessionAttachment(&server, "ordacct", b_id, 0xb1);
    try assignTestSessionAttachment(&server, "ordacct", c_id, 0xc1);
    const a_conn = server.connFor(a_id).?;
    const b_cid = monitorIdFromClient(b_id);
    const c_cid = monitorIdFromClient(c_id);

    a_conn.send_len = 0;
    var list_line = try irc_line.parseLine("SESSION LIST");
    try server.handleSession(a_id, a_conn, &list_line);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "sid=");

    const listed = try server.sessions.copySessionsAlloc(std.testing.allocator, "ordacct");
    defer std.testing.allocator.free(listed);
    var b_idx: usize = 0;
    var c_idx: usize = 0;
    for (listed, 0..) |row, i| {
        if (row.client == b_cid) b_idx = i + 1;
        if (row.client == c_cid) c_idx = i + 1;
    }
    try std.testing.expect(b_idx > 0 and c_idx > 0);
    try std.testing.expect(c_idx > b_idx);

    // Removing B shifts C into B's live ordinal. A fresh reindex would drop C.
    try std.testing.expect(server.removeTrackedSession("ordacct", b_cid));
    try std.testing.expect(!server.sessions.containsClient("ordacct", b_cid));
    try std.testing.expect(server.sessions.containsClient("ordacct", c_cid));

    a_conn.send_len = 0;
    var stale_buf: [32]u8 = undefined;
    const stale_txt = try std.fmt.bufPrint(&stale_buf, "SESSION DROP #{d}", .{b_idx});
    var stale_line = try irc_line.parseLine(stale_txt);
    try server.handleSession(a_id, a_conn, &stale_line);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "STALE_LIST");
    try std.testing.expect(server.sessions.containsClient("ordacct", c_cid));
    try std.testing.expect(server.sessions.containsClient("ordacct", monitorIdFromClient(a_id)));

    // The original later ordinal still names C, not a newly inserted row.
    const d_id = try addTestLocalClient(&server, "ordD", "ordacct");
    const d_cid = monitorIdFromClient(d_id);
    a_conn.send_len = 0;
    var drop_c_buf: [32]u8 = undefined;
    const drop_c_txt = try std.fmt.bufPrint(&drop_c_buf, "SESSION DROP #{d}", .{c_idx});
    var drop_c_line = try irc_line.parseLine(drop_c_txt);
    try server.handleSession(a_id, a_conn, &drop_c_line);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], " ok");
    try std.testing.expect(!server.sessions.containsClient("ordacct", c_cid));
    try std.testing.expect(server.sessions.containsClient("ordacct", d_cid));
}

test "SESSION DROP sid revokes exactly one physical attachment and leaves shared-token siblings live" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }

    const a_id = try addTestLocalClient(server, "sidA", "sidacct");
    const b_id = try addTestLocalClient(server, "sidB", "sidacct");
    const c_id = try addTestLocalClient(server, "sidC", "sidacct");
    try assignTestSessionAttachment(server, "sidacct", a_id, 0xa2);
    try assignTestSessionAttachment(server, "sidacct", b_id, 0xb2);
    try assignTestSessionAttachment(server, "sidacct", c_id, 0xc2);
    const a_conn = server.connFor(a_id).?;
    const b_conn = server.connFor(b_id).?;
    const c_conn = server.connFor(c_id).?;
    const a_cid = monitorIdFromClient(a_id);
    const b_cid = monitorIdFromClient(b_id);
    const c_cid = monitorIdFromClient(c_id);
    const a_handle = server.sessions.resumeHandleForClient("sidacct", a_cid).?;
    try std.testing.expect(server.sessions.joinTokenGroup("sidacct", b_cid, a_handle.token));
    // Model the shared rendered identity: B is a same-token attachment with no
    // separate nick lookup, and has overlapping channel authority to union.
    server.world.unregisterNick(worldIdFromClient(b_id));
    try b_conn.session.setNick("sidA");
    try server.world.restoreMember("#sid-drop", worldIdFromClient(a_id), world_model.MemberModes.fromModes(&.{.op}));
    try server.world.restoreMember("#sid-drop", worldIdFromClient(b_id), world_model.MemberModes.fromModes(&.{.voice}));
    // C is a real channel observer, so the later no-QUIT assertion proves the
    // shared logical identity did not flap out of the roster during DROP.
    try server.world.restoreMember("#sid-drop", worldIdFromClient(c_id), world_model.MemberModes.empty());
    const token_hex = std.fmt.bytesToHex(a_handle.token, .lower);
    const sid_rows = try server.sessions.copySessionsAlloc(std.testing.allocator, "sidacct");
    defer std.testing.allocator.free(sid_rows);
    const a_row = for (sid_rows) |row| {
        if (row.client == a_cid) break row;
    } else return error.TestUnexpectedResult;
    const expected_sid = session_sid.formatSid(session_sid.sidOf(a_row).?);

    c_conn.send_len = 0;
    var list_line = try irc_line.parseLine("SESSION LIST");
    try server.handleSession(c_id, c_conn, &list_line);
    const listed = c_conn.send_buf[0..c_conn.send_len];
    try expectContains(listed, "sid=");
    try std.testing.expect(std.mem.indexOf(u8, listed, &token_hex) == null);
    try expectContains(listed, &expected_sid);

    // Caller in the logical session cannot revoke it.
    a_conn.send_len = 0;
    var self_sid_buf: [64]u8 = undefined;
    const self_sid_txt = try std.fmt.bufPrint(&self_sid_buf, "SESSION DROP sid={s}", .{expected_sid});
    var self_sid_line = try irc_line.parseLine(self_sid_txt);
    try server.handleSession(a_id, a_conn, &self_sid_line);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "CANNOT_DROP_CURRENT");
    try std.testing.expect(server.sessions.containsClient("sidacct", a_cid));
    try std.testing.expect(server.sessions.containsClient("sidacct", b_cid));

    c_conn.send_len = 0;
    var drop_sid_buf: [64]u8 = undefined;
    const drop_sid_txt = try std.fmt.bufPrint(&drop_sid_buf, "SESSION DROP {s}", .{expected_sid});
    var drop_sid_line = try irc_line.parseLine(drop_sid_txt);
    try server.handleSession(c_id, c_conn, &drop_sid_line);
    try expectContains(c_conn.send_buf[0..c_conn.send_len], "SESSION DROP sid=");
    try expectContains(c_conn.send_buf[0..c_conn.send_len], " ok");
    try std.testing.expect(!server.sessions.containsClient("sidacct", a_cid));
    try std.testing.expect(server.sessions.containsClient("sidacct", b_cid));
    try std.testing.expect(server.sessions.containsClient("sidacct", c_cid));
    try std.testing.expectEqual(@as(?world_model.ClientId, worldIdFromClient(b_id)), server.world.findNick("sidA"));
    const union_modes = server.world.memberModes("#sid-drop", worldIdFromClient(b_id)).?;
    try std.testing.expect(union_modes.isOperator());
    try std.testing.expect(union_modes.contains(.voice));
    // The prepared ticket atomically makes B the nick owner and installs the
    // union before close; source membership remains until that connection's
    // queued revoke notice drains and closeConn removes its physical World id.
    try std.testing.expect(server.world.memberModes("#sid-drop", worldIdFromClient(a_id)) != null);

    // Drain the close after the Store CAS. The handoff latch prevents closeConn
    // from re-staging against the now-removed source row or emitting a false
    // identity QUIT to the surviving observer.
    c_conn.send_len = 0;
    a_conn.send_armed = false;
    a_conn.send_offset = a_conn.send_len;
    try server.closeConn(a_conn.token, "session revoked");
    try std.testing.expect(server.connFor(a_id) == null);
    try std.testing.expect(std.mem.indexOf(u8, c_conn.send_buf[0..c_conn.send_len], " QUIT ") == null);
    try std.testing.expectEqual(@as(?world_model.ClientId, worldIdFromClient(b_id)), server.world.findNick("sidA"));
    try std.testing.expect(server.world.memberModes("#sid-drop", worldIdFromClient(b_id)).?.isOperator());
    try std.testing.expect(server.world.memberModes("#sid-drop", worldIdFromClient(a_id)) == null);
}

test "SESSION DROP crosses two live reactors and preserves an exact-token sibling identity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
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
    server.fabric = reactor_fabric.ReactorFabric.init(server.allocator, server.reactors.len) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };

    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;

    // The requester and surviving attachment are live shard-0 ConnStates. The
    // exact row being revoked is a real live shard-1 ConnState, not a fabricated
    // SessionStore row with an unreachable ClientId.
    server_mod.current_reactor = &server.reactors[0];
    const requester_id = try addTestLocalClient(server, "CrossObserver", "crossdrop-live");
    const sibling_id = try addTestLocalClient(server, "CrossSibling", "crossdrop-live");
    const requester = server.connFor(requester_id) orelse return error.TestUnexpectedResult;
    const sibling = server.connFor(sibling_id) orelse return error.TestUnexpectedResult;

    server_mod.current_reactor = &server.reactors[1];
    const target_id = try addTestLocalClient(server, "CrossTarget", "crossdrop-live");
    try std.testing.expectEqual(@as(u12, 1), target_id.shard);
    try assignTestSessionAttachment(server, "crossdrop-live", target_id, 0xd1);
    const target = server.connFor(target_id) orelse return error.TestUnexpectedResult;
    const target_cid = monitorIdFromClient(target_id);
    const target_handle = server.sessions.resumeHandleForClient("crossdrop-live", target_cid) orelse
        return error.TestUnexpectedResult;

    // Model two physical attachments beneath one rendered identity. CrossTarget
    // remains the current World nick owner until the reserved commit hands the
    // exact identity and unioned modes to CrossSibling on the other reactor.
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.sessions.joinTokenGroup(
        "crossdrop-live",
        monitorIdFromClient(sibling_id),
        target_handle.token,
    ));
    server.world.unregisterNick(worldIdFromClient(sibling_id));
    try sibling.session.setNick("CrossTarget");
    try server.world.restoreMember(
        "#crossdrop-live",
        worldIdFromClient(target_id),
        world_model.MemberModes.fromModes(&.{.op}),
    );
    try server.world.restoreMember(
        "#crossdrop-live",
        worldIdFromClient(sibling_id),
        world_model.MemberModes.fromModes(&.{.voice}),
    );
    try server.world.restoreMember(
        "#crossdrop-live",
        worldIdFromClient(requester_id),
        world_model.MemberModes.empty(),
    );

    requester.send_len = 0;
    var list_line = try irc_line.parseLine("SESSION LIST");
    try server.handleSession(requester_id, requester, &list_line);
    const rows = try server.sessions.copySessionsAlloc(std.testing.allocator, "crossdrop-live");
    defer std.testing.allocator.free(rows);
    const target_row = for (rows) |row| {
        if (row.client == target_cid) break row;
    } else return error.TestUnexpectedResult;
    const target_sid = session_sid.formatSid(session_sid.sidOf(target_row) orelse
        return error.TestUnexpectedResult);
    try expectContains(requester.send_buf[0..requester.send_len], &target_sid);

    requester.send_len = 0;
    var drop_buf: [64]u8 = undefined;
    const drop_text = try std.fmt.bufPrint(&drop_buf, "SESSION DROP sid={s}", .{target_sid});
    var drop = try irc_line.parseLine(drop_text);
    try server.handleSession(requester_id, requester, &drop);

    try expectContains(requester.send_buf[0..requester.send_len], "SESSION DROP sid=");
    try expectContains(requester.send_buf[0..requester.send_len], " ok");
    try std.testing.expect(!server.sessions.containsClient("crossdrop-live", target_cid));
    try std.testing.expect(server.sessions.clientHasToken(
        "crossdrop-live",
        monitorIdFromClient(sibling_id),
        target_handle.token,
    ));
    try std.testing.expectEqual(@as(usize, 0), server.session_drop_journal.activeCount());
    try std.testing.expectEqual(
        @as(?world_model.ClientId, worldIdFromClient(sibling_id)),
        server.world.findNick("CrossTarget"),
    );
    const inherited_modes = server.world.memberModes("#crossdrop-live", worldIdFromClient(sibling_id)) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(inherited_modes.isOperator());
    try std.testing.expect(inherited_modes.contains(.voice));

    // The target owner consumes the cross-reactor close delivery. This proves
    // both close scheduling and the actual owner-side closure path.
    server_mod.current_reactor = &server.reactors[1];
    server.drainSessionDropControls();
    server.drainFabric();
    try std.testing.expect(target.closing);
    try std.testing.expectEqualStrings("session revoked", target.close_reason);
    try expectContains(target.send_buf[0..target.send_len], "this session was revoked from another device");

    requester.send_len = 0;
    target.send_armed = false;
    target.send_offset = target.send_len;
    try server.closeConn(target.token, "session revoked");
    try std.testing.expect(server.connFor(target_id) == null);

    // Closing the removed physical row must not tear down the shared rendered
    // identity. Drain any cross-shard observer delivery and prove no false QUIT.
    server_mod.current_reactor = &server.reactors[0];
    server.drainFabric();
    try std.testing.expect(std.mem.indexOf(u8, requester.send_buf[0..requester.send_len], " QUIT ") == null);
    try std.testing.expectEqual(
        @as(?world_model.ClientId, worldIdFromClient(sibling_id)),
        server.world.findNick("CrossTarget"),
    );
    try std.testing.expect(server.world.memberModes("#crossdrop-live", worldIdFromClient(sibling_id)) != null);
    try std.testing.expectEqual(@as(usize, 0), server.session_drop_journal.activeCount());
}

test "SESSION DROP fails closed on absent, stale, and account-switched ids" {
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

    const a_id = try addTestLocalClient(&server, "failA", "failacct");
    const b_id = try addTestLocalClient(&server, "failB", "failacct");
    try assignTestSessionAttachment(&server, "failacct", a_id, 0xa3);
    try assignTestSessionAttachment(&server, "failacct", b_id, 0xb3);
    const a_conn = server.connFor(a_id).?;
    const b_cid = monitorIdFromClient(b_id);

    a_conn.send_len = 0;
    var missing = try irc_line.parseLine("SESSION DROP 0123456789abcdef0123456789abcdef");
    try server.handleSession(a_id, a_conn, &missing);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "NO_SUCH_SESSION");

    a_conn.send_len = 0;
    var before_list = try irc_line.parseLine("SESSION DROP #1");
    try server.handleSession(a_id, a_conn, &before_list);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "STALE_LIST");

    a_conn.send_len = 0;
    var list_line = try irc_line.parseLine("SESSION LIST");
    try server.handleSession(a_id, a_conn, &list_line);
    const listed = try server.sessions.copySessionsAlloc(std.testing.allocator, "failacct");
    defer std.testing.allocator.free(listed);
    var b_idx: usize = 0;
    for (listed, 0..) |row, i| {
        if (row.client == b_cid) b_idx = i + 1;
    }
    try std.testing.expect(b_idx > 0);
    const b_sid = try sessionListSidForClient(a_conn.send_buf[0..a_conn.send_len], b_idx);

    server.bumpSessionListEpoch();
    a_conn.send_len = 0;
    var stale_epoch_buf: [32]u8 = undefined;
    const stale_epoch_txt = try std.fmt.bufPrint(&stale_epoch_buf, "SESSION DROP #{d}", .{b_idx});
    var stale_epoch = try irc_line.parseLine(stale_epoch_txt);
    try server.handleSession(a_id, a_conn, &stale_epoch);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "STALE_LIST");
    try std.testing.expect(server.sessions.containsClient("failacct", b_cid));

    a_conn.send_len = 0;
    try server.handleSession(a_id, a_conn, &list_line);
    a_conn.session.loginAs("otheracct");
    server.trackSession(a_id, a_conn);
    a_conn.send_len = 0;
    var switched_buf: [32]u8 = undefined;
    const switched_txt = try std.fmt.bufPrint(&switched_buf, "SESSION DROP #{d}", .{b_idx});
    var switched = try irc_line.parseLine(switched_txt);
    try server.handleSession(a_id, a_conn, &switched);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "STALE_LIST");

    // A real account rebind clears the cache before a later LOGIN can reuse it.
    a_conn.session_list_cache.reset();
    a_conn.session_mesh_page_cache.reset();
    a_conn.session.loginAs("failacct");
    a_conn.send_len = 0;
    try server.handleSession(a_id, a_conn, &switched);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "STALE_LIST");

    a_conn.send_len = 0;
    var absent_sid_buf: [64]u8 = undefined;
    const absent_sid_txt = try std.fmt.bufPrint(&absent_sid_buf, "SESSION DROP sid={s}", .{b_sid});
    var absent_sid = try irc_line.parseLine(absent_sid_txt);
    // B still exists; a SID must not cross the caller's current account.
    a_conn.session.loginAs("otheracct");
    try server.handleSession(a_id, a_conn, &absent_sid);
    try expectContains(a_conn.send_buf[0..a_conn.send_len], "NO_SUCH_SESSION");
    try std.testing.expect(server.sessions.containsClient("failacct", b_cid));
}

test "SESSION DROP leaves an attached foreign-shard row untouched until the reserved handoff protocol exists" {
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

    const caller_id = try addTestLocalClient(&server, "drop-origin", "crossdrop");
    const caller = server.connFor(caller_id).?;
    const foreign_id: client_model.ClientId = .{ .shard = 1, .slot = 7, .gen = 1 };
    const foreign_cid = monitorIdFromClient(foreign_id);
    const foreign_token: sessions_mod.Token = @splat(0x77);
    const foreign_aid = try sessions_mod.AttachmentId.fromBytes(@as([16]u8, @splat(0x78)));
    _ = try server.sessions.attachWithAttachment("crossdrop", foreign_cid, foreign_token, foreign_aid, 1234);

    caller.send_len = 0;
    var list_line = try irc_line.parseLine("SESSION LIST");
    try server.handleSession(caller_id, caller, &list_line);
    const rows = try server.sessions.copySessionsAlloc(std.testing.allocator, "crossdrop");
    defer std.testing.allocator.free(rows);
    const foreign_index = for (rows, 0..) |row, index| {
        if (row.client == foreign_cid) break index + 1;
    } else return error.TestUnexpectedResult;
    const before = for (rows) |row| {
        if (row.client == foreign_cid) break row;
    } else return error.TestUnexpectedResult;

    caller.send_len = 0;
    var drop_buf: [32]u8 = undefined;
    const drop_text = try std.fmt.bufPrint(&drop_buf, "SESSION DROP #{d}", .{foreign_index});
    var drop = try irc_line.parseLine(drop_text);
    try server.handleSession(caller_id, caller, &drop);
    try expectContains(caller.send_buf[0..caller.send_len], "TEMPORARILY_UNAVAILABLE");

    // No fabric control was queued and no foreign ConnState exists in this
    // reactor. The SessionStore selector must therefore remain byte-for-byte
    // equivalent; the World has no foreign client registration to remove.
    const after_rows = try server.sessions.copySessionsAlloc(std.testing.allocator, "crossdrop");
    defer std.testing.allocator.free(after_rows);
    const after = for (after_rows) |row| {
        if (row.client == foreign_cid) break row;
    } else return error.TestUnexpectedResult;
    try std.testing.expectEqual(before.client, after.client);
    try std.testing.expectEqual(before.signon_ms, after.signon_ms);
    try std.testing.expect(std.crypto.timing_safe.eql(sessions_mod.Token, before.token, after.token));
    try std.testing.expect(before.attachment_id.?.eql(after.attachment_id.?));
    try std.testing.expect(after.attached);
    try std.testing.expect(server.sessions.containsClient("crossdrop", foreign_cid));
}

test "closing a token sibling cancels reserved DROP before detaching its row" {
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

    const target_id = try addTestLocalClient(&server, "freeze-a", "freeze-acct");
    const sibling_id = try addTestLocalClient(&server, "freeze-b", "freeze-acct");
    const target_cid = monitorIdFromClient(target_id);
    const sibling_cid = monitorIdFromClient(sibling_id);
    const token = server.sessions.resumeHandleForClient("freeze-acct", target_cid).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("freeze-acct", sibling_cid, token));

    var rows_buf: [sessions_mod.snapshot_capacity]sessions_mod.Session = undefined;
    const target = for (server.sessions.sessionsInto("freeze-acct", &rows_buf)) |row| {
        if (row.client == target_cid) break row;
    } else return error.TestUnexpectedResult;
    const tx = try server.session_drop_journal.begin(.{
        .requester = target_id,
        .account = "freeze-acct",
        .target = LinuxServer.dropJournalSelector(target),
        .target_nick = "freeze-a",
        .reply = .{ .ordinal = 1 },
        .deadline_ms = server.nowU64() + 5_000,
    });
    try std.testing.expectEqual(
        sessions_mod.ReserveDropResult.reserved,
        server.sessions.reserveDrop("freeze-acct", LinuxServer.dropStoreSelector(target), session_drop_tx.reservationId(tx)),
    );
    try server.session_drop_journal.markTargetReserved(tx);

    const sibling = server.connFor(sibling_id).?;
    sibling.send_armed = false;
    sibling.send_offset = sibling.send_len;
    try server.closeConn(sibling.token, "test sibling close");

    try std.testing.expect(server.connFor(sibling_id) == null);
    try std.testing.expectEqual(@as(usize, 0), server.session_drop_journal.activeCount());
    try std.testing.expect(!server.sessions.hasDropReservation("freeze-acct", LinuxServer.dropStoreSelector(target)));
    const after = server.sessions.sessionsInto("freeze-acct", &rows_buf);
    const sibling_row = for (after) |row| {
        if (row.client == sibling_cid) break row;
    } else return error.TestUnexpectedResult;
    try std.testing.expect(!sibling_row.attached);
}

test "SESSION DROP never treats a local target with an unattested foreign token sibling as final" {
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

    const caller_id = try addTestLocalClient(&server, "drop-caller", "foreign-sibling");
    const target_id = try addTestLocalClient(&server, "drop-target", "foreign-sibling");
    const caller = server.connFor(caller_id).?;
    const target_cid = monitorIdFromClient(target_id);
    const token = server.sessions.resumeHandleForClient("foreign-sibling", target_cid).?.token;
    const foreign_id: client_model.ClientId = .{ .shard = 1, .slot = 8, .gen = 1 };
    const foreign_cid = monitorIdFromClient(foreign_id);
    const foreign_aid = try sessions_mod.AttachmentId.fromBytes(@as([16]u8, @splat(0x79)));
    _ = try server.sessions.attachWithAttachment("foreign-sibling", foreign_cid, token, foreign_aid, 2234);

    caller.send_len = 0;
    var list_line = try irc_line.parseLine("SESSION LIST");
    try server.handleSession(caller_id, caller, &list_line);
    const rows = try server.sessions.copySessionsAlloc(std.testing.allocator, "foreign-sibling");
    defer std.testing.allocator.free(rows);
    const target_index = for (rows, 0..) |row, index| {
        if (row.client == target_cid) break index + 1;
    } else return error.TestUnexpectedResult;

    caller.send_len = 0;
    var drop_buf: [32]u8 = undefined;
    const drop_text = try std.fmt.bufPrint(&drop_buf, "SESSION DROP #{d}", .{target_index});
    var drop = try irc_line.parseLine(drop_text);
    try server.handleSession(caller_id, caller, &drop);
    try expectContains(caller.send_buf[0..caller.send_len], "TEMPORARILY_UNAVAILABLE");
    try std.testing.expect(server.sessions.containsClient("foreign-sibling", target_cid));
    try std.testing.expect(server.sessions.containsClient("foreign-sibling", foreign_cid));
    try std.testing.expect(server.connFor(target_id) != null);
}

test "SESSION DROP prefers the current nick-owning sibling among three local token attachments" {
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

    const source_id = try addTestLocalClient(&server, "Tri", "three-way");
    const earlier_id = try addTestLocalClient(&server, "Earlier", "three-way");
    const owner_id = try addTestLocalClient(&server, "Owner", "three-way");
    const source_cid = monitorIdFromClient(source_id);
    const earlier_cid = monitorIdFromClient(earlier_id);
    const owner_cid = monitorIdFromClient(owner_id);
    const token = server.sessions.resumeHandleForClient("three-way", source_cid).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("three-way", earlier_cid, token));
    try std.testing.expect(server.sessions.joinTokenGroup("three-way", owner_cid, token));

    const earlier = server.connFor(earlier_id).?;
    const owner = server.connFor(owner_id).?;
    server.world.unregisterNick(worldIdFromClient(earlier_id));
    server.world.unregisterNick(worldIdFromClient(owner_id));
    try earlier.session.setNick("Tri");
    try owner.session.setNick("Tri");
    // Model two prior handoffs: the later sibling, not the first eligible row,
    // is now authoritative for the rendered nick.
    server.world.unregisterNick(worldIdFromClient(source_id));
    try server.world.registerNick("Tri", worldIdFromClient(owner_id));
    try server.world.restoreMember("#three-way", worldIdFromClient(source_id), world_model.MemberModes.fromModes(&.{.op}));

    const rows = try server.sessions.copySessionsAlloc(std.testing.allocator, "three-way");
    defer std.testing.allocator.free(rows);
    const source = for (rows) |row| {
        if (row.client == source_cid) break row;
    } else return error.TestUnexpectedResult;
    try std.testing.expectEqual(LinuxServer.ListedSessionRevoke.removed, server.revokeAttachedSessionOnLocalOwner("three-way", source));
    try std.testing.expectEqual(@as(?world_model.ClientId, worldIdFromClient(owner_id)), server.world.findNick("Tri"));
    try std.testing.expect(server.world.memberModes("#three-way", worldIdFromClient(owner_id)).?.isOperator());
    try std.testing.expect(server.sessions.containsClient("three-way", earlier_cid));
    try std.testing.expect(server.sessions.containsClient("three-way", owner_cid));
}

test "threaded server: EXTERNAL auto-resume latch excludes certificates and PLAIN" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .sasl_external = test_external_lookup,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const plain_id = try server.rx().clients.alloc(ConnState.init(-1));
    const plain = server.connFor(plain_id).?;
    plain.token = try tokenFromId(plain_id);
    server.injectSessionState(plain);
    plain.session.tls_certfp = "presented-but-not-external";
    try server.processLiveLine(plain_id, plain, "CAP REQ :sasl");
    try server.processLiveLine(plain_id, plain, "AUTHENTICATE PLAIN");
    var raw: [32]u8 = undefined;
    const credentials = "\x00admin\x00onyx";
    const encoded = std.base64.standard.Encoder.encode(&raw, credentials);
    var auth_line_buf: [64]u8 = undefined;
    const auth_line = try std.fmt.bufPrint(&auth_line_buf, "AUTHENTICATE {s}", .{encoded});
    try server.processLiveLine(plain_id, plain, auth_line);
    try std.testing.expectEqualStrings("admin", plain.session.account().?);
    try std.testing.expect(!plain.sasl_external_authenticated);

    const external_id = try server.rx().clients.alloc(ConnState.init(-1));
    const external = server.connFor(external_id).?;
    external.token = try tokenFromId(external_id);
    server.injectSessionState(external);
    external.session.tls_certfp = "verified-certfp";
    try std.testing.expect(!external.sasl_external_authenticated);
    try server.processLiveLine(external_id, external, "CAP REQ :sasl");
    try server.processLiveLine(external_id, external, "AUTHENTICATE EXTERNAL");
    try std.testing.expect(!external.sasl_external_authenticated);
    try server.processLiveLine(external_id, external, "AUTHENTICATE YWRtaW4=");
    try std.testing.expectEqualStrings("admin", external.session.account().?);
    try std.testing.expect(external.sasl_external_authenticated);

    // A later SASL exchange must replace, not inherit, the mechanism proof.
    // Clearing happens as soon as the non-EXTERNAL exchange starts, so even a
    // failed or abandoned re-auth cannot retain tokenless resume authority.
    try server.processLiveLine(external_id, external, "AUTHENTICATE PLAIN");
    try std.testing.expect(!external.sasl_external_authenticated);
}

test "threaded server: EXTERNAL exact account nick auto-attaches one local token and picks canonical among many" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const Clock = struct {
        monotonic_ms: i64 = 1_000,
        fn mono(raw: *anyopaque) i64 {
            return @as(*@This(), @ptrCast(@alignCast(raw))).monotonic_ms;
        }
        fn wall(_: *anyopaque) i64 {
            return platform.realtimeMillis();
        }
        const vtable = reactor_mod.Reactor.VTable{ .nowMillis = mono, .wallMillis = wall };
    };
    var clock = Clock{};
    var diag_phase: enum { setup, first_resume, roster, second_group, candidate, second_resume, attachment, notice } = .setup;
    var diag_same_recency = false;
    var diag_other_newer = false;
    var diag_other_token_greater = false;
    var diag_pick_owner = false;
    var diag_pick_other = false;
    var diag_attached_owner = false;
    var diag_attached_other = false;
    errdefer std.debug.print("EXTERNAL local canonical failure phase={s} equal_recency={} other_newer={} other_token_greater={} pick_owner={} pick_other={} attached_owner={} attached_other={}\n", .{ @tagName(diag_phase), diag_same_recency, diag_other_newer, diag_other_token_greater, diag_pick_owner, diag_pick_other, diag_attached_owner, diag_attached_other });
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .reactor = .{ .ptr = &clock, .vtable = &Clock.vtable },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const owner_id = try addTestLocalClient(&server, "kain", "kain");
    const owner = server.connFor(owner_id).?;
    try server.world.restoreMember(
        "#root",
        worldIdFromClient(owner_id),
        world_model.MemberModes.fromModes(&.{.founder}),
    );
    const claimant_id = try addTestLocalClient(&server, "bootstrap", "kain");
    const claimant = server.connFor(claimant_id).?;
    try claimant.session.setNick("kain");
    try reconcileTestOper(
        &claimant.session,
        oper_mod.OperPrivileges.initMany(&.{.oper_override}),
        "root",
        "Network Operator",
    );
    claimant.sasl_external_authenticated = true;
    try std.testing.expect(server.removeTrackedSession("kain", monitorIdFromClient(claimant_id)));
    const owner_token = server.sessions.resumeHandleForClient("kain", monitorIdFromClient(owner_id)).?.token;
    // Model the reported edge directly: another server-side convergence path
    // has already seated this physical row before EXTERNAL resolves the exact
    // token. Resume must still send the claimant a fresh authoritative roster,
    // without manufacturing any JOIN for either attachment.
    try server.world.restoreMember(
        "#root",
        worldIdFromClient(claimant_id),
        world_model.MemberModes.fromModes(&.{.founder}),
    );
    diag_phase = .first_resume;
    try std.testing.expectEqual(
        LinuxServer.ExternalResumeOutcome.resumed,
        try server.autoResumeExternalSession(
            claimant_id,
            claimant,
            server.externalResumeCandidate(monitorIdFromClient(claimant_id), "kain", "kain"),
        ),
    );
    diag_phase = .roster;
    try std.testing.expect(server.sessions.clientHasToken("kain", monitorIdFromClient(owner_id), owner_token));
    try std.testing.expect(server.sessions.clientHasToken("kain", monitorIdFromClient(claimant_id), owner_token));
    try std.testing.expect(server.connFor(owner_id) != null);
    try std.testing.expect(server.world.isMember("#root", worldIdFromClient(claimant_id)));
    try expectContains(claimant.send_buf[0..claimant.send_len], " 353 kain = #root ");
    try expectContains(claimant.send_buf[0..claimant.send_len], " 366 kain #root ");
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(
        claimant.send_buf[0..claimant.send_len],
        " 353 kain = #root ",
    ));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(
        claimant.send_buf[0..claimant.send_len],
        " 366 kain #root ",
    ));
    try expectSingleNamesNick(
        claimant.send_buf[0..claimant.send_len],
        " 353 kain = #root ",
        "kain",
        "!kain",
    );
    // The physical row already existed: neither claimant nor owner gets a
    // duplicate logical JOIN, and neither side gets +Y churn.
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(
        claimant.send_buf[0..claimant.send_len],
        " JOIN #root",
    ));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(
        owner.send_buf[0..owner.send_len],
        " JOIN #root",
    ));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(
        owner.send_buf[0..owner.send_len],
        " MODE #root +Y kain",
    ));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(
        claimant.send_buf[0..claimant.send_len],
        " MODE #root +Y kain",
    ));

    // A second distinct live token (for example minted on another mesh peer
    // before replicas converged) must not disconnect WeeChat: pick the newest
    // live local attachment as the canonical logical session.
    diag_phase = .second_group;
    // Creating clients in the same real millisecond is not a strict-newer
    // precondition: canonical equal-recency groups use token ordering. Advance
    // the existing test reactor clock before minting this distinct group.
    clock.monotonic_ms = 2_000;
    const other_id = try addTestLocalClient(&server, "other-bootstrap", "kain");
    const other = server.connFor(other_id).?;
    try other.session.setNick("kain");
    const other_token = server.sessions.resumeHandleForClient("kain", monitorIdFromClient(other_id)).?.token;
    try std.testing.expect(!std.crypto.timing_safe.eql(sessions_mod.Token, other_token, owner_token));
    const fresh_id = try addTestLocalClient(&server, "fresh-bootstrap", "kain");
    const fresh = server.connFor(fresh_id).?;
    try fresh.session.setNick("kain");
    fresh.sasl_external_authenticated = true;
    try std.testing.expect(server.removeTrackedSession("kain", monitorIdFromClient(fresh_id)));
    diag_phase = .candidate;
    const diag_rows = try server.sessions.copySessionsAlloc(std.testing.allocator, "kain");
    defer std.testing.allocator.free(diag_rows);
    var diag_owner_recency: i64 = -1;
    var diag_other_recency: i64 = -1;
    for (diag_rows) |diag_row| {
        if (!diag_row.attached) continue;
        if (std.crypto.timing_safe.eql(sessions_mod.Token, diag_row.token, owner_token)) diag_owner_recency = @max(diag_owner_recency, diag_row.signon_ms);
        if (std.crypto.timing_safe.eql(sessions_mod.Token, diag_row.token, other_token)) diag_other_recency = @max(diag_other_recency, diag_row.signon_ms);
    }
    diag_same_recency = diag_owner_recency == diag_other_recency;
    diag_other_newer = diag_other_recency > diag_owner_recency;
    try std.testing.expect(diag_other_newer);
    diag_other_token_greater = std.mem.order(u8, &other_token, &owner_token) == .gt;
    const diag_candidate = server.externalResumeCandidate(monitorIdFromClient(fresh_id), "kain", "kain");
    switch (diag_candidate) {
        .local => |diag_token| {
            diag_pick_owner = std.crypto.timing_safe.eql(sessions_mod.Token, diag_token, owner_token);
            diag_pick_other = std.crypto.timing_safe.eql(sessions_mod.Token, diag_token, other_token);
        },
        else => {},
    }
    diag_phase = .second_resume;
    try std.testing.expectEqual(
        LinuxServer.ExternalResumeOutcome.resumed,
        try server.autoResumeExternalSession(
            fresh_id,
            fresh,
            diag_candidate,
        ),
    );
    diag_phase = .attachment;
    diag_attached_owner = server.sessions.clientHasToken("kain", monitorIdFromClient(fresh_id), owner_token);
    diag_attached_other = server.sessions.clientHasToken("kain", monitorIdFromClient(fresh_id), other_token);
    try std.testing.expect(server.sessions.clientHasToken("kain", monitorIdFromClient(fresh_id), other_token));
    diag_phase = .notice;
    try expectContains(fresh.send_buf[0..fresh.send_len], "certificate-authenticated session restored");
}

test "EXTERNAL canonical equal-time local groups use fixed token order independent of row order" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const lower_id = try addTestLocalClient(&server, "kain", "kain");
    const higher_id = try addTestLocalClient(&server, "other-bootstrap", "kain");
    try server.connFor(higher_id).?.session.setNick("kain");
    const claimant_id = try addTestLocalClient(&server, "claimant", null);
    const lower_token: sessions_mod.Token = @splat(0x11);
    const higher_token: sessions_mod.Token = @splat(0xee);
    // Exercise the actual selector in both row orders with explicit identical
    // sign-on times and known tokens, rather than accepting either random group.
    for ([_]bool{ false, true }) |reverse| {
        try std.testing.expect(server.removeTrackedSession("kain", monitorIdFromClient(lower_id)));
        try std.testing.expect(server.removeTrackedSession("kain", monitorIdFromClient(higher_id)));
        const first_id = if (reverse) higher_id else lower_id;
        const second_id = if (reverse) lower_id else higher_id;
        const first_token = if (reverse) higher_token else lower_token;
        const second_token = if (reverse) lower_token else higher_token;
        _ = try server.sessions.attach("kain", monitorIdFromClient(first_id), first_token, 1_000);
        _ = try server.sessions.attach("kain", monitorIdFromClient(second_id), second_token, 1_000);
        switch (server.externalResumeCandidate(monitorIdFromClient(claimant_id), "kain", "kain")) {
            .local => |chosen| try std.testing.expectEqualSlices(u8, &higher_token, &chosen),
            else => return error.TestUnexpectedResult,
        }
    }
}

test "threaded server: EXTERNAL prefers live local over competing mesh replicas" {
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
    server.pending_migrations = session_migrate.PendingMigrations.init(std.testing.allocator);

    const owner_id = try addTestLocalClient(&server, "kain", "kain");
    const owner_token = server.sessions.resumeHandleForClient("kain", monitorIdFromClient(owner_id)).?.token;
    try server.world.restoreMember(
        "#root",
        worldIdFromClient(owner_id),
        world_model.MemberModes.fromModes(&.{.founder}),
    );

    var origin = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x71)));
    defer origin.deinit();
    const mesh_token: session_migrate.Token = @splat(0x5c);
    try applyTestRemoteSessionReplicaSnapshot(
        &server,
        &origin,
        mesh_token,
        "kain",
        "kain",
        99,
        "+i",
        &.{"#root"},
        &.{world_model.MemberModes.fromModes(&.{.founder}).bits},
    );
    const entry = server.session_replica_store.bestLiveIdentity(
        mesh_token,
        @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64)))),
    ) orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.stageSessionReplicaV2Entry(mesh_token, entry));

    const claimant_id = try addTestLocalClient(&server, "local-wins", "kain");
    const claimant = server.connFor(claimant_id).?;
    try claimant.session.setNick("kain");
    claimant.sasl_external_authenticated = true;
    try std.testing.expect(server.removeTrackedSession("kain", monitorIdFromClient(claimant_id)));
    switch (server.externalResumeCandidate(monitorIdFromClient(claimant_id), "kain", "kain")) {
        .local => |token| try std.testing.expect(std.crypto.timing_safe.eql(sessions_mod.Token, token, owner_token)),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(
        LinuxServer.ExternalResumeOutcome.resumed,
        try server.autoResumeExternalSession(
            claimant_id,
            claimant,
            server.externalResumeCandidate(monitorIdFromClient(claimant_id), "kain", "kain"),
        ),
    );
    try std.testing.expect(server.sessions.clientHasToken("kain", monitorIdFromClient(claimant_id), owner_token));
}

test "threaded server: EXTERNAL picks highest-revision staged mesh replica among many" {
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
    server.pending_migrations = session_migrate.PendingMigrations.init(std.testing.allocator);

    var origin_a = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x72)));
    defer origin_a.deinit();
    var origin_b = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x73)));
    defer origin_b.deinit();
    const older: session_migrate.Token = @splat(0x61);
    const newer: session_migrate.Token = @splat(0x62);
    try applyTestRemoteSessionReplicaSnapshot(
        &server,
        &origin_a,
        older,
        "kain",
        "kain",
        3,
        "+i",
        &.{},
        &.{},
    );
    try applyTestRemoteSessionReplicaSnapshot(
        &server,
        &origin_b,
        newer,
        "kain",
        "kain",
        30,
        "+i",
        &.{"#root"},
        &.{world_model.MemberModes.fromModes(&.{.founder}).bits},
    );
    const now_wall: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    const older_entry = server.session_replica_store.bestLiveIdentity(older, now_wall) orelse
        return error.TestUnexpectedResult;
    const newer_entry = server.session_replica_store.bestLiveIdentity(newer, now_wall) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(server.stageSessionReplicaV2Entry(older, older_entry));
    try std.testing.expect(server.stageSessionReplicaV2Entry(newer, newer_entry));

    const claimant_id = try addTestLocalClient(&server, "mesh-pick", "kain");
    const claimant = server.connFor(claimant_id).?;
    try claimant.session.setNick("kain");
    claimant.sasl_external_authenticated = true;
    try std.testing.expect(server.removeTrackedSession("kain", monitorIdFromClient(claimant_id)));
    switch (server.externalResumeCandidate(monitorIdFromClient(claimant_id), "kain", "kain")) {
        .mesh => |token| try std.testing.expect(std.crypto.timing_safe.eql(sessions_mod.Token, token, newer)),
        else => return error.TestUnexpectedResult,
    }
}

test "threaded server: secured replica permits tokenless EXTERNAL exact account nick resume" {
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
    server.pending_migrations = session_migrate.PendingMigrations.init(std.testing.allocator);

    var origin = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x6e)));
    defer origin.deinit();
    const token: session_migrate.Token = @splat(0x4b);
    try applyTestRemoteSessionReplicaSnapshot(
        &server,
        &origin,
        token,
        "kain",
        "kain",
        7,
        "+i",
        &.{"#root"},
        &.{world_model.MemberModes.fromModes(&.{.founder}).bits},
    );
    const entry = server.session_replica_store.bestLiveIdentity(
        token,
        @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64)))),
    ) orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.stageSessionReplicaV2Entry(token, entry));

    const claimant_id = try addTestLocalClient(&server, "mesh-bootstrap", "kain");
    const claimant = server.connFor(claimant_id).?;
    try claimant.session.setNick("kain");
    try reconcileTestOper(
        &claimant.session,
        oper_mod.OperPrivileges.initMany(&.{.oper_override}),
        "root",
        "Network Operator",
    );
    claimant.sasl_external_authenticated = true;
    try std.testing.expect(server.removeTrackedSession("kain", monitorIdFromClient(claimant_id)));
    try std.testing.expectEqual(
        LinuxServer.ExternalResumeOutcome.resumed,
        try server.autoResumeExternalSession(
            claimant_id,
            claimant,
            server.externalResumeCandidate(monitorIdFromClient(claimant_id), "kain", "kain"),
        ),
    );
    try std.testing.expect(server.sessions.clientHasToken("kain", monitorIdFromClient(claimant_id), token));
    try std.testing.expect(server.world.isMember("#root", worldIdFromClient(claimant_id)));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(
        claimant.send_buf[0..claimant.send_len],
        " MODE #root +Y kain",
    ));
    try expectContains(
        claimant.send_buf[0..claimant.send_len],
        "certificate-authenticated mesh session restored",
    );
}

test "threaded server: first EXTERNAL login proactively publishes its portable session" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x6f)), "external-origin");
    defer identity.deinit();
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .crypto_io = std.testing.io,
        .session_migrate_on_detach = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "kain", "kain");
    const conn = server.connFor(id).?;
    conn.sasl_external_authenticated = true;
    try std.testing.expect(server.removeTrackedSession("kain", monitorIdFromClient(id)));
    try std.testing.expectEqual(
        LinuxServer.ExternalResumeOutcome.fresh,
        try server.autoResumeExternalSession(
            id,
            conn,
            server.externalResumeCandidate(monitorIdFromClient(id), "kain", "kain"),
        ),
    );
    const handle = server.sessions.resumeHandleForClient("kain", monitorIdFromClient(id)).?;
    try std.testing.expect(server.sessions.tokenHasAttachedPortable(handle.token));
    const entry = server.session_replica_store.bestLiveIdentity(
        handle.token,
        @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64)))),
    ) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("kain", entry.account);
    try std.testing.expectEqualStrings("kain", entry.nick);
}

test "threaded server: detached EXTERNAL proof uses bootstrap source tie break" {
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

    const token: sessions_mod.Token = @splat(0x91);
    const low: sessions_mod.ClientId = 41;
    const high: sessions_mod.ClientId = 42;
    _ = try server.sessions.attach("kain", high, token, 100);
    _ = try server.sessions.attach("kain", low, token, 100);
    const kain_snapshot = try (migration_relay.Snapshot{
        .nick = "kain",
        .umodes = "+i",
        .channels = &.{},
        .channel_modes = &.{},
        .realname = "Kain",
        .host = "host",
        .account = "kain",
        .away = "",
        .username = "kain",
        .is_oper = false,
    }).encode(std.testing.allocator);
    defer std.testing.allocator.free(kain_snapshot);
    const other_snapshot = try (migration_relay.Snapshot{
        .nick = "other",
        .umodes = "+i",
        .channels = &.{},
        .channel_modes = &.{},
        .realname = "Other",
        .host = "host",
        .account = "kain",
        .away = "",
        .username = "other",
        .is_oper = false,
    }).encode(std.testing.allocator);
    defer std.testing.allocator.free(other_snapshot);
    try std.testing.expect(server.sessions.markDetachedWithSnapshot("kain", high, kain_snapshot));
    try std.testing.expect(server.sessions.markDetachedWithSnapshot("kain", low, other_snapshot));

    const claimant_id = try addTestLocalClient(&server, "claimant", null);
    switch (server.externalResumeCandidate(
        monitorIdFromClient(claimant_id),
        "kain",
        "kain",
    )) {
        .local => |found| try std.testing.expect(std.crypto.timing_safe.eql(sessions_mod.Token, found, token)),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(server.externalResumeCandidate(
        monitorIdFromClient(claimant_id),
        "kain",
        "other",
    ) == .none);
}

test "threaded server: fresh EXTERNAL publication failure preserves cap ghost byte exact" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .session_max_per_account = 1,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const owner_id = try addTestLocalClient(&server, "old", "kain");
    const owner_handle = server.sessions.resumeHandleForClient("kain", monitorIdFromClient(owner_id)).?;
    const retained = "byte-exact-cap-ghost";
    try std.testing.expect(server.sessions.markDetachedWithSnapshot(
        "kain",
        monitorIdFromClient(owner_id),
        retained,
    ));

    const claimant_id = try addTestLocalClient(&server, "fresh", null);
    const claimant = server.connFor(claimant_id).?;
    claimant.session.loginAs("kain");
    claimant.sasl_external_authenticated = true;
    try std.testing.expectEqual(
        LinuxServer.ExternalResumeOutcome.blocked,
        try server.autoResumeExternalSession(claimant_id, claimant, .none),
    );
    try std.testing.expect(server.sessions.clientHasToken(
        "kain",
        monitorIdFromClient(owner_id),
        owner_handle.token,
    ));
    const copied = (try server.sessions.copyDetachedSnapshotInAccount(
        std.testing.allocator,
        "kain",
        owner_handle.token,
    )).?;
    defer std.testing.allocator.free(copied);
    try std.testing.expectEqualStrings(retained, copied);
    try std.testing.expect(!server.sessions.containsClient("kain", monitorIdFromClient(claimant_id)));
}

test "threaded server: registration EXTERNAL resume applies oper prefix and vhost to siblings" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x70)), "external-registration");
    defer identity.deinit();
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .sasl_external = test_external_lookup,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .crypto_io = std.testing.io,
        .session_migrate_on_detach = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const owner_id = try addTestLocalClient(&server, "admin", "admin");
    var owner = server.connFor(owner_id).?;
    try server.world.restoreMember(
        "#root",
        worldIdFromClient(owner_id),
        world_model.MemberModes.fromModes(&.{.founder}),
    );
    const owner_token = server.sessions.resumeHandleForClient(
        "admin",
        monitorIdFromClient(owner_id),
    ).?.token;
    try std.testing.expect(server.markPortableResumeIssuedForConn(owner_id, owner, "admin"));
    try std.testing.expect(server.shipSessionMigration(owner_id, owner, "admin", owner_token));
    try server.host_requests.submit("admin", "approved.example", server.nowMs());
    try server.host_requests.approve("admin", server.nowMs());

    const claimant_id = try server.rx().clients.alloc(ConnState.init(-1));
    owner = server.connFor(owner_id).?;
    const claimant = server.connFor(claimant_id).?;
    claimant.token = try tokenFromId(claimant_id);
    server.injectSessionState(claimant);
    claimant.session.tls_certfp = "verified-certfp";
    // This direct allocation is a socketless SendQ inspection fixture too.
    if (comptime builtin.os.tag == .openbsd) claimant.test_sendq_capture = true;
    try server.processLiveLine(claimant_id, claimant, "CAP REQ :sasl");
    try server.processLiveLine(claimant_id, claimant, "AUTHENTICATE EXTERNAL");
    try server.processLiveLine(claimant_id, claimant, "AUTHENTICATE YWRtaW4=");
    try server.processLiveLine(claimant_id, claimant, "CAP END");
    try server.processLiveLine(claimant_id, claimant, "NICK admin");
    owner.send_len = 0;
    claimant.send_len = 0;
    try server.processLiveLine(claimant_id, claimant, "USER admin 0 * :Admin Resume");

    try std.testing.expect(claimant.session.registered());
    try std.testing.expect(server.sessions.clientHasToken(
        "admin",
        monitorIdFromClient(claimant_id),
        owner_token,
    ));
    try std.testing.expect(server.world.isMember("#root", worldIdFromClient(claimant_id)));
    // SASL-oper elevation runs during CAP negotiation, BEFORE registration
    // completes and the resume restores #root — so the elevation-time
    // `announceOperPrefixAllChannels` sweep finds the claimant in no channels and
    // announces nothing. The restore path is therefore the only place the derived
    // `*` can reach #root's local members; exactly one +Y must land there (the
    // dedup ring collapses any repeat), for the sibling and the claimant alike.
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(
        owner.send_buf[0..owner.send_len],
        " MODE #root +Y admin",
    ));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(
        claimant.send_buf[0..claimant.send_len],
        " MODE #root +Y admin",
    ));
    try std.testing.expectEqualStrings("approved.example", owner.session.host());
    try std.testing.expectEqualStrings("approved.example", claimant.session.host());
    const published = server.session_replica_store.bestLiveIdentity(
        owner_token,
        @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64)))),
    ) orelse return error.TestUnexpectedResult;
    var snapshot = try migration_relay.Snapshot.decode(std.testing.allocator, published.snapshot);
    defer snapshot.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("approved.example", snapshot.host);
}

test "threaded server: approved account vhost reaches attachments on every reactor" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;

    server_mod.current_reactor = &server.reactors[0];
    const first_id = try addTestLocalClient(&server, "KainA", "kain");
    const first = server.connFor(first_id).?;
    server_mod.current_reactor = &server.reactors[1];
    const second_id = try addTestLocalClient(&server, "KainB", "kain");
    const second = server.connFor(second_id).?;
    second.session.addCap(.chghost);
    second.send_len = second.send_buf.len;
    second.sendq_cap = second.send_buf.len;

    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.applyVhostToAccount("kain", "approved.example"));
    try std.testing.expectEqualStrings("approved.example", first.session.host());
    try std.testing.expectEqualStrings("approved.example", second.session.host());
}

test "threaded server: cap-bound detached EXTERNAL registration preserves and restores exact token" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_external = test_external_lookup,
        .crypto_io = std.testing.io,
        .session_max_per_account = 1,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ghost_id = try addTestLocalClient(&server, "admin", "admin");
    const ghost_cid = monitorIdFromClient(ghost_id);
    const ghost_token = server.sessions.resumeHandleForClient("admin", ghost_cid).?.token;
    const encoded = try (migration_relay.Snapshot{
        .nick = "admin",
        .umodes = "+i",
        .channels = &.{"#root"},
        .channel_modes = &.{world_model.MemberModes.fromModes(&.{.founder}).bits},
        .account = "admin",
    }).encode(std.testing.allocator);
    defer std.testing.allocator.free(encoded);
    try std.testing.expect(server.sessions.markDetachedWithSnapshot("admin", ghost_cid, encoded));
    server.world.unregisterNick(worldIdFromClient(ghost_id));

    const claimant_id = try server.rx().clients.alloc(ConnState.init(-1));
    const claimant = server.connFor(claimant_id).?;
    claimant.token = try tokenFromId(claimant_id);
    server.injectSessionState(claimant);
    claimant.session.tls_certfp = "verified-certfp";
    try server.processLiveLine(claimant_id, claimant, "CAP REQ :sasl");
    try server.processLiveLine(claimant_id, claimant, "AUTHENTICATE EXTERNAL");
    try server.processLiveLine(claimant_id, claimant, "AUTHENTICATE YWRtaW4=");
    try server.processLiveLine(claimant_id, claimant, "CAP END");
    try server.processLiveLine(claimant_id, claimant, "NICK admin");
    try server.processLiveLine(claimant_id, claimant, "USER admin 0 * :Admin Resume");

    try std.testing.expect(server.sessions.clientHasToken("admin", monitorIdFromClient(claimant_id), ghost_token));
    try std.testing.expect(server.world.isMember("#root", worldIdFromClient(claimant_id)));
    var rows: [sessions_mod.snapshot_capacity]sessions_mod.Session = undefined;
    try std.testing.expectEqual(@as(usize, 1), server.sessions.sessionsInto("admin", &rows).len);
}

test "password account attachment joins the live canonical session without replacing its first client" {
    try checkPasswordAttachment(.live);
}

test "password account attachment at capacity waits for exact detached proof" {
    try checkPasswordAttachment(.exact);
}

test "password account attachment can explicitly start fresh with a free slot and nickname" {
    try checkPasswordAttachment(.fresh);
}

test "password account attachment expires the proof after account suspension" {
    try checkPasswordAttachment(.suspended);
}

test "password account attachment expires the proof after password reset" {
    try checkPasswordAttachment(.password_reset);
}

fn checkPasswordAttachment(scenario: enum { live, exact, fresh, suspended, password_reset }) !void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const starts_detached = scenario != .live and scenario != .exact;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(allocator, std.testing.io, tmp.dir, "password-attachment-recovery.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    const account = "test-recover";
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount(account, "correcthorse", &scratch);
    const server = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .account_services = &services,
        .session_max_per_account = if (scenario == .exact) 1 else 2,
        .session_resume_composite_issuance = true,
    });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    try server.ensureModuleRuntime();
    const old = try addTestLocalClient(server, account, account);
    const old_cid = monitorIdFromClient(old);
    const handle = server.sessions.resumeHandleForClient(account, old_cid).?;
    const attachment = handle.attachment_id.?;
    const snapshot = try (migration_relay.Snapshot{
        .nick = account,
        .account = account,
        .umodes = "+i",
        .channels = &.{"#password-restore"},
        .channel_modes = &.{0},
    }).encode(allocator);
    defer allocator.free(snapshot);
    const old_conn = server.connFor(old).?;
    old_conn.session.registration.registered = true;
    old_conn.closing = scenario != .live;
    if (scenario == .live) {
        try server.processLiveLine(old, old_conn, "JOIN #password-restore");
        try std.testing.expect(server.world.isMember("#password-restore", worldIdFromClient(old)));
    } else if (starts_detached) {
        try std.testing.expect(server.sessions.markDetachedWithSnapshot(account, old_cid, snapshot));
        server.world.unregisterNick(worldIdFromClient(old));
    }

    const next = try addTestLocalClient(server, "ClaimantGuest", null);
    const claimant = server.connFor(next).?;
    claimant.is_tls = true;
    claimant.session.registration.registered = true;
    claimant.session.addCap(.standard_replies);
    const claimant_wid = worldIdFromClient(next);
    try server.processLiveLine(next, claimant, "IDENTIFY *ATTACH test-recover correcthorse");
    if (scenario == .live) {
        try expectContains(claimant.send_buf[0..claimant.send_len], "NOTICE test-recover :You are now attached as test-recover");
        const joined = server.sessions.resumeHandleForClient(account, monitorIdFromClient(next)).?;
        try std.testing.expectEqual(handle.token, joined.token);
        try std.testing.expect(!attachment.eql(joined.attachment_id.?));
        try std.testing.expect(server.sessions.clientHasAttachment(account, old_cid, handle.token, attachment));
        try std.testing.expect(server.world.isMember("#password-restore", worldIdFromClient(old)));
        try std.testing.expect(server.world.isMember("#password-restore", claimant_wid));
        return;
    }
    try expectContains(claimant.send_buf[0..claimant.send_len], "NOTICE ClaimantGuest :You are now identified as test-recover");
    try std.testing.expect(claimant.session.account() == null);
    try std.testing.expect(!server.sessions.containsClient(account, monitorIdFromClient(next)));
    if (starts_detached) {
        try std.testing.expect(server.world.findNick(account) == null);
    } else {
        try std.testing.expect(server.world.findNick(account).?.eql(worldIdFromClient(old)));
    }
    try server.processLiveLine(next, claimant, "JOIN #password-restore");
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL JOIN RESUME_PENDING");
    try std.testing.expect(!server.world.isMember("#password-restore", claimant_wid));

    if (scenario == .suspended or scenario == .password_reset) {
        if (scenario == .suspended) {
            _ = try services.setAccountSuspended(account, true, &scratch);
        } else {
            try services.setAccountPasswordForced(account, "different-correcthorse", &scratch);
        }
        try server.processLiveLine(next, claimant, "SESSION TOKEN");
        try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION ACCOUNT_UNAVAILABLE");
        try std.testing.expect(claimant.closing);
        try std.testing.expect(claimant.session.account() == null);
        try std.testing.expect(!server.sessions.containsClient(account, monitorIdFromClient(next)));
        return;
    }

    try server.processLiveLine(next, claimant, "SESSION TOKEN");
    if (starts_detached) {
        try expectContains(claimant.send_buf[0..claimant.send_len], "NOTICE test-recover :SESSION TOKEN srm2l.");
        try std.testing.expectEqualStrings(account, claimant.session.account().?);
        try std.testing.expect(server.world.findNick(account).?.eql(claimant_wid));
        try std.testing.expect(!server.world.isMember("#password-restore", claimant_wid));
        const old_row = server.sessions.findAttachmentSessionInAccount(account, handle.token, attachment).?;
        try std.testing.expect(!old_row.attached);
        var rows: [2]sessions_mod.Session = undefined;
        try std.testing.expectEqual(@as(usize, 2), server.sessions.sessionsInto(account, &rows).len);
        return;
    }
    try expectContains(claimant.send_buf[0..claimant.send_len], "FAIL SESSION RESUME_PENDING");
    try std.testing.expect(!server.sessions.containsClient(account, monitorIdFromClient(next)));

    try std.testing.expect(server.sessions.markDetachedWithSnapshot(account, old_cid, snapshot));
    server.world.unregisterNick(worldIdFromClient(old));
    const exact_credential = try session_resume_credential.encodeLocal(handle.token, attachment);
    var line: [256]u8 = undefined;
    try server.processLiveLine(next, claimant, try std.fmt.bufPrint(&line, "SESSION RESUME {s}", .{&exact_credential}));
    try expectContains(claimant.send_buf[0..claimant.send_len], "SESSION RESUME: exact session restored");
    try std.testing.expectEqualStrings(account, claimant.session.account().?);
    try std.testing.expect(server.world.isMember("#password-restore", claimant_wid));
    try std.testing.expect(server.sessions.clientHasAttachment(account, monitorIdFromClient(next), handle.token, attachment));
    var rows: [2]sessions_mod.Session = undefined;
    try std.testing.expectEqual(@as(usize, 1), server.sessions.sessionsInto(account, &rows).len);
}

test "threaded server: EXTERNAL registration blocks on missing stale or mismatched mesh projection" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const Scenario = enum { missing, stale_revision, mismatched_snapshot };
    for ([_]Scenario{ .missing, .stale_revision, .mismatched_snapshot }) |scenario| {
        var server = Server.init(std.testing.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .sasl_external = test_external_lookup,
            .crypto_io = std.testing.io,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        var origin = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(
            switch (scenario) {
                .missing => 0x71,
                .stale_revision => 0x72,
                .mismatched_snapshot => 0x73,
            },
        )));
        defer origin.deinit();
        const token: session_migrate.Token = @splat(switch (scenario) {
            .missing => 0x51,
            .stale_revision => 0x52,
            .mismatched_snapshot => 0x53,
        });
        try applyTestRemoteSessionReplica(&server, &origin, token, "admin", "admin", 11);
        const entry = server.session_replica_store.bestLiveIdentity(
            token,
            @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64)))),
        ) orelse return error.TestUnexpectedResult;
        if (scenario != .missing) {
            server.pending_migrations = session_migrate.PendingMigrations.init(std.testing.allocator);
            try std.testing.expect(server.stageSessionReplicaV2Entry(token, entry));
            const staged = @constCast(server.pending_migrations.?.get(token).?);
            switch (scenario) {
                .missing => unreachable,
                .stale_revision => staged.replica_revision.?.sequence +%= 1,
                .mismatched_snapshot => staged.snapshot[0] ^= 1,
            }
        }

        const claimant_id = try server.rx().clients.alloc(ConnState.init(-1));
        const claimant = server.connFor(claimant_id).?;
        claimant.token = try tokenFromId(claimant_id);
        server.injectSessionState(claimant);
        claimant.session.tls_certfp = "verified-certfp";
        try server.processLiveLine(claimant_id, claimant, "CAP REQ :sasl");
        try server.processLiveLine(claimant_id, claimant, "AUTHENTICATE EXTERNAL");
        try server.processLiveLine(claimant_id, claimant, "AUTHENTICATE YWRtaW4=");
        try server.processLiveLine(claimant_id, claimant, "CAP END");
        try server.processLiveLine(claimant_id, claimant, "NICK admin");
        try server.processLiveLine(claimant_id, claimant, "USER admin 0 * :Blocked Resume");

        try std.testing.expect(claimant.closing);
        try std.testing.expect(!server.sessions.containsClient("admin", monitorIdFromClient(claimant_id)));
        try expectContains(claimant.send_buf[0..claimant.send_len], "TEMPORARILY_UNAVAILABLE");
    }
}

test "threaded server: local resume joins an attached reusable session" {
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

    const owner_id = try addTestLocalClient(&server, "owner", "sameacct");
    const claimant_id = try addTestLocalClient(&server, "claimant", "sameacct");
    const decoy_id = try addTestLocalClient(&server, "decoy", "sameacct");
    const owner = server.connFor(owner_id).?;
    const claimant = server.connFor(claimant_id).?;
    const decoy = server.connFor(decoy_id).?;
    owner.session.addCap(.away_notify);
    owner.session.addCap(.setname);
    claimant.session.addCap(.away_notify);
    claimant.session.addCap(.setname);
    try server.world.restoreMember("#resume-exact", worldIdFromClient(owner_id), world_model.MemberModes.fromModes(&.{.op}));
    const token = server.sessions.resumeHandleForClient("sameacct", monitorIdFromClient(owner_id)).?.token;
    const token_hex = std.fmt.bytesToHex(token, .lower);
    var line_buf: [64]u8 = undefined;
    var resume_line = try irc_line.parseLine(try std.fmt.bufPrint(&line_buf, "SESSION RESUME {s}", .{token_hex}));

    owner.send_len = 0;
    claimant.send_len = 0;
    try server.handleSessionResume(claimant_id, claimant, "sameacct", &resume_line);
    try expectContains(claimant.send_buf[0..claimant.send_len], "attached to live session");
    try expectContains(claimant.send_buf[0..claimant.send_len], "JOIN #resume-exact");
    try std.testing.expect(std.mem.indexOf(u8, owner.send_buf[0..owner.send_len], "JOIN #resume-exact") == null);
    try std.testing.expectEqual(
        world_model.MemberModes.fromModes(&.{.op}).bits,
        server.world.memberModes("#resume-exact", worldIdFromClient(claimant_id)).?.bits,
    );
    try std.testing.expect(!claimant.preserve_resume_credential_once);
    try std.testing.expect(server.sessions.clientHasToken("sameacct", monitorIdFromClient(owner_id), token));
    try std.testing.expect(server.sessions.clientHasToken("sameacct", monitorIdFromClient(claimant_id), token));
    try std.testing.expect(server.connFor(owner_id) != null);

    // A third exact attachment begins with unrelated local state. Its first
    // RESUME must atomically leave that state under its old identity, then
    // bootstrap only the new socket into the already-live logical session.
    const follower_id = try addTestLocalClient(&server, "follower", "sameacct");
    const follower = server.connFor(follower_id).?;
    follower.session.addCap(.away_notify);
    follower.session.addCap(.setname);
    follower.session.setRealHost("203.0.113.77");
    follower.session.setVisibleHost("cloak.test");
    try server.world.restoreMember("#claimant-extra", worldIdFromClient(follower_id), world_model.MemberModes.empty());

    const observer_id = try addTestLocalClient(&server, "observer", null);
    const observer = server.connFor(observer_id).?;
    try reconcileTestOper(&observer.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    try server.observe.set(
        LinuxServer.observeKey(observer),
        "*!*@203.0.113.77",
        observe_mod.Action.part.bit(),
        server.nowMs(),
    );

    owner.send_len = 0;
    claimant.send_len = 0;
    follower.send_len = 0;
    observer.send_len = 0;
    try server.handleSessionResume(follower_id, follower, "sameacct", &resume_line);
    const first_resume = follower.send_buf[0..follower.send_len];
    try expectContains(first_resume, "attached to live session");
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(first_resume, " PART #claimant-extra"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(first_resume, " NICK :owner"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(first_resume, " JOIN #resume-exact"));
    const part_at = std.mem.indexOf(u8, first_resume, " PART #claimant-extra") orelse return error.TestUnexpectedResult;
    const nick_at = std.mem.indexOf(u8, first_resume, " NICK :owner") orelse return error.TestUnexpectedResult;
    const join_at = std.mem.indexOf(u8, first_resume, " JOIN #resume-exact") orelse return error.TestUnexpectedResult;
    try std.testing.expect(part_at < nick_at and nick_at < join_at);
    try std.testing.expect(std.mem.indexOf(u8, owner.send_buf[0..owner.send_len], " JOIN #resume-exact") == null);
    try std.testing.expect(std.mem.indexOf(u8, claimant.send_buf[0..claimant.send_len], " JOIN #resume-exact") == null);
    try std.testing.expect(!server.world.channelExists("#claimant-extra"));
    try std.testing.expect(server.sessions.clientHasToken("sameacct", monitorIdFromClient(owner_id), token));
    try std.testing.expect(server.sessions.clientHasToken("sameacct", monitorIdFromClient(claimant_id), token));
    try std.testing.expect(server.sessions.clientHasToken("sameacct", monitorIdFromClient(follower_id), token));
    try std.testing.expect(!server.sessions.clientHasToken("sameacct", monitorIdFromClient(decoy_id), token));

    const observed_part = observer.send_buf[0..observer.send_len];
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(observed_part, " OBSERVE part follower!"));
    try expectContains(observed_part, "@203.0.113.77 acct=sameacct #claimant-extra");
    try std.testing.expect(std.mem.indexOf(u8, observed_part, "@cloak.test") == null);

    // Re-presenting the same token on an already-converged attachment is
    // idempotent: it may acknowledge success, but emits no lifecycle event to
    // any of the three siblings and no duplicate OBSERVE record.
    owner.send_len = 0;
    claimant.send_len = 0;
    follower.send_len = 0;
    observer.send_len = 0;
    try server.handleSessionResume(follower_id, follower, "sameacct", &resume_line);
    try expectContains(follower.send_buf[0..follower.send_len], "already attached to this session");
    for ([_]*ConnState{ owner, claimant, follower }) |sibling| {
        const written = sibling.send_buf[0..sibling.send_len];
        try std.testing.expect(std.mem.indexOf(u8, written, " NICK ") == null);
        try std.testing.expect(std.mem.indexOf(u8, written, " JOIN ") == null);
        try std.testing.expect(std.mem.indexOf(u8, written, " PART ") == null);
    }
    try std.testing.expectEqual(@as(usize, 0), observer.send_len);
    try std.testing.expect(!follower.session_mesh_announce_pending);
    try std.testing.expect(!follower.session_mesh_announce_token_bound);
    try std.testing.expect(!follower.session_mesh_announce_requires_authority);
    try std.testing.expectEqual(@as(usize, 0), follower.session_mesh_announce_parts.len);

    // AWAY, SETNAME, and user MODE are identity state, not socket state. Either
    // attachment mutates all sessions and all capable clients observe one
    // reflection while the reusable token remains shared.
    owner.send_len = 0;
    claimant.send_len = 0;
    follower.send_len = 0;
    var away_line = try irc_line.parseLine("AWAY :stepped out");
    try server.handleAway(claimant_id, claimant, &away_line);
    try std.testing.expectEqualStrings("stepped out", owner.session.awayMessage().?);
    try std.testing.expectEqualStrings("stepped out", claimant.session.awayMessage().?);
    try std.testing.expectEqualStrings("stepped out", follower.session.awayMessage().?);
    try std.testing.expect(decoy.session.awayMessage() == null);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(owner.send_buf[0..owner.send_len], " AWAY :stepped out"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(follower.send_buf[0..follower.send_len], " AWAY :stepped out"));

    owner.send_len = 0;
    claimant.send_len = 0;
    follower.send_len = 0;
    var setname_line = try irc_line.parseLine("SETNAME :Shared Person");
    try server.handleSetname(claimant_id, claimant, &setname_line);
    try std.testing.expectEqualStrings("Shared Person", owner.session.realname());
    try std.testing.expectEqualStrings("Shared Person", claimant.session.realname());
    try std.testing.expectEqualStrings("Shared Person", follower.session.realname());
    try std.testing.expect(!std.mem.eql(u8, "Shared Person", decoy.session.realname()));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(owner.send_buf[0..owner.send_len], " SETNAME :Shared Person"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(claimant.send_buf[0..claimant.send_len], " SETNAME :Shared Person"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(follower.send_buf[0..follower.send_len], " SETNAME :Shared Person"));

    owner.send_len = 0;
    claimant.send_len = 0;
    follower.send_len = 0;
    var mode_line = try irc_line.parseLine("MODE owner +iB");
    try server.handleMode(claimant_id, claimant, &mode_line);
    try std.testing.expect(owner.session.hasUmode(.invisible));
    try std.testing.expect(owner.session.hasUmode(.bot));
    try std.testing.expect(claimant.session.hasUmode(.invisible));
    try std.testing.expect(claimant.session.hasUmode(.bot));
    try std.testing.expect(follower.session.hasUmode(.invisible));
    try std.testing.expect(follower.session.hasUmode(.bot));
    try std.testing.expect(!decoy.session.hasUmode(.invisible));
    try std.testing.expect(!decoy.session.hasUmode(.bot));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(owner.send_buf[0..owner.send_len], " MODE owner +iB"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(claimant.send_buf[0..claimant.send_len], " MODE owner +iB"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(follower.send_buf[0..follower.send_len], " MODE owner +iB"));
}

test "threaded server: resume roster pressure aborts before World or token commit" {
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

    const owner_id = try addTestLocalClient(&server, "owner", "sameacct");
    const owner = server.connFor(owner_id).?;
    try server.world.restoreMember(
        "#resume-pressure",
        worldIdFromClient(owner_id),
        world_model.MemberModes.fromModes(&.{.op}),
    );
    const owner_handle = server.sessions.resumeHandleForClient(
        "sameacct",
        monitorIdFromClient(owner_id),
    ).?;
    const snapshot = server.encodeMigrationSnapshot(owner_id, owner) orelse return error.TestUnexpectedResult;
    defer std.testing.allocator.free(snapshot);

    const claimant_id = try addTestLocalClient(&server, "claimant", "sameacct");
    const claimant = server.connFor(claimant_id).?;
    const claimant_handle = server.sessions.resumeHandleForClient(
        "sameacct",
        monitorIdFromClient(claimant_id),
    ).?;
    claimant.sendq_cap = 32; // smaller than one complete JOIN/topic/NAMES bootstrap

    try std.testing.expect(!server.restoreEncodedMigrationSnapshot(
        claimant_id,
        claimant,
        "sameacct",
        owner_handle.token,
        snapshot,
        .join_existing,
    ));
    try std.testing.expectEqualStrings("claimant", claimant.session.displayName());
    try std.testing.expect(!server.world.isMember(
        "#resume-pressure",
        worldIdFromClient(claimant_id),
    ));
    try std.testing.expect(server.world.isMember(
        "#resume-pressure",
        worldIdFromClient(owner_id),
    ));
    try std.testing.expect(server.sessions.clientHasToken(
        "sameacct",
        monitorIdFromClient(claimant_id),
        claimant_handle.token,
    ));
    try std.testing.expect(!server.sessions.clientHasToken(
        "sameacct",
        monitorIdFromClient(claimant_id),
        owner_handle.token,
    ));
    try std.testing.expectEqual(@as(usize, 0), claimant.send_len);
    try std.testing.expectEqual(@as(usize, 0), claimant.send_overflow.items.len);
}

test "threaded server: already-seated no-implicit resume emits no bootstrap bytes" {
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

    const owner_id = try addTestLocalClient(&server, "kain", "sameacct");
    const owner = server.connFor(owner_id).?;
    const founder = world_model.MemberModes.fromModes(&.{.founder});
    try server.world.restoreMember("#root", worldIdFromClient(owner_id), founder);
    const owner_handle = server.sessions.resumeHandleForClient(
        "sameacct",
        monitorIdFromClient(owner_id),
    ).?;
    const snapshot = server.encodeMigrationSnapshot(owner_id, owner) orelse return error.TestUnexpectedResult;
    defer std.testing.allocator.free(snapshot);

    const claimant_id = try addTestLocalClient(&server, "bootstrap", "sameacct");
    const claimant = server.connFor(claimant_id).?;
    server.world.unregisterNick(worldIdFromClient(claimant_id));
    try claimant.session.setNick("kain");
    claimant.session.addCap(.no_implicit_names);
    // Model convergence seating the physical attachment before the reusable
    // token bind. With the same identity, profile, channel, and modes already
    // present, the resume bootstrap is intentionally empty.
    try server.world.restoreMember("#root", worldIdFromClient(claimant_id), founder);
    const send_len_before = claimant.send_len;
    const overflow_len_before = claimant.send_overflow.items.len;

    try std.testing.expect(server.restoreEncodedMigrationSnapshot(
        claimant_id,
        claimant,
        "sameacct",
        owner_handle.token,
        snapshot,
        .join_existing,
    ));
    try std.testing.expectEqual(send_len_before, claimant.send_len);
    try std.testing.expectEqual(overflow_len_before, claimant.send_overflow.items.len);
    try std.testing.expect(!claimant.closing);
    try std.testing.expect(server.world.isMember("#root", worldIdFromClient(claimant_id)));
    try std.testing.expect(server.sessions.clientHasToken(
        "sameacct",
        monitorIdFromClient(claimant_id),
        owner_handle.token,
    ));
}

test "threaded server: resume reuses exact server-time tags for claimant and peers" {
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

    const owner_id = try addTestLocalClient(&server, "owner", "sameacct");
    const owner = server.connFor(owner_id).?;
    try server.world.restoreMember(
        "#resume-new",
        worldIdFromClient(owner_id),
        world_model.MemberModes.fromModes(&.{.op}),
    );
    const owner_handle = server.sessions.resumeHandleForClient(
        "sameacct",
        monitorIdFromClient(owner_id),
    ).?;
    const snapshot = server.encodeMigrationSnapshot(owner_id, owner) orelse return error.TestUnexpectedResult;
    defer std.testing.allocator.free(snapshot);

    const peer_id = try addTestLocalClient(&server, "peer", null);
    const peer = server.connFor(peer_id).?;
    peer.session.addCap(.server_time);
    try server.world.restoreMember(
        "#resume-old",
        worldIdFromClient(peer_id),
        world_model.MemberModes.empty(),
    );
    try server.world.restoreMember(
        "#resume-new",
        worldIdFromClient(peer_id),
        world_model.MemberModes.empty(),
    );
    // Leave the target channel alive through the unrelated peer while making
    // this restore a real logical JOIN instead of an attachment-local replay.
    try server.world.part("#resume-new", worldIdFromClient(owner_id));

    const claimant_id = try addTestLocalClient(&server, "claimant", "sameacct");
    const claimant = server.connFor(claimant_id).?;
    claimant.session.addCap(.server_time);
    try server.world.restoreMember(
        "#resume-old",
        worldIdFromClient(claimant_id),
        world_model.MemberModes.empty(),
    );
    owner.send_len = 0;
    peer.send_len = 0;
    claimant.send_len = 0;

    try std.testing.expect(server.restoreEncodedMigrationSnapshot(
        claimant_id,
        claimant,
        "sameacct",
        owner_handle.token,
        snapshot,
        .join_existing,
    ));

    const claimant_written = claimant.send_buf[0..claimant.send_len];
    const peer_written = peer.send_buf[0..peer.send_len];
    const claimant_part = ircLineContaining(claimant_written, " PART #resume-old") orelse
        return error.TestUnexpectedResult;
    const peer_part = ircLineContaining(peer_written, " PART #resume-old") orelse
        return error.TestUnexpectedResult;
    const claimant_join = ircLineContaining(claimant_written, " JOIN #resume-new") orelse
        return error.TestUnexpectedResult;
    const peer_join = ircLineContaining(peer_written, " JOIN #resume-new") orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(
        extractTimeTag(claimant_part) orelse return error.TestUnexpectedResult,
        extractTimeTag(peer_part) orelse return error.TestUnexpectedResult,
    );
    try std.testing.expectEqualStrings(
        extractTimeTag(claimant_join) orelse return error.TestUnexpectedResult,
        extractTimeTag(peer_join) orelse return error.TestUnexpectedResult,
    );
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(claimant_written, " PART #resume-old"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(peer_written, " PART #resume-old"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(claimant_written, " JOIN #resume-new"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(peer_written, " JOIN #resume-new"));
}

test "live session identity handoff requires the exact reusable token" {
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

    // Same account + same rendered nick is not sufficient: independently issued
    // session tokens remain separate authority domains. The secondary deliberately
    // has no World nick mapping, exactly like a live shared-nick attachment.
    const isolated_owner = try addTestLocalClient(&server, "Isolated", "acct-isolated");
    const isolated_other = try addTestLocalClient(&server, "Other", "acct-isolated");
    const isolated_other_conn = server.connFor(isolated_other).?;
    server.world.unregisterNick(worldIdFromClient(isolated_other));
    try isolated_other_conn.session.setNick("Isolated");

    const isolated_owner_token = server.sessions.resumeHandleForClient("acct-isolated", monitorIdFromClient(isolated_owner)).?.token;
    const isolated_other_token = server.sessions.resumeHandleForClient("acct-isolated", monitorIdFromClient(isolated_other)).?.token;
    try std.testing.expect(!std.crypto.timing_safe.eql(sessions_mod.Token, isolated_owner_token, isolated_other_token));

    try server.world.restoreMember("#owner-only", worldIdFromClient(isolated_owner), world_model.MemberModes.fromModes(&.{.op}));
    try server.world.restoreMember("#mode-isolated", worldIdFromClient(isolated_owner), world_model.MemberModes.fromModes(&.{.op}));
    try server.world.restoreMember("#mode-isolated", worldIdFromClient(isolated_other), world_model.MemberModes.fromModes(&.{.voice}));

    try std.testing.expect(!try server.handoffLiveSessionIdentity(isolated_owner, server.connFor(isolated_owner).?));
    try std.testing.expect(server.world.findNick("Isolated").?.eql(worldIdFromClient(isolated_owner)));
    try std.testing.expect(server.world.nickOf(worldIdFromClient(isolated_other)) == null);
    try std.testing.expect(server.world.memberModes("#owner-only", worldIdFromClient(isolated_other)) == null);
    const isolated_modes = server.world.memberModes("#mode-isolated", worldIdFromClient(isolated_other)).?;
    try std.testing.expect(isolated_modes.contains(.voice));
    try std.testing.expect(!isolated_modes.contains(.op));

    // Rebinding the successor to the owner's exact credential makes it one logical
    // session: channel authority is unioned and the primary nick moves atomically.
    const shared_owner = try addTestLocalClient(&server, "Shared", "acct-shared");
    const shared_successor = try addTestLocalClient(&server, "Successor", "acct-shared");
    const shared_successor_conn = server.connFor(shared_successor).?;
    server.world.unregisterNick(worldIdFromClient(shared_successor));
    try shared_successor_conn.session.setNick("Shared");

    const shared_token = server.sessions.resumeHandleForClient("acct-shared", monitorIdFromClient(shared_owner)).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("acct-shared", monitorIdFromClient(shared_successor), shared_token));
    try server.world.restoreMember("#shared-handoff", worldIdFromClient(shared_owner), world_model.MemberModes.fromModes(&.{.op}));
    try server.world.restoreMember("#shared-handoff", worldIdFromClient(shared_successor), world_model.MemberModes.fromModes(&.{.voice}));

    try std.testing.expect(try server.handoffLiveSessionIdentity(shared_owner, server.connFor(shared_owner).?));
    try std.testing.expect(server.world.findNick("Shared").?.eql(worldIdFromClient(shared_successor)));
    try std.testing.expect(server.world.nickOf(worldIdFromClient(shared_owner)) == null);
    try std.testing.expectEqualStrings("Shared", server.world.nickOf(worldIdFromClient(shared_successor)).?);
    const shared_modes = server.world.memberModes("#shared-handoff", worldIdFromClient(shared_successor)).?;
    try std.testing.expect(shared_modes.contains(.voice));
    try std.testing.expect(shared_modes.contains(.op));
}

test "live session identity handoff never transfers nick after allocation failure" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var fail_offset: usize = 0;
    while (fail_offset < 128) : (fail_offset += 1) {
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

            const owner_id = try addTestLocalClient(&server, "FailSafe", "failsafe-acct");
            const successor_id = try addTestLocalClient(&server, "Successor", "failsafe-acct");
            const successor = server.connFor(successor_id).?;
            server.world.unregisterNick(worldIdFromClient(successor_id));
            try successor.session.setNick("FailSafe");
            const token = server.sessions.resumeHandleForClient("failsafe-acct", monitorIdFromClient(owner_id)).?.token;
            try std.testing.expect(server.sessions.joinTokenGroup("failsafe-acct", monitorIdFromClient(successor_id), token));
            try server.world.restoreMember("#departing-only", worldIdFromClient(owner_id), world_model.MemberModes.fromModes(&.{.op}));

            failing.fail_index = failing.alloc_index + fail_offset;
            const handoff_result = server.handoffLiveSessionIdentity(owner_id, server.connFor(owner_id).?);
            failing.fail_index = std.math.maxInt(usize);

            if (failing.has_induced_failure) {
                try std.testing.expectError(error.OutOfMemory, handoff_result);
                try std.testing.expectEqual(@as(?world_model.ClientId, worldIdFromClient(owner_id)), server.world.findNick("FailSafe"));
                try std.testing.expect(server.world.isMember("#departing-only", worldIdFromClient(owner_id)));
                try std.testing.expect(!server.world.isMember("#departing-only", worldIdFromClient(successor_id)));
                break :blk false;
            }
            const handed_off = try handoff_result;
            try std.testing.expect(handed_off);
            try std.testing.expectEqual(@as(?world_model.ClientId, worldIdFromClient(successor_id)), server.world.findNick("FailSafe"));
            try std.testing.expect(server.world.isMember("#departing-only", worldIdFromClient(successor_id)));
            break :blk true;
        };
        if (completed) break;
    } else return error.TestUnexpectedResult;
}

test "close retries exact-session handoff before teardown after allocation failure" {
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

    const owner_id = try addTestLocalClient(&server, "Retry", "retry-acct");
    const sibling_id = try addTestLocalClient(&server, "Sibling", "retry-acct");
    const owner = server.connFor(owner_id).?;
    const sibling = server.connFor(sibling_id).?;
    server.world.unregisterNick(worldIdFromClient(sibling_id));
    try sibling.session.setNick("Retry");
    const token = server.sessions.resumeHandleForClient("retry-acct", monitorIdFromClient(owner_id)).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("retry-acct", monitorIdFromClient(sibling_id), token));
    try server.world.restoreMember("#retry-close", worldIdFromClient(owner_id), world_model.MemberModes.fromModes(&.{.op}));

    owner.closing = true;
    var borrowed_reason: [32]u8 = @splat(0);
    @memcpy(borrowed_reason[0.."retry handoff".len], "retry handoff");
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, server.closeConn(owner.token, borrowed_reason[0.."retry handoff".len]));
    failing.fail_index = std.math.maxInt(usize);
    @memset(&borrowed_reason, 'x'); // model RecvQ reset/reuse after dispatch

    // Nothing destructive ran: the owner slot, nick, and sole membership are
    // intact, and the periodic retry marker is armed.
    const retained = server.connFor(owner_id) orelse return error.TestUnexpectedResult;
    try std.testing.expect(retained.session_handoff_retry);
    try std.testing.expectEqualStrings("retry handoff", retained.close_reason);
    try std.testing.expectEqual(@as(?world_model.ClientId, worldIdFromClient(owner_id)), server.world.findNick("Retry"));
    try std.testing.expect(server.world.isMember("#retry-close", worldIdFromClient(owner_id)));
    try std.testing.expect(!server.world.isMember("#retry-close", worldIdFromClient(sibling_id)));

    // Model an in-flight send during the next timer attempt. The timer commits
    // only the World handoff and leaves slot/fd ownership to send completion.
    retained.send_armed = true;
    server.retryFailedSessionHandoffs();
    try std.testing.expect(server.connFor(owner_id) != null);
    try std.testing.expect(!retained.session_handoff_retry);
    try std.testing.expect(retained.session_handoff_complete);
    try std.testing.expectEqual(@as(?world_model.ClientId, worldIdFromClient(sibling_id)), server.world.findNick("Retry"));
    try std.testing.expect(server.world.isMember("#retry-close", worldIdFromClient(sibling_id)));

    // Send completion is now safe to run the allocation-free finalizer exactly
    // once because the handoff-complete latch bypasses restaging.
    retained.send_armed = false;
    try server.closeConn(retained.token, retained.close_reason);
    try std.testing.expect(server.connFor(owner_id) == null);
    try std.testing.expectEqual(@as(?world_model.ClientId, worldIdFromClient(sibling_id)), server.world.findNick("Retry"));
    try std.testing.expect(server.world.isMember("#retry-close", worldIdFromClient(sibling_id)));
    try std.testing.expect(server.world.memberModes("#retry-close", worldIdFromClient(sibling_id)).?.isOperator());
}

const ClosingHandoffNativeModeForTest = enum { sibling, no_sibling, checked_quit };

fn closingHandoffNativeForTest(mode: ClosingHandoffNativeModeForTest) !void {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var failing = std.testing.FailingAllocator.init(a, .{});
    var server = Server.init(failing.allocator(), .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        failing.fail_index = std.math.maxInt(usize);
        server.quiesceOwnedSocketIo() catch {};
        server.deinit();
    }
    server_mod.current_reactor = &server.reactors[0];
    const owner_id = try addTestLocalClient(&server, "NativeLogical", "native-logical");
    const owner = server.connFor(owner_id).?;
    const token = server.sessions.resumeHandleForClient("native-logical", monitorIdFromClient(owner_id)).?.token;
    var sibling_id: ?client_model.ClientId = null;
    if (mode == .sibling) {
        const id = try addTestLocalClient(&server, "NativeSibling", "native-logical");
        const sibling = server.connFor(id).?;
        server.world.unregisterNick(worldIdFromClient(id));
        try sibling.session.setNick("NativeLogical");
        try std.testing.expect(server.sessions.joinTokenGroup("native-logical", monitorIdFromClient(id), token));
        sibling_id = id;
    }
    const observer_id = try addTestLocalClient(&server, "NativeWitness", null);
    const observer = server.connFor(observer_id).?;
    observer.test_sendq_capture = true;
    try server.world.restoreMember("#native-logical", worldIdFromClient(owner_id), world_model.MemberModes.fromModes(&.{.op}));
    try server.world.restoreMember("#native-logical", worldIdFromClient(observer_id), world_model.MemberModes.empty());
    server.fabric = try reactor_fabric.ReactorFabric.init(failing.allocator(), server.reactors.len);
    const fabric = &server.fabric.?;
    const sockets = try sameIPTestSocketPair();
    defer closeFd(sockets[1]);
    owner.fd = sockets[0]; // transfer the real physical endpoint to the pool
    owner.test_sendq_capture = false;
    const cookie = (try stoppedAcceptSocketCookieForTest(owner.fd)).?;
    const small: i32 = 1024;
    try posix.setsockopt(owner.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&small));
    const fill: [1024]u8 = @splat('p');
    var full = false;
    var accepted: usize = 0;
    for (0..4096) |_| {
        const n = linux.sendto(owner.fd, &fill, fill.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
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
        const n = linux.sendto(owner.fd, &fill, 1, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(n)) {
            .SUCCESS => if (n != 1) return error.TestUnexpectedResult,
            .AGAIN => {
                full = true;
                break;
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(full);
    var writable = [_]posix.pollfd{.{ .fd = owner.fd, .events = posix.POLL.OUT, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 0), try posix.poll(&writable, 100));
    const flight = ":server NOTICE NativeLogical :native pinned flight\r\n";
    try rawAppendToConn(owner, flight);
    const pinned = try a.dupe(u8, owner.send_buf[0..owner.send_len]);
    defer a.free(pinned);
    try server.armSendIfNeeded(owner);
    try std.testing.expect(owner.send_armed);
    try std.testing.expect(try server.rx().ring.submit() != 0);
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
    var early = Probe{ .handler = .{ .server = &server }, .token = owner.token };
    var completions: [16]reactor_backend.CompletionBuffer = undefined;
    _ = try server.rx().ring.reapCompletions(&completions, 0, &early);
    if (early.handler.err) |err| return err;
    try std.testing.expectEqual(@as(usize, 0), early.sends);
    try std.testing.expect(owner.send_armed);
    const submitted = owner.send_submitted_len;
    const submitted_offset = owner.send_submitted_offset;
    const original_fd = owner.fd;
    const original_token = owner.token;
    const predecessor = "prechecked quit predecessor\r\n";
    var checked_ref: ?*reactor_fabric.DeliverBuf = null;
    if (mode == .checked_quit) {
        // This real predecessor cannot acquire ADS under the retained zero-byte
        // budget. handleQuit has already checked absence of a logical sibling.
        server.attachment_delivery_spool.config.max_total_bytes = 0;
        const held = fabric.acquire(0, predecessor) orelse return error.TestUnexpectedResult;
        checked_ref = held;
        try std.testing.expect(fabric.sendTo(0, .{ .to = observer_id, .buf = held }));
    } else failing.fail_index = failing.alloc_index;
    var quit = try irc_line.parseLine("QUIT :native handoff retry");
    try server.handleQuit(owner_id, owner, &quit);
    failing.fail_index = std.math.maxInt(usize);
    if (mode != .checked_quit) try std.testing.expect(failing.has_induced_failure);
    try std.testing.expect(owner.closing and owner.clean_quit_requested and owner.session_handoff_retry);
    try std.testing.expectEqual(mode == .checked_quit, owner.session_handoff_checked);
    try std.testing.expect(!owner.session_handoff_complete);
    try std.testing.expect(server.world.findNick("NativeLogical").?.eql(worldIdFromClient(owner_id)));
    var pooled_ref: ?*reactor_fabric.DeliverBuf = null;
    if (mode == .sibling) {
        // A genuine queued old-generation descriptor remains owned while an
        // owner callback borrows it. Release through the normal borrow exit;
        // do not zero a depth/latch or forge a receipt.
        const held = fabric.acquire(0, "terminal old-generation descriptor") orelse return error.TestUnexpectedResult;
        pooled_ref = held;
        try std.testing.expect(fabric.sendTo(0, .{ .to = owner_id, .buf = held }));
        server.world.lockWrite();
        server.rx().fabric_output_borrow_depth += 1;
        {
            defer server.world.unlockWrite();
            defer server.finishFabricOutputBorrow(server.rx());
            server.retryFailedSessionHandoffs();
            try std.testing.expect(owner.session_handoff_retry and !owner.session_handoff_complete);
            try std.testing.expect(owner.fabric_retirement_deferred);
            try std.testing.expectEqual(@as(usize, 1), held.refs.load(.acquire));
            try std.testing.expect(server.world.findNick("NativeLogical").?.eql(worldIdFromClient(owner_id)));
        }
        // Producer credit/pooled receipt must also retire before logical work.
        server.retryFailedSessionHandoffs();
        try std.testing.expect(owner.session_handoff_retry and !owner.session_handoff_complete);
        try std.testing.expectEqual(@as(usize, 1), held.refs.load(.acquire));
    }
    server.world.lockWrite();
    {
        defer server.world.unlockWrite();
        server.drainFabric();
    }
    if (pooled_ref) |held| try std.testing.expectEqual(@as(usize, 0), held.refs.load(.acquire));
    if (checked_ref) |held| {
        try std.testing.expectEqual(@as(usize, 0), held.refs.load(.acquire));
        try std.testing.expectEqualStrings(predecessor, observer.send_buf[0..observer.send_len]);
    }
    const queued_before_retry = server.rx().ring.inner.sq_ready();
    server.retryFailedSessionHandoffs();
    try std.testing.expect(server.connFor(owner_id) == owner);
    try std.testing.expect(owner.send_armed and owner.fabric_terminal_refused);
    try std.testing.expectEqual(original_fd, owner.fd);
    try std.testing.expect(ringTokenEql(original_token, owner.token));
    try std.testing.expectEqual(cookie, (try stoppedAcceptSocketCookieForTest(owner.fd)).?);
    try std.testing.expectEqualSlices(u8, pinned, owner.send_buf[0..owner.send_len]);
    try std.testing.expectEqual(submitted, owner.send_submitted_len);
    try std.testing.expectEqual(submitted_offset, owner.send_submitted_offset);
    try std.testing.expectEqual(queued_before_retry, server.rx().ring.inner.sq_ready());
    if (sibling_id) |id| {
        try std.testing.expect(owner.session_handoff_complete and owner.session_handoff_checked and !owner.session_handoff_retry);
        try std.testing.expect(server.world.findNick("NativeLogical").?.eql(worldIdFromClient(id)));
        try std.testing.expect(server.world.isMember("#native-logical", worldIdFromClient(id)));
        try std.testing.expect(server.world.memberModes("#native-logical", worldIdFromClient(id)).?.isOperator());
        try std.testing.expect(!server.hasLocalQuitCapture());
        // Already checked/complete rows cannot repeat the logical handoff or
        // arm a second physical output while the original CQE is outstanding.
        server.retryFailedSessionHandoffs();
        try std.testing.expectEqual(queued_before_retry, server.rx().ring.inner.sq_ready());
    } else {
        try std.testing.expect(owner.session_handoff_retry and !owner.session_handoff_complete);
        try std.testing.expectEqual(mode == .checked_quit, owner.session_handoff_checked);
        try std.testing.expect(server.world.findNick("NativeLogical").?.eql(worldIdFromClient(owner_id)));
        try std.testing.expect(server.world.isMember("#native-logical", worldIdFromClient(owner_id)));
    }
    // Reap the actual shutdown-unblocked native completion. No synthetic send
    // event or manual kernel latch release is used to make the slot reusable.
    const deadline = platform.monotonicMillis() + 5_000;
    while (server.connFor(owner_id) != null) {
        _ = try server.rx().ring.submit();
        var handler = CompletionHandler{ .server = &server };
        _ = try server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
        std.Thread.yield() catch {};
    }
    server.world.lockWrite();
    {
        defer server.world.unlockWrite();
        server.drainAttachmentSpoolForCurrentReactorDeep();
    }
    try std.testing.expect((try stoppedAcceptSocketCookieForTest(original_fd)) == null);
    if (sibling_id) |id| {
        try std.testing.expect(server.world.findNick("NativeLogical").?.eql(worldIdFromClient(id)));
        try std.testing.expectEqual(@as(usize, 0), countOccurrences(observer.send_buf[0..observer.send_len], " QUIT "));
    } else {
        try std.testing.expect(server.world.findNick("NativeLogical") == null);
        try std.testing.expectEqual(@as(usize, 1), countOccurrences(observer.send_buf[0..observer.send_len], " QUIT "));
    }
    const replacement = try addTestLocalClient(&server, "NativeReplacement", null);
    try std.testing.expectEqual(owner_id.slot, replacement.slot);
    try std.testing.expect(owner_id.gen != replacement.gen);
    try std.testing.expectEqual(@as(usize, 0), server.connFor(replacement).?.send_len);
}

test "close logical handoff retries native armed SEND before physical CQE" {
    try closingHandoffNativeForTest(.sibling);
}
test "close logical handoff keeps no-sibling clean QUIT behind physical CQE" {
    try closingHandoffNativeForTest(.no_sibling);
}
test "close logical handoff does not reopen already checked clean QUIT" {
    try closingHandoffNativeForTest(.checked_quit);
}

test "portable teardown requires exact remote authority and retains clean QUIT channels" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .node_identity = &pair.ida,
        .mesh_pass = "session-replay-secret",
        .crypto_io = std.testing.io,
        .session_migrate_on_detach = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // Keep a genuinely established secured peer attached throughout both
    // cases. Its mere existence must not count as remote token authority.
    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer = server.rx().clients.get(peer_id).?;
    peer.token = try tokenFromId(peer_id);
    peer.s2s_secured = &pair.a;
    defer {
        peer.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }

    const local_id = try addTestLocalClient(&server, "LocalOnly", "local-acct");
    const local_conn = server.connFor(local_id).?;
    const local_token = server.sessions.resumeHandleForClient("local-acct", monitorIdFromClient(local_id)).?.token;
    try std.testing.expect(server.sessions.markPortableResumeIssued("local-acct", monitorIdFromClient(local_id)));
    try server.world.restoreMember("#retained-clean-quit", worldIdFromClient(local_id), world_model.MemberModes.fromModes(&.{.op}));
    const local_observer_id = try addTestLocalClient(&server, "LocalObserver", null);
    const local_observer = server.connFor(local_observer_id).?;
    try server.world.restoreMember("#retained-clean-quit", worldIdFromClient(local_observer_id), world_model.MemberModes.empty());

    try std.testing.expect(pair.a.established());
    try std.testing.expect(!server.connHasExactRemoteSessionAuthority(local_id, local_conn));
    var local_quit = try irc_line.parseLine("QUIT :local final");
    try server.handleQuit(local_id, local_conn, &local_quit);
    try std.testing.expect(local_conn.session_detach_prepared);
    try std.testing.expect(server.world.nickOf(worldIdFromClient(local_id)) == null);
    try expectContains(local_observer.send_buf[0..local_observer.send_len], " QUIT :local final");

    // The retained SessionStore image and the signed Store authority both carry
    // the full pre-removal channel set. closeConn must not supersede either with
    // a newer empty image after handleQuit removed World membership.
    const retained = (try server.sessions.copyDetachedSnapshotInAccount(allocator, "local-acct", local_token)) orelse
        return error.TestUnexpectedResult;
    defer allocator.free(retained);
    var retained_snapshot = try migration_relay.Snapshot.decode(allocator, retained);
    defer retained_snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), retained_snapshot.channels.len);
    try std.testing.expectEqualStrings("#retained-clean-quit", retained_snapshot.channels[0]);

    const now_wall: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    const before_close = server.session_replica_store.bestLiveIdentity(local_token, now_wall) orelse
        return error.TestUnexpectedResult;
    const before_revision = before_close.revision;
    try std.testing.expectEqualSlices(u8, retained, before_close.snapshot);
    try std.testing.expect(!server.session_replica_store.hasAttachedOriginOtherThan(local_token, std.math.maxInt(u64), now_wall));
    const local_ring_token = local_conn.token;
    try server.closeConn(local_ring_token, "local final");
    const after_close = server.session_replica_store.bestLiveIdentity(local_token, now_wall) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(before_revision.eql(after_close.revision));
    try std.testing.expectEqualSlices(u8, retained, after_close.snapshot);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(local_observer.send_buf[0..local_observer.send_len], " QUIT :local final"));

    // Abrupt transport teardown crosses the same boundary: it begins with a
    // live lease, detaches the final exact-token row, then publishes a newer
    // detached OFFER that invalidates the positive proof immediately.
    const abrupt_id = try addTestLocalClient(&server, "Abrupt", "abrupt-acct");
    const abrupt_conn = server.connFor(abrupt_id).?;
    const abrupt_token = server.sessions.resumeHandleForClient("abrupt-acct", monitorIdFromClient(abrupt_id)).?.token;
    try std.testing.expect(server.sessions.markPortableResumeIssued("abrupt-acct", monitorIdFromClient(abrupt_id)));
    try server.world.restoreMember("#abrupt-detach", worldIdFromClient(abrupt_id), world_model.MemberModes.empty());
    try std.testing.expect(server.shipSessionMigration(abrupt_id, abrupt_conn, "abrupt-acct", abrupt_token));
    const abrupt_now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    try std.testing.expect(server.session_replica_store.hasAttachedOriginOtherThan(abrupt_token, std.math.maxInt(u64), abrupt_now));
    const abrupt_ring_token = abrupt_conn.token;
    try server.closeConn(abrupt_ring_token, "abrupt transport loss");
    try std.testing.expect(!server.session_replica_store.hasAttachedOriginOtherThan(abrupt_token, std.math.maxInt(u64), abrupt_now));

    // The same exact token at a live other Store origin is positive authority:
    // clean QUIT and close both preserve the logical identity and emit no QUIT.
    const remote_id = try addTestLocalClient(&server, "RemoteLive", "remote-acct");
    const remote_conn = server.connFor(remote_id).?;
    const remote_token = server.sessions.resumeHandleForClient("remote-acct", monitorIdFromClient(remote_id)).?.token;
    try std.testing.expect(server.sessions.markPortableResumeIssued("remote-acct", monitorIdFromClient(remote_id)));
    try server.world.restoreMember("#remote-authority", worldIdFromClient(remote_id), world_model.MemberModes.empty());
    const remote_observer_id = try addTestLocalClient(&server, "RemoteObserver", null);
    const remote_observer = server.connFor(remote_observer_id).?;
    try server.world.restoreMember("#remote-authority", worldIdFromClient(remote_observer_id), world_model.MemberModes.empty());
    try applyTestRemoteSessionReplica(&server, &pair.idb.sign_kp, remote_token, "remote-acct", "RemoteLive", 77);
    try std.testing.expect(server.connHasExactRemoteSessionAuthority(remote_id, remote_conn));

    var remote_quit = try irc_line.parseLine("QUIT :transport only");
    try server.handleQuit(remote_id, remote_conn, &remote_quit);
    try std.testing.expect(!remote_conn.session_detach_prepared);
    try std.testing.expect(server.world.nickOf(worldIdFromClient(remote_id)) != null);
    try std.testing.expect(std.mem.indexOf(u8, remote_observer.send_buf[0..remote_observer.send_len], " QUIT ") == null);
    const remote_ring_token = remote_conn.token;
    try server.closeConn(remote_ring_token, "transport only");
    try std.testing.expect(server.world.nickOf(worldIdFromClient(remote_id)) == null);
    try std.testing.expect(std.mem.indexOf(u8, remote_observer.send_buf[0..remote_observer.send_len], " QUIT ") == null);
}

test "threaded server: legacy consumed notice cannot delete a reusable session replica" {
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
    server.pending_migrations = session_migrate.PendingMigrations.init(std.testing.allocator);

    const ghost_id = try addTestLocalClient(&server, "ghost", "alice");
    const token = server.sessions.resumeHandleForClient("alice", monitorIdFromClient(ghost_id)).?.token;
    try std.testing.expect(server.sessions.markDetachedWithSnapshot("alice", monitorIdFromClient(ghost_id), "snapshot"));
    try server.pending_migrations.?.put(.{ .token = token, .account = "alice", .snapshot = "remote-copy" }, 1);

    server.applySessionConsumedNotice(.{ .session_token = token, .account = "alice", .nonce = 0xCAFE });
    try std.testing.expect(server.sessions.findDetachedTokenSessionInAccount("alice", token) != null);
    try std.testing.expect(server.pending_migrations.?.has(token));
    try std.testing.expect(!server.pending_migrations.?.isConsumed(token));
    try std.testing.expect(!server.session_reclaim_replay.contains(0xCAFE));
}

test "threaded server: migration staging isolates equal nonces from different peer signers" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.pending_migrations = session_migrate.PendingMigrations.init(alloc);

    const Ed25519 = std.crypto.sign.Ed25519;
    const key_a = try migration_relay.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xA1)));
    const key_b = try migration_relay.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xB2)));
    const token_a: session_migrate.Token = @splat(0x11);
    const token_b: session_migrate.Token = @splat(0x22);

    const Maker = struct {
        fn make(allocator: std.mem.Allocator, key: migration_relay.KeyPair, token: session_migrate.Token, nick: []const u8) ![]u8 {
            var origin = migration_relay.MigrationOrigin.init(allocator, key);
            defer origin.deinit();
            var prepared = try origin.prepare("alice", .{
                .nick = nick,
                .umodes = "+i",
                .channels = &.{},
                .account = "alice",
            }, 1, 100);
            defer prepared.deinit(allocator);
            return session_migrate.encode(allocator, .{
                .token = token,
                .account = "alice",
                .snapshot = prepared.frame_bytes,
            });
        }
    };

    const wire_a = try Maker.make(alloc, key_a, token_a, "from-a");
    defer alloc.free(wire_a);
    const wire_b = try Maker.make(alloc, key_b, token_b, "from-b");
    defer alloc.free(wire_b);

    // Both peers legitimately start their local relay nonce at 1. They must not
    // collide in a node-global journal: signer verification is per frame and
    // ordering is scoped to each bounded outer session token.
    server.stageSessionMigration(&server.pending_migrations.?, key_a.public_key.toBytes(), wire_a);
    server.stageSessionMigration(&server.pending_migrations.?, key_b.public_key.toBytes(), wire_b);
    try std.testing.expect(server.pending_migrations.?.has(token_a));
    try std.testing.expect(server.pending_migrations.?.has(token_b));
    try std.testing.expectEqual(@as(usize, 2), server.pending_migrations.?.count());
}

test "threaded server: session migration restore cannot switch the authenticated account" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const server = try alloc.create(Server);
    defer alloc.destroy(server);
    server.initInPlace(alloc, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.pending_migrations = session_migrate.PendingMigrations.init(alloc);

    const claimant_id = try addTestLocalClient(server, "alice-live", "alice");
    const claimant = server.connFor(claimant_id).?;
    const token: session_migrate.Token = @splat(0x33);
    const malicious_snapshot = try (migration_relay.Snapshot{
        .nick = "mallory",
        .umodes = "+i",
        .channels = &.{},
        .account = "mallory",
    }).encode(alloc);
    defer alloc.free(malicious_snapshot);
    try server.pending_migrations.?.put(.{
        .token = token,
        .account = "alice",
        .snapshot = malicious_snapshot,
    }, 1);

    try std.testing.expect(!server.restoreStagedMigration(
        claimant_id,
        claimant,
        "alice",
        token,
        .{ .adopt_verified = true },
        null,
    ));
    try std.testing.expectEqualStrings("alice", claimant.session.account().?);
    try std.testing.expect(server.pending_migrations.?.has(token));
}

test "atomic RESUME staged capsule adopts a rowless verified token" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.pending_migrations = session_migrate.PendingMigrations.init(allocator);

    const claimant_id = try addTestLocalClient(&server, "Before", "stage-acct");
    const claimant = server.connFor(claimant_id).?;
    const target_token: session_migrate.Token = @splat(0xA7);
    const channels = [_][]const u8{"#staged-atomic"};
    const modes = [_]u8{world_model.MemberModes.fromModes(&.{.op}).bits};
    const encoded = try (migration_relay.Snapshot{
        .nick = "After",
        .umodes = "+i",
        .channels = &channels,
        .channel_modes = &modes,
        .account = "stage-acct",
        .realname = "Restored Person",
        .host = "restored.example",
        .username = "restored",
    }).encode(allocator);
    defer allocator.free(encoded);
    try server.pending_migrations.?.put(.{
        .token = target_token,
        .account = "stage-acct",
        .snapshot = encoded,
    }, @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64)))));

    try std.testing.expect(server.restoreStagedMigration(
        claimant_id,
        claimant,
        "stage-acct",
        target_token,
        .{ .adopt_verified = true },
        null,
    ));
    try std.testing.expect(server.sessions.clientHasToken(
        "stage-acct",
        monitorIdFromClient(claimant_id),
        target_token,
    ));
    try std.testing.expectEqualStrings("After", claimant.session.displayName());
    try std.testing.expectEqualStrings("Restored Person", claimant.session.realname());
    try std.testing.expect(server.world.isMember("#staged-atomic", worldIdFromClient(claimant_id)));
    try std.testing.expect(claimant.session_mesh_announce_pending);
    try std.testing.expect(claimant.session_mesh_announce_token_bound);
    try std.testing.expect(claimant.session_mesh_announce_requires_authority);
}

test "session attachment revoke: inbound migration restore of a fenced token fails closed while an unrelated fence does not block" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.pending_migrations = session_migrate.PendingMigrations.init(allocator);

    const claimant_id = try addTestLocalClient(&server, "Before", "fence-acct");
    const claimant = server.connFor(claimant_id).?;
    const original = server.sessions.resumeHandleForClient("fence-acct", monitorIdFromClient(claimant_id)).?;
    const fenced_token: session_migrate.Token = @splat(0xB7);
    const other_token: session_migrate.Token = @splat(0xB8);
    const encoded = try (migration_relay.Snapshot{
        .nick = "AfterFence",
        .umodes = "+i",
        .channels = &.{},
        .account = "fence-acct",
    }).encode(allocator);
    defer allocator.free(encoded);
    const now: i64 = server.sessionAttachmentRevokeNow();
    try server.pending_migrations.?.put(.{ .token = fenced_token, .account = "fence-acct", .snapshot = encoded }, now);

    // A revoked attachment of the staged token fences every new attachment
    // an inbound capsule could bind, on every restore entry point.
    const state = server.sessionAttachmentRevokeNodeState().?;
    const account_key = session_attachment_revoke.accountKey("fence-acct");
    try state.denials.deny(fenced_token, @splat(0x5e), account_key, now + 60_000, now);
    try std.testing.expect(!server.restoreStagedMigration(claimant_id, claimant, "fence-acct", fenced_token, .{ .adopt_verified = true }, null));
    try std.testing.expect(!server.restoreEncodedMigrationSnapshot(claimant_id, claimant, "fence-acct", fenced_token, encoded, .join_existing));
    try std.testing.expect(!server.restoreBootstrapLiveMigrationSnapshot(claimant_id, claimant, "fence-acct", fenced_token, encoded, .join_existing));
    try std.testing.expect(!server.restoreBootstrapDetachedMigrationSnapshot(claimant_id, claimant, "fence-acct", fenced_token));
    // The exact named attachment is refused; nothing was bound or renamed.
    try std.testing.expectEqual(
        LinuxServer.ExactAttachmentResumeOutcome.missing,
        server.restoreExactAttachment(claimant_id, claimant, "fence-acct", fenced_token, .{ .raw = @splat(0x5e) }),
    );
    try std.testing.expect(!server.sessions.clientHasToken("fence-acct", monitorIdFromClient(claimant_id), fenced_token));
    try std.testing.expectEqual(original.token, server.sessions.resumeHandleForClient("fence-acct", monitorIdFromClient(claimant_id)).?.token);
    try std.testing.expectEqualStrings("Before", claimant.session.displayName());
    try std.testing.expect(server.pending_migrations.?.has(fenced_token));

    // A fence on a different token leaves this staged restore admissible.
    try server.pending_migrations.?.put(.{ .token = other_token, .account = "fence-acct", .snapshot = encoded }, now);
    try std.testing.expect(server.restoreStagedMigration(claimant_id, claimant, "fence-acct", other_token, .{ .adopt_verified = true }, null));
    try std.testing.expect(server.sessions.clientHasToken("fence-acct", monitorIdFromClient(claimant_id), other_token));
    try std.testing.expectEqualStrings("AfterFence", claimant.session.displayName());
}

test "session attachment revoke: a live fence never blocks UPGRADE and Helix adopt keeps every row for the carried enforce sweep" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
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

    const now: i64 = server.sessionAttachmentRevokeNow();
    const fenced_token: sessions_mod.Token = @splat(0xC1);
    const other_token: sessions_mod.Token = @splat(0xC2);
    const fenced_aid: [16]u8 = @splat(0xC3);
    const sibling_aid: [16]u8 = @splat(0xC4);
    const state = server.sessionAttachmentRevokeNodeState().?;
    // Allocating the empty state alone never blocks an upgrade.
    try std.testing.expect(blocker(&server) == null);
    try state.denials.deny(fenced_token, fenced_aid, session_attachment_revoke.accountKey("helix-acct"), now + 60_000, now);
    // Helix carries the fence (SARS), so a live fence is not a continuity
    // blocker and UPGRADE PLAN lists nothing for it.
    try std.testing.expect(blocker(&server) == null);

    // Adopt never refuses a fenced row: refusing would fail the whole account
    // and drop its unfenced live siblings. The carried fence stays armed, so
    // the enforce sweep closes exactly that attachment and every rejoin of
    // the fenced token is still refused.
    try std.testing.expect(server.restoreInheritedSessionAttachment("helix-acct", 901, fenced_token, fenced_aid, 10) != null);
    try std.testing.expect(server.restoreInheritedSessionAttachment("helix-acct", 903, fenced_token, sibling_aid, 10) != null);
    try std.testing.expect(server.restoreInheritedSessionAttachment("helix-acct", 904, other_token, null, 10) != null);
    try std.testing.expect(server.sessions.clientHasToken("helix-acct", 901, fenced_token));
    try std.testing.expect(server.sessions.clientHasToken("helix-acct", 903, fenced_token));
    try std.testing.expect(server.sessions.clientHasToken("helix-acct", 904, other_token));
    try std.testing.expect(server.sessionAttachmentFenced(fenced_token, fenced_aid));
    try std.testing.expect(server.sessionAttachmentFenced(fenced_token, null));
    try std.testing.expect(!server.sessionAttachmentFenced(fenced_token, sibling_aid));
    try std.testing.expect(!server.sessionAttachmentFenced(other_token, null));

    // Clearing the fence leaves the continuity inventory unchanged.
    state.denials = .{};
    try std.testing.expect(blocker(&server) == null);
    try std.testing.expect(!server.sessionAttachmentFenced(fenced_token, null));
}

test "atomic legacy SRM1 staged capsule joins without consuming an existing ghost" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const mesh_key = "atomic-staged-ghost-key";
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .mesh_pass = mesh_key,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.pending_migrations = session_migrate.PendingMigrations.init(allocator);

    const ghost_id = try addTestLocalClient(&server, "Ghost", "ghost-stage-acct");
    const claimant_id = try addTestLocalClient(&server, "Before", "ghost-stage-acct");
    const claimant = server.connFor(claimant_id).?;
    const ghost_cid = monitorIdFromClient(ghost_id);
    const ghost_handle = server.sessions.resumeHandleForClient("ghost-stage-acct", ghost_cid) orelse
        return error.TestUnexpectedResult;
    const target_token = ghost_handle.token;
    const ghost_attachment_id = ghost_handle.attachment_id orelse return error.TestUnexpectedResult;
    const channels = [_][]const u8{"#ghost-staged"};
    const encoded = try (migration_relay.Snapshot{
        .nick = "RestoredGhost",
        .umodes = "+i",
        .channels = &channels,
        .account = "ghost-stage-acct",
        .realname = "Ghost Restored",
        .host = "ghost-restored.example",
        .username = "ghost-user",
    }).encode(allocator);
    defer allocator.free(encoded);
    try std.testing.expect(server.sessions.markDetachedWithSnapshot(
        "ghost-stage-acct",
        ghost_cid,
        encoded,
    ));
    server.world.removeClient(worldIdFromClient(ghost_id));
    _ = server.rx().clients.free(ghost_id);
    try server.pending_migrations.?.put(.{
        .token = target_token,
        .account = "ghost-stage-acct",
        .snapshot = encoded,
    }, @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64)))));

    const token_hex = std.fmt.bytesToHex(target_token, .lower);
    const now = server.meshWallMs();
    const fields = session_reclaim_mesh.ReclaimFields{
        .account = "ghost-stage-acct",
        .session_id = &token_hex,
        .origin_node = "remote-origin.test",
        .issued_ms = now,
        .expiry_ms = now + 60_000,
        .nonce = 0xA700_0000_0000_0001,
    };
    var sealed: [512]u8 = undefined;
    const sealed_len = try session_reclaim_mesh.seal(mesh_key, fields, &sealed);
    var mesh_hex_buf: [1024]u8 = undefined;
    const mesh_hex = Server.toHexLower(sealed[0..sealed_len], &mesh_hex_buf);
    var line_buf: [1200]u8 = undefined;
    var parsed = try irc_line.parseLine(try std.fmt.bufPrint(
        &line_buf,
        "SESSION RESUME {s}",
        .{mesh_hex},
    ));

    claimant.send_len = 0;
    try server.handleSessionResume(claimant_id, claimant, "ghost-stage-acct", &parsed);
    try expectContains(claimant.send_buf[0..claimant.send_len], "attached to replicated mesh session");
    try std.testing.expect(server.sessions.clientHasToken(
        "ghost-stage-acct",
        monitorIdFromClient(claimant_id),
        target_token,
    ));
    const retained_ghost = server.sessions.resumeHandleForClient("ghost-stage-acct", ghost_cid) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(retained_ghost.attachment_id != null);
    try std.testing.expect(retained_ghost.attachment_id.?.eql(ghost_attachment_id));
    const claimant_handle = server.sessions.resumeHandleForClient(
        "ghost-stage-acct",
        monitorIdFromClient(claimant_id),
    ) orelse return error.TestUnexpectedResult;
    try std.testing.expect(claimant_handle.attachment_id != null);
    try std.testing.expect(!claimant_handle.attachment_id.?.eql(ghost_attachment_id));
    try std.testing.expectEqualStrings("RestoredGhost", claimant.session.displayName());
    try std.testing.expect(server.world.isMember("#ghost-staged", worldIdFromClient(claimant_id)));
    try std.testing.expect(server.pending_migrations.?.has(target_token));
}

test "atomic RESUME refuses pending token A and an attached old token group" {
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

    const claimant_id = try addTestLocalClient(&server, "Claimant", "barrier-acct");
    const old_sibling_id = try addTestLocalClient(&server, "OldSibling", "barrier-acct");
    const target_id = try addTestLocalClient(&server, "Target", "barrier-acct");
    const claimant = server.connFor(claimant_id).?;
    const claimant_cid = monitorIdFromClient(claimant_id);
    const old_token = server.sessions.resumeHandleForClient("barrier-acct", claimant_cid).?.token;
    const target_token = server.sessions.resumeHandleForClient("barrier-acct", monitorIdFromClient(target_id)).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup(
        "barrier-acct",
        monitorIdFromClient(old_sibling_id),
        old_token,
    ));
    const snapshot = migration_relay.Snapshot{
        .nick = "Target",
        .umodes = "+i",
        .channels = &.{},
        .account = "barrier-acct",
    };

    claimant.session_mesh_announce_pending = true;
    claimant.session_mesh_announce_token_bound = true;
    claimant.session_mesh_announce_token = old_token;
    try std.testing.expect(server.markPortableResumeIssuedForConn(
        claimant_id,
        claimant,
        "barrier-acct",
    ));
    try std.testing.expect(claimant.session_mesh_announce_requires_authority);
    try std.testing.expect(!server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        "barrier-acct",
        target_token,
        .join_existing,
        &snapshot,
    ));
    try std.testing.expect(server.sessions.clientHasToken("barrier-acct", claimant_cid, old_token));
    try std.testing.expect(std.crypto.timing_safe.eql(
        sessions_mod.Token,
        claimant.session_mesh_announce_token,
        old_token,
    ));

    claimant.session_mesh_announce_pending = false;
    claimant.session_mesh_announce_token_bound = false;
    claimant.session_mesh_announce_requires_authority = false;
    try std.testing.expect(!server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        "barrier-acct",
        target_token,
        .join_existing,
        &snapshot,
    ));
    try std.testing.expectEqualStrings("Claimant", claimant.session.displayName());
    try std.testing.expect(server.sessions.clientHasToken("barrier-acct", claimant_cid, old_token));
    try std.testing.expect(server.sessions.clientHasToken(
        "barrier-acct",
        monitorIdFromClient(old_sibling_id),
        old_token,
    ));
}

test "atomic RESUME rendered PART preserves target and old-identity siblings" {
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

    const claimant_id = try addTestLocalClient(&server, "Before", "part-acct");
    const target_id = try addTestLocalClient(&server, "Shared", "part-acct");
    const foreign_id = try addTestLocalClient(&server, "Other", "part-acct");
    const observer_id = try addTestLocalClient(&server, "Observer", null);
    const claimant = server.connFor(claimant_id).?;
    const target = server.connFor(target_id).?;
    const foreign = server.connFor(foreign_id).?;
    const observer = server.connFor(observer_id).?;
    server.world.unregisterNick(worldIdFromClient(foreign_id));
    try foreign.session.setNick("Before");
    // Model a real surviving old identity: one sibling owns the shared lookup
    // nick while the claimant is only another rendered attachment. Leaving the
    // claimant as registry owner would intentionally trigger the cross-group
    // orphan guard and is not a valid claimant-only PART fixture.
    server.world.unregisterNick(worldIdFromClient(claimant_id));
    try server.world.registerNick("Before", worldIdFromClient(foreign_id));
    const target_token = server.sessions.resumeHandleForClient("part-acct", monitorIdFromClient(target_id)).?.token;
    try server.world.restoreMember("#target-retains", worldIdFromClient(claimant_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#target-retains", worldIdFromClient(target_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#target-retains", worldIdFromClient(observer_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#foreign-retains", worldIdFromClient(claimant_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#foreign-retains", worldIdFromClient(foreign_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#foreign-retains", worldIdFromClient(observer_id), world_model.MemberModes.empty());
    claimant.send_len = 0;
    target.send_len = 0;
    foreign.send_len = 0;
    observer.send_len = 0;
    const snapshot = migration_relay.Snapshot{
        .nick = "Shared",
        .umodes = "+i",
        .channels = &.{},
        .account = "part-acct",
    };

    try std.testing.expect(server.restoreAndBindMigrationSnapshot(
        claimant_id,
        claimant,
        "part-acct",
        target_token,
        .join_existing,
        &snapshot,
    ));
    try std.testing.expect(!server.world.isMember("#target-retains", worldIdFromClient(claimant_id)));
    try std.testing.expect(server.world.isMember("#target-retains", worldIdFromClient(target_id)));
    try std.testing.expect(!server.world.isMember("#foreign-retains", worldIdFromClient(claimant_id)));
    try std.testing.expect(server.world.isMember("#foreign-retains", worldIdFromClient(foreign_id)));
    try expectContains(claimant.send_buf[0..claimant.send_len], " PART #target-retains");
    try expectContains(claimant.send_buf[0..claimant.send_len], " PART #foreign-retains");
    // No old `Before` identity survives this channel, so its real departure is
    // visible even though the independent restored-nick sibling stays seated.
    try expectContains(target.send_buf[0..target.send_len], " PART #target-retains");
    try expectContains(observer.send_buf[0..observer.send_len], " PART #target-retains");
    // The old identity does survive #foreign-retains, so that attachment-only
    // removal remains private to the claimant and cannot evict the survivor.
    try std.testing.expect(std.mem.indexOf(u8, foreign.send_buf[0..foreign.send_len], " PART #foreign-retains") == null);
    try std.testing.expect(std.mem.indexOf(u8, observer.send_buf[0..observer.send_len], " PART #foreign-retains") == null);
    try std.testing.expectEqual(@as(usize, 1), claimant.session_mesh_announce_parts.len);
    try std.testing.expectEqualStrings(
        "#target-retains",
        claimant.session_mesh_announce_parts[0].channel(),
    );
}

test "threaded server: session reclaim crypto_io-null disables reclaim not constant zero tokens" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .mesh_pass = "mesh-key-but-no-csprng",
        // crypto_io deliberately unset
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "zed", "acct3");
    const conn = server.connFor(id).?;

    // No CSPRNG: no mesh token is minted (matches unset-mesh-key behavior).
    var mbuf: [1024]u8 = undefined;
    try std.testing.expect(server.meshReclaimToken("acct3", "00", &mbuf) == null);

    // SESSION TOKEN never reveals the all-zero sentinel.
    var tok_line = try irc_line.parseLine("SESSION TOKEN");
    try server.handleSession(id, conn, &tok_line);
    const out = conn.send_buf[0..conn.send_len];
    try expectContains(out, "no token for this session");
    try std.testing.expect(std.mem.indexOf(u8, out, "SESSION MTOKEN") == null);

    // And RESUME refuses the sentinel outright — it can never match a ghost.
    const g_id = try addTestLocalClient(&server, "zghost", "acct3");
    const ghost = server.connFor(g_id).?;
    var away_line = try irc_line.parseLine("AWAY :only zed");
    try server.handleAway(id, conn, &away_line);
    try std.testing.expectEqualStrings("only zed", conn.session.awayMessage().?);
    try std.testing.expect(ghost.session.awayMessage() == null);

    _ = server.sessions.markDetachedWithSnapshot("acct3", monitorIdFromClient(g_id), null);
    conn.send_len = 0;
    var resume_line = try irc_line.parseLine("SESSION RESUME 00000000000000000000000000000000");
    try server.handleSessionResume(id, conn, "acct3", &resume_line);
    try expectContains(conn.send_buf[0..conn.send_len], "RESUME requires a valid session token");
}

test "threaded server: MTOKEN is withheld when portable snapshot preflight cannot complete" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .mesh_pass = "portable-preflight-key",
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "Preflight", "preflight-acct");
    const conn = server.connFor(id).?;
    const handle_before = server.sessions.resumeHandleForClient(
        "preflight-acct",
        monitorIdFromClient(id),
    ).?;
    try std.testing.expect(!handle_before.portable);

    // The local reusable token is still useful on this node, but a failed
    // portable snapshot allocation must not flip the group bit or expose a mesh
    // credential whose state cannot subsequently be published.
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    server.allocator = failing.allocator();
    defer server.allocator = allocator;
    var token_line = try irc_line.parseLine("SESSION TOKEN");
    try server.handleSession(id, conn, &token_line);
    server.allocator = allocator;

    const out = conn.send_buf[0..conn.send_len];
    try expectContains(out, "SESSION TOKEN ");
    try std.testing.expect(std.mem.indexOf(u8, out, "SESSION MTOKEN ") == null);
    try std.testing.expect(!server.sessions.resumeHandleForClient(
        "preflight-acct",
        monitorIdFromClient(id),
    ).?.portable);
}

test "threaded server: mesh reclaim credentials use portable wall-clock expiry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const mesh_key = "wall-clock-mesh-key";
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .mesh_pass = mesh_key,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const before = server.meshWallMs();
    var token_hex_buf: [1024]u8 = undefined;
    const token_hex = server.meshReclaimToken("wallacct", "0123456789abcdef0123456789abcdef", &token_hex_buf) orelse
        return error.TestUnexpectedResult;
    const after = server.meshWallMs();

    var raw: [512]u8 = undefined;
    const sealed = try std.fmt.hexToBytes(raw[0 .. token_hex.len / 2], token_hex);
    const fields = try session_reclaim_mesh.open(mesh_key, sealed, after);
    try std.testing.expect(fields.issued_ms >= before);
    try std.testing.expect(fields.issued_ms <= after);
    try std.testing.expectEqual(Server.mesh_reclaim_ttl_ms, fields.expiry_ms - fields.issued_ms);
}

test "threaded server: session tracking at cap with all slots attached is surfaced not fatal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .session_max_per_account = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // Two ATTACHED sessions fill the cap; nothing detached is evictable, so the
    // third login's attach fails with TooManySessions. trackSession must log
    // (srvLog) and carry on — never crash, never silently mis-track.
    _ = try addTestLocalClient(&server, "cap1", "capacct");
    _ = try addTestLocalClient(&server, "cap2", "capacct");
    const c_id = try addTestLocalClient(&server, "cap3", "capacct");

    var sbuf: [sessions_mod.snapshot_capacity]sessions_mod.Session = undefined;
    const sess = server.sessions.sessionsInto("capacct", &sbuf);
    try std.testing.expectEqual(@as(usize, 2), sess.len);
    for (sess) |s| try std.testing.expect(s.client != monitorIdFromClient(c_id));
}

test "threaded server: OAUTHBEARER login does not auto-elevate oper" {
    var cfg = operTestConfig(0);
    cfg.sasl_oauthbearer = test_oauth_admin_lookup;
    // This fixture checks elevation, not registration. The default OAuth
    // policy refuses an account that never REGISTER'd.
    cfg.sasl_oauth_auto_provision = true;
    var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };

    try saslOAuthBearerPrelude(fd, "good.jwt");
    try writeAllFd(fd, "NICK OAuthAdmin\r\nUSER oauth 0 * :OAuth Admin\r\n");
    try recvUntil(&client, " 001 OAuthAdmin ", 200);
    try std.testing.expect(std.mem.indexOf(u8, client.written(), " 381 OAuthAdmin ") == null);

    client.reset();
    try writeAllFd(fd, "USERIP OAuthAdmin\r\n");
    try recvUntil(&client, " 481 OAuthAdmin ", 200);
}

test "threaded server: CHANNEL ACCESS grants, denies non-founder, and queries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-channel-access.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch); // founder must be a registered services account (pw unused: SASL goes via oper checker)
    _ = try services.registerAccount("bob", "correcthorse", &scratch);
    _ = try services.registerAccount("carol", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_admin = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_admin);
    const fd_bob = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_bob);
    var admin = LiveClient{ .fd = fd_admin };
    var bob = LiveClient{ .fd = fd_bob };

    try saslPlainPreludeWithCaps(fd_admin, "admin", "onyx", "standard-replies");
    try writeAllFd(fd_admin, "NICK Founder\r\nUSER founder 0 * :Founder\r\n");
    try recvUntil(&admin, " 381 Founder ", 200);
    try writeAllFd(fd_bob, "CAP REQ :standard-replies\r\nNICK BobGuest\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&bob, " 001 BobGuest ", 200);

    bob.reset();
    try writeAllFd(fd_bob, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&bob, "You are now identified as bob", 200);
    bob.reset();
    try writeAllFd(fd_bob, "NICK Bob\r\n");
    try recvUntil(&bob, "NICK :Bob", 200);

    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL REGISTER #c\r\n");
    try recvUntil(&admin, "Channel #c registered to admin", 200);

    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL ACCESS #c ADD bob OP\r\n");
    try recvUntil(&admin, "ACCESS #c bob OP", 200);

    bob.reset();
    try writeAllFd(fd_bob, "CHANNEL ACCESS #c ADD carol OP\r\n");
    try recvUntil(&bob, "FAIL CHANNEL ACCESS_DENIED", 200);

    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL ACCESS #c LIST\r\n");
    try recvUntil(&admin, "ACCESS #c bob OP", 200);

    admin.reset();
    try writeAllFd(fd_admin, "JOIN #c\r\n");
    try recvUntil(&admin, " 366 Founder #c ", 200);

    bob.reset();
    try writeAllFd(fd_bob, "JOIN #c\r\n");
    try recvUntil(&bob, " 366 Bob #c ", 200);
    bob.reset();
    try writeAllFd(fd_bob, "MODE #c +v Bob\r\n");
    try recvUntil(&bob, "MODE #c +v Bob", 200);
}

test "threaded server: CHANNEL AKICK add mirrors to live join gate and kicks current members" {
    // UN-QUARANTINED (empirical check): verifying the actual enforcement behavior.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-channel-akick.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch); // founder must be a registered services account (pw unused: SASL goes via oper checker)

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_admin = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_admin);
    const fd_bad = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_bad);
    var admin = LiveClient{ .fd = fd_admin };
    var bad = LiveClient{ .fd = fd_bad };

    try saslAdminPrelude(fd_admin);
    try writeAllFd(fd_admin, "NICK Founder\r\nUSER founder 0 * :Founder\r\n");
    try writeAllFd(fd_bad, "NICK Bad\r\nUSER bad 0 * :Bad User\r\n");
    try recvUntil(&admin, " 381 Founder ", 200);
    try recvUntil(&bad, " 001 Bad ", 200);

    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL REGISTER #c\r\n");
    try recvUntil(&admin, "Channel #c registered to admin", 200);

    admin.reset();
    try writeAllFd(fd_admin, "JOIN #c\r\n");
    try recvUntil(&admin, " 366 Founder #c ", 200);

    bad.reset();
    try writeAllFd(fd_bad, "JOIN #c\r\n");
    try recvUntil(&bad, " 366 Bad #c ", 200);

    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL AKICK #c ADD Bad!*@* no bad\r\n");
    try recvUntil(&admin, "AKICK added on #c: Bad!*@*", 200);
    try recvUntil(&bad, "KICK #c Bad :no bad", 200);

    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL AKICK #c LIST\r\n");
    try recvUntil(&admin, "AKICK #c Bad!*@* :no bad", 200);

    bad.reset();
    try writeAllFd(fd_bad, "JOIN #c\r\n");
    try recvUntil(&bad, " 474 Bad #c ", 200);
}

test "threaded server: JOIN 0 parts the client from all channels" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);

    a.reset();
    try writeAllFd(fd_a, "JOIN #one,#two,#three\r\n");
    try recvUntil(&a, " 366 A #one ", 200);
    try recvUntil(&a, " 366 A #two ", 200);
    try recvUntil(&a, " 366 A #three ", 200);

    // JOIN 0 must PART every joined channel (one PART line per channel back to A).
    a.reset();
    try writeAllFd(fd_a, "JOIN 0\r\n");
    try recvUntil(&a, "PART #one", 200);
    try recvUntil(&a, "PART #two", 200);
    try recvUntil(&a, "PART #three", 200);
}

test "threaded server: CHANNEL SET TOPICLOCK DESC URL PRIVATE persist and take effect" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-channel-set.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_admin = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_admin);
    var admin = LiveClient{ .fd = fd_admin };
    try saslAdminPrelude(fd_admin);
    try writeAllFd(fd_admin, "NICK Founder\r\nUSER founder 0 * :Founder\r\n");
    try recvUntil(&admin, " 381 Founder ", 200);

    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL REGISTER #c\r\n");
    try recvUntil(&admin, "Channel #c registered to admin", 200);

    // Founder joins first so they hold channel ops; a later joiner is a plain
    // member (otherwise the first joiner of the empty channel would be op and
    // TOPICLOCK enforcement below would not apply to them).
    admin.reset();
    try writeAllFd(fd_admin, "JOIN #c\r\n");
    try recvUntil(&admin, " 366 Founder #c ", 200);

    // DESC / URL persist and echo back.
    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL SET #c DESC :Our cool room\r\n");
    try recvUntil(&admin, "Channel #c DESC set", 200);
    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL SET #c URL https://example.test\r\n");
    try recvUntil(&admin, "Channel #c URL set to https://example.test", 200);

    // Boolean flags persist.
    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL SET #c TOPICLOCK on\r\n");
    try recvUntil(&admin, "Channel #c topiclock on", 200);
    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL SET #c PRIVATE on\r\n");
    try recvUntil(&admin, "Channel #c private on", 200);

    // INFO surfaces the persisted metadata + flags.
    admin.reset();
    try writeAllFd(fd_admin, "CHANNEL INFO #c\r\n");
    try recvUntil(&admin, "topiclock=true", 200);
    try recvUntil(&admin, "private=true", 200);

    // TOPICLOCK gates TOPIC for a non-op member even when +t isn't set live.
    const fd_bob = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_bob);
    var bob = LiveClient{ .fd = fd_bob };
    try writeAllFd(fd_bob, "NICK Bob\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&bob, " 001 Bob ", 200);
    bob.reset();
    try writeAllFd(fd_bob, "JOIN #c\r\n");
    try recvUntil(&bob, " 366 Bob #c ", 200);
    bob.reset();
    try writeAllFd(fd_bob, "TOPIC #c :hijack\r\n");
    try recvUntil(&bob, " 482 Bob #c ", 200); // ERR_CHANOPRIVSNEEDED
}

test "threaded server: STATS m reports per-command usage to an oper" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-stats-m.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_admin = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_admin);
    var admin = LiveClient{ .fd = fd_admin };
    try saslAdminPrelude(fd_admin);
    try writeAllFd(fd_admin, "NICK Oper\r\nUSER oper 0 * :Oper\r\n");
    try recvUntil(&admin, " 381 Oper ", 200);

    // STATS m: 212 RPL_STATSCOMMANDS as `<cmd> <count> <bytes> <remote>`, then
    // 219. NICK was dispatched during registration so it appears in the table
    // with a positive count and a trailing remote field of 0.
    admin.reset();
    try writeAllFd(fd_admin, "STATS m\r\n");
    try recvUntil(&admin, " 212 Oper NICK ", 200);
    // Discrete params — not a single space-joined "count bytes 0" middle field.
    // Shape: `212 Oper NICK <count> <bytes> 0` before the empty trailing.
    const stats_m = admin.written();
    const nick_row = std.mem.indexOf(u8, stats_m, " 212 Oper NICK ") orelse return error.TestUnexpectedResult;
    const after_nick = stats_m[nick_row + " 212 Oper NICK ".len ..];
    const sp1 = std.mem.indexOfScalar(u8, after_nick, ' ') orelse return error.TestUnexpectedResult;
    const count_tok = after_nick[0..sp1];
    try std.testing.expect(count_tok.len > 0);
    for (count_tok) |ch| try std.testing.expect(ch >= '0' and ch <= '9');
    const rest = after_nick[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse return error.TestUnexpectedResult;
    const bytes_tok = rest[0..sp2];
    try std.testing.expect(bytes_tok.len > 0);
    for (bytes_tok) |ch| try std.testing.expect(ch >= '0' and ch <= '9');
    try std.testing.expect(std.mem.startsWith(u8, rest[sp2 + 1 ..], "0"));
    try recvUntil(&admin, " 219 Oper m ", 200);

    // STATS i: 215 allow blocks (connection classes) for the configured registry.
    admin.reset();
    try writeAllFd(fd_admin, "STATS i\r\n");
    try recvUntil(&admin, " 219 Oper i ", 200);

    // A remote STATS target is refused honestly instead of receiving this
    // node's local report under the remote server's name.
    admin.reset();
    try writeAllFd(fd_admin, "STATS u remote.example.test\r\n");
    try recvUntil(&admin, " 402 Oper remote.example.test :No such server", 200);
    try std.testing.expect(std.mem.indexOf(u8, admin.written(), " 242 ") == null);
}

test "threaded server: OROWASM reports ABI budgets and plugin registrations to opers" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var cfg = operTestConfig(0);
    cfg.wasm_max_plugin_bytes = 4096;
    cfg.wasm_max_memory_bytes = 128 * 1024;
    cfg.wasm_default_fuel = 1234;
    cfg.wasm_allowed_caps = wasm_abi.CapabilitySet.initMany(&.{ .reply, .hooks });
    var guard_digest: [std.crypto.hash.Blake3.digest_length]u8 = undefined;
    std.crypto.hash.Blake3.hash(wasm_bridge.testing.stop_hook_wasm, &guard_digest, .{});
    var publisher = try crypto_sign.KeyPair.fromSeed(@as([crypto_sign.seed_len]u8, @splat(0x61)));
    defer publisher.deinit();
    var registry_pin = wasm_bridge.RegistryPin{ .name = "guard", .blake3 = guard_digest, .tier = .verified, .publisher = publisher.public_key };
    var transcript_buf: [1024]u8 = undefined;
    const transcript = try wasm_bridge.registryPinTranscript(&transcript_buf, registry_pin);
    registry_pin.signature = try publisher.signCtx(wasm_bridge.registry_signature_domain, transcript);
    const registry_pins = [_]wasm_bridge.RegistryPin{registry_pin};
    cfg.wasm_registry = &registry_pins;
    const revoked_hashes = [_][std.crypto.hash.Blake3.digest_length]u8{@as([std.crypto.hash.Blake3.digest_length]u8, @splat(0xaa))};
    cfg.wasm_revoked_hashes = &revoked_hashes;
    cfg.wasm_disabled_plugins = &.{"bad"};
    var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    try std.testing.expectError(error.PluginDisabled, server.wasm.loadBytes("bad", wasm_bridge.testing.stop_hook_wasm));
    try server.wasm.loadBytes("guard", wasm_bridge.testing.stop_hook_wasm);
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_user = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_user);
    var user = LiveClient{ .fd = fd_user };
    try writeAllFd(fd_user, "NICK User\r\nUSER user 0 * :User\r\n");
    try recvUntil(&user, " 001 User ", 200);
    user.reset();
    try writeAllFd(fd_user, "OROWASM STATUS\r\n");
    try recvUntil(&user, " 481 User ", 200);

    const fd_admin = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_admin);
    var admin = LiveClient{ .fd = fd_admin };
    try saslAdminPrelude(fd_admin);
    try writeAllFd(fd_admin, "NICK Oper\r\nUSER oper 0 * :Oper\r\n");
    try recvUntil(&admin, " 381 Oper ", 200);

    admin.reset();
    try writeAllFd(fd_admin, "OROWASM STATUS\r\n");
    try recvUntil(&admin, "OroWasm runtime status", 200);
    try recvUntil(&admin, "plugins=1 commands=0 hooks=1 allowed_caps=reply,hooks allowed_intents=(none) registry_pins=1 signed_pins=1 revoked_hashes=1 disabled_plugins=1 blocked_loads=1", 200);
    try recvUntil(&admin, "budgets max_plugin_bytes=4096 max_memory_bytes=131072 default_fuel=1234", 200);

    admin.reset();
    try writeAllFd(fd_admin, "OROWASM ABI\r\n");
    try recvUntil(&admin, "manifest_schema=1.0 host_functions=9 allowed_caps=reply,hooks allowed_intents=(none)", 200);
    try recvUntil(&admin, "hostcall reply v1.0 cap=reply", 200);
    try recvUntil(&admin, "hostcall net_connect v1.0 cap=net:outbound min_tier=verified", 200);
    try recvUntil(&admin, "intent message-content min_tier=verified", 200);

    admin.reset();
    try writeAllFd(fd_admin, "OROWASM WIT\r\n");
    try recvUntil(&admin, "OroWasm ABI WIT v1", 200);
    try recvUntil(&admin, "package onyx:orowasm@1.0.0;", 200);
    try recvUntil(&admin, "net-connect: func(host: string, port: u16)", 200);

    admin.reset();
    try writeAllFd(fd_admin, "OROWASM PLUGINS\r\n");
    try recvUntil(&admin, "handle=1 name=guard tier=verified signed=true commands=0 hooks=1 grants=(none) intents=(none)", 200);
}

test "Helix grant checkpoint ignores stale persisted grant after revocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "oper-grants.tsv",
        .data = "revoked_oper\t1\tnetadmin\tStale grant\n",
    });
    var tmp_path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const tmp_path_len = try tmp.dir.realPath(std.testing.io, &tmp_path_buf);
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const grants_path = try std.fmt.bufPrint(&path_buf, "{s}/oper-grants.tsv", .{tmp_path_buf[0..tmp_path_len]});
    const successor = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .oper_grants_path = grants_path,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer std.testing.allocator.destroy(successor);
    defer successor.deinit();
    const now = successor.grantNowU64();
    const incarnation = now + 5;
    _ = successor.oper_grants.upsert(.{
        .account = "revoked_oper",
        .privilege_bits = 0,
        .class = "revoked",
        .title = "",
        .issuer_node = protocol_inventory.currentServerName(),
        .incarnation = incarnation,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    });
    successor.grant_incarnation = incarnation;
    successor.inherited_oper_grants_restored = true;
    successor.loadGrants();
    const carried = successor.oper_grants.lookup("revoked_oper", now) orelse return error.TestExpectedGrant;
    try std.testing.expectEqual(@as(u64, 0), carried.privilege_bits);
    try std.testing.expectEqual(incarnation, carried.incarnation);
    try std.testing.expectEqual(incarnation, successor.grant_incarnation);
}

test "threaded server: SASL oper elevation persists inactive OCG1 compatibility record" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-grant-persist.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch);

    // Keep the persistence target inside this test's cryptographically unique
    // tmpDir. A realtime-millisecond `/tmp` name collides when test-mod and
    // test-roadmap run this artifact in parallel, letting one process truncate
    // the other's grant between 381 and the assertion.
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const grants_path = if (builtin.os.tag == .openbsd)
        // TmpDir is rooted under the runner's .zig-cache/tmp. OpenBSD has no
        // descriptor-to-path operation; keep the same unique owned directory.
        try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/oper-grants.tsv", .{tmp.sub_path})
    else blk: {
        var tmp_path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const tmp_path_len = try tmp.dir.realPath(std.testing.io, &tmp_path_buf);
        break :blk try std.fmt.bufPrint(&path_buf, "{s}/oper-grants.tsv", .{tmp_path_buf[0..tmp_path_len]});
    };

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
        .oper_grants_path = grants_path,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var admin = LiveClient{ .fd = fd };
    try saslAdminPrelude(fd);
    try writeAllFd(fd, "NICK Oper\r\nUSER oper 0 * :Oper\r\n");
    try recvUntil(&admin, " 381 Oper ", 200);

    // Configured-local elevation still emits the legacy compatibility record,
    // but loadGrants never treats this TSV row as session authority.
    const contents = std.Io.Dir.cwd().readFileAlloc(std.testing.io, grants_path, std.testing.allocator, .limited(4096)) catch |err| {
        std.debug.print("grants file not written: {any}\n", .{err});
        return error.TestUnexpectedResult;
    };
    defer std.testing.allocator.free(contents);
    try std.testing.expect(std.mem.indexOf(u8, contents, "admin\t") != null);
    try std.testing.expect(std.mem.indexOf(u8, contents, "netadmin") != null);

    // A cold-start consumer may reload that TSV row into its OCG1 registry, but
    // the row remains compatibility telemetry rather than runtime authority.
    var restored = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .oper_grants_path = grants_path,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer restored.deinit();
    restored.loadGrants();
    const loaded = restored.oper_grants.lookup("admin", restored.grantNowU64()) orelse
        return error.TestExpectedGrant;
    try std.testing.expect(oper_mod.OperPrivileges.fromBits(loaded.privilege_bits).has(.oper_override));
    try std.testing.expect(!restored.isOverrideOper("admin"));
    try std.testing.expect(!restored.remoteDataTagAuthorized("SYS.notice", false, null, "admin"));
}

test "threaded server: a joining network operator announces the derived +Y prefix to existing members" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-opery-join.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    // A regular member joins first (and so founds the channel).
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    var alice = LiveClient{ .fd = fd_a };
    try writeAllFd(fd_a, "NICK Alice\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&alice, " 001 Alice ", 200);
    try writeAllFd(fd_a, "JOIN #ops\r\n");
    try recvUntil(&alice, "JOIN", 200);

    // A network operator (oper_override via the admin grant) joins second.
    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    var oper = LiveClient{ .fd = fd_o };
    try saslAdminPrelude(fd_o);
    try writeAllFd(fd_o, "NICK Oper\r\nUSER oper 0 * :Oper\r\n");
    try recvUntil(&oper, " 381 Oper ", 200);

    // The bare JOIN cannot carry the derived `*`; the server must follow it with a
    // synthetic MODE +Y so Alice's nicklist shows the star without a fresh NAMES.
    alice.reset();
    try writeAllFd(fd_o, "JOIN #ops\r\n");
    try recvUntil(&alice, "MODE #ops +Y Oper", 200);
}

test "server services replay restores registered channels mlocks akicks and wards" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-services-replay.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("admin", "correcthorse", &scratch);
        _ = try services.registerChannel("#c", "admin", &scratch);
        _ = try services.setChannel("#c", "admin", .{ .mlock = "+nt-k" }, &scratch);
        _ = try services.channelAkick("#c", "admin", "Bad!*@*", .add, "no bad", &scratch);
        try services.persistWard(.{
            .match = "mask",
            .pattern = "Bad!*@*",
            .scope = "node",
            .action = "expel",
            .reason = "spam",
            .setter = "admin",
            .created_ms = 1,
            .expires_ms = 0,
        }, &scratch);

        var server = Server.init(std.testing.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .account_services = &services,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        server.replayServicesLiveState(&services);

        try std.testing.expect(server.world.channelHasExtFlag("#c", .registered));
        try std.testing.expectEqualStrings("+nt-k", server.mlocks.get("#c").?);
        const akick = server.chan_akick.matchOnJoin("#c", "Bad!bad@host", null, server.nowMs()) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("bad!*@*", akick.mask);
        try std.testing.expectEqualStrings("no bad", akick.reason);
        const ward = server.warden.check(.{ .mask = "Bad!bad@host" }, server.nowMs()) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(warden.Match.mask, ward.match);
        try std.testing.expectEqualStrings("Bad!*@*", ward.pattern);
        try std.testing.expectEqualStrings("spam", ward.reason);
    } else return error.SkipZigTest;
}

// GAP 2: SACCESS entries persist to the durable store and replay into the live
// `self.saccess` at boot. Simulates a restart by persisting via one Services
// handle and replaying into a freshly-initialized server, asserting the
// restored entries are present and enforce (matchHostmask).
test "server services replay restores persisted SACCESS entries" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-saccess-replay.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        var scratch: [1024]u8 = undefined;

        // Persist a DENY (with duration + reason), a GAG, and a GRANT.
        try services.persistSaccess(.{ .entry_type = "DENY", .mask = "bad!*@*", .duration = 60, .reason = "abuse" }, &scratch);
        try services.persistSaccess(.{ .entry_type = "GAG", .mask = "noisy!*@*" }, &scratch);
        try services.persistSaccess(.{ .entry_type = "GRANT", .mask = "trusted!*@*" }, &scratch);
        // A deleted entry must NOT come back after replay.
        try services.persistSaccess(.{ .entry_type = "DENY", .mask = "temp!*@*" }, &scratch);
        try services.deleteSaccess("DENY", "temp!*@*", &scratch);

        var server = Server.init(std.testing.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .account_services = &services,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        server.replayServicesLiveState(&services);

        const deny = server.saccess.matchHostmask(.deny, "bad!user@host") orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("bad!*@*", deny.mask);
        try std.testing.expectEqual(@as(?u64, 60), deny.duration);
        try std.testing.expectEqualStrings("abuse", deny.reason.?);
        try std.testing.expect(server.saccess.matchHostmask(.gag, "noisy!x@j") != null);
        try std.testing.expect(server.saccess.matchHostmask(.grant, "trusted!x@j") != null);
        // The deleted DENY did not survive.
        try std.testing.expect(server.saccess.matchHostmask(.deny, "temp!x@j") == null);
    } else return error.SkipZigTest;
}

// GAP 2: a CLEAR mutation is durable. After clearing one type, replay restores
// only the surviving types.
test "server services replay honors persisted SACCESS clear" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-saccess-clear.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        var scratch: [1024]u8 = undefined;

        try services.persistSaccess(.{ .entry_type = "DENY", .mask = "a!*@*" }, &scratch);
        try services.persistSaccess(.{ .entry_type = "DENY", .mask = "b!*@*" }, &scratch);
        try services.persistSaccess(.{ .entry_type = "GAG", .mask = "c!*@*" }, &scratch);
        // Clear only DENY; the GAG must remain.
        try services.clearSaccess("DENY");

        var server = Server.init(std.testing.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .account_services = &services,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        server.replayServicesLiveState(&services);

        try std.testing.expect(server.saccess.matchHostmask(.deny, "a!x@j") == null);
        try std.testing.expect(server.saccess.matchHostmask(.deny, "b!x@j") == null);
        try std.testing.expect(server.saccess.matchHostmask(.gag, "c!x@j") != null);
    } else return error.SkipZigTest;
}

test "threaded server: ACCOUNT oper lifecycle command controls account auth" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-account-admin.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_admin = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_admin);
    const fd_user = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_user);
    var admin = LiveClient{ .fd = fd_admin };
    var user = LiveClient{ .fd = fd_user };

    try saslAdminPrelude(fd_admin);
    try writeAllFd(fd_admin, "NICK Oper\r\nUSER oper 0 * :Oper\r\n");
    try recvUntil(&admin, " 381 Oper ", 200);
    try writeAllFd(fd_user, "CAP REQ :standard-replies\r\nNICK Bob\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&user, " 001 Bob ", 200);

    admin.reset();
    try writeAllFd(fd_admin, "ACCOUNT FORBID reserved\r\n");
    try recvUntil(&admin, "ACCOUNT FORBID reserved registered=false", 200);

    user.reset();
    try writeAllFd(fd_user, "REGISTER reserved * correcthorse\r\n");
    try recvUntil(&user, "FAIL REGISTER ACCOUNT_FORBIDDEN", 200);

    admin.reset();
    try writeAllFd(fd_admin, "ACCOUNT UNFORBID reserved\r\n");
    try recvUntil(&admin, "ACCOUNT UNFORBID reserved", 200);

    user.reset();
    try writeAllFd(fd_user, "REGISTER bob * correcthorse\r\n");
    try recvUntil(&user, "REGISTER SUCCESS bob", 200);
    user.reset();
    try writeAllFd(fd_user, "LOGOUT\r\n");
    try recvUntil(&user, "You are now logged out", 200);

    admin.reset();
    try writeAllFd(fd_admin, "ACCOUNT SUSPEND bob\r\n");
    try recvUntil(&admin, "suspended=true", 200);
    admin.reset();
    try writeAllFd(fd_admin, "ACCOUNT INFO bob\r\n");
    try recvUntil(&admin, "ACCOUNT INFO bob registered=true", 200);
    try recvUntil(&admin, "suspended=true", 200);

    user.reset();
    try writeAllFd(fd_user, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&user, " 464 Bob ", 200);

    admin.reset();
    try writeAllFd(fd_admin, "ACCOUNT UNSUSPEND bob\r\n");
    try recvUntil(&admin, "suspended=false", 200);

    user.reset();
    try writeAllFd(fd_user, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&user, "You are now identified as bob", 200);

    admin.reset();
    try writeAllFd(fd_admin, "ACCOUNT NOEXPIRE bob on\r\n");
    try recvUntil(&admin, "noexpire=true", 200);
    admin.reset();
    try writeAllFd(fd_admin, "ACCOUNT NOEXPIRE bob off\r\n");
    try recvUntil(&admin, "noexpire=false", 200);
}

// GAP 1: a server-level SACCESS GRANT is a whitelist that OVERRIDES a DENY. A
// connecting client whose mask matches a GRANT entry bypasses the SACCESS
// deny/gag firewall even when a matching DENY exists. Loopback clients present
// host "localhost", so `*!*@localhost` matches every test connection.
test "threaded server: SACCESS GRANT overrides DENY at registration" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-saccess-grant.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    // Admin opers up (gains service_admin) and installs both a blanket DENY and
    // an overriding GRANT for all loopback clients.
    const fd_admin = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_admin);
    var admin = LiveClient{ .fd = fd_admin };
    try saslAdminPrelude(fd_admin);
    try writeAllFd(fd_admin, "NICK Oper\r\nUSER oper 0 * :Oper\r\n");
    try recvUntil(&admin, " 381 Oper ", 200);

    // SACCESS is an IRCX-family command, gated behind ISIRCX negotiation.
    admin.reset();
    try writeAllFd(fd_admin, "IRCX\r\n");
    try recvUntil(&admin, " 800 Oper 1 0 ", 200);

    admin.reset();
    // Reason follows a duration over the wire (the line parser strips a leading
    // ':' from the trailing param, so the reason rides in the 4th SACCESS arg).
    try writeAllFd(fd_admin, "SACCESS ADD DENY *!*@localhost 0 :denied\r\n");
    try recvUntil(&admin, "801 Oper * DENY *!*@localhost", 200);
    admin.reset();
    try writeAllFd(fd_admin, "SACCESS ADD GRANT *!*@localhost\r\n");
    try recvUntil(&admin, "801 Oper * GRANT *!*@localhost", 200);

    // A fresh loopback client matches BOTH the DENY and the GRANT. GRANT wins:
    // the client registers normally (001) instead of being firewalled.
    const fd_ok = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_ok);
    var ok = LiveClient{ .fd = fd_ok };
    try writeAllFd(fd_ok, "NICK Granted\r\nUSER g 0 * :Granted\r\n");
    try recvUntil(&ok, " 001 Granted ", 200);

    // Remove the GRANT: now the DENY bites and a new loopback client is refused
    // with the ERROR firewall line. This proves the bypass is GRANT-driven and
    // the deny path is otherwise intact.
    admin.reset();
    try writeAllFd(fd_admin, "SACCESS DELETE GRANT *!*@localhost\r\n");
    try recvUntil(&admin, "802 Oper * GRANT *!*@localhost", 200);

    const fd_deny = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_deny);
    var denied = LiveClient{ .fd = fd_deny };
    try writeAllFd(fd_deny, "NICK Denied\r\nUSER d 0 * :Denied\r\n");
    try recvUntil(&denied, "ERROR :denied", 200);
}

test "threaded server: SACCESS HOLDNICK reserves a nick glob; opers bypass" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-saccess-holdnick.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    // Admin opers up (gains service_admin), enables IRCX, reserves the Staff-* glob.
    const fd_admin = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_admin);
    var admin = LiveClient{ .fd = fd_admin };
    try saslAdminPrelude(fd_admin);
    try writeAllFd(fd_admin, "NICK Oper\r\nUSER oper 0 * :Oper\r\n");
    try recvUntil(&admin, " 381 Oper ", 200);
    try writeAllFd(fd_admin, "IRCX\r\n");
    try recvUntil(&admin, " 800 Oper 1 0 ", 200);
    admin.reset();
    try writeAllFd(fd_admin, "SACCESS ADD HOLDNICK Staff-*\r\n");
    try recvUntil(&admin, "801 Oper * HOLDNICK Staff-*", 200);

    // A non-oper, non-GRANT client cannot take a reserved nick (nick-change path).
    const fd_c = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_c);
    var c = LiveClient{ .fd = fd_c };
    try writeAllFd(fd_c, "NICK Normaluser\r\nUSER n 0 * :N\r\n");
    try recvUntil(&c, " 001 Normaluser ", 200);
    c.reset();
    try writeAllFd(fd_c, "NICK Staff-imposter\r\n");
    try recvUntil(&c, " 432 Normaluser Staff-imposter :Nickname is reserved", 200);

    // The operator bypasses the reservation and takes a reserved nick.
    admin.reset();
    try writeAllFd(fd_admin, "NICK Staff-Boss\r\n");
    try recvUntil(&admin, "NICK", 200);
    try recvUntil(&admin, "Staff-Boss", 200);
    try std.testing.expect(std.mem.indexOf(u8, admin.written(), " 432 ") == null);
}

test "threaded server: REGISTER star uses current nick and ACCOUNTSET rejects lifecycle flags" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-accountset-register-star.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };

    try writeAllFd(fd, "CAP REQ :standard-replies\r\nNICK StarNick\r\nUSER star 0 * :Star Nick\r\nCAP END\r\n");
    try recvUntil(&client, " 001 StarNick ", 200);

    client.reset();
    try writeAllFd(fd, "REGISTER * * correcthorse\r\n");
    try recvUntil(&client, "REGISTER SUCCESS StarNick", 200);

    client.reset();
    try writeAllFd(fd, "ACCOUNTSET StarNick correcthorse flags 1\r\n");
    try recvUntil(&client, "FAIL ACCOUNTSET PRIVILEGED_FLAGS", 200);

    client.reset();
    try writeAllFd(fd, "ACCOUNTSET StarNick correcthorse flags 4\r\n");
    try recvUntil(&client, "FAIL ACCOUNTSET PRIVILEGED_FLAGS", 200);

    client.reset();
    try writeAllFd(fd, "ACCOUNTSET StarNick correcthorse flags 8\r\n");
    try recvUntil(&client, "Account StarNick updated (flags)", 200);

    const info = try services.accountInfo("starnick");
    try std.testing.expectEqual(@as(u32, 8), info.account_info.flags);
    try std.testing.expectError(error.InvalidName, services.accountInfo("*"));
}

test "threaded server: pre-registration REGISTER fails and CAP LS 302 advertises custom-account-name" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(port) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.ConnectionRefused => return error.SkipZigTest,
        else => return err,
    };
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };

    // CAP LS 302 must list the cap with its `custom-account-name` value, signalling
    // that REGISTER may name an account distinct from the current nick.
    try writeAllFd(fd, "CAP LS 302\r\n");
    try recvUntil(&client, "draft/account-registration=custom-account-name", 200);

    // Negotiate standard-replies so the pre-registration REGISTER produces the
    // draft FAIL line (not the NOTICE fallback) — then issue REGISTER before
    // NICK/USER. It must FAIL with COMPLETE_CONNECTION_REQUIRED, never 421.
    client.reset();
    try writeAllFd(fd, "CAP REQ :standard-replies\r\n");
    try writeAllFd(fd, "REGISTER newacct * pw\r\n");
    try recvUntil(&client, "FAIL REGISTER COMPLETE_CONNECTION_REQUIRED", 200);
    try std.testing.expect(std.mem.indexOf(u8, client.written(), " 421 ") == null);
}

test "registration: a nick refused after the welcome is renamed to a free fallback instead of closing the connection" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 8, .nick_delay_ms = 60_000 });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    try server.nick_delay.hold("guest", server.nowMs() + 60_000, null);

    var pairs: [2][2]linux.fd_t = undefined;
    var ids: [2]client_model.ClientId = undefined;
    for (&pairs, &ids, [_][]const u8{ "guest", "taken" }) |*pair, *id, nick| {
        if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, pair)) != .SUCCESS) return error.SkipZigTest;
        id.* = try server.rx().clients.alloc(ConnState.init(pair[0]));
        const conn = server.connFor(id.*).?;
        conn.token = try tokenFromId(id.*);
        conn.overflow_allocator = a;
        server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 127, 0, 0, 1 } });
        try conn.session.setNick(nick);
    }
    defer for (pairs) |pair| closeFd(pair[1]);

    // Deferred registration path: 001 already queued, nick under nick delay.
    const held = server.connFor(ids[0]).?;
    server.world.lockWrite();
    try server.registerConnNick(ids[0], held);
    server.world.unlockWrite();
    try std.testing.expect(!held.closing);
    try std.testing.expect(std.mem.startsWith(u8, held.session.displayName(), "guest-"));
    try std.testing.expect(server.world.findNick(held.session.displayName()).?.eql(worldIdFromClient(ids[0])));
    const out0 = try copyTestSendQ(a, held);
    defer a.free(out0);
    try std.testing.expect(std.mem.indexOf(u8, out0, " 437 guest ") != null);
    try std.testing.expect(std.mem.indexOf(u8, out0, ":guest!") != null and std.mem.indexOf(u8, out0, " NICK ") != null);

    // Nick already held in the World by another client: renamed, not closed.
    const other = server.connFor(ids[1]).?;
    try server.world.registerNick("taken", worldIdFromClient(ids[0]));
    server.world.lockWrite();
    try server.registerConnNick(ids[1], other);
    server.world.unlockWrite();
    try std.testing.expect(!other.closing);
    try std.testing.expect(std.mem.startsWith(u8, other.session.displayName(), "taken-"));
    const out1 = try copyTestSendQ(a, other);
    defer a.free(out1);
    try std.testing.expect(std.mem.indexOf(u8, out1, " 433 taken ") != null);
}

test "threaded server: a nick under nick delay answers 437 and renames to a fallback, keeping the connection" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .nick_delay_ms = 60_000 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_first = connectLoopback(port) catch return error.SkipZigTest;
    var first = LiveClient{ .fd = fd_first };
    try writeAllFd(fd_first, "NICK guest\r\nUSER webchat 0 * :guest\r\n");
    try recvUntil(&first, " 001 guest ", 200);
    try writeAllFd(fd_first, "QUIT :reconnecting\r\n");
    closeFd(fd_first);

    // A web client reconnecting with its just-released nick hits the nick
    // delay hold: 437 before any welcome, transport kept for a NICK retry.
    var attempts: usize = 0;
    while (attempts < 50) : (attempts += 1) {
        const fd = connectLoopback(port) catch return error.SkipZigTest;
        defer closeFd(fd);
        var again = LiveClient{ .fd = fd };
        try writeAllFd(fd, "NICK guest\r\nUSER webchat 0 * :guest\r\n");
        recvUntil(&again, " 437 ", 40) catch {
            // The quit may not have released the nick yet (still held as in use).
            if (std.mem.indexOf(u8, again.written(), " 433 ") != null) continue;
            return error.TestUnexpectedResult;
        };
        // Nick delay depends on the class, settled at registration: the client
        // is welcomed, told why, and moved to a fallback nick on the same socket.
        try recvUntil(&again, " NICK ", 200);
        try std.testing.expect(std.mem.indexOf(u8, again.written(), ":guest-") != null or std.mem.indexOf(u8, again.written(), " guest-") != null);
        again.reset();
        try writeAllFd(fd, "PING :delay-retry-alive\r\n");
        try recvUntil(&again, " :delay-retry-alive\r\n", 200);
        return;
    }
    return error.TestUnexpectedResult;
}

test "threaded server: a nick already in use answers 433 before 001 and keeps the connection for a retry" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_first = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_first);
    var first = LiveClient{ .fd = fd_first };
    try writeAllFd(fd_first, "NICK guest\r\nUSER webchat 0 * :guest\r\n");
    try recvUntil(&first, " 001 guest ", 200);

    // The Onyx web client always registers as "guest". A second "guest" used
    // to get the 001 burst and then a closed socket; now it gets 433 before
    // any welcome and the transport stays usable for a NICK retry.
    const fd_second = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_second);
    var second = LiveClient{ .fd = fd_second };
    try writeAllFd(fd_second, "NICK guest\r\nUSER webchat 0 * :guest\r\n");
    try recvUntil(&second, " 433 ", 200);
    try std.testing.expect(std.mem.indexOf(u8, second.written(), " 001 ") == null);
    second.reset();
    try writeAllFd(fd_second, "NICK guest2\r\nPING :in-use-retry-alive\r\n");
    try recvUntil(&second, " :in-use-retry-alive\r\n", 200);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(second.written(), " 001 guest2 "));

    // The first holder is untouched.
    first.reset();
    try writeAllFd(fd_first, "PING :first-still-alive\r\n");
    try recvUntil(&first, " :first-still-alive\r\n", 200);
}

test "threaded server: registered nick requires owner authentication before use" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-registered-nick-auth.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_guest = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_guest);
    var guest = LiveClient{ .fd = fd_guest };
    try writeAllFd(fd_guest, "NICK Admin\r\nUSER guest 0 * :Guest\r\n");
    try recvUntil(&guest, " 432 Admin Admin :Nickname is registered; authenticate as this account before using it", 200);
    try std.testing.expect(std.mem.indexOf(u8, guest.written(), " 001 Admin ") == null);

    // A rejected identity is recoverable on the same transport. In particular,
    // clients such as WeeChat immediately retry NICK without repeating USER.
    guest.reset();
    try writeAllFd(fd_guest, "NICK GuestFallback\r\nPING :nick-fallback-alive\r\n");
    try recvUntil(&guest, " :nick-fallback-alive\r\n", 200);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(guest.written(), " 001 GuestFallback "));
    try std.testing.expect(std.mem.indexOf(u8, guest.written(), " 001 Admin ") == null);
    guest.reset();
    try writeAllFd(fd_guest, "REGISTER * * fallback-password\r\n");
    try recvUntil(&guest, "REGISTER SUCCESS GuestFallback", 200);
    _ = try services.accountInfo("GuestFallback");

    const fd_owner = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_owner);
    var owner = LiveClient{ .fd = fd_owner };
    try writeAllFd(fd_owner, "NICK Admin\r\nUSER admin 0 * :Admin\r\n");
    try recvUntil(&owner, " 432 Admin Admin :Nickname is registered; authenticate as this account before using it", 200);
    owner.reset();
    try saslPlainPrelude(fd_owner, "admin", "onyx");
    try writeAllFd(fd_owner, "NICK Admin\r\n");
    try recvUntil(&owner, " 001 Admin ", 200);

    const fd_other = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_other);
    var other = LiveClient{ .fd = fd_other };
    try writeAllFd(fd_other, "NICK Guest42\r\nUSER guest 0 * :Guest\r\n");
    try recvUntil(&other, " 001 Guest42 ", 200);
    other.reset();
    try writeAllFd(fd_other, "NICK Admin\r\n");
    try recvUntil(&other, " 432 Guest42 Admin :Nickname is registered; authenticate as this account before using it", 200);
}

test "threaded server: registered nick rejection preserves CAP USER and blocks publication until fallback" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "registered-nick-fallback.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch);
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.connFor(id).?;
    conn.token = try tokenFromId(id);
    conn.overflow_allocator = server.allocator;
    server.injectSessionState(conn);
    try server.feedBytes(
        id,
        conn,
        "CAP LS 302\r\n" ++
            "NICK Admin\r\nUSER retained 0 * :Retained Realname\r\n" ++
            "CAP REQ :server-time message-tags echo-message multi-prefix userhost-in-names away-notify setname extended-join invite-notify account-tag chghost batch account-notify cap-notify draft/multiline\r\n" ++
            "CAP END\r\n",
    );
    try std.testing.expect(!conn.closing);
    try std.testing.expect(!conn.session.registered());
    try std.testing.expect(!conn.session.registration.nick_seen);
    try std.testing.expect(conn.session.registration.user_seen);
    try std.testing.expectEqual(.user_seen, conn.session.client.registration.prereg);
    try std.testing.expectEqual(.complete, conn.session.cap.state);
    try std.testing.expect(conn.session.hasCap(.multiline));
    try std.testing.expectEqualStrings("retained", conn.session.username());
    try std.testing.expectEqualStrings("Retained Realname", conn.session.realname());
    try std.testing.expect(server.world.findNick("Admin") == null);
    try std.testing.expect(!server.sessions.containsClient("admin", monitorIdFromClient(id)));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(conn.send_buf[0..conn.send_len], " 001 "));

    // Unrelated commands and repeated protected names cannot bypass admission.
    try server.feedBytes(id, conn, "JOIN #protected\r\nCAP END\r\nNICK aDmIn\r\n");
    try std.testing.expect(!conn.session.registered());
    try std.testing.expect(!conn.closing);
    try std.testing.expectEqual(@as(usize, 0), server.world.channelCount());
    try std.testing.expect(server.world.findNick("admin") == null);
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(conn.send_buf[0..conn.send_len], " 001 "));

    // Coalesced input after the rejected name must still be processed. The
    // accepted name gets one welcome and the already supplied USER/CAP state.
    try server.feedBytes(id, conn, "NICK Admin\r\nNICK GuestFallback\r\nPING :still-open\r\n");
    try std.testing.expect(conn.session.registered());
    try std.testing.expect(!conn.closing);
    try std.testing.expectEqual(@as(?world_model.ClientId, worldIdFromClient(id)), server.world.findNick("GuestFallback"));
    try std.testing.expect(server.world.findNick("Admin") == null);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(conn.send_buf[0..conn.send_len], " 001 GuestFallback "));
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], " :still-open\r\n") != null);
    try std.testing.expectEqualStrings("retained", conn.session.username());
    try std.testing.expect(conn.session.hasCap(.multiline));

    // A full SendQ must not leave dispatch's speculative registered flag live
    // when the denial itself cannot be queued.
    const blocked_id = try server.rx().clients.alloc(ConnState.init(-1));
    const blocked = server.connFor(blocked_id).?;
    blocked.token = try tokenFromId(blocked_id);
    server.injectSessionState(blocked);
    try server.processLiveLine(blocked_id, blocked, "NICK Admin");
    blocked.sendq_cap = 0;
    try server.processLiveLine(blocked_id, blocked, "USER blocked 0 * :Blocked");
    try std.testing.expect(blocked.closing);
    try std.testing.expect(!blocked.session.registered());
    try std.testing.expect(!blocked.session.registration.nick_seen);
    try std.testing.expect(blocked.session.registration.user_seen);
    try std.testing.expectEqual(.user_seen, blocked.session.client.registration.prereg);
    try std.testing.expectEqual(@as(usize, 0), blocked.send_len);
    try std.testing.expect(server.world.findNick("Admin") == null);
    try std.testing.expect(!server.sessions.containsClient("admin", monitorIdFromClient(blocked_id)));
}

test "threaded server: registered nick challenge release rejects welcome and permits fallback" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "registered-nick-challenge.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch);
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .challenge_enabled = true,
        .reputation_refuse_threshold = 1,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try gapP8Open(&server);
    const conn = server.connFor(id).?;
    conn.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 9 } };
    _ = try server.reputation.penalize(conn.peer_addr.?, 5, server.nowU64());
    try server.feedBytes(id, conn, "NICK Admin\r\nUSER retained 0 * :Retained\r\n");
    try std.testing.expect(conn.session.challenge_hold);
    try std.testing.expect(!conn.session.registered());
    var nonce_buf: [8]u8 = undefined;
    const nonce = gapP8Pow(conn.challenge_seed[0..conn.challenge_seed_len], &nonce_buf) orelse return error.TestUnexpectedResult;
    var line_buf: [64]u8 = undefined;
    const line = try std.fmt.bufPrint(&line_buf, "CHALLENGE {s}\r\n", .{nonce});
    try server.feedBytes(id, conn, line);
    try std.testing.expect(conn.challenge_passed);
    try std.testing.expect(!conn.session.registered());
    try std.testing.expect(!conn.closing);
    try std.testing.expect(server.world.findNick("Admin") == null);
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(conn.send_buf[0..conn.send_len], " 001 "));
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], " 432 Admin Admin ") != null);
    try server.feedBytes(id, conn, "NICK ChallengeFallback\r\n");
    try std.testing.expect(conn.session.registered());
    try std.testing.expect(!conn.closing);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(conn.send_buf[0..conn.send_len], " 001 ChallengeFallback "));
}

test "threaded server: VERIFY accepts account argument and legacy code form" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-verify-account-arg.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("bob", "correcthorse", &scratch);

        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const now_u: u64 = @intCast(@max(0, server.nowMs()));
        var alice_bytes = @as([16]u8, @splat(0x11));
        const alice_token = try server.account_verifies.issue("alice", "alice@example.test", &alice_bytes, now_u);
        var alice_verify_buf: [128]u8 = undefined;
        const alice_verify = try std.fmt.bufPrint(&alice_verify_buf, "VERIFY alice {s}\r\n", .{alice_token});

        var bob_bytes = @as([16]u8, @splat(0x22));
        const bob_token = try server.account_verifies.issue("bob", "bob@example.test", &bob_bytes, now_u);
        var bob_verify_buf: [128]u8 = undefined;
        const bob_verify = try std.fmt.bufPrint(&bob_verify_buf, "VERIFY {s}\r\n", .{bob_token});

        const port = try server.boundPort();
        var run = std.atomic.Value(bool).init(true);
        var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
        defer {
            run.store(false, .release);
            if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
            thr.join();
        }

        const fd_a = connectLoopback(port) catch return error.SkipZigTest;
        defer closeFd(fd_a);
        var alice = LiveClient{ .fd = fd_a };
        try writeAllFd(fd_a, "NICK Verifier\r\nUSER verifier 0 * :Verifier\r\n");
        try recvUntil(&alice, " 001 Verifier ", 200);
        alice.reset();
        try writeAllFd(fd_a, alice_verify);
        try recvUntil(&alice, "VERIFY: your account email is now verified", 200);

        const fd_b = connectLoopback(port) catch return error.SkipZigTest;
        defer closeFd(fd_b);
        var bob = LiveClient{ .fd = fd_b };
        try writeAllFd(fd_b, "NICK BobGuest\r\nUSER bob 0 * :Bob\r\n");
        try recvUntil(&bob, " 001 BobGuest ", 200);
        bob.reset();
        try writeAllFd(fd_b, "IDENTIFY bob correcthorse\r\n");
        try recvUntil(&bob, "You are now identified as bob", 200);
        bob.reset();
        try writeAllFd(fd_b, "NICK Bob\r\n");
        try recvUntil(&bob, "NICK :Bob", 200);
        bob.reset();
        try writeAllFd(fd_b, bob_verify);
        try recvUntil(&bob, "VERIFY: your account email is now verified", 200);
    } else return error.SkipZigTest;
}

test "threaded server: GHOST rejects caller account for non-account nick" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-ghost-caller-account.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_victim = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_victim);
    const fd_alice = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_alice);
    var victim = LiveClient{ .fd = fd_victim };
    var alice = LiveClient{ .fd = fd_alice };

    try writeAllFd(fd_victim, "NICK AwayNick\r\nUSER away 0 * :Away Nick\r\n");
    try recvUntil(&victim, " 001 AwayNick ", 200);
    try writeAllFd(fd_alice, "CAP REQ :standard-replies\r\nNICK AliceGuest\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&alice, " 001 AliceGuest ", 200);

    alice.reset();
    try writeAllFd(fd_alice, "IDENTIFY alice correcthorse\r\n");
    try recvUntil(&alice, "You are now identified as alice", 200);
    alice.reset();
    try writeAllFd(fd_alice, "NICK Alice\r\n");
    try recvUntil(&alice, "NICK :Alice", 200);

    victim.reset();
    alice.reset();
    try writeAllFd(fd_alice, "GHOST AwayNick correcthorse\r\n");
    try recvUntil(&alice, "FAIL GHOST NICK_NOT_OWNED", 200);
    try writeAllFd(fd_victim, "PING :still-here\r\n");
    try recvUntil(&victim, "PONG onyx.local :still-here", 200);
}

test "threaded server: cross-shard PRIVMSG delivery (num_shards=2)" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        // Two reactor threads, SO_REUSEPORT listeners — the kernel may place each
        // client on either reactor. Several clients in one channel raise the odds two
        // of them land on DIFFERENT shards; a PRIVMSG must still reach every member,
        // which exercises the cross-shard fabric handoff end to end. Repeated rounds
        // make a race-driven drop/dup fail rather than slip through.
        var server = Server.init(std.testing.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .num_shards = 2,
        }) catch |err| switch (err) {
            // No io_uring / no perms / no SO_REUSEPORT in this sandbox: skip, don't fail.
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        // A single reactor (clamped, or fabric/pool unavailable) cannot test cross
        // shard; skip so this only asserts when the multi-reactor topology is live.
        if (server.reactors.len < 2) return error.SkipZigTest;
        const port = try server.boundPort();

        var run = std.atomic.Value(bool).init(true);
        var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
        defer {
            // Clear the flag AND wake every reactor's wake eventfd. A SO_REUSEPORT
            // throwaway connection only nudges whichever reactor the kernel routes it
            // to; the other worker would stay blocked in submitAndWait forever and
            // pool.join() would hang. wakeAllReactors makes every blocked loop return,
            // observe run==false, and exit so the join (and this thread) completes.
            server.requestStop(&run);
            thr.join();
        }

        // Connect a handful of clients; with round-robin kernel placement across two
        // reactors this all-but-guarantees the channel spans both shards.
        const n_clients = 6;
        var fds: [n_clients]linux.fd_t = undefined;
        var clients: [n_clients]LiveClient = undefined;
        var connected: usize = 0;
        defer for (fds[0..connected]) |fd| closeFd(fd);
        for (0..n_clients) |i| {
            fds[i] = connectLoopback(port) catch |err| switch (err) {
                error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.ConnectionRefused => return error.SkipZigTest,
                else => return err,
            };
            connected += 1;
            clients[i] = LiveClient{ .fd = fds[i] };
        }

        // Register each client with a distinct nick and join the shared channel.
        var nick_buf: [n_clients][8]u8 = undefined;
        for (0..n_clients) |i| {
            const nick = std.fmt.bufPrint(&nick_buf[i], "U{d}", .{i}) catch unreachable;
            var reg_buf: [64]u8 = undefined;
            const reg = std.fmt.bufPrint(&reg_buf, "NICK {s}\r\nUSER u{d} 0 * :User {d}\r\n", .{ nick, i, i }) catch unreachable;
            try writeAllFd(fds[i], reg);
        }
        for (0..n_clients) |i| {
            var need: [12]u8 = undefined;
            const needle = std.fmt.bufPrint(&need, " 001 U{d} ", .{i}) catch unreachable;
            try recvUntil(&clients[i], needle, 400);
        }
        for (0..n_clients) |i| {
            try writeAllFd(fds[i], "JOIN #shard\r\n");
            var need: [20]u8 = undefined;
            const needle = std.fmt.bufPrint(&need, " 366 U{d} #shard ", .{i}) catch unreachable;
            try recvUntil(&clients[i], needle, 400);
        }

        // Several rounds: each round a different sender messages the channel; every
        // OTHER client must receive it. A line that crossed shards rode the fabric.
        const rounds = 4;
        for (0..rounds) |r| {
            const sender = r % n_clients;
            for (0..n_clients) |i| clients[i].reset();
            var line_buf: [48]u8 = undefined;
            const line = std.fmt.bufPrint(&line_buf, "PRIVMSG #shard :round{d}\r\n", .{r}) catch unreachable;
            try writeAllFd(fds[sender], line);

            var exp_buf: [40]u8 = undefined;
            const expected = std.fmt.bufPrint(&exp_buf, "PRIVMSG #shard :round{d}\r\n", .{r}) catch unreachable;
            for (0..n_clients) |i| {
                if (i == sender) continue;
                // Whether U{i} shares the sender's reactor or not, the message must
                // arrive — proving local AND cross-shard delivery in one assertion.
                try recvUntil(&clients[i], expected, 400);
            }
        }
    } else return error.SkipZigTest;
}

test "threaded server: oper EVENT delivery + cross-shard fan-out under num_shards=2" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        // Exercises the multi-reactor oper-event path: several SASL-admin opers (all
        // auto-subscribed on elevation), one broadcasts, and EVERY oper must receive
        // it. publishOperEvent delivers locally AND fans the event to other shards'
        // inboxes; each reactor delivers to its own subscribers on its own thread.
        // This sandbox's SO_REUSEPORT routes all loopback accepts to one shard,
        // so the cross-shard RECEIVE side is mechanism-verified by instrumentation
        // rather than guaranteed exercised here; what this test does guarantee is that
        // the fan-out code path runs without breaking local delivery, and that an oper
        // reliably receives its own and a sibling's announce under sharding.
        var cfg = operTestConfig(0);
        cfg.num_shards = 2;
        var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        if (server.reactors.len < 2) return error.SkipZigTest;
        const port = try server.boundPort();
        var run = std.atomic.Value(bool).init(true);
        var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
        defer {
            server.requestStop(&run);
            thr.join();
        }

        const n_opers = 4;
        var fds: [n_opers]linux.fd_t = undefined;
        var clients: [n_opers]LiveClient = undefined;
        var connected: usize = 0;
        defer for (fds[0..connected]) |fd| closeFd(fd);
        for (0..n_opers) |i| {
            fds[i] = connectLoopback(port) catch |err| switch (err) {
                error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.ConnectionRefused => return error.SkipZigTest,
                else => return err,
            };
            connected += 1;
            clients[i] = LiveClient{ .fd = fds[i] };
            try saslAdminPrelude(fds[i]);
            var reg_buf: [48]u8 = undefined;
            const reg = try std.fmt.bufPrint(&reg_buf, "NICK O{d}\r\nUSER u{d} 0 * :O{d}\r\n", .{ i, i, i });
            try writeAllFd(fds[i], reg);
        }
        for (0..n_opers) |i| {
            var need_buf: [16]u8 = undefined;
            const need = try std.fmt.bufPrint(&need_buf, " 381 O{d} ", .{i});
            try recvUntil(&clients[i], need, 400);
        }

        // O0 opts into IRCX (EVENT is IRCX-gated) and broadcasts.
        try writeAllFd(fds[0], "IRCX\r\n");
        try recvUntil(&clients[0], " 800 O0 ", 300);
        for (0..n_opers) |i| clients[i].reset();
        try writeAllFd(fds[0], "EVENT BROADCAST :crossshard\r\n");

        // Every oper receives the announce. The chatsvc line is
        // `:<srv> EVENT <oper-nick> <sender-mask>: <message>`, so match the raw EVENT
        // wrapper and the message text separately (the target + mask sit between them).
        for (0..n_opers) |i| {
            try recvUntil(&clients[i], " EVENT ", 500);
            try recvUntil(&clients[i], "crossshard", 500);
        }
    } else return error.SkipZigTest;
}

test "event routing: IRCX type subscriptions are token-routed with no category cross-talk" {
    // The core delivery-filter contract: an IRCX EVENT subscriber matches events
    // by the body's leading TYPE token (CHANNEL/MEMBER/USER), independent of the
    // daemon EventCategory the event was published under. This eliminates the
    // old cross-talk where MEMBER and USER both rode OPER_ACTION.
    var user_sub = dispatch.ClientSession.init();
    try user_sub.setIrcxEventSubscription(.user, "*");
    // USER-typed events match (even though they publish under different
    // categories: CONNECT under .connect, NICK under .oper_action).
    try std.testing.expect(LinuxServer.sessionWantsEvent(&user_sub, .connect, .notice, "USER CONNECT n!u@h", "n!u@h"));
    try std.testing.expect(LinuxServer.sessionWantsEvent(&user_sub, .oper_action, .notice, "USER NICK old!u@h -> new", "old!u@h"));
    try std.testing.expect(LinuxServer.sessionWantsEvent(&user_sub, .oper_action, .notice, "USER OPER n!u@h :Net Admin", "n!u@h"));
    // The regression guard: a USER subscriber must NOT receive MEMBER or CHANNEL
    // lines, nor non-IRCX oper prose, despite shared categories.
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&user_sub, .oper_action, .notice, "MEMBER JOIN #c nick", "#c"));
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&user_sub, .announce, .notice, "CHANNEL MODE #c +nt", "#c"));
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&user_sub, .kill, .notice, "k killed s (flood)", "k killed s (flood)"));

    // Category-plane severity filter: a KILL subscriber with a min-severity of
    // .warn receives .warn/.error/.critical kills but drops .notice/.info ones,
    // while the IRCX plane is unaffected by severity.
    var cat_sub = dispatch.ClientSession.init();
    cat_sub.setEventMask(event_spine.CategoryMask.only(.kill));
    // Default min severity (.debug) delivers everything.
    try std.testing.expect(LinuxServer.sessionWantsEvent(&cat_sub, .kill, .notice, "k killed s", "k killed s"));
    cat_sub.setEventMinSeverity(.warn);
    try std.testing.expect(LinuxServer.sessionWantsEvent(&cat_sub, .kill, .warn, "k killed s", "k killed s"));
    try std.testing.expect(LinuxServer.sessionWantsEvent(&cat_sub, .kill, .critical, "k killed s", "k killed s"));
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&cat_sub, .kill, .notice, "k killed s", "k killed s"));
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&cat_sub, .kill, .info, "k killed s", "k killed s"));

    // A MEMBER subscriber receives only MEMBER-typed events — not USER NICK,
    // which previously leaked because both used OPER_ACTION.
    var member_sub = dispatch.ClientSession.init();
    try member_sub.setIrcxEventSubscription(.member, "*");
    try std.testing.expect(LinuxServer.sessionWantsEvent(&member_sub, .oper_action, .notice, "MEMBER JOIN #c nick", "#c"));
    try std.testing.expect(LinuxServer.sessionWantsEvent(&member_sub, .oper_action, .notice, "MEMBER KNOCK #c nick :let me in", "#c"));
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&member_sub, .oper_action, .notice, "USER NICK old!u@h -> new", "old!u@h"));
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&member_sub, .connect, .notice, "USER CONNECT n!u@h", "n!u@h"));

    // Subject globs still scope IRCX matches by channel/mask.
    var scoped = dispatch.ClientSession.init();
    try scoped.setIrcxEventSubscription(.channel, "#ops*");
    try std.testing.expect(LinuxServer.sessionWantsEvent(&scoped, .announce, .notice, "CHANNEL MODE #ops-eu +i", "#ops-eu"));
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&scoped, .announce, .notice, "CHANNEL MODE #lobby +i", "#lobby"));
}

test "event routing: legacy oper category subscriptions are independent of the IRCX plane" {
    // An oper subscribed to a category (e.g. via [[opers]] presubscribe) with NO
    // IRCX EVENT subscription still matches purely by category, and an IRCX
    // subscription never bleeds into the legacy category mask.
    var oper = dispatch.ClientSession.init();
    oper.setEventMask(event_spine.CategoryMask.only(.kill));
    try std.testing.expect(LinuxServer.sessionWantsEvent(&oper, .kill, .notice, "k killed s (flood)", "k killed s (flood)"));
    // Categories it did not subscribe to are filtered, IRCX-typed body or not.
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&oper, .announce, .notice, "CHANNEL MODE #c +nt", "#c"));
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&oper, .connect, .notice, "USER CONNECT n!u@h", "n!u@h"));

    // An IRCX USER subscription must not grant legacy-category delivery: a USER
    // subscriber receives a KILL-category event only if its body is USER-typed.
    var ircx = dispatch.ClientSession.init();
    try ircx.setIrcxEventSubscription(.user, "*");
    try std.testing.expect(!LinuxServer.sessionWantsEvent(&ircx, .kill, .notice, "k killed s (flood)", "k killed s (flood)"));
}

test "KICK server wire boundary appends exactly one CRLF" {
    var buf: [default_reply_bytes]u8 = undefined;
    const wire = try LinuxServer.buildKickWire(
        &buf,
        .{ .nick = "Founder", .user = "founder", .host = "localhost" },
        "#room",
        "Member",
        "bounded reason",
    );
    try std.testing.expectEqualStrings(
        ":Founder!founder@localhost KICK #room Member :bounded reason\r\n",
        wire,
    );
    try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, wire[0 .. wire.len - 2], "\r\n") == null);

    var reason: [400]u8 = @splat('r');
    const max_wire = try LinuxServer.buildKickWire(
        &buf,
        .{ .nick = "Founder", .user = "founder", .host = "localhost" },
        "#room",
        "Member",
        &reason,
    );
    try std.testing.expect(std.mem.endsWith(u8, max_wire, "\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, max_wire[0 .. max_wire.len - 2], "\r\n") == null);
    try std.testing.expectError(
        error.OutputTooSmall,
        LinuxServer.buildKickWire(
            buf[0..1],
            .{ .nick = "Founder", .user = "founder", .host = "localhost" },
            "#room",
            "Member",
            "reason",
        ),
    );
}

test "threaded server: founder/MODE/KICK/NAMES/WHOIS/LIST/WHO/ISON/LUSERS end-to-end" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    // A founds #x -> A is FOUNDER (~). B joins -> no status.
    a.reset();
    try writeAllFd(fd_a, "JOIN #x\r\n");
    try recvUntil(&a, " 353 ", 200); // NAMES
    try recvUntil(&a, "!A", 200); // founder prefix on A
    try writeAllFd(fd_b, "JOIN #x\r\n");
    try recvUntil(&b, " 366 B #x ", 200);

    // Founder ops B: MODE #x +o B -> broadcast +o.
    a.reset();
    try writeAllFd(fd_a, "MODE #x +o B\r\n");
    try recvUntil(&a, "MODE #x +o B", 200);

    // A KICKs B (founder outranks op). Both actor and target receive one
    // independently delimited wire line before any later command can mask a
    // missing terminator.
    a.reset();
    b.reset();
    try writeAllFd(fd_a, "KICK #x B :bye\r\n");
    try recvUntil(&a, "KICK #x B :bye\r\n", 200);
    try recvUntil(&b, "KICK #x B :bye\r\n", 200);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(a.written(), "KICK #x B :bye\r\n"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(b.written(), "KICK #x B :bye\r\n"));

    // The next server reply starts on a fresh line and the kicked target is no
    // longer projected into NAMES. This is the wire-level path the UI consumes
    // to remove the target from its member roster.
    a.reset();
    b.reset();
    try writeAllFd(fd_a, "NAMES #x\r\n");
    try writeAllFd(fd_b, "NAMES #x\r\n");
    try recvUntil(&a, " 366 A #x :End of /NAMES list\r\n", 200);
    try recvUntil(&b, " 366 B #x :End of /NAMES list\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "KICK #x") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "KICK #x") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " B") == null);

    // WHOIS A -> 311 user line + 318 end.
    a.reset();
    try writeAllFd(fd_a, "WHOIS A\r\n");
    try recvUntil(&a, " 311 A A alice ", 200);
    try recvUntil(&a, " 318 A A ", 200);

    // LIST -> #x present (322).
    a.reset();
    try writeAllFd(fd_a, "LIST\r\n");
    try recvUntil(&a, " 322 A #x ", 200);

    // WHO #x -> 352 + 315 end.
    a.reset();
    try writeAllFd(fd_a, "WHO #x\r\n");
    try recvUntil(&a, " 315 A #x ", 200);

    // ISON A B -> 303 lists A (B parted via kick but reconnect-less; A online).
    a.reset();
    try writeAllFd(fd_a, "ISON A B\r\n");
    try recvUntil(&a, " 303 A :", 200);

    // LUSERS -> 251, VERSION -> 351.
    a.reset();
    try writeAllFd(fd_a, "LUSERS\r\n");
    try recvUntil(&a, " 251 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "VERSION\r\n");
    try recvUntil(&a, " 351 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "TIME\r\n");
    try recvUntil(&a, " 391 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "ADMIN\r\n");
    try recvUntil(&a, " 256 A ", 200);
}

test "threaded server IRCX: NAMES on a secret channel hides the roster from a non-member" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    // A founds #sec and marks it secret (+s). B is NOT a member.
    a.reset();
    try writeAllFd(fd_a, "JOIN #sec\r\n");
    try recvUntil(&a, " 366 A #sec ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #sec +s\r\n");
    try recvUntil(&a, "MODE #sec +s", 200);

    // Non-member B: NAMES #sec must NOT leak the roster — only RPL_ENDOFNAMES,
    // never a 353 naming A (ShowChannel = public-channel || is-member).
    b.reset();
    try writeAllFd(fd_b, "NAMES #sec\r\n");
    try recvUntil(&b, " 366 B #sec ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 353 ") == null);

    // Sanity: a member (A) still sees the roster for its own secret channel.
    a.reset();
    try writeAllFd(fd_a, "NAMES #sec\r\n");
    try recvUntil(&a, " 353 ", 200);
    try recvUntil(&a, " 366 A #sec ", 200);
}

test "threaded server IRCX: WHO on a secret channel hides the roster from a non-member" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    // A founds #sec and marks it secret (+s). B is NOT a member.
    a.reset();
    try writeAllFd(fd_a, "JOIN #sec\r\n");
    try recvUntil(&a, " 366 A #sec ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #sec +s\r\n");
    try recvUntil(&a, "MODE #sec +s", 200);

    // Non-member B: WHO #sec must NOT leak the roster — only RPL_ENDOFWHO (315),
    // never a 352 row naming A (ShowChannel = public-channel || is-member).
    b.reset();
    try writeAllFd(fd_b, "WHO #sec\r\n");
    try recvUntil(&b, " 315 B #sec ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 352 ") == null);

    // WHOX form (WHO #sec %<fields>) must be gated identically — no 354 rows.
    b.reset();
    try writeAllFd(fd_b, "WHO #sec %na\r\n");
    try recvUntil(&b, " 315 B #sec ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 354 ") == null);

    // Sanity: a member (A) still sees the roster for its own secret channel.
    a.reset();
    try writeAllFd(fd_a, "WHO #sec\r\n");
    try recvUntil(&a, " 352 A #sec ", 200);
    try recvUntil(&a, " 315 A #sec ", 200);
}

test "threaded server IRCX: bare NAMES hides a private (+p) channel from a non-member" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    // A founds a private (+p, NOT secret) channel and a plain public channel.
    a.reset();
    try writeAllFd(fd_a, "JOIN #priv\r\n");
    try recvUntil(&a, " 366 A #priv ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #priv +p\r\n");
    try recvUntil(&a, "MODE #priv +p", 200);
    a.reset();
    try writeAllFd(fd_a, "JOIN #pub\r\n");
    try recvUntil(&a, " 366 A #pub ", 200);

    // Non-member B: bare NAMES must list the public channel but NEVER the +p
    // one it is not a member of. PING round-trips as a flush barrier so all
    // NAMES output is on the wire before we assert.
    b.reset();
    try writeAllFd(fd_b, "NAMES\r\nPING :namesync\r\n");
    try recvUntil(&b, "PONG onyx.local :namesync", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "#pub") != null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "#priv") == null);

    // Sanity: the member (A) still sees its own +p channel in bare NAMES.
    a.reset();
    try writeAllFd(fd_a, "NAMES\r\nPING :namesync2\r\n");
    try recvUntil(&a, "PONG onyx.local :namesync2", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "#priv") != null);
}

test "threaded server: AWAY/SETNAME/EVENT-broadcast/INFO/USERS/LINKS/MAP end-to-end" {
    var server = Server.init(std.testing.allocator, operTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try saslPlainPreludeWithCaps(fd_a, "admin", "onyx", "setname"); // A authenticates as the admin oper account
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&a, " 381 A ", 200); // A auto-elevated on SASL login
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    try recvUntil(&b, " 800 B 1 0 ", 200);

    // B marks away -> 306; A PRIVMSGs B -> A sees RPL_AWAY (301).
    b.reset();
    try writeAllFd(fd_b, "AWAY :lunch\r\n");
    try recvUntil(&b, " 306 B ", 200);
    a.reset();
    try writeAllFd(fd_a, "PRIVMSG B :hey\r\n");
    try recvUntil(&a, " 301 A B :lunch\r\n", 200);
    // B returns -> 305.
    b.reset();
    try writeAllFd(fd_b, "AWAY\r\n");
    try recvUntil(&b, " 305 B ", 200);

    // SETNAME echoes back to the sender.
    a.reset();
    try writeAllFd(fd_a, "SETNAME :Alice Liddell\r\n");
    try recvUntil(&a, "SETNAME :Alice Liddell\r\n", 200);

    // A non-oper (B) cannot use EVENT -> 481 (wallops is folded into EVENT).
    b.reset();
    try writeAllFd(fd_b, "EVENT BROADCAST :nope\r\n");
    try recvUntil(&b, " 481 B ", 200);
    // WHOIS now shows the operator line (313).
    a.reset();
    try writeAllFd(fd_a, "WHOIS A\r\n");
    try recvUntil(&a, " 313 A A ", 200);
    a.reset();
    // EVENT BROADCAST (the former WALLOPS) is delivered as an oper-visible Event
    // Spine announce: A, subscribed on elevation, receives `:<srv> EVENT A …`.
    try writeAllFd(fd_a, "EVENT BROADCAST :hello opers\r\n");
    try recvUntil(&a, " EVENT ", 200);
    try recvUntil(&a, "hello opers", 200);
    // A negotiated `setname`, not `message-tags`, so its event note must arrive
    // WITHOUT the @event-* tag prefix (the cap-gated plain-delivery branch).
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "@event-category") == null);
    // REHASH now permitted (382).
    a.reset();
    try writeAllFd(fd_a, "REHASH\r\n");
    try recvUntil(&a, " 382 A ", 200);
    // MESH ADMISSION exposes MeshPass posture without leaking admission bytes.
    a.reset();
    try writeAllFd(fd_a, "MESH ADMISSION\r\n");
    try recvUntil(&a, "NOTICE A :admission mode=", 200);
    try recvUntil(&a, "token_present=false", 200);

    // INFO (371), USERS (392), LINKS (364), MAP (015).
    a.reset();
    try writeAllFd(fd_a, "INFO\r\n");
    try recvUntil(&a, " 371 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "DIRECTORY\r\n");
    try recvUntil(&a, " 373 A :Onyx Server discovery directory\r\n", 200);
    try recvUntil(&a, " 371 A :listed=", 200);
    try recvUntil(&a, " 374 A :End of /DIRECTORY\r\n", 200);
    a.reset();
    try writeAllFd(fd_a, "USERS\r\n");
    try recvUntil(&a, " 392 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "LINKS\r\n");
    try recvUntil(&a, " 364 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "MAP\r\n");
    try recvUntil(&a, " 015 A ", 200);
    // STATS u -> uptime (242) + end (219).
    a.reset();
    try writeAllFd(fd_a, "STATS u\r\n");
    try recvUntil(&a, " 242 A ", 200);
    try recvUntil(&a, " 219 A u ", 200);

    // Bot mode: B sets +B on itself -> MODE echo; WHOIS B shows 335.
    b.reset();
    try writeAllFd(fd_b, "MODE B +B\r\n");
    try recvUntil(&b, "MODE B +B", 200);
    a.reset();
    try writeAllFd(fd_a, "WHOIS B\r\n");
    try recvUntil(&a, " 335 A B ", 200);

    // KILL: oper A kills B -> B receives a KILL line then is disconnected.
    a.reset();
    b.reset();
    try writeAllFd(fd_a, "KILL B :spam\r\n");
    try recvUntil(&b, "KILL B :spam\r\n", 200);
    // Oper A (subscribed) also sees the KILL as an Event Spine event
    // (`:<srv> EVENT A <killer> killed <target> (<reason>)`).
    try recvUntil(&a, "killed B ", 200);

    // Operator UI form: EVENT STATS JSON returns a stable machine-readable
    // object with all category/severity keys present.
    a.reset();
    try writeAllFd(fd_a, "EVENT STATS JSON\r\n");
    try recvUntil(&a, "\"total\":", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"history_depth\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"categories\":{\"connect\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"announce\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"kill\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"severities\":{\"debug\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"critical\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"operator_surfaces\":{") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"event_replay_json\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"event_stats_json\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"audit_event_spine\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"audit_json\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"audit_proof_json\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"proofmark\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"admission_security_events\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"security_reputation_events\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"security_throttle_events\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"security_clone_events\":true") != null);

    // Operator UI form: EVENT REPLAY JSON streams bounded JSON notices for
    // history without scraping the prose replay format.
    a.reset();
    try writeAllFd(fd_a, "EVENT REPLAY JSON ALL 5\r\n");
    try recvUntil(&a, "\"type\":\"event-replay\"", 200);
    try recvUntil(&a, "\"type\":\"event\"", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"category\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"category_code\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"severity\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"origin\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"message\":") != null);
    try recvUntil(&a, "\"type\":\"event-replay-end\"", 200);
}

test "threaded server: SETNAME self echo requires setname cap" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);

    a.reset();
    try writeAllFd(fd_a, "SETNAME :No Echo\r\nPING :setname-gate\r\n");
    try recvUntil(&a, "PONG onyx.local :setname-gate", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "SETNAME :No Echo\r\n") == null);
}

test "threaded server: channel-mode enforcement +k/+l/+b/+i end-to-end" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    // A founds #c, then sets a key.
    a.reset();
    try writeAllFd(fd_a, "JOIN #c\r\n");
    try recvUntil(&a, " 366 A #c ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #c +k sesame\r\n");
    try recvUntil(&a, "MODE #c +k sesame", 200);

    // B joins without key -> 475; with the right key -> success.
    b.reset();
    try writeAllFd(fd_b, "JOIN #c\r\n");
    try recvUntil(&b, " 475 B #c ", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #c sesame\r\n");
    try recvUntil(&b, " 366 B #c ", 200);

    // +l limit: A founds #l, sets +l 1 (A is the only member) -> B is full out.
    a.reset();
    try writeAllFd(fd_a, "JOIN #l\r\n");
    try recvUntil(&a, " 366 A #l ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #l +l 1\r\n");
    try recvUntil(&a, "MODE #l +l 1", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #l\r\n");
    try recvUntil(&b, " 471 B #l ", 200);

    // +b ban: A bans B, B parts and is refused re-entry (474, even with key).
    a.reset();
    try writeAllFd(fd_a, "MODE #c +b B!*@*\r\n");
    try recvUntil(&a, "MODE #c +b B!*@*", 200);
    b.reset();
    try writeAllFd(fd_b, "PART #c\r\n");
    try recvUntil(&b, "PART #c", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #c sesame\r\n");
    try recvUntil(&b, " 474 B #c ", 200);

    // INVITE does not bypass +b: the invite is delivered, but JOIN is still denied.
    a.reset();
    try writeAllFd(fd_a, "INVITE B #c\r\n");
    try recvUntil(&a, " 341 A B #c", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #c sesame\r\n");
    try recvUntil(&b, " 474 B #c ", 200);

    // Ban-list query: 367 entry + 368 end.
    a.reset();
    try writeAllFd(fd_a, "MODE #c b\r\n");
    try recvUntil(&a, " 367 A #c B!*@*", 200);
    try recvUntil(&a, " 368 A #c ", 200);

    // Clear the ban and let B back in for the later shared-channel QUIT/WHOWAS
    // assertions; invite bypass was already checked above.
    a.reset();
    try writeAllFd(fd_a, "MODE #c -b B!*@*\r\n");
    try recvUntil(&a, "MODE #c -b B!*@*", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #c sesame\r\n");
    try recvUntil(&b, " 366 B #c ", 200);

    // KNOCK: A founds a fresh +i channel #i (B is not a member); B knocks ->
    // A (op) gets 710, B gets 711. B stays in #c for the WHOWAS step below.
    a.reset();
    try writeAllFd(fd_a, "JOIN #i\r\n");
    try recvUntil(&a, " 366 A #i ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #i +i\r\n");
    try recvUntil(&a, "MODE #i +i", 200);
    a.reset();
    b.reset();
    try writeAllFd(fd_b, "KNOCK #i :let me in\r\n");
    try recvUntil(&a, " 710 A #i ", 200);
    try recvUntil(&b, " 711 B #i ", 200);

    // WHOWAS: B quits (A shares #c so sees the QUIT, after the whowas record is
    // taken), then A WHOWAS B -> 314 user line + 369 end.
    a.reset();
    try writeAllFd(fd_b, "QUIT :gone\r\n");
    try recvUntil(&a, "QUIT :gone", 200);
    a.reset();
    try writeAllFd(fd_a, "WHOWAS B\r\n");
    try recvUntil(&a, " 314 A B ", 200);
    try recvUntil(&a, " 369 A B ", 200);
}

test "threaded server: MODE +k enforces configured KEYLEN (reject over-long, accept at boundary)" {
    // keylen = 8: a 10-byte key is rejected (channel stays unkeyed); an 8-byte
    // key at the boundary is accepted. Enforce-then-advertise: the same cap that
    // rides in ISUPPORT KEYLEN is what the +k handler refuses to exceed.
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .keylen = 8 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    // Over-long key (10 > 8) is rejected: #k1 stays unkeyed, so B joins keyless.
    a.reset();
    try writeAllFd(fd_a, "JOIN #k1\r\n");
    try recvUntil(&a, " 366 A #k1 ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #k1 +k toolongkey\r\n");
    a.reset();
    try writeAllFd(fd_a, "MODE #k1\r\n");
    try recvUntil(&a, " 324 A #k1 ", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "toolongkey") == null);
    b.reset();
    try writeAllFd(fd_b, "JOIN #k1\r\n");
    try recvUntil(&b, " 366 B #k1 ", 200);

    // Boundary key (exactly 8) is accepted and echoed; a keyless join is refused.
    a.reset();
    try writeAllFd(fd_a, "JOIN #k2\r\n");
    try recvUntil(&a, " 366 A #k2 ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #k2 +k pw8chars\r\n");
    try recvUntil(&a, "MODE #k2 +k pw8chars", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #k2\r\n");
    try recvUntil(&b, " 475 B #k2 ", 200);
}

test "threaded server: JOIN INVITE NAMES MODE and TOPIC RFC parity regressions" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    // Fresh channels get +nt immediately, echoed to the creator and reflected in
    // MODE query with a creation-time 329.
    a.reset();
    try writeAllFd(fd_a, "JOIN #nt\r\n");
    try recvUntil(&a, "MODE #nt +nt", 200);
    try recvUntil(&a, " 366 A #nt ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #nt\r\n");
    try recvUntil(&a, " 324 A #nt +nt ", 200);
    try recvUntil(&a, " 329 A #nt ", 200);
    try expectDigitAfter(a.written(), " 329 A #nt ");

    // Ban-list rows include setter mask and set-at timestamp.
    a.reset();
    try writeAllFd(fd_a, "MODE #nt +b Bad!*@*\r\n");
    try recvUntil(&a, "MODE #nt +b Bad!*@*", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #nt b\r\n");
    try recvUntil(&a, " 367 A #nt Bad!*@* A!alice@localhost ", 200);
    try expectDigitAfter(a.written(), " 367 A #nt Bad!*@* A!alice@localhost ");
    try recvUntil(&a, " 368 A #nt ", 200);

    // Topic queries emit both 332 and 333 with setter and Unix seconds.
    a.reset();
    try writeAllFd(fd_a, "TOPIC #nt :hello world\r\n");
    try recvUntil(&a, "TOPIC #nt :hello world", 200);
    a.reset();
    try writeAllFd(fd_a, "TOPIC #nt\r\n");
    try recvUntil(&a, " 332 A #nt :hello world", 200);
    try recvUntil(&a, " 333 A #nt A!alice@localhost ", 200);
    try expectDigitAfter(a.written(), " 333 A #nt A!alice@localhost ");

    // Bare NAMES lists visible channels; a valid absent channel returns only 366.
    a.reset();
    try writeAllFd(fd_a, "NAMES\r\n");
    try recvUntil(&a, " 353 A = #nt ", 200);
    a.reset();
    try writeAllFd(fd_a, "NAMES #absent\r\n");
    try recvUntil(&a, " 366 A #absent ", 200);
    try a.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 403 A #absent ") == null);

    // INVITE resolves the target nick first, even when the channel is absent.
    a.reset();
    try writeAllFd(fd_a, "INVITE Ghost #ghost\r\n");
    try recvUntil(&a, " 401 A Ghost ", 200);
    try a.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 403 A #ghost ") == null);

    // INVITE is delivered but does not bypass +b.
    a.reset();
    try writeAllFd(fd_a, "JOIN #ban\r\n");
    try recvUntil(&a, " 366 A #ban ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #ban +b B!*@*\r\n");
    try recvUntil(&a, "MODE #ban +b B!*@*", 200);
    a.reset();
    try writeAllFd(fd_a, "INVITE B #ban\r\n");
    try recvUntil(&a, " 341 A B #ban", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #ban\r\n");
    try recvUntil(&b, " 474 B #ban ", 200);

    // Invites on ordinary channels are not persisted for later +i joins.
    a.reset();
    try writeAllFd(fd_a, "JOIN #plain\r\n");
    try recvUntil(&a, " 366 A #plain ", 200);
    a.reset();
    try writeAllFd(fd_a, "INVITE B #plain\r\n");
    try recvUntil(&a, " 341 A B #plain", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #plain +i\r\n");
    try recvUntil(&a, "MODE #plain +i", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #plain\r\n");
    try recvUntil(&b, " 473 B #plain ", 200);

    // An invite on a +i/+l channel bypasses invite-only and full-channel gates.
    a.reset();
    try writeAllFd(fd_a, "JOIN #limit\r\n");
    try recvUntil(&a, " 366 A #limit ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #limit +il 1\r\n");
    try recvUntil(&a, "MODE #limit +il 1", 200);
    a.reset();
    try writeAllFd(fd_a, "INVITE B #limit\r\n");
    try recvUntil(&a, " 341 A B #limit", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #limit\r\n");
    try recvUntil(&b, " 366 B #limit ", 200);
}

test "threaded server: IRCv3 server-time tag on PRIVMSG for cap holders" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    // A negotiates server-time; B does not.
    try writeAllFd(fd_a, "CAP REQ :server-time\r\n");
    try recvUntil(&a, "ACK :server-time", 200);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #t\r\n");
    try recvUntil(&a, " 366 A #t ", 200);
    try writeAllFd(fd_b, "JOIN #t\r\n");
    try recvUntil(&b, " 366 B #t ", 200);

    // B messages the channel; A (cap holder) sees a @time= tag before the prefix.
    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #t :hello\r\n");
    try recvUntil(&a, "@time=", 200);
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #t :hello\r\n", 200);
}

test "threaded server: server stamps @msgid on relayed PRIVMSG for message-tags holders" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    // A negotiates message-tags; B does not.
    try writeAllFd(fd_a, "CAP REQ :message-tags\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #m\r\n");
    try recvUntil(&a, " 366 A #m ", 200);
    try writeAllFd(fd_b, "JOIN #m\r\n");
    try recvUntil(&b, " 366 B #m ", 200);

    // B messages the channel; A (message-tags holder) sees an @msgid= tag on the
    // relayed line. The id is opaque, so assert presence + the unchanged body.
    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #m :hello\r\n");
    try recvUntil(&a, "PRIVMSG #m :hello\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "@msgid=") != null);
}

test "buildTagPrefix assembles server-time + account into one tag segment" {
    var session = dispatch.ClientSession.init();
    const tags = LinuxServer.MsgTags{ .time_value = "2026-06-04T12:00:00.000Z", .account = "alice" };
    var buf: [128]u8 = undefined;

    // No caps -> no tag segment.
    try std.testing.expectEqualStrings("", buildTagPrefix(&session, tags, &buf));

    // server-time only.
    session.addCap(.server_time);
    try std.testing.expectEqualStrings("@time=2026-06-04T12:00:00.000Z ", buildTagPrefix(&session, tags, &buf));

    // both caps -> single segment, semicolon-joined, trailing space.
    session.addCap(.account_tag);
    try std.testing.expectEqualStrings("@time=2026-06-04T12:00:00.000Z;account=alice ", buildTagPrefix(&session, tags, &buf));

    // account-tag only, no account -> empty (nothing to add).
    var s2 = dispatch.ClientSession.init();
    s2.addCap(.account_tag);
    const no_acct = LinuxServer.MsgTags{ .time_value = "", .account = null };
    try std.testing.expectEqualStrings("", buildTagPrefix(&s2, no_acct, &buf));
}

test "buildTagPrefix stamps msgid only for message-tags recipients" {
    var buf: [256]u8 = undefined;
    const tags = LinuxServer.MsgTags{ .time_value = "", .account = null, .msgid = "0123456789ABCDEFGHJKMNPQRS" };

    // No message-tags cap -> msgid is withheld.
    var none = dispatch.ClientSession.init();
    try std.testing.expectEqualStrings("", buildTagPrefix(&none, tags, &buf));

    // message-tags negotiated -> msgid present as its own @-segment.
    var mt = dispatch.ClientSession.init();
    mt.addCap(.message_tags);
    try std.testing.expectEqualStrings("@msgid=0123456789ABCDEFGHJKMNPQRS ", buildTagPrefix(&mt, tags, &buf));

    // Coexists with server-time in one segment, semicolon-joined.
    mt.addCap(.server_time);
    const timed = LinuxServer.MsgTags{ .time_value = "2026-06-08T00:00:00.000Z", .account = null, .msgid = "0123456789ABCDEFGHJKMNPQRS" };
    try std.testing.expectEqualStrings(
        "@time=2026-06-08T00:00:00.000Z;msgid=0123456789ABCDEFGHJKMNPQRS ",
        buildTagPrefix(&mt, timed, &buf),
    );
}

test "buildTagPrefix stamps bot only for message-tags recipients" {
    var buf: [256]u8 = undefined;
    const tags = LinuxServer.MsgTags{ .time_value = "", .account = null, .is_bot = true };

    var none = dispatch.ClientSession.init();
    try std.testing.expectEqualStrings("", buildTagPrefix(&none, tags, &buf));

    var mt = dispatch.ClientSession.init();
    mt.addCap(.message_tags);
    try std.testing.expectEqualStrings("@bot ", buildTagPrefix(&mt, tags, &buf));
}

test "buildTagPrefix exposes typing tags to draft-typing sessions" {
    var buf: [256]u8 = undefined;
    const tags = LinuxServer.MsgTags{ .time_value = "", .account = null, .client_tags = "+typing=active;+draft/react=ok" };

    var typing = dispatch.ClientSession.init();
    typing.addCap(.typing);
    try std.testing.expectEqualStrings("@+typing=active ", buildTagPrefix(&typing, tags, &buf));

    var none = dispatch.ClientSession.init();
    try std.testing.expectEqualStrings("", buildTagPrefix(&none, tags, &buf));
}

test "threaded server: bot tag is delivered only to message-tags recipients" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    const fd_c = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_c);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };
    var c = LiveClient{ .fd = fd_c };

    try writeAllFd(fd_a, "CAP REQ :message-tags\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(&c, " 001 C ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bot 0 * :Bot\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "MODE B +B\r\n");
    try recvUntil(&b, "MODE B +B", 200);

    try writeAllFd(fd_a, "JOIN #bot\r\n");
    try recvUntil(&a, " 366 A #bot ", 200);
    try writeAllFd(fd_c, "JOIN #bot\r\n");
    try recvUntil(&c, " 366 C #bot ", 200);
    try writeAllFd(fd_b, "JOIN #bot\r\n");
    try recvUntil(&b, " 366 B #bot ", 200);

    a.reset();
    c.reset();
    try writeAllFd(fd_b, "PRIVMSG #bot :hello\r\n");
    try recvUntil(&a, ":B!bot@localhost PRIVMSG #bot :hello\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), ";bot ") != null);
    try recvUntil(&c, ":B!bot@localhost PRIVMSG #bot :hello\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), ";bot ") == null);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "@bot ") == null);
}

test "threaded server: TAGMSG relays client tags to message-tags peers" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "CAP REQ :message-tags\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :message-tags\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #t\r\n");
    try recvUntil(&a, " 366 A #t ", 200);
    try writeAllFd(fd_b, "JOIN #t\r\n");
    try recvUntil(&b, " 366 B #t ", 200);

    // A's tagged TAGMSG is relayed to B (message-tags peer) with a server-minted
    // @msgid stamped ahead of the relayed client tags.
    b.reset();
    try writeAllFd(fd_a, "@+typing=active TAGMSG #t\r\n");
    try recvUntil(&b, "+typing=active :A!alice@localhost TAGMSG #t\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "@msgid=") != null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), ";+typing=active") != null);
}

test "threaded server: TAGMSG typing reaches draft-typing recipients without message-tags" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "CAP REQ :draft/typing\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :draft/typing\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #typing\r\n");
    try recvUntil(&a, " 366 A #typing ", 200);
    try writeAllFd(fd_b, "JOIN #typing\r\n");
    try recvUntil(&b, " 366 B #typing ", 200);

    b.reset();
    try writeAllFd(fd_a, "@+typing=active TAGMSG #typing\r\n");
    try recvUntil(&b, "+typing=active :A!alice@localhost TAGMSG #typing\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "msgid=") == null);
}

test "threaded server: CHATHISTORY replays TAGMSG without BATCH when batch cap is absent" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "CAP REQ :draft/chathistory message-tags\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :message-tags\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #taghist\r\n");
    try recvUntil(&a, " 366 A #taghist ", 200);
    try writeAllFd(fd_b, "JOIN #taghist\r\n");
    try recvUntil(&b, " 366 B #taghist ", 200);

    a.reset();
    try writeAllFd(fd_b, "@+draft/react=ok TAGMSG #taghist\r\n");
    try recvUntil(&a, "+draft/react=ok :B!bob@localhost TAGMSG #taghist\r\n", 200);

    a.reset();
    try writeAllFd(fd_a, "CHATHISTORY LATEST #taghist * 10\r\n");
    try recvUntil(&a, "+draft/react=ok :B!bob@localhost TAGMSG #taghist\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "BATCH +") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "BATCH -") == null);
}

test "threaded server: TAGMSG strips invalid onyx topic tag before live delivery and replay" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "CAP REQ :message-tags\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :onyx/topics message-tags draft/chathistory\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #topicmsg\r\n");
    try recvUntil(&a, " 366 A #topicmsg ", 200);
    try writeAllFd(fd_b, "JOIN #topicmsg\r\n");
    try recvUntil(&b, " 366 B #topicmsg ", 200);

    b.reset();
    try writeAllFd(fd_a, "@+onyx/topic=bad,label;+draft/react=ok TAGMSG #topicmsg\r\n");
    try recvUntil(&b, "+draft/react=ok :A!alice@localhost TAGMSG #topicmsg\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "+onyx/topic") == null);

    b.reset();
    try writeAllFd(fd_b, "CHATHISTORY LATEST #topicmsg * 10\r\n");
    try recvUntil(&b, "+draft/react=ok :A!alice@localhost TAGMSG #topicmsg\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "+onyx/topic") == null);
}

test "threaded server: TAGMSG strips forged server tags and duplicate client tags" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "CAP REQ :message-tags\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :message-tags\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #t2\r\n");
    try recvUntil(&a, " 366 A #t2 ", 200);
    try writeAllFd(fd_b, "JOIN #t2\r\n");
    try recvUntil(&b, " 366 B #t2 ", 200);

    b.reset();
    try writeAllFd(fd_a, "@+typing=active;time=forged;+typing=ignored TAGMSG #t2\r\n");
    try recvUntil(&b, ":A!alice@localhost TAGMSG #t2\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), ";+typing=active ") != null or
        std.mem.indexOf(u8, b.written(), ";+typing=active :") != null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "time=forged") == null);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(b.written(), "+typing="));
}

test "threaded server: malformed and oversized message tags close only sender" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_bad = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_bad);
    try writeAllFd(fd_bad, "@+ok=1;;+bad=2 PING :x\r\n");

    const fd_big = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_big);
    var line_buf: [4300]u8 = undefined;
    var out = Buf{ .storage = &line_buf };
    try out.append("@+");
    var i: usize = 0;
    while (i < 4100) : (i += 1) try out.appendByte('a');
    try out.append(" PING :x\r\n");
    try writeAllFd(fd_big, out.written());

    const fd_ok = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_ok);
    var ok = LiveClient{ .fd = fd_ok };
    try writeAllFd(fd_ok, "NICK Safe\r\nUSER safe 0 * :Safe\r\n");
    try recvUntil(&ok, " 001 Safe ", 400);
}

test "threaded server: TAGMSG requires message-tags and channel speech permission" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    const fd_c = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_c);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };
    var c = LiveClient{ .fd = fd_c };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :message-tags\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_c, "CAP REQ :message-tags\r\nNICK C\r\nUSER carol 0 * :Carol\r\nCAP END\r\n");
    try recvUntil(&c, " 001 C ", 200);

    try writeAllFd(fd_a, "JOIN #tg\r\n");
    try recvUntil(&a, " 366 A #tg ", 200);
    try writeAllFd(fd_b, "JOIN #tg\r\n");
    try recvUntil(&b, " 366 B #tg ", 200);
    try writeAllFd(fd_c, "JOIN #tg\r\n");
    try recvUntil(&c, " 366 C #tg ", 200);

    a.reset();
    try writeAllFd(fd_a, "@+typing=active TAGMSG #tg\r\n");
    try recvUntil(&a, " 421 A TAGMSG :Unknown command", 200);

    try writeAllFd(fd_a, "MODE #tg +m\r\n");
    try recvUntil(&a, "MODE #tg +m", 200);
    c.reset();
    try writeAllFd(fd_c, "@+typing=active TAGMSG #tg\r\n");
    try recvUntil(&c, " 404 C #tg :Cannot send to channel (+m)", 200);
}

test "threaded server: +e/+I list queries + +I join bypass" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    // A founds #p, sets +i, and a +I invite-exception matching B.
    try writeAllFd(fd_a, "JOIN #p\r\n");
    try recvUntil(&a, " 366 A #p ", 200);
    try writeAllFd(fd_a, "MODE #p +i\r\n");
    try recvUntil(&a, "MODE #p +i", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #p +I B!*@*\r\n");
    try recvUntil(&a, "MODE #p +I B!*@*", 200);

    // B (no invite) joins #p because it matches the +I mask.
    try writeAllFd(fd_b, "JOIN #p\r\n");
    try recvUntil(&b, " 366 B #p ", 200);

    // +e list query: empty -> just 349; after +e -> 348 entry + 349.
    a.reset();
    try writeAllFd(fd_a, "MODE #p e\r\n");
    try recvUntil(&a, " 349 A #p ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #p +e x!*@*\r\n");
    try recvUntil(&a, "MODE #p +e x!*@*", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #p e\r\n");
    try recvUntil(&a, " 348 A #p x!*@*", 200);
    try recvUntil(&a, " 349 A #p ", 200);

    // +I list query -> 346 entry + 347.
    a.reset();
    try writeAllFd(fd_a, "MODE #p I\r\n");
    try recvUntil(&a, " 346 A #p B!*@*", 200);
    try recvUntil(&a, " 347 A #p ", 200);
}

test "threaded server: IRCv3 invite-notify to cap holders" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    const fd_c = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_c);
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    const b = try alloc.create(LiveClient);
    defer alloc.destroy(b);
    const c = try alloc.create(LiveClient);
    defer alloc.destroy(c);
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };
    c.* = .{ .fd = fd_c };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :invite-notify\r\n");
    try recvUntil(b, "ACK :invite-notify", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(b, " 001 B ", 200);
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(c, " 001 C ", 200);

    // A founds #i, B (cap holder) joins.
    try writeAllFd(fd_a, "JOIN #i\r\n");
    try recvUntil(a, " 366 A #i ", 200);
    try writeAllFd(fd_b, "JOIN #i\r\n");
    try recvUntil(b, " 366 B #i ", 200);

    // A invites C; B (member with invite-notify) sees the INVITE.
    b.reset();
    try writeAllFd(fd_a, "INVITE C #i\r\n");
    try recvUntil(b, ":A!alice@localhost INVITE C :#i\r\n", 200);
}

test "threaded server: STATUSMSG @#chan rank filter + sender gate" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    const fd_c = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_c);
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    const b = try alloc.create(LiveClient);
    defer alloc.destroy(b);
    const c = try alloc.create(LiveClient);
    defer alloc.destroy(c);
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };
    c.* = .{ .fd = fd_c };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(a, " 001 A ", 200);
    try recvUntil(b, " 001 B ", 200);
    try recvUntil(c, " 001 C ", 200);

    // A founds #s; B and C join; A ops B.
    try writeAllFd(fd_a, "JOIN #s\r\n");
    try recvUntil(a, " 366 A #s ", 200);
    try writeAllFd(fd_b, "JOIN #s\r\n");
    try recvUntil(b, " 366 B #s ", 200);
    try writeAllFd(fd_c, "JOIN #s\r\n");
    try recvUntil(c, " 366 C #s ", 200);
    try writeAllFd(fd_a, "MODE #s +o B\r\n");
    try recvUntil(b, "MODE #s +o B", 200);

    // A -> @#s reaches op B (rank filter); plain member C is excluded.
    b.reset();
    try writeAllFd(fd_a, "PRIVMSG @#s :ops only\r\n");
    try recvUntil(b, ":A!alice@localhost PRIVMSG @#s :ops only\r\n", 200);

    // C (plain member) cannot send to a status-prefixed target -> 482.
    c.reset();
    try writeAllFd(fd_c, "PRIVMSG @#s :sneaky\r\n");
    try recvUntil(c, " 482 C @#s ", 200);
}

test "threaded server: PRIVMSG multi-target delivery" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    const fd_c = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_c);
    // LiveClient carries an 8 KiB buffer; three on the stack alongside the
    // Server (with its io_uring ring) overflow the test frame, so heap them.
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    const b = try alloc.create(LiveClient);
    defer alloc.destroy(b);
    const c = try alloc.create(LiveClient);
    defer alloc.destroy(c);
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };
    c.* = .{ .fd = fd_c };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(a, " 001 A ", 200);
    try recvUntil(b, " 001 B ", 200);
    try recvUntil(c, " 001 C ", 200);

    // One PRIVMSG addressed to both B and C reaches each.
    try writeAllFd(fd_a, "PRIVMSG B,C :hi both\r\n");
    try recvUntil(b, ":A!alice@localhost PRIVMSG B :hi both\r\n", 200);
    try recvUntil(c, ":A!alice@localhost PRIVMSG C :hi both\r\n", 200);

    // Duplicate resolved targets are delivered once and do not consume extra
    // MAXTARGETS slots.
    b.reset();
    a.reset();
    try writeAllFd(fd_a, "PRIVMSG B,B,B,B,B :one copy\r\n");
    try recvUntil(b, ":A!alice@localhost PRIVMSG B :one copy\r\n", 200);
    waitMillis(100);
    try b.readAvailable();
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(b.written(), "PRIVMSG B :one copy"));
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 407 ") == null);

    try writeAllFd(fd_b, "JOIN #dup\r\n");
    try recvUntil(b, " 366 B #dup ", 200);
    try writeAllFd(fd_a, "JOIN #dup\r\n");
    try recvUntil(a, " 366 A #dup ", 200);
    b.reset();
    try writeAllFd(fd_a, "PRIVMSG #dup,#dup :chan copy\r\n");
    try recvUntil(b, ":A!alice@localhost PRIVMSG #dup :chan copy\r\n", 200);
    waitMillis(100);
    try b.readAvailable();
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(b.written(), "PRIVMSG #dup :chan copy"));
}

test "threaded server: ctcp VERSION direct PRIVMSG gets NOTICE reply" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "PRIVMSG B :\x01VERSION\x01\r\n");
    try recvUntil(&b, ":A!alice@localhost PRIVMSG B :\x01VERSION\x01\r\n", 200);
    try recvUntil(&a, ":B!bob@localhost NOTICE A :\x01VERSION onyx-server-", 200);
}

test "threaded server: user +C blocks direct CTCP except ACTION" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "CAP REQ :standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "MODE B +C\r\n");
    try recvUntil(&b, "MODE B +C", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "PRIVMSG B :\x01VERSION\x01\r\n");
    try recvUntil(&a, "FAIL PRIVMSG CTCP_BLOCKED B :Cannot message this user (+C: no CTCP)", 200);
    try b.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "\x01VERSION\x01") == null);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "PRIVMSG B :\x01ACTIONGRAB x\x01\r\n");
    try recvUntil(&a, "FAIL PRIVMSG CTCP_BLOCKED B :Cannot message this user (+C: no CTCP)", 200);
    try b.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "\x01ACTIONGRAB x\x01") == null);

    b.reset();
    try writeAllFd(fd_a, "PRIVMSG B :\x01ACTION waves\x01\r\n");
    try recvUntil(&b, ":A!alice@localhost PRIVMSG B :\x01ACTION waves\x01\r\n", 200);
}

test "threaded server: channel +C blocks embedded CTCP except exact ACTION" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #ctcp\r\n");
    try recvUntil(&a, " 366 A #ctcp ", 200);
    try writeAllFd(fd_b, "JOIN #ctcp\r\n");
    try recvUntil(&b, " 366 B #ctcp ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #ctcp +C\r\n");
    try recvUntil(&a, "MODE #ctcp +C", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_b, "PRIVMSG #ctcp :hi \x01VERSION\x01\r\n");
    try recvUntil(&b, " 404 B #ctcp :Cannot send to channel (+C: no CTCP)", 200);
    waitMillis(100);
    try a.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\x01VERSION\x01") == null);

    b.reset();
    try writeAllFd(fd_b, "PRIVMSG #ctcp :\x01ACTIONGRAB x\x01\r\n");
    try recvUntil(&b, " 404 B #ctcp :Cannot send to channel (+C: no CTCP)", 200);

    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #ctcp :\x01ACTION waves\x01\r\n");
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #ctcp :\x01ACTION waves\x01\r\n", 200);
}

test "threaded server: session-sync fans out inbound direct messages to account siblings" {
    var server = Server.init(std.testing.allocator, operTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_s = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_s);
    const fd_a1 = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a1);
    const fd_a2 = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a2);
    var s = LiveClient{ .fd = fd_s };
    var a1 = LiveClient{ .fd = fd_a1 };
    var a2 = LiveClient{ .fd = fd_a2 };

    try writeAllFd(fd_s, "NICK S\r\nUSER sender 0 * :Sender\r\n");
    try saslPlainPreludeWithCaps(fd_a1, "admin", "onyx", "onyx/session-sync");
    try writeAllFd(fd_a1, "NICK A1\r\nUSER a1 0 * :Admin One\r\n");
    try saslPlainPreludeWithCaps(fd_a2, "admin", "onyx", "onyx/session-sync");
    try writeAllFd(fd_a2, "NICK A2\r\nUSER a2 0 * :Admin Two\r\n");
    try recvUntil(&s, " 001 S ", 200);
    try recvUntil(&a1, " 001 A1 ", 200);
    try recvUntil(&a2, " 001 A2 ", 200);

    a1.reset();
    a2.reset();
    try writeAllFd(fd_s, "PRIVMSG A1 :hello devices\r\n");
    try recvUntil(&a1, ":S!sender@localhost PRIVMSG A1 :hello devices\r\n", 200);
    try recvUntil(&a2, ":S!sender@localhost PRIVMSG A1 :hello devices\r\n", 200);
    waitMillis(100);
    try a2.readAvailable();
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(a2.written(), "PRIVMSG A1 :hello devices"));
}

test "threaded server: session-sync does not fan out to sibling without cap" {
    var server = Server.init(std.testing.allocator, operTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_s = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_s);
    const fd_a1 = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a1);
    const fd_a2 = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a2);
    var s = LiveClient{ .fd = fd_s };
    var a1 = LiveClient{ .fd = fd_a1 };
    var a2 = LiveClient{ .fd = fd_a2 };

    try writeAllFd(fd_s, "NICK S\r\nUSER sender 0 * :Sender\r\n");
    try saslPlainPreludeWithCaps(fd_a1, "admin", "onyx", "onyx/session-sync");
    try writeAllFd(fd_a1, "NICK A1\r\nUSER a1 0 * :Admin One\r\n");
    try saslPlainPrelude(fd_a2, "admin", "onyx");
    try writeAllFd(fd_a2, "NICK A2\r\nUSER a2 0 * :Admin Two\r\n");
    try recvUntil(&s, " 001 S ", 200);
    try recvUntil(&a1, " 001 A1 ", 200);
    try recvUntil(&a2, " 001 A2 ", 200);

    a1.reset();
    a2.reset();
    try writeAllFd(fd_s, "PRIVMSG A1 :cap gated\r\n");
    try recvUntil(&a1, ":S!sender@localhost PRIVMSG A1 :cap gated\r\n", 200);
    waitMillis(100);
    try a2.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, a2.written(), "PRIVMSG A1 :cap gated") == null);
}

test "threaded server: session-sync mirrors outgoing direct messages to sender siblings" {
    var server = Server.init(std.testing.allocator, operTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a1 = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a1);
    const fd_a2 = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a2);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a1 = LiveClient{ .fd = fd_a1 };
    var a2 = LiveClient{ .fd = fd_a2 };
    var b = LiveClient{ .fd = fd_b };

    try saslPlainPrelude(fd_a1, "admin", "onyx");
    try writeAllFd(fd_a1, "NICK A1\r\nUSER a1 0 * :Admin One\r\n");
    try saslPlainPreludeWithCaps(fd_a2, "admin", "onyx", "onyx/session-sync");
    try writeAllFd(fd_a2, "NICK A2\r\nUSER a2 0 * :Admin Two\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a1, " 001 A1 ", 200);
    try recvUntil(&a2, " 001 A2 ", 200);
    try recvUntil(&b, " 001 B ", 200);

    a2.reset();
    b.reset();
    try writeAllFd(fd_a1, "PRIVMSG B :sent copy\r\n");
    try recvUntil(&b, ":A1!a1@localhost PRIVMSG B :sent copy\r\n", 200);
    try recvUntil(&a2, ":A1!a1@localhost PRIVMSG B :sent copy\r\n", 200);
}

test "threaded server: session-sync single-session account keeps direct message single" {
    var server = Server.init(std.testing.allocator, operTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_s = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_s);
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    var s = LiveClient{ .fd = fd_s };
    var a = LiveClient{ .fd = fd_a };

    try writeAllFd(fd_s, "NICK S\r\nUSER sender 0 * :Sender\r\n");
    try saslPlainPreludeWithCaps(fd_a, "admin", "onyx", "onyx/session-sync");
    try writeAllFd(fd_a, "NICK A\r\nUSER a 0 * :Admin\r\n");
    try recvUntil(&s, " 001 S ", 200);
    try recvUntil(&a, " 001 A ", 200);

    a.reset();
    try writeAllFd(fd_s, "PRIVMSG A :single copy\r\n");
    try recvUntil(&a, ":S!sender@localhost PRIVMSG A :single copy\r\n", 200);
    waitMillis(100);
    try a.readAvailable();
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(a.written(), "PRIVMSG A :single copy"));
}

test "threaded server: pipelined bytes after QUIT are never dispatched" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_sender = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_sender);
    const fd_target = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_target);
    var sender = LiveClient{ .fd = fd_sender };
    var target = LiveClient{ .fd = fd_target };

    try writeAllFd(fd_sender, "NICK Sender\r\nUSER sender 0 * :Sender\r\n");
    try writeAllFd(fd_target, "NICK Target\r\nUSER target 0 * :Target\r\n");
    try recvUntil(&sender, " 001 Sender ", 200);
    try recvUntil(&target, " 001 Target ", 200);

    target.reset();
    try writeAllFd(fd_sender, "QUIT :gone\r\nPRIVMSG Target :must not run\r\n");
    waitMillis(100);
    try target.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, target.written(), "must not run") == null);
}

// Same account + SAME nick from a second client stays connected, but the reusable
// token remains the authority boundary: pre-resume DMs are isolated and the same
// socket joins mandatory fan-out immediately after exact SESSION RESUME.
test "threaded server: same-account same-nick second client attaches, not 433-dropped" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-same-nick-resume.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var cfg = operTestConfig(0);
    cfg.crypto_io = std.testing.io;
    cfg.session_resume_composite_issuance = true;
    cfg.account_services = &services;
    var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_s = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_s);
    const fd_k1 = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_k1);
    const fd_k2 = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_k2);
    var s = LiveClient{ .fd = fd_s };
    var k1 = LiveClient{ .fd = fd_k1 };
    var k2 = LiveClient{ .fd = fd_k2 };

    // A plain sender, plus two clients SASL-authed to the SAME account both
    // requesting the SAME nick "kain". The second must NOT be dropped.
    try writeAllFd(fd_s, "NICK S\r\nUSER sender 0 * :Sender\r\n");
    try saslPlainPrelude(fd_k1, "admin", "onyx");
    try writeAllFd(fd_k1, "NICK kain\r\nUSER kain 0 * :Kain One\r\n");
    try recvUntil(&k1, " 001 kain ", 200);
    try saslPlainPrelude(fd_k2, "admin", "onyx");
    try writeAllFd(fd_k2, "NICK kain\r\nUSER kain 0 * :Kain Two\r\n");
    // BOTH reach 001 (the second is NOT 433'd/closed). Display nick is "kain".
    try recvUntil(&k2, " 001 kain ", 200);
    try recvUntil(&s, " 001 S ", 200);

    // The second client must NOT have received a fatal ERR_NICKNAMEINUSE (433).
    try std.testing.expect(std.mem.indexOf(u8, k2.written(), " 433 ") == null);

    k1.reset();
    try writeAllFd(fd_k1, "SESSION TOKEN\r\n");
    try recvUntil(&k1, "SESSION TOKEN ", 200);
    const marker = "SESSION TOKEN ";
    const start = (std.mem.indexOf(u8, k1.written(), marker) orelse return error.TestUnexpectedResult) + marker.len;
    const tail = k1.written()[start..];
    const token_len = std.mem.indexOfScalar(u8, tail, '\r') orelse return error.TestUnexpectedResult;
    var token_buf: [session_resume_credential.local_text_len]u8 = undefined;
    @memcpy(token_buf[0..token_len], tail[0..token_len]);
    const token = token_buf[0..token_len];
    const exact = (try session_resume_credential.decode(token)).local;
    const legacy_group_token = std.fmt.bytesToHex(exact.group_token, .lower);

    // Same account and nick but a distinct token cannot consume the DM.
    k1.reset();
    k2.reset();
    try writeAllFd(fd_s, "PRIVMSG kain :before exact resume\r\n");
    try recvUntil(&k1, ":S!sender@localhost PRIVMSG kain :before exact resume\r\n", 200);
    waitMillis(50);
    try k2.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, k2.written(), "before exact resume") == null);

    // Presenting the exact credential joins the live logical session; the next
    // event reaches both transports once while both remain connected.
    var resume_buf: [128]u8 = undefined;
    k2.reset();
    try writeAllFd(fd_k2, try std.fmt.bufPrint(&resume_buf, "SESSION RESUME {s}\r\n", .{legacy_group_token}));
    try recvUntil(&k2, "attached to live session", 200);
    k1.reset();
    k2.reset();
    try writeAllFd(fd_s, "PRIVMSG kain :after exact resume\r\n");
    try recvUntil(&k1, ":S!sender@localhost PRIVMSG kain :after exact resume\r\n", 200);
    try recvUntil(&k2, ":S!sender@localhost PRIVMSG kain :after exact resume\r\n", 200);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(k1.written(), "after exact resume"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(k2.written(), "after exact resume"));

    // And the second connection is still live: it answers a PING.
    k2.reset();
    try writeAllFd(fd_k2, "PING probe2\r\n");
    try recvUntil(&k2, "PONG", 200);
}

test "threaded server: reusable session keeps all local clients live, synchronized, and participating" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-multi-attachment.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var cfg = operTestConfig(0);
    cfg.crypto_io = std.testing.io;
    cfg.session_resume_composite_issuance = true;
    cfg.account_services = &services;
    // Use an ordinary authenticated account: the oper-test "admin" identity is
    // deliberately kick-immune, which would test +Y protection instead of
    // logical-session KICK fan-out.
    cfg.sasl_checker = test_dm_relay_checker;
    cfg.allow_plaintext_password_sasl = true;
    var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_sender = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_sender);
    const fd_one = connectLoopback(port) catch return error.SkipZigTest;
    var one_open = true;
    defer if (one_open) closeFd(fd_one);
    const fd_two = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_two);
    var sender = LiveClient{ .fd = fd_sender };
    var one = LiveClient{ .fd = fd_one };
    var two = LiveClient{ .fd = fd_two };

    try writeAllFd(fd_sender, "NICK Sender\r\nUSER sender 0 * :Sender\r\n");
    try recvUntil(&sender, " 001 Sender ", 200);

    try saslPlainPreludeWithCaps(fd_one, "nova", "pw", "onyx/session-sync");
    try writeAllFd(fd_one, "NICK kain\r\nUSER one 0 * :One\r\n");
    try recvUntil(&one, " 001 kain ", 200);
    try writeAllFd(fd_one, "JOIN #shared\r\n");
    try recvUntil(&one, " 366 kain #shared ", 200);
    one.reset();
    try writeAllFd(fd_one, "SESSION TOKEN\r\n");
    try recvUntil(&one, "SESSION TOKEN ", 200);
    const marker = "SESSION TOKEN ";
    const start = (std.mem.indexOf(u8, one.written(), marker) orelse return error.TestUnexpectedResult) + marker.len;
    const tail = one.written()[start..];
    const token_len = std.mem.indexOfScalar(u8, tail, '\r') orelse return error.TestUnexpectedResult;
    var token_buf: [session_resume_credential.local_text_len]u8 = undefined;
    @memcpy(token_buf[0..token_len], tail[0..token_len]);
    const token = token_buf[0..token_len];
    const exact = (try session_resume_credential.decode(token)).local;
    const legacy_group_token = std.fmt.bytesToHex(exact.group_token, .lower);

    // The second socket reaches 001 but must NOT inherit by account+nick alone:
    // it starts with a distinct generated token. Only presenting the SAME
    // credential joins the exact logical token group and restores #shared as a
    // real member. The first socket remains connected throughout.
    try saslPlainPreludeWithCaps(fd_two, "nova", "pw", "onyx/session-sync");
    try writeAllFd(fd_two, "NICK kain\r\nUSER two 0 * :Two\r\n");
    try recvUntil(&two, " 001 kain ", 200);
    waitMillis(50);
    try two.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "JOIN #shared") == null);
    var resume_buf: [128]u8 = undefined;
    one.reset();
    two.reset();
    try writeAllFd(fd_two, try std.fmt.bufPrint(&resume_buf, "SESSION RESUME {s}\r\n", .{legacy_group_token}));
    try recvUntil(&two, "attached to live session", 200);
    try recvUntil(&two, "JOIN #shared", 200);
    try recvUntil(&two, " 353 kain = #shared ", 200);
    try recvUntil(&two, " 366 kain #shared ", 200);
    try writeAllFd(fd_two, "PING :live-resume-names-complete\r\n");
    try recvUntil(&two, "PONG onyx.local :live-resume-names-complete", 200);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(two.written(), " 353 kain = #shared "));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(two.written(), " 366 kain #shared "));
    try expectSingleNamesNick(two.written(), " 353 kain = #shared ", "kain", "!kain");
    // The new transport receives its own JOIN bootstrap, topic and NAMES, but
    // the logical session was already in #shared. Existing attachments must not
    // see another identity-wide JOIN merely because a sibling resumed.
    waitMillis(50);
    try one.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, one.written(), "JOIN #shared") == null);
    try std.testing.expect(std.mem.indexOf(u8, one.written(), " 353 kain = #shared ") == null);
    try std.testing.expect(std.mem.indexOf(u8, one.written(), " 366 kain #shared ") == null);

    one.reset();
    two.reset();
    try writeAllFd(fd_sender, "JOIN #shared\r\n");
    try recvUntil(&sender, " 366 Sender #shared ", 200);
    sender.reset();
    try writeAllFd(fd_sender, "PRIVMSG #shared :event-to-every-client\r\n");
    try recvUntil(&one, "PRIVMSG #shared :event-to-every-client", 200);
    try recvUntil(&two, "PRIVMSG #shared :event-to-every-client", 200);

    // Either attachment can act with the shared channel membership.
    sender.reset();
    one.reset();
    try writeAllFd(fd_two, "PRIVMSG #shared :sent-from-second\r\n");
    try recvUntil(&sender, "PRIVMSG #shared :sent-from-second", 200);
    try recvUntil(&one, "PRIVMSG #shared :sent-from-second", 200);

    // A new logical JOIN bootstraps every attached transport, including topic
    // and NAMES, and the sibling can participate immediately.
    try writeAllFd(fd_sender, "JOIN #bootstrap\r\n");
    try recvUntil(&sender, " 366 Sender #bootstrap ", 200);
    try writeAllFd(fd_sender, "TOPIC #bootstrap :shared state\r\n");
    try recvUntil(&sender, "TOPIC #bootstrap :shared state", 200);
    one.reset();
    two.reset();
    try writeAllFd(fd_one, "JOIN #bootstrap\r\n");
    try recvUntil(&one, " 366 kain #bootstrap ", 200);
    try recvUntil(&two, "JOIN #bootstrap", 200);
    try recvUntil(&two, " 332 kain #bootstrap :shared state", 200);
    try recvUntil(&two, " 366 kain #bootstrap ", 200);
    sender.reset();
    try writeAllFd(fd_two, "PRIVMSG #bootstrap :joined-on-sibling\r\n");
    try recvUntil(&sender, "PRIVMSG #bootstrap :joined-on-sibling", 200);

    // NICK is token-group atomic: both attachments observe it exactly once,
    // both immediately render the new identity, and direct lookup moves with it.
    one.reset();
    two.reset();
    sender.reset();
    // Keep the semantic assertion independent of the per-connection command
    // flood bucket under a CPU-saturated full-suite run.
    testSleepMs(1_100);
    try writeAllFd(fd_two, "NICK OnyxUser\r\n");
    try recvUntil(&one, " NICK :OnyxUser", 200);
    try recvUntil(&two, " NICK :OnyxUser", 200);
    try recvUntil(&sender, " NICK :OnyxUser", 200);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(one.written(), "NICK :OnyxUser"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(two.written(), "NICK :OnyxUser"));
    one.reset();
    two.reset();
    try writeAllFd(fd_sender, "PRIVMSG OnyxUser :after-group-nick\r\n");
    try recvUntil(&one, "PRIVMSG OnyxUser :after-group-nick", 200);
    try recvUntil(&two, "PRIVMSG OnyxUser :after-group-nick", 200);

    // Member MODE and KICK also target the logical token group, not whichever
    // transport happens to own the nick lookup.
    sender.reset();
    try writeAllFd(fd_sender, "MODE #bootstrap +m\r\nMODE #bootstrap +v OnyxUser\r\n");
    try recvUntil(&sender, "MODE #bootstrap +v OnyxUser", 200);
    try writeAllFd(fd_one, "PRIVMSG #bootstrap :voice-from-one\r\n");
    try recvUntil(&sender, "PRIVMSG #bootstrap :voice-from-one", 200);
    try writeAllFd(fd_two, "PRIVMSG #bootstrap :voice-from-two\r\n");
    try recvUntil(&sender, "PRIVMSG #bootstrap :voice-from-two", 200);
    one.reset();
    two.reset();
    // Refill the sender's command-rate bucket after the rapid JOIN/TOPIC/MODE
    // setup so this assertion exercises KICK semantics rather than throttling.
    testSleepMs(1_100);
    try writeAllFd(fd_sender, "KICK #bootstrap OnyxUser :group kick\r\n");
    try recvUntil(&one, "KICK #bootstrap OnyxUser :group kick", 1000);
    try recvUntil(&two, "KICK #bootstrap OnyxUser :group kick", 1000);
    one.reset();
    two.reset();
    try writeAllFd(fd_one, "PRIVMSG #bootstrap :must fail one\r\n");
    try writeAllFd(fd_two, "PRIVMSG #bootstrap :must fail two\r\n");
    try recvUntil(&one, " 404 OnyxUser #bootstrap ", 1000);
    try recvUntil(&two, " 404 OnyxUser #bootstrap ", 1000);

    // Losing the original world owner hands nick/channel ownership to the second
    // attachment without an offline transition or disconnecting it.
    closeFd(fd_one);
    one_open = false;
    testSleepMs(80);
    two.reset();
    try writeAllFd(fd_sender, "PRIVMSG OnyxUser :after-handoff\r\n");
    try recvUntil(&two, "PRIVMSG OnyxUser :after-handoff", 200);
    sender.reset();
    try writeAllFd(fd_two, "PRIVMSG #shared :still-participating\r\n");
    try recvUntil(&sender, "PRIVMSG #shared :still-participating", 200);

    // TOKEN remains the group credential after handoff, not a newly minted
    // per-owner secret.
    two.reset();
    try writeAllFd(fd_two, "SESSION TOKEN\r\n");
    try recvUntil(&two, "SESSION TOKEN ", 200);
    const handoff_credential = testSessionTokenFromReply(two.written(), "SESSION TOKEN ") orelse
        return error.TestUnexpectedResult;
    const handoff_local = switch (try session_resume_credential.decode(handoff_credential)) {
        .local => |value| value,
        .mesh => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(exact.group_token, handoff_local.group_token);
    try std.testing.expect(!handoff_local.attachment_id.eql(exact.attachment_id));
}

test "threaded server: draft/multiline batch reassembles + splits to recipient" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    // A negotiates draft/multiline; B is an ordinary member.
    try writeAllFd(fd_a, "CAP REQ :draft/multiline\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #m\r\n");
    try recvUntil(&a, " 366 A #m ", 200);
    try writeAllFd(fd_b, "JOIN #m\r\n");
    try recvUntil(&b, " 366 B #m ", 200);

    // chunk2 carries the concat tag so it joins chunk1 into one line; chunk3 is a
    // fresh line. The reassembled value is "Line1more\nLine2" and is delivered to
    // B as two separate PRIVMSGs.
    b.reset();
    try writeAllFd(fd_a, "BATCH +z draft/multiline #m\r\n" ++
        "@batch=z PRIVMSG #m :Line1\r\n" ++
        "@batch=z;draft/multiline-concat PRIVMSG #m :more\r\n" ++
        "@batch=z PRIVMSG #m :Line2\r\n" ++
        "BATCH -z\r\n");
    try recvUntil(&b, ":A!alice@localhost PRIVMSG #m :Line1more\r\n", 200);
    try recvUntil(&b, ":A!alice@localhost PRIVMSG #m :Line2\r\n", 200);
}

test "threaded server: overlong multiline concat rejects before delivery and history" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    const thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };
    try writeAllFd(fd_a, "CAP REQ :draft/multiline standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #m\r\n");
    try recvUntil(&a, " 366 A #m ", 200);
    try writeAllFd(fd_b, "JOIN #m\r\n");
    try recvUntil(&b, " 366 B #m ", 200);

    const first: [300]u8 = @splat('a');
    const second: [300]u8 = @splat('b');
    var line_buf: [512]u8 = undefined;
    a.reset();
    b.reset();
    try writeAllFd(fd_a, "BATCH +z draft/multiline #m\r\n");
    try writeAllFd(fd_a, try std.fmt.bufPrint(&line_buf, "@batch=z PRIVMSG #m :{s}\r\n", .{&first}));
    try writeAllFd(fd_a, try std.fmt.bufPrint(&line_buf, "@batch=z;draft/multiline-concat PRIVMSG #m :{s}\r\n", .{&second}));
    try writeAllFd(fd_a, "BATCH -z\r\n");
    try recvUntil(&a, "FAIL BATCH MULTILINE_INVALID", 200);
    try writeAllFd(fd_b, "PING :multiline-barrier\r\n");
    try recvUntil(&b, "PONG onyx.local :multiline-barrier", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "PRIVMSG #m") == null);
    // JOIN itself is recorded for event playback. The rejected concat must not
    // add a PRIVMSG or NOTICE row, or any of the chunk bytes.
    var history_buf: [8]lotus.Message = undefined;
    const recorded = try server.history.latest("#m", history_buf.len, &history_buf);
    for (recorded) |row| {
        try std.testing.expect(!std.mem.eql(u8, row.command, "PRIVMSG"));
        try std.testing.expect(!std.mem.eql(u8, row.command, "NOTICE"));
        try std.testing.expect(std.mem.indexOfScalar(u8, row.text, 'a') == null);
        try std.testing.expect(std.mem.indexOfScalar(u8, row.text, 'b') == null);
    }
}

test "threaded server: draft/multiline CAP value follows runtime config" {
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .multiline_max_bytes = 8192,
        .multiline_max_lines = 8,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var c = LiveClient{ .fd = fd };

    try writeAllFd(fd, "CAP LS 302\r\n");
    try recvUntil(&c, "draft/multiline=max-bytes=8192,max-lines=8", 200);
}

test "threaded server: draft/multiline enforces runtime line limit" {
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .multiline_max_bytes = 4096,
        .multiline_max_lines = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "CAP REQ :draft/multiline standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #m\r\n");
    try recvUntil(&a, " 366 A #m ", 200);
    try writeAllFd(fd_b, "JOIN #m\r\n");
    try recvUntil(&b, " 366 B #m ", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "BATCH +z draft/multiline #m\r\n" ++
        "@batch=z PRIVMSG #m :one\r\n" ++
        "@batch=z PRIVMSG #m :two\r\n" ++
        "@batch=z PRIVMSG #m :three\r\n" ++
        "BATCH -z\r\n");
    try recvUntil(&a, "FAIL BATCH MULTILINE_INVALID", 200);
    try b.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "PRIVMSG #m :one") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "PRIVMSG #m :two") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "PRIVMSG #m :three") == null);
}

test "shared full server: OpenBSD wildcard pairs deliver across families and quiesce every listener" {
    if (comptime builtin.os.tag != .openbsd) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x52)));
    var cert_buf: [1024]u8 = undefined;
    const der = try @import("../../proto/x509_selfsign.zig").buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x52, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    const chain = [_][]const u8{der};

    for ([_][]const u8{ "", "0.0.0.0", "::" }) |host| {
        const reservation = try reuseport.createOpenBsdListener("127.0.0.1", 0, 8, false);
        const mesh_port = try socketPort(reservation);
        closeFd(reservation);
        const server = try createTestServer(allocator, .{
            .host = host,
            .port = 0,
            .s2s_port = mesh_port,
            .num_shards = 2,
            .max_clients = 8,
            .tls_port = 0,
            .tls_cert_chain = &chain,
            .tls_signing_key = kp,
            .ws_enabled = true,
            .ws_allow_plain = true,
            .ws_port = 0,
        });
        defer allocator.destroy(server);
        var deinited = false;
        defer if (!deinited) server.deinit();
        const rows = try server.collectListenerManifest(allocator);
        defer allocator.free(rows);
        // Plain/TLS/WS have two families on each shard; S2S only reactor0.
        try std.testing.expectEqual(@as(usize, 14), rows.len);
        var kinds: [4]usize = @splat(0);
        var families: [2]usize = @splat(0);
        for (rows) |row| {
            kinds[@backingInt(row.kind)] += 1;
            families[if (row.family == .ipv4) @as(usize, 0) else 1] += 1;
            if (row.kind == .s2s) try std.testing.expectEqual(@as(u12, 0), row.shard);
            const flags = posix.system.fcntl(row.fd, posix.F.GETFD, @as(i32, 0));
            try std.testing.expect(posix.errno(flags) == .SUCCESS);
            try std.testing.expect(flags & posix.FD_CLOEXEC != 0);
            const port = try socketPort(row.fd);
            for (rows) |other| {
                if (other.kind == row.kind) {
                    try std.testing.expectEqual(port, try socketPort(other.fd));
                }
            }
        }
        try std.testing.expectEqual([4]usize{ 4, 2, 4, 4 }, kinds);
        try std.testing.expectEqual([2]usize{ 7, 7 }, families);

        var run = std.atomic.Value(bool).init(true);
        const thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
        var stopped = false;
        defer if (!stopped) stopThreadedServer(server, &run, thr);
        const port = try server.boundPort();
        const fd4 = try connectNativeLoopbackForTest(.ipv4, port);
        defer closeFd(fd4);
        const fd6 = try connectNativeLoopbackForTest(.ipv6, port);
        defer closeFd(fd6);
        var v4 = LiveClient{ .fd = fd4 };
        var v6 = LiveClient{ .fd = fd6 };
        try writeAllFd(fd4, "NICK V4\r\nUSER four 0 * :Four\r\nJOIN #native-dual\r\n");
        try recvUntil(&v4, " 366 V4 #native-dual ", 200);
        try writeAllFd(fd6, "NICK V6\r\nUSER six 0 * :Six\r\nJOIN #native-dual\r\n");
        try recvUntil(&v6, " 366 V6 #native-dual ", 200);
        v6.reset();
        try writeAllFd(fd4, "PRIVMSG #native-dual :native-two-families\r\n");
        const message = "PRIVMSG #native-dual :native-two-families";
        try recvUntil(&v6, message, 200);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, v6.written(), message));

        var transport_probes: [4]?*NativeTlsProbeForTest = @splat(null);
        defer for (transport_probes) |maybe| if (maybe) |probe| probe.deinit(allocator);
        const tls_port = try server.tlsBoundPort();
        const ws_port = try server.wsBoundPort();
        for ([_]ListenerFamily{ .ipv4, .ipv6 }, 0..) |family, family_index| {
            const tls_probe = try NativeTlsProbeForTest.init(allocator, try connectNativeLoopbackForTest(family, tls_port), &chain);
            transport_probes[family_index * 2] = tls_probe;
            try tls_probe.probe.handshake();
            var command: [256]u8 = undefined;
            const suffix = if (family == .ipv4) "4" else "6";
            try tls_probe.probe.send(try std.fmt.bufPrint(&command, "NICK T{s}\r\nUSER tls 0 * :TLS\r\nJOIN #native-dual\r\n", .{suffix}));
            var needle: [128]u8 = undefined;
            try tls_probe.probe.pumpUntil(try std.fmt.bufPrint(&needle, " 366 T{s} #native-dual ", .{suffix}), 20_000);
            v4.reset();
            const body = try std.fmt.bufPrint(&command, "PRIVMSG #native-dual :native-tls-{s}\r\n", .{suffix});
            try tls_probe.probe.send(body);
            try recvUntil(&v4, body[0 .. body.len - 2], 200);
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, v4.written(), body[0 .. body.len - 2]));

            const ws_probe = try NativeTlsProbeForTest.init(allocator, try connectNativeLoopbackForTest(family, ws_port), &chain);
            transport_probes[family_index * 2 + 1] = ws_probe;
            try ws_probe.probe.handshake();
            try ws_probe.probe.send("GET /irc HTTP/1.1\r\nHost: irc.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: irc\r\n\r\n");
            try ws_probe.probe.pumpUntil("HTTP/1.1 101 Switching Protocols", 20_000);
            try ws_probe.sendTextFrame(try std.fmt.bufPrint(&command, "NICK W{s}\r\nUSER wss 0 * :WSS\r\nJOIN #native-dual\r\n", .{suffix}));
            try ws_probe.probe.pumpUntil(try std.fmt.bufPrint(&needle, " 366 W{s} #native-dual ", .{suffix}), 20_000);
            v6.reset();
            const ws_body = try std.fmt.bufPrint(&command, "PRIVMSG #native-dual :native-wss-{s}\r\n", .{suffix});
            try ws_probe.sendTextFrame(ws_body);
            try recvUntil(&v6, ws_body[0 .. ws_body.len - 2], 200);
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, v6.written(), ws_body[0 .. ws_body.len - 2]));
        }
        const broadcast = "PRIVMSG #native-dual :all-native-transports";
        try writeAllFd(fd4, broadcast ++ "\r\n");
        for (transport_probes) |maybe| {
            const probe = maybe.?;
            try probe.probe.pumpUntil(broadcast, 20_000);
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, probe.probe.plain.items, broadcast));
        }
        stopThreadedServer(server, &run, thr);
        stopped = true;
        try std.testing.expect(server.runtimeFailure() == null);
        var tls_owned: usize = 0;
        var ws_owned: usize = 0;
        var plain_owned: usize = 0;
        for (server.reactors) |*r| {
            server_mod.current_reactor = r;
            for (r.clients.slots.items) |*slot| {
                if (!slot.occupied) continue;
                const owner = r.clients.get(idFromToken(slot.value.token)) orelse return error.TestUnexpectedResult;
                try std.testing.expect(owner == &slot.value);
                try std.testing.expect(os_runtime.fdValid(owner.fd));
                if (slot.value.ws != null) {
                    ws_owned += 1;
                    try std.testing.expect(slot.value.tls != null);
                } else if (slot.value.tls != null) tls_owned += 1 else plain_owned += 1;
            }
        }
        try std.testing.expectEqual(@as(usize, 2), tls_owned);
        try std.testing.expectEqual(@as(usize, 2), ws_owned);
        try std.testing.expectEqual(@as(usize, 2), plain_owned);
        for (server.reactors) |*r| {
            server_mod.current_reactor = r;
            // Genuine kqueue cancel receipts must retire both family tokens for
            // all four roles, without publishing EOF for the registered users.
            try server.quiesceOwnedSocketIo();
            try std.testing.expect(r.acceptsQuiesced());
            try std.testing.expect(server.ownedSocketIoQuiesced());
        }
        const after = try server.collectListenerManifest(allocator);
        defer allocator.free(after);
        try std.testing.expectEqual(rows.len, after.len);
        for (rows, after) |before, preserved| try std.testing.expectEqualDeep(before, preserved);
        server.deinit();
        deinited = true;
        server_mod.current_reactor = null;
        for (rows) |row| try std.testing.expect(!os_runtime.fdValid(row.fd));
    }
}

test "shared full server: OpenBSD inherited wildcard listener claims require the exact pair" {
    if (comptime builtin.os.tag != .openbsd) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const predecessor = try createTestServer(allocator, .{ .host = "::", .port = 0, .max_clients = 2 });
    defer allocator.destroy(predecessor);
    defer predecessor.deinit();
    const primary = try os_runtime.duplicate(predecessor.reactors[0].listener_fd);
    const companion = try os_runtime.duplicate(predecessor.reactors[0].listener_companion_fd);
    var primary_live = true;
    var companion_live = true;
    defer if (primary_live) closeFd(primary);
    defer if (companion_live) closeFd(companion);
    try std.testing.expectError(error.InvalidInheritedListener, createTestServer(allocator, .{
        .host = "::",
        .port = 0,
        .max_clients = 2,
        .inherited_listener_fd = primary,
    }));
    try std.testing.expect(os_runtime.fdValid(primary));
    try std.testing.expectError(error.InvalidInheritedListener, createTestServer(allocator, .{
        .host = "::",
        .port = 0,
        .max_clients = 2,
        .inherited_listener_fd = primary,
        .inherited_listener_companion_fds = &.{primary},
    }));
    try std.testing.expect(os_runtime.fdValid(primary));
    const successor = try createTestServer(allocator, .{
        .host = "::",
        .port = 0,
        .max_clients = 2,
        .inherited_listener_fd = primary,
        .inherited_listener_companion_fds = &.{companion},
    });
    primary_live = false;
    companion_live = false;
    defer allocator.destroy(successor);
    defer successor.deinit();
    try std.testing.expectEqual(primary, successor.reactors[0].listener_fd);
    try std.testing.expectEqual(companion, successor.reactors[0].listener_companion_fd);
    const rows = try successor.collectListenerManifest(allocator);
    defer allocator.free(rows);
    try std.testing.expectEqual(@as(usize, 2), rows.len);
    try std.testing.expectEqual(ListenerFamily.ipv4, rows[0].family);
    try std.testing.expectEqual(ListenerFamily.ipv6, rows[1].family);
}

test "shared full server: native bot staging is allocation-failure atomic" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 2 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    defer server_mod.current_reactor = null;
    const now = server.grantNowU64();
    try server.bot_grants.insertBot("existing");
    try server.bot_registry.register("existing", .{ .verified = true, .may_announce = true, .announce_scope = .own_channels, .per_hour = 2 });
    const existing = server.bot_registry.map.getPtr("existing").?;
    existing.ring.stamps[0] = now;
    existing.ring.len = 1;
    var incoming = bot_grant_snapshot.Table{};
    try incoming.insertBot("carried");
    try incoming.upsert("carried", .speak, "#room", now + 60_000, now);
    const wire = try bot_grant_snapshot.encodeFrom(allocator, &incoming, now);
    defer allocator.free(wire);
    const checkpoint = try bot_grant_snapshot.decodeCurrent(wire);
    const Sweep = struct {
        fn run(staging_allocator: std.mem.Allocator, srv: *Server, snap: bot_grant_snapshot.Snapshot, stamp: u64) !void {
            const previous = srv.allocator;
            srv.allocator = staging_allocator;
            defer srv.allocator = previous;
            var stage = srv.stageNativeBotGrants(snap) catch |err| {
                try std.testing.expect(srv.bot_grants.isBot("existing"));
                try std.testing.expect(!srv.bot_grants.isBot("carried"));
                try std.testing.expectEqual(@as(usize, 1), srv.bot_registry.map.count());
                try std.testing.expectEqual(stamp, srv.bot_registry.map.get("existing").?.ring.stamps[0]);
                return err;
            };
            defer stage.deinit();
            try std.testing.expect(stage.table.isBot("carried"));
            try std.testing.expect(stage.registry.isBot("carried"));
            try std.testing.expectEqual(@as(usize, 1), stage.registry.map.get("existing").?.ring.len);
            try std.testing.expectEqual(stamp, stage.registry.map.get("existing").?.ring.stamps[0]);
            try std.testing.expect(!srv.bot_grants.isBot("carried"));
            try std.testing.expectEqual(@as(usize, 1), srv.bot_registry.map.count());
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Sweep.run, .{ server, checkpoint, now });
}

test "Windows native Helix listener manifest verifies exact bound socket roles" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const listener = try reuseport.createWindowsListener("127.0.0.1", 0, 8);
    defer closeListenerFd(listener);
    const port = try socketPort(listener);
    const row = ListenerDescriptor{ .shard = 0, .kind = .plain, .family = .ipv6, .fd = listener };
    var cfg = Config{ .host = "127.0.0.1", .port = port, .num_shards = 3, .native_listener_manifest = &.{row} };
    try validateNativeInheritedListenerClaims(cfg);
    try std.testing.expectEqual(listener, nativeManifestListener(cfg, 0, .plain, false).?);
    try std.testing.expect(nativeManifestListener(cfg, 1, .plain, false) == null);

    cfg.host = "127.0.0.2";
    try std.testing.expectError(error.InvalidInheritedListener, validateNativeInheritedListenerClaims(cfg));
    cfg.host = "127.0.0.1";
    cfg.port = if (port == 1) 2 else 1;
    try std.testing.expectError(error.InvalidInheritedListener, validateNativeInheritedListenerClaims(cfg));
    cfg.port = port;
    cfg.native_listener_manifest = &.{.{ .shard = 1, .kind = .plain, .family = .ipv6, .fd = listener }};
    try std.testing.expectError(error.InvalidInheritedListener, validateNativeInheritedListenerClaims(cfg));
    cfg.native_listener_manifest = &.{.{ .shard = 0, .kind = .plain, .family = .ipv4, .fd = listener }};
    try std.testing.expectError(error.InvalidInheritedListener, validateNativeInheritedListenerClaims(cfg));
    cfg.native_listener_manifest = &.{.{ .shard = 0, .kind = .tls, .family = .ipv6, .fd = listener }};
    try std.testing.expectError(error.InvalidInheritedListener, validateNativeInheritedListenerClaims(cfg));
}

test "Windows native Helix listener validation binds IPv6 scope to inherited socket" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const expected = try sockaddrIn6("fe80::1%7", 6900);
    var observed: io_backend.WindowsListenerObservation = .{
        .local = .{ .address = .{ .ipv6 = expected.addr }, .port = 6900 },
        .scope_id = 7,
    };
    try std.testing.expect(windowsNativeListenerAddressMatches(observed, expected, 6900));

    observed.scope_id = 8;
    try std.testing.expect(!windowsNativeListenerAddressMatches(observed, expected, 6900));
    observed.scope_id = 7;
    observed.local.port = 6901;
    try std.testing.expect(!windowsNativeListenerAddressMatches(observed, expected, 6900));
    observed.local.port = 6900;
    observed.local.address = .{ .ipv4 = .{ 127, 0, 0, 1 } };
    try std.testing.expect(!windowsNativeListenerAddressMatches(observed, expected, 6900));
}

test "Windows Helix drains an accepted shard queue before the seal and keeps rollback live" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .max_clients = 16 });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    try std.testing.expectEqual(@as(usize, 2), server.reactors.len);
    try std.testing.expect(server.reactors[1].wake != null);
    // Shard 1 has already reached its first socket-I/O safe point when the
    // listener owner publishes this late accepted socket to its queue.
    server.reactors[1].socket_io_quiescing = true;
    defer {
        server_mod.current_reactor = &server.reactors[0];
        if (server.reactors[0].socket_io_quiescing) server.resumeOwnedSocketIo();
        server_mod.current_reactor = &server.reactors[1];
        if (server.reactors[1].socket_io_quiescing) server.resumeOwnedSocketIo();
    }
    server_mod.current_reactor = &server.reactors[0];
    var client = try ManagedTestClient.init(try server.boundPort());
    defer client.deinit();

    // Exercise the real reactor-0 accept distribution, but leave shard 1
    // between turns with the socket still outside its connection slab.
    var turns: usize = 0;
    while (server.windowsAcceptedQueuesEmpty() and turns < 4) : (turns += 1) try server.runOnce();
    try std.testing.expect(!server.windowsAcceptedQueuesEmpty());
    try std.testing.expectEqual(@as(usize, 0), server.reactors[1].clients.len());

    try server.quiesceOwnedSocketIo();
    server.world.lockWrite();
    const before_drain = server.drainAllUpgradeFabricFixedPointLocked();
    server.world.unlockWrite();
    try std.testing.expectError(error.UpgradeSocketOwnerNotQuiesced, before_drain);

    server_mod.current_reactor = &server.reactors[1];
    try server.drainUpgradeFabric();
    try std.testing.expect(server.windowsAcceptedQueuesEmpty());
    try std.testing.expectEqual(@as(usize, 1), server.reactors[1].clients.len());
    var accepted_it = server.reactors[1].clients.iterator();
    const entry = accepted_it.next() orelse return error.TestUnexpectedResult;
    const id = entry.id;
    try std.testing.expect(!entry.value.recv_armed);
    try std.testing.expect(!entry.value.session.registered());
    server.world.lockWrite();
    const after_drain = server.drainAllUpgradeFabricFixedPointLocked();
    server.world.unlockWrite();
    try std.testing.expectEqual(@as(usize, 0), try after_drain);

    // A newly accepted, unregistered socket is now counted by the ordinary
    // client sealer, which refuses a hot swap rather than dropping it. The
    // predecessor then reactivates that exact socket and finishes registration.
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| allocator.free(blob);
        blobs.deinit(allocator);
    }
    var carried_fds: [1]linux.fd_t = undefined;
    var fd_count: usize = 0;
    var counts = Server.SealCounts{};
    server.world.lockWrite();
    server.sealShardClients(&server.reactors[1], &pieces, &blobs, &carried_fds, &fd_count, &counts);
    server.world.unlockWrite();
    try std.testing.expectEqual(@as(usize, 1), counts.clients_expected);
    try std.testing.expectEqual(@as(usize, 0), counts.clients);
    try std.testing.expectEqual(@as(usize, 0), fd_count);

    server.resumeOwnedSocketIo();
    server_mod.current_reactor = &server.reactors[0];
    server.resumeOwnedSocketIo();
    server_mod.current_reactor = &server.reactors[1];
    try client.write("NICK boundary\r\nUSER boundary 0 * :Boundary\r\n");
    for (0..8) |_| {
        try server.runOnce();
        if (server.reactors[1].clients.get(id)) |conn| {
            if (conn.session.registered()) break;
        }
    }
    const retained = server.reactors[1].clients.get(id) orelse return error.TestUnexpectedResult;
    try std.testing.expect(retained.session.registered());
    try std.testing.expectEqualStrings("boundary", retained.session.displayName());
}

const NativeUpgradeConfigFixture = struct {
    temporary: std.testing.TmpDir,
    allocator: std.mem.Allocator,
    path: []u8,

    fn deinit(self: *@This()) void {
        self.temporary.cleanup();
        self.allocator.free(self.path);
    }
};

fn createNativeUpgradeConfigFixture(allocator: std.mem.Allocator, port: u16) !NativeUpgradeConfigFixture {
    var temporary = std.testing.tmpDir(.{});
    errdefer temporary.cleanup();

    const path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/upgrade.toml", .{temporary.sub_path});
    errdefer allocator.free(path);

    var text_buffer: [96]u8 = undefined;
    const text = try std.fmt.bufPrint(&text_buffer, "[node]\nid=1\n[listen]\nhost=\"127.0.0.1\"\nirc={d}\n", .{port});
    try temporary.dir.writeFile(std.testing.io, .{ .sub_path = "upgrade.toml", .data = text });

    return .{ .temporary = temporary, .allocator = allocator, .path = path };
}

test "Windows UPGRADE with replay-backed TLS reaches candidate preflight without consuming history" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var config_fixture: ?NativeUpgradeConfigFixture = null;
    defer if (config_fixture) |*fixture| fixture.deinit();
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_enable_resumption = true,
        .tls_early_data_max_size = 4096,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.config.port = try server.boundPort();
    config_fixture = try createNativeUpgradeConfigFixture(allocator, server.config.port);

    const Hooks = struct {
        fn begin(ctx: *anyopaque, _: []const u8) anyerror!void {
            const started: *bool = @ptrCast(@alignCast(ctx));
            started.* = true;
            return error.TestCandidateBegin;
        }
        fn transferAndCommit(_: *anyopaque, _: NativeUpgradeSnapshot) anyerror!noreturn {
            return error.TestUnexpectedResult;
        }
        fn abort(_: *anyopaque) void {}
    };
    var candidate_started = false;
    server.config.native_upgrade_hooks = .{
        .ctx = &candidate_started,
        .begin = Hooks.begin,
        .transferAndCommit = Hooks.transferAndCommit,
        .abort = Hooks.abort,
    };
    server.config.exe_path = "unused-native-test-image";
    server.config.config_path = config_fixture.?.path;
    server.config.windows_helix_source_digest = @splat(0x44);
    server.config.windows_helix_explicit_node_secret = true;
    server.config.windows_helix_explicit_cloak_secret = true;
    server.windows_helix_source_valid.store(true, .release);

    const binder: [32]u8 = @splat(0x57);
    try std.testing.expect(server.tls_replay_guard.checkAndRecord(&binder));
    const ticket_key_before = server.tls_ticket_key;
    try std.testing.expectError(error.TestCandidateBegin, server.performUpgrade(.signal));
    try std.testing.expect(candidate_started);
    try std.testing.expectEqual(ticket_key_before, server.tls_ticket_key);
    try std.testing.expect(!server.tls_replay_guard.checkAndRecord(&binder));

    // TLS 1.2 consumes the same guard for single-use RFC 5077 tickets even
    // when TLS 1.3 early data is disabled. Preserve that replay barrier too.
    server.config.tls_early_data_max_size = 0;
    server.config.tls12_cert_chain = &.{"fixture-der"};
    candidate_started = false;
    try std.testing.expectError(error.TestCandidateBegin, server.performUpgrade(.signal));
    try std.testing.expect(candidate_started);
    try std.testing.expectEqual(ticket_key_before, server.tls_ticket_key);
    try std.testing.expect(!server.tls_replay_guard.checkAndRecord(&binder));
}

test "Windows rollover smoke marker is strict and source-PID bound" {
    try std.testing.expectEqual(WindowsRolloverSmokeMode.fail, parseWindowsRolloverSmokeMarker("123 fail", 123).?);
    try std.testing.expectEqual(WindowsRolloverSmokeMode.pass, parseWindowsRolloverSmokeMarker("123 pass\r\n", 123).?);
    try std.testing.expect(parseWindowsRolloverSmokeMarker("123 fail", 124) == null);
    try std.testing.expect(parseWindowsRolloverSmokeMarker("0123 fail", 123) == null);
    try std.testing.expect(parseWindowsRolloverSmokeMarker("+123 fail", 123) == null);
    try std.testing.expect(parseWindowsRolloverSmokeMarker("123  fail", 123) == null);
    try std.testing.expect(parseWindowsRolloverSmokeMarker("123 pass extra", 123) == null);
    try std.testing.expect(parseWindowsRolloverSmokeMarker("123 pass\n\n", 123) == null);
    try std.testing.expect(parseWindowsRolloverSmokeMarker("4294967296 pass", 123) == null);
}

test "Windows descriptor rollover defers once and backs off without replacing operator requests" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = &server.reactors[0];

    try std.testing.expect(!server.maybeDeferWindowsDescriptorRollover(1_000, false, false));
    try std.testing.expect(server.maybeDeferWindowsDescriptorRollover(1_000, true, false));
    try std.testing.expect(std.meta.activeTag(server.reactors[0].deferred_upgrade.?) == .windows_descriptor_rollover);
    try std.testing.expect(!server.maybeDeferWindowsDescriptorRollover(1_001, true, true));
    server.deferUpgrade(.signal);
    try std.testing.expect(std.meta.activeTag(server.reactors[0].deferred_upgrade.?) == .signal);
    try std.testing.expectEqual(@as(usize, 1), server.windows_manual_upgrade_pending);
    server.discardDeferredUpgrade(&server.reactors[0]);
    try std.testing.expectEqual(@as(usize, 0), server.windows_manual_upgrade_pending);
    try std.testing.expect(!server.maybeDeferWindowsDescriptorRollover(60_999, true, false));
    try std.testing.expect(server.maybeDeferWindowsDescriptorRollover(61_000, false, true));
    server.discardDeferredUpgrade(&server.reactors[0]);
    server.noteWindowsDescriptorRolloverAttempt(62_000); // failed candidate
    try std.testing.expect(!server.maybeDeferWindowsDescriptorRollover(121_999, true, true));
    try std.testing.expect(server.maybeDeferWindowsDescriptorRollover(122_000, true, true));
    server.discardDeferredUpgrade(&server.reactors[0]);
    server.windows_helix_upgrade_claimed.store(true, .release);
    try std.testing.expect(!server.maybeDeferWindowsDescriptorRollover(182_000, true, true));
    server.windows_helix_upgrade_claimed.store(false, .release);
    server.deferUpgrade(.signal);
    try std.testing.expect(!server.maybeDeferWindowsDescriptorRollover(182_000, true, true));
    try std.testing.expect(std.meta.activeTag(server.reactors[0].deferred_upgrade.?) == .signal);
    server.discardDeferredUpgrade(&server.reactors[0]);
    server_mod.current_reactor = null;
    try std.testing.expect(!server.maybeDeferWindowsDescriptorRollover(182_000, true, true));
    try std.testing.expect(server.reactors[0].deferred_upgrade == null);
    try std.testing.expectEqualStrings("Windows descriptor rollover", server.deferredUpgradeActor(.windows_descriptor_rollover));
    try std.testing.expectEqualStrings("SIGUSR2", server.deferredUpgradeActor(.signal));
}

test "Windows rollover yields to signal and target UPGRADE on another reactor" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var config_fixture: ?NativeUpgradeConfigFixture = null;
    defer if (config_fixture) |*fixture| fixture.deinit();
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.config.port = try server.boundPort();
    config_fixture = try createNativeUpgradeConfigFixture(allocator, server.config.port);
    defer server_mod.current_reactor = null;
    try std.testing.expectEqual(@as(usize, 2), server.reactors.len);

    const Hooks = struct {
        const State = struct {
            server: *Server,
            manual_started: usize = 0,
            pinned_started: usize = 0,
            in_flight_refused: usize = 0,
        };
        fn beginPath(raw: *anyopaque, _: []const u8) anyerror!void {
            const state: *State = @ptrCast(@alignCast(raw));
            state.manual_started += 1;
            // The owning reactor has removed its slot, but its manual claim
            // must still block maintenance on reactor 0 until this returns.
            try std.testing.expectEqual(@as(usize, 1), state.server.windows_manual_upgrade_pending);
            try std.testing.expectError(error.OperatorUpgradePending, state.server.performUpgrade(.windows_descriptor_rollover));
            state.in_flight_refused += 1;
            return error.TestManualBegin;
        }
        fn beginPinned(raw: *anyopaque) anyerror!void {
            const state: *State = @ptrCast(@alignCast(raw));
            state.pinned_started += 1;
            return error.TestUnexpectedPinnedBegin;
        }
        fn transferAndCommit(_: *anyopaque, _: NativeUpgradeSnapshot) anyerror!noreturn {
            return error.TestUnexpectedResult;
        }
        fn abort(_: *anyopaque) void {}
    };
    var state = Hooks.State{ .server = server };
    server.config.native_upgrade_hooks = .{
        .ctx = &state,
        .begin = Hooks.beginPath,
        .beginSameImage = Hooks.beginPinned,
        .transferAndCommit = Hooks.transferAndCommit,
        .abort = Hooks.abort,
    };
    server.config.exe_path = "unused-native-test-image";
    server.config.config_path = config_fixture.?.path;
    server.config.windows_helix_source_digest = @splat(0x44);
    server.config.windows_helix_explicit_node_secret = true;
    server.config.windows_helix_explicit_cloak_secret = true;
    server.windows_helix_source_valid.store(true, .release);

    for (0..2) |kind| {
        server_mod.current_reactor = &server.reactors[1];
        if (kind == 0) {
            server.deferUpgrade(.signal);
        } else {
            const executable = try allocator.dupeSentinel(u8, "unused-operator-target", 0);
            server.deferUpgrade(.{ .client_target = .{ .id = client_model.ClientId.invalid, .executable = executable } });
        }
        try std.testing.expectEqual(@as(usize, 1), server.windows_manual_upgrade_pending);
        server_mod.current_reactor = &server.reactors[0];
        try std.testing.expect(!server.maybeDeferWindowsDescriptorRollover(@as(i64, @intCast(1_000 + kind * 61_000)), true, true));
        try std.testing.expect(server.reactors[0].deferred_upgrade == null);
        try std.testing.expectError(error.OperatorUpgradePending, server.performUpgrade(.windows_descriptor_rollover));
        try std.testing.expectEqual(@as(usize, 0), state.pinned_started);

        server_mod.current_reactor = &server.reactors[1];
        server.runDeferredUpgrade();
        try std.testing.expectEqual(kind + 1, state.manual_started);
        try std.testing.expectEqual(kind + 1, state.in_flight_refused);
        try std.testing.expectEqual(@as(usize, 0), server.windows_manual_upgrade_pending);
        try std.testing.expect(server.reactors[1].deferred_upgrade == null);
        server_mod.current_reactor = &server.reactors[0];
        try std.testing.expect(server.maybeDeferWindowsDescriptorRollover(@as(i64, @intCast(1_000 + kind * 61_000)), true, true));
        server.discardDeferredUpgrade(&server.reactors[0]);
    }
    try std.testing.expectEqual(@as(usize, 0), state.pinned_started);
}

test "Windows descriptor rollover requires pinned-image launch hook" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var config_fixture: ?NativeUpgradeConfigFixture = null;
    defer if (config_fixture) |*fixture| fixture.deinit();
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.config.port = try server.boundPort();
    config_fixture = try createNativeUpgradeConfigFixture(allocator, server.config.port);

    const Hooks = struct {
        const Counts = struct { path: usize = 0, pinned: usize = 0 };
        fn beginPath(ctx: *anyopaque, _: []const u8) anyerror!void {
            const counts: *Counts = @ptrCast(@alignCast(ctx));
            counts.path += 1;
            return error.TestPathBegin;
        }
        fn beginPinned(ctx: *anyopaque) anyerror!void {
            const counts: *Counts = @ptrCast(@alignCast(ctx));
            counts.pinned += 1;
            return error.TestPinnedBegin;
        }
        fn transferAndCommit(_: *anyopaque, _: NativeUpgradeSnapshot) anyerror!noreturn {
            return error.TestUnexpectedResult;
        }
        fn abort(_: *anyopaque) void {}
    };
    var counts = Hooks.Counts{};
    server.config.native_upgrade_hooks = .{
        .ctx = &counts,
        .begin = Hooks.beginPath,
        .beginSameImage = Hooks.beginPinned,
        .transferAndCommit = Hooks.transferAndCommit,
        .abort = Hooks.abort,
    };
    server.config.exe_path = "unused-native-test-image";
    server.config.config_path = config_fixture.?.path;
    server.config.windows_helix_source_digest = @splat(0x44);
    server.config.windows_helix_explicit_node_secret = true;
    server.config.windows_helix_explicit_cloak_secret = true;
    server.windows_helix_source_valid.store(true, .release);
    try std.testing.expectError(error.TestPinnedBegin, server.performUpgrade(.windows_descriptor_rollover));
    try std.testing.expectEqual(@as(usize, 0), counts.path);
    try std.testing.expectEqual(@as(usize, 1), counts.pinned);
    try std.testing.expect(!server.windows_helix_upgrade_claimed.load(.acquire));
    server.config.native_upgrade_hooks.?.beginSameImage = null;
    try std.testing.expectError(error.NativeUpgradeUnavailable, server.performUpgrade(.windows_descriptor_rollover));
    try std.testing.expectEqual(@as(usize, 0), counts.path);
    try std.testing.expectEqual(@as(usize, 1), counts.pinned);
}

test "Linux maintenance never defers a Windows descriptor rollover" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(!server.maybeDeferWindowsDescriptorRollover(1_000, true, true));
    try std.testing.expect(server.reactors[0].deferred_upgrade == null);
}

test "Windows history HTTPS stages old TLS material long OCSP and mandatory HXRG" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const native_history = @import("../helix/native_windows_history.zig");
    const allocator = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const cert = try mintRehashTlsLeaf(&cert_buf, 0x95, "history-replay.test");
    const chain = [_][]const u8{cert.der};
    var renewed_cert_buf: [1024]u8 = undefined;
    const renewed_cert = try mintRehashTlsLeaf(&renewed_cert_buf, 0x96, "history-replay.test");
    const renewed_chain = [_][]const u8{renewed_cert.der};
    const long_staple: [2048]u8 = @splat(0x5a);
    const config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .tls_cert_chain = &chain,
        .tls_signing_key = cert.kp,
        .tls_enable_resumption = true,
        .tls_early_data_max_size = 4096,
        .crypto_io = std.testing.io,
    };

    const source = try allocator.create(Server);
    defer allocator.destroy(source);
    source.initInPlace(allocator, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer source.deinit();
    source.tls_ticket_key = @splat(0x21);
    var history_config = source.tls13Config(false);
    history_config.ocsp_staple = &long_staple;
    _ = source.openHistoryHttps("127.0.0.1", 0, history_config) catch |err| switch (err) {
        error.SocketUnavailable, error.BindFailed, error.ListenFailed => return error.SkipZigTest,
        else => return err,
    };
    const history_key = source.history_https.?.tls_config.ticket_key.?;
    const history_clock = source.history_https.?.tls_config.now_unix_seconds.?;
    // Model a later ACME renewal: the current Server generation is B while
    // the independent history listener is still pinned to A and its staple.
    source.config.tls_cert_chain = &renewed_chain;
    source.config.tls_signing_key = renewed_cert.kp;
    source.rotateTicketKey();
    try std.testing.expectEqualSlices(u8, cert.der, source.history_https.?.tls_config.cert_chain[0]);
    try std.testing.expectEqualSlices(u8, renewed_cert.der, source.config.tls_cert_chain[0]);
    try std.testing.expect(!std.mem.eql(u8, &history_key, &source.tls_ticket_key));
    try std.testing.expect(source.historyTlsReplayCustodyValid(source.history_https.?.tls_config));

    const tag16: [16]u8 = @splat(0x16);
    const binder32: [32]u8 = @splat(0x32);
    const binder48: [48]u8 = @splat(0x48);
    try std.testing.expect(source.tls_replay_guard.checkAndRecord(&tag16));
    try std.testing.expect(source.tls_replay_guard.checkAndRecord(&binder32));
    try std.testing.expect(source.tls_replay_guard.checkAndRecord(&binder48));

    const token = try source.history_https.?.requestPause(1);
    try source.history_https.?.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    defer source.history_https.?.resumePaused(token) catch {};
    const carry = try source.history_https.?.capturePaused(token);
    const process = @intFromPtr(std.os.windows.GetCurrentProcess());
    const pid = std.os.windows.GetCurrentProcessId();
    var prepared = try native_history.prepareSource(.{ .owner = &source.history_https.?, .carry = &carry, .pause_token = token }, process, pid);
    defer prepared.deinit();
    var received = (try native_history.receive(&prepared.body, pid)) orelse return error.TestUnexpectedResult;
    defer received.deinit();
    const history_material_wire = try native_windows_history_material.encodeSnapshot(allocator, source.history_https.?.tls_config);
    defer native_windows_history_material.freeEncoded(allocator, history_material_wire);
    try native_windows_history_material.validateCheckpoint(history_material_wire);
    var history_material = try native_windows_history_material.decodeOwned(allocator, history_material_wire);
    defer history_material.deinit();

    const candidate = try allocator.create(Server);
    defer allocator.destroy(candidate);
    var renewed_config = config;
    renewed_config.tls_cert_chain = &renewed_chain;
    renewed_config.tls_signing_key = renewed_cert.kp;
    candidate.initInPlace(allocator, renewed_config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer candidate.deinit();
    candidate.tls_ticket_key = @splat(0x99);
    const stable_guard = @intFromPtr(&candidate.tls_replay_guard);
    const candidate_base = candidate.tls13Config(false);
    const without_history_material = try received.tlsConfig(candidate_base, &candidate.tls_replay_guard);
    try std.testing.expectError(error.ConfigMismatch, received.carry.validate(false, without_history_material));
    const restored = try received.tlsConfig(history_material.tlsConfig(candidate_base), &candidate.tls_replay_guard);
    try std.testing.expectEqualSlices(u8, cert.der, restored.cert_chain[0]);
    try std.testing.expectEqualSlices(u8, &long_staple, restored.ocsp_staple);
    try std.testing.expectEqualSlices(u8, &history_key, &restored.ticket_key.?);
    try std.testing.expectEqual(history_clock, restored.now_unix_seconds.?);
    try std.testing.expectEqual(@as(u32, 4096), restored.max_early_data_size);
    try std.testing.expect(restored.replay_guard == &candidate.tls_replay_guard);
    try std.testing.expect(!std.mem.eql(u8, &candidate.tls_ticket_key, &restored.ticket_key.?));
    try std.testing.expectEqual(carry.tls_digest, try history_http.tlsConfigDigest(restored));

    var foreign_guard = tls_resumption.ReplayGuard{};
    var wrong_guard = restored;
    wrong_guard.replay_guard = &foreign_guard;
    try std.testing.expectError(error.InvalidInheritedHandoff, candidate.stageWindowsInheritedHistory(&received.transfer, &received.carry, wrong_guard, std.testing.io));
    try std.testing.expect(!received.transfer.consumed);

    // A resumed ticket or early-data binder in history HTTPS must hit the same
    // server guard after its socket and pinned TLS policy are staged.
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    const wire = try Server.sealTlsReplayUpgradeCheckpoint(allocator, &source.tls_replay_guard, &pieces);
    defer {
        std.crypto.secureZero(u8, wire);
        allocator.free(wire);
    }
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageTlsReplayUpgradeCheckpoint(allocator, true, &.{}));
    var field = [_]helix_capsule.Field{.{ .ordinal = 1, .bytes = wire }};
    var cap = helix_capsule.make(.mesh_checkpoint, &field);
    cap.header.min_supported = 2;
    var replacement = (try Server.stageTlsReplayUpgradeCheckpoint(allocator, true, &.{cap})) orelse return error.TestUnexpectedResult;
    defer replacement.deinit();
    try candidate.stageWindowsInheritedHistory(&received.transfer, &received.carry, restored, std.testing.io);
    try std.testing.expect(received.transfer.consumed);
    try std.testing.expect(candidate.history_https.?.tls_config.replay_guard == &candidate.tls_replay_guard);
    replacement.install(&candidate.tls_replay_guard);
    try std.testing.expectEqual(stable_guard, @intFromPtr(&candidate.tls_replay_guard));
    try std.testing.expect(!candidate.tls_replay_guard.checkAndRecord(&tag16));
    try std.testing.expect(!candidate.tls_replay_guard.checkAndRecord(&binder32));
    try std.testing.expect(!candidate.tls_replay_guard.checkAndRecord(&binder48));
}

test "Windows Helix admission checkpoints match the carried physical clients" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .max_clients = 2,
        .throttle_connects = 5,
        .max_clones_per_ip_net = 6,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try server.reactors[0].clients.alloc(ConnState.init(-1));
    defer _ = server.reactors[0].clients.free(id);
    const conn = server.reactors[0].clients.get(id).?;
    conn.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 7 } };
    conn.throttle_counted = true;
    const hash = server.meshCloneHash(conn).?;
    conn.mesh_clone_counted = true;
    conn.mesh_clone_hash = hash;

    var detector = clone_detect_mod.CloneDetector.init(allocator, server.conn_throttle.?.params);
    defer detector.deinit();
    try std.testing.expectEqual(clone_detect_mod.Decision.allow, try detector.classifyConnect(100, "203.0.113.7"));
    var clones = mesh_clones_mod.MeshClones.init(allocator);
    defer clones.deinit();
    try std.testing.expectEqual(@as(u32, 1), try clones.addLocal(hash));
    try server.validateInheritedAdmissionRelation(&detector, &clones);

    try std.testing.expect(detector.disconnect("203.0.113.7"));
    try std.testing.expectError(error.InvalidAdmissionRelation, server.validateInheritedAdmissionRelation(&detector, &clones));
    try std.testing.expectEqual(clone_detect_mod.Decision.allow, try detector.classifyConnect(101, "203.0.113.7"));
    try std.testing.expectEqual(@as(u32, 0), clones.removeLocal(hash));
    try std.testing.expectError(error.InvalidAdmissionRelation, server.validateInheritedAdmissionRelation(&detector, &clones));
}

test "shared full server: OpenBSD native Helix stages live clients until COMMIT and preserves ABORT peers" {
    if (comptime builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store_allocator = std.testing.FailingAllocator.init(allocator, .{});
    var store = try services_mod.OroStore.open(store_allocator.allocator(), std.testing.io, tmp.dir, "native-history.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    const predecessor = try createTestServer(allocator, .{
        .host = "::",
        .port = 0,
        .max_clients = 8,
        .ws_enabled = true,
        .ws_allow_plain = true,
        .ws_port = 0,
        .num_shards = 2,
        .account_services = &services,
        .crypto_io = std.testing.io,
    });
    defer allocator.destroy(predecessor);
    var predecessor_deinited = false;
    defer if (!predecessor_deinited) predecessor.deinit();
    var run = std.atomic.Value(bool).init(true);
    var thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ predecessor, &run });
    var running = true;
    defer if (running) stopThreadedServer(predecessor, &run, thread);
    const port = try predecessor.boundPort();
    const fd4 = try connectNativeLoopbackForTest(.ipv4, port);
    defer closeFd(fd4);
    const fd6 = try connectNativeLoopbackForTest(.ipv6, port);
    defer closeFd(fd6);
    var v4 = LiveClient{ .fd = fd4 };
    var v6 = LiveClient{ .fd = fd6 };
    try writeAllFd(fd4, "NICK Four\r\nUSER four 0 * :Four\r\nJOIN #native-helix\r\n");
    try recvUntil(&v4, " 366 Four #native-helix ", 200);
    try writeAllFd(fd6, "NICK Six\r\nUSER six 0 * :Six\r\nJOIN #native-helix\r\n");
    try recvUntil(&v6, " 366 Six #native-helix ", 200);
    v6.reset();
    try writeAllFd(fd4, "PRIVMSG #native-helix :before-native-upgrade\r\n");
    try recvUntil(&v6, "PRIVMSG #native-helix :before-native-upgrade", 200);
    // A second live channel is appended after the first, while canonical
    // iteration orders it first. The readonly candidate cannot repair this
    // ordinary append-order difference in the predecessor's WAL.
    try writeAllFd(fd4, "JOIN #aaa-native-history\r\n");
    try recvUntil(&v4, " 366 Four #aaa-native-history ", 200);
    try writeAllFd(fd6, "JOIN #aaa-native-history\r\n");
    try recvUntil(&v6, " 366 Six #aaa-native-history ", 200);
    try writeAllFd(fd4, "PRIVMSG #aaa-native-history :accepted-durable-history\r\n");
    try recvUntil(&v6, "PRIVMSG #aaa-native-history :accepted-durable-history", 200);
    stopThreadedServer(predecessor, &run, thread);
    running = false;
    for (predecessor.reactors) |*r| {
        server_mod.current_reactor = r;
        try predecessor.quiesceOwnedSocketIo();
    }
    // Exercise the production refusal/unwind before any capsule or native
    // transfer. Only the storage allocator fails; live accepted history and
    // the prior published durable generation must remain usable.
    const meta_before = try allocator.dupe(u8, store.get(.history, "meta").?);
    defer allocator.free(meta_before);
    const wal_offset_before = store.wal_offset;
    const history_before = try predecessor.history.encodeCheckpoint(allocator);
    defer allocator.free(history_before);
    const history_count_before = predecessor.history.totalStoredCount();
    try std.testing.expect(history_count_before >= 2);
    server_mod.current_reactor = &predecessor.reactors[0];
    store_allocator.fail_index = store_allocator.alloc_index;
    const refused = predecessor.performUpgradeAfterCompatibleTarget(.signal, -1, "/unused-native-test-image");
    store_allocator.fail_index = std.math.maxInt(usize);
    try std.testing.expectError(error.OutOfMemory, refused);
    try std.testing.expect(store_allocator.has_induced_failure);
    try std.testing.expectEqualSlices(u8, meta_before, store.get(.history, "meta").?);
    try std.testing.expectEqual(wal_offset_before, store.wal_offset);
    const history_after_refusal = try predecessor.history.encodeCheckpoint(allocator);
    defer allocator.free(history_after_refusal);
    try std.testing.expectEqualSlices(u8, history_before, history_after_refusal);
    try std.testing.expectEqual(no_quiesce_shard, predecessor.upgrade_quiesce_shard.load(.acquire));

    // Refusal resumed its coordinator as production requires. Re-enter each
    // owner safe point before this stopped-worker fixture seals a candidate.
    for (predecessor.reactors) |*r| {
        server_mod.current_reactor = r;
        try predecessor.quiesceOwnedSocketIo();
    }
    predecessor.world.lockWrite();
    const synchronized = predecessor.prepareNativeDurableHistoryUpgradeBoundary();
    predecessor.world.unlockWrite();
    try synchronized;
    const original_rows = try predecessor.collectListenerManifest(allocator);
    defer allocator.free(original_rows);

    const Barrier = struct {
        candidate: *Server,
        abort: bool,
        calls: usize = 0,
        wal_dir: std.Io.Dir,
        wal_before: []const u8,
        fn expectWalUnchanged(self: *const @This()) !void {
            const bytes = try self.wal_dir.readFileAlloc(std.testing.io, "native-history.wal", std.testing.allocator, .unlimited);
            defer std.testing.allocator.free(bytes);
            try std.testing.expectEqualSlices(u8, self.wal_before, bytes);
        }
        fn ready(ctx: *anyopaque) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            try std.testing.expect(!self.candidate.inheritedStateConsumedBeforeServices());
            const candidate_store = self.candidate.account_services.?.store;
            try std.testing.expect(candidate_store.isReadOnly());
            try std.testing.expectEqual(@as(usize, 0), candidate_store.changeCount());
            try self.expectWalUnchanged();
            try std.testing.expectEqual(@as(usize, 2), self.candidate.reactors.len);
            for (self.candidate.reactors) |*r| {
                // Canonical copied fds below deliberately select both modulo
                // owners; kernel REUSEPORT distribution is not assumed.
                try std.testing.expectEqual(@as(usize, 1), r.clients.len());
                try std.testing.expect(r.acceptsQuiesced());
                for (r.clients.slots.items) |slot| if (slot.occupied) {
                    try std.testing.expect(!slot.value.recv_armed and !slot.value.send_armed);
                };
            }
            if (self.abort) return error.NativeCandidateAborted;
        }
    };

    for ([_]bool{ true, false }) |abort| {
        const rows = try allocator.dupe(ListenerDescriptor, original_rows);
        defer allocator.free(rows);
        var duplicated: usize = 0;
        var listeners_transferred = false;
        defer if (!listeners_transferred) for (rows[0..duplicated]) |row| os_runtime.close(row.fd);
        for (rows) |*row| {
            row.fd = try os_runtime.duplicate(row.fd);
            duplicated += 1;
        }
        const wal_before_adopt = try tmp.dir.readFileAlloc(std.testing.io, "native-history.wal", allocator, .unlimited);
        defer allocator.free(wal_before_adopt);
        var readonly_store = try services_mod.OroStore.openReadOnlyWithConfig(allocator, std.testing.io, tmp.dir, "native-history.wal", .{});
        defer readonly_store.deinit();
        var readonly_services = services_mod.Services.init(&readonly_store, null);
        var cfg = predecessor.config;
        cfg.account_services = &readonly_services;
        cfg.native_listener_manifest = rows;
        // No descriptor may be silently dropped or replaced by a fresh bind.
        var missing = cfg;
        missing.native_listener_manifest = rows[0 .. rows.len - 1];
        try std.testing.expectError(error.InvalidInheritedListener, createTestServer(allocator, missing));
        var invalid = try allocator.dupe(ListenerDescriptor, rows);
        defer allocator.free(invalid);
        invalid[1].kind = invalid[0].kind;
        invalid[1].family = invalid[0].family;
        var duplicate_key = cfg;
        duplicate_key.native_listener_manifest = invalid;
        try std.testing.expectError(error.InvalidInheritedListener, createTestServer(allocator, duplicate_key));
        for (rows) |row| try std.testing.expect(os_runtime.fdValid(row.fd));
        const candidate = try createTestServer(allocator, cfg);
        listeners_transferred = true;
        defer allocator.destroy(candidate);
        defer candidate.deinit();
        const adopted_rows = try candidate.collectListenerManifest(allocator);
        defer allocator.free(adopted_rows);
        try std.testing.expectEqualSlices(ListenerDescriptor, rows, adopted_rows);

        // Duplicate accepted sockets as SCM_RIGHTS does. For this one-process
        // fixture seal their canonical copied numbers while retaining the
        // serving predecessor's original descriptor and socket authority.
        const Saved = struct { conn: *ConnState, original: linux.fd_t };
        var saved: [2]Saved = undefined;
        var copied_fds: [2]linux.fd_t = undefined;
        var count: usize = 0;
        var restored = false;
        var state_transferred = false;
        defer {
            if (!restored) for (saved[0..count]) |s| {
                s.conn.fd = s.original;
            };
            if (!state_transferred) for (copied_fds[0..count]) |fd| os_runtime.close(fd);
        }
        var minimum: i32 = 0;
        for (rows) |row| minimum = @max(minimum, row.fd);
        for (predecessor.reactors) |*r| for (r.clients.slots.items) |slot| {
            if (slot.occupied) minimum = @max(minimum, slot.value.fd);
        };
        minimum = (minimum + 32) & ~@as(i32, 1);
        for (predecessor.reactors) |*r| for (r.clients.slots.items) |*slot| {
            if (!slot.occupied) continue;
            try std.testing.expect(count < saved.len);
            const rc = posix.system.fcntl(slot.value.fd, posix.F.DUPFD, minimum + @as(i32, @intCast(count)));
            if (posix.errno(rc) != .SUCCESS) return error.Unexpected;
            const copy: linux.fd_t = @intCast(rc);
            saved[count] = .{ .conn = &slot.value, .original = slot.value.fd };
            copied_fds[count] = copy;
            slot.value.fd = copy;
            count += 1;
        };
        try std.testing.expectEqual(@as(usize, 2), count);
        var blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (blobs.items) |blob| allocator.free(blob);
            blobs.deinit(allocator);
        }
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(allocator);
        try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
        _ = predecessor.sealSessionRegistry(&pieces, &blobs) orelse return error.TestUnexpectedResult;
        var carried: [2]linux.fd_t = undefined;
        var carried_count: usize = 0;
        var counts = Server.SealCounts{};
        for (predecessor.reactors) |*r| predecessor.sealShardClients(r, &pieces, &blobs, &carried, &carried_count, &counts);
        try std.testing.expectEqual(@as(usize, 2), counts.clients);
        try std.testing.expect(!counts.fd_prepare_failed);
        for (saved[0..count]) |s| s.conn.fd = s.original;
        restored = true;
        for (carried[0..carried_count]) |fd| {
            const flags = posix.system.fcntl(fd, posix.F.GETFD, @as(i32, 0));
            try std.testing.expect(flags & posix.FD_CLOEXEC != 0);
        }
        // No source piece has kind handoff_manifest, so this test helper leaves
        // every header canonical and appends the mandatory manifest normally.
        const arena = try encodeUpgradeStreamWithWidenedHeaderForTest(allocator, pieces.items, .handoff_manifest);
        defer {
            std.crypto.secureZero(u8, arena);
            allocator.free(arena);
        }
        var barrier = Barrier{ .candidate = candidate, .abort = abort, .wal_dir = tmp.dir, .wal_before = wal_before_adopt };
        candidate.config.native_arena_bytes = arena;
        candidate.config.native_adopt_barrier = .{ .ctx = &barrier, .readyAndAwaitCommit = Barrier.ready };
        candidate.config.inherited_state_fds = &copied_fds;
        candidate.config.inherited_state_fd_manifest_present = true;
        candidate.config.inherited_state_fd_manifest_valid = true;
        state_transferred = true;
        if (abort) {
            try std.testing.expectError(error.InvalidInheritedHandoff, candidate.adoptInheritedSessions());
            try std.testing.expectEqual(@as(usize, 1), barrier.calls);
            try std.testing.expect(readonly_store.isReadOnly());
            try barrier.expectWalUnchanged();
            try std.testing.expectEqual(@as(usize, 0), readonly_store.changeCount());
            for (candidate.reactors) |*r| try std.testing.expectEqual(@as(usize, 0), r.clients.len());
            try std.testing.expectEqual(@as(usize, 0), candidate.world.channelCount());
            for (copied_fds) |fd| try std.testing.expect(!os_runtime.fdValid(fd));
            // An aborted candidate closes its copies without shutdown of the
            // same socket OFDs still owned by the serving predecessor.
            // This fixture stopped and joined the original workers; a live
            // upgrade instead resumes them. Drain retained delivery before
            // releasing the old run's pool/fabric and starting a fresh run.
            for (predecessor.reactors) |*r| {
                server_mod.current_reactor = r;
                try predecessor.drainUpgradeFabric();
            }
            predecessor.world.lockWrite();
            const drained = predecessor.drainAllUpgradeFabricFixedPointLocked();
            predecessor.world.unlockWrite();
            _ = try drained;
            predecessor.pool.deinit();
            if (predecessor.fabric) |*fabric| fabric.deinit();
            predecessor.fabric = null;
            for (predecessor.reactors) |*r| {
                server_mod.current_reactor = r;
                predecessor.resumeOwnedSocketIo();
            }
            run.store(true, .release);
            thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ predecessor, &run });
            running = true;
            v4.reset();
            try writeAllFd(fd4, "PING :abort-preserved\r\n");
            try recvUntil(&v4, "PONG onyx.local :abort-preserved", 200);
            stopThreadedServer(predecessor, &run, thread);
            running = false;
            for (predecessor.reactors) |*r| {
                server_mod.current_reactor = r;
                try predecessor.quiesceOwnedSocketIo();
            }
        } else {
            try candidate.adoptInheritedSessions();
            try std.testing.expectEqual(@as(usize, 1), barrier.calls);
            try std.testing.expect(candidate.inheritedStateConsumedBeforeServices());
            try std.testing.expect(!readonly_store.isReadOnly());
            try std.testing.expectEqual(@as(usize, 0), readonly_store.changeCount());
            try std.testing.expectEqual(history_count_before, candidate.history.totalStoredCount());
            try barrier.expectWalUnchanged();
            predecessor.deinit();
            predecessor_deinited = true;
            server_mod.current_reactor = null;
            var next_run = std.atomic.Value(bool).init(true);
            const next_thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ candidate, &next_run });
            defer stopThreadedServer(candidate, &next_run, next_thread);
            v4.reset();
            v6.reset();
            try writeAllFd(fd6, "PING :commit-preserved\r\n");
            try recvUntil(&v6, "PONG onyx.local :commit-preserved", 200);
            try writeAllFd(fd4, "PRIVMSG #native-helix :after-native-commit\r\n");
            const message = "PRIVMSG #native-helix :after-native-commit";
            try recvUntil(&v6, message, 200);
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, v6.written(), message));
        }
        server_mod.current_reactor = null;
    }
}

test "shared full server: poisoned shard stops and joins every reactor with a terminal outcome" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    server_mod.current_reactor = null;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .max_clients = 8,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    try std.testing.expectEqual(@as(usize, 2), server.reactors.len);
    try std.testing.expect(server.runtimeFailure() == null);
    for (server.reactors) |r| try std.testing.expect(r.wake != null);

    var run = std.atomic.Value(bool).init(true);
    const Runner = struct {
        fn entry(s: *Server, flag: *std.atomic.Value(bool), done: *std.atomic.Value(bool)) void {
            s.runThreaded(flag);
            done.store(true, .release);
        }
    };
    var done = std.atomic.Value(bool).init(false);
    const thr = try std.Thread.spawn(.{}, Runner.entry, .{ server, &run, &done });
    defer stopThreadedServer(server, &run, thr);

    // Both real reactor threads must have armed and consumed a native wake
    // before poisoning just shard 1; shard 0 is healthy and can be asleep.
    const startup_deadline = platform.monotonicMillis() + 5_000;
    while (server.reactors[0].wake_count.load(.acquire) == 0 or
        server.reactors[1].wake_count.load(.acquire) == 0)
    {
        if (platform.monotonicMillis() >= startup_deadline) return error.TestTimeout;
        server.wakeAllReactors();
        os_runtime.sleepMillis(1);
    }
    server.reactor_poison_shard_for_test.store(1, .release);
    server.wakeAllReactors();
    const stop_deadline = platform.monotonicMillis() + 5_000;
    while (!done.load(.acquire)) {
        if (platform.monotonicMillis() >= stop_deadline) return error.TestTimeout;
        os_runtime.sleepMillis(1);
    }
    try std.testing.expect(!run.load(.acquire));
    try std.testing.expectEqual(error.BackendPoisoned, server.runtimeFailure().?);
    try std.testing.expectEqual(@as(usize, 0), server.pool.count());
    // Runtime shutdown preserves the slabs until backend teardown releases all
    // outstanding references; no fatal callback frees another shard's buffers.
    for (server.reactors) |r| try std.testing.expect(r.clients.slots.capacity >= 8);
}

test "threaded server: external wakeReactor drives the running reactor loop" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        if (server.rx().wake == null) return error.SkipZigTest; // eventfd unavailable
        const plain_port = try server.boundPort();

        var run = std.atomic.Value(bool).init(true);
        var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
        defer {
            run.store(false, .release);
            if (connectLoopback(plain_port)) |wfd| closeFd(wfd) else |_| {}
            thr.join();
        }

        // From this (foreign) thread, wake the reactor; the in-flight wake poll
        // completes, the loop runs, and onWakePoll bumps the counter.
        server.wakeReactor();
        var spins: usize = 0;
        while (server.rx().wake_count.load(.monotonic) == 0) : (spins += 1) {
            if (spins > 5_000_000) return error.TestUnexpectedResult;
            std.Thread.yield() catch {};
        }
        try std.testing.expect(server.rx().wake_count.load(.monotonic) >= 1);
    } else return error.SkipZigTest;
}

test "ring: poll op fires a completion when a watched eventfd becomes readable" {
    if (comptime builtin.os.tag == .linux) {
        var ring = RingCore.init(8, .{}) catch |err| {
            if (ringlane.isUnsupportedInitError(err)) return error.SkipZigTest;
            return err;
        };
        defer ring.deinit();

        const efd_rc = linux.eventfd(0, 0);
        if (posix.errno(efd_rc) != .SUCCESS) return error.SkipZigTest;
        const efd: linux.fd_t = @intCast(efd_rc);
        defer closeFd(efd);

        const tok = RingFdToken{ .slot = 7, .gen = 3 };
        try ring.submitPollAdd(tok, efd, linux.POLL.IN);

        // Make the eventfd readable, then reap: the poll completion must fire.
        var one: u64 = 1;
        _ = linux.write(efd, std.mem.asBytes(&one), @sizeOf(u64));

        const Sink = struct {
            got: bool = false,
            slot: u32 = 0,
            res: i32 = 0,
            pub fn onCompletion(self: *@This(), c: ringlane.Completion) void {
                switch (c) {
                    .poll => |e| {
                        self.got = true;
                        self.slot = e.token.slot;
                        self.res = e.res;
                    },
                    else => {},
                }
            }
        };
        var sink = Sink{};
        _ = try ring.submitAndWait(1);
        var cqes: [8]linux.io_uring_cqe = undefined;
        try ring.reapCompletions(&cqes, 0, &sink);

        try std.testing.expect(sink.got);
        try std.testing.expectEqual(@as(u32, 7), sink.slot);
        try std.testing.expect(sink.res >= 0); // poll res carries the ready mask
    } else return error.SkipZigTest;
}

test "ringlane optional-feature fallback classifies unsupported-operation errnos only" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    inline for (.{ linux.E.OPNOTSUPP, linux.E.INVAL, linux.E.NOSYS, linux.E.PERM, linux.E.ACCES }) |errno| {
        try std.testing.expect(LinuxServer.isOptionalIoUringUnsupportedResult(-@as(i32, @backingInt(errno))));
    }
    try std.testing.expect(!LinuxServer.isOptionalIoUringUnsupportedResult(0));
    try std.testing.expect(!LinuxServer.isOptionalIoUringUnsupportedResult(-@as(i32, @backingInt(linux.E.IO))));
    try std.testing.expect(!LinuxServer.isOptionalIoUringUnsupportedResult(-@as(i32, @backingInt(linux.E.PIPE))));
}

test "ringlane multishot recv copies into the connection and zero-copy send waits for notif" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .max_clients = 2,
        .features = .{
            .buf_ring = true,
            .multishot_recv = true,
            .send_zc = true,
        },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = &server.reactors[0];
    if (!server.rx().ring.hasProvidedGroup()) return error.SkipZigTest;
    try std.testing.expect(server.rx().ring.features.send_zc);
    try std.testing.expect(!server.rx().ring.features.fixed_files);
    try std.testing.expectEqual(@as(u32, 0), server.rx().ring.fixed_count);
    try std.testing.expect((server.rx().ring.inner.flags & linux.IORING_SETUP_DEFER_TASKRUN) == 0);
    try std.testing.expect((server.rx().ring.inner.flags & linux.IORING_SETUP_SINGLE_ISSUER) == 0);

    const listener = createListener("127.0.0.1", 0, 8) catch return error.SkipZigTest;
    defer closeListenerFd(listener);
    const port = socketPort(listener) catch return error.SkipZigTest;
    const client = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(client);
    const client_flags = linux.fcntl(client, posix.F.GETFL, 0);
    if (posix.errno(client_flags) == .SUCCESS) {
        _ = linux.fcntl(client, posix.F.SETFL, client_flags | posix.SOCK.NONBLOCK);
    }
    const accepted_rc = linux.accept4(listener, null, null, posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK);
    if (posix.errno(accepted_rc) != .SUCCESS) return error.SkipZigTest;
    const accepted: linux.fd_t = @intCast(accepted_rc);
    const enable: u32 = 1;
    _ = linux.setsockopt(accepted, posix.SOL.SOCKET, linux.SO.ZEROCOPY, std.mem.asBytes(&enable), @sizeOf(u32));

    const id = try server.reactors[0].clients.alloc(ConnState.init(accepted));
    const conn = server.reactors[0].clients.get(id) orelse return error.TestUnexpectedResult;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    try server.armRecv(conn);
    try std.testing.expect(conn.recv_armed);

    const inbound = "hi";
    const wrote = linux.write(client, inbound.ptr, inbound.len);
    if (posix.errno(wrote) != .SUCCESS or wrote != inbound.len) return error.TestUnexpectedResult;

    const Handler = struct {
        server: *Server,
        conn: *ConnState,
        expect: usize,
        held_after_bytes: bool = false,
        released: bool = false,
        pub fn onCompletion(self: *@This(), completion: ringlane.Completion) void {
            switch (completion) {
                .recv => |event| self.server.handleRecv(event) catch {},
                .send => |event| {
                    self.server.handleSend(event) catch {};
                    if (event.notif) {
                        self.released = !self.conn.send_armed and self.conn.send_len == 0 and self.conn.send_offset == 0;
                    } else if (self.conn.send_offset == self.expect) {
                        self.held_after_bytes = self.conn.send_armed;
                    }
                },
                else => {},
            }
        }
    };
    var handler = Handler{ .server = server, .conn = conn, .expect = 0 };
    var cqes: [8]linux.io_uring_cqe = undefined;
    var recv_spins: u8 = 0;
    while (conn.line_len < inbound.len and recv_spins < 8) : (recv_spins += 1) {
        _ = try server.rx().ring.submitAndWait(1);
        try server.rx().ring.reapCompletions(&cqes, 0, &handler);
    }
    try std.testing.expect(conn.recv_armed);
    try std.testing.expect(!conn.closing);
    try std.testing.expectEqual(@as(usize, inbound.len), conn.line_len);
    try std.testing.expectEqualSlices(u8, inbound, conn.line_buf[0..conn.line_len]);

    const outbound = "pong";
    @memcpy(conn.send_buf[0..outbound.len], outbound);
    conn.send_len = outbound.len;
    conn.send_offset = 0;
    handler.expect = outbound.len;
    try server.armSendIfNeeded(conn);
    try std.testing.expect(conn.send_armed);
    try std.testing.expectEqual(@as(usize, outbound.len), conn.send_submitted_len);

    var spins: u8 = 0;
    while ((!handler.held_after_bytes or !handler.released) and spins < 8) : (spins += 1) {
        _ = try server.rx().ring.submitAndWait(1);
        try server.rx().ring.reapCompletions(&cqes, 0, &handler);
    }
    try std.testing.expect(handler.held_after_bytes);
    try std.testing.expect(handler.released);
    try std.testing.expect(!conn.send_armed);
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_offset);

    var got: [8]u8 = @splat(0);
    var n: usize = 0;
    var reads: u8 = 0;
    while (reads < 8) : (reads += 1) {
        const rc = linux.read(client, got[0..].ptr, outbound.len);
        if (posix.errno(rc) == .SUCCESS) {
            n = rc;
            break;
        }
        if (posix.errno(rc) != .AGAIN) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
    try std.testing.expectEqual(outbound.len, n);
    try std.testing.expectEqualSlices(u8, outbound, got[0..outbound.len]);
}

test "ringlane kTLS-RX-capable TLS conn arms single-shot recv until the RX attach" {
    // Regression (0.11.4): a multishot recv armed across the TLS 1.3 Finished
    // boundary pre-consumed the client's first application record before
    // TLS_RX was attached, so the kernel desynced (EBADMSG) on every fresh
    // client that wrote immediately after the handshake.
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .max_clients = 2,
        .features = .{ .buf_ring = true, .multishot_recv = true },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = &server.reactors[0];
    if (!server.rx().ring.hasProvidedGroup() or !server.rx().ring.features.multishot_recv) return error.SkipZigTest;

    const plain = try sameIPTestSocketPair();
    defer closeFd(plain[1]);
    const tls_pair = try sameIPTestSocketPair();
    defer closeFd(tls_pair[1]);
    const tls_fixture = try DaemonOutputTestPair.createSuite(.tls13, 0x1301);
    defer tls_fixture.destroy();

    const plain_id = try server.rx().clients.alloc(ConnState.init(plain[0]));
    const plain_conn = server.rx().clients.get(plain_id).?;
    plain_conn.overflow_allocator = allocator;
    plain_conn.token = try tokenFromId(plain_id);
    const tls_id = try server.rx().clients.alloc(ConnState.init(tls_pair[0]));
    const tls_conn_state = server.rx().clients.get(tls_id).?;
    tls_conn_state.overflow_allocator = allocator;
    tls_conn_state.token = try tokenFromId(tls_id);
    tls_conn_state.tls = &tls_fixture.tls;
    tls_conn_state.is_tls = true;
    // Borrowed adapter: never let server teardown free the fixture's TlsConn.
    defer tls_conn_state.tls = null;

    server.config.tls_ktls_rx = true;
    // Control: a plaintext conn still uses provided-buffer multishot.
    try server.armRecv(plain_conn);
    try std.testing.expect(plain_conn.recv_armed and plain_conn.recv_multishot_armed);
    // A TLS conn that may attach kTLS RX must not have a multishot in flight.
    try server.armRecv(tls_conn_state);
    try std.testing.expect(tls_conn_state.recv_armed);
    try std.testing.expect(!tls_conn_state.recv_multishot_armed);
}

test "ringlane unsupported optional recv and SEND_ZC fall back without changing bytes" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .max_clients = 2,
        .features = .{ .buf_ring = true, .multishot_recv = true, .send_zc = true },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = &server.reactors[0];

    const listener = createListener("127.0.0.1", 0, 8) catch return error.SkipZigTest;
    defer closeListenerFd(listener);
    const client = connectLoopback(socketPort(listener) catch return error.SkipZigTest) catch return error.SkipZigTest;
    defer closeFd(client);
    const client_two = connectLoopback(socketPort(listener) catch return error.SkipZigTest) catch return error.SkipZigTest;
    defer closeFd(client_two);
    const client_flags = linux.fcntl(client, posix.F.GETFL, 0);
    if (posix.errno(client_flags) == .SUCCESS)
        _ = linux.fcntl(client, posix.F.SETFL, client_flags | posix.SOCK.NONBLOCK);
    const client_two_flags = linux.fcntl(client_two, posix.F.GETFL, 0);
    if (posix.errno(client_two_flags) == .SUCCESS)
        _ = linux.fcntl(client_two, posix.F.SETFL, client_two_flags | posix.SOCK.NONBLOCK);
    const accepted_rc = linux.accept4(listener, null, null, posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK);
    if (posix.errno(accepted_rc) != .SUCCESS) return error.SkipZigTest;
    const accepted: linux.fd_t = @intCast(accepted_rc);
    const accepted_two_rc = linux.accept4(listener, null, null, posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK);
    if (posix.errno(accepted_two_rc) != .SUCCESS) return error.SkipZigTest;
    const accepted_two: linux.fd_t = @intCast(accepted_two_rc);

    const id = try server.reactors[0].clients.alloc(ConnState.init(accepted));
    const conn = server.reactors[0].clients.get(id) orelse return error.TestUnexpectedResult;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    const id_two = try server.reactors[0].clients.alloc(ConnState.init(accepted_two));
    const conn_two = server.reactors[0].clients.get(id_two) orelse return error.TestUnexpectedResult;
    conn_two.overflow_allocator = allocator;
    conn_two.token = try tokenFromId(id_two);

    // Both requests were submitted before the first unsupported result disables
    // the feature for this ring. Their per-connection ownership must still let
    // each CQE enter fallback independently.
    server.rx().ring.features.multishot_recv = true;
    conn.recv_armed = true;
    conn.recv_multishot_armed = true;
    conn_two.recv_armed = true;
    conn_two.recv_multishot_armed = true;
    try server.handleRecv(.{
        .token = conn.token,
        .res = -@as(i32, @backingInt(linux.E.INVAL)),
        .more = false,
    });
    try std.testing.expect(!server.rx().ring.features.multishot_recv);
    try std.testing.expect(conn.recv_armed);
    try std.testing.expect(!conn.recv_multishot_armed);
    try std.testing.expect(!conn.closing);
    try server.handleRecv(.{
        .token = conn_two.token,
        .res = -@as(i32, @backingInt(linux.E.INVAL)),
        .more = false,
    });
    try std.testing.expect(conn_two.recv_armed);
    try std.testing.expect(!conn_two.recv_multishot_armed);
    try std.testing.expect(!conn_two.closing);

    const inbound = "PING :recv-a\r\n";
    const inbound_two = "PING :recv-b\r\n";
    const wrote_in = linux.write(client, inbound.ptr, inbound.len);
    if (posix.errno(wrote_in) != .SUCCESS or wrote_in != inbound.len) return error.TestUnexpectedResult;
    const wrote_in_two = linux.write(client_two, inbound_two.ptr, inbound_two.len);
    if (posix.errno(wrote_in_two) != .SUCCESS or wrote_in_two != inbound_two.len) return error.TestUnexpectedResult;

    const Handler = struct {
        server: *Server,
        err: ?anyerror = null,
        pub fn onCompletion(self: *@This(), completion: ringlane.Completion) void {
            switch (completion) {
                .recv => |event| self.server.handleRecv(event) catch |err| {
                    self.err = err;
                },
                .send => |event| self.server.handleSend(event) catch |err| {
                    self.err = err;
                },
                else => {},
            }
        }
    };
    var handler = Handler{ .server = server };
    var cqes: [8]linux.io_uring_cqe = undefined;
    server.rx().ring.features.send_zc = false;
    const pong = ":onyx.local PONG onyx.local :recv-a\r\n";
    const pong_two = ":onyx.local PONG onyx.local :recv-b\r\n";
    var response: [128]u8 = undefined;
    var response_two: [128]u8 = undefined;
    var response_len: usize = 0;
    var response_two_len: usize = 0;
    var spins: u8 = 0;
    while ((response_len < pong.len or response_two_len < pong_two.len) and spins < 32) : (spins += 1) {
        _ = try server.rx().ring.submitAndWait(1);
        try server.rx().ring.reapCompletions(&cqes, 0, &handler);
        if (handler.err) |err| return err;
        if (response_len < pong.len) {
            const read_rc = linux.read(client, response[response_len..].ptr, response.len - response_len);
            if (posix.errno(read_rc) == .SUCCESS) {
                if (read_rc == 0) return error.TestUnexpectedResult;
                response_len += read_rc;
            } else if (posix.errno(read_rc) != .AGAIN) return error.TestUnexpectedResult;
        }
        if (response_two_len < pong_two.len) {
            const read_rc = linux.read(client_two, response_two[response_two_len..].ptr, response_two.len - response_two_len);
            if (posix.errno(read_rc) == .SUCCESS) {
                if (read_rc == 0) return error.TestUnexpectedResult;
                response_two_len += read_rc;
            } else if (posix.errno(read_rc) != .AGAIN) return error.TestUnexpectedResult;
        }
    }
    try std.testing.expectEqual(pong.len, response_len);
    try std.testing.expectEqualSlices(u8, pong, response[0..response_len]);
    try std.testing.expectEqual(pong_two.len, response_two_len);
    try std.testing.expectEqualSlices(u8, pong_two, response_two[0..response_two_len]);
    try std.testing.expect(!conn.closing);
    try std.testing.expect(!conn_two.closing);
    try std.testing.expect(conn.recv_armed);
    try std.testing.expect(conn_two.recv_armed);
    try std.testing.expect(!conn.send_armed);
    try std.testing.expect(!conn_two.send_armed);

    // A retains its submitted range across the unsupported data CQE's MORE
    // notification; B proves its already-submitted SEND_ZC is still recognized
    // after A disabled the ring-wide feature.
    const outbound = "zero-copy-tail-a";
    const outbound_two = "zero-copy-tail-b";
    @memcpy(conn.send_buf[0..outbound.len], outbound);
    conn.send_len = outbound.len;
    conn.send_offset = 0;
    conn.send_submitted_len = outbound.len;
    conn.send_submitted_offset = 0;
    conn.send_armed = true;
    conn.send_zc_armed = true;
    server.rx().ring.features.send_zc = true;
    try server.handleSend(.{
        .token = conn.token,
        .res = -@as(i32, @backingInt(linux.E.ACCES)),
        .more = true,
        .notif = false,
    });
    try std.testing.expect(!server.rx().ring.features.send_zc);
    try std.testing.expect(conn.send_armed);
    try std.testing.expect(conn.send_zc_armed);
    try std.testing.expectEqual(@as(usize, 0), conn.send_offset);
    try std.testing.expectEqual(outbound.len, conn.send_submitted_len);
    try std.testing.expectEqualSlices(u8, outbound, conn.send_buf[0..conn.send_len]);

    @memcpy(conn_two.send_buf[0..outbound_two.len], outbound_two);
    conn_two.send_len = outbound_two.len;
    conn_two.send_offset = 0;
    conn_two.send_submitted_len = outbound_two.len;
    conn_two.send_submitted_offset = 0;
    conn_two.send_armed = true;
    conn_two.send_zc_armed = true;
    try server.handleSend(.{
        .token = conn_two.token,
        .res = -@as(i32, @backingInt(linux.E.INVAL)),
        .more = false,
        .notif = false,
    });
    try std.testing.expect(conn_two.send_armed);
    try std.testing.expect(!conn_two.send_zc_armed);
    try std.testing.expectEqual(@as(usize, 0), conn_two.send_offset);
    try std.testing.expectEqual(outbound_two.len, conn_two.send_submitted_len);

    // The SEND_ZC notification releases A's original buffer and triggers an
    // exact copy retry of the still-unaccepted tail.
    try server.handleSend(.{
        .token = conn.token,
        .res = 0,
        .more = false,
        .notif = true,
    });
    try std.testing.expect(!conn.send_zc_armed);
    try std.testing.expect(conn.send_armed);

    spins = 0;
    while ((conn.send_armed or conn_two.send_armed) and spins < 16) : (spins += 1) {
        _ = try server.rx().ring.submitAndWait(1);
        try server.rx().ring.reapCompletions(&cqes, 0, &handler);
        if (handler.err) |err| return err;
    }
    try std.testing.expect(!conn.send_armed);
    try std.testing.expect(!conn_two.send_armed);
    var received: [64]u8 = undefined;
    var received_two: [64]u8 = undefined;
    var received_len: usize = 0;
    var received_two_len: usize = 0;
    var reads: u8 = 0;
    while ((received_len < outbound.len or received_two_len < outbound_two.len) and reads < 16) : (reads += 1) {
        if (received_len < outbound.len) {
            const read_rc = linux.read(client, received[received_len..].ptr, received.len - received_len);
            if (posix.errno(read_rc) == .SUCCESS) {
                if (read_rc == 0) return error.TestUnexpectedResult;
                received_len += read_rc;
            } else if (posix.errno(read_rc) == .AGAIN) {
                std.Thread.yield() catch {};
            } else return error.TestUnexpectedResult;
        }
        if (received_two_len < outbound_two.len) {
            const read_two_rc = linux.read(client_two, received_two[received_two_len..].ptr, received_two.len - received_two_len);
            if (posix.errno(read_two_rc) == .SUCCESS) {
                if (read_two_rc == 0) return error.TestUnexpectedResult;
                received_two_len += read_two_rc;
            } else if (posix.errno(read_two_rc) == .AGAIN) {
                std.Thread.yield() catch {};
            } else return error.TestUnexpectedResult;
        }
    }
    try std.testing.expectEqual(outbound.len, received_len);
    try std.testing.expectEqualSlices(u8, outbound, received[0..received_len]);
    try std.testing.expectEqual(outbound_two.len, received_two_len);
    try std.testing.expectEqualSlices(u8, outbound_two, received_two[0..received_two_len]);

    // The synthetic unsupported CQE must have produced only one copy-send
    // submission. Give a duplicate completion a bounded chance to surface.
    var quiet_reads: u8 = 0;
    while (quiet_reads < 8) : (quiet_reads += 1) {
        const extra = linux.read(client, received[0..].ptr, received.len);
        if (posix.errno(extra) == .SUCCESS) return error.TestUnexpectedResult;
        if (posix.errno(extra) != .AGAIN) return error.TestUnexpectedResult;
        const extra_two = linux.read(client_two, received_two[0..].ptr, received_two.len);
        if (posix.errno(extra_two) == .SUCCESS) return error.TestUnexpectedResult;
        if (posix.errno(extra_two) != .AGAIN) return error.TestUnexpectedResult;
        std.Thread.yield() catch {};
    }
}

test "ringlane fallback-drain terminal cancel finalizes a closing client once" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .max_clients = 1,
        .features = .{ .buf_ring = true, .multishot_recv = true, .send_zc = false },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = &server.reactors[0];

    const listener = createListener("127.0.0.1", 0, 2) catch return error.SkipZigTest;
    defer closeListenerFd(listener);
    const client = connectLoopback(socketPort(listener) catch return error.SkipZigTest) catch return error.SkipZigTest;
    defer closeFd(client);
    const accepted_rc = linux.accept4(listener, null, null, posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK);
    if (posix.errno(accepted_rc) != .SUCCESS) return error.SkipZigTest;
    const accepted: linux.fd_t = @intCast(accepted_rc);
    const id = try server.reactors[0].clients.alloc(ConnState.init(accepted));
    const conn = server.reactors[0].clients.get(id) orelse return error.TestUnexpectedResult;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    server.noteClientAccepted(conn);
    try std.testing.expectEqual(@as(i64, 1), server.stats.connections_active.load(.acquire));

    // The optional-op CQE reports MORE, so its original request remains owned.
    conn.recv_armed = true;
    conn.recv_multishot_armed = true;
    server.rx().ring.features.multishot_recv = true;
    try server.handleRecv(.{
        .token = conn.token,
        .res = -@as(i32, @backingInt(linux.E.INVAL)),
        .more = true,
    });
    try std.testing.expect(conn.recv_armed);
    try std.testing.expect(conn.recv_multishot_fallback_drain);
    try std.testing.expect(!server.rx().ring.features.multishot_recv);

    // Closing cannot recycle inline state while that multishot request remains
    // kernel-owned. Its terminal cancellation must release and finalize once.
    try server.closeConn(conn.token, "test close during fallback drain");
    try std.testing.expect(conn.closing);
    try std.testing.expect(server.reactors[0].clients.get(id) != null);
    try server.handleRecv(.{
        .token = conn.token,
        .res = -@as(i32, @backingInt(linux.E.CANCELED)),
        .more = false,
    });
    try std.testing.expect(server.reactors[0].clients.get(id) == null);
    try std.testing.expectEqual(@as(i64, 0), server.stats.connections_active.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), server.stats.connections_total.load(.acquire));
}

test "threaded server: implicit-TLS client handshakes + registers over the wire" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const Ed25519 = std.crypto.sign.Ed25519;
        const tls_client = @import("../../crypto/tls_client.zig");
        const x509_selfsign = @import("../../proto/x509_selfsign.zig");
        const alloc = std.testing.allocator;

        // Bootstrap a self-signed Ed25519 leaf with a SAN the client will accept.
        const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x51)));
        var cert_buf: [1024]u8 = undefined;
        const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
            .common_name = "irc.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{ 0x51, 0x01 },
            .key_pair = kp,
            .dns_names = &.{"irc.test"},
            .is_ca = true,
        });
        const chain = [_][]const u8{der};

        const server = try alloc.create(Server);
        defer alloc.destroy(server);
        server.initInPlace(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .tls_port = 0,
            .tls_cert_chain = &chain,
            .tls_signing_key = kp,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const tls_port = try server.tlsBoundPort();
        const plain_port = try server.boundPort();

        var run = std.atomic.Value(bool).init(true);
        var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
        defer {
            run.store(false, .release);
            if (connectLoopback(plain_port)) |wfd| closeFd(wfd) else |_| {}
            thr.join();
        }

        const fd = connectLoopback(tls_port) catch return error.SkipZigTest;
        defer closeFd(fd);

        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &chain });
        defer client.deinit();

        // TLS 1.3 handshake driven over the live socket.
        const ch = try client.start();
        defer alloc.free(ch);
        try writeAllFd(fd, ch);
        var rbuf: [4096]u8 = undefined;
        var guard: usize = 0;
        while (!client.handshakeDone()) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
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

        // Registration over the encrypted channel: send NICK/USER, then read the
        // welcome burst back, framing + decrypting TLS records until RPL_WELCOME.
        const reg = try client.encrypt("NICK T\r\nUSER t 0 * :Tester\r\n");
        defer alloc.free(reg);
        try writeAllFd(fd, reg);

        var plain: std.ArrayList(u8) = .empty;
        defer plain.deinit(alloc);
        var cipher: std.ArrayList(u8) = .empty;
        defer cipher.deinit(alloc);
        guard = 0;
        while (std.mem.indexOf(u8, plain.items, " 001 T ") == null) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            const n = try readFd(fd, &rbuf);
            if (n == 0) return error.TestUnexpectedResult;
            try cipher.appendSlice(alloc, rbuf[0..n]);
            // Drain every complete TLS record (5-byte header + big-endian length).
            while (cipher.items.len >= 5) {
                const body_len = std.mem.readInt(u16, cipher.items[3..5], .big);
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
        try expectContains(plain.items, " 001 T ");
    } else return error.SkipZigTest;
}

/// A live TLS client that frames the encrypted socket into DISCRETE application
/// records, keeping BOTH the concatenated plaintext (for substring waits) AND
/// each record's decrypted bytes separately (so a test can assert how a single
/// logical message was split across records). Used to prove atomic tag+line
/// delivery: a tagged fan-out to this client must arrive as ONE record whose
/// plaintext holds both the `@tag` and the line.
const TlsRecordProbe = struct {
    const tls_client = @import("../../crypto/tls_client.zig");
    const rec_hdr_len: usize = 5; // 1 type + 2 legacy version + 2 length

    fd: linux.fd_t,
    alloc: std.mem.Allocator,
    client: *tls_client.Client,
    cipher: std.ArrayList(u8) = .empty,
    plain: std.ArrayList(u8) = .empty,
    records: std.ArrayList([]u8) = .empty,

    fn deinit(self: *TlsRecordProbe) void {
        for (self.records.items) |r| self.alloc.free(r);
        self.records.deinit(self.alloc);
        self.cipher.deinit(self.alloc);
        self.plain.deinit(self.alloc);
    }

    /// TLS 1.3 handshake driven over the live socket (server side is the reactor).
    fn handshake(self: *TlsRecordProbe) !void {
        const ch = try self.client.start();
        defer self.alloc.free(ch);
        try writeAllFd(self.fd, ch);
        var rbuf: [4096]u8 = undefined;
        var guard: usize = 0;
        const native_deadline = platform.monotonicMillis() + 20_000;
        while (!self.client.handshakeDone()) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            if (comptime builtin.os.tag == .openbsd) {
                var ready = false;
                while (platform.monotonicMillis() < native_deadline) {
                    var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
                    if (try posix.poll(&fds, 50) != 0) {
                        if (fds[0].revents & posix.POLL.IN == 0) return error.ConnectionReset;
                        ready = true;
                        break;
                    }
                }
                if (!ready) return error.TestTimeout;
            }
            const n = try readFd(self.fd, &rbuf);
            if (n == 0) return error.TestUnexpectedResult;
            switch (try self.client.feed(rbuf[0..n])) {
                .bytes_to_send => |b| {
                    defer self.alloc.free(b);
                    try writeAllFd(self.fd, b);
                },
                .need_more => {},
            }
        }
    }

    fn send(self: *TlsRecordProbe, text: []const u8) !void {
        const ct = try self.client.encrypt(text);
        defer self.alloc.free(ct);
        try writeAllFd(self.fd, ct);
    }

    /// Frame every COMPLETE TLS record currently buffered, decrypting each into
    /// its own `records` entry (application_data only; control records like a
    /// post-handshake ticket are consumed but not counted).
    fn frame(self: *TlsRecordProbe) !void {
        while (self.cipher.items.len >= rec_hdr_len) {
            const body_len = std.mem.readInt(u16, self.cipher.items[3..5], .big);
            const wire_len = rec_hdr_len + @as(usize, body_len);
            if (self.cipher.items.len < wire_len) break;
            switch (try self.client.decryptApp(self.cipher.items[0..wire_len])) {
                .application_data => |pt| {
                    // Ownership of `pt` transfers to `records`; also mirror into
                    // the concatenated `plain` view for substring waits.
                    try self.plain.appendSlice(self.alloc, pt);
                    try self.records.append(self.alloc, pt);
                },
                .control => {},
            }
            std.mem.copyForwards(u8, self.cipher.items[0 .. self.cipher.items.len - wire_len], self.cipher.items[wire_len..]);
            self.cipher.shrinkRetainingCapacity(self.cipher.items.len - wire_len);
        }
    }

    /// Read + frame until the concatenated plaintext contains `needle`, bounded by
    /// a wall-clock budget so a delivery regression fails loudly instead of hanging.
    fn pumpUntil(self: *TlsRecordProbe, needle: []const u8, budget_ms: i64) !void {
        const deadline = platform.monotonicMillis() + budget_ms;
        var rbuf: [4096]u8 = undefined;
        while (std.mem.indexOf(u8, self.plain.items, needle) == null) {
            if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
            const poll_in = if (builtin.os.tag == .openbsd) posix.POLL.IN else linux.POLL.IN;
            var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = poll_in, .revents = 0 }};
            const ready = posix.poll(&fds, 50) catch return error.Unexpected;
            if (ready == 0) continue;
            if ((fds[0].revents & poll_in) == 0) continue;
            const n = try readFd(self.fd, &rbuf);
            if (n == 0) return error.ConnectionReset;
            try self.cipher.appendSlice(self.alloc, rbuf[0..n]);
            try self.frame();
        }
    }

    /// The single record whose plaintext carries `body_needle`, or null.
    fn recordCarrying(self: *const TlsRecordProbe, body_needle: []const u8) ?[]const u8 {
        for (self.records.items) |r| {
            if (std.mem.indexOf(u8, r, body_needle) != null) return r;
        }
        return null;
    }
};

const NativeTlsProbeForTest = struct {
    client: @import("../../crypto/tls_client.zig").Client,
    probe: TlsRecordProbe,

    fn init(allocator: std.mem.Allocator, fd: linux.fd_t, chain: []const []const u8) !*@This() {
        errdefer closeFd(fd);
        const self = try allocator.create(@This());
        errdefer allocator.destroy(self);
        self.client = try @import("../../crypto/tls_client.zig").Client.init(allocator, .{ .server_name = "irc.test", .trust_anchors = chain });
        self.probe = .{ .fd = fd, .alloc = allocator, .client = &self.client };
        return self;
    }

    fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
        self.probe.deinit();
        self.client.deinit();
        closeFd(self.probe.fd);
        allocator.destroy(self);
    }

    fn sendTextFrame(self: *@This(), text: []const u8) !void {
        var buffer: [1024]u8 = undefined;
        const frame = try websocket.encodeFrame(8192, .{ .opcode = .text, .mask_key = .{ 0x13, 0x27, 0x35, 0x49 } }, text, &buffer);
        try self.probe.send(frame);
    }
};

test "ISUPPORT TLS registration and VERSION round trip escaped configured values" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    const isupport = @import("../../proto/irc_isupport.zig");
    const ed = std.crypto.sign.Ed25519;
    const x509 = @import("../../proto/x509_selfsign.zig");
    const key = try ed.KeyPair.generateDeterministic(@as([ed.KeyPair.seed_length]u8, @splat(0x57)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x57, 0x01 },
        .key_pair = key,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    const chain = [_][]const u8{der};
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .tls_cert_chain = &chain,
        .tls_signing_key = key,
        .server_name = "network.example",
        .network_name = "Windows mesh\\= smoke",
        .network_icon_url = "https://example.invalid/i con?x=y\\z",
        .webpush_vapid_pub = "key value=foo\\bar",
    };
    const tokens = try buildIsupportTokens(alloc, cfg);
    defer freeIsupportTokens(alloc, tokens);
    const saved_server = protocol_inventory.currentServerName();
    const saved_tokens = protocol_inventory.currentIsupport();
    protocol_inventory.setServerName(cfg.server_name);
    protocol_inventory.setIsupportOverride(tokens);
    defer protocol_inventory.setServerName(saved_server);
    defer protocol_inventory.setIsupportOverride(saved_tokens);
    const server = try alloc.create(Server);
    defer alloc.destroy(server);
    server.initInPlace(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const tls_port = try server.tlsBoundPort();
    const plain_port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    const thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(plain_port)) |wake| closeFd(wake) else |_| {}
        thread.join();
    }
    const fd = try connectLoopback(tls_port);
    const tls = try NativeTlsProbeForTest.init(alloc, fd, &chain);
    defer tls.deinit(alloc);
    try tls.probe.handshake();
    const Assertions = struct {
        fn wire(allocator: std.mem.Allocator, text: []const u8, inventory: []const []const u8, config: Config) !void {
            var cursor: usize = 0;
            var network_count: usize = 0;
            var icon_count: usize = 0;
            var vapid_count: usize = 0;
            var lines = std.mem.splitSequence(u8, text, "\r\n");
            while (lines.next()) |line| {
                if (line.len == 0) continue;
                try std.testing.expect(line.len + 2 <= 512);
                if (std.mem.indexOf(u8, line, " 005 ") == null) continue;
                var words = std.mem.tokenizeScalar(u8, line, ' ');
                _ = words.next();
                _ = words.next();
                _ = words.next();
                var count: usize = 0;
                while (words.next()) |word| {
                    if (word[0] == ':') break;
                    try std.testing.expect(cursor < inventory.len);
                    try std.testing.expectEqualStrings(inventory[cursor], word);
                    cursor += 1;
                    count += 1;
                }
                try std.testing.expect(count <= 13);
                var parsed = try isupport.parseLine(allocator, line);
                defer parsed.deinit();
                if (parsed.getStr("NETWORK")) |v| {
                    try std.testing.expectEqualStrings(config.network_name, v);
                    network_count += 1;
                }
                if (parsed.getStr("NETWORKICON")) |v| {
                    try std.testing.expectEqualStrings(config.network_icon_url, v);
                    icon_count += 1;
                }
                if (parsed.getStr("VAPID")) |v| {
                    try std.testing.expectEqualStrings(config.webpush_vapid_pub, v);
                    vapid_count += 1;
                }
            }
            try std.testing.expectEqual(inventory.len, cursor);
            try std.testing.expectEqual(@as(usize, 1), network_count);
            try std.testing.expectEqual(@as(usize, 1), icon_count);
            try std.testing.expectEqual(@as(usize, 1), vapid_count);
        }
    };
    const last = "VAPID=key\\x20value\\x3Dfoo\\x5Cbar :are supported by this server\r\n";
    try tls.probe.send("NICK Escaped\r\nUSER escaped 0 * :Escaped\r\n");
    try tls.probe.pumpUntil(last, 20_000);
    try expectContains(tls.probe.plain.items, " 001 Escaped ");
    try Assertions.wire(alloc, tls.probe.plain.items, tokens, cfg);
    tls.probe.plain.clearRetainingCapacity();
    try tls.probe.send("VERSION\r\n");
    try tls.probe.pumpUntil(last, 20_000);
    try expectContains(tls.probe.plain.items, " 351 Escaped ");
    try Assertions.wire(alloc, tls.probe.plain.items, tokens, cfg);
}

// Regression pin for atomic tag+line delivery. A tagged channel PRIVMSG to a
// userspace-TLS recipient must seal the `@tag` prefix and line into ONE TLS
// record on the wire. This drives a REAL tagged fan-out through the reactor's
// delivery path and asserts the recipient's single body-bearing record ALSO
// carries the tag, while a plaintext member receives the same intact line.
test "threaded server: tagged PRIVMSG to a userspace-TLS member seals one TLS record; plaintext unaffected" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const Ed25519 = std.crypto.sign.Ed25519;
        const tls_client = @import("../../crypto/tls_client.zig");
        const x509_selfsign = @import("../../proto/x509_selfsign.zig");
        const alloc = std.testing.allocator;

        const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5c)));
        var cert_buf: [1024]u8 = undefined;
        const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
            .common_name = "irc.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{ 0x5c, 0x01 },
            .key_pair = kp,
            .dns_names = &.{"irc.test"},
            .is_ca = true,
        });
        const chain = [_][]const u8{der};

        const server = try alloc.create(Server);
        defer alloc.destroy(server);
        server.initInPlace(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .tls_port = 0,
            .tls_cert_chain = &chain,
            .tls_signing_key = kp,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const tls_port = try server.tlsBoundPort();
        const plain_port = try server.boundPort();

        var run = std.atomic.Value(bool).init(true);
        const thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
        defer stopThreadedServer(server, &run, thr);

        // Recipient A: a userspace-TLS member that negotiates server-time +
        // message-tags, so a relayed channel PRIVMSG carries a non-empty
        // `@time=…;msgid=… ` prefix — the exact input to the coalescing branch.
        const fd_a = connectLoopback(tls_port) catch return error.SkipZigTest;
        defer closeFd(fd_a);
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &chain });
        defer client.deinit();
        var a = TlsRecordProbe{ .fd = fd_a, .alloc = alloc, .client = &client };
        defer a.deinit();
        try a.handshake();

        try a.send("CAP REQ :server-time message-tags\r\n");
        try a.pumpUntil("ACK", 4_000);
        try a.send("NICK A\r\nUSER a 0 * :Alice\r\nCAP END\r\n");
        try a.pumpUntil(" 001 A ", 4_000);
        try a.send("JOIN #tls\r\n");
        try a.pumpUntil(" 366 A #tls ", 4_000);

        // Plaintext member C: same caps, so it too gets the fully tagged line —
        // proving the plaintext path still delivers the tag+line intact.
        const fd_c = connectLoopback(plain_port) catch return error.SkipZigTest;
        defer closeFd(fd_c);
        var c = LiveClient{ .fd = fd_c };
        try writeAllFd(fd_c, "CAP REQ :server-time message-tags\r\n");
        try recvUntil(&c, "ACK", 200);
        try writeAllFd(fd_c, "NICK C\r\nUSER c 0 * :Carol\r\nCAP END\r\n");
        try recvUntil(&c, " 001 C ", 200);
        try writeAllFd(fd_c, "JOIN #tls\r\n");
        try recvUntil(&c, " 366 C #tls ", 200);

        // Sender B (plaintext) joins and messages the channel once.
        const fd_b = connectLoopback(plain_port) catch return error.SkipZigTest;
        defer closeFd(fd_b);
        var b = LiveClient{ .fd = fd_b };
        try writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :Bob\r\n");
        try recvUntil(&b, " 001 B ", 200);
        try writeAllFd(fd_b, "JOIN #tls\r\n");
        try recvUntil(&b, " 366 B #tls ", 200);

        // Drain A + C past B's JOIN notification so the measurement window holds
        // only the PRIVMSG delivery.
        try a.pumpUntil(":B", 4_000);
        try a.pumpUntil("JOIN #tls", 4_000);
        try recvUntil(&c, "JOIN #tls", 200);
        c.reset();

        const marker = "one-record-9a7c3f";
        const body = ":B!b@localhost PRIVMSG #tls :" ++ marker;
        try writeAllFd(fd_b, "PRIVMSG #tls :" ++ marker ++ "\r\n");

        // The recipient must see the message body. Find the record carrying it and
        // assert the SAME record also carries the tag prefix — proving the tag and
        // line coalesced into ONE TLS record (not two discrete records).
        try a.pumpUntil("PRIVMSG #tls :" ++ marker, 4_000);
        const rec = a.recordCarrying(marker) orelse return error.TestExpectedEqual;
        // One-record proof: the body-bearing record opens with the `@`-tag segment
        // and includes the server-time tag. A two-append regression would put the
        // tag in a PRIOR record, leaving this one starting at the `:` prefix.
        try std.testing.expect(rec.len != 0 and rec[0] == '@');
        try expectContains(rec, "@time=");
        try expectContains(rec, body);
        // And no record is a bare tag segment lacking the line (the split shape).
        for (a.records.items) |r| {
            if (std.mem.indexOf(u8, r, "@time=") != null and std.mem.indexOf(u8, r, marker) != null) {
                try expectContains(r, "PRIVMSG #tls :");
            }
        }

        // Plaintext member C received the fully tagged line intact (unaffected):
        // the delivered line begins with the `@`-tag and carries the body.
        try recvUntil(&c, marker, 200);
        const cbytes = c.written();
        const cpos = std.mem.indexOf(u8, cbytes, body) orelse return error.TestExpectedEqual;
        const line_start = if (std.mem.lastIndexOfScalar(u8, cbytes[0..cpos], '\n')) |nl| nl + 1 else 0;
        try std.testing.expect(cbytes[line_start] == '@');
        try expectContains(cbytes[line_start..], "@time=");
    } else return error.SkipZigTest;
}

// Heap-owned real TLS peers for the physical daemon application-output seam.
fn tls3ServerSoftwareBarrier(suite: u16) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(suite);
    defer fixture.deinit();
    const conn = fixture.connection();
    const t = conn.tls.?;
    const ws = try a.create(WsState);
    defer a.destroy(ws);
    ws.* = .{ .phase = .open };
    conn.ws = ws;
    defer conn.ws = null;
    try appendSecuredToConn(conn, "old sealed prefix");
    const tx_before = t.engine.tls13.app_write_seq;
    const old_rx_secret = t.engine.tls13.client_app_secret;
    const old_tx_secret = t.engine.tls13.server_app_secret;
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 1, 4 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    try fixture.server.driveTls(fixture.id, conn, request);
    try std.testing.expect(!conn.closing);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.userspace_requested_ku_held, t.control_phase);
    try std.testing.expectEqual(@as(usize, 27), conn.tls_control_charge);
    try std.testing.expectEqual(tx_before, t.engine.tls13.app_write_seq);
    try std.testing.expectEqualSlices(u8, &old_rx_secret, &t.engine.tls13.client_app_secret);
    try std.testing.expectEqualSlices(u8, &old_tx_secret, &t.engine.tls13.server_app_secret);
    const held = try a.dupe(u8, t.recv_buf.items);
    defer a.free(held);

    // Complete WS frames gain deferred custody; their unframed suffix remains
    // in WsState and no TLS sequence moves until the reply has wire custody.
    @memcpy(ws.tx_buf[0..4], "held");
    ws.tx_len = 4;
    const cap_before = conn.sendq_cap;
    conn.sendq_cap = @intCast(sendq.backlog(conn));
    try std.testing.expectError(error.OutputTooSmall, appendToConn(conn, " line\r\nsecond\r\nsuffix"));
    try std.testing.expectEqualStrings("held", ws.tx_buf[0..ws.tx_len]);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_deferred_plain.items.len);
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    conn.sendq_cap = cap_before;
    conn.overflow_allocator = failing.allocator();
    try std.testing.expectError(error.OutputTooSmall, appendToConn(conn, " line\r\nsecond\r\nsuffix"));
    conn.overflow_allocator = a;
    try std.testing.expectEqualStrings("held", ws.tx_buf[0..ws.tx_len]);
    try appendToConn(conn, " line\r\nsecond\r\nsuffix");
    try std.testing.expectEqualStrings("suffix", ws.tx_buf[0..ws.tx_len]);
    try std.testing.expectEqual(tx_before, t.engine.tls13.app_write_seq);
    try std.testing.expectEqualSlices(u8, held, t.recv_buf.items);
    const tail = try a.dupe(u8, conn.tls_deferred_plain.items);
    defer a.free(tail);
    const charge = conn.tls_deferred_charge;
    try std.testing.expectEqual(try tls_conn.deferredCiphertextCharge(.{ .tls13 = (try t.engine.tls13.captureWithPending()).state }, tail), charge);

    const phase1_wire = try tls3ServerCapture(conn);
    defer a.free(phase1_wire);
    const phase1 = try tls_snapshot.decodeCurrent(phase1_wire);
    try std.testing.expectEqualSlices(u8, tail, phase1.deferred_plain);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.userspace_requested_ku_held, phase1.state.barrier_phase);
    const old_plain = try tls3ServerDrain(&fixture, conn);
    defer a.free(old_plain);
    try std.testing.expectEqualStrings("old sealed prefix", old_plain);
    // A retryable allocation failure after reply custody leaves a drainable
    // phase3 rather than pretending that the already admitted request is held.
    var after_reply_fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    fixture.server.allocator = after_reply_fault.allocator();
    try fixture.server.progressTlsControl(conn);
    fixture.server.allocator = a;
    try std.testing.expect(!conn.closing);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.software_tail_ready, t.control_phase);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_control_charge);
    try std.testing.expectEqualSlices(u8, tail, conn.tls_deferred_plain.items);
    try std.testing.expectEqual(@as(u64, 0), t.engine.tls13.app_write_seq);
    const phase3_wire = try tls3ServerCapture(conn);
    defer a.free(phase3_wire);
    const phase3 = try tls_snapshot.decodeCurrent(phase3_wire);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.software_tail_ready, phase3.state.barrier_phase);
    try std.testing.expectEqualSlices(u8, tail, phase3.deferred_plain);
    const reply_plain = try tls3ServerDrain(&fixture, conn);
    defer a.free(reply_plain);
    try std.testing.expectEqual(@as(usize, 0), reply_plain.len);
    try fixture.server.progressTlsControl(conn);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.none, t.control_phase);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_deferred_plain.items.len);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_deferred_charge);
    const frames = try tls3ServerDrain(&fixture, conn);
    defer a.free(frames);
    const first = try websocket.decodeFrame(WsState.max_frame, .server_to_client, frames, &.{});
    try std.testing.expectEqualStrings("held line", first.frame.payload);
    const second = try websocket.decodeFrame(WsState.max_frame, .server_to_client, frames[first.consumed..], &.{});
    try std.testing.expectEqualStrings("second", second.frame.payload);
    try std.testing.expectEqual(frames.len, first.consumed + second.consumed);
    try std.testing.expectEqualStrings("suffix", ws.tx_buf[0..ws.tx_len]);
}

test "TLS3: Server software requested KU retains WSS tail through cap OOM and two capture phases" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| try tls3ServerSoftwareBarrier(suite);
}

test "TLS3: deferred charge crosses auto KU once, reprices after software reply, and retries OOM" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    const suite: u16 = 0x1301;
    var fixture = try Tls3ServerFixture.create(suite);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    const t = conn.tls.?;
    conn.tls_handshake_finished = true;
    const limit = try tls_record.tls13RecordLimit(suite);
    const initial = limit - 5;
    t.engine.tls13.app_write_seq = initial;
    t.engine.tls13.app_read_seq = initial;
    fixture.pair.client.tls13.app_read_seq = initial;
    fixture.pair.client.tls13.app_write_seq = initial;

    // A non-requesting peer update rotates RX only and must leave the future
    // automatic TX KeyUpdate liability intact.
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(false, &.{5});
    const unrequested = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(unrequested);
    try fixture.server.driveTls(fixture.id, conn, unrequested);
    try std.testing.expectEqual(initial, t.engine.tls13.app_write_seq);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.none, t.control_phase);

    // One accepted old-epoch record leaves four record slots before the
    // reserved KU slot. The two later 16KiB-split writes therefore cross the
    // threshold together, charging exactly one automatic KU.
    try appendSecuredToConn(conn, "old epoch prefix");
    const first_plain = try a.alloc(u8, tls_record.max_plaintext_len + 1);
    defer a.free(first_plain);
    @memset(first_plain, 'A');
    const second_plain = try a.alloc(u8, tls_record.max_plaintext_len + 1);
    defer a.free(second_plain);
    @memset(second_plain, 'B');
    const seq_before_hold = t.engine.tls13.app_write_seq;
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 2, 3 });
    const requested = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(requested);
    try fixture.server.driveTls(fixture.id, conn, requested);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.userspace_requested_ku_held, t.control_phase);
    try std.testing.expectEqual(seq_before_hold, t.engine.tls13.app_write_seq);

    try appendSecuredToConn(conn, first_plain);
    const first_fifo = try a.dupe(u8, conn.tls_deferred_plain.items);
    defer a.free(first_fifo);
    const first_raw_charge = try t.deferredAppendCharge(&.{}, &.{first_plain});
    try std.testing.expectEqual(first_raw_charge, conn.tls_deferred_charge);
    try appendSecuredToConn(conn, second_plain);
    const total_charge_before_reply = conn.tls_deferred_charge;
    const second_delta = try t.deferredAppendCharge(first_fifo, &.{second_plain});
    const second_raw_charge = try t.deferredAppendCharge(&.{}, &.{second_plain});
    try std.testing.expectEqual(second_raw_charge + 27, second_delta);
    try std.testing.expectEqual(first_raw_charge + second_raw_charge + 27, total_charge_before_reply);
    try std.testing.expectEqual(total_charge_before_reply, try t.deferredWireCharge(conn.tls_deferred_plain.items));
    try std.testing.expectEqual(@as(usize, 27), conn.tls_control_charge);

    const held_snapshot_wire = try tls3ServerCapture(conn);
    defer a.free(held_snapshot_wire);
    const held_snapshot = try tls_snapshot.decodeCurrent(held_snapshot_wire);
    try std.testing.expectEqual(total_charge_before_reply, held_snapshot.deferred_ciphertext_charge);
    try std.testing.expectEqualSlices(u8, conn.tls_deferred_plain.items, held_snapshot.deferred_plain);

    const old_plain = try tls3ServerDrain(&fixture, conn);
    defer a.free(old_plain);
    try std.testing.expectEqualStrings("old epoch prefix", old_plain);
    var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    fixture.server.allocator = fault.allocator();
    try fixture.server.progressTlsControl(conn);
    fixture.server.allocator = a;
    try std.testing.expect(!conn.closing);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.software_tail_ready, t.control_phase);
    try std.testing.expectEqual(@as(u64, 0), t.engine.tls13.app_write_seq);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_control_charge);
    try std.testing.expectEqual(total_charge_before_reply - 27, conn.tls_deferred_charge);
    try std.testing.expectEqual(conn.tls_deferred_charge, try t.deferredWireCharge(conn.tls_deferred_plain.items));
    try std.testing.expectEqualSlices(u8, first_fifo, conn.tls_deferred_plain.items[0..first_fifo.len]);

    const reply_plain = try tls3ServerDrain(&fixture, conn);
    defer a.free(reply_plain);
    try std.testing.expectEqual(@as(usize, 0), reply_plain.len);
    const ready_snapshot_wire = try tls3ServerCapture(conn);
    defer a.free(ready_snapshot_wire);
    const ready_snapshot = try tls_snapshot.decodeCurrent(ready_snapshot_wire);
    try std.testing.expectEqual(conn.tls_deferred_charge, ready_snapshot.deferred_ciphertext_charge);

    try fixture.server.progressTlsControl(conn);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.none, t.control_phase);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_deferred_plain.items.len);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_deferred_charge);
    const drained = try tls3ServerDrain(&fixture, conn);
    defer a.free(drained);
    try std.testing.expectEqual(first_plain.len + second_plain.len, drained.len);
    try std.testing.expectEqualSlices(u8, first_plain, drained[0..first_plain.len]);
    try std.testing.expectEqualSlices(u8, second_plain, drained[first_plain.len..]);
}

fn tls3ServerAdoptBarrier(suite: u16) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(suite);
    defer fixture.deinit();
    const original = fixture.connection();
    const original_fd = original.fd;
    const ws = try a.create(WsState);
    defer a.destroy(ws);
    ws.* = .{ .phase = .open };
    original.ws = ws;
    defer original.ws = null;
    try appendSecuredToConn(original, "preserved physical ciphertext");
    var exporter: [32]u8 = undefined;
    try original.tls.?.channelBindingTlsExporter(&exporter);
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 4, 1 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    try fixture.server.driveTls(fixture.id, original, request);
    try appendToConn(original, "first framed\r\nsecond framed\r\nheld suffix");
    const tail = try a.dupe(u8, original.tls_deferred_plain.items);
    defer a.free(tail);
    const phase1 = try tls3ServerCapture(original);
    defer a.free(phase1);
    const ts1 = try tls_snapshot.decodeCurrent(phase1);
    const successor1 = try createTestServer(a, fixture.server.config);
    defer a.destroy(successor1);
    defer successor1.deinit();
    server_mod.current_reactor = &successor1.reactors[0];
    const ws1: ws_snapshot.Snapshot = .{ .fd = original_fd, .phase_open = true, .tx = ws.tx_buf[0..ws.tx_len] };
    var client1 = original.session.snapshot();
    client1.fd = original_fd;
    client1.was_secured = true;
    client1.was_websocket = true;

    // A correctly framed but unauthenticated held request is refused before
    // candidate publication, without closing the predecessor's descriptor.
    const bad_request = try a.dupe(u8, ts1.state.pending_recv);
    defer a.free(bad_request);
    bad_request[ts1.state.held_record_len - 1] ^= 1;
    var bad_tls = ts1;
    bad_tls.state.pending_recv = bad_request;
    const before_clock = successor1.mesh_clock;
    try std.testing.expect(!successor1.adoptInheritedClient(client1, bad_tls, ws1, false));
    try std.testing.expectEqual(@as(usize, 0), successor1.reactors[0].clients.len());
    try std.testing.expect(successor1.world.findNick("Tls3Owner") == null);
    try std.testing.expectEqual(before_clock.last_stamp, successor1.mesh_clock.last_stamp);
    try std.testing.expect(successor1.adoptInheritedClient(client1, ts1, ws1, false));
    original.fd = -1; // same live descriptor now belongs to the inert successor
    var first_it = successor1.reactors[0].clients.iterator();
    const first = first_it.next().?;
    const c1 = first.value;
    c1.test_sendq_capture = true;
    try std.testing.expectEqual(original_fd, c1.fd);
    try std.testing.expect(!c1.recv_armed and !c1.send_armed);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.userspace_requested_ku_held, c1.tls.?.control_phase);
    try std.testing.expectEqualSlices(u8, tail, c1.tls_deferred_plain.items);
    try std.testing.expectEqualStrings("held suffix", c1.ws.?.tx_buf[0..c1.ws.?.tx_len]);
    try std.testing.expectEqualSlices(u8, &exporter, &c1.tls_exporter_buf);
    const prefix = try tls3ServerDrain(&fixture, c1);
    defer a.free(prefix);
    try std.testing.expectEqualStrings("preserved physical ciphertext", prefix);
    var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    successor1.allocator = fault.allocator();
    defer successor1.allocator = a;
    try successor1.progressTlsControl(c1);
    successor1.allocator = a;
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.software_tail_ready, c1.tls.?.control_phase);
    const phase3 = try tls3ServerCapture(c1);
    defer a.free(phase3);
    const ts3 = try tls_snapshot.decodeCurrent(phase3);
    const successor2 = try createTestServer(a, fixture.server.config);
    defer a.destroy(successor2);
    defer successor2.deinit();
    server_mod.current_reactor = &successor2.reactors[0];
    var client2 = c1.session.snapshot();
    client2.fd = original_fd;
    client2.was_secured = true;
    client2.was_websocket = true;
    const ws2: ws_snapshot.Snapshot = .{ .fd = original_fd, .phase_open = true, .tx = c1.ws.?.tx_buf[0..c1.ws.?.tx_len] };
    try std.testing.expect(successor2.adoptInheritedClient(client2, ts3, ws2, false));
    c1.fd = -1;
    var second_it = successor2.reactors[0].clients.iterator();
    const second = second_it.next().?;
    const c2 = second.value;
    c2.test_sendq_capture = true;
    try std.testing.expectEqual(original_fd, c2.fd);
    try std.testing.expect(!c2.recv_armed and !c2.send_armed);
    try std.testing.expectEqualSlices(u8, &exporter, &c2.tls_exporter_buf);
    try std.testing.expectEqualSlices(u8, tail, c2.tls_deferred_plain.items);
    const reply = try tls3ServerDrain(&fixture, c2);
    defer a.free(reply);
    try std.testing.expectEqual(@as(usize, 0), reply.len);
    try successor2.progressTlsControl(c2);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.none, c2.tls.?.control_phase);
    const frames = try tls3ServerDrain(&fixture, c2);
    defer a.free(frames);
    const one = try websocket.decodeFrame(WsState.max_frame, .server_to_client, frames, &.{});
    const two = try websocket.decodeFrame(WsState.max_frame, .server_to_client, frames[one.consumed..], &.{});
    try std.testing.expectEqualStrings("first framed", one.frame.payload);
    try std.testing.expectEqualStrings("second framed", two.frame.payload);
    try std.testing.expectEqual(frames.len, one.consumed + two.consumed);
    try std.testing.expectEqualStrings("held suffix", c2.ws.?.tx_buf[0..c2.ws.?.tx_len]);
}

test "TLS3: Server authentic held request and framed tail survive two inert physical adoptions" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| try tls3ServerAdoptBarrier(suite);
}

fn tls3ServerArmedBarrier(suite: u16) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(suite);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    const small_buffer: u32 = 1024;
    if (posix.errno(portable_test_system.setsockopt(conn.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&small_buffer), @sizeOf(u32))) != .SUCCESS) return error.Unexpected;
    const prefix: [32768]u8 = @splat('p');
    try appendSecuredToConn(conn, &prefix);
    const tx_before = conn.tls.?.engine.tls13.app_write_seq;
    try fixture.server.armSendIfNeeded(conn);
    try std.testing.expect(conn.send_armed);
    const submitted_prefix = try a.dupe(u8, conn.send_buf[conn.send_offset..conn.send_len]);
    defer a.free(submitted_prefix);
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 3, 2 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    try fixture.server.driveTls(fixture.id, conn, request);
    try appendSecuredToConn(conn, "tail after armed prefix");
    try fixture.server.armSendIfNeeded(conn);
    try std.testing.expect(conn.send_armed);
    try std.testing.expectEqual(tx_before, conn.tls.?.engine.tls13.app_write_seq);
    try std.testing.expectEqualSlices(u8, submitted_prefix, conn.send_buf[conn.send_offset..conn.send_len]);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.userspace_requested_ku_held, conn.tls.?.control_phase);

    const Observed = struct {
        handler: CompletionHandler,
        connection: *ConnState,
        partial: bool = false,
        sends: usize = 0,
        pub fn onCompletion(self: *@This(), c: ringlane.Completion) void {
            switch (c) {
                .send => |event| {
                    if (event.token.slot == self.connection.token.slot and event.token.gen == self.connection.token.gen and event.res > 0) {
                        self.partial = self.partial or @as(usize, @intCast(event.res)) < self.connection.send_len - self.connection.send_offset;
                        self.sends += 1;
                    }
                },
                else => {},
            }
            self.handler.onCompletion(c);
        }
    };
    var observed: Observed = .{ .handler = .{ .server = fixture.server }, .connection = conn };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    var scratch: [1024]u8 = undefined;
    var finished = false;
    for (0..2000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &observed);
        if (observed.handler.err) |err| return err;
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) return error.TestUnexpectedResult;
            try wire.appendSlice(a, scratch[0..n]);
        }
        if (!conn.send_armed and sendq.wireBacklog(conn) == 0 and conn.tls_deferred_charge == 0 and
            conn.tls.?.control_phase == .none and wire.items.len == 32768 + 2 * 22 + 27 + "tail after armed prefix".len + 22)
        {
            finished = true;
            break;
        }
    }
    try std.testing.expect(finished);
    try std.testing.expect(observed.sends >= 3);
    // Linux io_uring reports a genuine partial send under this socket pressure.
    // Native kqueue may internally own retries and report the complete request.
    if (comptime builtin.os.tag == .linux) try std.testing.expect(observed.partial);
    const plaintext = try fixture.pair.decode(wire.items);
    defer a.free(plaintext);
    try std.testing.expectEqual(@as(usize, prefix.len + "tail after armed prefix".len), plaintext.len);
    try std.testing.expectEqualSlices(u8, &prefix, plaintext[0..prefix.len]);
    try std.testing.expectEqualStrings("tail after armed prefix", plaintext[prefix.len..]);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_control_charge);
    try std.testing.expect(!conn.closing);
}

test "TLS3: Server armed SEND and real partial CQEs drain old ciphertext before requested KU tail" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| try tls3ServerArmedBarrier(suite);
}

test "TLS TX accounting: armer reserves the clipped nonempty kernel submission" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var fixture = try Tls3ServerFixture.createTransport(0x1301, true);
    defer fixture.deinit();
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    const t = conn.tls.?;
    // This deterministic seam marks both owners offloaded without installing a
    // kernel key. The cached budget accepts this first send, so no tuple read is
    // needed; the queued SQE is retired by fixture teardown on localhost.
    t.ktls_tx_offloaded = true;
    t.control_phase = tls_conn.ControlBarrierPhase.kernel_control_read_held;
    conn.tls_tx_offloaded = true;
    conn.tls_kernel_prefix_remaining = 173;
    const payload = try std.testing.allocator.alloc(u8, tls_record.max_plaintext_len + 19);
    defer std.testing.allocator.free(payload);
    @memset(payload, 'a');
    try rawAppendToConn(conn, payload);

    try fixture.server.armSendIfNeeded(conn);
    try std.testing.expect(conn.send_armed);
    try std.testing.expectEqual(@as(usize, 173), conn.send_submitted_len);
    try std.testing.expectEqual(@as(u64, 173), t.kernel_tx_upper);
    try std.testing.expectEqual(@as(usize, tls_record.max_plaintext_len + 19 - 173), sendq.wireBacklog(conn) - conn.send_submitted_len);
}

test "TLS TX accounting: non-offloaded armer does not reserve kernel budget" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var fixture = try Tls3ServerFixture.createTransport(0x1301, true);
    defer fixture.deinit();
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    const t = conn.tls.?;
    try appendSecuredToConn(conn, "software TLS remains outside the kernel budget");

    try fixture.server.armSendIfNeeded(conn);
    try std.testing.expect(conn.send_armed);
    try std.testing.expect(!conn.tls_tx_offloaded);
    try std.testing.expectEqual(@as(u64, 0), t.kernel_tx_upper);
}

test "TLS TX accounting: unavailable kernel key state terminally closes before SEND" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var fixture = try Tls3ServerFixture.createTransport(0x1301, true);
    defer fixture.deinit();
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    try rawAppendToConn(conn, "must not cross an unavailable kernel key");
    // ConnState claims TX offload while its TLS adapter still has no installed
    // kernel TX key. reserveKernelWrite must refuse, and the armer must enter
    // terminal send failure instead of submitting or re-encoding this tail.
    conn.tls_tx_offloaded = true;

    try std.testing.expectError(error.KernelTlsSendDenied, fixture.server.armSendIfNeeded(conn));
    try std.testing.expect(conn.kernel_tls_send_close_pending and conn.closing);
    try std.testing.expect(!conn.send_armed);
    fixture.server.retirePendingKernelTlsSends();
    try std.testing.expect(fixture.server.rx().clients.get(fixture.id) == null);
    var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
    try std.testing.expect(try posix.poll(&ready, 1000) != 0);
    var byte: [1]u8 = undefined;
    const rc = linux.recvfrom(fixture.peer_fd, &byte, byte.len, 0, null, null);
    try std.testing.expectEqual(@as(usize, 0), rc);
}

fn tls3DeniedKernelRearm(live_send: bool) !void {
    defer server_mod.current_reactor = null;
    var fixture = try Tls3ServerFixture.createTransport(0x1301, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const id = fixture.id;
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    const t = conn.tls.?;
    const prefix = "sealed prefix before denied rearm\r\n";
    const suffix = "unsubmitted plaintext must be retired";
    const sibling_id = try addTestLocalClient(fixture.server, "KtlsDenialSibling", null);
    const sibling = fixture.server.connFor(sibling_id).?;

    if (live_send) {
        try appendSecuredToConn(conn, prefix);
        try fixture.server.armSendIfNeeded(conn);
        try std.testing.expect(conn.send_armed);
        try rawAppendToConn(conn, suffix);
    } else {
        try rawAppendToConn(conn, suffix);
        conn.io_activation_pending = true;
    }

    // Exhaust the cached epoch before the next arm. No live kernel key was
    // installed on this fixture, so tuple reconciliation also fails closed.
    const limit = try tls_record.tls13RecordLimit(0x1301);
    conn.tls_tx_offloaded = true;
    t.ktls_tx_offloaded = true;
    t.kernel_tx_upper = limit;

    if (live_send) {
        var handler: CompletionHandler = .{ .server = fixture.server };
        var completions: [8]reactor_backend.CompletionBuffer = undefined;
        var retired = false;
        for (0..2_000) |_| {
            _ = try fixture.server.rx().ring.submit();
            _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
            try std.testing.expect(handler.err == null);
            _ = try fixture.server.activatePendingSocketIo();
            if (fixture.server.rx().clients.get(id) == null) {
                retired = true;
                break;
            }
            std.Thread.yield() catch {};
        }
        try std.testing.expect(retired);
        const wire = try aReadToEof(fixture.peer_fd);
        defer std.testing.allocator.free(wire);
        const plain = try fixture.pair.decode(wire);
        defer std.testing.allocator.free(plain);
        try std.testing.expectEqualStrings(prefix, plain);
    } else {
        _ = try fixture.server.activatePendingSocketIo();
        try std.testing.expect(fixture.server.rx().clients.get(id) == null);
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        try std.testing.expect(try posix.poll(&ready, 1000) != 0);
        var byte: [1]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), try readFd(fixture.peer_fd, &byte));
    }

    try std.testing.expect(fixture.server.connFor(sibling_id) == sibling);
    try std.testing.expect(try fixture.server.driveClientBytes(sibling_id, sibling, "PING :sibling-live\r\n"));
    const sibling_output = try daemonOutputQueued(std.testing.allocator, sibling);
    defer std.testing.allocator.free(sibling_output);
    try expectContains(sibling_output, "PONG onyx.local :sibling-live");
    try std.testing.expect(!sibling.closing);
}

fn aReadToEof(fd: i32) ![]u8 {
    const a = std.testing.allocator;
    var bytes: std.ArrayList(u8) = .empty;
    errdefer bytes.deinit(a);
    var scratch: [2048]u8 = undefined;
    while (true) {
        var ready = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2_000) == 0) return error.TestTimeout;
        const n = try readFd(fd, &scratch);
        if (n == 0) break;
        try bytes.appendSlice(a, scratch[0..n]);
    }
    return bytes.toOwnedSlice(a);
}

test "TLS TX accounting: denial on CQE rearm and deferred activation is owner-retired" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    try tls3DeniedKernelRearm(true);
    try tls3DeniedKernelRearm(false);
}

fn tls3DeniedSpoolDrain(rx_armed: bool) !void {
    defer server_mod.current_reactor = null;
    var fixture = try Tls3ServerFixture.createTransport(0x1301, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    conn.tls_tx_offloaded = true;
    conn.tls.?.ktls_tx_offloaded = true;
    conn.tls.?.kernel_tx_upper = try tls_record.tls13RecordLimit(0x1301);
    const event_id: attachment_delivery_spool.EventId = @splat(if (rx_armed) 0x91 else 0x92);
    _ = try fixture.server.attachment_delivery_spool.reserveBatch(&.{.{
        .client = monitorIdFromClient(fixture.id),
        .event_id = event_id,
        .bytes = ":source!u@h PRIVMSG Target :must not reach SEND\r\n",
    }});
    if (rx_armed) try fixture.server.armRecv(conn);
    try std.testing.expectEqual(rx_armed, conn.recv_armed);

    fixture.server.drainAttachmentSpoolForCurrentReactor();
    try std.testing.expect(fixture.server.attachment_delivery_mu.tryLock());
    fixture.server.attachment_delivery_mu.unlock();
    try std.testing.expect(!conn.send_armed);
    if (!rx_armed) {
        try std.testing.expect(fixture.server.rx().clients.get(fixture.id) == null);
    } else {
        try std.testing.expect(conn.closing);
        var handler: CompletionHandler = .{ .server = fixture.server };
        var completions: [8]reactor_backend.CompletionBuffer = undefined;
        var retired = false;
        for (0..2_000) |_| {
            _ = try fixture.server.rx().ring.submit();
            _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
            if (handler.err) |err| return err;
            if (fixture.server.rx().clients.get(fixture.id) == null) {
                retired = true;
                break;
            }
            std.Thread.yield() catch {};
        }
        try std.testing.expect(retired);
    }
    fixture.server.retirePendingKernelTlsSends();
    try std.testing.expect(fixture.server.rx().clients.get(fixture.id) == null);
    var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
    try std.testing.expect(try posix.poll(&ready, 1_000) != 0);
    var byte: [1]u8 = undefined;
    const rc = linux.recvfrom(fixture.peer_fd, &byte, byte.len, 0, null, null);
    try std.testing.expectEqual(@as(usize, 0), rc);
}

test "TLS TX accounting: denied reservation during attachment spool drain retires after unlock" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    try tls3DeniedSpoolDrain(false);
    try tls3DeniedSpoolDrain(true);
}

fn tls3KernelUserCanceledKeepsPeerLive(tx_offloaded: bool) !void {
    if (!server_mod.ktls.probeUlpSupport()) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var fixture = try Tls3ServerFixture.createTransport(0x1301, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    const t = conn.tls.?;
    t.enableKtlsRx(conn.fd) catch |err| switch (err) {
        error.KtlsUnsupportedEngine, error.KtlsUlpUnsupported, error.KtlsRxUnsupported => return error.SkipZigTest,
        else => return err,
    };
    conn.tls_rx_offloaded = true;
    if (tx_offloaded) {
        t.enableKtlsTx(conn.fd) catch |err| switch (err) {
            error.KtlsUnsupportedEngine, error.KtlsUlpUnsupported, error.KtlsTxUnsupported => return error.SkipZigTest,
            else => return err,
        };
        conn.tls_tx_offloaded = true;
    }
    try std.testing.expectEqual(tx_offloaded, conn.tls_tx_offloaded);
    try std.testing.expectEqual(tx_offloaded, t.ktls_tx_offloaded);

    // Keep an older outbound record in an armed SEND while the advisory alert
    // arrives. The control reader must wait for that exact custody to retire,
    // then restore RECV ownership after releasing the control hold.
    const queued_before_advisory = "NOTICE :queued before advisory\r\n";
    try appendSecuredToConn(conn, queued_before_advisory);
    try fixture.server.armSendIfNeeded(conn);
    try std.testing.expect(conn.send_armed);

    const client = &fixture.pair.client.tls13;
    var key: [16]u8 = undefined;
    @memcpy(&key, client.client_app_keys.key[0..key.len]);
    const cipher = tls_record.Aead(.aes128_gcm).init(key);
    const body = [_]u8{ 1, @backingInt(tls_alert.AlertDescription.user_canceled) };
    var inner: [3]u8 = undefined;
    var record: [tls_record.record_header_len + inner.len + 16]u8 = undefined;
    const alert = try tls_record.sealRecord(.aes128_gcm, &cipher, client.client_app_keys.iv, client.app_write_seq, .alert, &body, 0, &inner, &record);
    client.app_write_seq += 1;
    try writeAllFd(fixture.peer_fd, alert);

    try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(fixture.id, conn));
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.kernel_control_read_held, t.control_phase);
    try std.testing.expect(conn.tls_rx_rearm_pending);
    try std.testing.expect(conn.send_armed);

    var handler: CompletionHandler = .{ .server = fixture.server };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var control_finished_and_receive_rearmed = false;
    for (0..2_000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        _ = try fixture.server.activatePendingSocketIo();
        if (!conn.send_armed and conn.recv_armed and !conn.tls_rx_rearm_pending and
            t.control_phase == .none and t.engine.tls13.peer_alert != null)
        {
            control_finished_and_receive_rearmed = true;
            break;
        }
        std.Thread.yield() catch {};
    }
    try std.testing.expect(control_finished_and_receive_rearmed);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.none, t.control_phase);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_control_charge);
    try std.testing.expectEqual(@as(u64, 0), conn.tls_kernel_prefix_remaining);
    try std.testing.expect(!conn.closing and !t.engine.tls13.read_failed);
    try std.testing.expectEqual(tls_alert.AlertDescription.user_canceled, t.engine.tls13.peer_alert.?.description);
    try std.testing.expect(t.handshakeDone());

    // The first queued message proves the delayed old send completed before
    // the advisory. The real peer now sends a fresh PING over kTLS RX; its
    // PONG proves the server restored receive ownership and kept the stream
    // live through the control transition.
    const old_wire = try tls3PeerReadApplicationRecord(fixture.peer_fd, &fixture.pair.client.tls13);
    defer std.testing.allocator.free(old_wire);
    try std.testing.expectEqualStrings(queued_before_advisory, old_wire);

    const ping = try fixture.pair.client.tls13.encrypt("PING :after advisory\r\n");
    defer std.testing.allocator.free(ping);
    try writeAllFd(fixture.peer_fd, ping);
    var saw_pong = false;
    for (0..2_000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        _ = try fixture.server.activatePendingSocketIo();
        if (conn.recv_armed and sendq.wireBacklog(conn) == 0 and !conn.send_armed and saw_pong) break;
        if (!saw_pong) {
            var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&ready, 1) != 0) {
                const pong = try tls3PeerReadApplicationRecord(fixture.peer_fd, &fixture.pair.client.tls13);
                defer std.testing.allocator.free(pong);
                saw_pong = std.mem.indexOf(u8, pong, "PONG") != null and
                    std.mem.indexOf(u8, pong, "after advisory") != null;
            }
        }
        std.Thread.yield() catch {};
    }
    try std.testing.expect(saw_pong);
    try std.testing.expect(conn.recv_armed);
    try std.testing.expect(!conn.closing and !t.engine.tls13.read_failed);
}

fn tls3PeerReadApplicationRecord(fd: i32, client: *tls_client_mod.Client) ![]u8 {
    var record: [tls_record.record_header_len + 16 * 1024 + 32]u8 = undefined;
    var have: usize = 0;
    var want: usize = tls_record.record_header_len;
    while (have < want) {
        var ready = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2_000) == 0) return error.TestTimeout;
        const n = try readFd(fd, record[have..want]);
        if (n == 0) return error.TestUnexpectedResult;
        have += n;
        if (want == tls_record.record_header_len and have == want) {
            want += @as(usize, std.mem.readInt(u16, record[3..5], .big));
            if (want > record.len) return error.RecordOverflow;
        }
    }
    return client.decrypt(record[0..want]);
}

fn tls3ServerKernelTxDrain(fixture: *Tls3ServerFixture, conn: *ConnState) ![]u8 {
    const a = std.testing.allocator;
    try std.testing.expect(!conn.send_armed and conn.tls_tx_offloaded);
    const queued = try daemonOutputQueued(a, conn);
    defer a.free(queued);
    try std.testing.expect(queued.len != 0);
    try writeAllFd(conn.fd, queued);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    var scratch: [4096]u8 = undefined;
    var record_len: ?usize = null;
    while (record_len == null or wire.items.len < record_len.?) {
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2_000) == 0) return error.TestTimeout;
        const n = try readFd(fixture.peer_fd, &scratch);
        if (n == 0) return error.TestUnexpectedResult;
        try wire.appendSlice(a, scratch[0..n]);
        if (record_len == null and wire.items.len >= tls_record.record_header_len)
            record_len = tls_record.record_header_len + @as(usize, std.mem.readInt(u16, wire.items[3..5], .big));
    }
    try std.testing.expectEqual(record_len.?, wire.items.len);
    const plain = try fixture.pair.client.tls13.decrypt(wire.items);
    conn.send_len = 0;
    conn.send_offset = 0;
    conn.send_overflow.clearRetainingCapacity();
    return plain;
}

test "TLS3 kTLS user_canceled releases both TX owners without more peer input" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    try tls3KernelUserCanceledKeepsPeerLive(false);
    try tls3KernelUserCanceledKeepsPeerLive(true);
}

// This fixture uses real TCP kTLS, submits the physical queue to the owner
// ring and lets actual CQEs retire it. The peer proves the control did not
// overtake any previously accepted plaintext, including an overflow suffix.
fn tls3ServerKernelPrefix(suite: u16, kernel_rx: bool, armed: bool, overflow: bool, sq_pressure: bool, clean_close: bool, quiesce_pressure: bool) !void {
    // This host's TCP ULP list has no `tls`. Attaching kTLS is KtlsUlpUnsupported.
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.createTransport(suite, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    const t = conn.tls.?;
    conn.test_sendq_capture = false;
    try t.enableKtlsTx(conn.fd);
    conn.tls_tx_offloaded = true;
    if (kernel_rx) {
        try t.enableKtlsRx(conn.fd);
        conn.tls_rx_offloaded = true;
    }
    var small: i32 = 1024;
    try posix.setsockopt(conn.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&small));
    if (clean_close) {
        // Make the close observer race deterministic: TCP can accept this
        // entire fixture before the peer application starts reading it.
        var receive_capacity: i32 = 128 * 1024;
        try posix.setsockopt(fixture.peer_fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&receive_capacity));
        // The largest prefix is 32KiB; 64KiB also covers all TLS framing,
        // the KeyUpdate reply and the accepted short suffix.
        try std.testing.expect(try kernel_linux.readU32Option(fixture.peer_fd, posix.SOL.SOCKET, posix.SO.RCVBUF) >= 64 * 1024);
    }
    const prefix = try a.alloc(u8, if (overflow) 32768 else 128);
    defer a.free(prefix);
    @memset(prefix, 'k');
    try appendSecuredToConn(conn, prefix);
    const old_secret = t.engine.tls13.server_app_secret;
    if (armed) {
        try fixture.server.armSendIfNeeded(conn);
        try std.testing.expect(conn.send_armed);
    }
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 2, 3 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    if (kernel_rx) {
        try writeAllFd(fixture.peer_fd, request);
        var ready = [_]posix.pollfd{.{ .fd = conn.fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
        const rc = linux.recvfrom(conn.fd, conn.recv_buf[0..].ptr, conn.recv_buf.len, linux.MSG.DONTWAIT, null, null);
        try std.testing.expectEqual(posix.E.IO, posix.errno(rc));
        try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(fixture.id, conn));
    } else try fixture.server.driveTls(fixture.id, conn, request);
    const prefix_before_append = conn.tls_kernel_prefix_remaining;
    const submitted_before_append = conn.send_submitted_len;
    if (clean_close) {
        try std.testing.expectEqual(Server.DeliveryOutcome.delivered, fixture.server.enqueueDeliveryMaybeClose(fixture.id, "new suffix held behind kernel prefix", true, "completed drain-close"));
        try std.testing.expect(conn.closing);
    } else try appendSecuredToConn(conn, "new suffix held behind kernel prefix");
    try std.testing.expectEqual(prefix_before_append, conn.tls_kernel_prefix_remaining);
    try std.testing.expectEqual(submitted_before_append, conn.send_submitted_len);
    if (armed) {
        // The real armed physical row cannot be silently omitted or exported
        // as quiescent merely because engine metadata itself is copyable.
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(a);
        var blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (blobs.items) |blob| a.free(blob);
            blobs.deinit(a);
        }
        var fds: [1]i32 = undefined;
        var fd_count: usize = 0;
        var counts = Server.SealCounts{};
        const flags = linux.fcntl(conn.fd, linux.F.GETFD, 0);
        fixture.server.sealShardClients(&fixture.server.reactors[0], &pieces, &blobs, &fds, &fd_count, &counts);
        try std.testing.expectEqual(@as(usize, 1), counts.clients_expected);
        try std.testing.expectEqual(@as(usize, 0), counts.clients);
        try std.testing.expectEqual(@as(usize, 0), fd_count);
        try std.testing.expectEqual(@as(usize, 0), pieces.items.len);
        try std.testing.expectEqual(flags, linux.fcntl(conn.fd, linux.F.GETFD, 0));
    }
    var timeout = linux.kernel_timespec{ .sec = 60, .nsec = 0 };
    if (sq_pressure) {
        var full = false;
        for (0..128) |_| {
            fixture.server.rx().ring.submitTimeout(timer_token, &timeout) catch |err| switch (err) {
                error.SubmissionQueueFull => {
                    full = true;
                    break;
                },
                else => return err,
            };
        }
        try std.testing.expect(full);
        try std.testing.expect(try fixture.server.activatePendingSocketIo());
        try std.testing.expect(!conn.send_armed and !conn.recv_armed);
        try std.testing.expectEqual(@as(usize, 0), conn.send_submitted_len);
        try std.testing.expect(!conn.activation_recv_required);
        try std.testing.expectEqual(prefix_before_append, conn.tls_kernel_prefix_remaining);
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.activatePendingSocketIo();
        try std.testing.expect(conn.send_armed);
        try std.testing.expect(!conn.recv_armed);
    } else {
        try fixture.server.progressTlsControl(conn);
        try fixture.server.armSendIfNeeded(conn);
    }

    if (quiesce_pressure) {
        // Submit into real socket pressure without reading the peer. Let one
        // positive CQE retire its exact span, then cancel the still-owned retry.
        var pressure_handler: CompletionHandler = .{ .server = fixture.server };
        var pressure_cqes: [8]reactor_backend.CompletionBuffer = undefined;
        for (0..2000) |_| {
            _ = try fixture.server.rx().ring.submit();
            _ = try fixture.server.rx().ring.reapCompletions(&pressure_cqes, 0, &pressure_handler);
            if (pressure_handler.err) |err| return err;
            if (conn.tls_kernel_prefix_remaining < prefix_before_append and conn.send_armed) break;
        }
        try std.testing.expect(conn.tls_kernel_prefix_remaining > 0 and conn.tls_kernel_prefix_remaining < prefix_before_append);
        try std.testing.expect(conn.send_armed);
        const remaining = conn.tls_kernel_prefix_remaining;
        try fixture.server.quiesceOwnedSocketIo();
        try std.testing.expect(fixture.server.ownedSocketIoQuiesced());
        try std.testing.expect(!conn.send_armed and !conn.recv_armed and !conn.send_cancel_pending);
        try std.testing.expectEqual(@as(usize, 0), conn.send_submitted_len);
        try std.testing.expectEqual(@as(usize, 0), conn.send_submitted_offset);
        try std.testing.expect(conn.tls_kernel_prefix_remaining <= remaining);
        try std.testing.expectEqual(@as(usize, "new suffix held behind kernel prefix".len), sendq.wireBacklog(conn) - @as(usize, @intCast(conn.tls_kernel_prefix_remaining)));
        const capture = try tls3ServerCapture(conn);
        defer a.free(capture);
        const snapshot = try tls_snapshot.decodeCurrent(capture);
        try std.testing.expectEqual(conn.tls_kernel_prefix_remaining, snapshot.kernel_tx_prefix_remaining);
        // This production failure-resume path rearms the remaining OLD prefix,
        // never a forbidden RECV prerequisite or the accepted new suffix.
        fixture.server.resumeOwnedSocketIo();
        try std.testing.expect(!fixture.server.rx().socket_io_quiescing);
    }

    var handler: CompletionHandler = .{ .server = fixture.server };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var cipher: std.ArrayList(u8) = .empty;
    defer cipher.deinit(a);
    var plain: std.ArrayList(u8) = .empty;
    defer plain.deinit(a);
    var replies: usize = 0;
    var suffix: std.ArrayList(u8) = .empty;
    defer suffix.deinit(a);
    var scratch: [1024]u8 = undefined;
    var complete = false;
    var peer_eof = false;
    var read_after_retirement = false;
    var close_notify_seen = false;
    for (0..2000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        _ = try fixture.server.activatePendingSocketIo();
        if (clean_close and fixture.server.rx().clients.get(fixture.id) != null) {
            // Retiring the sending row only proves kernel acceptance. Hold
            // application reads until then, keeping the original 1ms/iteration
            // budget, so success must drain ciphertext after physical removal.
            try std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
            continue;
        }
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) {
                if (!clean_close) return error.TestUnexpectedResult;
                peer_eof = true;
            } else if (clean_close) read_after_retirement = true;
            try cipher.appendSlice(a, scratch[0..n]);
        }
        while (cipher.items.len >= 5) {
            const len = 5 + @as(usize, std.mem.readInt(u16, cipher.items[3..5], .big));
            if (cipher.items.len < len) break;
            // A clean close ends with one kernel control close_notify
            // (RFC 8446 §6.1); nothing may follow it.
            try std.testing.expect(!close_notify_seen);
            const read = fixture.pair.client.tls13.decryptApp(cipher.items[0..len]) catch |err| {
                // RFC 8446 §6.1: the client engine reports close_notify as EndOfStream.
                if (err != error.EndOfStream or !clean_close) return err;
                try std.testing.expectEqual(@import("../../proto/tls_alert.zig").AlertDescription.close_notify, fixture.pair.client.tls13.last_alert.?.description);
                close_notify_seen = true;
                std.mem.copyForwards(u8, cipher.items[0 .. cipher.items.len - len], cipher.items[len..]);
                cipher.shrinkRetainingCapacity(cipher.items.len - len);
                continue;
            };
            switch (read) {
                .application_data => |bytes| {
                    defer a.free(bytes);
                    if (replies == 0) try plain.appendSlice(a, bytes) else {
                        try std.testing.expectEqual(@as(usize, 1), replies);
                        try suffix.appendSlice(a, bytes);
                    }
                },
                .control => {
                    // An actual authenticated reply under the old epoch must
                    // follow the whole old plaintext prefix, never just its
                    // first inline portion or the first partial CQE.
                    try std.testing.expectEqualSlices(u8, prefix, plain.items);
                    try std.testing.expectEqual(@as(usize, 0), suffix.items.len);
                    replies += 1;
                },
            }
            std.mem.copyForwards(u8, cipher.items[0 .. cipher.items.len - len], cipher.items[len..]);
            cipher.shrinkRetainingCapacity(cipher.items.len - len);
        }
        if (clean_close) {
            // conn and t were freed when the row retired. Only the independent
            // peer owns this observation now; EOF, not server-row removal,
            // establishes that all accepted ciphertext has been observed.
            if (peer_eof) {
                complete = plain.items.len == prefix.len and replies == 1 and close_notify_seen and
                    suffix.items.len == "new suffix held behind kernel prefix".len and cipher.items.len == 0;
                break;
            }
            continue;
        }
        if (!conn.send_armed and sendq.wireBacklog(conn) == 0 and !t.tx_ku_reply_pending and
            t.control_phase == .none and plain.items.len == prefix.len and replies == 1 and
            suffix.items.len == "new suffix held behind kernel prefix".len and cipher.items.len == 0)
        {
            complete = true;
            break;
        }
    }
    if (!complete) {
        const row_live = fixture.server.rx().clients.get(fixture.id) != null;
        std.debug.print("kernel prefix observer suite={x} rx={} clean_close={} row_live={} eof={} after_retirement={} plain={}/{} replies={} suffix={} cipher={}\n", .{ suite, kernel_rx, clean_close, row_live, peer_eof, read_after_retirement, plain.items.len, prefix.len, replies, suffix.items.len, cipher.items.len });
        if (row_live) std.debug.print("kernel prefix armed={} overflow={} phase={s} prefix={} credit={} wire={} sendarmed={}\n", .{ armed, overflow, @tagName(t.control_phase), conn.tls_kernel_prefix_remaining, conn.tls_control_charge, sendq.wireBacklog(conn), conn.send_armed });
    }
    try std.testing.expect(complete);
    try std.testing.expectEqualStrings("new suffix held behind kernel prefix", suffix.items);
    if (clean_close) {
        try std.testing.expect(read_after_retirement and peer_eof);
        try std.testing.expect(fixture.server.rx().clients.get(fixture.id) == null);
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
        try std.testing.expectEqual(@as(usize, 0), try readFd(fixture.peer_fd, &scratch));
        return;
    }
    try tls3ServerAssertKernelTuple(suite, conn.fd, .tx, &fixture.pair.client.tls13.server_app_secret, 1);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_control_charge);
    try std.testing.expectEqualSlices(u8, &fixture.pair.client.tls13.server_app_secret, &t.engine.tls13.server_app_secret);
    try std.testing.expect(!std.mem.eql(u8, &old_secret, &t.engine.tls13.server_app_secret));
    try std.testing.expect(!conn.closing);
    try appendSecuredToConn(conn, "new epoch after kernel prefix");
    try fixture.server.armSendIfNeeded(conn);
    for (0..2000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        _ = try fixture.server.activatePendingSocketIo();
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) return error.TestUnexpectedResult;
            try cipher.appendSlice(a, scratch[0..n]);
        }
        if (cipher.items.len >= 5 and cipher.items.len == 5 + @as(usize, std.mem.readInt(u16, cipher.items[3..5], .big)) and !conn.send_armed) break;
    }
    const after = try fixture.pair.decode(cipher.items);
    defer a.free(after);
    try std.testing.expectEqualStrings("new epoch after kernel prefix", after);
}

test "TLS3: funded kernel TX old inline and overflow FIFO precede KU under actual CQEs" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| {
        for ([_]bool{ false, true }) |rx| {
            for ([_]bool{ false, true }) |armed| {
                for ([_]bool{ false, true }) |overflow| try tls3ServerKernelPrefix(suite, rx, armed, overflow, false, false, false);
            }
        }
    }
}

test "TLS3: actual SQ-full kernel old-prefix retry bypasses forbidden receive and overflow fast-return" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| try tls3ServerKernelPrefix(suite, false, false, true, true, false, false);
}

test "TLS3: actual clean close progresses held KU before accepted kernel suffix and EOF" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]bool{ false, true }) |rx| try tls3ServerKernelPrefix(suite, rx, true, true, false, true, false);
}

test "TLS3: Server config-admitted txrx attaches and rekeys both kernel directions" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| {
        var fixture = try Tls3ServerFixture.createTransport(suite, true);
        defer fixture.deinit();
        server_mod.current_reactor = &fixture.server.reactors[0];
        const conn = fixture.connection();
        const offload = managed_boot.resolveKtlsOffload(.txrx, true);
        try std.testing.expect(offload.tx and offload.rx);
        fixture.server.config.tls_ktls_tx = offload.tx;
        fixture.server.config.tls_ktls_rx = offload.rx;

        try fixture.server.driveTls(fixture.id, conn, "");
        try std.testing.expect(conn.tls_tx_offloaded);
        try std.testing.expect(conn.tls_rx_offloaded);
        try std.testing.expect(!conn.closing);

        try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 2, 3 });
        const request = (try fixture.pair.client.tls13.takePendingSend()).?;
        defer a.free(request);
        try writeAllFd(fixture.peer_fd, request);
        var ready = [_]posix.pollfd{.{ .fd = conn.fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
        const rc = linux.recvfrom(conn.fd, conn.recv_buf[0..].ptr, conn.recv_buf.len, linux.MSG.DONTWAIT, null, null);
        try std.testing.expectEqual(posix.E.IO, posix.errno(rc));
        try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(fixture.id, conn));
        // The read turn leaves the requested TX reply pending; the scheduler's
        // next control turn sends it under the old epoch and installs the new one.
        for (0..10) |_| {
            try fixture.server.progressTlsControl(conn);
            if (!conn.tls.?.tx_ku_reply_pending) break;
        }
        try std.testing.expect(!conn.tls.?.tx_ku_reply_pending);
        // The budget-5 control turn sends the whole KeyUpdate as one typed record.
        var reply_wire: [64]u8 = undefined;
        var reply_len: usize = 0;
        while (reply_len < 5) {
            var reply_ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&reply_ready, 2000) == 0) return error.TestTimeout;
            reply_len += try readFd(fixture.peer_fd, reply_wire[reply_len..5]);
        }
        const reply_record_len = 5 + @as(usize, std.mem.readInt(u16, reply_wire[3..5], .big));
        while (reply_len < reply_record_len) {
            var reply_ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&reply_ready, 2000) == 0) return error.TestTimeout;
            reply_len += try readFd(fixture.peer_fd, reply_wire[reply_len..reply_record_len]);
        }
        const reply = try fixture.pair.decode(reply_wire[0..reply_record_len]);
        defer a.free(reply);
        try std.testing.expectEqual(@as(usize, 0), reply.len);
        try std.testing.expectEqualSlices(u8, &fixture.pair.client.tls13.server_app_secret, &conn.tls.?.engine.tls13.server_app_secret);
        try std.testing.expectEqualSlices(u8, &fixture.pair.client.tls13.client_app_secret, &conn.tls.?.engine.tls13.client_app_secret);

        // Kernel TX: the queue holds plaintext; write it raw and decode the
        // kernel-encrypted record on the peer.
        try appendSecuredToConn(conn, "config txrx new server epoch");
        const queued_plain = try daemonOutputQueued(a, conn);
        defer a.free(queued_plain);
        conn.send_len = 0;
        conn.send_offset = 0;
        conn.send_overflow.clearRetainingCapacity();
        try writeAllFd(conn.fd, queued_plain);
        var server_wire: [128]u8 = undefined;
        var server_len: usize = 0;
        while (server_len < 5) {
            var server_ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&server_ready, 2000) == 0) return error.TestTimeout;
            server_len += try readFd(fixture.peer_fd, server_wire[server_len..5]);
        }
        const server_record_len = 5 + @as(usize, std.mem.readInt(u16, server_wire[3..5], .big));
        while (server_len < server_record_len) {
            var server_ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&server_ready, 2000) == 0) return error.TestTimeout;
            server_len += try readFd(fixture.peer_fd, server_wire[server_len..server_record_len]);
        }
        const server_plain = try fixture.pair.decode(server_wire[0..server_record_len]);
        defer a.free(server_plain);
        try std.testing.expectEqualStrings("config txrx new server epoch", server_plain);
        try std.testing.expect(!conn.closing);
        server_mod.current_reactor = null;
    }
}

test "TLS3: actual positive SEND cancel race carries kernel prefix and resumes exact FIFO" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]bool{ false, true }) |rx| try tls3ServerKernelPrefix(suite, rx, true, true, false, false, true);
}

// Independent AEAD verification remains usable after the real peer has
// entered its terminal fatal-alert state. Keys came from the signed handshake.
fn tls3ServerOpenTerminalPrefixT(comptime A: type, key: []const u8, iv: [12]u8, seq: u64, wire: []const u8) ![]u8 {
    const a = std.testing.allocator;
    const record = try tls_record.parseCiphertext(wire);
    if (record.encrypted_record.len < A.tag_length) return error.TestUnexpectedResult;
    const n = record.encrypted_record.len - A.tag_length;
    const inner = try a.alloc(u8, n);
    defer a.free(inner);
    const aad = record.headerBytes();
    try A.decrypt(inner, record.encrypted_record[0..n], record.encrypted_record[n..][0..A.tag_length].*, &aad, tls_record.deriveNonce(iv, seq), key[0..A.key_length].*);
    const plain = try tls_record.decodeInnerPlaintext(inner);
    try std.testing.expectEqual(tls_record.ContentType.application_data, plain.content_type);
    return a.dupe(u8, plain.content);
}

fn tls3ServerPeerFatal(suite: u16, kernel_tx: bool) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.createTransport(suite, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const physical = fixture.connection();
    const token = physical.token;
    const id = fixture.id;
    const t = physical.tls.?;
    physical.test_sendq_capture = false;
    if (kernel_tx) {
        try t.enableKtlsTx(physical.fd);
        physical.tls_tx_offloaded = true;
    }
    try t.enableKtlsRx(physical.fd);
    physical.tls_rx_offloaded = true;
    const keys = fixture.pair.client.tls13.server_app_keys;
    const rx_seq = fixture.pair.client.tls13.app_read_seq;
    const prefix: [128]u8 = @splat('f');
    try appendSecuredToConn(physical, &prefix);
    try fixture.server.armSendIfNeeded(physical);
    try std.testing.expect(physical.send_armed);
    const submitted = physical.send_submitted_len;
    const fatal = fixture.pair.client.tls13.takeAlert(error.RecordAuthenticationFailed).?;
    defer a.free(fatal);
    try writeAllFd(fixture.peer_fd, fatal);
    var readable = [_]posix.pollfd{.{ .fd = physical.fd, .events = posix.POLL.IN, .revents = 0 }};
    if (try posix.poll(&readable, 2000) == 0) return error.TestTimeout;
    const rc = linux.recvfrom(physical.fd, physical.recv_buf[0..].ptr, physical.recv_buf.len, linux.MSG.DONTWAIT, null, null);
    try std.testing.expectEqual(posix.E.IO, posix.errno(rc));
    try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(id, physical));
    try std.testing.expect(physical.send_armed);
    try std.testing.expectEqual(submitted, physical.send_submitted_len);
    try appendSecuredToConn(physical, "unpublished fatal suffix must disappear");
    try std.testing.expectEqual(submitted, physical.send_submitted_len);
    var handler: CompletionHandler = .{ .server = fixture.server };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var received: std.ArrayList(u8) = .empty;
    defer received.deinit(a);
    var scratch: [1024]u8 = undefined;
    var eof = false;
    for (0..2000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        _ = try fixture.server.activatePendingSocketIo();
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) {
                eof = true;
                break;
            }
            try received.appendSlice(a, scratch[0..n]);
        }
    }
    try std.testing.expect(eof);
    try std.testing.expect(fixture.server.rx().clients.get(id) == null);
    try std.testing.expectError(error.ClientNotFound, fixture.server.connForToken(token));
    // Only the already submitted prefix survives. There is no response alert,
    // KU or unsubmitted application suffix in either transmit mode.
    try std.testing.expectEqual(@as(usize, prefix.len + 22), received.items.len);
    const decoded = switch (suite) {
        0x1301 => try tls3ServerOpenTerminalPrefixT(std.crypto.aead.aes_gcm.Aes128Gcm, &keys.key, keys.iv, rx_seq, received.items),
        0x1302 => try tls3ServerOpenTerminalPrefixT(std.crypto.aead.aes_gcm.Aes256Gcm, &keys.key, keys.iv, rx_seq, received.items),
        0x1303 => try tls3ServerOpenTerminalPrefixT(std.crypto.aead.chacha_poly.ChaCha20Poly1305, &keys.key, keys.iv, rx_seq, received.items),
        else => unreachable,
    };
    defer a.free(decoded);
    try std.testing.expectEqualSlices(u8, &prefix, decoded);
}

test "TLS3: authenticated peer fatal after armed prefix retires exact physical generation without reply or suffix" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]bool{ false, true }) |tx| try tls3ServerPeerFatal(suite, tx);
}

fn tls3ServerCaptureAdoptFaults(suite: u16, kernel: bool) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.createTransport(suite, kernel);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const original = fixture.connection();
    const original_fd = original.fd;
    if (kernel) {
        try original.tls.?.enableKtlsTx(original_fd);
        original.tls_tx_offloaded = true;
        try original.tls.?.enableKtlsRx(original_fd);
        original.tls_rx_offloaded = true;
    }
    const prefix = try a.alloc(u8, 20000);
    defer a.free(prefix);
    @memset(prefix, 'o');
    try appendSecuredToConn(original, prefix);
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 1, 4 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    if (kernel) {
        try writeAllFd(fixture.peer_fd, request);
        var ready = [_]posix.pollfd{.{ .fd = original_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2000) == 0) return error.TestTimeout;
        const rc = linux.recvfrom(original_fd, original.recv_buf[0..].ptr, original.recv_buf.len, linux.MSG.DONTWAIT, null, null);
        try std.testing.expectEqual(posix.E.IO, posix.errno(rc));
        try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(fixture.id, original));
    } else try fixture.server.driveTls(fixture.id, original, request);
    try appendSecuredToConn(original, "accepted staged suffix");
    const exact = try tls3ServerCapture(original);
    defer a.free(exact);
    const queue = try daemonOutputQueued(a, original);
    defer a.free(queue);
    const before_b = original.tls_kernel_prefix_remaining;
    const before_credit = original.tls_control_charge;
    const fd_flags = portable_test_system.fcntl(original_fd, posix.F.GETFD, @as(c_int, 0));
    var capture_success = false;
    var capture_failures: usize = 0;
    for (0..256) |index| {
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
        if (tls3ServerCaptureWithAllocator(original, fault.allocator())) |bytes| {
            defer fault.allocator().free(bytes);
            try std.testing.expectEqualSlices(u8, exact, bytes);
            capture_success = true;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            capture_failures += 1;
        }
        const after = try tls3ServerCapture(original);
        defer a.free(after);
        try std.testing.expectEqualSlices(u8, exact, after);
        try std.testing.expectEqual(before_b, original.tls_kernel_prefix_remaining);
        try std.testing.expectEqual(before_credit, original.tls_control_charge);
        try std.testing.expectEqual(fd_flags, portable_test_system.fcntl(original_fd, posix.F.GETFD, @as(c_int, 0)));
        if (capture_success) break;
    }
    try std.testing.expect(capture_success and capture_failures > 1);
    var session = original.session.snapshot();
    session.fd = original_fd;
    session.was_secured = true;
    session.was_websocket = true;
    const ws: ws_snapshot.Snapshot = .{ .fd = original_fd, .phase_open = true, .tx = "retained WS suffix" };
    const ts = try tls_snapshot.decodeCurrent(exact);
    var adopt_success = false;
    var adopt_failures: usize = 0;
    for (0..256) |index| {
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = std.math.maxInt(usize) });
        const successor = try createTestServer(fault.allocator(), fixture.server.config);
        defer {
            successor.deinit();
            fault.allocator().destroy(successor);
        }
        server_mod.current_reactor = &successor.reactors[0];
        fault.fail_index = fault.alloc_index + index;
        const accepted = successor.adoptInheritedClient(session, ts, ws, false);
        fault.fail_index = std.math.maxInt(usize);
        if (accepted) {
            const adopted = successor.adoptedConnByFd(original_fd).?;
            adopted.fd = -1; // leave predecessor descriptor custody unchanged
            try std.testing.expect(!adopted.send_armed and !adopted.recv_armed);
            try std.testing.expectEqual(before_b, adopted.tls_kernel_prefix_remaining);
            try std.testing.expectEqual(before_credit, adopted.tls_control_charge);
            try std.testing.expectEqualStrings("retained WS suffix", adopted.ws.?.tx_buf[0..adopted.ws.?.tx_len]);
            const adopted_queue = try daemonOutputQueued(a, adopted);
            defer a.free(adopted_queue);
            try std.testing.expectEqualSlices(u8, queue, adopted_queue);
            adopt_success = true;
        } else {
            adopt_failures += 1;
            try std.testing.expectEqual(@as(usize, 0), successor.reactors[0].clients.len());
            try std.testing.expect(successor.world.findNick("Tls3Owner") == null);
        }
        server_mod.current_reactor = &fixture.server.reactors[0];
        const after = try tls3ServerCapture(original);
        defer a.free(after);
        try std.testing.expectEqualSlices(u8, exact, after);
        // Successful inert adoption deliberately restores exec hygiene after
        // its final fallible stage; every refused attempt leaves flags exact.
        const expected_flags = if (accepted) fd_flags | posix.FD_CLOEXEC else fd_flags;
        try std.testing.expectEqual(expected_flags, portable_test_system.fcntl(original_fd, posix.F.GETFD, @as(c_int, 0)));
        if (adopt_success) break;
    }
    try std.testing.expect(adopt_success and adopt_failures >= 4);
}

test "TLS3: paired capture and physical adoption every allocation fault retains queue cursor keys FD and WS suffix" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| {
        try tls3ServerCaptureAdoptFaults(suite, false);
        if (builtin.os.tag == .linux and ktls.probeUlpSupport()) try tls3ServerCaptureAdoptFaults(suite, true);
    }
}

fn tls3ServerBufferedParser(suite: u16, oversized: bool) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(suite);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const physical = fixture.connection();
    const token = physical.token;
    physical.test_sendq_capture = false;
    physical.recvq_cap = 32;
    const sibling_id = try addTestLocalClient(fixture.server, "Tls3Sibling", null);
    const sibling = fixture.server.connFor(sibling_id).?;
    sibling.session.restore(.{ .nick = "Tls3Sibling", .username = "sibling", .realname = "TLS3 sibling" });
    try appendSecuredToConn(physical, "old prefix before buffered parser");
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 1, 4 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    const overlong: [64]u8 = @splat('x');
    const application = try fixture.pair.client.tls13.encrypt(if (oversized) &overlong else "PONG :healthy\r\n");
    defer a.free(application);
    const receive = try std.mem.concat(a, u8, &.{ request, application });
    defer a.free(receive);
    try fixture.server.driveTls(fixture.id, physical, receive);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.userspace_requested_ku_held, physical.tls.?.control_phase);
    try std.testing.expect(physical.tls.?.hasCompleteBufferedInbound());
    try std.testing.expect(!physical.closing);
    try fixture.server.armSendIfNeeded(physical);
    try std.testing.expect(physical.send_armed);
    var handler: CompletionHandler = .{ .server = fixture.server };
    var cqes: [8]reactor_backend.CompletionBuffer = undefined;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    var scratch: [1024]u8 = undefined;
    var completed = false;
    for (0..2000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&cqes, 0, &handler);
        // A malformed line must retire this generation, never stop the reactor.
        try std.testing.expect(handler.err == null);
        _ = try fixture.server.activatePendingSocketIo();
        var readable = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&readable, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) {
                try std.testing.expect(oversized);
                completed = true;
                break;
            }
            try wire.appendSlice(a, scratch[0..n]);
        }
        if (!oversized) if (fixture.server.connFor(fixture.id)) |current| {
            if (!current.send_armed and sendq.wireBacklog(current) == 0 and !current.tls.?.hasCompleteBufferedInbound()) {
                completed = true;
                break;
            }
        };
    }
    try std.testing.expect(completed);
    if (oversized) {
        try std.testing.expect(fixture.server.connFor(fixture.id) == null);
        try std.testing.expectError(error.ClientNotFound, fixture.server.connForToken(token));
    } else try std.testing.expect(!fixture.connection().closing);
    try std.testing.expect(!sibling.closing);
    try std.testing.expect(try fixture.server.driveClientBytes(sibling_id, sibling, "PONG :sibling-still-live\r\n"));
    try std.testing.expect(!sibling.closing);
    const plaintext = try fixture.pair.decode(wire.items);
    defer a.free(plaintext);
    try std.testing.expectEqualStrings("old prefix before buffered parser", plaintext);
}

test "TLS3: SEND completion buffered parser failure retires one generation and keeps sibling live" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| {
        try tls3ServerBufferedParser(suite, false);
        try tls3ServerBufferedParser(suite, true);
    }
}

fn tls3ServerBufferedRetirement(suite: u16, closing_before: bool) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(suite);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const physical = fixture.connection();
    const token = physical.token;
    const prefix = "old prefix before buffered retirement";
    const suffix = "accepted suffix before buffered retirement";
    try appendSecuredToConn(physical, prefix);
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 1, 4 });
    const first = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(first);
    const overlong: [64]u8 = @splat('x');
    const command = if (closing_before) try a.dupe(u8, "JOIN #after-close\r\n") else try std.mem.concat(a, u8, &.{ "PING :retained-output\r\n", &overlong });
    defer a.free(command);
    const application = try fixture.pair.client.tls13.encrypt(command);
    defer a.free(application);
    var inbound: std.ArrayList(u8) = .empty;
    defer inbound.deinit(a);
    try inbound.appendSlice(a, first);
    try inbound.appendSlice(a, application);
    if (!closing_before) {
        physical.recvq_cap = 32;
        // The second authenticated request is held behind newly published wire
        // while its preceding PING creates another accepted deferred response.
        try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 2, 3 });
        const second = (try fixture.pair.client.tls13.takePendingSend()).?;
        defer a.free(second);
        try inbound.appendSlice(a, second);
    }
    try fixture.server.driveTls(fixture.id, physical, inbound.items);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.userspace_requested_ku_held, physical.tls.?.control_phase);
    try std.testing.expect(physical.tls.?.hasCompleteBufferedInbound());
    try std.testing.expect(!physical.closing);
    physical.test_sendq_capture = false;
    if (closing_before) {
        try std.testing.expectEqual(Server.DeliveryOutcome.delivered, fixture.server.enqueueDeliveryMaybeClose(fixture.id, suffix, true, "accepted preexisting close"));
        try std.testing.expect(physical.closing);
    } else {
        try appendSecuredToConn(physical, suffix);
        try fixture.server.armSendIfNeeded(physical);
    }
    try std.testing.expect(physical.send_armed);
    try std.testing.expect(physical.tls_deferred_plain.items.len != 0);
    try std.testing.expect(physical.tls_deferred_charge != 0);
    try std.testing.expect(try fixture.server.connForToken(token) == physical);
    var handler: CompletionHandler = .{ .server = fixture.server };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    var scratch: [2048]u8 = undefined;
    var eof = false;
    for (0..2_000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        _ = try fixture.server.activatePendingSocketIo();
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) {
                eof = true;
                break;
            }
            try wire.appendSlice(a, scratch[0..n]);
        }
    }
    try std.testing.expect(eof);
    try std.testing.expectError(error.ClientNotFound, fixture.server.connForToken(token));
    const Usage = struct {
        joins: u64 = 0,
        pings: u64 = 0,
        fn collect(self: *@This(), row: command_usage.CommandUsage.Row) anyerror!void {
            if (std.mem.eql(u8, row.name, "JOIN")) self.joins += row.count;
            if (std.mem.eql(u8, row.name, "PING")) self.pings += row.count;
        }
    };
    var usage: Usage = .{};
    try fixture.server.command_usage.forEach(&usage, Usage.collect);
    try std.testing.expectEqual(@as(u64, 0), usage.joins);
    try std.testing.expectEqual(@as(u64, if (closing_before) 0 else 1), usage.pings);
    try std.testing.expect(!fixture.server.world.channelExists("#after-close"));
    // A healthy close ends with exactly one close_notify (RFC 8446 §6.1); the
    // terminal-failure variant never sends one after a failure. (Before
    // graceful closure existed, both ended in a bare FIN.)
    const plain = if (closing_before) try fixture.pair.decodeClosed(wire.items) else try fixture.pair.decode(wire.items);
    defer a.free(plain);
    // Healthy close completes every accepted output. Terminal IRC policy
    // disposes unsent output rather than publishing a response after failure.
    try std.testing.expectEqualStrings(if (closing_before) prefix ++ suffix else prefix, plain);
}

test "TLS3: buffered overlong input terminally disposes a second held KU and its accepted plaintext" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| try tls3ServerBufferedRetirement(suite, false);
}

test "TLS3: drain-close completes requested KU without dispatching buffered application commands" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| try tls3ServerBufferedRetirement(suite, true);
}

fn tls3PeerReadAll(fd: i32, out: *std.ArrayList(u8)) !void {
    var scratch: [2048]u8 = undefined;
    while (true) {
        var ready = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2_000) == 0) return error.TestTimeout;
        const n = try readFd(fd, &scratch);
        if (n == 0) return;
        try out.appendSlice(std.testing.allocator, scratch[0..n]);
    }
}

test "TLS close_notify: a peer close_notify is a clean EOF answered with our close_notify" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    conn.tls_handshake_finished = true;
    const failures_before = fixture.server.tls_stats.failureCount(server_stats.TlsStats.classifyFailure(error.TlsAlert));
    const bye = try fixture.pair.client.tls13.closeNotify();
    defer a.free(bye);
    try fixture.server.driveTls(fixture.id, conn, bye);
    // RFC 8446 §6.1: graceful end of input, not the "TLS peer alert" error
    // path and not a handshake failure.
    try std.testing.expect(conn.closing and conn.tls_peer_close_notify);
    try std.testing.expect(!std.mem.eql(u8, conn.close_reason, "TLS peer alert"));
    try std.testing.expectEqual(failures_before, fixture.server.tls_stats.failureCount(server_stats.TlsStats.classifyFailure(error.TlsAlert)));
    try fixture.server.closeConn(conn.token, conn.close_reason);
    try std.testing.expect(fixture.server.connFor(fixture.id) == null);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    try tls3PeerReadAll(fixture.peer_fd, &wire);
    const plain = try fixture.pair.decodeClosed(wire.items);
    defer a.free(plain);
    try std.testing.expectEqual(@as(usize, 0), plain.len);
}

test "TLS close_notify: preserves sealed software prefix across near rotation before one EOF" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    const t = conn.tls.?;
    conn.tls_handshake_finished = true;
    const limit = try tls_record.tls13RecordLimit(0x1301);
    const initial = limit - 2;
    t.engine.tls13.app_write_seq = initial;
    fixture.pair.client.tls13.app_read_seq = initial;

    const prefix_a = "sealed old-epoch prefix\r\n";
    const prefix_b = "sealed post-rotation prefix\r\n";
    try appendSecuredToConn(conn, prefix_a);
    try std.testing.expectEqual(limit - 1, t.engine.tls13.app_write_seq);
    try appendSecuredToConn(conn, prefix_b);
    try std.testing.expectEqual(@as(u64, 1), t.engine.tls13.app_write_seq);

    const bye = try fixture.pair.client.tls13.closeNotify();
    defer a.free(bye);
    try fixture.server.driveTls(fixture.id, conn, bye);
    try std.testing.expect(conn.closing and conn.tls_peer_close_notify);
    try std.testing.expect(!conn.tls_discard_unsent);
    try std.testing.expect(!conn.send_armed and sendq.wireBacklog(conn) != 0);

    const plain = try tls3ServerDrain(&fixture, conn);
    defer a.free(plain);
    try std.testing.expectEqualStrings(prefix_a ++ prefix_b, plain);
    try std.testing.expectEqual(@as(usize, 0), sendq.wireBacklog(conn));

    try fixture.server.closeConn(conn.token, conn.close_reason);
    try std.testing.expect(fixture.server.connFor(fixture.id) == null);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    try tls3PeerReadAll(fixture.peer_fd, &wire);
    const final_plain = try fixture.pair.decodeClosed(wire.items);
    defer a.free(final_plain);
    try std.testing.expectEqual(@as(usize, 0), final_plain.len);
    try std.testing.expectEqual(tls_alert.AlertDescription.close_notify, fixture.pair.client.tls13.last_alert.?.description);
}

test "TLS close_notify: kTLS TX drains armed prefix, drops queued plaintext suffix, and replies once" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.createTransport(0x1301, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    const t = conn.tls.?;
    conn.tls_handshake_finished = true;
    try t.enableKtlsTx(conn.fd);
    conn.tls_tx_offloaded = true;
    const token = conn.token;

    const prefix = try a.alloc(u8, conn.send_buf.len);
    defer a.free(prefix);
    @memset(prefix, 'K');
    const suffix = "queued kernel plaintext suffix must be discarded";
    try appendSecuredToConn(conn, prefix);
    try fixture.server.armSendIfNeeded(conn);
    try std.testing.expect(conn.send_armed);
    try std.testing.expectEqual(prefix.len, conn.send_submitted_len);
    try appendSecuredToConn(conn, suffix);
    try std.testing.expect(sendq.wireBacklog(conn) > conn.send_submitted_len);

    const bye = try fixture.pair.client.tls13.closeNotify();
    defer a.free(bye);
    try fixture.server.driveTls(fixture.id, conn, bye);
    try std.testing.expect(conn.closing and conn.tls_peer_close_notify);
    try std.testing.expect(conn.tls_discard_unsent);
    try std.testing.expect(conn.send_armed);

    var handler: CompletionHandler = .{ .server = fixture.server };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var retired = false;
    for (0..2_000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        try std.testing.expect(handler.err == null);
        _ = try fixture.server.activatePendingSocketIo();
        if (fixture.server.rx().clients.get(fixture.id) == null) {
            retired = true;
            break;
        }
        std.Thread.yield() catch {};
    }
    try std.testing.expect(retired);
    try std.testing.expectError(error.ClientNotFound, fixture.server.connForToken(token));

    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    try tls3PeerReadAll(fixture.peer_fd, &wire);
    const plain = try fixture.pair.decodeClosed(wire.items);
    defer a.free(plain);
    try std.testing.expectEqualSlices(u8, prefix, plain);
    try std.testing.expect(std.mem.indexOf(u8, plain, suffix) == null);
}

test "TLS close_notify: a peer fatal alert keeps the error path and gets no close_notify" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(0x1301);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    conn.tls_handshake_finished = true;
    const fatal = fixture.pair.client.tls13.takeAlert(error.BadHandshake) orelse return error.TestUnexpectedResult;
    defer a.free(fatal);
    try fixture.server.driveTls(fixture.id, conn, fatal);
    try std.testing.expect(conn.closing and conn.tls_terminal_failure and !conn.tls_peer_close_notify);
    try std.testing.expectEqualStrings("TLS peer alert", conn.close_reason);
    try fixture.server.closeConn(conn.token, conn.close_reason);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    try tls3PeerReadAll(fixture.peer_fd, &wire);
    try std.testing.expectEqual(@as(usize, 0), wire.items.len);
}

test "TLS close_notify: terminal Server shutdown sends close_notify to a drained TLS client" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(0x1302);
    server_mod.current_reactor = &fixture.server.reactors[0];
    // Tear the Server down by hand so the peer can be read after deinit.
    fixture.server.deinit();
    a.destroy(fixture.server);
    server_mod.current_reactor = null;
    defer {
        closeFd(fixture.peer_fd);
        fixture.pair.destroy();
    }
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    try tls3PeerReadAll(fixture.peer_fd, &wire);
    const plain = try fixture.pair.decodeClosed(wire.items);
    defer a.free(plain);
    try std.testing.expectEqual(@as(usize, 0), plain.len);
}

const Tls3DrainFault = enum { metadata, tls, sendq };

fn tls3ServerSoftwareCloseRetry(suite: u16, point: Tls3DrainFault, kernel_rx: bool) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.createTransport(suite, kernel_rx);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const physical = fixture.connection();
    if (kernel_rx) {
        try physical.tls.?.enableKtlsRx(physical.fd);
        physical.tls_rx_offloaded = true;
    }
    const token = physical.token;
    const prefix = "old prefix before software close";
    const suffix = try a.alloc(u8, 32_768);
    defer a.free(suffix);
    @memset(suffix, 's');
    try appendSecuredToConn(physical, prefix);
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 3, 2 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    if (kernel_rx) {
        try writeAllFd(fixture.peer_fd, request);
        var ready = [_]posix.pollfd{.{ .fd = physical.fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2_000) == 0) return error.TestTimeout;
        const rc = linux.recvfrom(physical.fd, physical.recv_buf[0..].ptr, physical.recv_buf.len, linux.MSG.DONTWAIT, null, null);
        try std.testing.expectEqual(posix.E.IO, posix.errno(rc));
        try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(fixture.id, physical));
    } else try fixture.server.driveTls(fixture.id, physical, request);
    try std.testing.expectEqual(if (kernel_rx) tls_conn.ControlBarrierPhase.kernel_control_read_held else .userspace_requested_ku_held, physical.tls.?.control_phase);
    physical.test_sendq_capture = false;
    try std.testing.expectEqual(Server.DeliveryOutcome.delivered, fixture.server.enqueueDeliveryMaybeClose(fixture.id, suffix, true, "accepted software close suffix"));
    try std.testing.expect(physical.closing and physical.send_armed);
    const retained = try a.dupe(u8, physical.tls_deferred_plain.items);
    defer a.free(retained);
    const charge = physical.tls_deferred_charge;
    // Reach the ready phase with a metadata failure after real reply custody;
    // a TLS allocator failure before that point would target KU admission.
    var reaching = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    fixture.server.allocator = reaching.allocator();
    var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    defer {
        fixture.server.allocator = a;
        if (fixture.server.connFor(fixture.id)) |live| {
            live.overflow_allocator = a;
            live.tls.?.engine.tls13.allocator = a;
        }
    }
    var handler: CompletionHandler = .{ .server = fixture.server };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    var scratch: [4096]u8 = undefined;
    var stalled = false;
    for (0..2_000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        _ = try fixture.server.activatePendingSocketIo();
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) break;
            try wire.appendSlice(a, scratch[0..n]);
        }
        const live = fixture.server.connFor(fixture.id) orelse break;
        if (!live.send_armed and sendq.wireBacklog(live) == 0 and live.tls.?.control_phase == .software_tail_ready) {
            stalled = true;
            break;
        }
    }
    try std.testing.expect(reaching.has_induced_failure);
    try std.testing.expect(stalled);
    const live = try fixture.server.connForToken(token);
    fixture.server.allocator = a;
    switch (point) {
        .metadata => fixture.server.allocator = fault.allocator(),
        .tls => live.tls.?.engine.tls13.allocator = fault.allocator(),
        .sendq => live.overflow_allocator = fault.allocator(),
    }
    try std.testing.expect(live.closing and !live.tls_terminal_failure);
    try std.testing.expectEqualSlices(u8, retained, live.tls_deferred_plain.items);
    try std.testing.expectEqual(charge, live.tls_deferred_charge);
    try std.testing.expectEqual(@as(u64, 0), live.tls.?.engine.tls13.app_write_seq);
    // A second actual activation under pressure must retain the complete row.
    _ = try fixture.server.activatePendingSocketIo();
    try std.testing.expect(fault.has_induced_failure);
    try std.testing.expect(fixture.server.connFor(fixture.id) != null);
    try std.testing.expectEqualSlices(u8, retained, live.tls_deferred_plain.items);
    try std.testing.expectEqual(charge, live.tls_deferred_charge);
    try std.testing.expectEqual(@as(u64, 0), live.tls.?.engine.tls13.app_write_seq);
    fixture.server.allocator = a;
    live.overflow_allocator = a;
    live.tls.?.engine.tls13.allocator = a;
    var eof = false;
    for (0..2_000) |_| {
        _ = try fixture.server.activatePendingSocketIo();
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) {
                eof = true;
                break;
            }
            try wire.appendSlice(a, scratch[0..n]);
        }
    }
    try std.testing.expect(eof);
    try std.testing.expect(fixture.server.connFor(fixture.id) == null);
    try std.testing.expectError(error.ClientNotFound, fixture.server.connForToken(token));
    // A clean drain-close now ends with one close_notify after the complete
    // accepted plaintext (RFC 8446 §6.1); previously the stream ended in a
    // bare TCP FIN, which this assertion encoded.
    const plain = try fixture.pair.decodeClosed(wire.items);
    defer a.free(plain);
    try std.testing.expectEqual(prefix.len + suffix.len, plain.len);
    try std.testing.expectEqualStrings(prefix, plain[0..prefix.len]);
    try std.testing.expectEqualSlices(u8, suffix, plain[prefix.len..]);
}

test "TLS3: clean software drain-close retains accepted phase3 plaintext through metadata TLS and SendQ OOM" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]Tls3DrainFault{ .metadata, .tls, .sendq }) |point|
        try tls3ServerSoftwareCloseRetry(suite, point, false);
}

test "TLS3: kernel RX with software TX retains clean-close plaintext through every phase3 preparation OOM" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]Tls3DrainFault{ .metadata, .tls, .sendq }) |point|
        try tls3ServerSoftwareCloseRetry(suite, point, true);
}

test "TLS3: an exhausted software tail epoch terminates rather than retrying accepted close output forever" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| {
        server_mod.current_reactor = null;
        var fixture = try Tls3ServerFixture.create(suite);
        defer fixture.deinit();
        server_mod.current_reactor = &fixture.server.reactors[0];
        const physical = fixture.connection();
        try appendSecuredToConn(physical, "prefix before exhausted epoch");
        try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 2, 3 });
        const request = (try fixture.pair.client.tls13.takePendingSend()).?;
        defer a.free(request);
        try fixture.server.driveTls(fixture.id, physical, request);
        try appendSecuredToConn(physical, "accepted tail at counter boundary");
        const prefix = try tls3ServerDrain(&fixture, physical);
        defer a.free(prefix);
        try std.testing.expectEqualStrings("prefix before exhausted epoch", prefix);
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        fixture.server.allocator = fault.allocator();
        try fixture.server.progressTlsControl(physical);
        fixture.server.allocator = a;
        try std.testing.expect(fault.has_induced_failure);
        try std.testing.expectEqual(tls_conn.ControlBarrierPhase.software_tail_ready, physical.tls.?.control_phase);
        const reply = try tls3ServerDrain(&fixture, physical);
        defer a.free(reply);
        try std.testing.expectEqual(@as(usize, 0), reply.len);
        // Exercise the supported canonical exhausted-counter state without
        // pretending to have transmitted 2^64 records in this bounded fixture.
        physical.tls.?.engine.tls13.app_write_seq = std.math.maxInt(u64);
        try std.testing.expectError(error.SequenceExhausted, physical.tls.?.prepareDeferredWriteBatch(&.{"accepted tail at counter boundary"}));
        physical.test_sendq_capture = false;
        physical.closing = true;
        physical.close_reason = "counter-boundary close";
        const token = physical.token;
        try fixture.server.progressTlsControl(physical);
        try std.testing.expect(physical.tls_terminal_failure);
        try std.testing.expectEqual(@as(usize, 0), physical.tls_deferred_plain.items.len);
        try std.testing.expectEqual(@as(usize, 0), physical.tls_deferred_charge);
        try std.testing.expectEqual(@as(usize, 0), sendq.wireBacklog(physical));
        _ = try fixture.server.activatePendingSocketIo();
        try std.testing.expectError(error.ClientNotFound, fixture.server.connForToken(token));
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 2_000) == 0) return error.TestTimeout;
        var scratch: [128]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), try readFd(fixture.peer_fd, &scratch));
    }
}

const Tls3ActivationEntry = enum { activation, run_once, failure_resume };

fn tls3ServerActivationWorldExclusion(suite: u16, entry: Tls3ActivationEntry) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.create(suite);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const physical = fixture.connection();
    try appendSecuredToConn(physical, "old prefix before graph admission");
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 1, 4 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    const command = try fixture.pair.client.tls13.encrypt("JOIN #activation-cut\r\n");
    defer a.free(command);
    var inbound: std.ArrayList(u8) = .empty;
    defer inbound.deinit(a);
    try inbound.appendSlice(a, request);
    try inbound.appendSlice(a, command);
    try fixture.server.driveTls(fixture.id, physical, inbound.items);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.userspace_requested_ku_held, physical.tls.?.control_phase);
    try std.testing.expect(physical.tls.?.hasCompleteBufferedInbound());
    try std.testing.expect(!fixture.server.world.channelExists("#activation-cut"));
    const prefix = try tls3ServerDrain(&fixture, physical);
    defer a.free(prefix);
    try std.testing.expectEqualStrings("old prefix before graph admission", prefix);
    physical.test_sendq_capture = false;
    physical.io_activation_pending = true;
    physical.activation_recv_required = false;
    if (entry == .failure_resume) fixture.server.reactors[0].socket_io_quiescing = true;

    const Activation = struct {
        server: *Server,
        entry: Tls3ActivationEntry,
        done: std.atomic.Value(bool) = .init(false),
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            server_mod.current_reactor = &self.server.reactors[0];
            defer server_mod.current_reactor = null;
            switch (self.entry) {
                .failure_resume => self.server.resumeOwnedSocketIo(),
                .activation => {
                    _ = self.server.activatePendingSocketIo() catch |err| {
                        self.failure = err;
                    };
                },
                .run_once => self.server.runOnce() catch |err| {
                    self.failure = err;
                },
            }
            self.done.store(true, .release);
        }
    };
    var activation: Activation = .{ .server = fixture.server, .entry = entry };
    fixture.server.world.lockWrite();
    var held = true;
    var worker = std.Thread.spawn(.{}, Activation.run, .{&activation}) catch |err| {
        fixture.server.world.unlockWrite();
        return err;
    };
    var joined = false;
    defer {
        if (held) fixture.server.world.unlockWrite();
        if (!joined) worker.join();
    }
    const deadline = fixture.server.nowMs() + 2_000;
    // The lock's actual waiter counter proves the owner reached exclusion;
    // old code instead completes the authenticated graph mutation under our
    // retained write lock. No scheduler sleep is used as the success oracle.
    while (!activation.done.load(.acquire) and fixture.server.world.lock.writers_waiting.load(.acquire) == 0) {
        if (fixture.server.nowMs() >= deadline) return error.TestTimeout;
        std.Thread.yield() catch {};
    }
    const excluded = !activation.done.load(.acquire) and fixture.server.world.lock.writers_waiting.load(.acquire) != 0;
    if (excluded) try std.testing.expect(!fixture.server.world.channelExists("#activation-cut"));
    fixture.server.world.unlockWrite();
    held = false;
    worker.join();
    joined = true;
    if (activation.failure) |err| return err;
    try std.testing.expect(activation.done.load(.acquire));
    try std.testing.expect(fixture.server.world.isMember("#activation-cut", worldIdFromClient(fixture.id)));
    // A separately declared local sink reads the committed graph through the
    // actual WHO parser after exclusion ends, rather than a fixture-only getter.
    const observer_id = try addTestLocalClient(fixture.server, "GraphObserver", null);
    const observer = fixture.server.connFor(observer_id).?;
    observer.test_sendq_capture = true;
    observer.session.restore(.{ .nick = "GraphObserver", .username = "observer", .realname = "graph observer" });
    fixture.server.world.lockWrite();
    const observed = fixture.server.driveClientBytes(observer_id, observer, "WHO #activation-cut\r\n") catch |err| {
        fixture.server.world.unlockWrite();
        return err;
    };
    fixture.server.world.unlockWrite();
    try std.testing.expect(observed);
    const observer_wire = try daemonOutputQueued(a, observer);
    defer a.free(observer_wire);
    try expectContains(observer_wire, " 352 GraphObserver #activation-cut ");
    try expectContains(observer_wire, " Tls3Owner ");
    try std.testing.expect(!physical.closing);
    try std.testing.expect(physical.send_armed);

    var handler: CompletionHandler = .{ .server = fixture.server };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    var scratch: [2048]u8 = undefined;
    var complete = false;
    for (0..2_000) |_| {
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&completions, 0, &handler);
        if (handler.err) |err| return err;
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) return error.TestUnexpectedResult;
            try wire.appendSlice(a, scratch[0..n]);
        }
        if (!physical.send_armed and sendq.wireBacklog(physical) == 0 and wire.items.len != 0) {
            complete = true;
            break;
        }
    }
    try std.testing.expect(complete);
    const plaintext = try fixture.pair.decode(wire.items);
    defer a.free(plaintext);
    try expectContains(plaintext, "JOIN #activation-cut");
    try std.testing.expect(excluded);
}

test "TLS3: activation and failed-upgrade resume exclude authenticated buffered JOIN under World lock" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]Tls3ActivationEntry{ .activation, .run_once, .failure_resume }) |entry|
        try tls3ServerActivationWorldExclusion(suite, entry);
}

fn tls3ServerPartialReplyAdopt(suite: u16, kernel_rx: bool, first: usize) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.createTransport(suite, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const original = fixture.connection();
    const fd = original.fd;
    original.test_sendq_capture = false;
    try original.tls.?.enableKtlsTx(fd);
    original.tls_tx_offloaded = true;
    if (kernel_rx) {
        try original.tls.?.enableKtlsRx(fd);
        original.tls_rx_offloaded = true;
    }
    const old_tx = fixture.pair.client.tls13.server_app_secret;
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 1, 4 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    if (kernel_rx) {
        try writeAllFd(fixture.peer_fd, request);
        var readable = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&readable, 2000) == 0) return error.TestTimeout;
        const rc = linux.recvfrom(fd, original.recv_buf[0..].ptr, original.recv_buf.len, linux.MSG.DONTWAIT, null, null);
        try std.testing.expectEqual(posix.E.IO, posix.errno(rc));
        try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(fixture.id, original));
    } else try fixture.server.driveTls(fixture.id, original, request);
    try std.testing.expect(original.tls.?.tx_ku_reply_pending);
    try appendSecuredToConn(original, "kernel plaintext after partial typed reply");
    if (first != 0) try fixture.server.progressTlsControlWithBudget(original, first);
    try std.testing.expectEqual(@as(u3, @intCast(first)), original.tls.?.tx_ku_reply_sent);
    try std.testing.expectEqual(@as(usize, 5 - first), original.tls_control_charge);
    try std.testing.expect(!original.send_armed);
    try tls3ServerAssertKernelTuple(suite, fd, .tx, &old_tx, if (first == 0) 0 else 1);
    const initial = try tls3ServerCapture(original);
    defer a.free(initial);
    const snapshot1 = try tls_snapshot.decodeCurrent(initial);
    const successor1 = try createTestServer(a, fixture.server.config);
    defer {
        successor1.deinit();
        a.destroy(successor1);
    }
    server_mod.current_reactor = &successor1.reactors[0];
    var session1 = original.session.snapshot();
    session1.fd = fd;
    session1.was_secured = true;
    try std.testing.expect(successor1.adoptInheritedClient(session1, snapshot1, null, false));
    original.fd = -1;
    const c1 = successor1.adoptedConnByFd(fd).?;
    c1.test_sendq_capture = false;
    try std.testing.expectEqual(@as(u3, @intCast(first)), c1.tls.?.tx_ku_reply_sent);
    try std.testing.expect(!c1.send_armed and !c1.recv_armed);
    const second = if (first < 4) first + 1 else first;
    if (first < 4) try successor1.progressTlsControlWithBudget(c1, 1);
    try std.testing.expectEqual(@as(u3, @intCast(second)), c1.tls.?.tx_ku_reply_sent);
    try std.testing.expectEqual(@as(usize, 5 - second), c1.tls_control_charge);
    try tls3ServerAssertKernelTuple(suite, fd, .tx, &old_tx, @as(u64, if (first == 0) 0 else 1) + @as(u64, if (first < 4) 1 else 0));
    const next = try tls3ServerCapture(c1);
    defer a.free(next);
    const snapshot2 = try tls_snapshot.decodeCurrent(next);
    const successor2 = try createTestServer(a, fixture.server.config);
    defer {
        successor2.deinit();
        a.destroy(successor2);
    }
    server_mod.current_reactor = &successor2.reactors[0];
    var session2 = c1.session.snapshot();
    session2.fd = fd;
    session2.was_secured = true;
    try std.testing.expect(successor2.adoptInheritedClient(session2, snapshot2, null, false));
    c1.fd = -1;
    const c2 = successor2.adoptedConnByFd(fd).?;
    c2.test_sendq_capture = false;
    try std.testing.expectEqual(@as(u3, @intCast(second)), c2.tls.?.tx_ku_reply_sent);
    try std.testing.expectEqualStrings("kernel plaintext after partial typed reply", snapshot2.pending_out);
    try successor2.armSendIfNeeded(c2);
    var handler: CompletionHandler = .{ .server = successor2 };
    var cqes: [8]reactor_backend.CompletionBuffer = undefined;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    var scratch: [1024]u8 = undefined;
    const chunks: usize = @as(usize, if (first == 0) 0 else 1) + @as(usize, if (first < 4) 1 else 0) + 1;
    const expected = 5 + chunks * 22 + "kernel plaintext after partial typed reply".len + 22;
    var complete = false;
    for (0..2000) |_| {
        _ = try successor2.rx().ring.submit();
        _ = try successor2.rx().ring.reapCompletions(&cqes, 0, &handler);
        if (handler.err) |err| return err;
        _ = try successor2.activatePendingSocketIo();
        var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&ready, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) return error.TestUnexpectedResult;
            try wire.appendSlice(a, scratch[0..n]);
        }
        if (!c2.send_armed and sendq.wireBacklog(c2) == 0 and wire.items.len == expected) {
            complete = true;
            break;
        }
    }
    try std.testing.expect(complete);
    const plain = try fixture.pair.decode(wire.items);
    defer a.free(plain);
    try std.testing.expectEqualStrings("kernel plaintext after partial typed reply", plain);
    try std.testing.expectEqual(@as(usize, 0), c2.tls_control_charge);
    try std.testing.expect(!c2.tls.?.tx_ku_reply_pending);
    try std.testing.expectEqualSlices(u8, &fixture.pair.client.tls13.server_app_secret, &c2.tls.?.engine.tls13.server_app_secret);
    try tls3ServerAssertKernelTuple(suite, fd, .tx, &fixture.pair.client.tls13.server_app_secret, 1);
}

test "TLS3: real typed TX reply offsets zero through four and plaintext suffix survive two physical adoptions" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]bool{ false, true }) |rx| for (0..5) |first| try tls3ServerPartialReplyAdopt(suite, rx, first);
}

test "TLS3: adopted four-byte KU reply retains RECV through first WouldBlock and real PING/PONG" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.createTransport(0x1301, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const original = fixture.connection();
    const fd = original.fd;
    original.test_sendq_capture = false;
    try original.tls.?.enableKtlsTx(fd);
    try original.tls.?.enableKtlsRx(fd);
    original.tls_tx_offloaded = true;
    original.tls_rx_offloaded = true;

    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 2, 3 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    try writeAllFd(fixture.peer_fd, request);
    var control_ready = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
    if (try posix.poll(&control_ready, 2000) == 0) return error.TestTimeout;
    const rc = linux.recvfrom(fd, original.recv_buf[0..].ptr, original.recv_buf.len, linux.MSG.DONTWAIT, null, null);
    try std.testing.expectEqual(posix.E.IO, posix.errno(rc));
    try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(fixture.id, original));
    try std.testing.expect(original.tls.?.tx_ku_reply_pending);
    try fixture.server.progressTlsControlWithBudget(original, 4);
    try std.testing.expectEqual(@as(u3, 4), original.tls.?.tx_ku_reply_sent);
    try std.testing.expectEqual(@as(usize, 1), original.tls_control_charge);

    const capture = try tls3ServerCapture(original);
    defer a.free(capture);
    const snapshot = try tls_snapshot.decodeCurrent(capture);
    try std.testing.expectEqual(tls_conn.ControlBarrierPhase.none, snapshot.state.barrier_phase);
    try std.testing.expect(snapshot.state.tx_ku_reply_pending);
    try std.testing.expectEqual(@as(u3, 4), snapshot.state.tx_ku_reply_sent);
    try std.testing.expect(snapshot.rx_offloaded);

    const successor = try createTestServer(a, fixture.server.config);
    defer {
        successor.deinit();
        a.destroy(successor);
    }
    server_mod.current_reactor = &successor.reactors[0];
    var session = original.session.snapshot();
    session.fd = fd;
    session.was_secured = true;
    try std.testing.expect(successor.adoptInheritedClient(session, snapshot, null, false));
    original.fd = -1;
    const adopted = successor.adoptedConnByFd(fd).?;
    adopted.test_sendq_capture = false;
    try std.testing.expect(adopted.tls_rx_rearm_pending);
    try std.testing.expect(!adopted.recv_armed);
    adopted.tls.?.test_kernel_reply_would_block = true;
    _ = try successor.activatePendingSocketIo();
    try std.testing.expect(adopted.tls.?.tx_ku_reply_pending);
    try std.testing.expectEqual(@as(u3, 4), adopted.tls.?.tx_ku_reply_sent);
    try std.testing.expect(adopted.tls_rx_rearm_pending);
    try std.testing.expect(!adopted.recv_armed);

    adopted.tls.?.test_kernel_reply_would_block = false;
    _ = try successor.activatePendingSocketIo();
    try std.testing.expect(!adopted.tls.?.tx_ku_reply_pending);
    try std.testing.expectEqual(@as(u3, 0), adopted.tls.?.tx_ku_reply_sent);
    try std.testing.expect(adopted.recv_armed);
    try std.testing.expect(!adopted.tls_rx_rearm_pending);

    const reply_prefix = try tls3PeerReadApplicationRecord(fixture.peer_fd, &fixture.pair.client.tls13);
    defer a.free(reply_prefix);
    try std.testing.expectEqual(@as(usize, 0), reply_prefix.len);
    const reply_tail = try tls3PeerReadApplicationRecord(fixture.peer_fd, &fixture.pair.client.tls13);
    defer a.free(reply_tail);
    try std.testing.expectEqual(@as(usize, 0), reply_tail.len);
    try std.testing.expectEqualSlices(u8, &fixture.pair.client.tls13.server_app_secret, &adopted.tls.?.engine.tls13.server_app_secret);
    try std.testing.expectEqualSlices(u8, &fixture.pair.client.tls13.client_app_secret, &adopted.tls.?.engine.tls13.client_app_secret);

    const ping = try fixture.pair.client.tls13.encrypt("PING :adopted-after-ku\r\n");
    defer a.free(ping);
    _ = try successor.rx().ring.submit();
    try writeAllFd(fixture.peer_fd, ping);
    var handler: CompletionHandler = .{ .server = successor };
    var completions: [8]reactor_backend.CompletionBuffer = undefined;
    var saw_pong = false;
    for (0..2_000) |_| {
        _ = try successor.rx().ring.submit();
        _ = try successor.rx().ring.reapCompletions(&completions, 0, &handler);
        try std.testing.expect(handler.err == null);
        _ = try successor.activatePendingSocketIo();
        if (!saw_pong) {
            var peer_ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&peer_ready, 1) != 0) {
                const pong = try tls3PeerReadApplicationRecord(fixture.peer_fd, &fixture.pair.client.tls13);
                defer a.free(pong);
                saw_pong = std.mem.indexOf(u8, pong, "PONG") != null and
                    std.mem.indexOf(u8, pong, "adopted-after-ku") != null;
            }
        }
        if (saw_pong and adopted.recv_armed and sendq.wireBacklog(adopted) == 0 and !adopted.send_armed) break;
        std.Thread.yield() catch {};
    }
    try std.testing.expect(saw_pong);
    try std.testing.expect(adopted.recv_armed);
    try std.testing.expect(!adopted.closing and !adopted.tls.?.engine.tls13.read_failed);
}

fn tls3ServerKernelReplyPressure(suite: u16, kernel_rx: bool) !void {
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var fixture = try Tls3ServerFixture.createTransport(suite, true);
    defer fixture.deinit();
    server_mod.current_reactor = &fixture.server.reactors[0];
    const conn = fixture.connection();
    conn.test_sendq_capture = false;
    try conn.tls.?.enableKtlsTx(conn.fd);
    conn.tls_tx_offloaded = true;
    if (kernel_rx) {
        try conn.tls.?.enableKtlsRx(conn.fd);
        conn.tls_rx_offloaded = true;
    }
    var small: i32 = 1024;
    try posix.setsockopt(conn.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&small));
    try posix.setsockopt(fixture.peer_fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&small));
    const body: [1024]u8 = @splat('p');
    var accepted: usize = 0;
    var full = false;
    // These records are already kernel-accepted history before the request.
    // A real nonblocking send fills the socket; no synthetic WouldBlock hook.
    for (0..4096) |_| {
        const n = linux.sendto(conn.fd, &body, body.len, linux.MSG.DONTWAIT, null, 0);
        switch (posix.errno(n)) {
            .SUCCESS => {
                if (n == 0) return error.TestUnexpectedResult;
                accepted += n;
            },
            .AGAIN => {
                var writable = [_]posix.pollfd{.{ .fd = conn.fd, .events = posix.POLL.OUT, .revents = 0 }};
                if (try posix.poll(&writable, 100) == 0) {
                    full = true;
                    break;
                }
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(full and accepted != 0);
    // Fill any smaller remaining old-epoch slot before admitting the request.
    // All records remain pre-request history, never post-request app bypass.
    full = false;
    for (0..32768) |_| {
        const n = linux.sendto(conn.fd, &body, 1, linux.MSG.DONTWAIT, null, 0);
        switch (posix.errno(n)) {
            .SUCCESS => {
                if (n != 1) return error.TestUnexpectedResult;
                accepted += n;
            },
            .AGAIN => {
                var writable = [_]posix.pollfd{.{ .fd = conn.fd, .events = posix.POLL.OUT, .revents = 0 }};
                if (try posix.poll(&writable, 100) == 0) {
                    full = true;
                    break;
                }
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(full);
    try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 2, 3 });
    const request = (try fixture.pair.client.tls13.takePendingSend()).?;
    defer a.free(request);
    if (kernel_rx) {
        try writeAllFd(fixture.peer_fd, request);
        var readable = [_]posix.pollfd{.{ .fd = conn.fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&readable, 2000) == 0) return error.TestTimeout;
        const rc = linux.recvfrom(conn.fd, conn.recv_buf[0..].ptr, conn.recv_buf.len, linux.MSG.DONTWAIT, null, null);
        try std.testing.expectEqual(posix.E.IO, posix.errno(rc));
        try std.testing.expectEqual(Server.KtlsRxDrain.survived, try fixture.server.handleKtlsRxControl(fixture.id, conn));
    } else try fixture.server.driveTls(fixture.id, conn, request);
    try std.testing.expect(conn.tls.?.tx_ku_reply_pending);
    const old_secret = conn.tls.?.engine.tls13.server_app_secret;
    const sent_before = conn.tls.?.tx_ku_reply_sent;
    try appendSecuredToConn(conn, "suffix after actual typed WouldBlock");
    const charge_before = conn.tls_control_charge;
    try fixture.server.progressTlsControl(conn);
    try std.testing.expectEqual(sent_before, conn.tls.?.tx_ku_reply_sent);
    try std.testing.expectEqual(charge_before, conn.tls_control_charge);
    try std.testing.expectEqualSlices(u8, &old_secret, &conn.tls.?.engine.tls13.server_app_secret);
    try std.testing.expect(!conn.send_armed and conn.tls.?.tx_ku_reply_pending);
    const wake = fixture.server.rx().wake orelse return error.TestUnexpectedResult;
    wake.drain();
    try std.testing.expect(try fixture.server.activatePendingSocketIo());
    try std.testing.expect(conn.tls.?.tx_ku_reply_pending and !conn.send_armed);
    var wake_ready = [_]posix.pollfd{.{ .fd = wake.fd(), .events = posix.POLL.IN, .revents = 0 }};
    // No eligible app SEND exists yet. Retained control waits for the existing
    // timer or genuine owner activity instead of repeatedly waking itself.
    try std.testing.expectEqual(@as(usize, 0), try posix.poll(&wake_ready, 0));
    var handler: CompletionHandler = .{ .server = fixture.server };
    var cqes: [8]reactor_backend.CompletionBuffer = undefined;
    var pending: std.ArrayList(u8) = .empty;
    defer pending.deinit(a);
    var plaintext: std.ArrayList(u8) = .empty;
    defer plaintext.deinit(a);
    var scratch: [8192]u8 = undefined;
    var complete = false;
    for (0..4000) |_| {
        var readable = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&readable, 1) != 0) {
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) return error.TestUnexpectedResult;
            try pending.appendSlice(a, scratch[0..n]);
        }
        var consumed: usize = 0;
        while (pending.items.len - consumed >= 5) {
            const len = 5 + @as(usize, std.mem.readInt(u16, pending.items[consumed..][3..5], .big));
            if (len > pending.items.len - consumed) break;
            const opened = try fixture.pair.client.tls13.decrypt(pending.items[consumed..][0..len]);
            defer a.free(opened);
            try plaintext.appendSlice(a, opened);
            consumed += len;
        }
        if (consumed != 0) {
            std.mem.copyForwards(u8, pending.items, pending.items[consumed..]);
            pending.items.len -= consumed;
        }
        _ = try fixture.server.activatePendingSocketIo();
        _ = try fixture.server.rx().ring.submit();
        _ = try fixture.server.rx().ring.reapCompletions(&cqes, 0, &handler);
        if (handler.err) |err| return err;
        if (!conn.send_armed and !conn.tls.?.tx_ku_reply_pending and sendq.wireBacklog(conn) == 0 and
            plaintext.items.len == accepted + "suffix after actual typed WouldBlock".len and pending.items.len == 0)
        {
            complete = true;
            break;
        }
    }
    try std.testing.expect(complete);
    for (plaintext.items[0..accepted]) |byte| try std.testing.expectEqual(@as(u8, 'p'), byte);
    try std.testing.expectEqualStrings("suffix after actual typed WouldBlock", plaintext.items[accepted..]);
    try std.testing.expectEqual(@as(usize, 0), conn.tls_control_charge);
    try tls3ServerAssertKernelTuple(suite, conn.fd, .tx, &fixture.pair.client.tls13.server_app_secret, 1);
}

test "TLS3: actual typed reply WouldBlock retains epoch credit and accepted suffix until peer drains" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]bool{ false, true }) |rx| try tls3ServerKernelReplyPressure(suite, rx);
}

test "TLS3: staged physical adoption rejects wrong actual kernel secret and sequence before FD publication" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| {
        server_mod.current_reactor = null;
        var fixture = try Tls3ServerFixture.createTransport(suite, true);
        defer fixture.deinit();
        server_mod.current_reactor = &fixture.server.reactors[0];
        const conn = fixture.connection();
        try conn.tls.?.enableKtlsTx(conn.fd);
        try conn.tls.?.enableKtlsRx(conn.fd);
        conn.tls_tx_offloaded = true;
        conn.tls_rx_offloaded = true;
        try appendSecuredToConn(conn, "unchanged physical plaintext");
        const exact = try tls3ServerCapture(conn);
        defer a.free(exact);
        const decoded = try tls_snapshot.decodeCurrent(exact);
        const flags = linux.fcntl(conn.fd, linux.F.GETFD, 0);
        for (0..4) |fault| {
            var candidate = decoded;
            switch (fault) {
                0 => candidate.state.engine.tls13.server_app_secret[0] ^= 1,
                1 => candidate.state.engine.tls13.client_app_secret[0] ^= 1,
                2 => candidate.state.engine.tls13.app_write_seq += 1,
                3 => candidate.state.engine.tls13.app_read_seq += 1,
                else => unreachable,
            }
            const successor = try createTestServer(a, fixture.server.config);
            defer {
                successor.deinit();
                a.destroy(successor);
            }
            server_mod.current_reactor = &successor.reactors[0];
            var session = conn.session.snapshot();
            session.fd = conn.fd;
            session.was_secured = true;
            try std.testing.expect(!successor.adoptInheritedClient(session, candidate, null, false));
            try std.testing.expect(successor.adoptedConnByFd(conn.fd) == null);
            try std.testing.expect(successor.world.nicks.count() == 0);
            try std.testing.expectEqual(flags, linux.fcntl(conn.fd, linux.F.GETFD, 0));
            server_mod.current_reactor = &fixture.server.reactors[0];
            const after = try tls3ServerCapture(conn);
            defer a.free(after);
            try std.testing.expectEqualSlices(u8, exact, after);
        }
    }
}

test "TLS3: actual kernel getter failure before and after accepted reply prefix disposes terminal suffix" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]bool{ false, true }) |partial| {
        server_mod.current_reactor = null;
        var fixture = try Tls3ServerFixture.createTransport(suite, true);
        defer fixture.deinit();
        server_mod.current_reactor = &fixture.server.reactors[0];
        const physical = fixture.connection();
        const token = physical.token;
        physical.test_sendq_capture = false;
        try physical.tls.?.enableKtlsTx(physical.fd);
        physical.tls_tx_offloaded = true;
        try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 2, 3 });
        const request = (try fixture.pair.client.tls13.takePendingSend()).?;
        defer a.free(request);
        try fixture.server.driveTls(fixture.id, physical, request);
        try appendSecuredToConn(physical, "terminal suffix must not survive ambiguous TX custody");
        if (partial) try fixture.server.progressTlsControlWithBudget(physical, 1);
        try std.testing.expectEqual(@as(u3, if (partial) 1 else 0), physical.tls.?.tx_ku_reply_sent);
        try std.testing.expect(!physical.send_armed and physical.tls.?.tx_ku_reply_pending);
        // A real descriptor failure makes the next full getter fail. Earlier
        // positive control acceptance is irreversible; no fabricated new epoch
        // or terminal alert can make the remaining app suffix deliverable.
        closeFd(physical.fd);
        physical.fd = -1;
        try fixture.server.progressTlsControl(physical);
        try std.testing.expect(physical.closing and physical.tls_terminal_failure);
        try std.testing.expectEqual(@as(usize, 0), sendq.wireBacklog(physical));
        try std.testing.expectEqual(@as(usize, 0), physical.tls_control_charge);
        try std.testing.expectEqual(@as(u64, 0), physical.tls_kernel_prefix_remaining);
        try std.testing.expect(!physical.tls_alert_pending);
        _ = try fixture.server.activatePendingSocketIo();
        try std.testing.expect(fixture.server.connFor(fixture.id) == null);
        try std.testing.expectError(error.ClientNotFound, fixture.server.connForToken(token));
        var received: std.ArrayList(u8) = .empty;
        defer received.deinit(a);
        var scratch: [128]u8 = undefined;
        var eof = false;
        for (0..100) |_| {
            var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&ready, 20) == 0) continue;
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) {
                eof = true;
                break;
            }
            try received.appendSlice(a, scratch[0..n]);
        }
        try std.testing.expect(eof);
        try std.testing.expectEqual(@as(usize, if (partial) 23 else 0), received.items.len);
        if (partial) {
            const empty = try fixture.pair.client.tls13.decrypt(received.items);
            defer a.free(empty);
            try std.testing.expectEqual(@as(usize, 0), empty.len);
            try std.testing.expectEqual(@as(usize, 1), fixture.pair.client.tls13.post_handshake_recv.items.len);
        }
    };
}

fn tls3ServerCloseAfterAcceptedReply(ctx: *anyopaque, fd: i32) void {
    const conn: *ConnState = @ptrCast(@alignCast(ctx));
    std.debug.assert(conn.fd == fd and !conn.send_armed);
    closeFd(fd);
    conn.fd = -1;
}

test "TLS3: real TX install failure after full accepted KU refuses replay and disposes plaintext suffix" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    if (!ktls.probeUlpSupport()) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    for ([_]u16{ 0x1301, 0x1302, 0x1303 }) |suite| for ([_]bool{ false, true }) |partial| {
        server_mod.current_reactor = null;
        var fixture = try Tls3ServerFixture.createTransport(suite, true);
        defer fixture.deinit();
        server_mod.current_reactor = &fixture.server.reactors[0];
        const physical = fixture.connection();
        const token = physical.token;
        physical.test_sendq_capture = false;
        try physical.tls.?.enableKtlsTx(physical.fd);
        physical.tls_tx_offloaded = true;
        const old_secret = physical.tls.?.engine.tls13.server_app_secret;
        try fixture.pair.client.tls13.sendKeyUpdateFragmentsForTest(true, &.{ 1, 4 });
        const request = (try fixture.pair.client.tls13.takePendingSend()).?;
        defer a.free(request);
        try fixture.server.driveTls(fixture.id, physical, request);
        try appendSecuredToConn(physical, "suffix must not cross failed TX install");
        if (partial) try fixture.server.progressTlsControlWithBudget(physical, 4);
        physical.tls.?.test_after_kernel_reply = .{ .ctx = physical, .call = tls3ServerCloseAfterAcceptedReply };
        try fixture.server.progressTlsControl(physical);
        try std.testing.expectEqual(@as(i32, -1), physical.fd);
        try std.testing.expectEqual(error.KtlsTxUnsupported, physical.tls.?.terminal_error.?);
        try std.testing.expect(physical.closing and physical.tls_terminal_failure);
        try std.testing.expectEqualSlices(u8, &old_secret, &physical.tls.?.engine.tls13.server_app_secret);
        try std.testing.expectEqual(@as(usize, 0), sendq.wireBacklog(physical));
        try std.testing.expectEqual(@as(usize, 0), physical.tls_control_charge);
        try std.testing.expect(!physical.tls_alert_pending);
        try std.testing.expectError(error.BadState, physical.tls.?.progressKernelReply(-1, 5));
        _ = try fixture.server.activatePendingSocketIo();
        try std.testing.expect(fixture.server.connFor(fixture.id) == null);
        try std.testing.expectError(error.ClientNotFound, fixture.server.connForToken(token));
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(a);
        var scratch: [128]u8 = undefined;
        var eof = false;
        for (0..100) |_| {
            var ready = [_]posix.pollfd{.{ .fd = fixture.peer_fd, .events = posix.POLL.IN, .revents = 0 }};
            if (try posix.poll(&ready, 20) == 0) continue;
            const n = try readFd(fixture.peer_fd, &scratch);
            if (n == 0) {
                eof = true;
                break;
            }
            try wire.appendSlice(a, scratch[0..n]);
        }
        try std.testing.expect(eof);
        try std.testing.expectEqual(@as(usize, 5 + 22 * @as(usize, if (partial) 2 else 1)), wire.items.len);
        const empty = try fixture.pair.decode(wire.items);
        defer a.free(empty);
        try std.testing.expectEqual(@as(usize, 0), empty.len);
        try std.testing.expectEqual(@as(usize, 0), fixture.pair.client.tls13.post_handshake_recv.items.len);
        try std.testing.expect(!std.mem.eql(u8, &old_secret, &fixture.pair.client.tls13.server_app_secret));
    };
}

test "nick delay: a reconnect from the releasing address reclaims the held nick" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 8, .nick_delay_ms = 60_000 });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    const addrs = [_][4]u8{ .{ 203, 0, 113, 9 }, .{ 203, 0, 113, 9 }, .{ 198, 51, 100, 7 }, .{ 127, 0, 0, 1 } };
    var pairs: [addrs.len][2]linux.fd_t = undefined;
    var conns: [addrs.len]*ConnState = undefined;
    for (&pairs, &conns, addrs) |*pair, *conn_out, addr| {
        if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, pair)) != .SUCCESS) return error.SkipZigTest;
        const id = try server.rx().clients.alloc(ConnState.init(pair[0]));
        const conn = server.connFor(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = a;
        server.applyAcceptedAddress(conn, .{ .ipv4 = addr });
        conn_out.* = conn;
    }
    defer for (pairs) |pair| closeFd(pair[1]);

    // Loopback/proxy sources are shared and never recorded.
    try std.testing.expect(server.nickDelayReleaserAddress(conns[3]) == null);

    const releaser = server.nickDelayReleaserAddress(conns[0]) orelse return error.TestUnexpectedResult;
    try server.nick_delay.holdFrom("Inkwell", server.nowMs() + 60_000, null, releaser);
    // A different address is still refused, and the hold survives.
    try std.testing.expect(server.nickDelayBlocks(conns[2], "Inkwell"));
    try std.testing.expect(server.nickDelayBlocks(conns[3], "inkwell"));
    // The same address reclaims it, releasing the hold.
    try std.testing.expect(!server.nickDelayBlocks(conns[1], "INKWELL"));
    try std.testing.expect(server.nick_delay.check("inkwell", server.nowMs()) == null);

    // A hold without a recorded address (RECOVER, restored checkpoint) keeps
    // the account-only rule.
    try server.nick_delay.hold("Inkwell", server.nowMs() + 60_000, null);
    try std.testing.expect(server.nickDelayBlocks(conns[1], "Inkwell"));
}

test "nick delay: an exiting client's same-address reconnect keeps its nick through registration" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .max_clients = 8, .nick_delay_ms = 60_000 });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    // [0] the leaving client, [1] a stranger elsewhere, [2] the same host back.
    const addrs = [_][4]u8{ .{ 203, 0, 113, 9 }, .{ 198, 51, 100, 7 }, .{ 203, 0, 113, 9 } };
    var pairs: [addrs.len][2]linux.fd_t = undefined;
    var ids: [addrs.len]client_model.ClientId = undefined;
    for (&pairs, &ids, addrs) |*pair, *id, addr| {
        if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, pair)) != .SUCCESS) return error.SkipZigTest;
        id.* = try server.rx().clients.alloc(ConnState.init(pair[0]));
        const conn = server.connFor(id.*).?;
        conn.token = try tokenFromId(id.*);
        conn.overflow_allocator = a;
        server.applyAcceptedAddress(conn, .{ .ipv4 = addr });
        try conn.session.setNick("Inkwell");
    }
    defer for (pairs) |pair| closeFd(pair[1]);

    // The first connection owns the nick, then drops (the close path holds the
    // nick before the World forgets it).
    const leaving = server.connFor(ids[0]).?;
    try server.world.registerNick("Inkwell", worldIdFromClient(ids[0]));
    server.holdNickOnExit(ids[0], leaving);
    server.world.removeClient(worldIdFromClient(ids[0]));
    try std.testing.expect(server.nick_delay.check("Inkwell", server.nowMs()) != null);

    // A different address is still moved to a fallback nick.
    const stranger = server.connFor(ids[1]).?;
    server.world.lockWrite();
    try server.registerConnNick(ids[1], stranger);
    server.world.unlockWrite();
    try std.testing.expect(std.mem.startsWith(u8, stranger.session.displayName(), "Inkwell-"));

    // The same address reconnecting within the window keeps its nick.
    const returning = server.connFor(ids[2]).?;
    server.world.lockWrite();
    try server.registerConnNick(ids[2], returning);
    server.world.unlockWrite();
    try std.testing.expect(!returning.closing);
    try std.testing.expectEqualStrings("Inkwell", returning.session.displayName());
    try std.testing.expect(server.world.findNick("Inkwell").?.eql(worldIdFromClient(ids[2])));
    try std.testing.expect(server.nick_delay.check("Inkwell", server.nowMs()) == null);
}

test "registered channel IRCX properties survive a cold restart and channel recreation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-cprop-durable.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("admin", "correcthorse", &scratch);
    _ = try services.registerChannel("#comic", "admin", &scratch);

    const Count = struct {
        fn rows(svc: *services_mod.Services) usize {
            var n: usize = 0;
            _ = svc.chanPropForEach(&n, struct {
                fn cb(c: *usize, _: services_mod.Services.ChanPropRow) void {
                    c.* += 1;
                }
            }.cb);
            return n;
        }
    };

    {
        var first = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer first.deinit();
        const id = try addTestLocalClient(&first, "Host", null);
        const conn = first.connFor(id).?;
        conn.ircx = true;
        for ([_][]const u8{ "#comic", "#loose" }) |chan| {
            _ = try first.world.join(chan, worldIdFromClient(id));
            _ = try first.world.setMemberMode(chan, worldIdFromClient(id), .op, true);
        }
        for ([_][]const u8{
            "PROP #comic bk :FIELD.BGB",
            "PROP #comic ONJOIN :Welcome",
            "PROP #comic OWNERKEY :secret",
            "PROP #loose bk :LOOSE.BGB",
        }) |line| {
            var parsed = try irc_line.parseLine(line);
            try first.handleProp(id, conn, &parsed);
        }
        // Only the registered channel's non-secret keys are durable.
        try std.testing.expectEqual(@as(usize, 2), Count.rows(&services));
        // A delete is persisted as a tombstone row, not a missing row.
        var del = try irc_line.parseLine("PROP #comic ONJOIN :");
        try first.handleProp(id, conn, &del);
        try std.testing.expectEqual(@as(usize, 2), Count.rows(&services));
    }

    var second = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer second.deinit();
    const comic = ircx_prop_store.Entity{ .kind = .channel, .id = "#comic" };
    try std.testing.expectEqualStrings("FIELD.BGB", (try second.props.getPropRaw(comic, "bk")).value);
    try std.testing.expectError(error.PropMissing, second.props.getPropRaw(comic, "ONJOIN"));
    try std.testing.expectError(error.PropMissing, second.props.getPropRaw(comic, "OWNERKEY"));
    try std.testing.expectError(error.PropMissing, second.props.getPropRaw(.{ .kind = .channel, .id = "#loose" }, "bk"));

    // The first JOIN recreates the channel: a registered channel keeps its
    // durable keys, an unregistered one is reset as before.
    _ = try second.props.setProp(.{ .kind = .channel, .id = "#loose" }, "bk", "X.BGB", .{ .id = "t", .access = .server });
    second.resetChannelPropsOnCreate("#comic");
    second.resetChannelPropsOnCreate("#loose");
    try std.testing.expectEqualStrings("FIELD.BGB", (try second.props.getPropRaw(comic, "bk")).value);
    try std.testing.expectError(error.PropMissing, second.props.getPropRaw(.{ .kind = .channel, .id = "#loose" }, "bk"));

    // Dropping the registration purges its durable properties.
    _ = try services.dropChannel("#comic", "admin");
    try std.testing.expectEqual(@as(usize, 0), Count.rows(&services));
}
