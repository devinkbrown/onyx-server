// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Core protocol, IRC, SendQ, sandbox, moderation, services, and PortableServer tests
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");
const LinuxServer = server_mod.LinuxServer;

const AcceptKind = server_mod.AcceptKind;
const ClientTable = server_mod.ClientTable;
const CompletionHandler = server_mod.CompletionHandler;
const Config = server_mod.Config;
const ConnState = server_mod.ConnState;
const CrlfReplyIterator = server_mod.CrlfReplyIterator;
const DeterministicSweepBacking = server_mod.DeterministicSweepBacking;
const ManagedCore = server_mod.ManagedCore;
const ManagedCoreFixture = server_mod.ManagedCoreFixture;
const MeshBurstStage = server_mod.MeshBurstStage;
const PortableConn = server_mod.PortableConn;
const PortableServer = server_mod.PortableServer;
const Q04ExplainFixture = server_mod.Q04ExplainFixture;
const Reactor = server_mod.Reactor;
const RelayV2RetryWork = server_mod.RelayV2RetryWork;
const RingFdToken = server_mod.RingFdToken;
const RuntimeCreatedBindings = server_mod.RuntimeCreatedBindings;
const Server = server_mod.Server;
const SessionReplayTestPair = server_mod.SessionReplayTestPair;
const account_verify_mod = server_mod.account_verify_mod;
const addTestLocalClient = server_mod.addTestLocalClient;
const addTestRelayHomes = server_mod.addTestRelayHomes;
const adoptUpgradePiecesForTest = server_mod.adoptUpgradePiecesForTest;
const appendCurrentMandatoryUpgradeStateForTest = server_mod.appendCurrentMandatoryUpgradeStateForTest;
const attachment_delivery_spool = server_mod.attachment_delivery_spool;
const backoff = server_mod.backoff;
const backup_set = server_mod.backup_set;
const banContextFor = server_mod.banContextFor;
const buildGeoWhois = server_mod.buildGeoWhois;
const builtin = server_mod.builtin;
const certfp = server_mod.certfp;
const certfp_bind_mod = server_mod.certfp_bind_mod;
const client_model = server_mod.client_model;
const client_socket_policy = server_mod.client_socket_policy;
const cloak = server_mod.cloak;
const closeFd = server_mod.closeFd;
const config_format = server_mod.config_format;
const connSendBacklog = server_mod.connSendBacklog;
const connectLoopback = server_mod.connectLoopback;
const connectPortableLoopbackForTest = server_mod.connectPortableLoopbackForTest;
const copySecuredConnOutputInWireOrder = server_mod.copySecuredConnOutputInWireOrder;
const copyTestSendQ = server_mod.copyTestSendQ;
const countCompleteSecuredRecords = server_mod.countCompleteSecuredRecords;
const countOccurrences = server_mod.countOccurrences;
const createListener = server_mod.createListener;
const createTestServer = server_mod.createTestServer;
const credential_redaction = server_mod.credential_redaction;
const crypto_sign = server_mod.crypto_sign;
const default_recvq_cap = server_mod.default_recvq_cap;
const default_sendq_cap = server_mod.default_sendq_cap;
const delivery_authority = server_mod.delivery_authority;
const dialPlanFromAnswers = server_mod.dialPlanFromAnswers;
const disabledFeaturePresent = server_mod.disabledFeaturePresent;
const dispatch = server_mod.dispatch;
const dns = server_mod.dns;
const emitLabeledIssuer = server_mod.emitLabeledIssuer;
const enqueuePlainFanout = server_mod.enqueuePlainFanout;
const entity_prop_event = server_mod.entity_prop_event;
const eventHistoryBytesForTest = server_mod.eventHistoryBytesForTest;
const event_history_mod = server_mod.event_history_mod;
const event_spine = server_mod.event_spine;
const event_spine_replay_guard = server_mod.event_spine_replay_guard;
const existence_privacy = server_mod.existence_privacy;
const expectContains = server_mod.expectContains;
const expectFlightOnce = server_mod.expectFlightOnce;
const expectListenerKernelOptions = server_mod.expectListenerKernelOptions;
const expectPidfdIsSelf = server_mod.expectPidfdIsSelf;
const expectSecretPageAdvised = server_mod.expectSecretPageAdvised;
const flight_recorder_max_file_bytes = server_mod.flight_recorder_max_file_bytes;
const flood_guard = server_mod.flood_guard;
const flushFlightRecorderOnPanic = server_mod.flushFlightRecorderOnPanic;
const gapX3CreateFile = server_mod.gapX3CreateFile;
const gapX3WriteExact = server_mod.gapX3WriteExact;
const guise_mod = server_mod.guise_mod;
const helix_live = server_mod.helix_live;
const io_backend = server_mod.io_backend;
const irc_line = server_mod.irc_line;
const isV4Mapped = server_mod.isV4Mapped;
const joinTestMedia = server_mod.joinTestMedia;
const kernel_linux = server_mod.kernel_linux;
const labeled_response = server_mod.labeled_response;
const linux = server_mod.linux;
const listener_token = server_mod.listener_token;
const lockSpin = server_mod.lockSpin;
const lotus = server_mod.lotus;
const managedBacking = server_mod.managedBacking;
const managedLeasedRecoveryAllocationCampaign = server_mod.managedLeasedRecoveryAllocationCampaign;
const managedLeasedTestDirectory = server_mod.managedLeasedTestDirectory;
const managedLeasedTestInputs = server_mod.managedLeasedTestInputs;
const marker_durable = server_mod.marker_durable;
const max_portable_pending_output = server_mod.max_portable_pending_output;
const membership_resync_interval_ms = server_mod.membership_resync_interval_ms;
const memo_mod = server_mod.memo_mod;
const memo_push_relay = server_mod.memo_push_relay;
const mesh_clock_mod = server_mod.mesh_clock_mod;
const message_relay_v2 = server_mod.message_relay_v2;
const metadata_store = server_mod.metadata_store;
const migration_relay = server_mod.migration_relay;
const min_s2s_sendq_cap = server_mod.min_s2s_sendq_cap;
const msgid_mod = server_mod.msgid_mod;
const multiline = server_mod.multiline;
const node_identity = server_mod.node_identity;
const oper_event = server_mod.oper_event;
const oper_mod = server_mod.oper_mod;
const password_reset = server_mod.password_reset;
const pendingInbound = server_mod.pendingInbound;
const portableExpect = server_mod.portableExpect;
const portable_test_system = server_mod.portable_test_system;
const posix = server_mod.posix;
const processLine = server_mod.processLine;
const pumpSecuredTestLinks = server_mod.pumpSecuredTestLinks;
const q04SubjectCommand = server_mod.q04SubjectCommand;
const rawAppendToConn = server_mod.rawAppendToConn;
const rdns = server_mod.rdns;
const reactor_mod = server_mod.reactor_mod;
const reactor_pool_mod = server_mod.reactor_pool_mod;
const reactor_wake = server_mod.reactor_wake;
const readFd = server_mod.readFd;
const readMarkerClientForTest = server_mod.readMarkerClientForTest;
const readMarkerLineForTest = server_mod.readMarkerLineForTest;
const readMarkerServerForTest = server_mod.readMarkerServerForTest;
const read_marker_store = server_mod.read_marker_store;
const reconcileTestOper = server_mod.reconcileTestOper;
const recvqPush = server_mod.recvqPush;
const recvqReset = server_mod.recvqReset;
const refillFromOverflow = server_mod.refillFromOverflow;
const rehashTmpPath = server_mod.rehashTmpPath;
const relay_v2_event_log = server_mod.relay_v2_event_log;
const relay_v2_initial_retry_ms = server_mod.relay_v2_initial_retry_ms;
const relay_v2_outbox = server_mod.relay_v2_outbox;
const relay_v2_replay_guard = server_mod.relay_v2_replay_guard;
const relay_v2_retry_frame_budget = server_mod.relay_v2_retry_frame_budget;
const reserveRawAppendToConn = server_mod.reserveRawAppendToConn;
const resetTestSendQ = server_mod.resetTestSendQ;
const rewriteDccOfferToSender = server_mod.rewriteDccOfferToSender;
const ringlane = server_mod.ringlane;
const s2s_link = server_mod.s2s_link;
const s2s_peer_mod = server_mod.s2s_peer_mod;
const s2s_snapshot = server_mod.s2s_snapshot;
const secured_s2s_link = server_mod.secured_s2s_link;
const sendq = server_mod.sendq;
const server_name = server_mod.server_name;
const services_mod = server_mod.services_mod;
const session_migrate = server_mod.session_migrate;
const sessions_mod = server_mod.sessions_mod;
const setsockopt = server_mod.setsockopt;
const signedReadMarkerForTest = server_mod.signedReadMarkerForTest;
const silence = server_mod.silence;
const socket_system = server_mod.socket_system;
const stale_member_ttl_ms = server_mod.stale_member_ttl_ms;
const timer_token = server_mod.timer_token;
const tls_listener_token = server_mod.tls_listener_token;
const tokenFromId = server_mod.tokenFromId;
const trace = server_mod.trace;
const tracelog = server_mod.tracelog;
const trustedOrigin = server_mod.trustedOrigin;
const utf8PrefixWithin = server_mod.utf8PrefixWithin;
const warden = server_mod.warden;
const whois = server_mod.whois;
const whowas = server_mod.whowas;
const worldIdFromClient = server_mod.worldIdFromClient;
const world_model = server_mod.world_model;
const writeAllFd = server_mod.writeAllFd;

test "managed leased core: genuine provision and recovery install original sources and refuse graph work" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    var identity = try node_identity.fromSeed(@splat(0x51), "managed-leased");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "leased-core.wal" };
    const inputs = managedLeasedTestInputs(&identity, storage.name);
    try std.testing.expectError(error.FileNotFound, ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .recover, .storage = storage }, binding));
    const core = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .provision, .storage = storage }, binding);
    var closed = false;
    defer if (!closed) core.discardLeasedCold() catch @panic("leased provision cleanup");
    const b = managedBacking(core);
    try std.testing.expect(b.server.?.config.account_services == null and b.services == null);
    try std.testing.expect(!disabledFeaturePresent(b.server.?.config.disabled_features, "accounts"));
    try ManagedCoreFixture.requireLeasedDirectCloseRefusal(core);
    try ManagedCoreFixture.requireLeasedForeignRefusal(core, .{ .dir = temporary.dir, .name = "foreign-core.wal" });
    var run: reactor_pool_mod.RunFlag = .init(true);
    try std.testing.expectError(error.ClosedAuthorityNotIntegrated, core.prepareColdResources(&run));
    try std.testing.expectError(error.ClosedAuthorityNotIntegrated, core.createGraphControl(std.testing.allocator, null));
    try std.testing.expectError(error.ClosedAuthorityNotIntegrated, core.requirePrepared());
    try std.testing.expect(b.graph_view == null and b.run == null and b.server.?.pool.count() == 0);
    for (b.server.?.reactors) |*reactor| try std.testing.expect(!reactor.runtime_activated.load(.acquire));
    var scratch: [1024]u8 = undefined;
    const registered = try ManagedCoreFixture.registerLeasedAccount(core, "alice", "source-password", &scratch);
    try std.testing.expect(registered == .registered_account);
    const original = try ManagedCoreFixture.borrowLeasedAuthority(core);
    const original_observation = try original.observe();
    try original.release();
    try core.discardLeasedCold();
    closed = true;
    try std.testing.expectError(error.AlreadyInitialized, ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .provision, .storage = storage }, binding));
    const cold = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .recover, .storage = storage }, binding);
    defer cold.discardLeasedCold() catch @panic("leased recovery cleanup");
    const identified = try ManagedCoreFixture.identifyLeasedAccount(cold, "alice", "source-password");
    try std.testing.expect(identified == .identified);
    const borrowed = try ManagedCoreFixture.borrowLeasedAuthority(cold);
    defer borrowed.release() catch @panic("leased recovery read release");
    const recovered = try borrowed.observe();
    try std.testing.expectEqualSlices(u8, &original_observation.logical_store_id, &recovered.logical_store_id);
    try std.testing.expectEqualSlices(u8, &original_observation.logical_store_epoch, &recovered.logical_store_epoch);
    try std.testing.expectEqual(original_observation.generation + 1, recovered.generation);
}

test "managed leased core: actual read and transaction custody retain exact placement across disposal refusal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    var identity = try node_identity.fromSeed(@splat(0x52), "managed-leased-custody");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "leased-custody.wal" };
    const inputs = managedLeasedTestInputs(&identity, storage.name);
    const core = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .provision, .storage = storage }, binding);
    var closed = false;
    defer if (!closed) core.discardLeasedCold() catch @panic("leased custody cleanup");
    const b = managedBacking(core);
    const original_authority = b.server.?.leased_authority;
    const original_loan = b.server.?.leased_services;
    const read = try ManagedCoreFixture.borrowLeasedAuthority(core);
    var read_released = false;
    defer if (!read_released) read.release() catch @panic("held read cleanup");
    try std.testing.expectError(error.SourceBorrowed, core.discardLeasedCold());
    try std.testing.expect(b.server.?.leased_authority == original_authority and b.server.?.leased_services == original_loan and b.leased_stage.phase == .installed);
    try read.release();
    read_released = true;
    try b.install_seal.?.requireOriginal(b);
    var public_key: crypto_sign.PublicKey = undefined;
    var signature: crypto_sign.Signature = undefined;
    var event: oper_event.SignedOperEventV2 = .{ .category = @backingInt(event_spine.EventCategory.service), .severity = @backingInt(event_spine.EventSeverity.warn), .origin_node = identity.shortId(), .hlc = 1000 << 16, .origin_server = "leased.core.test", .subject = "source custody", .message = "retained source transaction" };
    try oper_event.stampOrigin(&event, &identity.sign_kp, &public_key, &signature);
    const plan = try ManagedCoreFixture.prepareLeasedEvent(core, event, &.{}, 1000);
    var plan_aborted = false;
    defer if (!plan_aborted) ManagedCoreFixture.abortLeasedEvent(core, plan) catch @panic("held source plan cleanup");
    try std.testing.expectError(error.SourceBorrowed, core.discardLeasedCold());
    try std.testing.expect(b.server.?.leased_authority == original_authority and b.server.?.leased_services == original_loan and b.leased_stage.phase == .installed);
    try ManagedCoreFixture.abortLeasedEvent(core, plan);
    plan_aborted = true;
    try b.install_seal.?.requireOriginal(b);
    try core.discardLeasedCold();
    closed = true;
    const cold = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .recover, .storage = storage }, binding);
    defer cold.discardLeasedCold() catch @panic("custody cold cleanup");
    const borrowed = try ManagedCoreFixture.borrowLeasedAuthority(cold);
    defer borrowed.release() catch @panic("custody cold read release");
    try std.testing.expectEqual(@as(u64, 0), (try borrowed.observe()).max_accepted_hlc);
}

test "managed leased core: ordinary account WAL never becomes a provision or recovery fallback" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    {
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, temporary.dir, "ordinary.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1, .password_min_len = 4 });
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("alice", "original-password", &scratch);
    }
    var identity = try node_identity.fromSeed(@splat(0x53), "ordinary-refusal");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "ordinary.wal" };
    const inputs = managedLeasedTestInputs(&identity, storage.name);
    try std.testing.expectError(error.AlreadyInitialized, ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .provision, .storage = storage }, binding));
    try std.testing.expectError(error.FileNotFound, ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .recover, .storage = storage }, binding));
    var unchanged = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, temporary.dir, "ordinary.wal");
    defer unchanged.deinit();
    var services = services_mod.Services.initWithConfig(&unchanged, null, .{ .pbkdf2_rounds = 1, .password_min_len = 4 });
    try std.testing.expect((try services.identifyAccount("alice", "original-password")) == .identified);
}

test "managed leased core: every actual recovery factory allocation failure releases original lease and preserves accepted rows" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    var identity = try node_identity.fromSeed(@splat(0x54), "leased-allocation");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "leased-allocation.wal" };
    const inputs = managedLeasedTestInputs(&identity, storage.name);
    const original = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .provision, .storage = storage }, binding);
    var closed = false;
    defer if (!closed) original.discardLeasedCold() catch @panic("leased allocation seed cleanup");
    var public_key: crypto_sign.PublicKey = undefined;
    var signature: crypto_sign.Signature = undefined;
    var event: oper_event.SignedOperEventV2 = .{ .category = @backingInt(event_spine.EventCategory.service), .severity = @backingInt(event_spine.EventSeverity.warn), .origin_node = identity.shortId(), .hlc = 1000 << 16, .origin_server = "leased.core.test", .subject = "source allocation", .message = "original accepted durable output" };
    try oper_event.stampOrigin(&event, &identity.sign_kp, &public_key, &signature);
    const plan = try ManagedCoreFixture.prepareLeasedEvent(original, event, &.{.{ .url = "https://delivery.example.test/leased", .secret = "exact original source secret" }}, 1000);
    var committed = false;
    defer if (!committed) ManagedCoreFixture.abortLeasedEvent(original, plan) catch @panic("leased allocation seed plan cleanup");
    const accepted = try ManagedCoreFixture.commitLeasedEvent(original, plan);
    committed = true;
    const event_id = accepted orelse return error.MissingAcceptedEvent;
    const read = try ManagedCoreFixture.borrowLeasedAuthority(original);
    const store_id = (try read.observe()).logical_store_id;
    try read.release();
    try original.discardLeasedCold();
    closed = true;
    var backing: DeterministicSweepBacking = .{ .parent = std.testing.allocator };
    try std.testing.checkAllAllocationFailures(backing.allocator(), managedLeasedRecoveryAllocationCampaign, .{ inputs, storage, binding, store_id, event_id });
    // A normal final recovery demonstrates the same source namespace remains
    // usable after the complete constructor/installation failure sweep.
    const retry = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .recover, .storage = storage }, binding);
    defer retry.discardLeasedCold() catch @panic("leased final allocation retry cleanup");
    const borrowed = try ManagedCoreFixture.borrowLeasedAuthority(retry);
    defer borrowed.release() catch @panic("leased final allocation read cleanup");
    const output = try borrowed.delivery(0);
    try std.testing.expectEqualSlices(u8, &event_id, &output.id);
    try std.testing.expectEqualStrings("exact original source secret", output.secret);
}

test "deterministic sweep backing: in-place shrink never depends on prior allocation history" {
    // Regression for the managed leased provision sweep: the same
    // toOwnedSlice shrink must cost exactly one extra allocation on every run,
    // independent of how the parent allocator's buckets were filled before.
    var backing: DeterministicSweepBacking = .{ .parent = std.testing.allocator };
    var counts: [3]usize = undefined;
    for (&counts, 0..) |*count, run| {
        // Perturb the parent's bucket fill differently before each run.
        const noise = try std.testing.allocator.alloc(u8, 1 + run * 37);
        defer std.testing.allocator.free(noise);
        var failing = std.testing.FailingAllocator.init(backing.allocator(), .{});
        var writer = std.Io.Writer.Allocating.init(failing.allocator());
        errdefer writer.deinit();
        try writer.writer.splatByteAll('x', 9);
        try writer.ensureUnusedCapacity(126);
        const owned = try writer.toOwnedSlice();
        defer failing.allocator().free(owned);
        try std.testing.expectEqual(@as(usize, 9), owned.len);
        count.* = failing.alloc_index;
    }
    try std.testing.expectEqual(counts[0], counts[1]);
    try std.testing.expectEqual(counts[0], counts[2]);
}

test "GAP-X1 PortableServer answers PING through processLine" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = PortableServer.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();
    try std.testing.expectError(error.SocketFailed, io_backend.pullAccept(-1));
    var addr = posix.sockaddr.in{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    var tv = posix.timeval{ .sec = 2, .usec = 0 };
    const rounds = [_][]const u8{ "lane", "two", "third" };
    for (rounds, 0..) |token, round| {
        const raw = portable_test_system.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, posix.IPPROTO.TCP);
        if (posix.errno(raw) != .SUCCESS) {
            if (round == 0) return error.SkipZigTest;
            return error.Unexpected;
        }
        const client: linux.fd_t = @intCast(raw);
        defer _ = portable_test_system.close(client);
        if (posix.errno(portable_test_system.connect(client, @ptrCast(&addr), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.Unexpected;
        if (posix.errno(portable_test_system.setsockopt(client, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(posix.timeval))) != .SUCCESS) return error.Unexpected;
        var msg_buf: [32]u8 = undefined;
        const msg = std.fmt.bufPrint(&msg_buf, "PING {s}\r\n", .{token}) catch return error.Unexpected;
        var off: usize = 0;
        while (off < msg.len) {
            const wrote = portable_test_system.write(client, msg[off..].ptr, msg.len - off);
            switch (posix.errno(wrote)) {
                .SUCCESS => {
                    if (wrote == 0) return error.Unexpected;
                    off += @intCast(wrote);
                },
                .INTR => continue,
                else => return error.Unexpected,
            }
        }
        var spins: u8 = 0;
        while (spins < 12) : (spins += 1) try server.runOnce();
        var got: [128]u8 = @splat(0);
        const read_rc = portable_test_system.read(client, &got, got.len);
        if (posix.errno(read_rc) != .SUCCESS or read_rc == 0) return error.Unexpected;
        const text = got[0..@intCast(read_rc)];
        try std.testing.expect(std.mem.indexOf(u8, text, "PONG") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, token) != null);
        _ = portable_test_system.shutdown(client, 2);
        var drain: u8 = 0;
        while (drain < 12) : (drain += 1) try server.runOnce();
    }
    try std.testing.expectError(error.Unsupported, io_backend.refuseForeignCapsule());
    std.debug.print("GAP-X1 branch=PortableServer answered PING lane two third with PONG through processLine on {s}\n", .{@tagName(server.backend.family)});
}

test "GAP-X4 PortableServer joins and fans out PRIVMSG" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = PortableServer.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();
    var addr = posix.sockaddr.in{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    var tv = posix.timeval{ .sec = 2, .usec = 0 };
    var fds = [3]linux.fd_t{ -1, -1, -1 };
    defer {
        for (fds) |fd| {
            if (fd >= 0) _ = portable_test_system.close(fd);
        }
    }
    for (&fds, 0..) |*slot, i| {
        const raw = portable_test_system.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, posix.IPPROTO.TCP);
        if (posix.errno(raw) != .SUCCESS) {
            if (i == 0) return error.SkipZigTest;
            return error.Unexpected;
        }
        slot.* = @intCast(raw);
        if (posix.errno(portable_test_system.connect(slot.*, @ptrCast(&addr), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.Unexpected;
        if (posix.errno(portable_test_system.setsockopt(slot.*, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(posix.timeval))) != .SUCCESS) return error.Unexpected;
        var reg_buf: [64]u8 = undefined;
        const reg = std.fmt.bufPrint(&reg_buf, "NICK b{d}\r\nUSER b{d} 0 * :bench\r\n", .{ i, i }) catch return error.Unexpected;
        var off: usize = 0;
        while (off < reg.len) {
            const wrote = portable_test_system.write(slot.*, reg[off..].ptr, reg.len - off);
            switch (posix.errno(wrote)) {
                .SUCCESS => {
                    if (wrote == 0) return error.Unexpected;
                    off += @intCast(wrote);
                },
                .INTR => continue,
                else => return error.Unexpected,
            }
        }
        if (!try portableExpect(&server, slot.*, " 001 ")) return error.Unexpected;
    }
    for (fds) |fd| {
        var join_buf: [32]u8 = undefined;
        const join = std.fmt.bufPrint(&join_buf, "JOIN #bench\r\n", .{}) catch return error.Unexpected;
        var off: usize = 0;
        while (off < join.len) {
            const wrote = portable_test_system.write(fd, join[off..].ptr, join.len - off);
            switch (posix.errno(wrote)) {
                .SUCCESS => {
                    if (wrote == 0) return error.Unexpected;
                    off += @intCast(wrote);
                },
                .INTR => continue,
                else => return error.Unexpected,
            }
        }
        if (!try portableExpect(&server, fd, " 366 ")) return error.Unexpected;
    }
    const token = "x4fan";
    var msg_buf: [64]u8 = undefined;
    const msg = std.fmt.bufPrint(&msg_buf, "PRIVMSG #bench :{s}\r\n", .{token}) catch return error.Unexpected;
    var off: usize = 0;
    while (off < msg.len) {
        const wrote = portable_test_system.write(fds[0], msg[off..].ptr, msg.len - off);
        switch (posix.errno(wrote)) {
            .SUCCESS => {
                if (wrote == 0) return error.Unexpected;
                off += @intCast(wrote);
            },
            .INTR => continue,
            else => return error.Unexpected,
        }
    }
    if (!try portableExpect(&server, fds[1], token)) return error.Unexpected;
    if (!try portableExpect(&server, fds[2], token)) return error.Unexpected;
    var live_nodelay: usize = 0;
    for (server.conns.items) |conn| {
        if (!conn.live) continue;
        var nodelay: u32 = 0;
        var opt_len: posix.socklen_t = @sizeOf(u32);
        const rc = portable_test_system.getsockopt(conn.fd, posix.IPPROTO.TCP, 1, @ptrCast(&nodelay), &opt_len);
        if (posix.errno(rc) != .SUCCESS or opt_len != @sizeOf(u32)) return error.Unexpected;
        // OpenBSD returns the enabled TF_NODELAY bit (4); the public option is
        // boolean. Linux normalizes its readback to exactly 1.
        const enabled = if (builtin.os.tag == .openbsd) nodelay != 0 else nodelay == 1;
        try std.testing.expect(enabled);
        live_nodelay += 1;
    }
    if (live_nodelay != 3) return error.Unexpected;

    // A full bounded queue disconnects that receiver. Detaching its
    // membership must not skip the following healthy receiver in this fan-out.
    var slow_token: ?RingFdToken = null;
    for (server.conns.items) |conn| {
        if (!std.mem.eql(u8, conn.state.session.displayName(), "b1")) continue;
        try std.testing.expect(!conn.send_armed);
        slow_token = conn.token;
        conn.send_len = conn.send_buf.len;
        const full = try std.testing.allocator.alloc(u8, max_portable_pending_output);
        defer std.testing.allocator.free(full);
        @memset(full, 'x');
        try conn.pending_output.appendSlice(std.testing.allocator, full);
    }
    try std.testing.expect(slow_token != null);
    try writeAllFd(fds[0], "PRIVMSG #bench :after-slow-receiver\r\n");
    try std.testing.expect(try portableExpect(&server, fds[2], "after-slow-receiver"));
    var drains: usize = 0;
    while (server.findConn(slow_token.?) != null and drains < 16) : (drains += 1)
        try server.runOnce();
    try std.testing.expect(server.findConn(slow_token.?) == null);
    std.debug.print("GAP-X4 branch=PortableServer registered three clients, answered 366, fanned out PRIVMSG, and set TCP_NODELAY on {s}\n", .{@tagName(server.backend.family)});
}

test "PortableServer churn preserves nick ownership and ignores retired completion tokens" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = PortableServer.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 2, .chanlimit = 1 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();
    var owner_fd = try connectPortableLoopbackForTest(port);
    defer if (owner_fd >= 0) closeFd(owner_fd);
    try writeAllFd(owner_fd, "NICK Owner\r\nUSER owner 0 * :Owner\r\n");
    try std.testing.expect(try portableExpect(&server, owner_fd, " 001 "));
    const owner = server.conns.items[0];
    try writeAllFd(owner_fd, "JOIN #keeper\r\n");
    try std.testing.expect(try portableExpect(&server, owner_fd, " 366 "));
    try writeAllFd(owner_fd, "JOIN #over-channel-limit\r\n");
    try std.testing.expect(try portableExpect(&server, owner_fd, " 405 "));
    try std.testing.expectEqual(@as(usize, 1), server.chans.items.len);

    const guest_fd = try connectPortableLoopbackForTest(port);
    var guest_open = true;
    defer if (guest_open) closeFd(guest_fd);
    try writeAllFd(guest_fd, "NICK owner\r\nUSER guest 0 * :Guest\r\n");
    try std.testing.expect(try portableExpect(&server, guest_fd, " 433 "));
    try std.testing.expect(!server.conns.items[1].state.session.registered());
    try writeAllFd(guest_fd, "NICK Guest\r\n");
    try std.testing.expect(try portableExpect(&server, guest_fd, " 001 "));
    try writeAllFd(guest_fd, "NICK OWNER\r\n");
    try std.testing.expect(try portableExpect(&server, guest_fd, " 433 "));
    try std.testing.expectEqualStrings("Guest", server.conns.items[1].state.session.displayName());
    const excess_fd = try connectPortableLoopbackForTest(port);
    defer closeFd(excess_fd);
    const next_slot = server.next_slot;
    var admission_spins: usize = 0;
    while (admission_spins < 4) : (admission_spins += 1) try server.runOnce();
    var refused: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try readFd(excess_fd, &refused));
    try std.testing.expectEqual(@as(usize, 2), server.conns.items.len);
    try std.testing.expectEqual(next_slot, server.next_slot);
    closeFd(guest_fd);
    guest_open = false;
    var drains: usize = 0;
    while (server.conns.items.len != 1 and drains < 16) : (drains += 1) try server.runOnce();
    try std.testing.expectEqual(@as(usize, 1), server.conns.items.len);

    for (0..64) |round| {
        const fd = try connectPortableLoopbackForTest(port);
        var open = true;
        defer if (open) closeFd(fd);
        var register: [128]u8 = undefined;
        const commands = try std.fmt.bufPrint(&register, "NICK Churn\r\nUSER churn 0 * :Churn\r\nJOIN #churn-{d}\r\n", .{round});
        try writeAllFd(fd, commands);
        var spins: usize = 0;
        while ((server.conns.items.len != 2 or !server.conns.items[1].state.session.registered()) and spins < 16) : (spins += 1)
            try server.runOnce();
        try std.testing.expectEqual(@as(usize, 2), server.conns.items.len);
        try std.testing.expect(server.conns.items[1].state.session.registered());
        try std.testing.expectEqual(@as(usize, 2), server.chans.items.len);
        const retired = server.conns.items[1].token;
        try writeAllFd(fd, "QUIT :churn complete\r\n");
        drains = 0;
        while (server.conns.items.len != 1 and drains < 16) : (drains += 1) try server.runOnce();
        try std.testing.expectEqual(@as(usize, 1), server.conns.items.len);
        try std.testing.expectEqual(@as(usize, 1), server.chans.items.len);
        closeFd(fd);
        open = false;
        try server.dispatch(.{ .op = .recv, .token = retired, .result = 0 });
        try server.dispatch(.{ .op = .send, .token = retired, .result = 0 });
        try std.testing.expect(owner.live);
    }
    try writeAllFd(owner_fd, "PING :after-churn\r\n");
    try std.testing.expect(try portableExpect(&server, owner_fd, "after-churn"));
    closeFd(owner_fd);
    owner_fd = -1;
    drains = 0;
    while (server.conns.items.len != 0 and drains < 16) : (drains += 1) try server.runOnce();
    try std.testing.expectEqual(@as(usize, 0), server.conns.items.len);
    try std.testing.expectEqual(@as(usize, 0), server.chans.items.len);
    const reused_fd = try connectPortableLoopbackForTest(port);
    defer closeFd(reused_fd);
    try writeAllFd(reused_fd, "NICK owner\r\nUSER next 0 * :Next\r\n");
    try std.testing.expect(try portableExpect(&server, reused_fd, " 001 "));
}

test "PortableServer defers full-queue disconnect until fanout completes" {
    var server = PortableServer{ .allocator = std.testing.allocator };
    defer {
        server.freeChans();
        server.conns.deinit(std.testing.allocator);
    }
    var states: [3]ConnState = @splat(.{});
    var conns = [_]PortableConn{
        .{ .state = &states[0], .send_armed = true },
        .{ .state = &states[1], .send_armed = true },
        .{ .state = &states[2], .send_armed = true },
    };
    const nicks = [_][]const u8{ "alice", "bob", "cara" };
    for (&conns, &states, nicks) |*conn, *state, nick| {
        try state.session.setNick(nick);
        state.session.registration.registered = true;
        try server.conns.append(std.testing.allocator, conn);
    }
    defer conns[0].pending_output.deinit(std.testing.allocator);
    const full = try std.testing.allocator.alloc(u8, max_portable_pending_output);
    defer std.testing.allocator.free(full);
    @memset(full, 'x');
    try conns[0].pending_output.appendSlice(std.testing.allocator, full);
    conns[0].send_len = conns[0].send_buf.len;

    const nick_chan = try server.ensureChan("#nick");
    for (&conns) |*conn| try server.addMember(nick_chan, conn);
    try states[0].session.setNick("alice2");
    server.broadcastShared(&conns[0], ":alice!user@localhost NICK :alice2\r\n", true);
    const nick_peer = conns[1].send_buf[0..conns[1].send_len];
    const nick_at = std.mem.indexOf(u8, nick_peer, " NICK :alice2") orelse return error.Unexpected;
    const nick_quit_at = std.mem.indexOf(u8, nick_peer, " QUIT :Connection closed") orelse return error.Unexpected;
    try std.testing.expect(nick_at < nick_quit_at);
    try std.testing.expect(!conns[0].live);

    conns[0].live = true;
    conns[1].send_len = 0;
    conns[2].send_len = 0;
    _ = try server.ensureChan("#part");
    _ = try server.ensureChan("#shared");
    const part_chan = server.findChan("#part").?;
    const shared_chan = server.findChan("#shared").?;
    for (&conns) |*conn| {
        try server.addMember(part_chan, conn);
        try server.addMember(shared_chan, conn);
    }
    const part = try irc_line.parseLine("PART #part :bye");
    try server.handleChannel(&conns[0], part);
    const part_peer = conns[1].send_buf[0..conns[1].send_len];
    const part_at = std.mem.indexOf(u8, part_peer, " PART #part :bye") orelse return error.Unexpected;
    const part_quit_at = std.mem.indexOf(u8, part_peer, " QUIT :Connection closed") orelse return error.Unexpected;
    try std.testing.expect(part_at < part_quit_at);
    try std.testing.expect(!conns[0].live);
}

test "GAP-X3 live listener sets TCP_FASTOPEN, TCP_USER_TIMEOUT, and SO_INCOMING_CPU" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const direct = createListener("127.0.0.1", 0, 8) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer closeFd(direct);
    try expectListenerKernelOptions(direct, 0);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    try std.testing.expect(server.reactors.len > 0);
    try expectListenerKernelOptions(server.reactors[0].listener_fd, kernel_linux.shardIncomingCpu(0));
    try expectPidfdIsSelf(server.self_pidfd);
    std.debug.print("GAP-X3 branch=linux listener sets TCP_FASTOPEN TCP_USER_TIMEOUT and SO_INCOMING_CPU and stores a pidfd\n", .{});
}

test "client socket policy: actual accept inherits the full timeout and applies shared keepalive options" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .max_clients = 2 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const peer = try connectLoopback(try server.boundPort());
    defer closeFd(peer);
    const accepted_rc = linux.accept4(server.rx().listener_fd, null, null, posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK);
    if (posix.errno(accepted_rc) != .SUCCESS) return error.TestUnexpectedResult;
    const accepted: linux.fd_t = @intCast(accepted_rc);
    var test_owns_accepted = true;
    defer if (test_owns_accepted) closeFd(accepted);

    // Read the real accepted descriptor before the daemon touches it: the
    // listener's TCP_USER_TIMEOUT must already have been inherited by Linux.
    const inherited = try kernel_linux.readU32Option(accepted, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT);
    try std.testing.expectEqual(@as(u32, 60_000), inherited);
    try std.testing.expectEqual(client_socket_policy.user_timeout_ms, inherited);
    try std.testing.expectEqual(inherited, try kernel_linux.readU32Option(server.rx().listener_fd, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT));

    // The actual accept handler takes ownership even on its refusal/error
    // paths. It must install keepalive on this same descriptor before RECV.
    test_owns_accepted = false;
    try server.handleAccept(.{ .token = listener_token, .res = accepted, .more = false });
    try std.testing.expectEqual(@as(usize, 1), server.rx().clients.len());
    var clients = server.rx().clients.iterator();
    const conn = (clients.next() orelse return error.TestUnexpectedResult).value;
    try std.testing.expectEqual(accepted, conn.fd);
    try std.testing.expect(conn.recv_armed);
    try std.testing.expectEqual(@as(u32, 1), try kernel_linux.readU32Option(conn.fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE));
    try std.testing.expectEqual(client_socket_policy.keepalive_idle_seconds, try kernel_linux.readU32Option(conn.fd, linux.IPPROTO.TCP, linux.TCP.KEEPIDLE));
    try std.testing.expectEqual(client_socket_policy.keepalive_interval_seconds, try kernel_linux.readU32Option(conn.fd, linux.IPPROTO.TCP, linux.TCP.KEEPINTVL));
    try std.testing.expectEqual(client_socket_policy.keepalive_probes, try kernel_linux.readU32Option(conn.fd, linux.IPPROTO.TCP, linux.TCP.KEEPCNT));
    try std.testing.expectEqual(inherited, try kernel_linux.readU32Option(conn.fd, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT));
    try std.testing.expectEqual(@as(u32, 1), try kernel_linux.readU32Option(conn.fd, linux.IPPROTO.TCP, linux.TCP.NODELAY));
}

test "GAP-X3 secret page is DONTDUMP and WIPEONFORK" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var id = try node_identity.fromSeed(@as([32]u8, @splat(0x5a)), "gap-x3");
    defer id.deinit();
    const page = id.sign_kp.secretPage() orelse return error.TestUnexpectedResult;
    try expectSecretPageAdvised(page);
    const pre = try id.signedPrekey(1, 1000, 10_000, 0, 0);
    try pre.verify(1500);
    std.debug.print("GAP-X3 branch=node identity Ed25519 secret page has MADV_DONTDUMP and MADV_WIPEONFORK; the X-Wing KEM seed stays inline\n", .{});
}

test "GAP-X3 openat2 resolves regular files beneath their directory and rejects magic links" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.setPermissions(std.testing.io, .fromMode(0o700));
    try tmp.dir.createDir(std.testing.io, "inside", .fromMode(0o700));
    const root = try tmp.dir.realPathFileAlloc(std.testing.io, ".", a);
    defer a.free(root);
    const plain = try std.fmt.allocPrintSentinel(a, "{s}/inside/plain", .{root}, 0);
    defer a.free(plain);
    const outside = try std.fmt.allocPrintSentinel(a, "{s}/outside", .{root}, 0);
    defer a.free(outside);
    const link = try std.fmt.allocPrintSentinel(a, "{s}/inside/link", .{root}, 0);
    defer a.free(link);
    const plain_fd_raw = linux.openat(linux.AT.FDCWD, plain.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    if (posix.errno(plain_fd_raw) != .SUCCESS) {
        std.debug.print("GAP-X3 setup plain-open errno {t}\n", .{posix.errno(plain_fd_raw)});
        return error.Unexpected;
    }
    const plain_fd: linux.fd_t = @intCast(plain_fd_raw);
    defer _ = linux.close(plain_fd);
    try gapX3WriteExact(plain_fd, "plain-bytes", "plain-write");
    try gapX3CreateFile(outside, "outside-bytes", "outside");
    const symlink_rc = linux.symlink(outside.ptr, link.ptr);
    if (posix.errno(symlink_rc) != .SUCCESS) {
        std.debug.print("GAP-X3 setup symlink errno {t}\n", .{posix.errno(symlink_rc)});
        return error.Unexpected;
    }
    const before = kernel_linux.beneath_open_count;
    const plain_bytes = try kernel_linux.readFileResolved(a, plain, 64);
    defer a.free(plain_bytes);
    try std.testing.expectEqualStrings("plain-bytes", plain_bytes);
    try std.testing.expect(kernel_linux.beneath_open_count > before);
    const link_bytes = try kernel_linux.readFileResolved(a, link, 64);
    defer a.free(link_bytes);
    try std.testing.expectEqualStrings("outside-bytes", link_bytes);
    var magic_buf: [64]u8 = undefined;
    const magic = std.fmt.bufPrintSentinel(&magic_buf, "/proc/self/fd/{d}", .{plain_fd}, 0) catch return error.Unexpected;
    try std.testing.expectError(error.AccessDenied, kernel_linux.readFileResolved(a, magic, 64));
    std.debug.print("GAP-X3 branch=openat2 RESOLVE_BENEATH and RESOLVE_NO_MAGICLINKS read certificate paths\n", .{});
}

test "GAP-X3 close_range drops surplus inherited fds and msg_ring boots a second reactor" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var source = ringlane.Ring.init(32, .{}) catch |err| switch (err) {
        error.PermissionDenied, error.SystemOutdated, error.SystemResources, error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.ArgumentsInvalid => return error.SkipZigTest,
        else => return err,
    };
    defer source.deinit();
    var target = try ringlane.Ring.init(32, .{});
    defer target.deinit();
    try source.bootMsgRing(&target);

    const listener = createListener("127.0.0.1", 0, 8) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    var pipes: [2]linux.fd_t = undefined;
    if (posix.errno(linux.pipe(&pipes)) != .SUCCESS) return error.Unexpected;
    if (posix.errno(linux.dup2(pipes[0], 2048)) != .SUCCESS) return error.Unexpected;
    if (posix.errno(linux.dup2(pipes[1], 2049)) != .SUCCESS) return error.Unexpected;
    _ = linux.close(pipes[0]);
    _ = linux.close(pipes[1]);
    var inherited = [_]linux.fd_t{ listener, 2048, 2049 };
    var closed = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .inherited_listener_fds = &inherited,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer closed.deinit();
    try std.testing.expect(closed.surplus_closed_with_close_range);
    try std.testing.expect(posix.errno(linux.fcntl(2048, posix.F.GETFD, 0)) == .BADF);
    try std.testing.expect(posix.errno(linux.fcntl(2049, posix.F.GETFD, 0)) == .BADF);
    try expectPidfdIsSelf(closed.self_pidfd);

    var sharded = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer sharded.deinit();
    try std.testing.expect(sharded.msg_ring_booted);
    try std.testing.expect(sharded.reactors.len == 2);
    std.debug.print("GAP-X3 branch=close_range drops surplus listeners and IORING_OP_MSG_RING boots a second reactor\n", .{});
}

test "GAP-X3 landlock and seccomp restrict a forked daemon sandbox" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.setPermissions(std.testing.io, .fromMode(0o700));
    const dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", a);
    defer a.free(dir);
    const inside = try std.fmt.allocPrintSentinel(a, "{s}/inside", .{dir}, 0);
    defer a.free(inside);
    try gapX3CreateFile(inside, "ok", "sandbox-inside");
    const child = linux.fork();
    if (posix.errno(child) != .SUCCESS) {
        std.debug.print("GAP-X3 setup fork errno {t}\n", .{posix.errno(child)});
        return error.Unexpected;
    }
    if (child == 0) linux.exit_group(kernel_linux.sandboxChildStatus(dir, inside));
    const pid: linux.pid_t = @intCast(child);
    var reaped = false;
    defer if (!reaped) {
        _ = linux.kill(pid, .KILL);
        var cleanup_status: i32 = 0;
        while (true) {
            const rc = linux.waitpid(pid, &cleanup_status, 0);
            if (posix.errno(rc) != .INTR) break;
        }
    };
    var status: i32 = 0;
    while (true) {
        const waited = linux.waitpid(pid, &status, 0);
        switch (posix.errno(waited)) {
            .SUCCESS => {
                reaped = true;
                break;
            },
            .INTR => continue,
            else => |err| {
                std.debug.print("GAP-X3 setup waitpid errno {t}\n", .{err});
                return error.Unexpected;
            },
        }
    }
    try std.testing.expect((status & 0x7f) == 0);
    const code: u8 = @intCast((status >> 8) & 0xff);
    if (code != 0) {
        std.debug.print("GAP-X3 sandbox child status {d}\n", .{code});
        return error.TestUnexpectedResult;
    }
    std.debug.print("GAP-X3 branch=landlock confines a directory and seccomp denies ptrace\n", .{});
}

test "GAP-X2 SendQ inline fast path, heap overflow, refill, and per-class cap" {
    var conn = ConnState.init(-1);
    conn.overflow_allocator = std.testing.allocator;
    conn.sendq_cap = 20 * 1024; // 20 KiB
    defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);

    const chunk = @as([4096]u8, @splat('a'));
    // Two chunks fill the inline 8 KiB buffer exactly (no heap).
    try rawAppendToConn(&conn, &chunk);
    try rawAppendToConn(&conn, &chunk);
    try std.testing.expectEqual(@as(usize, 8192), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);

    // Next three chunks spill to the overflow heap, up to the 20 KiB ceiling.
    try rawAppendToConn(&conn, &chunk);
    try rawAppendToConn(&conn, &chunk);
    try rawAppendToConn(&conn, &chunk);
    try std.testing.expectEqual(@as(usize, 12288), conn.send_overflow.items.len);
    // One more byte blows the cap (8192 + 12288 = 20480 == cap).
    try std.testing.expectError(error.OutputTooSmall, rawAppendToConn(&conn, "x"));

    // Drain the inline buffer → refill pulls the next 8 KiB from overflow.
    conn.send_offset = 0;
    conn.send_len = 0;
    refillFromOverflow(&conn);
    try std.testing.expectEqual(@as(usize, 8192), conn.send_len);
    try std.testing.expectEqual(@as(usize, 4096), conn.send_overflow.items.len);

    // Drain again → the last 4 KiB refills and the overflow heap is freed.
    conn.send_offset = 0;
    conn.send_len = 0;
    refillFromOverflow(&conn);
    try std.testing.expectEqual(@as(usize, 4096), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.capacity);
    try std.testing.expectEqual(@as(u64, 4096), connSendBacklog(&conn));

    var compact = ConnState.init(-1);
    compact.overflow_allocator = std.testing.allocator;
    compact.sendq_cap = 20 * 1024;
    defer if (compact.send_overflow.capacity > 0) compact.send_overflow.deinit(compact.overflow_allocator);
    compact.send_buf[100] = 'Q';
    compact.send_buf[compact.send_buf.len - 1] = 'W';
    compact.send_offset = 100;
    compact.send_len = compact.send_buf.len;
    compact.send_armed = false;
    try rawAppendToConn(&compact, "Z");
    try std.testing.expectEqual(@as(usize, 0), compact.send_offset);
    try std.testing.expectEqual(compact.send_buf.len - 100 + 1, compact.send_len);
    try std.testing.expectEqual(@as(u8, 'Q'), compact.send_buf[0]);
    try std.testing.expectEqual(@as(u8, 'W'), compact.send_buf[compact.send_buf.len - 101]);
    try std.testing.expectEqual(@as(u8, 'Z'), compact.send_buf[compact.send_len - 1]);
    try std.testing.expectEqual(@as(usize, 0), compact.send_overflow.items.len);

    var armed = ConnState.init(-1);
    armed.overflow_allocator = std.testing.allocator;
    armed.sendq_cap = 20 * 1024;
    defer if (armed.send_overflow.capacity > 0) armed.send_overflow.deinit(armed.overflow_allocator);
    armed.send_offset = 100;
    armed.send_len = armed.send_buf.len;
    armed.send_armed = true;
    try rawAppendToConn(&armed, "Z");
    try std.testing.expectEqual(@as(usize, 100), armed.send_offset);
    try std.testing.expectEqual(armed.send_buf.len, armed.send_len);
    try std.testing.expectEqualStrings("Z", armed.send_overflow.items);
    try std.testing.expect(armed.send_armed);

    std.debug.print("GAP-X2 step2 branch=SendQ append reserve refill and backlog moved out of server.zig and the inline overflow cap and armed-buffer rules still hold\n", .{});
}

test "GAP-X2 SendQ per-class cap also bounds the inline fast path" {
    var conn = ConnState.init(-1);
    conn.overflow_allocator = std.testing.allocator;
    conn.sendq_cap = 3;
    defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);

    try reserveRawAppendToConn(&conn, 3);
    try std.testing.expectError(error.OutputTooSmall, reserveRawAppendToConn(&conn, 4));
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);
    try std.testing.expectError(error.OutputTooSmall, rawAppendToConn(&conn, "four"));
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try rawAppendToConn(&conn, "abc");
    try std.testing.expectEqualStrings("abc", conn.send_buf[0..conn.send_len]);
    try std.testing.expectError(error.OutputTooSmall, rawAppendToConn(&conn, "x"));
    try std.testing.expectEqual(@as(usize, 3), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);
}

test "GAP-X5 enqueuePlainFanout queues one line on the connection SendQ" {
    var conn = ConnState.init(-1);
    conn.overflow_allocator = std.testing.allocator;
    defer if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);

    const line = ":nick!u@h PRIVMSG #c :hi";
    try enqueuePlainFanout(&conn, line);
    try std.testing.expectEqualStrings(line, conn.send_buf[0..conn.send_len]);
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);
    try std.testing.expectEqual(@as(usize, 0), conn.recv_overflow.items.len);
    try std.testing.expectEqual(@as(usize, 0), conn.session_list_cache.rows.items.len);
    std.debug.print(
        "GAP-X5 branch=plaintext fan-out line queued on the inline SendQ; ConnState bytes={d}\n",
        .{@sizeOf(ConnState)},
    );
}

test "boot policy REHASH atomically refreshes resolved references and rejects identity or final-cut drift" {
    if (comptime !helix_live.supportsBootPolicyOn(builtin.os.tag)) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/boot-policy.toml", .{temporary.sub_path});
    defer a.free(path);
    const Lookup = struct {
        second: []const u8 = "second-secret",
        fn env(ctx: ?*anyopaque, alloc: std.mem.Allocator, name: []const u8) ![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (std.mem.eql(u8, name, "CONFIG_ONE")) return alloc.dupe(u8, "first-secret");
            if (std.mem.eql(u8, name, "CONFIG_TWO")) return alloc.dupe(u8, self.second);
            if (std.mem.eql(u8, name, "ONYX_HELIX_ARENA_FD")) return alloc.dupe(u8, "4");
            return error.UnknownReference;
        }
    };
    var lookup = Lookup{};
    var startup = try helix_live.OwnedBootPolicy.init(a, .{ .strict_existing_identity = true, .config_env = &.{.{ .name = "CONFIG_ONE", .value = "first-secret" }} });
    defer startup.deinit();
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io, .config_path = path, .config_resolver = .{ .ctx = &lookup, .env = Lookup.env }, .helix_boot_policy = startup.borrow() });
    defer {
        server.deinit();
        a.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.config.port = 6667;
    const id = try addTestLocalClient(server, "PolicyOper", null);
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_rehash});
    conn.test_sendq_capture = true;
    const text = "[node]\nid=1\n[listen]\nhost=\"127.0.0.1\"\nirc=6667\n[cloak]\nsecret=\"env:CONFIG_TWO\"\n";
    try temporary.dir.writeFile(std.testing.io, .{ .sub_path = "boot-policy.toml", .data = text });
    var dry = try irc_line.parseLine("REHASH DRY");
    try server.handleRehashParsed(conn, &dry);
    try std.testing.expect(server.reload_boot_policy == null);
    try std.testing.expectEqualStrings("CONFIG_ONE", server.config.helix_boot_policy.config_env[0].name);
    try server.handleRehash(conn);
    try std.testing.expect(server.reload_parsed != null and server.reload_boot_policy != null);
    try std.testing.expect(server.config.helix_boot_policy.strict_existing_identity);
    try std.testing.expectEqualStrings("CONFIG_TWO", server.config.helix_boot_policy.config_env[0].name);
    try std.testing.expectEqualStrings("second-secret", server.config.helix_boot_policy.config_env[0].value);
    // The startup owner is independent and can remain alive without aliasing
    // the newly installed policy. The World identity did not change on REHASH.
    try std.testing.expectEqualStrings("CONFIG_ONE", startup.borrow().config_env[0].name);
    try std.testing.expect(server.world.findNick("PolicyOper").?.eql(worldIdFromClient(id)));
    const generation = server.module_runtime.generation();
    const installed = server.config.helix_boot_policy.config_env.ptr;
    const changed = "[node]\nid=2\n[cloak]\nsecret=\"env:CONFIG_TWO\"\n";
    try temporary.dir.writeFile(std.testing.io, .{ .sub_path = "boot-policy.toml", .data = changed });
    try server.handleRehash(conn);
    try std.testing.expectEqual(generation, server.module_runtime.generation());
    try std.testing.expect(server.config.helix_boot_policy.config_env.ptr == installed);
    const reserved = "[node]\nid=1\n[cloak]\nsecret=\"env:ONYX_HELIX_ARENA_FD\"\n";
    try temporary.dir.writeFile(std.testing.io, .{ .sub_path = "boot-policy.toml", .data = reserved });
    try server.handleRehash(conn);
    try std.testing.expectEqual(generation, server.module_runtime.generation());
    try std.testing.expect(server.config.helix_boot_policy.config_env.ptr == installed);
    try temporary.dir.writeFile(std.testing.io, .{ .sub_path = "boot-policy.toml", .data = text });
    lookup.second = "changed-after-rehash";
    server.world.lockWrite();
    const refused = server.validateExecutionUpgradeConfigLocked();
    server.world.unlockWrite();
    try std.testing.expectError(error.ChangedBootEnvironment, refused);
    try std.testing.expect(server.config.helix_boot_policy.config_env.ptr == installed);
    try std.testing.expectEqualStrings("second-secret", server.config.helix_boot_policy.config_env[0].value);
    // A fresh explicit REHASH can accept new resolved values; no blanket
    // rejection of new environment references or values is installed.
    try server.handleRehash(conn);
    try std.testing.expect(server.module_runtime.generation() > generation);
    try std.testing.expectEqualStrings("changed-after-rehash", server.config.helix_boot_policy.config_env[0].value);
}

test "Q04 EXPLAIN named subject authorization and hidden channel replies reveal no existence" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    const a = std.testing.allocator;
    const known = try a.dupe(u8, try f.command("ACCESS #explain EXPLAIN Q04Subject"));
    defer a.free(known);
    const missing = try f.command("ACCESS #explain EXPLAIN PrivateAbsentNick");
    try std.testing.expectEqualSlices(u8, known, missing);
    try expectContains(known, "ACCESS EXPLAIN unavailable");
    _ = try f.server.world.join("#hidden", worldIdFromClient(f.subject_id));
    _ = try f.server.world.setChannelFlag("#hidden", .secret, true);
    const hidden = try a.dupe(u8, try f.command("ACCESS #hidden EXPLAIN"));
    defer a.free(hidden);
    try std.testing.expectEqualSlices(u8, hidden, try f.command("ACCESS #does-not-exist EXPLAIN"));
    try std.testing.expect(std.mem.indexOf(u8, hidden, "#hidden") == null);
    try std.testing.expectEqual(@as(usize, 0), f.server.oper_audit.count);
    // A self query for a visible channel may disclose its own effective expiry,
    // never the matching private mask or issuer/account identifier.
    _ = try f.server.world.join("#explain", worldIdFromClient(f.subject_id));
    try f.server.world.part("#explain", worldIdFromClient(f.viewer_id));
    f.server.access.now_seconds = 100;
    try f.server.access.add("#explain", .deny, "Q04Viewer!*@*", "PrivateSelfIssuerAccount", 10);
    const self = try f.command("ACCESS #explain EXPLAIN");
    try expectContains(self, "rule=access_deny expiry=absolute_unix_seconds:110 details=redacted");
    try std.testing.expect(std.mem.indexOf(u8, self, "PrivateSelfIssuerAccount") == null);
    try std.testing.expect(std.mem.indexOf(u8, self, "mask=") == null);
}

test "Q04 EXPLAIN channel manager read permission alone cannot trace another subject" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    try std.testing.expect(f.server.accessCanManage(f.viewer_id, f.viewer(), "#explain", null));
    f.server.access.now_seconds = 100;
    try f.server.access.add("#explain", .deny, "Q04Subject!*@*", "PrivateManagerIssuer", 10);
    const listed = try f.command("ACCESS #explain LIST");
    try expectContains(listed, "Q04Subject!*@*");
    const refused = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(refused, "ACCESS EXPLAIN unavailable");
    try std.testing.expect(std.mem.indexOf(u8, refused, "expiry=") == null);
    try std.testing.expect(std.mem.indexOf(u8, refused, "PrivateManagerIssuer") == null);
    f.auditReader(false);
    const allowed = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(allowed, "expiry=absolute_unix_seconds:110 details=authorized");
    // Existing ACCESS LIST grants all server opers read access. Preserve it;
    // audit_read does not independently redefine that source's read policy.
    try expectContains(allowed, "issuer=PrivateManagerIssuer");
}

test "Q04 EXPLAIN source expiry redaction suppresses absolute and permanent values for other subjects" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    // Currently audit_read implies isOper, and legacy ACCESS read allows every
    // oper. Exercise the defensive denied-source branch directly, then use the
    // real response formatter; do not fake a contradictory live privilege set.
    const ircx_cmd = @import("ircx_cmd.zig");
    var entry = ircx_cmd.JoinExplanation{ .rule = "access_deny", .expiry = .absolute_seconds, .seconds = 110, .mask = "PrivateMask", .issuer = "PrivateIssuer" };
    ircx_cmd.redactOtherSubjectExpiry(&entry, true, false);
    try f.server.emitJoinExplanation(f.viewer(), entry, false);
    var reply = f.viewer().send_buf[0..f.viewer().send_len];
    try expectContains(reply, "expiry=unknown");
    try std.testing.expect(std.mem.indexOf(u8, reply, "110") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "PrivateMask") == null);
    resetTestSendQ(f.viewer());
    entry.expiry = .permanent;
    ircx_cmd.redactOtherSubjectExpiry(&entry, true, false);
    try f.server.emitJoinExplanation(f.viewer(), entry, false);
    reply = f.viewer().send_buf[0..f.viewer().send_len];
    try expectContains(reply, "expiry=unknown");
    try std.testing.expect(std.mem.indexOf(u8, reply, "permanent") == null);
    entry.expiry = .absolute_seconds;
    entry.seconds = 110;
    ircx_cmd.redactOtherSubjectExpiry(&entry, false, false);
    try std.testing.expectEqual(@as(u64, 110), entry.seconds);
    try std.testing.expectEqual(@as(@TypeOf(entry.expiry), .absolute_seconds), entry.expiry);
}

test "Q04 EXPLAIN actual ACCESS expiry agrees with JOIN and does not refresh or prune store" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    f.auditReader(false);
    f.server.access.now_seconds = 100;
    try f.server.access.add("#explain", .deny, "Q04Subject!*@*", "PrivateIssuer", 10);
    f.server.access.now_seconds = 7;
    const before_hlc = f.server.access.hlc;
    const before_entries = f.server.access.entries.items.len;
    f.clock.advance(9_000);
    const reply = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(reply, "rule=access_deny expiry=absolute_unix_seconds:110");
    try expectContains(reply, "mask=Q04Subject!*@*");
    try expectContains(reply, "issuer=PrivateIssuer");
    try std.testing.expectEqual(@as(u64, 7), f.server.access.now_seconds);
    try std.testing.expectEqual(before_hlc, f.server.access.hlc);
    try std.testing.expectEqual(before_entries, f.server.access.entries.items.len);
    try std.testing.expect(!f.server.world.isMember("#explain", worldIdFromClient(f.subject_id)));
    try std.testing.expect(try f.server.joinDenied(f.subject(), f.subject_id, "#explain", null, true));
    f.clock.advance(1_000);
    const expired = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(expired, "result=policy_allow rule=allow");
    try std.testing.expect(std.mem.indexOf(u8, expired, "PrivateIssuer") == null);
    try std.testing.expectEqual(before_entries, f.server.access.entries.items.len);
    try std.testing.expect(!(try f.server.joinDenied(f.subject(), f.subject_id, "#explain", null, true)));
    try f.server.processLiveLine(f.subject_id, f.subject(), "JOIN #explain");
    try std.testing.expect(f.server.world.isMember("#explain", worldIdFromClient(f.subject_id)));
}

test "Q04 EXPLAIN real CAP labeled response correlates every multiline reply without label bleed" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    // Use the registered CAP command path, as the existing threaded labeled
    // WHOIS test does; no capability or label state is injected into the Conn.
    const ack = try f.command("CAP REQ :message-tags batch labeled-response");
    try expectContains(ack, " ACK :message-tags batch labeled-response");
    try std.testing.expect(f.viewer().session.hasCap(.message_tags));
    try std.testing.expect(f.viewer().session.hasCap(.batch));
    try std.testing.expect(f.viewer().session.hasCap(.labeled_response));
    _ = try f.command("CAP END");
    f.auditReader(false);
    try f.server.saccess.add(.{ .entry_type = .deny, .mask = "Q04Subject!*@*", .duration = 30, .reason = "PrivateCorrelationReason" });
    const commands = [_][]const u8{
        "@label=q04-first ACCESS #explain EXPLAIN Q04Subject",
        "@label=q04-second ACCESS #explain EXPLAIN Q04Subject",
    };
    const openings = [_][]const u8{
        "@label=q04-first BATCH +suzu-label labeled-response\r\n",
        "@label=q04-second BATCH +suzu-label labeled-response\r\n",
    };
    for (commands, openings, 0..) |command, opening, index| {
        const wire = try f.command(command);
        // Reuse the framing contract and CRLF iterator already used by the
        // existing emitLabeledIssuer tests and live labeled-response renderer.
        var lines = CrlfReplyIterator{ .bytes = wire };
        try std.testing.expect(opening.len <= labeled_response.MAX_WIRE_LINE);
        try std.testing.expectEqualStrings(opening, lines.next().?);
        var replies: usize = 0;
        while (lines.next()) |line| {
            try std.testing.expect(line.len <= labeled_response.MAX_WIRE_LINE);
            if (std.mem.eql(u8, line, "BATCH -suzu-label\r\n")) {
                try std.testing.expect(lines.next() == null);
                break;
            }
            try std.testing.expect(std.mem.startsWith(u8, line, "@batch=suzu-label :"));
            try expectContains(line, " NOTICE Q04Viewer :ACCESS EXPLAIN ");
            try std.testing.expect(std.mem.endsWith(u8, line, "\r\n"));
            replies += 1;
        }
        try std.testing.expectEqual(@as(usize, 2), replies);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, wire, "BATCH -suzu-label\r\n"));
        try expectContains(wire, "result=connection_context rule=connection_saccess_deny expiry=unknown details=redacted");
        try expectContains(wire, "result=policy_allow rule=allow");
        try std.testing.expect(std.mem.indexOf(u8, wire, "PrivateCorrelationReason") == null);
        try std.testing.expect(f.viewer().reply_capture == null);
        if (index == 1) try std.testing.expect(std.mem.indexOf(u8, wire, "q04-first") == null);
    }
    const bare = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try std.testing.expect(std.mem.indexOf(u8, bare, "@label=") == null);
    try std.testing.expect(std.mem.indexOf(u8, bare, "@batch=") == null);
    try std.testing.expect(std.mem.indexOf(u8, bare, "BATCH ") == null);
    try expectContains(bare, "rule=connection_saccess_deny");
    try expectContains(bare, "result=policy_allow rule=allow");
}

test "Q04 EXPLAIN source read gates keep SACCESS private and legacy expiry unknown" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    try f.server.saccess.add(.{ .entry_type = .deny, .mask = "Q04Subject!*@*", .duration = 30, .reason = "PrivateNetworkReason" });
    f.auditReader(false);
    const redacted = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(redacted, "rule=connection_saccess_deny expiry=unknown details=redacted");
    try std.testing.expect(std.mem.indexOf(u8, redacted, "PrivateNetworkReason") == null);
    try std.testing.expect(std.mem.indexOf(u8, redacted, "mask=Q04Subject") == null);
    f.auditReader(true);
    const detailed = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(detailed, "reason=PrivateNetworkReason");
    try expectContains(detailed, "mask=Q04Subject!*@*");
    try std.testing.expect(std.mem.indexOf(u8, detailed, "absolute_unix_seconds") == null);
    try f.server.saccess.add(.{ .entry_type = .deny, .mask = "Q04Viewer!*@*", .reason = "SelfPrivateReason" });
    const self = try f.command("ACCESS #explain EXPLAIN");
    try std.testing.expect(std.mem.indexOf(u8, self, "SelfPrivateReason") == null);
    try std.testing.expect(std.mem.indexOf(u8, self, "mask=") == null);
    // GRANT retains the exact connection admission precedence over DENY/GAG.
    try f.server.saccess.add(.{ .entry_type = .grant, .mask = "Q04Subject!*@*" });
    const granted = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(granted, "rule=connection_saccess_grant");
    try std.testing.expect(std.mem.indexOf(u8, granted, "connection_saccess_deny") == null);
    try std.testing.expectEqual(@as(std.meta.Tag(Server.ServerAccessDecision), .grant), std.meta.activeTag(f.server.serverAccessDecision(f.subject())));
    f.auditReader(false);
    const grant_redacted = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(grant_redacted, "rule=connection_saccess_grant expiry=unknown details=redacted");
    try std.testing.expect(std.mem.indexOf(u8, grant_redacted, "mask=") == null);
    f.auditReader(true);
    try f.server.saccess.add(.{ .entry_type = .nochannel, .mask = "#explain", .duration = 20, .reason = "PrivateChannelReason" });
    const blocked = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(blocked, "result=policy_deny rule=saccess_nochannel expiry=unknown");
    try f.server.processLiveLine(f.subject_id, f.subject(), "JOIN #explain");
    try std.testing.expect(!f.server.world.isMember("#explain", worldIdFromClient(f.subject_id)));
}

test "Q04 EXPLAIN hard gate precedence AKICK and ACCESS agree with enforced JOIN" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    f.auditReader(false);
    f.subject().session.setRestricted(true);
    _ = try f.server.world.setChannelFlag("#explain", .tls_only, true);
    try f.server.chan_akick.add("#explain", "Q04Subject!*@*", "PrivateAkickReason", "PrivateAkickIssuer", 100_000, null);
    try f.server.access.add("#explain", .grant, "Q04Subject!*@*", "GrantIssuer", null);
    try expectContains(try f.command("ACCESS #explain EXPLAIN Q04Subject"), "rule=restricted");
    try std.testing.expect(try f.server.joinDenied(f.subject(), f.subject_id, "#explain", null, true));
    f.subject().session.setRestricted(false);
    try expectContains(try f.command("ACCESS #explain EXPLAIN Q04Subject"), "rule=tls_required");
    _ = try f.server.world.setChannelFlag("#explain", .tls_only, false);
    const denied = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(denied, "rule=akick");
    try std.testing.expect(std.mem.indexOf(u8, denied, "PrivateAkickReason") == null);
    try std.testing.expect(std.mem.indexOf(u8, denied, "PrivateAkickIssuer") == null);
    try std.testing.expect(try f.server.joinDenied(f.subject(), f.subject_id, "#explain", null, true));
    _ = f.server.chan_akick.remove("#explain", "Q04Subject!*@*");
    _ = try f.server.world.addBan("#explain", "Q04Subject!*@*", "BanIssuer", 1);
    _ = try f.server.world.setChannelFlag("#explain", .invite_only, true);
    try f.server.world.setChannelKey("#explain", "private-key");
    try expectContains(try f.command("ACCESS #explain EXPLAIN Q04Subject"), "result=policy_allow rule=access_allow");
    try std.testing.expect(!(try f.server.joinDenied(f.subject(), f.subject_id, "#explain", null, true)));
}

test "Q04 EXPLAIN throttle snapshot cannot consume a slot or alert and redirect remains conditional" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    f.auditReader(false);
    try f.server.world.setThrottle("#explain", 1, 5);
    try std.testing.expectEqual(world_model.World.ThrottleResult.admitted, f.server.world.throttleAdmit("#explain", f.server.nowMs(), 0, 0));
    const channel = f.server.world.channels.getPtr("#explain").?;
    const before_len = channel.throttle_times.items.len;
    const before_alert = channel.throttle_alert_ms;
    try expectContains(try f.command("ACCESS #explain EXPLAIN Q04Subject"), "rule=join_throttle");
    try std.testing.expectEqual(before_len, channel.throttle_times.items.len);
    try std.testing.expectEqual(before_alert, channel.throttle_alert_ms);
    f.clock.advance(5_000);
    try expectContains(try f.command("ACCESS #explain EXPLAIN Q04Subject"), "result=policy_allow rule=allow");
    try std.testing.expectEqual(before_len, channel.throttle_times.items.len);
    // No key was supplied; the snapshot must not claim a forwarding outcome.
    try f.server.world.setChannelKey("#explain", "private-key");
    try expectContains(try f.command("ACCESS #explain EXPLAIN Q04Subject"), "rule=key_required");
    try f.server.world.setForward("#explain", "#PrivateForwardDestination");
    const conditional = try f.command("ACCESS #explain EXPLAIN Q04Subject");
    try expectContains(conditional, "result=conditional_forward_not_evaluated rule=key_required");
    try std.testing.expect(std.mem.indexOf(u8, conditional, "PrivateForwardDestination") == null);
    try std.testing.expect(!f.server.world.isMember("#explain", worldIdFromClient(f.subject_id)));
}

test "Q01 concealed channel replies equal missing channel for PART KICK INVITE PRIVMSG WHISPER PINS RENAME CREATE MODEX CHANBADWORDS DEFER" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    const a = std.testing.allocator;
    _ = try f.server.world.join("#q01hide", worldIdFromClient(f.subject_id));
    // -n: before Q01 a non-member PRIVMSG was silently accepted here.
    _ = try f.server.world.setChannelFlag("#q01hide", .no_external, false);
    const probes = .{
        "PART {s}",
        "KICK {s} Q04Subject",
        "INVITE Q04Subject {s}",
        "PRIVMSG {s} :q01probe",
        "WHISPER {s} Q04Subject :q01probe",
        "PINS {s}",
        "RENAME {s} #q01moved",
        "CREATE #q01clone +t {s}",
        "MODEX {s}",
        "CHANBADWORDS {s} LIST",
        "DEFER AT 4102444800000 {s} :q01probe",
    };
    const flavors = [_]existence_privacy.Concealment{
        .{ .secret = true, .private = false, .hidden = false },
        .{ .secret = false, .private = true, .hidden = false },
        .{ .secret = false, .private = false, .hidden = true },
    };
    for (flavors) |flavor| {
        _ = try f.server.world.setChannelFlag("#q01hide", .secret, flavor.secret);
        _ = try f.server.world.setPrivate("#q01hide", flavor.private);
        _ = try f.server.world.setHidden("#q01hide", flavor.hidden);
        inline for (probes) |probe| {
            resetTestSendQ(f.subject());
            var line_buf: [128]u8 = undefined;
            const concealed = try a.dupe(u8, try f.command(try std.fmt.bufPrint(&line_buf, probe, .{"#q01hide"})));
            defer a.free(concealed);
            try expectContains(concealed, " 403 ");
            const renamed = try std.mem.replaceOwned(u8, a, concealed, "#q01hide", "#q01none");
            defer a.free(renamed);
            try std.testing.expectEqualSlices(u8, renamed, try f.command(try std.fmt.bufPrint(&line_buf, probe, .{"#q01none"})));
            // Nothing reached the member, and no channel was cloned or moved.
            try std.testing.expect(std.mem.indexOf(u8, f.subject().send_buf[0..f.subject().send_len], "q01probe") == null);
            try std.testing.expect(!f.server.world.channelExists("#q01clone"));
            try std.testing.expect(!f.server.world.channelExists("#q01moved"));
            try std.testing.expect(f.server.world.isMember("#q01hide", worldIdFromClient(f.subject_id)));
        }
        // NOTICE never replies, and a concealed channel drops it unseen.
        resetTestSendQ(f.subject());
        try std.testing.expectEqual(@as(usize, 0), (try f.command("NOTICE #q01hide :q01probe")).len);
        try std.testing.expect(std.mem.indexOf(u8, f.subject().send_buf[0..f.subject().send_len], "q01probe") == null);
    }

    // A visible channel keeps its specific denial for a non-member.
    _ = try f.server.world.setHidden("#q01hide", false);
    try expectContains(try f.command("PART #q01hide"), " 442 ");
    resetTestSendQ(f.subject());
    _ = try f.command("PRIVMSG #q01hide :q01public");
    try expectContains(f.subject().send_buf[0..f.subject().send_len], "q01public");

    // A non-op member of a concealed source without +d gets 482 (not 403), and
    // once +d (cloneable) is enabled, CREATE clones it and preserves .secret.
    _ = try f.server.world.setChannelFlag("#q01hide", .secret, true);
    _ = try f.server.world.join("#q01hide", worldIdFromClient(f.viewer_id));
    const denied_clone = try f.command("CREATE #q01clone +t #q01hide");
    try expectContains(denied_clone, " 482 ");
    try std.testing.expect(std.mem.indexOf(u8, denied_clone, " 403 ") == null);
    try std.testing.expect(!f.server.world.channelExists("#q01clone"));

    _ = try f.server.world.setChannelExtFlag("#q01hide", .cloneable, true);
    const cloned = try f.command("CREATE #q01clone +t #q01hide");
    try std.testing.expect(std.mem.indexOf(u8, cloned, " 403 ") == null);
    try std.testing.expect(f.server.world.channelExists("#q01clone"));
    try std.testing.expect(f.server.world.channelHasFlag("#q01clone", .secret));
}

test "Q04 ACCESS EXPLAIN SPEAK matches the live speech gate for moderated and opmoderate channels" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    const a = std.testing.allocator;
    _ = try f.server.world.join("#explain", worldIdFromClient(f.subject_id));
    _ = try f.server.world.setChannelFlag("#explain", .moderated, true);
    const own = try q04SubjectCommand(&f, "ACCESS #explain EXPLAIN * SPEAK");
    try expectContains(own, ":ACCESS EXPLAIN action=speak result=policy_deny rule=moderated expiry=none_recorded details=redacted\r\n");
    try expectContains(own, ":ACCESS EXPLAIN action=speak not_evaluated=none silence=not_disclosed\r\n");
    try expectContains(try q04SubjectCommand(&f, "PRIVMSG #explain :q04moderated"), " 404 ");
    // Legacy forms keep their JOIN meaning; malformed actions are unavailable.
    try expectContains(try q04SubjectCommand(&f, "ACCESS #explain EXPLAIN"), "rule=already_member");
    try expectContains(try q04SubjectCommand(&f, "ACCESS #explain EXPLAIN * TALK"), "ACCESS EXPLAIN unavailable");

    _ = try f.server.world.setChannelExtFlag("#explain", .opmoderate, true);
    try expectContains(try q04SubjectCommand(&f, "ACCESS #explain EXPLAIN * SPEAK"), "result=conditional_opmoderate rule=moderated");

    // A named subject without audit_read is the same reply as an absent nick.
    const named = try a.dupe(u8, try f.command("ACCESS #explain EXPLAIN Q04Subject SPEAK"));
    defer a.free(named);
    try expectContains(named, "ACCESS EXPLAIN unavailable");
    try std.testing.expectEqualSlices(u8, named, try f.command("ACCESS #explain EXPLAIN Q04AbsentNick SPEAK"));
    f.auditReader(false);
    const traced = try f.command("ACCESS #explain EXPLAIN Q04Subject SPEAK");
    try expectContains(traced, "result=conditional_opmoderate rule=moderated");
    try expectContains(traced, "silence=none");
    try std.testing.expectEqual(@as(usize, 0), f.server.oper_audit.count);
}

test "Q02 HELP is derived from the live command registry and searchable" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Q04ExplainFixture.init();
    defer f.deinit();
    // An alias with no hand-written topic resolves to its canonical command.
    const alias = try f.command("HELP MODLIST");
    try expectContains(alias, " 704 Q04Viewer MODULES ");
    try expectContains(alias, "Unavailable: requires operator privileges.");
    try expectContains(alias, " 706 Q04Viewer MODULES ");
    try std.testing.expect(std.mem.indexOf(u8, alias, " 524 ") == null);
    const found = try f.command("HELP ?discover");
    try expectContains(found, "COMMANDS");
    try std.testing.expect(std.mem.indexOf(u8, found, "?discover") == null);
    try expectContains(try f.command("HELP Q02NOPE"), " 524 ");
    f.auditReader(false);
    try std.testing.expect(std.mem.indexOf(u8, try f.command("HELP MODULES"), "Unavailable:") == null);
}

test "GAP-O5 REHASH DRY prints diffs and applies none" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const text =
        \\[node]
        \\id = 1
        \\
        \\[listen]
        \\host = "127.0.0.1"
        \\irc = 18981
        \\ws = 18982
        \\
        \\[limits]
        \\max_clones_per_ip = 9
        \\nick_delay = "3s"
        \\
        \\[class.trusted]
        \\sendq = "2M"
        \\
        \\[dnsbl]
        \\action = "ward"
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rehash.toml", .data = text });
    var path_buf: [256]u8 = undefined;
    const path = std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/rehash.toml", .{tmp.sub_path[0..]}) catch return error.TestUnexpectedResult;

    server.config.config_path = path;
    server.config.crypto_io = std.testing.io;
    server.config.port = 18981;
    server.config.ws_enabled = false;
    server.config.ws_port = 0;
    server.config.tls_port = 0;
    server.config.s2s_port = 0;
    server.config.webtransport_port = 0;
    server.config.media_port = 0;
    server.config.native_media_port = 0;
    server.config.max_clones_per_ip = 2;
    server.config.nick_delay_ms = 0;
    server.config.raid_joins = 0;
    server.config.raid_secs = 10;
    server.config.dnsbl_ward = false;
    server.config.tls_enable_resumption = true;
    server.tls_ticket_key = @splat(0x5a);
    const ticket_before = server.tls_ticket_key;
    try server.warden.add(.{
        .match = .address,
        .pattern = "203.0.113.9",
        .reason = "gap-o5",
        .set_by = "test",
    });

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

    const invocation = try irc_line.parseLine("REHASH DRY");
    try server.handleRehashParsed(conn, &invocation);
    try std.testing.expectEqual(@as(u64, 0), server.module_runtime.generation());

    const reply = conn.send_buf[0..conn.send_len];
    try std.testing.expect(std.mem.indexOf(u8, reply, "REHASH DRY: applied none") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "REHASH DRY ward dnsbl.action: refuse -> ward") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "REHASH DRY ward running address 203.0.113.9 kept") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "REHASH DRY class +trusted") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "REHASH DRY limit max_clones_per_ip: 2 -> 9") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "REHASH DRY limit nick_delay_ms: 0 -> 3000") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "REHASH DRY listener ws: 0 -> 18982") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, config_format.cold_restart_required_reason) != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "dry-run; applied none") != null);

    try std.testing.expectEqual(@as(u32, 2), server.config.max_clones_per_ip);
    try std.testing.expectEqual(@as(u64, 0), server.config.nick_delay_ms);
    try std.testing.expect(!server.config.dnsbl_ward);
    try std.testing.expect(!server.config.ws_enabled);
    try std.testing.expectEqual(@as(u16, 0), server.config.ws_port);
    try std.testing.expectEqual(@as(u16, 18981), server.config.port);
    try std.testing.expect(server.config.class_registry == null);
    try std.testing.expect(server.reload_parsed == null);
    try std.testing.expect(server.oper_registry == null);
    try std.testing.expectEqual(@as(usize, 0), server.reload_bindings.len);
    try std.testing.expectEqual(ticket_before, server.tls_ticket_key);
    try std.testing.expect(server.tls_previous_ticket_key == null);
    try std.testing.expect(server.warden.check(.{ .address = "203.0.113.9" }, 0) != null);

    try server.handleRehash(conn);
    try std.testing.expect(server.module_runtime.engaged());
    try std.testing.expectEqual(@as(u64, 1), server.module_runtime.generation());
    try std.testing.expectEqual(@as(u32, 9), server.config.max_clones_per_ip);
    try std.testing.expectEqual(@as(u64, 3000), server.config.nick_delay_ms);
    try std.testing.expect(!server.config.ws_enabled);
    try std.testing.expectEqual(@as(u16, 0), server.config.ws_port);
    try std.testing.expect(!server.config.dnsbl_ward);
    try std.testing.expect(server.reload_parsed != null);
    try std.testing.expect(server.config.class_registry.?.byName("trusted") != null);
    try std.testing.expect(server.tls_previous_ticket_key != null);
    try std.testing.expectEqual(ticket_before, server.tls_previous_ticket_key.?);
    try std.testing.expect(server.warden.check(.{ .address = "203.0.113.9" }, 0) != null);

    std.debug.print("GAP-O5 branch=REHASH DRY named ward class limit and listener diffs, applied none, then a real REHASH applied the limit without moving the listener\n", .{});
}

test "Q07 REHASH DRY classifies field changes against boot and last applied text" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const boot_text =
        \\[node]
        \\id = 1
        \\
        \\[listen]
        \\host = "127.0.0.1"
        \\irc = 18983
        \\
        \\[limits]
        \\nick_delay = "1s"
        \\
    ;
    const proposed_text =
        \\[node]
        \\id = 1
        \\
        \\[listen]
        \\host = "127.0.0.1"
        \\irc = 18983
        \\ws = 18984
        \\
        \\[limits]
        \\nick_delay = "3s"
        \\num_shards = 1
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "q07.toml", .data = proposed_text });
    var path_buf: [256]u8 = undefined;
    const path = std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/q07.toml", .{tmp.sub_path[0..]}) catch return error.TestUnexpectedResult;

    server.config.config_path = path;
    server.config.boot_config_text = boot_text;
    server.config.crypto_io = std.testing.io;
    server.config.port = 18983;
    server.config.ws_enabled = false;
    server.config.ws_port = 0;
    server.config.tls_port = 0;
    server.config.s2s_port = 0;
    server.config.webtransport_port = 0;
    server.config.media_port = 0;
    server.config.native_media_port = 0;
    server.config.nick_delay_ms = 1000;

    const id = try addTestLocalClient(&server, "q07oper", null);
    const conn = server.rx().clients.get(id).?;
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_rehash});

    const dry = try irc_line.parseLine("REHASH DRY");
    try server.handleRehashParsed(conn, &dry);
    const first = try copyTestSendQ(allocator, conn);
    defer allocator.free(first);
    try std.testing.expect(std.mem.indexOf(u8, first, "REHASH DRY field limits.nick_delay: reloadable") != null);
    try std.testing.expect(std.mem.indexOf(u8, first, "REHASH DRY field listen.ws: restart_required") != null);
    try std.testing.expect(std.mem.indexOf(u8, first, "REHASH DRY field limits.num_shards: startup_only") != null);
    try std.testing.expect(std.mem.indexOf(u8, first, "REHASH DRY fields: 1 reloadable, 1 restart_required, 1 startup_only, 0 unclassified") != null);
    try std.testing.expect(server.applied_config_text == null);
    try std.testing.expectEqual(@as(u64, 1000), server.config.nick_delay_ms);
    resetTestSendQ(conn);

    // A committed REHASH becomes the reloadable baseline; restart-only fields
    // still compare against the boot text because REHASH did not apply them.
    try server.handleRehash(conn);
    try std.testing.expectEqual(@as(u64, 3000), server.config.nick_delay_ms);
    try std.testing.expectEqualStrings(proposed_text, server.applied_config_text.?);
    resetTestSendQ(conn);
    try server.handleRehashParsed(conn, &dry);
    const second = try copyTestSendQ(allocator, conn);
    defer allocator.free(second);
    try std.testing.expect(std.mem.indexOf(u8, second, "field limits.nick_delay") == null);
    try std.testing.expect(std.mem.indexOf(u8, second, "REHASH DRY fields: 0 reloadable, 1 restart_required, 1 startup_only, 0 unclassified") != null);
    resetTestSendQ(conn);

    server.config.boot_config_text = null;
    try server.handleRehashParsed(conn, &dry);
    const third = try copyTestSendQ(allocator, conn);
    defer allocator.free(third);
    try std.testing.expect(std.mem.indexOf(u8, third, "REHASH DRY fields: unavailable (") != null);
    std.debug.print("Q07 branch=REHASH DRY reloadable/restart_required/startup_only against boot then applied text\n", .{});
}

test "W09 memory budget admits accepts per shard share and REHASH refuses an unaffordable class" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    try std.testing.expect(server.admitClientByMemoryBudget());
    const id = try addTestLocalClient(&server, "w09oper", null);
    const conn = server.rx().clients.get(id).?;
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_rehash});
    _ = try addTestLocalClient(&server, "w09b", null);

    const per: u64 = 8 << 20;
    server.config.resource_per_client_bytes = per;
    server.config.resource_memory_budget_bytes = 3 * per * server.reactors.len;
    try std.testing.expect(server.admitClientByMemoryBudget());
    _ = try addTestLocalClient(&server, "w09c", null);
    try std.testing.expect(!server.admitClientByMemoryBudget());
    server.config.resource_memory_budget_bytes = 0;
    try std.testing.expect(server.admitClientByMemoryBudget());

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const text =
        \\[node]
        \\id = 1
        \\
        \\[listen]
        \\host = "127.0.0.1"
        \\irc = 18985
        \\
        \\[class.big]
        \\sendq = "64M"
        \\match = ["10.0.0.0/8"]
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "w09.toml", .data = text });
    var path_buf: [256]u8 = undefined;
    const path = std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/w09.toml", .{tmp.sub_path[0..]}) catch return error.TestUnexpectedResult;
    server.config.config_path = path;
    server.config.crypto_io = std.testing.io;
    server.config.port = 18985;
    server.config.ws_enabled = false;
    server.config.ws_port = 0;
    server.config.tls_port = 0;
    server.config.s2s_port = 0;
    server.config.webtransport_port = 0;
    server.config.media_port = 0;
    server.config.native_media_port = 0;
    server.config.max_clients = 4;
    server.config.resource_memory_budget_bytes = 4 * per;
    resetTestSendQ(conn);
    try server.handleRehash(conn);
    const refused = try copyTestSendQ(allocator, conn);
    defer allocator.free(refused);
    try std.testing.expect(std.mem.indexOf(u8, refused, "REHASH: [resources].memory_budget_bytes cannot hold") != null);
    try std.testing.expect(server.reload_parsed == null);
    try std.testing.expectEqual(per, server.config.resource_per_client_bytes);

    // Refusals reach the :9130 scrape as a counter, with the budget in force.
    _ = server.resource_budget_refusals.fetchAdd(3, .monotonic);
    server.refreshMetricsSnapshot();
    const metrics_buf = try allocator.alloc(u8, 1 << 20);
    defer allocator.free(metrics_buf);
    const metrics = try server.metrics_snapshot.copyInto(metrics_buf);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "# TYPE onyx_resource_budget_refusals_total counter\nonyx_resource_budget_refusals_total 3\n") != null);
    var expect_buf: [128]u8 = undefined;
    try std.testing.expect(std.mem.indexOf(u8, metrics, try std.fmt.bufPrint(&expect_buf, "onyx_resource_memory_budget_bytes {d}\n", .{4 * per})) != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, try std.fmt.bufPrint(&expect_buf, "onyx_resource_per_client_bytes {d}\n", .{per})) != null);
    server.config.resource_memory_budget_bytes = 0;
    server.refreshMetricsSnapshot();
    const off = try server.metrics_snapshot.copyInto(metrics_buf);
    try std.testing.expect(std.mem.indexOf(u8, off, "onyx_resource_memory_budget_bytes 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, off, "onyx_resource_per_client_bytes 0\n") != null);
    std.debug.print("W09 branch=accept admission bounded by budget share; REHASH refused 64M class under boot budget; refusals exported\n", .{});
}

test "GAP-V3 MEDIA ABR stores independent spatial ceilings from the hint" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    server.start();

    const low_id = try addTestLocalClient(&server, "low", null);
    const high_id = try addTestLocalClient(&server, "high", null);
    _ = try server.world.join("#v", worldIdFromClient(low_id));
    _ = try server.world.join("#v", worldIdFromClient(high_id));
    const low = server.rx().clients.get(low_id).?;
    const high = server.rx().clients.get(high_id).?;
    low.send_armed = true;
    high.send_armed = true;

    try joinTestMedia(&server, low_id, low, "MEDIA JOIN #v voice");
    try joinTestMedia(&server, high_id, high, "MEDIA JOIN #v voice");
    try server.native_media.register("#v", "low", .voice, 11, .{});
    try server.native_media.register("#v", "high", .voice, 12, .{});
    try std.testing.expect(server.media_plane.allocate("#v", "low") != null);
    try std.testing.expect(server.media_plane.allocate("#v", "high") != null);

    // Congested report: loss drives abrHint down to the base spatial layer.
    const abr_low = try irc_line.parseLine("MEDIA ABR #v 200 200 20 10");
    try server.handleMedia(low_id, low, &abr_low);
    // Uncongested report with headroom: abrHint raises this receiver only.
    const abr_high = try irc_line.parseLine("MEDIA ABR #v 1100 6000 0 20");
    try server.handleMedia(high_id, high, &abr_high);

    try std.testing.expectEqual(@as(u8, 0), server.native_media.selectionOf("#v", "low").max_spatial);
    try std.testing.expectEqual(@as(u8, 2), server.native_media.selectionOf("#v", "high").max_spatial);
    try std.testing.expectEqual(@as(u8, 0), server.media_plane.receiverSpatial("#v", "low").?);
    try std.testing.expectEqual(@as(u8, 2), server.media_plane.receiverSpatial("#v", "high").?);

    const low_reply = low.send_buf[0..low.send_len];
    const high_reply = high.send_buf[0..high.send_len];
    try std.testing.expect(std.mem.indexOf(u8, low_reply, "spatial<=0") != null);
    try std.testing.expect(std.mem.indexOf(u8, high_reply, "spatial<=2") != null);
    try std.testing.expect(std.mem.indexOf(u8, low_reply, "action=decrease") != null);
    try std.testing.expect(std.mem.indexOf(u8, high_reply, "action=increase") != null);

    // These rows are the test's direct transport maps, outside the routing
    // owner. Terminal release refuses a leg that still holds them.
    server.native_media.unregister("#v", "low");
    server.native_media.unregister("#v", "high");
    server.media_plane.remove("#v", "low");
    server.media_plane.remove("#v", "high");

    std.debug.print("GAP-V3 branch=MEDIA ABR applies each receiver's abrHint to its own spatial ceiling\n", .{});
}

test "GAP-V4 recording waits for every member and stops when one joins" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    // Recording is disabled by default; this lifecycle test opts in with a
    // throwaway journal directory (same setup as the recorder unit test).
    var rec_tmp = std.testing.tmpDir(.{});
    defer rec_tmp.cleanup();
    const rec_dir = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/recordings", .{rec_tmp.sub_path});
    defer allocator.free(rec_dir);
    server.config.crypto_io = std.testing.io;
    server.config.media_recording_dir = rec_dir;
    server.config.media_recording_enabled = true;
    server.start();

    const alice_id = try addTestLocalClient(&server, "alice", null);
    const bob_id = try addTestLocalClient(&server, "bob", null);
    const carol_id = try addTestLocalClient(&server, "carol", null);
    _ = try server.world.join("#rec", worldIdFromClient(alice_id));
    _ = try server.world.join("#rec", worldIdFromClient(bob_id));
    _ = try server.world.join("#rec", worldIdFromClient(carol_id));
    const alice = server.rx().clients.get(alice_id).?;
    const bob = server.rx().clients.get(bob_id).?;
    const carol = server.rx().clients.get(carol_id).?;
    alice.send_armed = true;
    bob.send_armed = true;
    carol.send_armed = true;
    // Recording stop publishes issuer bytes through the plaintext output plan.
    // These clients have no socket; the SendQ is the sink.
    alice.test_sendq_capture = true;
    bob.test_sendq_capture = true;
    carol.test_sendq_capture = true;

    try joinTestMedia(&server, alice_id, alice, "MEDIA JOIN #rec voice");
    try joinTestMedia(&server, bob_id, bob, "MEDIA JOIN #rec voice");

    alice.send_len = 0;
    const too_soon = try irc_line.parseLine("MEDIA RECORD #rec");
    try server.handleMedia(alice_id, alice, &too_soon);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "CONSENT_REQUIRED") != null);

    const consent_a = try irc_line.parseLine("MEDIA CONSENT #rec on");
    const consent_b = try irc_line.parseLine("MEDIA CONSENT #rec on");
    try server.handleMedia(alice_id, alice, &consent_a);
    try server.handleMedia(bob_id, bob, &consent_b);
    alice.send_len = 0;
    const record = try irc_line.parseLine("MEDIA RECORD #rec");
    try server.handleMedia(alice_id, alice, &record);
    const note = server.media_rooms.recordingOf("#rec") orelse return error.TestUnexpectedResult;
    try std.testing.expect(note.active);
    try std.testing.expectEqualStrings("alice", note.by());
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "RECORD") != null);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "started") != null);

    const roster = try irc_line.parseLine("MEDIA ROSTER #rec");
    alice.send_len = 0;
    try server.handleMedia(alice_id, alice, &roster);
    const roster_text = alice.send_buf[0..alice.send_len];
    try std.testing.expect(std.mem.indexOf(u8, roster_text, "alice voice main 0 0 - consent=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, roster_text, "bob voice main 0 0 - consent=1") != null);

    try joinTestMedia(&server, carol_id, carol, "MEDIA JOIN #rec voice");
    const stopped = server.media_rooms.recordingOf("#rec") orelse return error.TestUnexpectedResult;
    try std.testing.expect(!stopped.active);
    try std.testing.expect(std.mem.indexOf(u8, carol.send_buf[0..carol.send_len], "stopped") != null);

    std.debug.print("GAP-V4 branch=recording starts only after every member consents, is announced, and stops when a member joins without consent\n", .{});
}

test "GAP-V5 a participant or oper reads loss rtt and layer without key material" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    server.start();

    const alice_id = try addTestLocalClient(&server, "alice", null);
    const bob_id = try addTestLocalClient(&server, "bob", null);
    const carol_id = try addTestLocalClient(&server, "carol", null);
    const oper_id = try addTestLocalClient(&server, "oper", null);
    const eve_id = try addTestLocalClient(&server, "eve", null);
    _ = try server.world.join("#q", worldIdFromClient(alice_id));
    _ = try server.world.join("#q", worldIdFromClient(bob_id));
    _ = try server.world.join("#q", worldIdFromClient(carol_id));
    const alice = server.rx().clients.get(alice_id).?;
    const bob = server.rx().clients.get(bob_id).?;
    const carol = server.rx().clients.get(carol_id).?;
    const oper = server.rx().clients.get(oper_id).?;
    const eve = server.rx().clients.get(eve_id).?;
    alice.send_armed = true;
    bob.send_armed = true;
    carol.send_armed = true;
    oper.send_armed = true;
    eve.send_armed = true;
    oper.session.is_oper = true;

    try joinTestMedia(&server, alice_id, alice, "MEDIA JOIN #q voice");
    try joinTestMedia(&server, bob_id, bob, "MEDIA JOIN #q voice");
    try joinTestMedia(&server, carol_id, carol, "MEDIA JOIN #q voice");
    try server.native_media.register("#q", "alice", .voice, 11, .{});
    try server.native_media.register("#q", "bob", .voice, 12, .{});
    try std.testing.expect(server.media_plane.allocate("#q", "alice") != null);
    try std.testing.expect(server.media_plane.allocate("#q", "bob") != null);

    // The trailing token is key material a naive echo would leak. It is not a
    // field of the stored sample.
    const abr_a = try irc_line.parseLine("MEDIA ABR #q 200 200 20 10 0 ufrag=planted-ufrag ice-pwd=planted-pwd srtp=planted-srtp");
    const abr_b = try irc_line.parseLine("MEDIA ABR #q 1100 6000 0 20");
    try server.handleMedia(alice_id, alice, &abr_a);
    try server.handleMedia(bob_id, bob, &abr_b);

    const alice_q = server.media_rooms.qualityOf("#q", "alice") orelse return error.TestUnexpectedResult;
    const bob_q = server.media_rooms.qualityOf("#q", "bob") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 20), alice_q.loss_pct);
    try std.testing.expectEqual(@as(u16, 10), alice_q.rtt_ms);
    try std.testing.expectEqual(@as(u8, 0), alice_q.spatial);
    try std.testing.expectEqual(@as(u8, 0), bob_q.loss_pct);
    try std.testing.expectEqual(@as(u16, 20), bob_q.rtt_ms);
    try std.testing.expectEqual(@as(u8, 2), bob_q.spatial);
    try std.testing.expect(server.media_rooms.qualityOf("#q", "carol") == null);

    alice.send_len = 0;
    const quality = try irc_line.parseLine("MEDIA QUALITY #q");
    try server.handleMedia(alice_id, alice, &quality);
    const summary = alice.send_buf[0..alice.send_len];
    var alice_expect: [96]u8 = undefined;
    const alice_line = std.fmt.bufPrint(&alice_expect, "alice loss={d} rtt={d} spatial={d} bitrate={d}", .{
        alice_q.loss_pct, alice_q.rtt_ms, alice_q.spatial, alice_q.bitrate_kbps,
    }) catch unreachable;
    var bob_expect: [96]u8 = undefined;
    const bob_line = std.fmt.bufPrint(&bob_expect, "bob loss={d} rtt={d} spatial={d} bitrate={d}", .{
        bob_q.loss_pct, bob_q.rtt_ms, bob_q.spatial, bob_q.bitrate_kbps,
    }) catch unreachable;
    try std.testing.expect(std.mem.indexOf(u8, summary, alice_line) != null);
    try std.testing.expect(std.mem.indexOf(u8, summary, bob_line) != null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "count=2") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "carol") == null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "ufrag") == null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "ice-pwd") == null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "srtp") == null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "planted-ufrag") == null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "planted-pwd") == null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "planted-srtp") == null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "keyframe") == null);

    const abr_a2 = try irc_line.parseLine("MEDIA ABR #q 200 200 7 44");
    try server.handleMedia(alice_id, alice, &abr_a2);
    const alice_q2 = server.media_rooms.qualityOf("#q", "alice") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 7), alice_q2.loss_pct);
    try std.testing.expectEqual(@as(u16, 44), alice_q2.rtt_ms);
    alice.send_len = 0;
    try server.handleMedia(alice_id, alice, &quality);
    const updated = alice.send_buf[0..alice.send_len];
    try std.testing.expect(std.mem.indexOf(u8, updated, "alice loss=7 rtt=44") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "loss=20") == null);

    oper.send_len = 0;
    try server.handleMedia(oper_id, oper, &quality);
    const oper_summary = oper.send_buf[0..oper.send_len];
    try std.testing.expect(std.mem.indexOf(u8, oper_summary, "alice loss=7 rtt=44") != null);
    try std.testing.expect(std.mem.indexOf(u8, oper_summary, bob_line) != null);
    try std.testing.expect(std.mem.indexOf(u8, oper_summary, "ufrag") == null);
    try std.testing.expect(std.mem.indexOf(u8, oper_summary, "srtp") == null);
    try std.testing.expect(!server.world.isMember("#q", worldIdFromClient(oper_id)));

    eve.send_len = 0;
    try server.handleMedia(eve_id, eve, &quality);
    const refused = eve.send_buf[0..eve.send_len];
    try std.testing.expect(std.mem.indexOf(u8, refused, "442") != null);
    try std.testing.expect(std.mem.indexOf(u8, refused, "loss=") == null);

    // These rows are the test's direct transport maps, outside the routing
    // owner. Terminal release refuses a leg that still holds them.
    server.native_media.unregister("#q", "alice");
    server.native_media.unregister("#q", "bob");
    server.media_plane.remove("#q", "alice");
    server.media_plane.remove("#q", "bob");

    std.debug.print("GAP-V5 branch=participant and oper read loss rtt spatial bitrate; key material is absent\n", .{});
}

test "GAP-V6 the room reads the speaking queue and the server forwards positions" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    server.start();

    const alice_id = try addTestLocalClient(&server, "alice", null);
    const bob_id = try addTestLocalClient(&server, "bob", null);
    const carol_id = try addTestLocalClient(&server, "carol", null);
    _ = try server.world.join("#q", worldIdFromClient(alice_id));
    _ = try server.world.join("#q", worldIdFromClient(bob_id));
    _ = try server.world.join("#q", worldIdFromClient(carol_id));
    const alice = server.rx().clients.get(alice_id).?;
    const bob = server.rx().clients.get(bob_id).?;
    const carol = server.rx().clients.get(carol_id).?;
    alice.send_armed = true;
    bob.send_armed = true;
    carol.send_armed = true;

    try joinTestMedia(&server, alice_id, alice, "MEDIA JOIN #q voice");
    try joinTestMedia(&server, bob_id, bob, "MEDIA JOIN #q voice");
    try joinTestMedia(&server, carol_id, carol, "MEDIA JOIN #q voice");

    const hand_a = try irc_line.parseLine("MEDIA HAND #q up");
    const hand_b = try irc_line.parseLine("MEDIA HAND #q up");
    const hand_c = try irc_line.parseLine("MEDIA HAND #q up");
    try server.handleMedia(alice_id, alice, &hand_a);
    try server.handleMedia(bob_id, bob, &hand_b);
    try server.handleMedia(carol_id, carol, &hand_c);

    bob.send_len = 0;
    const queue = try irc_line.parseLine("MEDIA QUEUE #q");
    try server.handleMedia(bob_id, bob, &queue);
    const listed = bob.send_buf[0..bob.send_len];
    const alice_at = std.mem.indexOf(u8, listed, "0 alice") orelse return error.TestUnexpectedResult;
    const bob_at = std.mem.indexOf(u8, listed, "1 bob") orelse return error.TestUnexpectedResult;
    const carol_at = std.mem.indexOf(u8, listed, "2 carol") orelse return error.TestUnexpectedResult;
    try std.testing.expect(alice_at < bob_at and bob_at < carol_at);
    try std.testing.expect(std.mem.indexOf(u8, listed, "count=3") != null);

    // Carol is last in the queue. Speaking still succeeds.
    carol.send_len = 0;
    const speak = try irc_line.parseLine("MEDIA SPEAKING #q voice on");
    try server.handleMedia(carol_id, carol, &speak);
    const speak_reply = carol.send_buf[0..carol.send_len];
    try std.testing.expect(std.mem.indexOf(u8, speak_reply, "FAIL") == null);
    try std.testing.expect(std.mem.indexOf(u8, speak_reply, "head") == null);
    var carol_speaking = false;
    for (server.media_rooms.roster("#q")) |p| {
        if (std.mem.eql(u8, p.id.slice(), "carol")) carol_speaking = p.speaking.contains(.voice);
    }
    try std.testing.expect(carol_speaking);

    const hand_down = try irc_line.parseLine("MEDIA HAND #q down");
    try server.handleMedia(alice_id, alice, &hand_down);
    bob.send_len = 0;
    try server.handleMedia(bob_id, bob, &queue);
    const promoted = bob.send_buf[0..bob.send_len];
    try std.testing.expect(std.mem.indexOf(u8, promoted, "0 bob") != null);
    try std.testing.expect(std.mem.indexOf(u8, promoted, "1 carol") != null);
    try std.testing.expect(std.mem.indexOf(u8, promoted, "0 alice") == null);

    const pos = try irc_line.parseLine("MEDIA POS #q 120 -45");
    try server.handleMedia(alice_id, alice, &pos);
    const stored = server.media_rooms.positionOf("#q", "alice");
    try std.testing.expectEqual(@as(i32, 120), stored.x);
    try std.testing.expectEqual(@as(i32, -45), stored.y);
    bob.send_len = 0;
    const roster = try irc_line.parseLine("MEDIA ROSTER #q");
    try server.handleMedia(bob_id, bob, &roster);
    const room = bob.send_buf[0..bob.send_len];
    try std.testing.expect(std.mem.indexOf(u8, room, "alice voice main 120 -45 - consent=0") != null);
    try std.testing.expect(std.mem.indexOf(u8, room, "distance") == null);
    try std.testing.expect(std.mem.indexOf(u8, room, "gain") == null);

    std.debug.print("GAP-V6 branch=queue is listed in raise order; a non-head still speaks; positions are forwarded unchanged\n", .{});
}

test "GAP-O3 a fault writes the tracelog to the named file" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    const server = try allocator.create(Server);
    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| {
        allocator.destroy(server);
        return switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => error.SkipZigTest,
            else => err,
        };
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.bindFlightPanicTarget();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try rehashTmpPath(allocator, tmp, "flight.log");
    defer allocator.free(path);

    // An empty operator path must not create the file and must not record the fault.
    flushFlightRecorderOnPanic("GAP-O3 panic fault");
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, "flight.log", allocator, .limited(64)));

    server.config.flight_recorder_path = path;
    server.traceLog(.info, .reactor, "GAP-O3 recorder marker");
    flushFlightRecorderOnPanic("GAP-O3 panic fault");
    const panic_body = try tmp.dir.readFileAlloc(std.testing.io, "flight.log", allocator, .limited(flight_recorder_max_file_bytes + 1));
    defer allocator.free(panic_body);
    try std.testing.expect(panic_body.len <= flight_recorder_max_file_bytes);
    try std.testing.expect(std.mem.indexOf(u8, panic_body, "level=") != null);
    try std.testing.expect(std.mem.indexOf(u8, panic_body, "category=") != null);
    try std.testing.expect(std.mem.indexOf(u8, panic_body, "msg=") != null);
    try expectFlightOnce(panic_body, "GAP-O3 recorder marker");
    try expectFlightOnce(panic_body, "GAP-O3 panic fault");
    try std.testing.expect(std.mem.indexOf(u8, panic_body, "reactor giving up after persistent errors") == null);
    try std.testing.expect(std.mem.indexOf(u8, panic_body, "mooring link dropped") == null);

    server.reactor_fail_for_test = true;
    var run = std.atomic.Value(bool).init(true);
    server.runLoopResilient(&run);
    server.reactor_fail_for_test = false;
    const give_up = try tmp.dir.readFileAlloc(std.testing.io, "flight.log", allocator, .limited(flight_recorder_max_file_bytes + 1));
    defer allocator.free(give_up);
    try std.testing.expect(give_up.len <= flight_recorder_max_file_bytes);
    try expectFlightOnce(give_up, "GAP-O3 recorder marker");
    try expectFlightOnce(give_up, "GAP-O3 panic fault");
    try expectFlightOnce(give_up, "reactor giving up after persistent errors");

    var pair = try SessionReplayTestPair.init(allocator);
    const link = allocator.create(secured_s2s_link.SecuredLink) catch |err| {
        pair.deinit();
        return err;
    };
    // The established link is moved onto the heap so closeConn can destroy it.
    // The stack copy keeps the same bytes for any interior pointers and is not
    // deinited; closeConn owns the heap link from here.
    link.* = pair.a;
    var link_live = true;
    defer {
        pair.b.deinit();
        // Inner deinit unmaps the shared signing page. Drop the dangling
        // identity pointer before the identity wipe.
        pair.ida.sign_kp.secret_key.page = null;
        pair.idb.sign_kp.secret_key.page = null;
        pair.ida.deinit();
        pair.idb.deinit();
    }
    errdefer {
        if (link_live) {
            link.deinit();
            allocator.destroy(link);
        }
    }

    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.s2s_secured = link;
    try server.closeConn(conn.token, "mooring test");
    link_live = false;
    try std.testing.expect(server.rx().clients.get(id) == null);

    const dropped = try tmp.dir.readFileAlloc(std.testing.io, "flight.log", allocator, .limited(flight_recorder_max_file_bytes + 1));
    defer allocator.free(dropped);
    try std.testing.expect(dropped.len <= flight_recorder_max_file_bytes);
    try expectFlightOnce(dropped, "GAP-O3 recorder marker");
    try expectFlightOnce(dropped, "GAP-O3 panic fault");
    try expectFlightOnce(dropped, "reactor giving up after persistent errors");
    try expectFlightOnce(dropped, "mooring link dropped");
    try std.testing.expect(std.mem.indexOf(u8, dropped, "category=s2s") != null);
    try std.testing.expect(std.mem.indexOf(u8, dropped, "qlog") == null);

    std.debug.print("GAP-O3 branch=tracelog file on panic, reactor give-up, and mooring death\n", .{});
}

test "session credential redaction: fault file and authored oper events scrub bearer tokens" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    const server = try allocator.create(Server);
    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| {
        allocator.destroy(server);
        return switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => error.SkipZigTest,
            else => err,
        };
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.bindFlightPanicTarget();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try rehashTmpPath(allocator, tmp, "flight.log");
    defer allocator.free(path);
    server.config.flight_recorder_path = path;

    const bearer = "sst_0123456789abcdef0123456789abcdef";
    server.traceLog(.info, .reactor, "redaction marker SESSION TOKEN " ++ bearer);
    flushFlightRecorderOnPanic("redaction fault SESSIONTOKEN alice " ++ bearer);
    const body = try tmp.dir.readFileAlloc(std.testing.io, "flight.log", allocator, .limited(flight_recorder_max_file_bytes + 1));
    defer allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "redaction marker") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "redaction fault") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, credential_redaction.redacted_marker) != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "0123456789abcdef0123456789abcdef") == null);

    // Locally authored oper events are scrubbed before history, mesh and
    // webhooks; ordinary text is untouched.
    try server.publishOperEvent(.service, .warn, "redaction event token=" ++ bearer);
    try server.publishOperEvent(.service, .warn, "redaction plain event");
    var events: [4]event_history_mod.StoredEvent = undefined;
    const n = server.event_history.collect(null, 0, &events);
    try std.testing.expect(n >= 2);
    try std.testing.expectEqualStrings("redaction plain event", events[0].message());
    try std.testing.expect(std.mem.indexOf(u8, events[1].message(), "redaction event") != null);
    try std.testing.expect(std.mem.indexOf(u8, events[1].message(), "0123456789abcdef") == null);
}

test "secured establishment immediately publishes authenticated trust route" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var initiator_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x61)), "session-replay-test");
    defer initiator_identity.deinit();
    var responder_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x62)), "session-replay-test");
    defer responder_identity.deinit();
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = responder_identity.shortId(),
        .server_name = "replay-b.test",
        .node_identity = &responder_identity,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const base_now: u64 = @intCast(@max(20, server.nowMs()));
    const pre_now = base_now -| 10;
    const initiator_prekey = try initiator_identity.signedPrekey(1, pre_now, 60_000, LinuxServer.s2s_bands, LinuxServer.s2s_features);
    const responder_prekey = try responder_identity.signedPrekey(2, pre_now, 60_000, LinuxServer.s2s_bands, LinuxServer.s2s_features);
    var initiator = try secured_s2s_link.SecuredLink.init(.{
        .allocator = allocator,
        .role = .initiator,
        .identity = &initiator_identity,
        .local_prekey = initiator_prekey,
        .cfg = .{
            .realm = initiator_identity.realm,
            .supported_bands = LinuxServer.s2s_bands,
            .supported_features = LinuxServer.s2s_features,
            .mesh_pass = "session-replay-secret",
            .now_ms = base_now,
        },
        .rng = std.testing.io,
        .server_name = "replay-a.test",
    });
    defer initiator.deinit();
    var responder = try secured_s2s_link.SecuredLink.init(.{
        .allocator = allocator,
        .role = .responder,
        .identity = &responder_identity,
        .local_prekey = responder_prekey,
        .cfg = .{
            .realm = responder_identity.realm,
            .supported_bands = LinuxServer.s2s_bands,
            .supported_features = LinuxServer.s2s_features,
            .mesh_pass = "session-replay-secret",
            .now_ms = base_now,
        },
        .rng = std.testing.io,
        .server_name = "replay-b.test",
    });
    defer responder.deinit();

    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.rx().clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.send_armed = true; // retain deterministic handshake output in SendQ
    conn.s2s_secured = &responder;
    defer {
        if (server.rx().clients.get(id)) |live| {
            live.s2s_secured = null; // stack-owned by `pair`
            live.send_armed = false;
            _ = server.rx().clients.free(id);
        }
    }

    var rounds: usize = 0;
    while (!responder.established() and rounds < 64) : (rounds += 1) {
        var progressed = false;
        // A secured responder speaks first with its prekey preamble. Move that
        // output through the daemon SendQ, then return the initiator response
        // through the real secured drive path where establishment publishes.
        if (responder.outbound().len != 0) {
            if (!server.flushMeshBurstStage(conn)) return error.TestUnexpectedResult;
        }
        {
            const to_peer = try copyTestSendQ(allocator, conn);
            defer allocator.free(to_peer);
            resetTestSendQ(conn);
            if (to_peer.len != 0) {
                progressed = true;
                try initiator.feed(to_peer, base_now + @as(u64, @intCast(rounds + 1)));
            }
        }
        {
            const to_server = try allocator.dupe(u8, initiator.outbound());
            defer allocator.free(to_server);
            initiator.clearOutbound();
            if (to_server.len != 0) {
                progressed = true;
                server.driveS2sSecured(conn, &responder, to_server);
                if (conn.closing) return error.TestUnexpectedResult;
            }
        }
        if (!progressed) return error.TestUnexpectedResult;
    }
    try std.testing.expect(responder.established());

    // No timer/adoption publication is invoked: the establishment transition
    // itself must make the authenticated peer immediately available to SRM2.
    try std.testing.expectEqual(@as(u32, 1), server.net_peer_count.load(.acquire));
    lockSpin(&server.mesh_peer_identity_mu);
    defer server.mesh_peer_identity_mu.unlock();
    try std.testing.expectEqual(@as(usize, 1), server.mesh_published_peers.items.len);
    try std.testing.expectEqual(initiator_identity.shortId(), server.mesh_published_peers.items[0].node_id);
    try std.testing.expect(server.mesh_published_peers.items[0].public_key_present);
    try std.testing.expectEqualSlices(u8, &initiator_identity.sign_kp.public_key, &server.mesh_published_peers.items[0].public_key);
    try std.testing.expectEqualStrings("replay-a.test", server.mesh_published_peers.items[0].name);
}

test "stats_peak_clients counts registered clients across shards" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try rehashTmpPath(allocator, tmp, ".");
    defer allocator.free(dir);

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .stats_web_dir = dir,
        .crypto_io = std.testing.io,
        .stats_interval_ms = 1,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;

    server_mod.current_reactor = &server.reactors[0];
    const a_id = try addTestLocalClient(&server, "Alice", "alice");
    server.connFor(a_id).?.session.registration.registered = true;

    server_mod.current_reactor = &server.reactors[1];
    const b_id = try addTestLocalClient(&server, "Bob", "bob");
    server.connFor(b_id).?.session.registration.registered = true;

    const rendered = server.tallyRegisteredLocalClients();
    try std.testing.expectEqual(@as(u64, 2), rendered.clients);
    try std.testing.expectEqual(@as(usize, 1), server.reactors[0].clients.len());
    try std.testing.expectEqual(@as(usize, 1), server.reactors[1].clients.len());

    // Peak is raised on the web-stats path from the all-shard tally, not
    // from `rx().clients` (which here is shard 1 only).
    server.maybeWriteStats();
    try std.testing.expectEqual(@as(u64, 2), server.stats_peak_clients);
}

test "secured establish collision winner teardown trust lifecycle" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var old_pair = try SessionReplayTestPair.initWithSeeds(allocator, 0x63, 0x66);
    defer old_pair.deinit();
    var winner_pair = try SessionReplayTestPair.initWithSeeds(allocator, 0x65, 0x66);
    defer winner_pair.deinit();
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        // Lexically smaller than replay-b.test, so the initiator is the
        // deterministic reciprocal-dial survivor.
        .server_name = "aaa.test",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const old_id = try server.rx().clients.alloc(ConnState.init(-1));
    const old_conn = server.rx().clients.get(old_id).?;
    old_conn.s2s_secured = &old_pair.a;
    old_conn.s2s_initiator = false;
    old_conn.recv_armed = true; // keep the stack fixture kernel-owned until cleanup
    const winner_id = try server.rx().clients.alloc(ConnState.init(-1));
    const winner = server.rx().clients.get(winner_id).?;
    winner.s2s_secured = &winner_pair.a;
    winner.s2s_initiator = true;
    defer {
        if (server.rx().clients.get(old_id)) |live| {
            live.s2s_secured = null;
            live.recv_armed = false;
        }
        if (server.rx().clients.get(winner_id)) |live| live.s2s_secured = null;
        _ = server.rx().clients.free(old_id);
        _ = server.rx().clients.free(winner_id);
    }

    // Seed the old route, then resolve the reciprocal-dial collision exactly as
    // the secured establishment path does before its immediate publication.
    winner.closing = true;
    server.publishPeerCount();
    winner.closing = false;
    try std.testing.expectEqual(old_pair.idb.shortId(), server.mesh_published_peers.items[0].node_id);
    try std.testing.expect(!server.resolveS2sCollision(winner, "replay-b.test"));
    try std.testing.expect(old_conn.s2s_dedup);
    server.publishPeerCount();

    // The still-established loser remains in the slab until close, but is no
    // longer a route. Publication must select the winner's authenticated key.
    try std.testing.expectEqual(@as(u32, 1), server.net_peer_count.load(.acquire));
    try std.testing.expectEqual(winner_pair.idb.shortId(), server.mesh_published_peers.items[0].node_id);
    try std.testing.expectEqualSlices(u8, &winner_pair.idb.sign_kp.public_key, &server.mesh_published_peers.items[0].public_key);

    const winning_names = try server.readPeerNames();
    defer winning_names.deinit();
    winner.closing = true;
    server.publishPeerCount();
    try std.testing.expectEqual(@as(u32, 0), server.net_peer_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), server.mesh_published_peers.items.len);
    // The caller-owned pre-teardown view cannot race the same storage rewrite.
    try std.testing.expectEqualStrings("replay-b.test", winning_names.name(0));
}

test "secured live establishment replaces an expired deterministic collision winner" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    // The old outbound leg is the deterministic survivor for aaa.test, which is
    // exactly the production failure mode: absent liveness, every fresh inbound
    // secured link would be collapsed against it.
    var remote_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x6a)), "session-replay-test");
    defer remote_identity.deinit();
    var local_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x69)), "session-replay-test");
    defer local_identity.deinit();
    const remote_prekey = try remote_identity.signedPrekey(1, 10, 60_000, LinuxServer.s2s_bands, LinuxServer.s2s_features);
    const local_prekey = try local_identity.signedPrekey(2, 10, 60_000, LinuxServer.s2s_bands, LinuxServer.s2s_features);
    var old_remote = try secured_s2s_link.SecuredLink.init(.{
        .allocator = allocator,
        .role = .initiator,
        .identity = &remote_identity,
        .local_prekey = remote_prekey,
        .cfg = .{
            .realm = remote_identity.realm,
            .supported_bands = LinuxServer.s2s_bands,
            .supported_features = LinuxServer.s2s_features,
            .mesh_pass = "session-replay-secret",
            .now_ms = 20,
        },
        .rng = std.testing.io,
        .server_name = "replay-b.test",
    });
    defer old_remote.deinit();
    const old_local = try allocator.create(secured_s2s_link.SecuredLink);
    var old_local_initialized = false;
    var old_local_owned_by_server = false;
    errdefer {
        if (!old_local_owned_by_server) {
            if (old_local_initialized) old_local.deinit();
            allocator.destroy(old_local);
        }
    }
    old_local.* = try secured_s2s_link.SecuredLink.init(.{
        .allocator = allocator,
        .role = .responder,
        .identity = &local_identity,
        .local_prekey = local_prekey,
        .cfg = .{
            .realm = local_identity.realm,
            .supported_bands = LinuxServer.s2s_bands,
            .supported_features = LinuxServer.s2s_features,
            .mesh_pass = "session-replay-secret",
            .now_ms = 20,
        },
        .rng = std.testing.io,
        .server_name = "aaa.test",
    });
    old_local_initialized = true;
    try pumpSecuredTestLinks(allocator, &old_remote, old_local);
    try std.testing.expect(old_local.established());
    var remote = try secured_s2s_link.SecuredLink.init(.{
        .allocator = allocator,
        .role = .initiator,
        .identity = &remote_identity,
        .local_prekey = remote_prekey,
        .cfg = .{
            .realm = remote_identity.realm,
            .supported_bands = LinuxServer.s2s_bands,
            .supported_features = LinuxServer.s2s_features,
            .mesh_pass = "session-replay-secret",
            .now_ms = 20_000,
        },
        .rng = std.testing.io,
        .server_name = "replay-b.test",
    });
    defer remote.deinit();
    var replacement = try secured_s2s_link.SecuredLink.init(.{
        .allocator = allocator,
        .role = .responder,
        .identity = &local_identity,
        .local_prekey = local_prekey,
        .cfg = .{
            .realm = local_identity.realm,
            .supported_bands = LinuxServer.s2s_bands,
            .supported_features = LinuxServer.s2s_features,
            .mesh_pass = "session-replay-secret",
            .now_ms = 20_000,
        },
        .rng = std.testing.io,
        .server_name = "aaa.test",
    });
    defer replacement.deinit();

    var sim_time = reactor_mod.SimReactor.init(20_000);
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "aaa.test",
        .node_id = local_identity.shortId(),
        .node_identity = &local_identity,
        .crypto_io = std.testing.io,
        .reactor = sim_time.reactor(),
        .ping_timeout_ms = 100,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var old_socket: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &old_socket)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(old_socket[1]);
    const old_id = try server.rx().clients.alloc(ConnState.init(old_socket[0]));
    const old_conn = server.rx().clients.get(old_id).?;
    old_conn.overflow_allocator = allocator;
    old_conn.token = try tokenFromId(old_id);
    old_conn.s2s_secured = old_local;
    old_local_owned_by_server = true;
    old_conn.s2s_initiator = true;
    old_conn.awaiting_pong = true;
    old_conn.ping_sent_ms = sim_time.clock_ms - server.config.ping_timeout_ms - 1;
    // Model the SQ-pressure gap the old teardown used to orphan: activation is
    // pending, but no kernel operation owns inline ConnState storage.
    old_conn.io_activation_pending = true;
    old_conn.activation_recv_required = true;
    server.noteS2sTcpOpened(old_conn);
    server.noteS2sEstablished(old_conn, old_local.remoteName(), "secured-test-old");

    const replacement_id = try server.rx().clients.alloc(ConnState.init(-1));
    const replacement_conn = server.rx().clients.get(replacement_id).?;
    replacement_conn.overflow_allocator = allocator;
    replacement_conn.token = try tokenFromId(replacement_id);
    replacement_conn.s2s_secured = &replacement;
    replacement_conn.s2s_initiator = false;
    replacement_conn.send_armed = true;
    server.noteS2sTcpOpened(replacement_conn);
    defer {
        if (server.rx().clients.get(old_id)) |live| {
            // Failure-only cleanup: on success collision teardown already freed
            // this heap-owned link and its socket.
            live.s2s_secured = null;
            closeFd(live.fd);
            _ = server.rx().clients.free(old_id);
            old_local.deinit();
            allocator.destroy(old_local);
            old_local_owned_by_server = false;
        }
        if (server.rx().clients.get(replacement_id)) |live| {
            live.s2s_secured = null;
            live.send_armed = false;
        }
        _ = server.rx().clients.free(replacement_id);
    }

    var rounds: usize = 0;
    while (!replacement.established() and rounds < 64) : (rounds += 1) {
        var progressed = false;
        if (replacement.outbound().len != 0) {
            if (!server.flushMeshBurstStage(replacement_conn)) return error.TestUnexpectedResult;
        }
        {
            const to_remote = try copyTestSendQ(allocator, replacement_conn);
            defer allocator.free(to_remote);
            resetTestSendQ(replacement_conn);
            if (to_remote.len != 0) {
                progressed = true;
                try remote.feed(to_remote, 20_000 + @as(u64, @intCast(rounds + 1)));
            }
        }
        {
            const to_server = try allocator.dupe(u8, remote.outbound());
            defer allocator.free(to_server);
            remote.clearOutbound();
            if (to_server.len != 0) {
                progressed = true;
                server.driveS2sSecured(replacement_conn, &replacement, to_server);
                if (replacement_conn.closing) return error.TestUnexpectedResult;
            }
        }
        if (!progressed) return error.TestUnexpectedResult;
    }

    try std.testing.expect(replacement.established());
    // The stale predecessor had no armed CQE to wake. Replacement must therefore
    // finalize it synchronously instead of orphaning an activation-pending slot.
    try std.testing.expect(server.rx().clients.get(old_id) == null);
    try std.testing.expect(!replacement_conn.closing);
    try std.testing.expectEqual(@as(u32, 1), server.net_peer_count.load(.acquire));
    try std.testing.expectEqualStrings("replay-b.test", server.mesh_published_peers.items[0].name);
    var metrics: std.ArrayList(u8) = .empty;
    defer metrics.deinit(allocator);
    try server.stats.writePrometheus(allocator, &metrics);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_s2s_tcp_active 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_s2s_links_active 1\n") != null);
}

test "secured collision scan passes stale loser before resolving viable route" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var stale_pair = try SessionReplayTestPair.initWithSeeds(allocator, 0x71, 0x76);
    defer stale_pair.deinit();
    var viable_pair = try SessionReplayTestPair.initWithSeeds(allocator, 0x73, 0x76);
    defer viable_pair.deinit();
    var new_pair = try SessionReplayTestPair.initWithSeeds(allocator, 0x75, 0x76);
    defer new_pair.deinit();
    var sim_time = reactor_mod.SimReactor.init(30_000);
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "aaa.test",
        .reactor = sim_time.reactor(),
        .ping_timeout_ms = 100,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const stale_id = try server.rx().clients.alloc(ConnState.init(-1));
    const stale = server.rx().clients.get(stale_id).?;
    stale.token = try tokenFromId(stale_id);
    stale.s2s_secured = &stale_pair.a;
    stale.s2s_initiator = false;
    stale.recv_armed = true;
    stale.awaiting_pong = true;
    stale.ping_sent_ms = sim_time.clock_ms - server.config.ping_timeout_ms - 1;

    const viable_id = try server.rx().clients.alloc(ConnState.init(-1));
    const viable = server.rx().clients.get(viable_id).?;
    viable.token = try tokenFromId(viable_id);
    viable.s2s_secured = &viable_pair.a;
    viable.s2s_initiator = false;
    viable.recv_armed = true;

    const new_id = try server.rx().clients.alloc(ConnState.init(-1));
    const new_conn = server.rx().clients.get(new_id).?;
    new_conn.token = try tokenFromId(new_id);
    new_conn.s2s_secured = &new_pair.a;
    new_conn.s2s_initiator = true; // preferred direction for aaa.test
    defer {
        for ([_]client_model.ClientId{ stale_id, viable_id, new_id }) |id| {
            if (server.rx().clients.get(id)) |live| {
                live.s2s_secured = null;
                live.recv_armed = false;
                _ = server.rx().clients.free(id);
            }
        }
    }

    try std.testing.expect(!server.resolveS2sCollision(new_conn, "replay-b.test"));
    try std.testing.expect(stale.closing);
    try std.testing.expect(stale.s2s_dedup);
    try std.testing.expect(viable.closing);
    try std.testing.expect(viable.s2s_dedup);
    try std.testing.expect(!new_conn.closing);
    try std.testing.expect(!new_conn.s2s_dedup);
}

test "client active gauge follows physical slot ownership through close and refusal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    var live_pair: [2]i32 = undefined;
    if (posix.errno(socket_system.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &live_pair)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(live_pair[1]);
    const live_id = try server.rx().clients.alloc(ConnState.init(live_pair[0]));
    const live = server.rx().clients.get(live_id).?;
    live.overflow_allocator = allocator;
    live.token = try tokenFromId(live_id);
    try std.testing.expect(try server.startAcceptedPlain(live, false));
    // Re-entering an admission helper must not double-own the gauge.
    server.noteClientAccepted(live);

    var metrics: std.ArrayList(u8) = .empty;
    defer metrics.deinit(allocator);
    try server.stats.writePrometheus(allocator, &metrics);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_connections_active 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_connections_total 1\n") != null);

    // A slot that never acquired gauge ownership (for example, an older
    // pre-admission error path) must not subtract some other live connection.
    var uncounted_pair: [2]i32 = undefined;
    if (posix.errno(socket_system.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &uncounted_pair)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(uncounted_pair[1]);
    const uncounted_id = try server.rx().clients.alloc(ConnState.init(uncounted_pair[0]));
    const uncounted = server.rx().clients.get(uncounted_id).?;
    uncounted.overflow_allocator = allocator;
    uncounted.token = try tokenFromId(uncounted_id);
    try server.closeConn(uncounted.token, "uncounted gauge test close");
    metrics.clearRetainingCapacity();
    try server.stats.writePrometheus(allocator, &metrics);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_connections_active 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_connections_total 1\n") != null);

    try server.closeConn(live.token, "gauge test close");
    metrics.clearRetainingCapacity();
    try server.stats.writePrometheus(allocator, &metrics);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_connections_active 0\n") != null);

    var refused_pair: [2]i32 = undefined;
    if (posix.errno(socket_system.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &refused_pair)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(refused_pair[1]);
    server.draining = true;
    try server.handleAccept(.{ .token = tls_listener_token, .res = refused_pair[0], .more = false });
    try std.testing.expectEqual(@as(usize, 0), server.rx().clients.len());

    metrics.clearRetainingCapacity();
    try server.stats.writePrometheus(allocator, &metrics);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_connections_active 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.items, "onyx_connections_total 2\n") != null);
}

test "session attachment lease encode OOM retains exact dirty token until full retry succeeds" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x6d)), "lease-oom.test");
    defer ident.deinit();
    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .server_name = "lease-oom.test",
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const token: session_migrate.Token = @splat(0x6d);
    _ = try server.sessions.attach("alice", 1, token, 1);
    try std.testing.expect(server.sessions.markPortableResumeIssued("alice", 1));
    try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "base", false, .resume_eligible));

    var failing = std.testing.FailingAllocator.init(allocator, .{});
    server.allocator = failing.allocator();
    failing.fail_index = failing.alloc_index;
    try std.testing.expect(!server.publishSessionAttachmentLease(token));
    server.allocator = allocator;
    try std.testing.expectEqual(@as(usize, 1), server.sessions.dirtyReplicaRowCount());
    var dirty_buf: [1]sessions_mod.Token = undefined;
    const dirty = server.sessions.dirtyPortableTokensInto(&dirty_buf);
    try std.testing.expectEqual(@as(usize, 1), dirty.len);
    try std.testing.expectEqualSlices(u8, &token, &dirty[0]);

    // Retry republishes a newer complete OFFER and only then a newer lease; the
    // durable row bit clears at the combined Store acceptance boundary.
    try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "retry", true, .resume_eligible));
    try std.testing.expectEqual(@as(usize, 0), server.sessions.dirtyReplicaRowCount());
    const offer = server.session_replica_store.getOrigin(token, ident.shortId()).?;
    const lease = server.session_replica_store.getAttachmentLease(token, ident.shortId()).?;
    try std.testing.expect(lease.revision.compare(offer.revision) == .gt);

    var offer_failing = std.testing.FailingAllocator.init(allocator, .{});
    server.allocator = offer_failing.allocator();
    offer_failing.fail_index = offer_failing.alloc_index;
    try std.testing.expect(!server.publishSessionReplicaUpsert(token, "alice", "Alice", "refresh", true, .resume_eligible));
    server.allocator = allocator;
    try std.testing.expectEqual(@as(usize, 1), server.sessions.dirtyReplicaRowCount());
    try std.testing.expect(server.publishSessionReplicaUpsert(token, "alice", "Alice", "refresh-retry", true, .resume_eligible));
    try std.testing.expectEqual(@as(usize, 0), server.sessions.dirtyReplicaRowCount());
}

test "MESSAGE_V2 ingress ACK that cannot be sent is due on the next outbox pass, not after its backoff (M07)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    // An accepted ingress reserves its durable receipt with the initial
    // backoff (the reservation path's `now + relay_v2_initial_retry_ms`).
    const peer: u64 = 0x5151_5151_5151_5151;
    const relay_id: relay_v2_replay_guard.RelayId = @splat(0x6c);
    const now = server.meshWallMs();
    try server.relay_v2_outbox.putBatch(&.{}, peer, relay_id, "wire", now +| relay_v2_initial_retry_ms);
    var due: [4]relay_v2_outbox.Receipt = undefined;
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_outbox.collectDueReceipts(now, &due));

    // No established link to that neighbor can take the ACK right now. The
    // receipt must become due immediately so the first outbox pass after the
    // link activates sends it, instead of the sender's paced head waiting out
    // both its RTO and this receipt's backoff.
    try std.testing.expect(!server.sendRelayV2AckToPeer(peer, relay_id));
    server.ackRelayV2Ingress(peer, relay_id);
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.collectDueReceipts(now, &due));
    try std.testing.expectEqual(peer, due[0].peer);
    try std.testing.expectEqualSlices(u8, &relay_id, &due[0].relay_id);
}

test "v2 Store hot-adoption is SQ-inert until authority-first link activation" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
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
        .server_name = "adopt-store.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "adopt-store-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const replica_token: session_migrate.Token = @splat(0x74);
    _ = server.publishSessionReplicaUpsert(replica_token, "alice", "Alice", "authority-snapshot", false, .resume_eligible);
    try std.testing.expectEqual(@as(usize, 1), server.session_replica_store.retainedCount(server.nowMs()));

    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);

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

    const sq_before = server.rx().ring.inner.sq_ready();
    try std.testing.expect(server.adoptInheritedS2sLink(snap, true) != null);
    try std.testing.expectEqual(sq_before, server.rx().ring.inner.sq_ready());
    var it = server.rx().clients.iterator();
    const conn = (it.next() orelse return error.TestExpectedEqual).value;
    try std.testing.expect(conn.io_activation_pending);
    try std.testing.expect(conn.activation_recv_required);
    try std.testing.expect(!conn.recv_armed and !conn.send_armed);
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expect(conn.session_replica_resync_burst_pending);
    try std.testing.expectEqual(@as(usize, 0), conn.session_replica_replay_cursor);

    _ = try server.activatePendingSocketIo();
    try std.testing.expect(conn.recv_armed and conn.send_armed);
    try std.testing.expect(!conn.io_activation_pending);
    try std.testing.expectEqual(sq_before + 2, server.rx().ring.inner.sq_ready());
    // Activation sends only the mandatory RESYNC. Retained authority is still
    // pending and the roster burst remains gated behind it.
    try std.testing.expect(conn.session_replica_replay_pending);
    try std.testing.expect(conn.session_replica_resync_burst_pending);
    server.replaySessionReplicaStoreTo(conn, conn.s2s_secured.?);
    try std.testing.expect(!conn.session_replica_replay_pending);
    try std.testing.expect(conn.session_replica_resync_burst_pending);
    server.releaseMeshBurstAfterSessionReplicaReplay(conn, conn.s2s_secured.?);
    try std.testing.expect(!conn.session_replica_resync_burst_pending);
}

test "secured roster repair follows inbound membership generations across asymmetric replay" {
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
        .server_name = "roster-gc-barrier.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "roster-gc-barrier-secret",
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
    peer.s2s_burst_done = true;
    defer {
        peer.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }

    const pending_id = try addTestLocalClient(&server, "PendingLocal", null);
    const pending = server.connFor(pending_id).?;
    _ = try server.world.join("#roster-gc-barrier", worldIdFromClient(pending_id));

    // Seed B's existing view through the actual daemon burst path.
    const initial_recv_counter = pair.b.recv_counter;
    try std.testing.expect(server.sendMembershipBurstTo(peer));
    const original_sendq_cap = peer.sendq_cap;
    const link_before_flush = pair.a.outbound();
    try std.testing.expect(link_before_flush.len >= 4);
    const first_record_len = @as(usize, @intCast(std.mem.readInt(u32, link_before_flush[0..4], .little))) + 4;
    try std.testing.expect(first_record_len < link_before_flush.len);
    peer.sendq_cap = first_record_len;
    // Force the production whole-record pager to leave a queued prefix and an
    // encrypted suffix in their separate owners. The queue cap is restored
    // after capture so later fixture phases use their normal budget.
    try std.testing.expect(!server.flushSecuredS2sOutboundTo(peer_id, &pair.a));
    const initial_queued_len = peer.send_len - peer.send_offset + peer.send_overflow.items.len;
    const initial_link_outbound_len = pair.a.outbound().len;
    // This fixture exercises split ownership: the flush path has already
    // paged a prefix into ConnState while later records remain in SecuredLink.
    // Feeding only link.outbound() skips earlier AEAD counters.
    try std.testing.expect(initial_queued_len != 0);
    try std.testing.expect(initial_link_outbound_len != 0);
    const initial_daemon_burst = try copySecuredConnOutputInWireOrder(allocator, peer, &pair.a);
    defer allocator.free(initial_daemon_burst);
    const initial_record_count = try countCompleteSecuredRecords(initial_daemon_burst);
    try std.testing.expectEqual(pair.a.send_counter - initial_recv_counter, initial_record_count);
    try std.testing.expectEqual(initial_queued_len + initial_link_outbound_len, initial_daemon_burst.len);
    pair.a.clearOutbound();
    resetTestSendQ(peer);
    peer.sendq_cap = original_sendq_cap;
    try pair.b.feed(initial_daemon_burst, 80);
    pair.b.processDeferredResidenceFrames(80);
    server.discardIdentityTransitions(&pair.b);
    try std.testing.expectEqual(@as(usize, 1), pair.b.channelMembers("#roster-gc-barrier").len);

    // The same live attachment now awaits signed Store authority. It is omitted,
    // so the daemon must withhold the marker and leave the stage retryable; B's
    // existing row cannot be repaired away before deferred reannouncement.
    pending.session_mesh_announce_pending = true;
    try std.testing.expect(!server.sendMembershipBurstTo(peer));
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
    try std.testing.expectEqual(@as(usize, 1), pair.b.channelMembers("#roster-gc-barrier").len);

    // Once authority is ready, the complete daemon burst reaffirms the row before
    // its marker, producing neither a repair PART nor a replacement JOIN.
    pending.session_mesh_announce_pending = false;
    const complete_recv_counter = pair.b.recv_counter;
    try std.testing.expect(server.sendMembershipBurstTo(peer));
    const complete_queued_len = peer.send_len - peer.send_offset + peer.send_overflow.items.len;
    const complete_link_outbound_len = pair.a.outbound().len;
    const daemon_burst = try copySecuredConnOutputInWireOrder(allocator, peer, &pair.a);
    defer allocator.free(daemon_burst);
    const complete_record_count = try countCompleteSecuredRecords(daemon_burst);
    try std.testing.expectEqual(pair.a.send_counter - complete_recv_counter, complete_record_count);
    try std.testing.expectEqual(complete_queued_len + complete_link_outbound_len, daemon_burst.len);
    pair.a.clearOutbound();
    resetTestSendQ(peer);
    try pair.b.feed(daemon_burst, 90);
    pair.b.processDeferredResidenceFrames(90);
    try std.testing.expectEqual(@as(?i64, 90), pair.b.inner.?.peer.last_membership_sync_ms);
    try std.testing.expectEqual(@as(usize, 1), pair.b.channelMembers("#roster-gc-barrier").len);
    try std.testing.expect(pair.b.inner.?.peer.peekNextMembershipTransition() == null);

    try pair.b.sendMembership(
        "#roster-gc-barrier",
        "RemoteLive",
        0,
        100,
        true,
        .{ .username = "remote", .host = "peer.test" },
        "",
    );
    const wire = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(wire);
    pair.b.clearOutbound();
    try pair.a.feed(wire, 100);
    pair.a.processDeferredResidenceFrames(100);
    server.discardIdentityTransitions(&pair.a);
    try std.testing.expectEqual(@as(usize, 1), pair.a.channelMembers("#roster-gc-barrier").len);

    try pair.b.sendMembershipSync();
    const first_marker = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(first_marker);
    pair.b.clearOutbound();
    try pair.a.feed(first_marker, 100);
    pair.a.processDeferredResidenceFrames(100);
    server.discardIdentityTransitions(&pair.a);

    // A's outbound authority/replay state is already settled, while B sends no
    // completed inbound generation for longer than the historical TTL. A must
    // retain B's live member: local egress state cannot authorize inbound loss.
    peer.session_replica_replay_pending = false;
    peer.session_replica_resync_burst_pending = false;
    peer.s2s_burst_done = true;
    const refreshed_at = pair.a.channelMembers("#roster-gc-barrier")[0].last_refreshed_ms;
    const stale_now = refreshed_at + stale_member_ttl_ms + 1;
    server.pruneStaleMeshMembers(stale_now);
    try std.testing.expectEqual(@as(usize, 1), pair.a.channelMembers("#roster-gc-barrier").len);

    // B eventually completes a full generation containing RemoteLive. Its
    // reaffirmation refreshes the inbound row before the authenticated marker.
    try pair.b.sendMembership(
        "#roster-gc-barrier",
        "RemoteLive",
        0,
        101,
        true,
        .{ .username = "remote", .host = "peer.test" },
        "",
    );
    try pair.b.sendMembershipSync();
    const live_generation = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(live_generation);
    pair.b.clearOutbound();
    try pair.a.feed(live_generation, @intCast(stale_now));
    pair.a.processDeferredResidenceFrames(@intCast(stale_now));
    server.discardIdentityTransitions(&pair.a);
    try std.testing.expectEqual(@as(usize, 1), pair.a.channelMembers("#roster-gc-barrier").len);

    // A later completed B generation omits the member. Its last refresh shares
    // the preceding marker's millisecond, so the ambiguous equality survives
    // one extra generation rather than risking a false PART across read splits.
    try pair.b.sendMembershipSync();
    const first_omitted_generation = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(first_omitted_generation);
    pair.b.clearOutbound();
    const first_omitted_now: u64 = @intCast(stale_now + membership_resync_interval_ms);
    try pair.a.feed(first_omitted_generation, first_omitted_now);
    pair.a.processDeferredResidenceFrames(first_omitted_now);
    try std.testing.expectEqual(@as(usize, 1), pair.a.channelMembers("#roster-gc-barrier").len);
    try std.testing.expect(pair.a.inner.?.peer.peekNextMembershipTransition() == null);

    // The following authenticated generation gives an unambiguous boundary:
    // only peer-originated omission proof—not elapsed time or A's egress flags—
    // authorizes the repair PART.
    try pair.b.sendMembershipSync();
    const second_omitted_generation = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(second_omitted_generation);
    pair.b.clearOutbound();
    const second_omitted_now = first_omitted_now + @as(u64, @intCast(membership_resync_interval_ms));
    try pair.a.feed(second_omitted_generation, second_omitted_now);
    pair.a.processDeferredResidenceFrames(second_omitted_now);
    try std.testing.expectEqual(@as(usize, 0), pair.a.channelMembers("#roster-gc-barrier").len);
    const repair = pair.a.inner.?.peer.peekNextMembershipTransition() orelse return error.TestExpectedEqual;
    try std.testing.expectEqual(s2s_peer_mod.S2sPeer.MembershipDelta.Kind.parted, repair.kind);
    try std.testing.expectEqualStrings("RemoteLive", repair.nick);
}

test "hot-adopt secured link tears down cleanly when RESYNC exceeds the carried SendQ" {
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

    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);

    // Fill the inherited connection's entire minimum S2S SendQ. Adoption accepts
    // these carried bytes exactly, then its mandatory encrypted RESYNC record has
    // no remaining capacity and deterministically exercises the teardown path.
    const carried = try allocator.alloc(u8, min_s2s_sendq_cap);
    defer allocator.free(carried);
    @memset(carried, 0xa5);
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
        .pending_out = carried,
    };
    outer.established.serialize(&snap.established);

    const clients_before = server.reactors[0].clients.len();
    const sqes_before = server.reactors[0].ring.inner.sq_ready();
    try std.testing.expect(server.adoptInheritedS2sLink(snap, true) == null);
    try std.testing.expectEqual(clients_before, server.reactors[0].clients.len());
    // A rejected adoption is still inert: no RECV/SEND SQE may borrow the
    // freed slab slot or its inline buffers.
    try std.testing.expectEqual(sqes_before, server.reactors[0].ring.inner.sq_ready());
    const fd_state = linux.fcntl(sockets[0], posix.F.GETFD, 0);
    try std.testing.expectEqual(linux.E.BADF, linux.errno(fd_state));
}

test "portability-enabled hot-adopt rejects a rolling-old peer before roster release" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    // Measure one mandatory record, then export after advancing the counter; the
    // next RESYNC has the same wire length and remains cryptographically valid.
    try pair.a.sendResync();
    const resync_len = pair.a.outbound().len;
    try std.testing.expect(resync_len > 0 and resync_len < min_s2s_sendq_cap);
    pair.a.clearOutbound();

    var server = LinuxServer.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .ring_entries = 2,
        .node_id = pair.ida.shortId(),
        .server_name = "replay-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
        .session_migrate_on_detach = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // Give the Store real reusable authority. A predecessor without
    // SESSION_REPLICA v2 cannot represent its revoke/quarantine/expiry rules and
    // therefore must never become a partial member of this mesh.
    const token: session_migrate.Token = @splat(0x5c);
    _ = try server.sessions.attach("legacy-account", 77, token, 1);
    try std.testing.expect(server.sessions.markPortableResumeIssued("legacy-account", 77));
    const migration_snapshot = try (migration_relay.Snapshot{
        .nick = "legacy-device",
        .umodes = "+i",
        .channels = &.{"#legacy"},
        .channel_modes = &.{0},
        .account = "legacy-account",
    }).encode(allocator);
    defer allocator.free(migration_snapshot);
    try std.testing.expect(server.sessions.markDetachedWithSnapshot("legacy-account", 77, migration_snapshot));
    try std.testing.expect(server.publishSessionReplicaUpsert(
        token,
        "legacy-account",
        "legacy-device",
        migration_snapshot,
        false,
        .resume_eligible,
    ));

    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    var owner_open = true;
    defer if (owner_open) closeFd(sockets[0]);
    defer closeFd(sockets[1]);

    // Leave exactly one SQ entry so the adopted link still exercises the
    // authority-first activation path before compatibility rejection.
    var dummy_timeout = linux.kernel_timespec{ .sec = 60, .nsec = 0 };
    try server.reactors[0].ring.submitTimeout(timer_token, &dummy_timeout);
    const sqes_before = server.reactors[0].ring.inner.sq_ready();
    try std.testing.expectEqual(@as(u32, 1), sqes_before);

    const outer = pair.a.exportOuter();
    const inner = pair.a.snapshotInner() orelse return error.TestUnexpectedResult;
    var caps: u8 = 0;
    if (inner.peer_supports_signing) caps |= s2s_snapshot.cap_signing;
    if (inner.peer_supports_account) caps |= s2s_snapshot.cap_account;
    if (inner.peer_supports_oper_info) caps |= s2s_snapshot.cap_oper_info;
    if (inner.peer_supports_repair) caps |= s2s_snapshot.cap_repair;
    // Deliberately omit SESSION_REPLICA v2. Legacy SESSION_MIGRATE cannot carry
    // reusable negative authority, so no proxy replay is permitted.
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

    const clients_before = server.reactors[0].clients.len();
    const adopted_id = server.adoptInheritedS2sLink(snap, true) orelse return error.TestUnexpectedResult;
    owner_open = false;
    try std.testing.expectEqual(clients_before + 1, server.reactors[0].clients.len());
    try std.testing.expectEqual(sqes_before, server.reactors[0].ring.inner.sq_ready());
    const conn = server.reactors[0].clients.get(adopted_id) orelse return error.TestUnexpectedResult;
    try std.testing.expect(conn.session_replica_replay_pending);
    server.replaySessionReplicaStoreTo(conn, conn.s2s_secured.?);
    try std.testing.expect(conn.closing);
    try std.testing.expect(!conn.session_replica_replay_pending);
    try std.testing.expectEqual(@as(usize, 0), conn.session_replica_replay_cursor);
    try std.testing.expectEqual(@as(usize, 0), conn.s2s_secured.?.outbound().len);
    try std.testing.expect(conn.session_replica_resync_burst_pending);
    server.releaseMeshBurstAfterSessionReplicaReplay(conn, conn.s2s_secured.?);
    try std.testing.expect(conn.session_replica_resync_burst_pending);
    // The already-buffered mandatory RESYNC is not a roster burst. The closing
    // latch keeps all membership/ward/clone sidecars suppressed until teardown.
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(sockets[0], posix.F.GETFD, 0)));
}

test "RecvQ: inline fast path, CRLF dispatch, and per-class cap drop" {
    var conn = ConnState.init(-1);
    conn.overflow_allocator = std.testing.allocator;
    defer if (conn.recv_overflow.capacity > 0) conn.recv_overflow.deinit(conn.overflow_allocator);

    // Fast path: a short line accumulates inline (no heap) and the CRLF byte
    // returns the whole contiguous line.
    conn.recvq_cap = default_recvq_cap;
    const msg = "NICK alice\r\n";
    var got: ?[]const u8 = null;
    for (msg) |b| got = try recvqPush(&conn, b);
    try std.testing.expect(got != null);
    try std.testing.expectEqualStrings(msg, got.?);
    try std.testing.expectEqual(@as(usize, 0), conn.recv_overflow.items.len); // stayed inline
    recvqReset(&conn);
    try std.testing.expectEqual(@as(usize, 0), conn.line_len);

    // Cap: a tight recvq_cap admits exactly `cap` bytes, then drops the line.
    conn.recvq_cap = 4;
    for ("abcd") |b| try std.testing.expectEqual(@as(?[]const u8, null), try recvqPush(&conn, b));
    try std.testing.expectError(error.LineTooLong, recvqPush(&conn, 'e'));
    recvqReset(&conn);

    // Discarding mode (the 417 path in feedBytes): the rest of the overlong
    // line is swallowed without storage until its LF, then normal framing
    // resumes on the next line.
    conn.recvq_discarding = true;
    for ("fghij") |b| try std.testing.expectEqual(@as(?[]const u8, null), try recvqPush(&conn, b));
    try std.testing.expectEqual(@as(usize, 0), pendingInbound(&conn));
    try std.testing.expectEqual(@as(?[]const u8, null), try recvqPush(&conn, '\n'));
    try std.testing.expect(!conn.recvq_discarding);
    conn.recvq_cap = default_recvq_cap;
    var resumed: ?[]const u8 = null;
    for ("PING :x\r\n") |b| resumed = try recvqPush(&conn, b);
    try std.testing.expect(resumed != null);
    try std.testing.expectEqualStrings("PING :x\r\n", resumed.?);
    recvqReset(&conn);
}

test "RecvQ: a bare LF terminates a line (LF-only clients, e.g. some mIRC builds)" {
    var conn = ConnState.init(-1);
    conn.overflow_allocator = std.testing.allocator;
    defer if (conn.recv_overflow.capacity > 0) conn.recv_overflow.deinit(conn.overflow_allocator);
    conn.recvq_cap = default_recvq_cap;

    // A line ending in a bare `\n` (no preceding `\r`) dispatches — this is the
    // exact framing that left LF-only clients stuck pre-registration until they
    // hit the registration timeout. The returned slice includes the LF; the
    // command core strips it via stripLineEnding.
    const lf_msg = "CAP LS 302\n";
    var got: ?[]const u8 = null;
    for (lf_msg) |b| got = try recvqPush(&conn, b);
    try std.testing.expect(got != null);
    try std.testing.expectEqualStrings(lf_msg, got.?);
    try std.testing.expectEqual(@as(usize, 0), conn.recv_overflow.items.len); // stayed inline
    recvqReset(&conn);
    try std.testing.expectEqual(@as(usize, 0), conn.line_len);

    // The body parses cleanly once the bare-LF line ending is stripped.
    const parsed = try irc_line.parseLine(got.?);
    try std.testing.expectEqualStrings("CAP", parsed.command);

    // CRLF framing still works (no regression): no premature flush on the CR,
    // and the LF returns the whole line including both terminator bytes.
    const crlf_msg = "NICK bob\r\n";
    got = null;
    for (crlf_msg, 0..) |b, i| {
        got = try recvqPush(&conn, b);
        // Only the final byte (the LF) completes the line.
        if (i + 1 < crlf_msg.len) try std.testing.expectEqual(@as(?[]const u8, null), got);
    }
    try std.testing.expect(got != null);
    try std.testing.expectEqualStrings(crlf_msg, got.?);
    recvqReset(&conn);
}

test "RecvQ: a line past the inline buffer spills to a contiguous heap overflow" {
    var conn = ConnState.init(-1);
    conn.overflow_allocator = std.testing.allocator;
    defer if (conn.recv_overflow.capacity > 0) conn.recv_overflow.deinit(conn.overflow_allocator);

    const inline_len = conn.line_buf.len; // physical inline capacity
    const body = inline_len + 8; // 8 bytes past the inline buffer
    conn.recvq_cap = inline_len + 64; // raised class ceiling → spill is allowed

    var i: usize = 0;
    while (i < body) : (i += 1) {
        try std.testing.expectEqual(@as(?[]const u8, null), try recvqPush(&conn, 'a'));
    }
    try std.testing.expect(conn.recv_overflow.items.len != 0); // spilled to heap
    try std.testing.expectEqual(@as(?[]const u8, null), try recvqPush(&conn, '\r'));
    const line = try recvqPush(&conn, '\n');
    try std.testing.expect(line != null);
    // The dispatched slice is the inline prefix + heap tail, contiguous, w/ CRLF.
    try std.testing.expectEqual(@as(usize, body + 2), line.?.len);
    try std.testing.expectEqual(@as(u8, '\r'), line.?[line.?.len - 2]);
    try std.testing.expectEqual(@as(u8, '\n'), line.?[line.?.len - 1]);

    // Reset releases the overflow heap and clears the inline accumulator.
    recvqReset(&conn);
    try std.testing.expectEqual(@as(usize, 0), conn.recv_overflow.capacity);
    try std.testing.expectEqual(@as(usize, 0), conn.line_len);
}

test "UTF-8 IRC line budget ends before a split codepoint" {
    try std.testing.expectEqualStrings("a", utf8PrefixWithin("aéz", 2));
    try std.testing.expectEqualStrings("aé", utf8PrefixWithin("aéz", 3));
    try std.testing.expectEqualStrings("aéz", utf8PrefixWithin("aéz", 8));
}

test "trustedOrigin binds a kill/event origin to the authenticated peer" {
    const MockLink = struct {
        name: []const u8,
        pub fn remoteName(self: *const @This()) []const u8 {
            return self.name;
        }
    };
    // A spoofed wire origin is overridden by the authenticated peer name.
    const peer = MockLink{ .name = "real.peer" };
    try std.testing.expectEqualStrings("real.peer", trustedOrigin(&peer, "evil.spoof"));
    // A matching claim yields the same authenticated name.
    try std.testing.expectEqualStrings("real.peer", trustedOrigin(&peer, "real.peer"));
    // Before the handshake has learned a name, fall back to the wire claim.
    const pre = MockLink{ .name = "" };
    try std.testing.expectEqualStrings("still.claimed", trustedOrigin(&pre, "still.claimed"));
}

test "banContextFor carries TLS state for secure extbans" {
    var server: LinuxServer = undefined;
    server.world = world_model.World.init(std.testing.allocator);
    defer server.world.deinit();
    server.metadata = metadata_store.DefaultStore.init(std.testing.allocator);
    defer server.metadata.deinit();

    var conn = ConnState.init(-1);
    var chan_buf: [4][]const u8 = undefined;
    const wid = world_model.ClientId{ .shard = 0, .slot = 1, .gen = 1 };

    conn.is_tls = false;
    {
        const ctx = banContextFor(&server, &conn, wid, "n!u@h", &chan_buf);
        try std.testing.expect(!ctx.secure);
        // A non-TLS client carries a null certfp so a `$z:<fp>` ban cannot match
        // it by accident.
        try std.testing.expect(ctx.certfp == null);
    }

    conn.is_tls = true;
    {
        const ctx = banContextFor(&server, &conn, wid, "n!u@h", &chan_buf);
        try std.testing.expect(ctx.secure);
        // Still null until a certificate is presented.
        try std.testing.expect(ctx.certfp == null);
    }

    // Once the session records a presented client cert fingerprint, the ban
    // context surfaces it for `$z:<fp>` matching (same lowercase hex the
    // operator pastes into the ban).
    const fp = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    @memcpy(&conn.certfp_buf, fp);
    conn.session.tls_certfp = conn.certfp_buf[0..];
    {
        const ctx = banContextFor(&server, &conn, wid, "n!u@h", &chan_buf);
        try std.testing.expect(ctx.certfp != null);
        try std.testing.expectEqualStrings(fp, ctx.certfp.?);
    }
}

test "tls13Config carries raw-public-key negotiation gate" {
    var server: LinuxServer = undefined;
    server.config = .{ .port = 0, .tls_raw_public_key = true };

    const cfg = server.tls13Config(false);
    try std.testing.expect(cfg.enable_raw_public_key);
    try std.testing.expect(!cfg.request_client_cert);

    const mtls_cfg = server.tls13Config(true);
    try std.testing.expect(mtls_cfg.enable_raw_public_key);
    try std.testing.expect(mtls_cfg.request_client_cert);
}

test "DCC rewrite: offers advertise only the sender observed address" {
    var conn = ConnState.init(-1);
    conn.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 7 } };
    var out: [1024]u8 = undefined;

    // A spoofed/other advertised address is replaced; port/size survive.
    const send = (try rewriteDccOfferToSender(&conn, "\x01DCC SEND file.txt 192.0.2.99 5000 12345\x01", &out)).?;
    try std.testing.expectEqualStrings("\x01DCC SEND file.txt 203.0.113.7 5000 12345\x01", send);
    // Legacy u32 and hostname spellings are replaced too.
    const legacy = (try rewriteDccOfferToSender(&conn, "\x01DCC CHAT chat 3232235521 4000\x01", &out)).?;
    try std.testing.expectEqualStrings("\x01DCC CHAT chat 203.0.113.7 4000\x01", legacy);
    const hosted = (try rewriteDccOfferToSender(&conn, "\x01DCC SEND \"my file.bin\" dcc.example.org 1024 10\x01", &out)).?;
    try std.testing.expectEqualStrings("\x01DCC SEND \"my file.bin\" 203.0.113.7 1024 10\x01", hosted);

    // Already advertising the observed address: untouched.
    try std.testing.expect((try rewriteDccOfferToSender(&conn, "\x01DCC SEND f 203.0.113.7 5000 1\x01", &out)) == null);
    try std.testing.expect((try rewriteDccOfferToSender(&conn, "\x01DCC SEND f 3405803783 5000 1\x01", &out)) == null);
    // Passive offers, ACCEPT, non-DCC CTCP, and plain text pass through.
    try std.testing.expect((try rewriteDccOfferToSender(&conn, "\x01DCC SEND f 192.0.2.1 0 10 token1\x01", &out)) == null);
    try std.testing.expect((try rewriteDccOfferToSender(&conn, "\x01DCC ACCEPT f 5000 0\x01", &out)) == null);
    try std.testing.expect((try rewriteDccOfferToSender(&conn, "\x01VERSION\x01", &out)) == null);
    try std.testing.expect((try rewriteDccOfferToSender(&conn, "hello", &out)) == null);

    const multiple = "before \x01VERSION\x01 \x01DCC SEND \"my file\" 192.0.2.1 4000 1\x01 between \x01DCC CHAT chat 192.0.2.2 5000\x01 after";
    try std.testing.expectEqualStrings(
        "before \x01VERSION\x01 \x01DCC SEND \"my file\" 203.0.113.7 4000 1\x01 between \x01DCC CHAT chat 203.0.113.7 5000\x01 after",
        (try rewriteDccOfferToSender(&conn, multiple, &out)).?,
    );
    try std.testing.expectEqualStrings(
        "\x01\x01\x01DCC SEND f 203.0.113.7 5000 1\x01",
        (try rewriteDccOfferToSender(&conn, "\x01\x01\x01DCC SEND f 192.0.2.1 5000 1\x01", &out)).?,
    );
    var tiny: [20]u8 = undefined;
    try std.testing.expectError(error.OutputTooSmall, rewriteDccOfferToSender(&conn, multiple, &tiny));
}

test "whois address line never repeats the 338 address" {
    var buf: [640]u8 = undefined;
    const geo = "is connecting from Dallas, Texas, United States | AS397423 Tier.Net Technologies LLC";
    // No rDNS: 338 alone carries the address, 320 is the geo text only.
    const bare = LinuxServer.formatWhoisAddressLine(&buf, "", true, "2604:f440:3:40:0:0:0:2", geo) orelse
        return error.TestExpectedEqual;
    try std.testing.expectEqualStrings(geo, bare);
    try std.testing.expect(std.mem.indexOf(u8, bare, "2604:") == null);
    // Confirmed rDNS: name plus geo, still no literal address.
    const named = LinuxServer.formatWhoisAddressLine(&buf, "ircx", true, "fe80:0:0:0:f816:3eff:fe29:24d2", geo) orelse
        return error.TestExpectedEqual;
    try std.testing.expect(std.mem.startsWith(u8, named, "rDNS ircx · is connecting from"));
    try std.testing.expect(std.mem.indexOf(u8, named, "fe80:") == null);
    // Unconfirmed PTR stays labeled, without the address in parentheses.
    const raw = LinuxServer.formatWhoisAddressLine(&buf, "ptr.example.net", false, "198.51.100.8", null) orelse
        return error.TestExpectedEqual;
    try std.testing.expectEqualStrings("rDNS ptr.example.net (not forward-confirmed)", raw);
    // No name and no geo: nothing beyond 338, so no 320 line at all.
    try std.testing.expect(LinuxServer.formatWhoisAddressLine(&buf, "", true, "198.51.100.8", null) == null);
}

test "geo whois phrase joins place and ASN and omits empty parts" {
    var buf: [256]u8 = undefined;
    const full = buildGeoWhois(&buf, "Dallas", "Texas", "United States", 397423, "Tier.Net Technologies LLC") orelse
        return error.TestExpectedEqual;
    try std.testing.expectEqualStrings(
        "is connecting from Dallas, Texas, United States | AS397423 Tier.Net Technologies LLC",
        full,
    );
    try std.testing.expect(buildGeoWhois(&buf, null, null, null, null, null) == null);
    const asn_only = buildGeoWhois(&buf, null, null, null, 15169, "Google LLC") orelse
        return error.TestExpectedEqual;
    try std.testing.expectEqualStrings("is connecting from an unknown location | AS15169 Google LLC", asn_only);
    const place_only = buildGeoWhois(&buf, "Mountain View", null, "US", null, null) orelse
        return error.TestExpectedEqual;
    try std.testing.expectEqualStrings("is connecting from Mountain View, US", place_only);
}

test "dual-stack dial plan prefers IPv6 and keeps IPv4 mapped" {
    const v6 = [16]u8{ 0x26, 0x04, 0xf4, 0x40, 0, 3, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, 2 };
    const plan = dialPlanFromAnswers(v6, .{ 170, 39, 213, 188 }, 6900) orelse return error.TestUnexpectedResult;
    try std.testing.expect(plan.alt != null);
    try std.testing.expect(!isV4Mapped(plan.primary.addr));
    try std.testing.expect(isV4Mapped(plan.alt.?.addr));
    try std.testing.expectEqualSlices(u8, &v6, &plan.primary.addr);
    try std.testing.expectEqualSlices(u8, &.{ 170, 39, 213, 188 }, plan.alt.?.addr[12..16]);
    try std.testing.expectEqual(std.mem.nativeToBig(u16, 6900), plan.primary.port);

    const v4_only = dialPlanFromAnswers(null, .{ 127, 0, 0, 1 }, 6900) orelse return error.TestUnexpectedResult;
    try std.testing.expect(v4_only.alt == null);
    try std.testing.expect(isV4Mapped(v4_only.primary.addr));

    const v6_only = dialPlanFromAnswers(v6, null, 6900) orelse return error.TestUnexpectedResult;
    try std.testing.expect(v6_only.alt == null);
    try std.testing.expect(!isV4Mapped(v6_only.primary.addr));
    try std.testing.expect(dialPlanFromAnswers(null, null, 6900) == null);
}

test "Server reactor lookup never borrows another Server connection slab" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const first = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer {
        first.deinit();
        allocator.destroy(first);
    }
    const second = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2 });
    defer {
        second.deinit();
        allocator.destroy(second);
    }

    server_mod.current_reactor = &first.reactors[0];
    try std.testing.expect(second.rx() == &second.reactors[0]);
    const id = try second.rx().clients.alloc(ConnState.init(-1));
    try std.testing.expect(second.reactors[0].clients.get(id) != null);
    try std.testing.expectEqual(@as(usize, 0), first.reactors[0].clients.slots.items.len);

    server_mod.current_reactor = &second.reactors[1];
    try std.testing.expect(second.rx() == &second.reactors[1]);
}

test "Server teardown retires unregistered slab rows through media sources" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    server_mod.current_reactor = null;
    const server = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer allocator.destroy(server);
    errdefer server.deinit();
    server.start();
    try std.testing.expect(server.media_routing_owner != null);
    const id = try server.reactors[0].clients.alloc(ConnState.init(-1));
    try std.testing.expect(!server.reactors[0].clients.get(id).?.session.registered());
    server.deinit();
}

test "GAP-D2 kill-restart and same-image USR2 deliver the memo and fire MEMO_PUSH" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d2-usr2.wal");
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
    try std.testing.expectEqual(@as(usize, 1), try first.storeOfflineMemo("carol", "alice", "usr2 offline", 88));
    try std.testing.expectEqual(memo_mod.default_max_per_account, first.memo.cfg.max_per_account);

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(first, &pieces, &blobs);

    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d2-usr2.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    const restored = second.memo.pending("carol");
    try std.testing.expectEqual(@as(usize, 1), restored.len);
    try std.testing.expectEqualStrings("alice", restored[0].from);
    try std.testing.expectEqualStrings("usr2 offline", restored[0].text);
    try std.testing.expectEqual(@as(i64, 88), restored[0].sent_ms);

    _ = try adoptUpgradePiecesForTest(second, pieces.items, "onyx-test-gap-d2-usr2");
    server_mod.current_reactor = null;
    const after_adopt = second.memo.pending("carol");
    try std.testing.expectEqual(@as(usize, 1), after_adopt.len);
    try std.testing.expectEqualStrings("usr2 offline", after_adopt[0].text);
    try std.testing.expectEqual(memo_mod.default_max_per_account, second.memo.cfg.max_per_account);

    var pair = try SessionReplayTestPair.init(alloc);
    defer {
        pair.b.deinit();
        pair.ida.deinit();
        pair.idb.deinit();
    }
    const link = try alloc.create(secured_s2s_link.SecuredLink);
    link.* = pair.a;
    var link_owned_by_server = false;
    errdefer {
        if (!link_owned_by_server) {
            link.deinit();
            alloc.destroy(link);
        }
    }
    const id = try second.rx().clients.alloc(ConnState.init(-1));
    const peer = second.rx().clients.get(id).?;
    peer.overflow_allocator = alloc;
    peer.token = try tokenFromId(id);
    peer.s2s_secured = link;
    // Capture queued ciphertext without pretending this eligible peer is closing.
    peer.test_sendq_capture = true;
    link_owned_by_server = true;
    try std.testing.expect(link.established());

    var conn = ConnState{};
    Server.loginSession(&conn, "carol");
    try second.deliverMemo(&conn);
    const delivered = conn.send_buf[0..conn.send_len];
    try std.testing.expect(std.mem.indexOf(u8, delivered, "usr2 offline") != null);
    try std.testing.expectEqual(@as(usize, 0), second.memo.pending("carol").len);
    const pushed_wire = try copyTestSendQ(alloc, peer);
    defer alloc.free(pushed_wire);
    try std.testing.expect(pushed_wire.len != 0);
    try std.testing.expectEqual(@as(usize, 0), link.outbound().len);
    try std.testing.expect(!peer.closing and !peer.s2s_dedup);
    try pair.b.feed(pushed_wire, 90);
    const pushes = try pair.b.takeMemoPushes();
    defer {
        for (pushes) |payload| alloc.free(payload);
        alloc.free(pushes);
    }
    try std.testing.expectEqual(@as(usize, 1), pushes.len);
    const hint = try memo_push_relay.decode(pushes[0]);
    try std.testing.expectEqualStrings("carol", hint.account);
    try std.testing.expectEqualStrings("alice", hint.from);
    try std.testing.expectEqualStrings("usr2 offline", hint.text);
    std.debug.print("GAP-D2 branch=kill-restart plus same-image USR2 delivered usr2 offline and fired MEMO_PUSH\n", .{});
}

test "MARKREAD atomic live dispatch isolates guests and publishes once to physical account attachments" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "marker-dispatch.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC1)), "marker-test");
    defer identity.deinit();
    const server = try readMarkerServerForTest(alloc, &services, &identity);
    defer alloc.destroy(server);
    defer server.deinit();
    const writer = try readMarkerClientForTest(server, "Writer", "carol");
    const sibling = try readMarkerClientForTest(server, "Sibling", "carol");
    const other = try readMarkerClientForTest(server, "Other", "other");
    const guest = try readMarkerClientForTest(server, "carol", null);
    const guest2 = try readMarkerClientForTest(server, "Guest2", null);
    inline for (.{ writer, sibling, other, guest, guest2 }) |id| resetTestSendQ(server.connFor(id).?);
    try readMarkerLineForTest(server, writer, "MARKREAD #private timestamp=2026-06-04T12:00:00.000Z");
    const needle = "MARKREAD #private timestamp=2026-06-04T12:00:00.000Z";
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(server.connFor(sibling).?.send_buf[0..server.connFor(sibling).?.send_len], needle));
    try std.testing.expectEqual(@as(usize, 0), server.connFor(other).?.send_len);
    try std.testing.expectEqual(@as(usize, 0), server.connFor(guest).?.send_len);
    try std.testing.expectEqual(@as(usize, 0), server.connFor(guest2).?.send_len);
    try readMarkerLineForTest(server, guest, "MARKREAD #private");
    try expectContains(server.connFor(guest).?.send_buf[0..server.connFor(guest).?.send_len], "MARKREAD #private *");
    try readMarkerLineForTest(server, guest, "MARKREAD #private timestamp=2099-01-01T00:00:00.000Z");
    try readMarkerLineForTest(server, guest2, "MARKREAD #private");
    try expectContains(server.connFor(guest2).?.send_buf[0..server.connFor(guest2).?.send_len], "MARKREAD #private *");
    try readMarkerLineForTest(server, writer, "MARKREAD #PRIVATE");
    try expectContains(server.connFor(writer).?.send_buf[0..server.connFor(writer).?.send_len], "timestamp=2026-06-04T12:00:00.000Z");
    var candidate = try marker_durable.stageRestore(&store, alloc);
    defer candidate.deinit();
    try std.testing.expectEqual(@as(usize, 1), candidate.markers.count());
    try std.testing.expectEqual(@as(usize, 1), candidate.rows.items.len);
    try std.testing.expectEqual(@as(usize, 1), server.read_marker_facts.count());
    // Neither ordinary PROP inspection nor a bulk clear can expose or alter
    // the dedicated private frontier, including an operator override.
    server.connFor(other).?.ircx = true;
    try readMarkerLineForTest(server, other, "PROP carol");
    try std.testing.expect(std.mem.indexOf(u8, server.connFor(other).?.send_buf[0..server.connFor(other).?.send_len], "read.marker/") == null);
    try readMarkerLineForTest(server, guest, "PROP carol :");
    try std.testing.expectEqual(@as(u32, 1), server.read_marker_facts.count());
    const before = server.read_markers.count();
    server.clearGuestReadMarkers(server.connFor(guest).?);
    try std.testing.expectEqual(before - 1, server.read_markers.count());
    try readMarkerLineForTest(server, guest, "MARKREAD #private");
    try expectContains(server.connFor(guest).?.send_buf[0..server.connFor(guest).?.send_len], "MARKREAD #private *");
}

test "MARKREAD signed timestamp max ignores HLC rollback and rejects unsigned forged future facts" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "marker-max.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var receiver = try node_identity.fromSeed(@as([32]u8, @splat(0xC2)), "marker-test");
    defer receiver.deinit();
    var author = try node_identity.fromSeed(@as([32]u8, @splat(0xC3)), "marker-test");
    defer author.deinit();
    const server = try readMarkerServerForTest(alloc, &services, &receiver);
    defer alloc.destroy(server);
    defer server.deinit();
    const attached = try readMarkerClientForTest(server, "Attached", "carol");
    resetTestSendQ(server.connFor(attached).?);
    var wire1: [512]u8 = undefined;
    var wire2: [512]u8 = undefined;
    const old = try signedReadMarkerForTest(&author, "carol", "#room", "2026-06-04T12:00:00.000Z", 100, &wire1);
    const newest = try signedReadMarkerForTest(&author, "carol", "#room", "2026-06-04T12:00:01.000Z", 50, &wire2);
    try server.admitRemoteReadMarker(try entity_prop_event.decode(old));
    resetTestSendQ(server.connFor(attached).?);
    try server.admitRemoteReadMarker(try entity_prop_event.decode(newest));
    try std.testing.expectEqualStrings("2026-06-04T12:00:01.000Z", (try server.read_markers.get("carol", "#room")).?.slice());
    try std.testing.expectEqual(@as(u64, 100), server.read_marker_clock.last_stamp);
    try server.admitRemoteReadMarker(try entity_prop_event.decode(old));
    try server.admitRemoteReadMarker(try entity_prop_event.decode(newest));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(server.connFor(attached).?.send_buf[0..server.connFor(attached).?.send_len], "timestamp=2026-06-04T12:00:01.000Z"));
    const before_seq = store.next_seq;
    var bad = try entity_prop_event.decode(newest);
    bad.origin_pubkey = "";
    bad.origin_sig = "";
    try std.testing.expectError(error.BadReadMarkerFact, server.admitRemoteReadMarker(bad));
    bad = try entity_prop_event.decode(newest);
    bad.entity = "other";
    try std.testing.expectError(error.BadReadMarkerFact, server.admitRemoteReadMarker(bad));
    var future_buf: [512]u8 = undefined;
    const future = try signedReadMarkerForTest(&author, "carol", "#room", "2026-06-04T12:00:02.000Z", std.math.maxInt(u64), &future_buf);
    try std.testing.expectError(error.ClockExhausted, server.admitRemoteReadMarker(try entity_prop_event.decode(future)));
    try std.testing.expectEqual(before_seq, store.next_seq);
    try std.testing.expectEqual(@as(u64, 100), server.read_marker_clock.last_stamp);
    try std.testing.expectEqualStrings("2026-06-04T12:00:01.000Z", (try server.read_markers.get("carol", "#room")).?.slice());
}

test "MARKREAD atomic local and inbound admission allocation sweeps retain exact state and retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC4)), "marker-test");
    defer identity.deinit();
    var remote_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC5)), "marker-test");
    defer remote_identity.deinit();
    const ts = try read_marker_store.Timestamp.parseWire("2026-06-04T12:00:00.000Z");
    var remote_wire_buf: [512]u8 = undefined;
    const remote_wire = try signedReadMarkerForTest(&remote_identity, "carol", "#oom", ts.slice(), 1234, &remote_wire_buf);
    const remote_event = try entity_prop_event.decode(remote_wire);
    for ([_]bool{ false, true }) |inbound| {
        var reached_success = false;
        var failures: usize = 0;
        for (0..96) |offset| {
            var failing = std.testing.FailingAllocator.init(alloc, .{});
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var store = try services_mod.OroStore.open(failing.allocator(), std.testing.io, tmp.dir, "marker-oom.wal");
            defer store.deinit();
            var services = services_mod.Services.init(&store, null);
            const server = try readMarkerServerForTest(failing.allocator(), &services, &identity);
            defer alloc.destroy(server);
            defer server.deinit();
            const seq = store.next_seq;
            const wal_offset = store.wal_offset;
            failing.fail_index = failing.alloc_index + offset;
            const admitted = if (inbound) blk: {
                server.admitRemoteReadMarker(remote_event) catch |err| {
                    try std.testing.expectEqual(error.OutOfMemory, err);
                    break :blk false;
                };
                break :blk true;
            } else blk: {
                _ = server.commitAccountReadMarker("carol", "#oom", ts) catch |err| {
                    try std.testing.expectEqual(error.OutOfMemory, err);
                    break :blk false;
                };
                break :blk true;
            };
            failing.fail_index = std.math.maxInt(usize);
            if (!admitted) {
                failures += 1;
                try std.testing.expect(failing.has_induced_failure);
                try std.testing.expectEqual(@as(usize, 0), server.read_markers.count());
                try std.testing.expectEqual(@as(u32, 0), server.read_marker_facts.count());
                try std.testing.expectEqual(@as(u64, 0), server.read_marker_clock.last_stamp);
                try std.testing.expectEqual(seq, store.next_seq);
                try std.testing.expectEqual(wal_offset, store.wal_offset);
                try std.testing.expect(server.read_markers.active_prepared == null);
                if (inbound) try server.admitRemoteReadMarker(remote_event) else _ = try server.commitAccountReadMarker("carol", "#oom", ts);
            } else {
                try std.testing.expect(!failing.has_induced_failure);
                reached_success = true;
            }
            try std.testing.expectEqualStrings(ts.slice(), (try server.read_markers.get("carol", "#oom")).?.slice());
            try std.testing.expectEqual(@as(u32, 1), server.read_marker_facts.count());
            if (admitted) break;
        }
        try std.testing.expect(reached_success);
        try std.testing.expect(failures > 8);
        std.debug.print("MARKREAD allocation sweep inbound={} rejected={} then success\n", .{ inbound, failures });
    }
}

test "MARKREAD secured burst keeps signed frontier through SendQ pressure outer OOM and duplicate repair" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    const pair = try alloc.create(SessionReplayTestPair);
    defer alloc.destroy(pair);
    pair.* = try SessionReplayTestPair.init(alloc);
    defer pair.deinit();
    try std.testing.expect(pair.a.supportsReadMarkers());
    try std.testing.expect(pair.b.supportsReadMarkers());
    var tmp1 = std.testing.tmpDir(.{});
    defer tmp1.cleanup();
    var tmp2 = std.testing.tmpDir(.{});
    defer tmp2.cleanup();
    var store1 = try services_mod.OroStore.open(alloc, std.testing.io, tmp1.dir, "marker-pressure-a.wal");
    defer store1.deinit();
    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp2.dir, "marker-pressure-b.wal");
    defer store2.deinit();
    var services1 = services_mod.Services.init(&store1, null);
    var services2 = services_mod.Services.init(&store2, null);
    const author = try readMarkerServerForTest(alloc, &services1, &pair.ida);
    defer alloc.destroy(author);
    defer author.deinit();
    const receiver = try readMarkerServerForTest(alloc, &services2, &pair.idb);
    defer alloc.destroy(receiver);
    defer receiver.deinit();
    const ts = try read_marker_store.Timestamp.parseWire("2026-06-04T12:00:00.000Z");
    _ = try author.commitAccountReadMarker("carol", "#room", ts);
    var fact_it = author.read_marker_facts.valueIterator();
    const retained = try alloc.dupe(u8, fact_it.next().?.*);
    defer alloc.free(retained);
    const receiver_conn = try alloc.create(ConnState);
    defer alloc.destroy(receiver_conn);
    receiver_conn.* = ConnState.init(-1);
    receiver_conn.s2s_secured = &pair.b;
    const conn = try alloc.create(ConnState);
    defer alloc.destroy(conn);
    conn.* = ConnState.init(-1);
    conn.overflow_allocator = alloc;
    conn.send_armed = true;
    conn.s2s_secured = &pair.a;
    defer {
        conn.s2s_secured = null;
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(alloc);
    }
    conn.send_len = conn.send_buf.len;
    conn.sendq_cap = conn.send_buf.len;
    conn.mesh_burst_stage = .entity_props;
    try std.testing.expect(!author.sendMeshStateBurstTo(conn));
    try std.testing.expect(!conn.closing);
    try std.testing.expect(conn.mesh_burst_stage_encoded);
    try std.testing.expectEqual(MeshBurstStage.entity_props, conn.mesh_burst_stage);
    try std.testing.expect(pair.a.outbound().len != 0);
    try std.testing.expectEqual(@as(u32, 1), author.read_marker_facts.count());
    resetTestSendQ(conn);
    conn.sendq_cap = default_sendq_cap;
    try std.testing.expect(author.sendMeshStateBurstTo(conn));
    const sent = try copyTestSendQ(alloc, conn);
    defer alloc.free(sent);
    try pair.b.feed(sent, 700);
    receiver.drainEntityPropChanges(receiver_conn, &pair.b);
    try std.testing.expectEqualStrings(ts.slice(), (try receiver.read_markers.get("carol", "#room")).?.slice());
    var received_it = receiver.read_marker_facts.valueIterator();
    try std.testing.expectEqualSlices(u8, retained, received_it.next().?.*);
    // A send is not receipt: retain the exact durable winner after delivery.
    try std.testing.expectEqual(@as(u32, 1), author.read_marker_facts.count());
    resetTestSendQ(conn);
    pair.a.out.clearAndFree(alloc);
    var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    pair.a.allocator = failing.allocator();
    const oom_sent = author.sendReadMarkerBurstTo(conn);
    pair.a.allocator = alloc;
    try std.testing.expect(!oom_sent);
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);
    try std.testing.expectEqual(@as(usize, 0), pair.a.inner.?.outbound().len);
    try std.testing.expectEqual(@as(u32, 1), author.read_marker_facts.count());
    try std.testing.expect(author.sendReadMarkerBurstTo(conn));
    try std.testing.expect(author.flushMeshBurstStage(conn));
    const replay = try copyTestSendQ(alloc, conn);
    defer alloc.free(replay);
    try pair.b.feed(replay, 800);
    const seq = store2.next_seq;
    receiver.drainEntityPropChanges(receiver_conn, &pair.b);
    try std.testing.expectEqual(seq, store2.next_seq);
    try std.testing.expectEqual(@as(u32, 1), receiver.read_marker_facts.count());
    var replay_it = receiver.read_marker_facts.valueIterator();
    try std.testing.expectEqualSlices(u8, retained, replay_it.next().?.*);
}

test "MARKREAD restore allocation sweep preserves the complete live frontier until a valid swap" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC7)), "marker-test");
    defer identity.deinit();
    const ts = try read_marker_store.Timestamp.parseWire("2026-06-04T12:00:00.000Z");
    var success = false;
    var failures: usize = 0;
    for (0..96) |offset| {
        var failing = std.testing.FailingAllocator.init(alloc, .{});
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "marker-restore-oom.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        const server = try readMarkerServerForTest(failing.allocator(), &services, &identity);
        defer alloc.destroy(server);
        defer server.deinit();
        _ = try server.commitAccountReadMarker("carol", "#room", ts);
        const clock = server.read_marker_clock.last_stamp;
        var before_it = server.read_marker_facts.valueIterator();
        const before = try alloc.dupe(u8, before_it.next().?.*);
        defer alloc.free(before);
        failing.fail_index = failing.alloc_index + offset;
        const restored = blk: {
            server.restoreReadMarkerCandidate(&services) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                break :blk false;
            };
            break :blk true;
        };
        failing.fail_index = std.math.maxInt(usize);
        try std.testing.expectEqual(clock, server.read_marker_clock.last_stamp);
        try std.testing.expectEqualStrings(ts.slice(), (try server.read_markers.get("carol", "#room")).?.slice());
        var after_it = server.read_marker_facts.valueIterator();
        try std.testing.expectEqualSlices(u8, before, after_it.next().?.*);
        if (restored) {
            try std.testing.expect(!failing.has_induced_failure);
            success = true;
            break;
        }
        failures += 1;
        try std.testing.expect(failing.has_induced_failure);
        try server.restoreReadMarkerCandidate(&services);
    }
    try std.testing.expect(success);
    try std.testing.expect(failures > 4);
    std.debug.print("MARKREAD restore allocation sweep rejected={} then success\n", .{failures});
}

test "MARKREAD live write short write and sync faults publish no runtime position or account notification" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC8)), "marker-test");
    defer identity.deinit();
    const old = try read_marker_store.Timestamp.parseWire("2026-06-04T12:00:00.000Z");
    const new = try read_marker_store.Timestamp.parseWire("2026-06-04T12:00:01.000Z");
    const Fault = @import("../store.zig").PreparedIoFault;
    for ([_]Fault{ .{ .write = .failed }, .{ .write = .short }, .{ .sync = true } }) |fault| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "marker-io.wal");
            defer store.deinit();
            var services = services_mod.Services.init(&store, null);
            const server = try readMarkerServerForTest(alloc, &services, &identity);
            defer alloc.destroy(server);
            defer server.deinit();
            const writer = try readMarkerClientForTest(server, "Writer", "carol");
            const sibling = try readMarkerClientForTest(server, "Sibling", "carol");
            _ = try server.commitAccountReadMarker("carol", "#room", old);
            resetTestSendQ(server.connFor(sibling).?);
            const clock = server.read_marker_clock.last_stamp;
            var before_it = server.read_marker_facts.valueIterator();
            const before = try alloc.dupe(u8, before_it.next().?.*);
            defer alloc.free(before);
            store.setPreparedIoFault(fault);
            try readMarkerLineForTest(server, writer, "MARKREAD #room timestamp=2026-06-04T12:00:01.000Z");
            const reply = server.connFor(writer).?.send_buf[0..server.connFor(writer).?.send_len];
            try expectContains(reply, "TEMPORARILY_UNAVAILABLE");
            try std.testing.expect(std.mem.indexOf(u8, reply, "MARKREAD #room timestamp=") == null);
            try std.testing.expectEqual(@as(usize, 0), server.connFor(sibling).?.send_len);
            try std.testing.expectEqualStrings(old.slice(), (try server.read_markers.get("carol", "#room")).?.slice());
            try std.testing.expectEqual(clock, server.read_marker_clock.last_stamp);
            var after_it = server.read_marker_facts.valueIterator();
            try std.testing.expectEqualSlices(u8, before, after_it.next().?.*);
            try std.testing.expect(server.read_marker_unavailable);
            try readMarkerLineForTest(server, writer, "MARKREAD #room");
            try expectContains(server.connFor(writer).?.send_buf[0..server.connFor(writer).?.send_len], "TEMPORARILY_UNAVAILABLE");
        }
        var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "marker-io.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        const server = try readMarkerServerForTest(alloc, &services, &identity);
        defer alloc.destroy(server);
        defer server.deinit();
        try std.testing.expect(!server.read_marker_unavailable);
        const expected = if (fault.sync) new else old;
        try std.testing.expectEqualStrings(expected.slice(), (try server.read_markers.get("carol", "#room")).?.slice());
        var it = server.read_marker_facts.valueIterator();
        const parsed = try server.validateReadMarkerFact(try entity_prop_event.decode(it.next().?.*));
        try std.testing.expectEqualStrings(expected.slice(), parsed.timestamp.slice());
    }
}

test "MARKREAD signed frontier and independent clock cold restore atomically and corrupt fact fails closed" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xC6)), "marker-test");
    defer identity.deinit();
    var expected_wire: [512]u8 = undefined;
    var expected_len: usize = 0;
    var expected_clock: u64 = 0;
    const ts = try read_marker_store.Timestamp.parseWire("2026-06-04T12:00:00.000Z");
    {
        var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "marker-cold.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        const server = try readMarkerServerForTest(alloc, &services, &identity);
        defer alloc.destroy(server);
        defer server.deinit();
        _ = try server.rememberReadMarker("carol", "#room", ts);
        try std.testing.expectEqual(@as(u32, 0), server.read_marker_facts.count());
        const older = try read_marker_store.Timestamp.parseWire("2026-06-04T11:00:00.000Z");
        _ = try server.commitAccountReadMarker("carol", "#room", older);
        try std.testing.expectEqual(@as(u32, 0), server.read_marker_facts.count());
        _ = try server.commitAccountReadMarker("carol", "#room", ts);
        var it = server.read_marker_facts.valueIterator();
        const wire = it.next().?.*;
        expected_len = wire.len;
        @memcpy(expected_wire[0..wire.len], wire);
        expected_clock = server.read_marker_clock.last_stamp;
    }
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "marker-cold.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    const server = try readMarkerServerForTest(alloc, &services, &identity);
    defer alloc.destroy(server);
    defer server.deinit();
    try std.testing.expect(!server.read_marker_unavailable);
    try std.testing.expectEqual(expected_clock, server.read_marker_clock.last_stamp);
    var it = server.read_marker_facts.valueIterator();
    try std.testing.expectEqualSlices(u8, expected_wire[0..expected_len], it.next().?.*);
    var bad_wire = try alloc.dupe(u8, expected_wire[0..expected_len]);
    defer alloc.free(bad_wire);
    bad_wire[bad_wire.len - 1] ^= 1;
    var bad = try marker_durable.preparePutWithClock(&store, "carol", "#room", ts, bad_wire, expected_clock);
    defer bad.deinit();
    try bad.commit();
    server.restoreDurableMarkers();
    try std.testing.expect(server.read_marker_unavailable);
    try std.testing.expectEqualStrings(ts.slice(), (try server.read_markers.get("carol", "#room")).?.slice());
    var retained_it = server.read_marker_facts.valueIterator();
    try std.testing.expectEqualSlices(u8, expected_wire[0..expected_len], retained_it.next().?.*);
    const client = try readMarkerClientForTest(server, "Attached", "carol");
    try readMarkerLineForTest(server, client, "MARKREAD #room");
    try expectContains(server.connFor(client).?.send_buf[0..server.connFor(client).?.send_len], "TEMPORARILY_UNAVAILABLE");
}

test "GAP-D3 same-image USR2 keeps the gag and the granted vhost" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d3-usr2.wal");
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

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(first, &pieces, &blobs);

    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d3-usr2.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    try std.testing.expect(second.gags.contains("192.0.2.11"));
    try std.testing.expect(!second.gags.contains("192.0.2.10"));
    const before = second.guises.personas("Carol");
    try std.testing.expectEqual(@as(usize, 1), before.len);
    try std.testing.expectEqualStrings("carol.staff.example", before[0].host);

    _ = try adoptUpgradePiecesForTest(second, pieces.items, "onyx-test-gap-d3-usr2");
    server_mod.current_reactor = null;
    try std.testing.expect(second.gags.contains("192.0.2.11"));
    try std.testing.expect(!second.gags.contains("192.0.2.10"));
    const personas = second.guises.personas("Carol");
    try std.testing.expectEqual(@as(usize, 1), personas.len);
    try std.testing.expectEqualStrings("staff", personas[0].name);
    try std.testing.expectEqualStrings("carol.staff.example", personas[0].host);
    try std.testing.expectEqual(guise_mod.Source.granted, personas[0].source);
    std.debug.print("GAP-D3 branch=same-image USR2 kept gag 192.0.2.11 and granted vhost staff\n", .{});
}

test "GAP-D4 same-image USR2 keeps shun spamtrap content-filter reputation and the account score" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d4-usr2.wal");
    var services = services_mod.Services.init(&store, null);
    const listed_addr: dns.Address = .{ .ipv4 = .{ 203, 0, 113, 44 } };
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
        else => return err,
    };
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
    const account_score = first.account_abuse.score("d4acct");
    try std.testing.expect(account_score >= 1);

    var shun_add = irc_line.LineView{ .raw = "", .command = "SHUN" };
    shun_add.params[0] = "d4user";
    shun_add.params[1] = "mute";
    shun_add.param_count = 2;
    try first.handleShun(oper, &shun_add, true);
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

    oper.send_len = 0;
    var why = irc_line.LineView{ .raw = "", .command = "ABUSE" };
    why.params[0] = "d4user";
    why.param_count = 1;
    try first.handleAbuse(oper, &why);
    const why_old = oper.send_buf[0..oper.send_len];
    try std.testing.expect(std.mem.indexOf(u8, why_old, "ABUSE d4user: flood throttle") != null);
    try std.testing.expect(std.mem.indexOf(u8, why_old, "ABUSE d4user: shun yes") != null);
    try std.testing.expect(std.mem.indexOf(u8, why_old, "ABUSE d4user: reputation ") != null);

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(first, &pieces, &blobs);

    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d4-usr2.wal");
    defer store2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    try std.testing.expect(second.shuns.isShunned("d4user", second.nowMs()));
    try std.testing.expect(try second.spamtrap.isTrapNick("Honeypot"));
    try std.testing.expect(second.content_filter.matches("please buy coins now"));
    try std.testing.expect(second.reputation.score(listed_addr, second.nowU64()) > 20.0);
    try std.testing.expectEqual(account_score, second.account_abuse.score("d4acct"));

    _ = try adoptUpgradePiecesForTest(second, pieces.items, "onyx-test-gap-d4-usr2");
    server_mod.current_reactor = null;
    try std.testing.expect(second.shuns.isShunned("d4user", second.nowMs()));
    try std.testing.expect(try second.spamtrap.isTrapNick("Honeypot"));
    try std.testing.expect(second.content_filter.matches("please buy coins now"));
    try std.testing.expect(!second.content_filter.matches("hello"));
    try std.testing.expect(second.reputation.score(listed_addr, second.nowU64()) > 20.0);
    try std.testing.expectEqual(account_score, second.account_abuse.score("d4acct"));

    const back_id = try addTestLocalClient(second, "d4back", "d4acct");
    const back = second.connFor(back_id) orelse return error.TestUnexpectedResult;
    back.session.registration.registered = true;
    back.flood_guard = flood_guard.FloodGuard.init(fg, second.nowMs());
    const fresh = back.flood_guard.?.snapshot();
    try std.testing.expectEqual(fg.messages.capacity, fresh.message_tokens);
    try std.testing.expectEqual(@as(u64, 0), fresh.excess_points);
    try second.processLiveLine(back_id, back, "NOTICE d4oper :fresh\r\n");
    try std.testing.expectEqual(flood_guard.Decision.allow, back.last_flood);
    try std.testing.expectEqual(account_score, second.account_abuse.score("d4acct"));
    std.debug.print("GAP-D4 branch=same-image USR2 kept shun spamtrap content-filter reputation and account score; the new connection guard started full\n", .{});
}

test "GAP-D5 same-image USR2 invalidates recovery tokens and keeps SCRAM and CertFP" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const scram_store_mod = @import("../scram_store.zig");
    const bridge = @import("../sasl_bridge.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d5-usr2.wal");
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
    var verify_bytes: [16]u8 = @splat(0x31);
    const issued = try first.account_verifies.issue("alice", "alice@example.test", &verify_bytes, 10);
    var issued_copy: [64]u8 = undefined;
    try std.testing.expect(issued.len <= issued_copy.len);
    @memcpy(issued_copy[0..issued.len], issued);
    const issued_len = issued.len;
    var reset_token: [32]u8 = "0123456789abcdef0123456789abcdef".*;
    try first.reset_store.issue("alice", &reset_token, 10);

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(first, &pieces, &blobs);

    first.deinit();
    alloc.destroy(first);
    scram.deinit();
    binds.deinit();
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d5-usr2.wal");
    defer store2.deinit();
    var scram2 = scram_store_mod.ScramStore.init(alloc);
    defer scram2.deinit();
    var binds2 = certfp_bind_mod.CertfpBindStore.init(alloc);
    defer binds2.deinit();
    var services2 = services_mod.Services.init(&store2, null);
    services2.attachScramStore(&scram2);
    services2.attachCertfpBinds(&binds2);
    scram2.setLoader(services2.scramLoader());
    var cfg2 = cfg;
    cfg2.account_services = &services2;
    const second = createTestServer(alloc, cfg2) catch |err| return err;
    defer alloc.destroy(second);
    defer second.deinit();
    try std.testing.expectEqual(account_verify_mod.Result.no_pending, second.account_verifies.confirm("alice", issued_copy[0..issued_len], 11));
    try std.testing.expectEqual(password_reset.Result.no_request, second.reset_store.confirm("alice", &reset_token, 11));

    _ = try adoptUpgradePiecesForTest(second, pieces.items, "onyx-test-gap-d5-usr2");
    server_mod.current_reactor = null;
    try std.testing.expectEqual(account_verify_mod.Result.no_pending, second.account_verifies.confirm("alice", issued_copy[0..issued_len], 12));
    try std.testing.expectEqual(password_reset.Result.no_request, second.reset_store.confirm("alice", &reset_token, 12));

    second.config.sasl_scram256 = scram2.scram256Lookup();
    second.config.sasl_scram512 = scram2.scram512Lookup();
    try std.testing.expect(second.config.sasl_scram256.?.lookup("alice") != null);
    try std.testing.expect(second.config.sasl_scram512.?.lookup("alice") != null);
    var external = bridge.ServicesExternalLookup{ .services = &services2 };
    second.config.sasl_external = external.lookup();
    try std.testing.expectEqualStrings("alice", (second.config.sasl_external.?.verify(fp, "")).?);

    var conn = ConnState{};
    Server.loginSession(&conn, "alice");
    conn.session.tls_certfp = fp;
    try std.testing.expect(second.sessionCertVerifiedFor(&conn, "alice"));

    var again_bytes: [16]u8 = @splat(0x32);
    const again = try second.account_verifies.issue("alice", "alice@example.test", &again_bytes, 13);
    try std.testing.expect(again.len != 0);
    try std.testing.expect(!std.mem.eql(u8, again, issued_copy[0..issued_len]));
    try std.testing.expectEqual(account_verify_mod.Result.verified, second.account_verifies.confirm("alice", again, 14));
    var reset_again: [32]u8 = "fedcba9876543210fedcba9876543210".*;
    try second.reset_store.issue("alice", &reset_again, 13);
    try std.testing.expectEqual(password_reset.Result.ok, second.reset_store.confirm("alice", &reset_again, 14));
    std.debug.print("GAP-D5 branch=same-image USR2 invalidated the pre-crash verify and reset tokens, then SCRAM and CertFP still resolved and a new token confirmed\n", .{});
}

test "GAP-D6 daemon backup set verifies and restores into a scratch directory" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const wal_rel = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/gap-d6.wal", .{tmp.sub_path});
    defer alloc.free(wal_rel);
    const backup_rel = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/backup", .{tmp.sub_path});
    defer alloc.free(backup_rel);
    const scratch_rel = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/scratch", .{tmp.sub_path});
    defer alloc.free(scratch_rel);
    const backup_dir_perms: std.Io.File.Permissions = if (comptime builtin.os.tag == .windows or std.posix.mode_t == u0)
        .default_dir
    else
        .fromMode(0o700);
    try std.Io.Dir.cwd().createDir(io, backup_rel, backup_dir_perms);

    var store = try services_mod.OroStore.open(alloc, io, std.Io.Dir.cwd(), wal_rel);
    defer store.deinit();
    try store.put(.accounts, "d6acct", "plain-row");
    try store.put(.nicks, "d6nick", "nick-row");
    try store.put(.chanregs, "d6chan", "chan-row");
    try store.put(.bans, "shun:d6", "mute");
    try store.put(.memos, "d6memo", "memo-row");
    try store.put(.vhosts, "d6vh", "vhost-row");
    try store.put(.props, "d6prop", "prop-row");
    try store.put(.history, "d6hist", "history-row");
    var services = services_mod.Services.init(&store, null);
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = io,
        .backup_dir = backup_rel,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    try std.testing.expect(server.writeBackupSet(io));

    const manifest_path = try std.fmt.allocPrint(alloc, "{s}/latest.json", .{backup_rel});
    defer alloc.free(manifest_path);
    const text = try std.Io.Dir.cwd().readFileAlloc(io, manifest_path, alloc, .limited(1 << 20));
    defer alloc.free(text);
    for (backup_set.included_families) |name| {
        try std.testing.expect(std.mem.indexOf(u8, text, name) != null);
    }
    for (backup_set.excluded_families) |name| {
        try std.testing.expect(std.mem.indexOf(u8, text, name) != null);
    }
    try std.testing.expect(std.mem.indexOf(u8, text, "\"kind\":\"chanstats\"") == null);
    const verified = try backup_set.verify(alloc, text);
    defer verified.deinit(alloc);
    try std.testing.expect(std.mem.startsWith(u8, verified.accounts_name, "accounts-"));
    try std.testing.expect(std.mem.endsWith(u8, verified.accounts_name, ".db.snap"));

    try backup_set.restoreDrill(alloc, io, backup_rel, scratch_rel);
    const restored_wal = try std.fmt.allocPrint(alloc, "{s}/restored.wal", .{scratch_rel});
    defer alloc.free(restored_wal);
    var restored = try services_mod.OroStore.open(alloc, io, std.Io.Dir.cwd(), restored_wal);
    defer restored.deinit();
    const accounts = restored.get(.accounts, "d6acct") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("plain-row", accounts);
    const nicks = restored.get(.nicks, "d6nick") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("nick-row", nicks);
    const chanregs = restored.get(.chanregs, "d6chan") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("chan-row", chanregs);
    const bans = restored.get(.bans, "shun:d6") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("mute", bans);
    const memos = restored.get(.memos, "d6memo") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("memo-row", memos);
    const vhosts = restored.get(.vhosts, "d6vh") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("vhost-row", vhosts);
    const props = restored.get(.props, "d6prop") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("prop-row", props);
    const history = restored.get(.history, "d6hist") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("history-row", history);
    std.debug.print("GAP-D6 branch=daemon writeBackupSet listed the included and excluded families and restoreDrill reopened every family in a scratch directory\n", .{});
}

test "GAP-D1 kill-restart restores channel and DM msgids" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d1-kill.wal");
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
    first.recordHistoryRelayAt("#room", "alice!a@h", "chan-kill", "PRIVMSG", "hello durableword", null, 20);
    first.recordHistoryRelayAt("$dm:nick:alice:bob", "alice!a@h", "dm-kill", "PRIVMSG", "dm body", null, 21);
    first.recordHistoryRelayAt("#room", "alice!a@h", "e2ee-kill", "PRIVMSG", "ONYXROOM1 secretphrase", "+onyx/e2ee=mls", 22);
    first.deinit();
    alloc.destroy(first);
    store.deinit();

    var store2 = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d1-kill.wal");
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
    try std.testing.expectEqualStrings("e2ee-kill", channel[0].msgid);
    try std.testing.expectEqualStrings("ONYXROOM1 secretphrase", channel[0].text);
    try std.testing.expectEqualStrings("chan-kill", channel[1].msgid);
    var dm_out: [2]lotus.Message = undefined;
    const dm = try second.history.latest("$dm:nick:alice:bob", 2, &dm_out);
    try std.testing.expectEqual(@as(usize, 1), dm.len);
    try std.testing.expectEqualStrings("dm-kill", dm[0].msgid);
    try std.testing.expectEqualStrings("dm body", dm[0].text);
    try std.testing.expect(second.search_index.find("durableword").len == 1);
    try std.testing.expect(second.search_index.find("secretphrase").len == 0);
    std.debug.print("GAP-D1 branch=kill-restart restored chan-kill and dm-kill\n", .{});
}

test "GAP-D1 same-image USR2 restores channel and DM msgids" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d1-usr2.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    const config = Config{ .host = "127.0.0.1", .port = 0, .account_services = &services };
    const predecessor = createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();
    var local_author = ConnState{};
    try local_author.session.setNick("alice");
    predecessor.recordHistoryAt("#room", &local_author, "chan-usr2", "PRIVMSG", "hello durableword", null, 30);
    predecessor.recordHistoryRelayAt("$dm:nick:alice:bob", "alice!a@h", "dm-usr2", "PRIVMSG", "dm body", null, 31);
    predecessor.recordHistoryRelayAt("#room", "alice!a@h", "e2ee-usr2", "PRIVMSG", "ONYXROOM1 secretphrase", "+onyx/e2ee=mls", 32);
    // Establish the canonical durable image before sealing; the successor
    // should recognize it byte-for-byte rather than publish another generation.
    predecessor.snapshotDurableHistory();
    try std.testing.expect(predecessor.search_index.find("durableword").len == 1);
    try std.testing.expect(predecessor.search_index.find("secretphrase").len == 0);

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);

    const successor = createTestServer(alloc, config) catch |err| return err;
    defer alloc.destroy(successor);
    defer successor.deinit();
    try std.testing.expectEqual(@as(usize, 3), successor.history.totalStoredCount());
    const changes_before = store.changeCount();
    _ = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-gap-d1-usr2");
    server_mod.current_reactor = null;
    try std.testing.expectEqual(changes_before, store.changeCount());

    var out: [4]lotus.Message = undefined;
    const channel = try successor.history.latest("#room", 4, &out);
    try std.testing.expectEqual(@as(usize, 2), channel.len);
    try std.testing.expectEqualStrings("e2ee-usr2", channel[0].msgid);
    try std.testing.expectEqualStrings("ONYXROOM1 secretphrase", channel[0].text);
    try std.testing.expectEqualStrings("chan-usr2", channel[1].msgid);
    var dm_out: [2]lotus.Message = undefined;
    const dm = try successor.history.latest("$dm:nick:alice:bob", 2, &dm_out);
    try std.testing.expectEqual(@as(usize, 1), dm.len);
    try std.testing.expectEqualStrings("dm-usr2", dm[0].msgid);
    try std.testing.expectEqualStrings("dm body", dm[0].text);
    try std.testing.expect(successor.search_index.find("durableword").len == 1);
    try std.testing.expect(successor.search_index.find("secretphrase").len == 0);

    // The silent handoff must also leave the cold-start durable image usable.
    var reopened_store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "gap-d1-usr2.wal");
    defer reopened_store.deinit();
    var reopened_services = services_mod.Services.init(&reopened_store, null);
    var cold_config = config;
    cold_config.account_services = &reopened_services;
    const cold = try createTestServer(alloc, cold_config);
    defer alloc.destroy(cold);
    defer cold.deinit();
    const cold_channel = try cold.history.latest("#room", 4, &out);
    try std.testing.expectEqual(@as(usize, 2), cold_channel.len);
    try std.testing.expectEqualStrings("e2ee-usr2", cold_channel[0].msgid);
    try std.testing.expectEqualStrings("chan-usr2", cold_channel[1].msgid);
    const cold_dm = try cold.history.latest("$dm:nick:alice:bob", 2, &dm_out);
    try std.testing.expectEqual(@as(usize, 1), cold_dm.len);
    try std.testing.expectEqualStrings("dm-usr2", cold_dm[0].msgid);
    try std.testing.expectEqual(@as(usize, 0), reopened_store.changeCount());
    try std.testing.expect(cold.search_index.find("durableword").len == 1);
    try std.testing.expect(cold.search_index.find("secretphrase").len == 0);
    std.debug.print("GAP-D1 branch=same-image USR2 restored chan-usr2 and dm-usr2\n", .{});
}

test "MESSAGE_V2 replay and Lotus publish transactionally with one accepted identity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x71)), "relay-transaction-test");
    defer identity.deinit();
    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var pubkey_a: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature_a: [message_relay_v2.sig_len]u8 = undefined;
    var first = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#relay-transaction",
        .source_prefix = "alice!user@relay.test",
        .text = "first exact message",
        .scope_kind = .channel,
        .origin_node = identity.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(allocator, &first, &identity.sign_kp, &pubkey_a, &signature_a);
    const first_id = (try server.admitRelayV2(first, .{
        .target = first.target,
        .sender = first.source_prefix,
        .text = first.text,
        .command = "PRIVMSG",
        .client_tags = null,
        .timestamp_ms = mesh_clock_mod.MeshClock.physicalOf(first.hlc),
    })) orelse return error.TestUnexpectedResult;
    const verified_first = switch (try message_relay_v2.verifyAndRelayId(allocator, first)) {
        .verified => |id| id,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(verified_first, first_id);
    var retained: [2]lotus.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), (try server.history.latest(first.target, 2, &retained)).len);

    const guard_after_first = try server.relay_v2_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_after_first);
    const lotus_after_first = try server.history.encodeCheckpoint(allocator);
    defer allocator.free(lotus_after_first);
    try std.testing.expect((try server.admitRelayV2(first, .{
        .target = first.target,
        .sender = first.source_prefix,
        .text = first.text,
        .command = "PRIVMSG",
        .client_tags = null,
        .timestamp_ms = mesh_clock_mod.MeshClock.physicalOf(first.hlc),
    })) == null);
    const guard_after_duplicate = try server.relay_v2_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_after_duplicate);
    const lotus_after_duplicate = try server.history.encodeCheckpoint(allocator);
    defer allocator.free(lotus_after_duplicate);
    try std.testing.expectEqualSlices(u8, guard_after_first, guard_after_duplicate);
    try std.testing.expectEqualSlices(u8, lotus_after_first, lotus_after_duplicate);

    var pubkey_b: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature_b: [message_relay_v2.sig_len]u8 = undefined;
    var conflict = first;
    conflict.hlc = server.nextMeshHlc();
    conflict.text = "guard-new but Lotus-conflicting message";
    try message_relay_v2.stampOrigin(allocator, &conflict, &identity.sign_kp, &pubkey_b, &signature_b);
    const conflict_id = switch (try message_relay_v2.verifyAndRelayId(allocator, conflict)) {
        .verified => |id| id,
        else => return error.TestUnexpectedResult,
    };
    var conflict_msgid_buf: [msgid_mod.id_len]u8 = undefined;
    const conflict_msgid = msgid_mod.fromStableId(conflict_id, &conflict_msgid_buf);
    _ = try server.history.ingestExactOnce("#other-target", .{
        .msgid = conflict_msgid,
        .sender = "mallory!user@relay.test",
        .text = "preexisting conflicting state",
        .timestamp = 1,
    });
    const guard_before_conflict = try server.relay_v2_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_before_conflict);
    const lotus_before_conflict = try server.history.encodeCheckpoint(allocator);
    defer allocator.free(lotus_before_conflict);
    try std.testing.expect((try server.admitRelayV2(conflict, .{
        .target = conflict.target,
        .sender = conflict.source_prefix,
        .text = conflict.text,
        .command = "PRIVMSG",
        .client_tags = null,
        .timestamp_ms = mesh_clock_mod.MeshClock.physicalOf(conflict.hlc),
    })) == null);
    const guard_after_conflict = try server.relay_v2_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_after_conflict);
    const lotus_after_conflict = try server.history.encodeCheckpoint(allocator);
    defer allocator.free(lotus_after_conflict);
    try std.testing.expectEqualSlices(u8, guard_before_conflict, guard_after_conflict);
    try std.testing.expectEqualSlices(u8, lotus_before_conflict, lotus_after_conflict);
    try std.testing.expect((try server.relay_v2_replay_guard.admitMessage(conflict)) == .accepted);
}

test "active MESSAGE_V2 channel admission ignores a closing reusable attachment" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xB1)), "relay-v2-closing-attachment");
    defer local_identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xB2)), "relay-v2-closing-attachment");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(local_identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const trust_roots = [_][]const u8{&peer_root};
    const relay_v2_roster = [_][]const u8{ &local_root, &peer_root };
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &local_identity,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &trust_roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &relay_v2_roster,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const sender_id = try addTestLocalClient(server, "Sender", "senderacct");
    const healthy_id = try addTestLocalClient(server, "Healthy", "healthyacct");
    const closing_id = try addTestLocalClient(server, "Closing", "closingacct");
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    const healthy = server.connFor(healthy_id) orelse return error.TestUnexpectedResult;
    const closing = server.connFor(closing_id) orelse return error.TestUnexpectedResult;
    sender.session.addCap(.standard_replies);
    try std.testing.expect(server.attachmentHasReusableSession(healthy_id));
    try std.testing.expect(server.attachmentHasReusableSession(closing_id));
    _ = try server.world.join("#root", worldIdFromClient(sender_id));
    _ = try server.world.join("#root", worldIdFromClient(healthy_id));
    _ = try server.world.join("#root", worldIdFromClient(closing_id));
    closing.closing = true;

    var parsed = try irc_line.parseLine("PRIVMSG #root :survives closing attachment");
    try server.handleMessage(sender_id, sender, &parsed, "PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE") == null);
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(healthy.send_buf[0..healthy.send_len], "PRIVMSG #root :survives closing attachment\r\n"),
    );
    try std.testing.expect(std.mem.indexOf(u8, closing.send_buf[0..closing.send_len], "survives closing attachment") == null);
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());
    const accepted = server.relay_v2_event_log.viewAt(0);
    var decoded = try message_relay_v2.decode(allocator, accepted.wire);
    defer decoded.deinit(allocator);
    try std.testing.expect(switch (try server.relay_v2_replay_guard.probeMessage(decoded.msg)) {
        .duplicate => |relay_id| std.mem.eql(u8, &relay_id, &accepted.relay_id),
        else => false,
    });
    var history_rows: [2]lotus.Message = undefined;
    const recorded = try server.history.latest("#root", history_rows.len, &history_rows);
    try std.testing.expectEqual(@as(usize, 1), recorded.len);
    var stable_msgid_buf: [msgid_mod.id_len]u8 = undefined;
    try std.testing.expectEqualStrings(
        msgid_mod.fromStableId(accepted.relay_id, &stable_msgid_buf),
        recorded[0].msgid,
    );
}

test "threaded server: transport allocation failure rolls back admission accounting and ClientTable slot" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .max_clones_per_ip = 1,
        .throttle_connects = 32,
        .throttle_window_ms = 60_000,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.allocator = std.testing.allocator;
        server.deinit();
    }
    server_mod.current_reactor = &server.reactors[0];

    const addr: dns.Address = .{ .ipv4 = .{ 198, 51, 100, 41 } };
    const ip = "198.51.100.41";
    const kinds = [_]AcceptKind{ .tls, .ws };
    for (kinds) |kind| {
        const id = try server.rx().clients.alloc(ConnState.init(-1));
        const conn = server.rx().clients.get(id).?;
        conn.token = try tokenFromId(id);
        conn.overflow_allocator = std.testing.allocator;
        conn.peer_addr = addr;

        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        server.allocator = failing.allocator();
        const admitted = switch (kind) {
            .tls => server.startAcceptedTls(id, conn, false),
            .ws => server.startAcceptedWs(id, conn, false),
            .plain => unreachable,
        } catch |err| {
            server.allocator = std.testing.allocator;
            return err;
        };
        const induced = failing.has_induced_failure;
        server.allocator = std.testing.allocator;

        try std.testing.expect(induced);
        try std.testing.expect(!admitted);
        try std.testing.expect(server.rx().clients.get(id) == null);
        try std.testing.expectEqual(@as(u32, 0), server.clone_limit.countForIp(addr));
        try std.testing.expectEqual(@as(usize, 0), server.conn_throttle.?.activeCount(ip));

        // The failed transport must not poison the source IP: the exact same
        // address can reserve both admission authorities on a clean retry.
        const retry_id = try server.rx().clients.alloc(ConnState.init(-1));
        const retry = server.rx().clients.get(retry_id).?;
        retry.token = try tokenFromId(retry_id);
        retry.overflow_allocator = std.testing.allocator;
        retry.peer_addr = addr;
        try std.testing.expect(!server.refuseSilentClient(retry_id, retry));
        try std.testing.expectEqual(@as(u32, 1), server.clone_limit.countForIp(addr));
        try std.testing.expectEqual(@as(usize, 1), server.conn_throttle.?.activeCount(ip));
        server.rollbackAcceptedTransport(retry_id, retry);
    }

    // The TLS engine's own initialization refusal uses the same rollback path
    // (this fixture deliberately has no certificate), including its table slot.
    const tls_id = try server.rx().clients.alloc(ConnState.init(-1));
    const tls_conn_state = server.rx().clients.get(tls_id).?;
    tls_conn_state.token = try tokenFromId(tls_id);
    tls_conn_state.overflow_allocator = std.testing.allocator;
    tls_conn_state.peer_addr = addr;
    try std.testing.expect(!try server.startAcceptedTls(tls_id, tls_conn_state, false));
    try std.testing.expect(server.rx().clients.get(tls_id) == null);
    try std.testing.expectEqual(@as(u32, 0), server.clone_limit.countForIp(addr));
    try std.testing.expectEqual(@as(usize, 0), server.conn_throttle.?.activeCount(ip));
}

test "threaded server: plain admission enforces connection-rate throttle" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .throttle_connects = 1,
        .throttle_window_ms = 60_000,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const addr: dns.Address = .{ .ipv4 = .{ 203, 0, 113, 27 } };
    const ip = "203.0.113.27";
    var first = ConnState.init(-1);
    first.overflow_allocator = std.testing.allocator;
    first.peer_addr = addr;
    try std.testing.expect(try server.startAcceptedPlain(&first, false));
    try std.testing.expect(first.throttle_counted);
    try std.testing.expectEqual(@as(usize, 1), server.conn_throttle.?.activeCount(ip));

    // Model the first connection closing while retaining its recent-connect
    // timestamp. The next plaintext connection in the same window is refused.
    if (first.clone_counted) {
        server.clone_limit.release(addr);
        first.clone_counted = false;
    }
    server.releaseThrottle(&first);
    var second = ConnState.init(-1);
    second.overflow_allocator = std.testing.allocator;
    second.peer_addr = addr;
    try std.testing.expect(try server.startAcceptedPlain(&second, false));
    try std.testing.expect(second.closing);
    try std.testing.expect(!second.throttle_counted);
    try expectContains(second.send_buf[0..second.send_len], "ERROR :Connection rate exceeded; try again later");
    try std.testing.expectEqual(@as(usize, 0), server.conn_throttle.?.activeCount(ip));
}

test "foreign-reactor legacy PRIVMSG wakes secured owner and flushes exactly once" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const previous_reactor = server_mod.current_reactor;
    defer server_mod.current_reactor = previous_reactor;

    var pair = try SessionReplayTestPair.init(alloc);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = LinuxServer.init(alloc, .{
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

    const peer_id = try server.reactors[0].clients.alloc(ConnState.init(-1));
    const peer_conn = server.reactors[0].clients.get(peer_id).?;
    peer_conn.overflow_allocator = alloc;
    peer_conn.token = try tokenFromId(peer_id);
    const busy_sendq: [4096]u8 = @splat('q');
    peer_conn.sendq_cap = busy_sendq.len;
    try rawAppendToConn(peer_conn, &busy_sendq);
    peer_conn.send_armed = true;
    peer_conn.send_submitted_len = busy_sendq.len;
    peer_conn.send_submitted_offset = 0;
    peer_conn.s2s_secured = &pair.a;
    defer {
        peer_conn.s2s_secured = null;
        _ = server.reactors[0].clients.free(peer_id);
    }

    const legacy = s2s_link.RelayMessage{
        .verb = .privmsg,
        .target = "RemoteNick",
        .source_nick = "Alice",
        .source_prefix = "Alice!u@origin.test",
        .text = "mailbox wake delivery",
        .origin_node = pair.ida.shortId(),
        .hlc = 41,
    };

    // Reactor 1 authors the relay, but the secured peer socket and SendQ belong
    // to reactor 0. The exact encrypted record stays in SecuredLink until the
    // owner processes its wake; retaining it still counts as one routed peer.
    server_mod.current_reactor = &server.reactors[1];
    try std.testing.expectEqual(@as(usize, 1), server.relayLegacyToPeers(legacy, .all, false));
    try std.testing.expect(pair.a.outbound().len != 0);
    try std.testing.expect(server.reactors[0].retained_mesh_outbound_pending.load(.acquire));
    const retained = try alloc.dupe(u8, pair.a.outbound());
    defer alloc.free(retained);
    try std.testing.expectEqual(busy_sendq.len, peer_conn.send_len);
    try std.testing.expectEqualSlices(u8, &busy_sendq, peer_conn.send_buf[0..peer_conn.send_len]);
    try std.testing.expectEqual(@as(usize, 0), peer_conn.send_overflow.items.len);

    // The first owner turn finds no whole-record capacity. It must leave the
    // ciphertext byte-identical and keep the healthy peer open for a later send
    // completion instead of consuming the one wake and stranding the PRIVMSG.
    server_mod.current_reactor = &server.reactors[0];
    server.onWakePoll();
    try std.testing.expect(!server.reactors[0].retained_mesh_outbound_pending.load(.acquire));
    try std.testing.expectEqualSlices(u8, retained, pair.a.outbound());
    try std.testing.expect(!peer_conn.closing);
    try std.testing.expectEqual(busy_sendq.len, peer_conn.send_len);

    try server.handleSend(.{
        .token = peer_conn.token,
        .res = @intCast(busy_sendq.len),
        .more = false,
        .notif = false,
    });
    try std.testing.expectEqual(@as(usize, 0), pair.a.outbound().len);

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
    try std.testing.expectEqual(s2s_link.RelayVerb.privmsg, inbound[0].msg.verb);
    try std.testing.expectEqualStrings("RemoteNick", inbound[0].msg.target);
    try std.testing.expectEqualStrings("mailbox wake delivery", inbound[0].msg.text);
}

test "reactor wake init failure is optional only for single-reactor mode" {
    const FailingWakeInit = struct {
        fn init() error{ReactorWakeUnsupported}!reactor_wake.ReactorWake {
            return error.ReactorWakeUnsupported;
        }
    };

    try std.testing.expect((try LinuxServer.initReactorWakeForMode(false, FailingWakeInit.init)) == null);
    try std.testing.expectError(
        error.ReactorWakeUnsupported,
        LinuxServer.initReactorWakeForMode(true, FailingWakeInit.init),
    );
}

test "multi-reactor wake poll submits a full SQ and arms before waiting" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .ring_entries = 8,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len != 2) return error.SkipZigTest;
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.rx().wake != null);
    try std.testing.expect(!server.rx().wake_armed);

    var long_timeout = linux.kernel_timespec{ .sec = 60, .nsec = 0 };
    var filled = false;
    for (0..64) |_| {
        server.rx().ring.submitTimeout(timer_token, &long_timeout) catch |err| switch (err) {
            error.SubmissionQueueFull => {
                filled = true;
                break;
            },
            else => return err,
        };
    }
    try std.testing.expect(filled);

    // The required arm observes SQ-full, submits the queued timeout controls,
    // then queues the wake poll. Make the eventfd ready and prove that the next
    // submit-and-wait returns through the ordinary owner completion path.
    try server.armRequiredWakeBeforeWait();
    try std.testing.expect(server.rx().wake_armed);
    server.wakeReactor();
    _ = try server.rx().ring.submitAndWait(1);
    var handler = CompletionHandler{ .server = &server };
    var cqes: [8]linux.io_uring_cqe = undefined;
    try server.rx().ring.reapCompletions(&cqes, 0, &handler);
    if (handler.err) |err| return err;
    // A multishot wake poll stays armed across completions (the handler
    // clears `wake_armed` only when MORE is clear); a one-shot poll retires.
    try std.testing.expectEqual(server.rx().ring.poll_multishot, server.rx().wake_armed);
    try std.testing.expectEqual(@as(u32, 1), server.rx().wake_count.load(.monotonic));
}

test "live PRIVMSG MESSAGE_V2 outbox busy publishes bounded Event Spine rejection and defers fantasy" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const previous_reactor = server_mod.current_reactor;
    defer server_mod.current_reactor = previous_reactor;

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x71)), "busy-privmsg-live-test");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x72)), "busy-privmsg-live-test");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .server_name = "busy-privmsg.test",
        .node_identity = &identity,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
        .geo_enabled = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());

    const sender_id = try addTestLocalClient(server, "BusyAuthor", "busy-author");
    const recipient_id = try addTestLocalClient(server, "BusyMember", "busy-member");
    const oper_id = try addTestLocalClient(server, "BusyOper", null);
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    const recipient = server.connFor(recipient_id) orelse return error.TestUnexpectedResult;
    const oper_conn = server.connFor(oper_id) orelse return error.TestUnexpectedResult;
    sender.send_armed = true;
    recipient.send_armed = true;
    oper_conn.send_armed = true;
    oper_conn.session.is_oper = true;
    oper_conn.session.oper_priv = oper_mod.OperPrivileges.full;
    oper_conn.session.setEventMask(event_spine.CategoryMask.only(.@"error"));
    try oper_conn.session.setEventSubjectMask(.@"error", "#busy-spool");

    _ = try server.world.join("#busy-spool", worldIdFromClient(sender_id));
    _ = try server.world.join("#busy-spool", worldIdFromClient(recipient_id));
    _ = try server.world.setMemberMode("#busy-spool", worldIdFromClient(sender_id), .op, true);

    // Saturate the durable RVO2 outbox: on current main ADS1 spool pressure
    // soft-fails, so the fail-closed busy surface is durable-admission
    // capacity. The rejection must abort every staged authority.
    var direct_peer: u64 = 0;
    for (server.relay_v2_required_nodes) |node| {
        if (node == server.config.node_id) continue;
        direct_peer = node;
        break;
    }
    try std.testing.expect(direct_peer != 0);
    server.relay_v2_outbox.max_entries = 1;
    try server.relay_v2_outbox.putBatchExcluding(
        &.{direct_peer},
        null,
        @as(message_relay_v2.RelayId, @splat(0x31)),
        "seed-wire",
        server.meshWallMs(),
        relay_v2_outbox.local_origin_exclusion,
    );

    const guard_before = try server.relay_v2_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_before);
    const history_before = try server.history.encodeCheckpoint(allocator);
    defer allocator.free(history_before);
    const event_log_before = try server.relay_v2_event_log.encodeCheckpoint(allocator);
    defer allocator.free(event_log_before);
    const outbox_before = try server.relay_v2_outbox.encodeCheckpoint(allocator);
    defer allocator.free(outbox_before);
    const spool_before = try server.attachment_delivery_spool.encodeCheckpoint(allocator);
    defer allocator.free(spool_before);

    const rejected_body = "!setweather rejected-body-secret";
    try server.messageOne(sender_id, sender, "PRIVMSG", "#busy-spool", rejected_body, null);
    try expectContains(sender.send_buf[0..sender.send_len], "FAIL PRIVMSG TEMPORARILY_UNAVAILABLE");
    try std.testing.expectEqualStrings("", server.metaValue("#busy-spool", "weather_location"));

    const guard_after = try server.relay_v2_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_after);
    const history_after = try server.history.encodeCheckpoint(allocator);
    defer allocator.free(history_after);
    const event_log_after = try server.relay_v2_event_log.encodeCheckpoint(allocator);
    defer allocator.free(event_log_after);
    const outbox_after = try server.relay_v2_outbox.encodeCheckpoint(allocator);
    defer allocator.free(outbox_after);
    const spool_after = try server.attachment_delivery_spool.encodeCheckpoint(allocator);
    defer allocator.free(spool_after);
    try std.testing.expectEqualSlices(u8, guard_before, guard_after);
    try std.testing.expectEqualSlices(u8, history_before, history_after);
    try std.testing.expectEqualSlices(u8, event_log_before, event_log_after);
    try std.testing.expectEqualSlices(u8, outbox_before, outbox_after);
    try std.testing.expectEqualSlices(u8, spool_before, spool_after);

    var error_events: [4]event_history_mod.StoredEvent = undefined;
    const error_count = server.event_history.collect(
        @backingInt(event_spine.EventCategory.@"error"),
        @backingInt(event_spine.EventSeverity.notice),
        &error_events,
    );
    try std.testing.expectEqual(@as(usize, 1), error_count);
    const rejection = error_events[0].message();
    try std.testing.expect(rejection.len <= event_history_mod.max_message_len);
    try std.testing.expectEqualStrings(
        "MESSAGE_BUSY_REJECT actor=BusyAuthor command=PRIVMSG target=#busy-spool reason=authority-rejection",
        rejection,
    );
    try std.testing.expect(std.mem.indexOf(u8, rejection, rejected_body) == null);
    const oper_wire = oper_conn.send_buf[0..oper_conn.send_len];
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(oper_wire, "MESSAGE_BUSY_REJECT"));
    try expectContains(oper_wire, " EVENT BusyOper MESSAGE_BUSY_REJECT actor=BusyAuthor command=PRIVMSG target=#busy-spool reason=authority-rejection");
    try std.testing.expect(std.mem.indexOf(u8, oper_wire, rejected_body) == null);

    // NOTICE gets the same operator telemetry but remains client-silent under
    // RFC 1459: no automatic FAIL is generated for its busy rejection.
    sender.send_len = 0;
    sender.send_offset = 0;
    try server.messageOne(sender_id, sender, "NOTICE", "#busy-spool", "notice-body-secret", null);
    try std.testing.expectEqual(@as(usize, 0), sender.send_len);
    try expectContains(oper_conn.send_buf[0..oper_conn.send_len], "command=NOTICE target=#busy-spool reason=authority-rejection");
    try std.testing.expect(std.mem.indexOf(u8, oper_conn.send_buf[0..oper_conn.send_len], "notice-body-secret") == null);

    // Free the synthetic pressure and retry through the same live path. The
    // accepted message now owns its durable authorities before fantasy mutates
    // channel metadata, proving successful traffic still dispatches the bot.
    server.relay_v2_outbox.max_entries = 4096;
    try server.messageOne(sender_id, sender, "PRIVMSG", "#busy-spool", "!setweather accepted-location", null);
    try std.testing.expectEqualStrings("accepted-location", server.metaValue("#busy-spool", "weather_location"));
    var accepted_history: [4]lotus.Message = undefined;
    const accepted_rows = server.history.latest("#busy-spool", accepted_history.len, &accepted_history) catch &.{};
    try std.testing.expectEqual(@as(usize, 1), accepted_rows.len);
    try std.testing.expectEqualStrings("!setweather accepted-location", accepted_rows[0].text);
}

test "busy PRIVMSG preserves spamtrap attempted-touch Event Spine telemetry" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const previous_reactor = server_mod.current_reactor;
    defer server_mod.current_reactor = previous_reactor;

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x73)), "busy-spamtrap-live-test");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x74)), "busy-spamtrap-live-test");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &peer_root, &local_root };
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .server_name = "busy-spamtrap.test",
        .node_identity = &identity,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const attacker_id = try addTestLocalClient(server, "TrapToucher", "trap-toucher");
    const honeypot_id = try addTestLocalClient(server, "Honeypot", "honeypot-account");
    const oper_id = try addTestLocalClient(server, "TrapOper", null);
    const attacker = server.connFor(attacker_id) orelse return error.TestUnexpectedResult;
    const oper_conn = server.connFor(oper_id) orelse return error.TestUnexpectedResult;
    attacker.send_armed = true;
    (server.connFor(honeypot_id) orelse return error.TestUnexpectedResult).send_armed = true;
    oper_conn.send_armed = true;
    oper_conn.session.is_oper = true;
    oper_conn.session.oper_priv = oper_mod.OperPrivileges.full;
    oper_conn.session.setEventMask(event_spine.CategoryMask.fromCategories(&.{ .flood, .@"error" }));
    try oper_conn.session.setEventSubjectMask(.flood, "*Honeypot*");
    try oper_conn.session.setEventSubjectMask(.@"error", "Honeypot");

    try server.spamtrap.addTrapNick("Honeypot");
    server.spamtrap_active.store(true, .release);

    // Saturate the durable RVO2 outbox so DM admission fails closed after
    // the spamtrap touch has already been recorded.
    var direct_peer: u64 = 0;
    for (server.relay_v2_required_nodes) |node| {
        if (node == server.config.node_id) continue;
        direct_peer = node;
        break;
    }
    try std.testing.expect(direct_peer != 0);
    server.relay_v2_outbox.max_entries = 1;
    try server.relay_v2_outbox.putBatchExcluding(
        &.{direct_peer},
        null,
        @as(message_relay_v2.RelayId, @splat(0x41)),
        "seed-wire",
        server.meshWallMs(),
        relay_v2_outbox.local_origin_exclusion,
    );

    const rejected_body = "spamtrap-private-body-secret";
    try server.messageOne(attacker_id, attacker, "PRIVMSG", "Honeypot", rejected_body, null);
    try expectContains(attacker.send_buf[0..attacker.send_len], "FAIL PRIVMSG TEMPORARILY_UNAVAILABLE");

    var flood_events: [2]event_history_mod.StoredEvent = undefined;
    const flood_count = server.event_history.collect(
        @backingInt(event_spine.EventCategory.flood),
        @backingInt(event_spine.EventSeverity.warn),
        &flood_events,
    );
    try std.testing.expectEqual(@as(usize, 1), flood_count);
    try expectContains(flood_events[0].message(), "spamtrap tripped: TrapToucher touched honeypot nick Honeypot");

    var error_events: [2]event_history_mod.StoredEvent = undefined;
    const error_count = server.event_history.collect(
        @backingInt(event_spine.EventCategory.@"error"),
        @backingInt(event_spine.EventSeverity.notice),
        &error_events,
    );
    try std.testing.expectEqual(@as(usize, 1), error_count);
    try std.testing.expectEqualStrings(
        "MESSAGE_BUSY_REJECT actor=TrapToucher command=PRIVMSG target=Honeypot reason=authority-rejection",
        error_events[0].message(),
    );
    const oper_wire = oper_conn.send_buf[0..oper_conn.send_len];
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(oper_wire, "spamtrap tripped"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(oper_wire, "MESSAGE_BUSY_REJECT"));
    try std.testing.expect(std.mem.indexOf(u8, oper_wire, rejected_body) == null);
}

test "MESSAGE_V2 durable admission fails closed without explicit direct-neighbor pins" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x81)), "rvl2-membership-test");
    defer identity.deinit();
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();

    const accepted = try server.admitAuthoredRelayV2(
        .privmsg,
        "#durable",
        0,
        "Alice!u@local.test",
        "alice",
        "",
        "",
        "must-not-become-local-only",
        .channel,
        "",
        null,
        0,
        null,
        server.nextMeshHlc(),
        null,
        null,
    );
    try std.testing.expect(accepted == null);
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_outbox.len());
}

test "MESSAGE_V2 RVL2 duplicate ingress and ACK handshake retire every direct-neighbor obligation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x82)), "rvl2-cycle-test");
    defer local.deinit();
    var peer_b = try node_identity.fromSeed(@as([32]u8, @splat(0x83)), "rvl2-cycle-test");
    defer peer_b.deinit();
    var peer_c = try node_identity.fromSeed(@as([32]u8, @splat(0x84)), "rvl2-cycle-test");
    defer peer_c.deinit();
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
        .target = "#cycle",
        .source_prefix = "Bob!u@peer-b.test",
        .account = "bob",
        .text = "one immutable event",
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
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    try std.testing.expect(server.relay_v2_event_log.isConfirmedBy(relay_id, local.shortId()));
    try std.testing.expect(server.relay_v2_outbox.contains(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(peer_b.shortId(), relay_id));

    try std.testing.expect(try server.retainRelayV2DuplicateIngress(
        relay_id,
        wire,
        peer_c.shortId(),
    ));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relay_v2_outbox.contains(peer_b.shortId(), relay_id));

    try std.testing.expect(server.commitRelayV2NeighborAck(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relay_v2_event_log.isConfirmedBy(relay_id, peer_c.shortId()));
    try std.testing.expect(!server.relay_v2_outbox.contains(peer_c.shortId(), relay_id));
    // The ingress may replay after another neighbor has already accepted.
    // Re-ACK that ingress without resurrecting the confirmed retry obligation.
    try std.testing.expect(try server.retainRelayV2DuplicateIngress(relay_id, wire, peer_b.shortId()));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(peer_b.shortId(), relay_id));
    try std.testing.expect(!server.relay_v2_outbox.contains(peer_c.shortId(), relay_id));
    try std.testing.expect(server.relayV2RestoreRelationValid(
        &server.relay_v2_replay_guard,
        &server.relay_v2_outbox,
        &server.relay_v2_event_log,
    ));
    try std.testing.expect(server.commitRelayV2IngressAckConfirm(peer_b.shortId(), relay_id));
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
    try std.testing.expect(!server.relay_v2_outbox.contains(peer_b.shortId(), relay_id));
    try std.testing.expect(!server.relay_v2_outbox.containsReceipt(peer_b.shortId(), relay_id));
    try std.testing.expect(server.commitRelayV2IngressAckConfirm(peer_c.shortId(), relay_id));
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_outbox.receiptItems().len);
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_outbox.len());
    try std.testing.expect(server.relayV2RestoreRelationValid(
        &server.relay_v2_replay_guard,
        &server.relay_v2_outbox,
        &server.relay_v2_event_log,
    ));
}

test "MESSAGE_V2 RVL2 retry sweep cannot starve a later direct neighbor" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x85)), "rvl2-peer-fairness-test");
    defer local.deinit();
    var peer_a = try node_identity.fromSeed(@as([32]u8, @splat(0x86)), "rvl2-peer-fairness-test");
    defer peer_a.deinit();
    var peer_b = try node_identity.fromSeed(@as([32]u8, @splat(0x87)), "rvl2-peer-fairness-test");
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

    // One retained head per distinct origin lets the first sorted peer fill the
    // complete 32-frame budget under the old peer-major sweep. Both peers lack
    // every row, so the scheduler visits each exactly once in this bounded call:
    // the later peer is not starved and a cursor wrap cannot duplicate one head.
    for (0..relay_v2_retry_frame_budget) |index| {
        var seed: [32]u8 = @splat(@as(u8, @intCast(index + 1)));
        seed[31] ^= 0x5a;
        var origin = try node_identity.fromSeed(seed, "rvl2-peer-fairness-origin");
        defer origin.deinit();
        var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
        var signature: [message_relay_v2.sig_len]u8 = undefined;
        var text_buf: [32]u8 = undefined;
        const body = try std.fmt.bufPrint(&text_buf, "origin-head-{d}", .{index});
        var msg = message_relay_v2.RelayMessage{
            .verb = .privmsg,
            .target = "#peer-fairness",
            .source_prefix = "origin!u@fairness.test",
            .text = body,
            .scope_kind = .channel,
            .origin_node = origin.shortId(),
            .hlc = server.nextMeshHlc(),
        };
        try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
        const wire = try message_relay_v2.encode(alloc, msg);
        defer alloc.free(wire);
        switch (try server.admitRelayV2Detailed(msg, null, .{ .peers = &.{}, .wire = wire }, null)) {
            .accepted => {},
            else => return error.TestUnexpectedResult,
        }
    }

    var work: [relay_v2_retry_frame_budget]RelayV2RetryWork = undefined;
    const work_len = server.collectRelayV2RetryWork(&work);
    defer for (work[0..work_len]) |item| alloc.free(item.wire);
    try std.testing.expectEqual(@as(usize, 2), work_len);
    var peer_a_count: usize = 0;
    var peer_b_count: usize = 0;
    for (work[0..work_len]) |item| {
        if (item.peer == peer_a.shortId()) peer_a_count += 1;
        if (item.peer == peer_b.shortId()) peer_b_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), peer_a_count);
    try std.testing.expectEqual(@as(usize, 1), peer_b_count);
}

test "MESSAGE_V2 egress emits a >64 same-origin backlog old-HLC-before-new per neighbor" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x91)), "rvl2-egress-order-test");
    defer local.deinit();
    var peer_a = try node_identity.fromSeed(@as([32]u8, @splat(0x92)), "rvl2-egress-order-test");
    defer peer_a.deinit();
    var peer_b = try node_identity.fromSeed(@as([32]u8, @splat(0x93)), "rvl2-egress-order-test");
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

    // One origin authors 65 ascending-HLC events (> the 64-HLC RVG2 per-origin
    // retention window). Each is admitted "live" back-to-back while neither
    // neighbor has ACKed, so every row is a retained obligation for both. The
    // unified egress scheduler must never expose a newer same-origin head to a
    // neighbor while a lower-HLC row for that origin is still unconfirmed:
    // e1..e64 may not overtake e0. This is the ordering guarantee the
    // forward-through-the-scheduler unification (P0 #4) exists to enforce, at
    // the live server-egress boundary rather than only inside the event log.
    const backlog = 65;
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x9a)), "rvl2-egress-order-origin");
    defer origin.deinit();

    var ids: [backlog]message_relay_v2.RelayId = undefined;
    for (0..backlog) |index| {
        var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
        var signature: [message_relay_v2.sig_len]u8 = undefined;
        var text_buf: [40]u8 = undefined;
        const body = try std.fmt.bufPrint(&text_buf, "egress-order-{d}", .{index});
        var msg = message_relay_v2.RelayMessage{
            .verb = .privmsg,
            .target = "#egress-order",
            .source_prefix = "origin!u@egress.test",
            .text = body,
            .scope_kind = .channel,
            .origin_node = origin.shortId(),
            .hlc = server.nextMeshHlc(),
        };
        try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
        const wire = try message_relay_v2.encode(alloc, msg);
        defer alloc.free(wire);
        ids[index] = switch (try server.admitRelayV2Detailed(msg, null, .{ .peers = &.{}, .wire = wire }, null)) {
            .accepted => |id| id,
            else => return error.TestUnexpectedResult,
        };
    }

    // Drain peer_a's obligations head by head. Each sweep must hand back the
    // lowest unconfirmed same-origin HLC first; confirming it advances the head
    // by exactly one. Assert the emitted order is e0, e1, ... e64 — no gap, no
    // reordering, no newer-before-older.
    for (0..backlog) |expected| {
        var work: [relay_v2_retry_frame_budget]RelayV2RetryWork = undefined;
        const work_len = server.collectRelayV2RetryWork(&work);
        defer for (work[0..work_len]) |item| alloc.free(item.wire);
        var head: ?RelayV2RetryWork = null;
        for (work[0..work_len]) |item| {
            if (item.peer == peer_a.shortId()) head = item;
        }
        const got = head orelse return error.TestUnexpectedResult;
        try std.testing.expect(std.mem.eql(u8, &got.relay_id, &ids[expected]));
        try std.testing.expect(server.commitRelayV2NeighborAck(peer_a.shortId(), got.relay_id));
    }

    // peer_a is fully confirmed: it owes no residual head. peer_b, never ACKed,
    // still owes its own head at the lowest HLC (e0) — custody is retained and
    // ordered independently per neighbor, not collapsed across them.
    var tail: [relay_v2_retry_frame_budget]RelayV2RetryWork = undefined;
    const tail_len = server.collectRelayV2RetryWork(&tail);
    defer for (tail[0..tail_len]) |item| alloc.free(item.wire);
    var peer_a_residual: usize = 0;
    var peer_b_head: ?RelayV2RetryWork = null;
    for (tail[0..tail_len]) |item| {
        if (item.peer == peer_a.shortId()) peer_a_residual += 1;
        if (item.peer == peer_b.shortId()) peer_b_head = item;
    }
    try std.testing.expectEqual(@as(usize, 0), peer_a_residual);
    const b_head = peer_b_head orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.eql(u8, &b_head.relay_id, &ids[0]));
}

test "MESSAGE_V2 retained RVL2 row re-acks every direct neighbor after RVG2 window eviction" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x72)), "relay-receipt-test");
    defer identity.deinit();
    var receipt_peer = try node_identity.fromSeed(@as([32]u8, @splat(0x73)), "relay-receipt-test");
    defer receipt_peer.deinit();
    var replay_peer = try node_identity.fromSeed(@as([32]u8, @splat(0x74)), "relay-receipt-test");
    defer replay_peer.deinit();
    const receipt_root = std.fmt.bytesToHex(receipt_peer.sign_kp.public_key, .lower);
    const replay_root = std.fmt.bytesToHex(replay_peer.sign_kp.public_key, .lower);
    const receipt_roots = [_][]const u8{ &receipt_root, &replay_root };
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &receipt_roots,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(server);
    defer server.deinit();

    var first_pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var first_signature: [message_relay_v2.sig_len]u8 = undefined;
    var first = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#receipt",
        .source_prefix = "alice!user@receipt.test",
        .text = "lost ack",
        .scope_kind = .channel,
        .origin_node = identity.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(
        allocator,
        &first,
        &identity.sign_kp,
        &first_pubkey,
        &first_signature,
    );
    const first_wire = try message_relay_v2.encode(allocator, first);
    defer allocator.free(first_wire);
    const first_id = switch (try server.admitRelayV2Detailed(first, null, .{
        .peers = &.{},
        .receipt_peer = receipt_peer.shortId(),
        .wire = first_wire,
    }, null)) {
        .accepted => |id| id,
        else => return error.TestUnexpectedResult,
    };

    // More than the configured greatest-W window evicts the first exact HLC
    // into RVG2's ambiguous retired watermark.
    for (0..relay_v2_replay_guard.default_window_size + 1) |index| {
        var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
        var signature: [message_relay_v2.sig_len]u8 = undefined;
        var text_buf: [32]u8 = undefined;
        const text = try std.fmt.bufPrint(&text_buf, "later-{d}", .{index});
        var later = message_relay_v2.RelayMessage{
            .verb = .privmsg,
            .target = "#receipt",
            .source_prefix = "alice!user@receipt.test",
            .text = text,
            .scope_kind = .channel,
            .origin_node = identity.shortId(),
            .hlc = server.nextMeshHlc(),
        };
        try message_relay_v2.stampOrigin(allocator, &later, &identity.sign_kp, &pubkey, &signature);
        const wire = try message_relay_v2.encode(allocator, later);
        defer allocator.free(wire);
        switch (try server.admitRelayV2Detailed(later, null, .{ .peers = &.{}, .wire = wire }, null)) {
            .accepted => {},
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(server.relay_v2_event_log.contains(first_id));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(receipt_peer.shortId(), first_id));
    switch (try server.probeRelayV2(first, receipt_peer.shortId())) {
        .duplicate => |id| try std.testing.expectEqualSlices(u8, &first_id, &id),
        else => return error.TestUnexpectedResult,
    }
    switch (try server.probeRelayV2(first, replay_peer.shortId())) {
        .duplicate => |id| try std.testing.expectEqualSlices(u8, &first_id, &id),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(try server.retainRelayV2DuplicateIngress(
        first_id,
        first_wire,
        replay_peer.shortId(),
    ));
    try std.testing.expect(server.relay_v2_outbox.containsReceipt(replay_peer.shortId(), first_id));
}

test "Event Spine v2 history conflict rolls back staged replay authority byte-exact" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x7b)), "event-transaction-test");
    defer identity.deinit();
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .server_name = "event-transaction.test",
        .node_identity = &identity,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var pubkey: [oper_event.pubkey_len]u8 = undefined;
    var signature: [oper_event.sig_len]u8 = undefined;
    var event = oper_event.SignedOperEventV2{
        .category = @backingInt(event_spine.EventCategory.oper_action),
        .severity = @backingInt(event_spine.EventSeverity.notice),
        .origin_node = identity.shortId(),
        .hlc = server.nextMeshHlc(),
        .origin_server = "event-transaction.test",
        .subject = "#transaction",
        .message = "canonical event",
    };
    try oper_event.stampOrigin(&event, &identity.sign_kp, &pubkey, &signature);
    const verified = switch (oper_event.verifyAndEventId(event)) {
        .verified => |value| value,
        else => return error.TestUnexpectedResult,
    };

    // Inject a validly-shaped OEH1 row with the same stable id but conflicting
    // content. The staged guard accepts the authentic object, then history
    // rejects equivocation without mutation; the live guard must not advance.
    try std.testing.expectEqual(
        event_history_mod.StableIngestResult.inserted,
        try server.event_history.ingestStableEvent(.{
            .event_id = verified.event_id,
            .category = event.category,
            .severity = event.severity,
            .origin_ts_unix_ms = @intCast(event.originTimeMs()),
            .origin = event.origin_server,
            .message = "conflicting retained event",
        }),
    );
    const guard_before = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_before);
    const history_before = try eventHistoryBytesForTest(allocator, &server.event_history);
    defer allocator.free(history_before);

    try std.testing.expect((try server.admitEventSpineV2(event)) == null);

    const guard_after = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_after);
    const history_after = try eventHistoryBytesForTest(allocator, &server.event_history);
    defer allocator.free(history_after);
    try std.testing.expectEqualSlices(u8, guard_before, guard_after);
    try std.testing.expectEqualSlices(u8, history_before, history_after);

    lockSpin(&server.event_spine_replay_mu);
    const still_fresh = try server.event_spine_replay_guard.admit(
        event,
        server.meshWallMs(),
        mesh_clock_mod.default_max_future_skew_ms,
    );
    server.event_spine_replay_mu.unlock();
    try std.testing.expect(still_fresh == .accepted);
    try std.testing.expectEqualSlices(u8, &verified.event_id, &still_fresh.accepted);
}

test "Event Spine v2 undefined severity fails closed without authority mutation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x7d)), "event-severity-test");
    defer identity.deinit();
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .server_name = "event-severity.test",
        .node_identity = &identity,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var pubkey: [oper_event.pubkey_len]u8 = undefined;
    var signature: [oper_event.sig_len]u8 = undefined;
    var event = oper_event.SignedOperEventV2{
        .category = @backingInt(event_spine.EventCategory.oper_action),
        .severity = std.math.maxInt(u8),
        .origin_node = identity.shortId(),
        .hlc = server.nextMeshHlc(),
        .origin_server = "event-severity.test",
        .subject = "#severity",
        .message = "undefined severity must never clamp",
    };
    // An over-max ("undefined") severity fails closed at the shared validateV2
    // transcript guard: stampOrigin cannot sign it (the same guard also rejects
    // it on the decode path, so a malicious peer's bytes never reach authority
    // either). Signing does not mutate authority, so the guard/history capture
    // and the admit rejection below still bracket every authority mutation.
    try std.testing.expectError(
        error.InvalidSeverity,
        oper_event.stampOrigin(&event, &identity.sign_kp, &pubkey, &signature),
    );
    const guard_before = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_before);
    const history_before = try eventHistoryBytesForTest(allocator, &server.event_history);
    defer allocator.free(history_before);

    // The unsigned, over-max-severity event is refused by admit without mutation.
    try std.testing.expect((try server.admitEventSpineV2(event)) == null);

    const guard_after = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_after);
    const history_after = try eventHistoryBytesForTest(allocator, &server.event_history);
    defer allocator.free(history_after);
    try std.testing.expectEqualSlices(u8, guard_before, guard_after);
    try std.testing.expectEqualSlices(u8, history_before, history_after);
}

test "Event Spine v2 binds local and remote origins before authority mutation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x7e)), "event-origin-test");
    defer local_identity.deinit();
    var remote_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x7f)), "event-origin-test");
    defer remote_identity.deinit();
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local_identity.shortId(),
        .server_name = "event-origin.test",
        .node_identity = &local_identity,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const hlc = server.nextMeshHlc();
    var wrong_name_pk: [oper_event.pubkey_len]u8 = undefined;
    var wrong_name_sig: [oper_event.sig_len]u8 = undefined;
    var wrong_name = oper_event.SignedOperEventV2{
        .category = @backingInt(event_spine.EventCategory.security),
        .severity = @backingInt(event_spine.EventSeverity.warn),
        .origin_node = local_identity.shortId(),
        .hlc = hlc,
        .origin_server = "local-alias.invalid",
        .subject = "#origin",
        .message = "wrong local display origin",
    };
    try oper_event.stampOrigin(&wrong_name, &local_identity.sign_kp, &wrong_name_pk, &wrong_name_sig);

    var remote_pk: [oper_event.pubkey_len]u8 = undefined;
    var remote_sig: [oper_event.sig_len]u8 = undefined;
    var unknown_remote = oper_event.SignedOperEventV2{
        .category = @backingInt(event_spine.EventCategory.security),
        .severity = @backingInt(event_spine.EventSeverity.warn),
        .origin_node = remote_identity.shortId(),
        .hlc = server.nextMeshHlc(),
        .origin_server = "unknown-remote.test",
        .subject = "#origin",
        .message = "unregistered transit origin",
    };
    try oper_event.stampOrigin(&unknown_remote, &remote_identity.sign_kp, &remote_pk, &remote_sig);

    const guard_before = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_before);
    const history_before = try eventHistoryBytesForTest(allocator, &server.event_history);
    defer allocator.free(history_before);
    try std.testing.expect((try server.admitEventSpineV2(wrong_name)) == null);
    try std.testing.expect((try server.admitEventSpineV2(unknown_remote)) == null);

    // Simulate the only dangerous routing-handle shape: an object carrying a
    // different complete key while claiming the local short id. A real 64-bit
    // collision is impractical to brute-force in a unit test; the daemon's
    // full-key equality check is what rejects it before signature/replay work.
    var local_claim_wrong_key = unknown_remote;
    local_claim_wrong_key.origin_node = local_identity.shortId();
    try std.testing.expect((try server.admitEventSpineV2(local_claim_wrong_key)) == null);

    const guard_after = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
    defer allocator.free(guard_after);
    const history_after = try eventHistoryBytesForTest(allocator, &server.event_history);
    defer allocator.free(history_after);
    try std.testing.expectEqualSlices(u8, guard_before, guard_after);
    try std.testing.expectEqualSlices(u8, history_before, history_after);

    // The failed alias/unknown/key claims did not poison the same local HLC.
    var canonical_pk: [oper_event.pubkey_len]u8 = undefined;
    var canonical_sig: [oper_event.sig_len]u8 = undefined;
    var canonical = wrong_name;
    canonical.origin_server = "event-origin.test";
    canonical.message = "canonical local origin";
    try oper_event.stampOrigin(&canonical, &local_identity.sign_kp, &canonical_pk, &canonical_sig);
    try std.testing.expect((try server.admitEventSpineV2(canonical)) != null);
}

test "Event Spine v2 guard allocation failures leave replay and history byte-exact" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x7c)), "event-oom-test");
    defer identity.deinit();

    var fail_index: usize = 0;
    var reached_success = false;
    while (fail_index < 128) : (fail_index += 1) {
        var server = Server.init(allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_id = identity.shortId(),
            .server_name = "event-oom.test",
            .node_identity = &identity,
            .crypto_io = std.testing.io,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        var pubkey: [oper_event.pubkey_len]u8 = undefined;
        var signature: [oper_event.sig_len]u8 = undefined;
        var event = oper_event.SignedOperEventV2{
            .category = @backingInt(event_spine.EventCategory.oper_action),
            .severity = @backingInt(event_spine.EventSeverity.notice),
            .origin_node = identity.shortId(),
            .hlc = server.nextMeshHlc(),
            .origin_server = "event-oom.test",
            .subject = "#oom",
            .message = "transactional allocation sweep",
        };
        try oper_event.stampOrigin(&event, &identity.sign_kp, &pubkey, &signature);
        const guard_before = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
        defer allocator.free(guard_before);
        const history_before = try eventHistoryBytesForTest(allocator, &server.event_history);
        defer allocator.free(history_before);

        var failing = std.testing.FailingAllocator.init(allocator, .{});
        failing.fail_index = fail_index;
        server.allocator = failing.allocator();
        const attempt = server.admitEventSpineV2(event);
        server.allocator = allocator;
        if (attempt) |maybe_id| {
            // The first fail index beyond all allocation sites reaches the
            // successful no-fail publication boundary. Candidate allocations
            // were made through the failing allocator's backing allocator; point
            // ownership back at that stable allocator before fixture teardown.
            server.event_spine_replay_guard.allocator = allocator;
            server.event_spine_replay_guard.inner.allocator = allocator;
            try std.testing.expect(maybe_id != null);
            try std.testing.expectEqual(@as(usize, 1), server.event_history.len());
            reached_success = true;
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            const guard_after = try server.event_spine_replay_guard.encodeCheckpoint(allocator);
            defer allocator.free(guard_after);
            const history_after = try eventHistoryBytesForTest(allocator, &server.event_history);
            defer allocator.free(history_after);
            try std.testing.expectEqualSlices(u8, guard_before, guard_after);
            try std.testing.expectEqualSlices(u8, history_before, history_after);
        }
    }
    try std.testing.expect(reached_success);
}

test "WHOWAS remote quit uses origin provenance and leaves unknown origins explicit" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    var peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(&server, &peer, 99, &.{"Resident"});
    defer peer.deinit();
    const Delta = struct {
        nick: []const u8,
        username: []const u8 = "remote",
        host: []const u8 = "cloak.remote.test",
        account: []const u8 = "",
        source_provenance: ?struct { origin_node: u64 } = null,
    };
    server.recordRemoteWhowas(Delta{ .nick = "Departed", .source_provenance = .{ .origin_node = 99 } });
    server.recordRemoteWhowas(Delta{ .nick = "Unknown", .source_provenance = .{ .origin_node = 123 } });
    server.recordRemoteWhowas(Delta{ .nick = "Legacy" });
    var records: [1]whowas.Record = undefined;
    const departed = try server.whowas.query("Departed", 1, &records);
    try std.testing.expectEqual(@as(usize, 1), departed.len);
    try std.testing.expectEqualStrings("relay-origin.test", departed[0].server);
    const unknown = try server.whowas.query("Unknown", 1, &records);
    try std.testing.expectEqual(@as(usize, 1), unknown.len);
    try std.testing.expectEqualStrings("unknown.mesh", unknown[0].server);
    const legacy = try server.whowas.query("Legacy", 1, &records);
    try std.testing.expectEqual(@as(usize, 1), legacy.len);
    try std.testing.expectEqualStrings("unknown.mesh", legacy[0].server);
}

test "verified webhook residence bypass is restricted to server-authored channel PRIVMSG" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    var relay_peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(&server, &relay_peer, 99, &.{"Remote"});
    defer relay_peer.deinit();

    const base = s2s_link.RelayMessage{
        .verb = .privmsg,
        .target = "#room",
        .source_nick = "CI-Bot",
        .source_prefix = "CI-Bot!webhook@relay-origin.test",
        .text = "build passed",
        .origin_node = 99,
        .hlc = 1,
    };
    try std.testing.expect(server.isVerifiedWebhookRelay(base, .verified));
    try std.testing.expect(!server.isVerifiedWebhookRelay(base, .unsigned));

    var direct = base;
    direct.target = "Victim";
    try std.testing.expect(!server.isVerifiedWebhookRelay(direct, .verified));
    var notice = base;
    notice.verb = .notice;
    try std.testing.expect(!server.isVerifiedWebhookRelay(notice, .verified));
    var typed = base;
    typed.data_tag = "comic";
    try std.testing.expect(!server.isVerifiedWebhookRelay(typed, .verified));
}

test "rebroadcastLocalOpers re-mints an oper homed on a non-zero shard" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        try std.testing.expectEqual(@as(usize, 2), server.reactors.len);

        // Home an opered, registered, logged-in session on reactor 1 — NOT the
        // reactor-0 table the relink re-propagation scan was once limited to.
        // A connection is pinned to its shard for life, so a shard-1 oper that
        // the scan misses is never re-propagated on relink/RESYNC/repair and a
        // restarted peer never learns the grant (its `*` silently missing).
        const id = try server.reactors[1].clients.alloc(ConnState.init(-1));
        const conn = server.reactors[1].clients.get(id).?;
        try conn.session.setNick("kain");
        conn.session.loginAs("kain");
        conn.session.registration.registered = true;
        try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "netadmin", "");

        // The read-only scan must cover every reactor; the re-mint lands in the
        // local grant registry (and best-effort broadcasts to secured peers).
        server.rebroadcastLocalOpers();
        const g = server.oper_grants.lookup("kain", server.grantNowU64()) orelse return error.TestExpectedGrant;
        try std.testing.expect(oper_mod.OperPrivileges.fromBits(g.privilege_bits).has(.oper_override));
    } else return error.SkipZigTest;
}

test "REHASH applies [tls].mooring_max_meshpass_len and debug_log live and resets when omitted" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const mooring_handshake = @import("../../crypto/mooring_handshake.zig");
    const tls_client_mod = @import("../../crypto/tls_client.zig");
    const config_boot_mod = @import("../config_boot.zig");
    defer config_boot_mod.applyTlsProcessKnobs(.{});

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cfg_path = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/rehash-tls-knobs.toml", .{tmp.sub_path});
    defer std.testing.allocator.free(cfg_path);

    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .config_path = cfg_path,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(server, "TlsOper", null);
    const conn = server.connFor(id).?;
    conn.session.is_oper = true;
    conn.session.oper_priv = oper_mod.OperPrivileges.initMany(&.{.server_rehash});
    conn.test_sendq_capture = true;

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "rehash-tls-knobs.toml",
        .data = "[node]\nid=1\n[listen]\nhost=\"127.0.0.1\"\nirc=6667\n[tls]\nmooring_max_meshpass_len=321\ndebug_log=true\n",
    });
    try server.handleRehash(conn);
    try std.testing.expectEqual(@as(usize, 321), mooring_handshake.max_meshpass_len);
    try std.testing.expect(tls_client_mod.debug_log);

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "rehash-tls-knobs.toml",
        .data = "[node]\nid=1\n[listen]\nhost=\"127.0.0.1\"\nirc=6667\n",
    });
    try server.handleRehash(conn);
    try std.testing.expectEqual(mooring_handshake.default_max_meshpass_len, mooring_handshake.max_meshpass_len);
    try std.testing.expect(!tls_client_mod.debug_log);
}

test "Wave 26: DeliveryIdSet promotes cleanly past inline and hash tiers with zero duplicates" {
    const alloc = std.testing.allocator;
    var set: LinuxServer.DeliveryIdSet = .{};
    defer set.deinit(alloc);
    var out: std.ArrayList(client_model.ClientId) = .empty;
    defer out.deinit(alloc);

    // Insert 320 unique IDs twice each (including the zero ClientId sentinel).
    for (0..2) |_| {
        for (0..320) |i| {
            const id: client_model.ClientId = .{ .shard = @intCast(i % 4), .slot = @intCast(i), .gen = @intCast(i) };
            if (try set.insert(alloc, id)) try out.append(alloc, id);
        }
    }
    try std.testing.expectEqual(@as(usize, 320), out.items.len);
    try std.testing.expect(set.using_hash and set.using_map);

    // Verify collectChannelDeliveryIds handles > 300 members (both empty-out and pre-seeded-out paths).
    const server = createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        alloc.destroy(server);
    }
    for (0..305) |i| {
        var nick_buf: [24]u8 = undefined;
        const nick = try std.fmt.bufPrint(&nick_buf, "fan{d}", .{i});
        const id = try addTestLocalClient(server, nick, null);
        _ = try server.world.join("#fanout", worldIdFromClient(id));
    }
    var empty_out: std.ArrayList(client_model.ClientId) = .empty;
    defer empty_out.deinit(alloc);
    try server.collectChannelDeliveryIds("#fanout", 0, null, null, &empty_out, .speech);
    try std.testing.expectEqual(@as(usize, 305), empty_out.items.len);

    var seeded_out: std.ArrayList(client_model.ClientId) = .empty;
    defer seeded_out.deinit(alloc);
    try seeded_out.append(alloc, empty_out.items[0]);
    try server.collectChannelDeliveryIds("#fanout", 0, null, null, &seeded_out, .speech);
    try std.testing.expectEqual(@as(usize, 305), seeded_out.items.len);
}
